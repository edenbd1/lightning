use axum::{
    routing::get,
    http::StatusCode,
    Json, Router,
    extract::{Query, State},
};
use cln_rpc::{self, primitives::Sha256};
use cln_rpc::model::requests::FundchannelRequest;
use cln_rpc::primitives::{Amount, AmountOrAll};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Mutex;
use std::collections::HashMap;
use secp256k1::{Secp256k1, Message, PublicKey, ecdsa::Signature};

type SharedClient = Arc<Mutex<cln_rpc::ClnRpc>>;

struct AppState {
    cln_client: cln_rpc::ClnRpc,
    // k1 -> (created_at, action)
    auth_challenges: HashMap<String, (std::time::Instant, AuthAction)>,
    // k1 for channel requests
    channel_k1s: HashMap<String, std::time::Instant>,
    // k1 for withdraw requests
    withdraw_k1s: HashMap<String, std::time::Instant>,
    // Authenticated sessions: linking_key -> session data
    authenticated_users: HashMap<String, UserSession>,
}

#[derive(Clone, Debug)]
struct UserSession {
    linking_key: String,
    authenticated_at: std::time::Instant,
}

#[derive(Clone, Debug, PartialEq)]
enum AuthAction {
    Register,
    Login,
    Link,
    Auth,
}

impl AuthAction {
    fn as_str(&self) -> &'static str {
        match self {
            AuthAction::Register => "register",
            AuthAction::Login => "login",
            AuthAction::Link => "link",
            AuthAction::Auth => "auth",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "register" => Some(AuthAction::Register),
            "login" => Some(AuthAction::Login),
            "link" => Some(AuthAction::Link),
            "auth" => Some(AuthAction::Auth),
            _ => None,
        }
    }
}

type SharedState = Arc<Mutex<AppState>>;

fn generate_k1() -> String {
    let mut rng = rand::thread_rng();
    let mut bytes = [0u8; 32];
    rand::Rng::fill(&mut rng, &mut bytes);
    hex::encode(bytes)
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let cln_client = match cln_rpc::ClnRpc::new("/Users/eden/.lightning/testnet4/lightning-rpc").await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to connect to cln rpc: {}", e);
            return;
        }
    };

    let state = AppState {
        cln_client,
        auth_challenges: HashMap::new(),
        channel_k1s: HashMap::new(),
        withdraw_k1s: HashMap::new(),
        authenticated_users: HashMap::new(),
    };

    let shared_state = Arc::new(Mutex::new(state));

    // Spawn cleanup task for expired k1s
    let cleanup_state = shared_state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(60)).await;
            let mut state = cleanup_state.lock().await;
            let now = std::time::Instant::now();
            let timeout = std::time::Duration::from_secs(300); // 5 minutes
            
            state.auth_challenges.retain(|_, (created, _)| now.duration_since(*created) < timeout);
            state.channel_k1s.retain(|_, created| now.duration_since(*created) < timeout);
            state.withdraw_k1s.retain(|_, created| now.duration_since(*created) < timeout);
        }
    });

    let app = Router::new()
        // LNURL-auth endpoints
        .route("/lnurl-auth", get(lnurl_auth_challenge))
        .route("/lnurl-auth/verify", get(lnurl_auth_verify))
        // Channel request endpoints
        .route("/request-channel", get(channel_request))
        .route("/open-channel", get(open_channel))
        // Withdraw endpoints
        .route("/request-withdraw", get(withdraw_request))
        .route("/withdraw", get(withdraw))
        // Node auth endpoints (CLN signmessage/checkmessage)
        .route("/auth-challenge", get(node_auth_challenge))
        .route("/auth-response", get(node_auth_response))
        // Status endpoint
        .route("/status", get(status))
        .with_state(shared_state);

    println!("LNURL Server starting on 0.0.0.0:3000");
    println!("Endpoints:");
    println!("  GET /lnurl-auth?action=login     - Get LNURL-auth challenge");
    println!("  GET /lnurl-auth/verify           - Verify LNURL-auth signature");
    println!("  GET /request-channel             - Request channel info");
    println!("  GET /open-channel                - Open channel callback");
    println!("  GET /request-withdraw            - Request withdraw info");
    println!("  GET /withdraw                    - Withdraw callback");
    println!("  GET /auth-challenge              - Get node auth challenge (CLN signmessage)");
    println!("  GET /auth-response               - Verify node auth (CLN checkmessage)");
    println!("  GET /status                      - Server status");

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

// ============================================================================
// LNURL-AUTH ENDPOINTS (LUD-04)
// ============================================================================

#[derive(Debug, Deserialize)]
struct AuthChallengeParams {
    #[serde(default = "default_action")]
    action: String,
}

fn default_action() -> String {
    "login".to_string()
}

#[derive(Debug, Serialize)]
struct LnurlAuthResponse {
    tag: &'static str,
    k1: String,
    callback: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<String>,
}

// GET /lnurl-auth?action=login
// Returns the LNURL-auth challenge that the wallet should sign
async fn lnurl_auth_challenge(
    State(state): State<SharedState>,
    Query(params): Query<AuthChallengeParams>,
) -> (StatusCode, Json<LnurlAuthResponse>) {
    let action = AuthAction::from_str(&params.action).unwrap_or(AuthAction::Login);
    let k1 = generate_k1();
    
    {
        let mut state = state.lock().await;
        state.auth_challenges.insert(k1.clone(), (std::time::Instant::now(), action.clone()));
    }

    let response = LnurlAuthResponse {
        tag: "login",
        k1: k1.clone(),
        callback: format!("http://{}:{}/lnurl-auth/verify", SERVER_HOST, SERVER_PORT),
        action: Some(action.as_str().to_string()),
    };

    println!("Generated auth challenge: k1={}, action={:?}", k1, action);
    
    (StatusCode::OK, Json(response))
}

#[derive(Debug, Deserialize)]
struct AuthVerifyParams {
    k1: String,
    sig: String,
    key: String,
}

#[derive(Debug, Serialize)]
struct AuthVerifyResponse {
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

// GET /lnurl-auth/verify?k1=...&sig=...&key=...
// Verifies the signature from the wallet
async fn lnurl_auth_verify(
    State(state): State<SharedState>,
    Query(params): Query<AuthVerifyParams>,
) -> (StatusCode, Json<AuthVerifyResponse>) {
    println!("Auth verify request: k1={}, key={}", params.k1, params.key);
    
    // Check if k1 exists and hasn't been used
    let action = {
        let state_guard = state.lock().await;
        match state_guard.auth_challenges.get(&params.k1) {
            Some((_, action)) => action.clone(),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(AuthVerifyResponse {
                        status: "ERROR".to_string(),
                        reason: Some("Invalid or expired k1".to_string()),
                    }),
                );
            }
        }
    };

    // Parse the public key (33 bytes compressed, hex encoded)
    let pubkey_bytes = match hex::decode(&params.key) {
        Ok(b) if b.len() == 33 => b,
        Ok(b) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AuthVerifyResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Invalid public key length: expected 33 bytes, got {}", b.len())),
                }),
            );
        }
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AuthVerifyResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Invalid public key hex: {}", e)),
                }),
            );
        }
    };

    // Parse the DER-encoded signature
    let sig_bytes = match hex::decode(&params.sig) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AuthVerifyResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Invalid signature hex: {}", e)),
                }),
            );
        }
    };

    // Parse k1 as the message to verify
    let k1_bytes = match hex::decode(&params.k1) {
        Ok(b) if b.len() == 32 => b,
        Ok(b) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AuthVerifyResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Invalid k1 length: expected 32 bytes, got {}", b.len())),
                }),
            );
        }
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AuthVerifyResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Invalid k1 hex: {}", e)),
                }),
            );
        }
    };

    // Verify the signature
    let secp = Secp256k1::verification_only();
    
    let pubkey = match PublicKey::from_slice(&pubkey_bytes) {
        Ok(pk) => pk,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AuthVerifyResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Invalid public key: {}", e)),
                }),
            );
        }
    };

    let signature = match Signature::from_der(&sig_bytes) {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AuthVerifyResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Invalid DER signature: {}", e)),
                }),
            );
        }
    };

    // Create message from k1 (raw bytes, not hashed again)
    let message = match Message::from_digest_slice(&k1_bytes) {
        Ok(m) => m,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AuthVerifyResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Invalid message: {}", e)),
                }),
            );
        }
    };

    // Verify signature
    if secp.verify_ecdsa(&message, &signature, &pubkey).is_err() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(AuthVerifyResponse {
                status: "ERROR".to_string(),
                reason: Some("Signature verification failed".to_string()),
            }),
        );
    }

    // Signature verified! Remove k1 and store session
    {
        let mut state_guard = state.lock().await;
        state_guard.auth_challenges.remove(&params.k1);
        state_guard.authenticated_users.insert(
            params.key.clone(),
            UserSession {
                linking_key: params.key.clone(),
                authenticated_at: std::time::Instant::now(),
            },
        );
    }

    println!("Auth successful for key: {}, action: {:?}", params.key, action);

    (
        StatusCode::OK,
        Json(AuthVerifyResponse {
            status: "OK".to_string(),
            reason: None,
        }),
    )
}


// ============================================================================
// NODE AUTH ENDPOINTS (CLN signmessage/checkmessage)
// ============================================================================

#[derive(Debug, Serialize)]
struct NodeAuthChallengeResponse {
    k1: String,
}

// GET /auth-challenge
// Returns a random k1 for the client to sign with lightning-cli signmessage
async fn node_auth_challenge(
    State(state): State<SharedState>,
) -> (StatusCode, Json<NodeAuthChallengeResponse>) {
    let k1 = generate_k1();

    {
        let mut state = state.lock().await;
        state.auth_challenges.insert(k1.clone(), (std::time::Instant::now(), AuthAction::Login));
    }

    println!("Generated node auth challenge: k1={}", k1);

    (StatusCode::OK, Json(NodeAuthChallengeResponse { k1 }))
}

#[derive(Debug, Deserialize)]
struct NodeAuthResponseParams {
    k1: String,
    signature: String,
    pubkey: String,
}

// GET /auth-response?k1=...&signature=...&pubkey=...
// Verifies the zbase32 signature using CLN checkmessage
async fn node_auth_response(
    State(state): State<SharedState>,
    Query(params): Query<NodeAuthResponseParams>,
) -> (StatusCode, Json<AuthVerifyResponse>) {
    println!("Node auth response: k1={}, pubkey={}", params.k1, params.pubkey);

    // Check if k1 exists
    {
        let state_guard = state.lock().await;
        if !state_guard.auth_challenges.contains_key(&params.k1) {
            return (
                StatusCode::BAD_REQUEST,
                Json(AuthVerifyResponse {
                    status: "ERROR".to_string(),
                    reason: Some("Invalid or expired k1".to_string()),
                }),
            );
        }
    }

    // Parse pubkey
    let pubkey: cln_rpc::primitives::PublicKey = match params.pubkey.parse() {
        Ok(pk) => pk,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AuthVerifyResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Invalid pubkey: {}", e)),
                }),
            );
        }
    };

    // Use CLN checkmessage to verify the zbase signature
    let request = cln_rpc::model::requests::CheckmessageRequest {
        message: params.k1.clone(),
        zbase: params.signature.clone(),
        pubkey: Some(pubkey),
    };

    let mut state_guard = state.lock().await;
    match state_guard.cln_client.call(cln_rpc::Request::CheckMessage(request)).await {
        Ok(cln_rpc::Response::CheckMessage(response)) => {
            if response.verified {
                state_guard.auth_challenges.remove(&params.k1);
                state_guard.authenticated_users.insert(
                    params.pubkey.clone(),
                    UserSession {
                        linking_key: params.pubkey.clone(),
                        authenticated_at: std::time::Instant::now(),
                    },
                );
                println!("Node auth successful for pubkey: {}", params.pubkey);
                (
                    StatusCode::OK,
                    Json(AuthVerifyResponse {
                        status: "OK".to_string(),
                        reason: None,
                    }),
                )
            } else {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(AuthVerifyResponse {
                        status: "ERROR".to_string(),
                        reason: Some("Signature verification failed".to_string()),
                    }),
                )
            }
        }
        Ok(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(AuthVerifyResponse {
                status: "ERROR".to_string(),
                reason: Some("Unexpected response type".to_string()),
            }),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(AuthVerifyResponse {
                status: "ERROR".to_string(),
                reason: Some(format!("checkmessage failed: {}", e)),
            }),
        ),
    }
}

// CHANNEL REQUEST ENDPOINTS __________________

#[derive(Debug, Clone, Serialize)]
struct ChannelRequestResponse {
    uri: String,
    callback: String,
    k1: String,
    tag: &'static str,
}

async fn channel_request(
    State(state): State<SharedState>,
) -> (StatusCode, Json<ChannelRequestResponse>) {
    let k1 = generate_k1();
    
    {
        let mut state = state.lock().await;
        state.channel_k1s.insert(k1.clone(), std::time::Instant::now());
    }

    let response = ChannelRequestResponse {
        uri: format!("{}@{}", PUB_KEY, NODE_ADDRESS),
        callback: format!("http://{}:{}/open-channel", SERVER_HOST, SERVER_PORT),
        k1,
        tag: "channelRequest",
    };

    (StatusCode::OK, Json(response))
}

#[derive(Debug, Deserialize)]
struct OpenChannelParams {
    remoteid: String,
    k1: String,
    #[serde(default)]
    private: Option<bool>,
}

#[derive(Serialize)]
struct ChannelOpenResponse {
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mindepth: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<Sha256>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outnum: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
}

async fn open_channel(
    State(state): State<SharedState>,
    Query(params): Query<OpenChannelParams>,
) -> (StatusCode, Json<ChannelOpenResponse>) {
    // Verify k1
    {
        let mut state_guard = state.lock().await;
        if state_guard.channel_k1s.remove(&params.k1).is_none() {
            return (
                StatusCode::BAD_REQUEST,
                Json(ChannelOpenResponse {
                    status: "ERROR".to_string(),
                    reason: Some("Invalid or expired k1".to_string()),
                    mindepth: None,
                    channel_id: None,
                    outnum: None,
                    tx: None,
                    txid: None,
                }),
            );
        }
    }

    let node_id = match params.remoteid.parse() {
        Ok(id) => id,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ChannelOpenResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Invalid node id: {}", e)),
                    mindepth: None,
                    channel_id: None,
                    outnum: None,
                    tx: None,
                    txid: None,
                }),
            );
        }
    };

    let amount = AmountOrAll::Amount(Amount::from_sat(100_000));
    
    let request = FundchannelRequest {
        id: node_id,
        amount,
        feerate: None,
        announce: params.private.map(|p| !p),
        minconf: None,
        mindepth: None,
        utxos: None,
        push_msat: None,
        close_to: None,
        request_amt: None,
        compact_lease: None,
        reserve: None,
        channel_type: None,
    };

    let mut state_guard = state.lock().await;
    match state_guard.cln_client.call(cln_rpc::Request::FundChannel(request)).await {
        Ok(cln_rpc::Response::FundChannel(response)) => {
            (
                StatusCode::OK,
                Json(ChannelOpenResponse {
                    status: "OK".to_string(),
                    reason: None,
                    mindepth: response.mindepth,
                    channel_id: Some(response.channel_id),
                    outnum: Some(response.outnum),
                    tx: Some(response.tx),
                    txid: Some(response.txid),
                }),
            )
        }
        Ok(_) => {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ChannelOpenResponse {
                    status: "ERROR".to_string(),
                    reason: Some("Unexpected response type".to_string()),
                    mindepth: None,
                    channel_id: None,
                    outnum: None,
                    tx: None,
                    txid: None,
                }),
            )
        }
        Err(e) => {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ChannelOpenResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Failed to open channel: {}", e)),
                    mindepth: None,
                    channel_id: None,
                    outnum: None,
                    tx: None,
                    txid: None,
                }),
            )
        }
    }
}

// WITHDRAW ENDPOINTS ___________________________

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct WithdrawRequestResponse {
    callback: String,
    k1: String,
    tag: &'static str,
    default_description: String,
    min_withdrawable: u64,
    max_withdrawable: u64,
}

async fn withdraw_request(
    State(state): State<SharedState>,
) -> (StatusCode, Json<WithdrawRequestResponse>) {
    let k1 = generate_k1();
    
    {
        let mut state = state.lock().await;
        state.withdraw_k1s.insert(k1.clone(), std::time::Instant::now());
    }

    let response = WithdrawRequestResponse {
        callback: format!("http://{}:{}/withdraw", SERVER_HOST, SERVER_PORT),
        k1,
        tag: "withdrawRequest",
        default_description: "LNURL withdrawal".to_string(),
        min_withdrawable: 1000,      // 1 sat in millisats
        max_withdrawable: 100000000, // 100k sats in millisats
    };

    (StatusCode::OK, Json(response))
}

#[derive(Debug, Deserialize)]
struct WithdrawParams {
    k1: String,
    pr: String,
}

#[derive(Serialize)]
struct WithdrawResponse {
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

async fn withdraw(
    State(state): State<SharedState>,
    Query(params): Query<WithdrawParams>,
) -> (StatusCode, Json<WithdrawResponse>) {
    // Verify k1
    {
        let mut state_guard = state.lock().await;
        if state_guard.withdraw_k1s.remove(&params.k1).is_none() {
            return (
                StatusCode::BAD_REQUEST,
                Json(WithdrawResponse {
                    status: "ERROR".to_string(),
                    reason: Some("Invalid or expired k1".to_string()),
                }),
            );
        }
    }

    let request = cln_rpc::model::requests::PayRequest {
        bolt11: params.pr.clone(),
        amount_msat: None,
        label: None,
        riskfactor: None,
        maxfeepercent: None,
        retry_for: None,
        maxdelay: None,
        exemptfee: None,
        localinvreqid: None,
        exclude: None,
        maxfee: None,
        description: Some("LNURL withdraw".to_string()),
        partial_msat: None,
    };

    let mut state_guard = state.lock().await;
    match state_guard.cln_client.call(cln_rpc::Request::Pay(request)).await {
        Ok(cln_rpc::Response::Pay(_response)) => {
            (
                StatusCode::OK,
                Json(WithdrawResponse {
                    status: "OK".to_string(),
                    reason: None,
                }),
            )
        }
        Ok(_) => {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(WithdrawResponse {
                    status: "ERROR".to_string(),
                    reason: Some("Unexpected response type".to_string()),
                }),
            )
        }
        Err(e) => {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(WithdrawResponse {
                    status: "ERROR".to_string(),
                    reason: Some(format!("Payment failed: {}", e)),
                }),
            )
        }
    }
}

// STATUS ENDPOINT _______________________

#[derive(Serialize)]
struct StatusResponse {
    status: String,
    authenticated_users: usize,
    pending_auth_challenges: usize,
    pending_channel_requests: usize,
    pending_withdraw_requests: usize,
}

async fn status(
    State(state): State<SharedState>,
) -> (StatusCode, Json<StatusResponse>) {
    let state_guard = state.lock().await;
    
    (
        StatusCode::OK,
        Json(StatusResponse {
            status: "OK".to_string(),
            authenticated_users: state_guard.authenticated_users.len(),
            pending_auth_challenges: state_guard.auth_challenges.len(),
            pending_channel_requests: state_guard.channel_k1s.len(),
            pending_withdraw_requests: state_guard.withdraw_k1s.len(),
        }),
    )
}

// CONFIG ______
const PUB_KEY: &str = "0350c98a0cb9832292be4e744c4f4737f508eddf9071136f077d1fc072b7f5e318";
const NODE_ADDRESS: &str = "192.168.27.66:49735";
const SERVER_HOST: &str = "192.168.27.66";
const SERVER_PORT: u16 = 3000;