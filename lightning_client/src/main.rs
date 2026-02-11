use clap::{Parser, Subcommand};
use serde::Deserialize;
use std::process::Command;
use secp256k1::{Secp256k1, SecretKey, PublicKey, Message};
use sha2::{Sha256, Digest};
use bitcoin::bip32::{Xpriv, DerivationPath};
use bitcoin::Network;

#[derive(Parser)]
#[command(name = "lnurl-client")]
#[command(about = "CLI tool to interact with LNURL services: channels, withdrawals, auth")]
struct Args {
    #[command(subcommand)]
    action: SubCommands,
}

#[derive(Subcommand)]
#[command(rename_all = "snake_case")]
enum SubCommands {
    // Open a channel via LNURL protocol
    ChannelRequest {
        server: String,
        #[arg(long, default_value = "lightning-cli")]
        cli_path: String,
        #[arg(long)]
        network: Option<String>,
    },

    // Withdraw funds from an LNURL endpoint
    WithdrawRequest {
        server: String,
        amount_msat: u64,
        #[arg(long, default_value = "LNURL withdrawal")]
        description: String,
        #[arg(long, default_value = "lightning-cli")]
        cli_path: String,
        #[arg(long)]
        network: Option<String>,
    },

    // Perform LNURL-auth login (LUD-04 spec)
    Auth {
        // Base URL of the LNURL service
        server: String,
        // BIP39 mnemonic used to derive the linking key
        #[arg(long, env = "LNURL_SEED")]
        seed: String,
        // Auth action: register, login, link, or auth
        #[arg(long, default_value = "login")]
        action: String,
    },

    // Fetch LNURL-auth challenge only (useful for debugging)
    AuthChallenge {
        server: String,
        #[arg(long, default_value = "login")]
        action: String,
    },

    // Sign and verify identity with teacher's server via CLN signmessage
    TeacherAuth {
        server: String,
        #[arg(long, default_value = "lightning-cli")]
        cli_path: String,
        #[arg(long)]
        network: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct ChannelRequestResponse {
    uri: String,
    callback: String,
    k1: String,
    tag: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WithdrawRequestResponse {
    callback: String,
    k1: String,
    tag: String,
    default_description: String,
    min_withdrawable: u64,
    max_withdrawable: u64,
}

#[derive(Debug, Deserialize)]
struct ChannelOpenResponse {
    status: String,
    reason: Option<String>,
    txid: Option<String>,
    channel_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WithdrawResponse {
    status: String,
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LnurlAuthResponse {
    tag: String,
    k1: String,
    callback: String,
    action: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthVerifyResponse {
    status: String,
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GetInfoResponse {
    id: String,
}

#[derive(Debug, Deserialize)]
struct TeacherAuthChallengeResponse {
    k1: String,
}

#[derive(Debug, Deserialize)]
struct SignMessageResponse {
    zbase: String,
}

#[derive(Debug, Deserialize)]
struct TeacherAuthResponseResult {
    status: String,
    #[serde(default)]
    reason: Option<String>,
}

fn make_cln_command(cli_path: &str, network: &Option<String>) -> Command {
    let mut process = Command::new(cli_path);
    if let Some(net_name) = network {
        process.arg(format!("--network={}", net_name));
    }
    process
}

fn fetch_node_pubkey(cli_path: &str, network: &Option<String>) -> Result<String, Box<dyn std::error::Error>> {
    let raw_output = make_cln_command(cli_path, network)
        .arg("getinfo")
        .output()?;

    if !raw_output.status.success() {
        let err_msg = String::from_utf8_lossy(&raw_output.stderr);
        return Err(format!("getinfo failed: {}", err_msg).into());
    }

    let node_info: GetInfoResponse = serde_json::from_slice(&raw_output.stdout)?;
    Ok(node_info.id)
}

fn establish_peer_connection(cli_path: &str, network: &Option<String>, node_uri: &str) -> Result<(), Box<dyn std::error::Error>> {
    println!("Establishing connection to {}...", node_uri);

    let raw_output = make_cln_command(cli_path, network)
        .arg("connect")
        .arg(node_uri)
        .output()?;

    if !raw_output.status.success() {
        let err_msg = String::from_utf8_lossy(&raw_output.stderr);
        if !err_msg.contains("already connected") {
            return Err(format!("connect failed: {}", err_msg).into());
        }
        println!("Peer already connected");
    } else {
        println!("Connection established");
    }
    Ok(())
}

fn generate_bolt11_invoice(
    cli_path: &str,
    network: &Option<String>,
    msat_amount: u64,
    desc: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let invoice_label = format!("lnurl-withdraw-{}", std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis());

    let raw_output = make_cln_command(cli_path, network)
        .arg("invoice")
        .arg(format!("{}msat", msat_amount))
        .arg(&invoice_label)
        .arg(desc)
        .output()?;

    if !raw_output.status.success() {
        let err_msg = String::from_utf8_lossy(&raw_output.stderr);
        return Err(format!("invoice creation failed: {}", err_msg).into());
    }

    #[derive(Deserialize)]
    struct InvoiceResult {
        bolt11: String,
    }

    let parsed: InvoiceResult = serde_json::from_slice(&raw_output.stdout)?;
    Ok(parsed.bolt11)
}

// Compute the LNURL-auth linkingKey pair from a BIP39 mnemonic.
// Path format: m/138'/<4 hardened indices derived from SHA256(domain)>
fn compute_linking_keypair(
    mnemonic_words: &str,
    host: &str,
) -> Result<(SecretKey, PublicKey), Box<dyn std::error::Error>> {
    use bip39::Mnemonic;

    // Convert mnemonic into raw seed bytes
    let mnemonic = Mnemonic::parse(mnemonic_words)
        .map_err(|e| format!("Invalid mnemonic: {}", e))?;

    let raw_seed = mnemonic.to_seed("");

    // Derive the BIP32 master extended private key
    let master_xpriv = Xpriv::new_master(Network::Bitcoin, &raw_seed)
        .map_err(|e| format!("Failed to create master key: {}", e))?;

    // SHA256 the host to produce derivation path material (per LUD-04)
    let mut hash_engine = Sha256::new();
    hash_engine.update(host.as_bytes());
    let host_digest = hash_engine.finalize();

    // Split the first 16 bytes into 4 hardened child indices
    let child_indices: Vec<u32> = (0..4)
        .map(|i| {
            let offset = i * 4;
            let chunk: [u8; 4] = host_digest[offset..offset + 4].try_into().unwrap();
            u32::from_be_bytes(chunk) & 0x7FFFFFFF
        })
        .collect();

    // Construct the full BIP32 path: m/138'/<i0>'/<i1>'/<i2>'/<i3>'
    let bip32_path_str = format!(
        "m/138'/{}'/{}'/{}'/{}'",
        child_indices[0], child_indices[1], child_indices[2], child_indices[3]
    );

    let bip32_path: DerivationPath = bip32_path_str.parse()
        .map_err(|e| format!("Failed to parse derivation path: {}", e))?;

    // Perform key derivation
    let secp = Secp256k1::new();
    let child_xpriv = master_xpriv.derive_priv(&secp, &bip32_path)
        .map_err(|e| format!("Failed to derive key: {}", e))?;

    let sk = SecretKey::from_slice(&child_xpriv.private_key.secret_bytes())
        .map_err(|e| format!("Failed to create secret key: {}", e))?;

    let pk = PublicKey::from_secret_key(&secp, &sk);

    println!("Computed linkingKey for host '{}' via path: {}", host, bip32_path_str);

    Ok((sk, pk))
}

// Pull the host (and non-standard port) out of a URL for key derivation
fn parse_host_from_url(raw_url: &str) -> Result<String, Box<dyn std::error::Error>> {
    let url_parsed = url::Url::parse(raw_url)
        .map_err(|e| format!("Failed to parse URL: {}", e))?;

    let hostname = url_parsed.host_str()
        .ok_or("URL has no host")?;

    // Append port when it's not the default for the scheme
    let maybe_port = url_parsed.port();
    if let Some(p) = maybe_port {
        if (url_parsed.scheme() == "http" && p != 80) || (url_parsed.scheme() == "https" && p != 443) {
            return Ok(format!("{}:{}", hostname, p));
        }
    }

    Ok(hostname.to_string())
}

async fn handle_channel_request(base_url: &str, cli_path: &str, network: &Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let http = reqwest::Client::new();
    let base_url = base_url.trim_end_matches('/');

    println!("Fetching channel info from {}...", base_url);
    let endpoint = format!("{}/request-channel", base_url);
    let chan_info: ChannelRequestResponse = http.get(&endpoint).send().await?.json().await?;

    println!("Channel request details:");
    println!("  URI: {}", chan_info.uri);
    println!("  Callback: {}", chan_info.callback);
    println!("  k1: {}", chan_info.k1);

    establish_peer_connection(cli_path, network, &chan_info.uri)?;

    let our_node_id = fetch_node_pubkey(cli_path, network)?;
    println!("Our node ID: {}", our_node_id);

    // Rewrite callback to use the original server base URL
    // because the returned callback might reference an internal address
    let parsed_callback = url::Url::parse(&chan_info.callback)?;
    let cb_path = parsed_callback.path();

    println!("Sending channel open request...");
    let open_endpoint = format!(
        "{}{}?remoteid={}&k1={}",
        base_url, cb_path,
        our_node_id,
        chan_info.k1
    );

    let open_result: ChannelOpenResponse = http.get(&open_endpoint).send().await?.json().await?;

    if open_result.status == "OK" {
        println!("Channel opened successfully!");
        if let Some(tx) = open_result.txid {
            println!("  Transaction ID: {}", tx);
        }
        if let Some(cid) = open_result.channel_id {
            println!("  Channel ID: {}", cid);
        }
    } else {
        println!("Channel open failed: {}", open_result.reason.unwrap_or_default());
    }

    Ok(())
}

async fn handle_withdraw_request(
    base_url: &str,
    msat_amount: u64,
    desc: &str,
    cli_path: &str,
    network: &Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let http = reqwest::Client::new();
    let base_url = base_url.trim_end_matches('/');

    println!("Fetching withdrawal parameters from {}...", base_url);
    let endpoint = format!("{}/request-withdraw", base_url);
    let withdraw_info: WithdrawRequestResponse = http.get(&endpoint).send().await?.json().await?;

    println!("Withdrawal parameters:");
    println!("  Min withdrawable: {} msat", withdraw_info.min_withdrawable);
    println!("  Max withdrawable: {} msat", withdraw_info.max_withdrawable);
    println!("  Default description: {}", withdraw_info.default_description);

    if msat_amount < withdraw_info.min_withdrawable || msat_amount > withdraw_info.max_withdrawable {
        return Err(format!(
            "Amount {} msat is outside allowed range [{}, {}]",
            msat_amount, withdraw_info.min_withdrawable, withdraw_info.max_withdrawable
        ).into());
    }

    println!("Generating invoice for {} msat...", msat_amount);
    let bolt11 = generate_bolt11_invoice(cli_path, network, msat_amount, desc)?;
    println!("Invoice generated: {}...", &bolt11[..50.min(bolt11.len())]);

    // Rewrite callback path against our base URL
    let parsed_callback = url::Url::parse(&withdraw_info.callback)?;
    let cb_path = parsed_callback.path();

    println!("Sending withdrawal claim...");
    let claim_url = format!(
        "{}{}?k1={}&pr={}",
        base_url, cb_path,
        withdraw_info.k1,
        bolt11
    );

    let claim_result: WithdrawResponse = http.get(&claim_url).send().await?.json().await?;

    if claim_result.status == "OK" {
        println!("Withdrawal successful! Payment received.");
    } else {
        println!("Withdrawal failed: {}", claim_result.reason.unwrap_or_default());
    }

    Ok(())
}

async fn fetch_auth_challenge(base_url: &str, action_type: &str) -> Result<(), Box<dyn std::error::Error>> {
    let http = reqwest::Client::new();

    println!("Fetching auth challenge from {}...", base_url);
    let endpoint = format!("{}/lnurl-auth?action={}", base_url.trim_end_matches('/'), action_type);
    let challenge: LnurlAuthResponse = http.get(&endpoint).send().await?.json().await?;

    println!("LNURL-auth challenge received:");
    println!("  Tag: {}", challenge.tag);
    println!("  k1: {}", challenge.k1);
    println!("  Callback: {}", challenge.callback);
    if let Some(act) = challenge.action {
        println!("  Action: {}", act);
    }

    Ok(())
}

async fn perform_auth(base_url: &str, mnemonic: &str, action_type: &str) -> Result<(), Box<dyn std::error::Error>> {
    let http = reqwest::Client::new();
    let secp = Secp256k1::new();

    // Phase 1: Retrieve the auth challenge from the server
    println!("Phase 1: Fetching auth challenge from {}...", base_url);
    let endpoint = format!("{}/lnurl-auth?action={}", base_url.trim_end_matches('/'), action_type);
    let challenge: LnurlAuthResponse = http.get(&endpoint).send().await?.json().await?;

    println!("Auth challenge received:");
    println!("  k1: {}", challenge.k1);
    println!("  Callback: {}", challenge.callback);
    if let Some(ref act) = challenge.action {
        println!("  Action: {}", act);
    }

    // Phase 2: Derive linking key pair from the callback's host
    let host = parse_host_from_url(&challenge.callback)?;
    println!("\nPhase 2: Computing linkingKey for host '{}'...", host);

    let (sk, pk) = compute_linking_keypair(mnemonic, &host)?;
    let pk_hex = hex::encode(pk.serialize());
    println!("  linkingKey (pubkey): {}", pk_hex);

    // Phase 3: Sign the k1 challenge with our derived key
    println!("\nPhase 3: Signing k1 challenge...");
    let k1_raw = hex::decode(&challenge.k1)?;
    if k1_raw.len() != 32 {
        return Err(format!("Invalid k1 length: expected 32 bytes, got {}", k1_raw.len()).into());
    }

    let msg = Message::from_digest_slice(&k1_raw)
        .map_err(|e| format!("Failed to create message: {}", e))?;

    let ecdsa_sig = secp.sign_ecdsa(&msg, &sk);
    let der_bytes = ecdsa_sig.serialize_der();
    let sig_hex = hex::encode(&der_bytes);
    println!("  Signature (DER): {}...", &sig_hex[..40.min(sig_hex.len())]);

    // Phase 4: Submit signature to the server for verification
    println!("\nPhase 4: Submitting signature to server...");

    // Build the verification URL with query params
    let mut verify_callback = url::Url::parse(&challenge.callback)?;
    verify_callback.query_pairs_mut()
        .append_pair("k1", &challenge.k1)
        .append_pair("sig", &sig_hex)
        .append_pair("key", &pk_hex);

    let verify_endpoint = verify_callback.to_string();
    println!("  Request URL: {}", verify_endpoint);

    let verification: AuthVerifyResponse = http.get(&verify_endpoint).send().await?.json().await?;

    if verification.status == "OK" {
        println!("\n✓ Authentication successful!");
        println!("  Logged in with linkingKey: {}", pk_hex);
    } else {
        println!("\n✗ Authentication failed: {}", verification.reason.unwrap_or_default());
    }

    Ok(())
}

fn sign_with_node_key(cli_path: &str, network: &Option<String>, msg: &str) -> Result<String, Box<dyn std::error::Error>> {
    let raw_output = make_cln_command(cli_path, network)
        .arg("signmessage")
        .arg(msg)
        .output()?;

    if !raw_output.status.success() {
        let err_msg = String::from_utf8_lossy(&raw_output.stderr);
        return Err(format!("signmessage failed: {}", err_msg).into());
    }

    let parsed: SignMessageResponse = serde_json::from_slice(&raw_output.stdout)?;
    Ok(parsed.zbase)
}

async fn handle_teacher_auth(base_url: &str, cli_path: &str, network: &Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let http = reqwest::Client::new();
    let base_url = base_url.trim_end_matches('/');

    // Phase 1: Fetch the k1 challenge from the teacher's server
    println!("Phase 1: Fetching auth challenge from {}...", base_url);
    let endpoint = format!("{}/auth-challenge", base_url);
    let challenge: TeacherAuthChallengeResponse = http.get(&endpoint).send().await?.json().await?;
    println!("  k1: {}", challenge.k1);

    // Phase 2: Retrieve our node's public key
    println!("\nPhase 2: Retrieving node pubkey...");
    let node_pubkey = fetch_node_pubkey(cli_path, network)?;
    println!("  pubkey: {}", node_pubkey);

    // Phase 3: Sign k1 using CLN signmessage
    println!("\nPhase 3: Signing k1 with node key (signmessage)...");
    let zbase_sig = sign_with_node_key(cli_path, network, &challenge.k1)?;
    println!("  zbase signature: {}", zbase_sig);

    // Phase 4: Submit signed response to the teacher's server
    println!("\nPhase 4: Submitting auth response...");
    let auth_endpoint = format!(
        "{}/auth-response?k1={}&signature={}&pubkey={}",
        base_url, challenge.k1, zbase_sig, node_pubkey
    );
    println!("  URL: {}", auth_endpoint);

    let auth_result: TeacherAuthResponseResult = http.get(&auth_endpoint).send().await?.json().await?;

    if auth_result.status == "OK" {
        println!("\nAuthentication successful!");
    } else {
        println!("\nAuthentication failed: {}", auth_result.reason.unwrap_or_default());
    }

    Ok(())
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let outcome = match args.action {
        SubCommands::ChannelRequest { server, cli_path, network } => {
            handle_channel_request(&server, &cli_path, &network).await
        }
        SubCommands::WithdrawRequest { server, amount_msat, description, cli_path, network } => {
            handle_withdraw_request(&server, amount_msat, &description, &cli_path, &network).await
        }
        SubCommands::Auth { server, seed, action } => {
            perform_auth(&server, &seed, &action).await
        }
        SubCommands::AuthChallenge { server, action } => {
            fetch_auth_challenge(&server, &action).await
        }
        SubCommands::TeacherAuth { server, cli_path, network } => {
            handle_teacher_auth(&server, &cli_path, &network).await
        }
    };

    if let Err(e) = outcome {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}