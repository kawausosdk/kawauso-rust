//! Integration tests for cached auto-attestation and `KawausoClient::create_payment`.

use std::error::Error;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;

use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use kawauso_sdk::{
    ClientError, CreatePaymentRequest, KAWAUSO_NETWORK_REALM, KawausoClient,
    attestation_signing_digest_for_realm,
};
use ml_dsa::{
    MlDsa65, Seed, SigningKey as MlSigningKey,
    signature::{Keypair, Signer as MlSigner},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct MockState {
    attestations: AtomicUsize,
    quotes: AtomicUsize,
    inject_tracking: AtomicBool,
    seen_tor_header: AtomicBool,
}

fn build_signed_attestation(nonce_hex: &str, sha_hex: &str) -> Result<String, Box<dyn Error>> {
    let ed_sk = EdSigningKey::from_bytes(&[0x42_u8; 32]);
    let ml_sk = MlSigningKey::<MlDsa65>::from_seed(&Seed::from([0x24_u8; 32]));
    let nonce_bytes = hex::decode(nonce_hex)?;
    let bin_arr: [u8; 32] = hex::decode(sha_hex)?
        .try_into()
        .map_err(|_| "bad sha len")?;
    let digest = attestation_signing_digest_for_realm(
        KAWAUSO_NETWORK_REALM,
        &nonce_bytes,
        "0.1.0",
        &bin_arr,
        true,
        true,
        true,
        None,
    )?;
    let ed_sig = ed_sk.sign(&digest).to_bytes();
    let ml_sig = ml_sk.try_sign(&digest).map_err(|_| "ml-dsa sign")?.encode();
    let mut hybrid = Vec::with_capacity(64 + ml_sig.len());
    hybrid.extend_from_slice(&ed_sig);
    hybrid.extend_from_slice(&ml_sig);
    let ml_verifying_key = ml_sk.verifying_key().encode();
    Ok(serde_json::json!({
        "network_realm": KAWAUSO_NETWORK_REALM, "release_version": "0.1.0",
        "binary_sha256": sha_hex, "landlock_active": true, "seccomp_active": true,
        "ram_only": true, "nonce": nonce_hex,
        "pubkey_ed25519": hex::encode(ed_sk.verifying_key().to_bytes()),
        "pubkey_mldsa65": hex::encode(ml_verifying_key), "signature_hybrid": hex::encode(hybrid)
    })
    .to_string())
}

async fn spawn_mock_server() -> Result<(String, Arc<MockState>), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let state = Arc::new(MockState {
        attestations: AtomicUsize::new(0),
        quotes: AtomicUsize::new(0),
        inject_tracking: AtomicBool::new(false),
        seen_tor_header: AtomicBool::new(false),
    });
    let srv_state = Arc::clone(&state);
    tokio::spawn(async move {
        let sha = "ab".repeat(32);
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0_u8; 4096];
            let Ok(n) = sock.read(&mut buf).await else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.to_ascii_lowercase().contains("x-kawauso-tor-proxy") {
                srv_state.seen_tor_header.store(true, Ordering::SeqCst);
            }
            let path = req
                .lines()
                .next()
                .unwrap_or_default()
                .split_whitespace()
                .nth(1)
                .unwrap_or_default();
            let (body, extra_hdr) =
                if let Some(q) = path.strip_prefix("/v1/node/attestation?nonce=") {
                    srv_state.attestations.fetch_add(1, Ordering::SeqCst);
                    let hdr = if srv_state.inject_tracking.load(Ordering::SeqCst) {
                        "Set-Cookie: track=1\r\n"
                    } else {
                        ""
                    };
                    let Ok(b) = build_signed_attestation(q, &sha) else {
                        continue;
                    };
                    (b, hdr)
                } else if path == "/v1/quotes" {
                    srv_state.quotes.fetch_add(1, Ordering::SeqCst);
                    (
                        serde_json::json!({
                            "request_id": "req_rs_1", "pair_class": "xmr",
                            "best": {
                                "provider": "trocador", "route_id": "rt_rs_1", "pair_class": "xmr",
                                "amount_out": "0.31", "min_amount_out": "0.30",
                                "estimated_duration_secs": 180, "affiliate_fee_bps": 150,
                                "positive_slippage_split_bps": 5000, "requires_tor": true
                            }, "candidates": [], "expires_at_unix": 1_900_000_300_u64
                        })
                        .to_string(),
                        "",
                    )
                } else if path == "/v1/swap/build" {
                    (
                        serde_json::json!({
                            "swap_id": "swp_rs_1", "deposit_address": "bc1qexampledeposit",
                            "deposit_chain": "bitcoin", "deposit_asset": "BTC",
                            "expected_amount_in": "0.00052", "min_amount_out": "0.30",
                            "expires_at_unix": 1_900_000_900_u64
                        })
                        .to_string(),
                        "",
                    )
                } else {
                    (
                        serde_json::json!({
                            "tx_or_request_id": path, "status": "completed",
                            "settlement_rail": "native_xmr", "mode": "stream",
                            "confirmations": 10, "required_confirmations": 10,
                            "amount_in": "0.00052", "updated_at_unix": 1_900_001_000_u64
                        })
                        .to_string(),
                        "",
                    )
                };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    Ok((format!("http://{addr}"), state))
}

#[tokio::test]
async fn create_payment_caches_attestation_with_ttl_and_enforces_units()
-> Result<(), Box<dyn Error>> {
    let (base_url, state) = spawn_mock_server().await?;
    let client = KawausoClient::new(&base_url)?
        .with_approved_binary_hashes(vec!["ab".repeat(32)])
        .with_attestation_cache_ttl(Duration::from_millis(50));
    assert_eq!(state.attestations.load(Ordering::SeqCst), 0);

    let payment = client
        .create_payment(&CreatePaymentRequest::new(
            "BTC",
            "XMR",
            "0.00052",
            "8YourXmrSubaddress",
        ))
        .await?;
    assert_eq!(payment.swap_id, "swp_rs_1");
    assert!(!state.seen_tor_header.load(Ordering::SeqCst));

    let status = client.get_status(&payment.swap_id).await?;
    assert_eq!(status.status, "completed");
    assert_eq!(state.attestations.load(Ordering::SeqCst), 1);
    assert!(client.node_verdict().is_some_and(|v| v.ok));

    // V2-L03: TTL expiration triggers re-attestation
    tokio::time::sleep(Duration::from_millis(65)).await;
    assert!(client.node_verdict().is_none());
    let escaped = client.get_status("../admin?foo=bar").await?;
    assert_eq!(escaped.tx_or_request_id, "/v1/status/..%2Fadmin%3Ffoo=bar");
    assert_eq!(state.attestations.load(Ordering::SeqCst), 2);

    // V2-C09: Default unpinned client does NOT crash; explicit with_require_attestation(true) fails closed
    let default_unpinned = KawausoClient::new(&base_url)?;
    let ok_unpinned = default_unpinned.get_status("swp_unpinned").await?;
    assert_eq!(ok_unpinned.status, "completed");

    let strict_unpinned = KawausoClient::new(&base_url)?.with_require_attestation(true);
    let prev_quotes = state.quotes.load(Ordering::SeqCst);
    let err = strict_unpinned
        .create_payment(&CreatePaymentRequest::new(
            "BTC", "XMR", "0.001", "8YourXmr",
        ))
        .await;
    assert!(matches!(err, Err(ClientError::AttestationFailed { .. })));
    assert_eq!(state.quotes.load(Ordering::SeqCst), prev_quotes);

    // V2-C10: amount_usd rejected for volatile coins (ETH/BTC/SOL), accepted for USD stablecoins
    let bad_usd = default_unpinned
        .create_payment(&CreatePaymentRequest::with_stablecoin_usd(
            "ETH", "XMR", 50.0, "8YourXmr",
        ))
        .await;
    assert!(matches!(bad_usd, Err(ClientError::InvalidPayment(_))));

    let good_usd = default_unpinned
        .create_payment(
            &CreatePaymentRequest::with_stablecoin_usd("base:USDC", "ZEC", 100.0, "u1zcash")
                .with_mode("deep_pool"),
        )
        .await?;
    assert_eq!(good_usd.pay_coin, "USDC");

    state.inject_tracking.store(true, Ordering::SeqCst);
    let tracked = KawausoClient::new(&base_url)?.with_approved_binary_hashes(vec!["ab".repeat(32)]);
    let err2 = tracked
        .create_payment(&CreatePaymentRequest::new(
            "BTC", "XMR", "0.001", "8YourXmr",
        ))
        .await;
    assert!(matches!(err2, Err(ClientError::AttestationFailed { .. })));

    let dev = KawausoClient::new(&base_url)?.with_auto_verify(false);
    let dev_pay = dev
        .create_payment(
            &CreatePaymentRequest::new("base:USDC", "ZEC", "100.0", "u1zcash")
                .with_mode("deep_pool"),
        )
        .await?;
    assert_eq!(dev_pay.pay_coin, "USDC");
    Ok(())
}
