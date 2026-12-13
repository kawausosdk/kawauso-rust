//! Tests for Rust SDK plug-and-play ergonomics: `from_env`, `verify_webhook_request`,
//! `wait_for_payment`, and `create_checkout_link`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use ml_dsa::{
    MlDsa65, Seed, SigningKey as MlSigningKey,
    signature::{Keypair, Signer as MlSigner},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use kawauso_sdk::{
    CheckoutTheme, ClientError, CreateCheckoutLinkRequest, CreatePaymentRequest, DEFAULT_API_URL,
    KAWAUSO_NETWORK_REALM, KawausoClient, MAX_WEBHOOK_BODY_BYTES, PaymentWebhookEvent,
    WaitForPaymentOptions, WebhookError, attestation_signing_digest_for_realm,
    create_checkout_link, decode_checkout_fragment, format_signature_header, sign_webhook,
    verify_webhook_request_at,
};

fn build_attested_body(nonce_hex: &str, approved_sha: &str) -> String {
    let ed_signing = EdSigningKey::from_bytes(&[0x33_u8; 32]);
    let ed_verifying = ed_signing.verifying_key().to_bytes();
    let ml_signing = MlSigningKey::<MlDsa65>::from_seed(&Seed::from([0x44_u8; 32]));
    let ml_verifying = ml_signing.verifying_key().encode();
    let nonce_bytes = hex::decode(nonce_hex).unwrap_or_default();
    let bin_bytes: [u8; 32] = hex::decode(approved_sha)
        .unwrap_or_default()
        .try_into()
        .unwrap_or([0_u8; 32]);
    let digest = attestation_signing_digest_for_realm(
        KAWAUSO_NETWORK_REALM,
        &nonce_bytes,
        "0.1.0",
        &bin_bytes,
        true,
        true,
        true,
        None,
    )
    .unwrap_or([0_u8; 32]);
    let ed_sig = ed_signing.sign(&digest).to_bytes();
    let ml_sig = ml_signing
        .try_sign(&digest)
        .map(|s| s.encode().to_vec())
        .unwrap_or_default();
    let mut hybrid_sig = Vec::with_capacity(ed_sig.len() + ml_sig.len());
    hybrid_sig.extend_from_slice(&ed_sig);
    hybrid_sig.extend_from_slice(&ml_sig);
    serde_json::json!({
        "network_realm": KAWAUSO_NETWORK_REALM,
        "release_version": "0.1.0",
        "binary_sha256": approved_sha,
        "landlock_active": true,
        "seccomp_active": true,
        "ram_only": true,
        "nonce": nonce_hex,
        "pubkey_ed25519": hex::encode(ed_verifying),
        "pubkey_mldsa65": hex::encode(ml_verifying.as_slice()),
        "signature_hybrid": hex::encode(hybrid_sig),
    })
    .to_string()
}

async fn spawn_ergonomics_mock(
    approved_sha: String,
    statuses: Vec<&'static str>,
) -> Result<(String, Arc<AtomicUsize>, Arc<tokio::sync::Mutex<String>>), Box<dyn std::error::Error>>
{
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let attest_hits = Arc::new(AtomicUsize::new(0));
    let status_idx = Arc::new(AtomicUsize::new(0));
    let last_dest = Arc::new(tokio::sync::Mutex::new(String::new()));

    let a_hits = Arc::clone(&attest_hits);
    let s_idx = Arc::clone(&status_idx);
    let dest_ref = Arc::clone(&last_dest);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 8192];
            let Ok(n) = sock.read(&mut buf).await else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("/");
            let body_part = req.split_once("\r\n\r\n").map_or("", |(_, b)| b);
            let body = if let Some(q) = path.strip_prefix("/v1/node/attestation?nonce=") {
                a_hits.fetch_add(1, Ordering::SeqCst);
                build_attested_body(q, &approved_sha)
            } else if path == "/v1/quotes" {
                serde_json::json!({
                    "request_id": "req_rust_env_1",
                    "pair_class": "xmr",
                    "best": {
                        "provider": "trocador",
                        "route_id": "rt_rust_1",
                        "pair_class": "xmr",
                        "amount_out": "0.5",
                        "min_amount_out": "0.49",
                        "estimated_duration_secs": 120,
                        "affiliate_fee_bps": 100,
                        "positive_slippage_split_bps": 5000,
                        "requires_tor": true
                    },
                    "candidates": [],
                    "expires_at_unix": 1_900_000_300_u64
                })
                .to_string()
            } else if path == "/v1/swap/build" {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(body_part)
                    && let Some(d) = v.get("destination_address").and_then(|s| s.as_str())
                {
                    *dest_ref.lock().await = d.to_owned();
                }
                serde_json::json!({
                    "swap_id": "swp_rust_env_1",
                    "deposit_address": "bc1qrustenvdeposit",
                    "deposit_chain": "bitcoin",
                    "deposit_asset": "BTC",
                    "expected_amount_in": "0.001",
                    "min_amount_out": "0.49",
                    "expires_at_unix": 1_900_000_900_u64
                })
                .to_string()
            } else if path.starts_with("/v1/status/") {
                let idx = s_idx.fetch_add(1, Ordering::SeqCst);
                let st = statuses[idx.min(statuses.len() - 1)];
                serde_json::json!({
                    "tx_or_request_id": "swp_rust_env_1",
                    "status": st,
                    "settlement_rail": "native_xmr",
                    "mode": "stream",
                    "confirmations": u32::from(st == "completed") * 10,
                    "required_confirmations": 10,
                    "amount_in": "0.001",
                    "updated_at_unix": 1_900_001_000_u64
                })
                .to_string()
            } else {
                "{}".to_owned()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    Ok((format!("http://{addr}"), attest_hits, last_dest))
}

#[tokio::test]
async fn from_env_auto_verifies_resolves_payouts_and_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let approved = "ab".repeat(32);
    let (base_url, attest_hits, last_dest) =
        spawn_ergonomics_mock(approved.clone(), vec!["completed"]).await?;

    let env = HashMap::from([
        ("KAWAUSO_API_URL", base_url),
        (
            "KAWAUSO_APPROVED_BINARY_HASHES",
            format!(" {approved} , {} ", "cd".repeat(32)),
        ),
        ("KAWAUSO_PAYOUT_XMR", "8RustEnvXmrSubaddress".to_owned()),
        ("KAWAUSO_PAYOUT_ZEC", "u1RustEnvZec".to_owned()),
        (
            "KAWAUSO_PAYOUT_USDC",
            "0x55649E01B5Df198D18D95b5cc5051630cfD45564".to_owned(),
        ),
    ]);
    let client = KawausoClient::from_env_with(|k| env.get(k).cloned())?;
    assert_eq!(
        client.default_payout_address("XMR"),
        Some("8RustEnvXmrSubaddress")
    );
    assert_eq!(
        client.default_payout_address("zcash:ZEC"),
        Some("u1RustEnvZec")
    );

    // Empty to_address falls back to KAWAUSO_PAYOUT_XMR and triggers fail-closed attestation
    let payment = client
        .create_payment(&CreatePaymentRequest::new("BTC", "XMR", "0.001", ""))
        .await?;
    assert_eq!(payment.swap_id, "swp_rust_env_1");
    assert_eq!(attest_hits.load(Ordering::SeqCst), 1);
    assert_eq!(*last_dest.lock().await, "8RustEnvXmrSubaddress");

    // Default URL without KAWAUSO_API_URL succeeds and uses https://api.kawauso.cash
    let default_client = KawausoClient::from_env_with(|_| None)?;
    let link = default_client.create_checkout_link(CreateCheckoutLinkRequest::new(
        "8FallbackDest",
        "1.0",
        "XMR",
    ))?;
    assert!(link.url.starts_with(&format!("{DEFAULT_API_URL}/pay#")));

    // Fail closed on invalid URL, invalid Tor proxy, and malformed binary hash
    let bad_url = KawausoClient::from_env_with(|k| {
        (k == "KAWAUSO_API_URL").then(|| "http://insecure.example".to_owned())
    });
    assert!(matches!(bad_url, Err(ClientError::InvalidUrl(_))));

    let bad_tor = KawausoClient::from_env_with(|k| {
        (k == "TOR_SOCKS5_PROXY").then(|| "socks5://127.0.0.1:9050".to_owned())
    });
    assert!(matches!(bad_tor, Err(ClientError::InvalidTorProxy(_))));

    let bad_hash = KawausoClient::from_env_with(|k| {
        (k == "KAWAUSO_APPROVED_BINARY_HASHES").then(|| "not-64-hex".to_owned())
    });
    assert!(matches!(bad_hash, Err(ClientError::InvalidConfig(_))));

    // Valid fallback KAWAUSO_TOR_PROXY with socks5h:// succeeds
    let tor_ok = KawausoClient::from_env_with(|k| {
        (k == "KAWAUSO_TOR_PROXY").then(|| "socks5h://127.0.0.1:9050".to_owned())
    });
    assert!(tor_ok.is_ok());
    Ok(())
}

#[test]
fn verify_webhook_request_checks_size_cap_headers_hmac_replay_and_json()
-> Result<(), Box<dyn std::error::Error>> {
    let secret = "whsec_rust_ergonomics";
    let now = 1_750_000_000_u64;
    let expected = PaymentWebhookEvent {
        event_id: "evt_rust_1".to_owned(),
        event_type: "payment_spendable".to_owned(),
        swap_id: "swp_rust_1".to_owned(),
        settlement_rail: "native_xmr".to_owned(),
        asset: "XMR".to_owned(),
        amount: "2.5".to_owned(),
        confirmations: 10,
        tx_hash: "0xbeef".to_owned(),
        occurred_at_unix: now,
    };
    let raw = serde_json::to_vec(&expected)?;
    let sig_hex = sign_webhook(secret.as_bytes(), now, &raw)?;
    let hdr_sig = format_signature_header(now, &sig_hex);
    let headers = vec![
        ("x-privacypay-timestamp", now.to_string()),
        ("X-PRIVACYPAY-SIGNATURE", hdr_sig.clone()),
    ];

    let parsed = verify_webhook_request_at(&raw, &headers, secret, 300, now + 15)?;
    assert_eq!(parsed, expected);

    // Oversize (> 2 MiB) rejected before HMAC or JSON parse
    let oversized = vec![b'x'; MAX_WEBHOOK_BODY_BYTES + 1];
    assert_eq!(
        verify_webhook_request_at(&oversized, &headers, secret, 300, now),
        Err(WebhookError::PayloadTooLarge(MAX_WEBHOOK_BODY_BYTES))
    );

    // Tampered signature rejected
    let tampered = vec![
        ("X-PrivacyPay-Timestamp", now.to_string()),
        (
            "X-PrivacyPay-Signature",
            format_signature_header(now, &"00".repeat(32)),
        ),
    ];
    assert_eq!(
        verify_webhook_request_at(&raw, &tampered, secret, 300, now),
        Err(WebhookError::SignatureMismatch)
    );

    // Stale replay (> 300s) rejected
    assert_eq!(
        verify_webhook_request_at(&raw, &headers, secret, 300, now + 301),
        Err(WebhookError::TimestampOutOfRange)
    );

    // Malformed JSON with valid HMAC rejected
    let bad_json = b"{not_json";
    let bad_sig = format_signature_header(now, &sign_webhook(secret.as_bytes(), now, bad_json)?);
    let bad_hdrs = vec![
        ("x-privacypay-timestamp", now.to_string()),
        ("x-privacypay-signature", bad_sig),
    ];
    assert!(matches!(
        verify_webhook_request_at(bad_json, &bad_hdrs, secret, 300, now),
        Err(WebhookError::InvalidPayload(_))
    ));
    Ok(())
}

#[tokio::test]
async fn wait_for_payment_reports_updates_and_surfaces_timeout()
-> Result<(), Box<dyn std::error::Error>> {
    let (base_url, _, _) =
        spawn_ergonomics_mock("ab".repeat(32), vec!["pending", "confirming", "completed"]).await?;
    let client = KawausoClient::new(&base_url)?;
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen_cb = Arc::clone(&seen);

    let final_st = client
        .wait_for_payment(
            "swp_rust_env_1",
            WaitForPaymentOptions::default()
                .with_poll_interval(Duration::from_millis(5))
                .with_timeout(Duration::from_secs(2))
                .with_on_update(move |st| {
                    if let Ok(mut guard) = seen_cb.lock() {
                        guard.push(st.status.clone());
                    }
                }),
        )
        .await?;
    assert_eq!(final_st.status, "completed");
    assert_eq!(
        seen.lock().map(|g| g.clone()).unwrap_or_default(),
        vec!["pending", "confirming", "completed"]
    );

    let (slow_url, _, _) = spawn_ergonomics_mock("ab".repeat(32), vec!["pending"]).await?;
    let slow_client = KawausoClient::new(&slow_url)?;
    let timed_out = slow_client
        .wait_for_payment(
            "swp_slow",
            WaitForPaymentOptions::default()
                .with_poll_interval(Duration::from_millis(10))
                .with_timeout(Duration::from_millis(25)),
        )
        .await;
    assert!(matches!(timed_out, Err(ClientError::PollTimeout(_))));
    Ok(())
}

#[test]
fn create_checkout_link_maps_coins_expiry_and_roundtrips_fragment()
-> Result<(), Box<dyn std::error::Error>> {
    let now = 1_750_000_000_u64;
    let xmr = create_checkout_link(
        &CreateCheckoutLinkRequest::new("8FreshXmrSubaddress", "1.25", "XMR")
            .with_base_url("https://pay.kawauso.cash/")
            .with_mode("deep_pool")
            .with_expires_in_secs(900)
            .with_now_unix(now),
    )?;
    assert!(xmr.url.starts_with("https://pay.kawauso.cash/pay#"));
    assert_eq!(xmr.fragment.settlement_rail, "native_xmr");
    assert_eq!(xmr.fragment.asset, "XMR");
    assert_eq!(xmr.fragment.mode, "deep_pool");
    assert_eq!(xmr.fragment.expires_at_unix, now + 900);
    assert_eq!(decode_checkout_fragment(&xmr.url)?, xmr.fragment);

    let zec = create_checkout_link(
        &CreateCheckoutLinkRequest::new("u1UnifiedZec", "10", "zec").with_now_unix(now),
    )?;
    assert!(zec.url.starts_with("/pay#"));
    assert_eq!(zec.fragment.settlement_rail, "universal_private");
    assert_eq!(zec.fragment.asset, "ZEC");
    assert_eq!(zec.fragment.expires_at_unix, now + 1800);

    let usdc = create_checkout_link(
        &CreateCheckoutLinkRequest::new(
            "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
            "99.50",
            "USDC",
        )
        .with_merchant_pubkey_hybrid("pk_hybrid")
        .with_merchant_sig_hybrid("sig_hybrid")
        .with_now_unix(now),
    )?;
    assert_eq!(usdc.fragment.settlement_rail, "private_usdc");
    assert_eq!(usdc.fragment.merchant_pubkey_hybrid, "pk_hybrid");
    assert_eq!(usdc.fragment.merchant_sig_hybrid, "sig_hybrid");

    let themed = create_checkout_link(
        &CreateCheckoutLinkRequest::new("8RustThemedXmr", "42.00", "XMR")
            .with_base_url("https://kawauso.app")
            .with_now_unix(now)
            .with_theme(
                CheckoutTheme::default()
                    .with_title("Acme VPN Pro")
                    .with_brand("Acme Privacy")
                    .with_accent("#38a5ff")
                    .with_bg_mode("solid")
                    .with_bg_color("#0f172a")
                    .with_bg_url("https://cdn.acme.example/bg.webp")
                    .with_border_color("#2b5680")
                    .with_avatar_url("https://cdn.acme.example/logo.png")
                    .with_success_title("License Activated")
                    .with_success_subtitle("Your key is ready."),
            ),
    )?;
    let decoded = decode_checkout_fragment(&themed.url)?;
    assert_eq!(decoded, themed.fragment);
    let raw_json = serde_json::to_value(&decoded)?;
    assert_eq!(raw_json.get("t").and_then(|v| v.as_str()), Some("Acme VPN Pro"));
    assert_eq!(raw_json.get("bn").and_then(|v| v.as_str()), Some("Acme Privacy"));
    assert_eq!(raw_json.get("ac").and_then(|v| v.as_str()), Some("#38a5ff"));
    assert_eq!(raw_json.get("bgMode").and_then(|v| v.as_str()), Some("solid"));
    assert_eq!(raw_json.get("bgColor").and_then(|v| v.as_str()), Some("#0f172a"));
    assert_eq!(raw_json.get("bg").and_then(|v| v.as_str()), Some("https://cdn.acme.example/bg.webp"));
    assert_eq!(raw_json.get("borderColor").and_then(|v| v.as_str()), Some("#2b5680"));
    assert_eq!(raw_json.get("av").and_then(|v| v.as_str()), Some("https://cdn.acme.example/logo.png"));
    assert_eq!(raw_json.get("okTitle").and_then(|v| v.as_str()), Some("License Activated"));
    assert_eq!(raw_json.get("okSub").and_then(|v| v.as_str()), Some("Your key is ready."));

    let bad_mode = create_checkout_link(
        &CreateCheckoutLinkRequest::new("8RustThemedXmr", "1", "XMR")
            .with_theme(CheckoutTheme::default().with_bg_mode("invalid")),
    );
    assert!(matches!(bad_mode, Err(ClientError::InvalidPayment(_))));
    Ok(())
}

async fn spawn_deep_pool_mock(
    disclosure_summary: &'static str,
) -> Result<
    (
        String,
        Arc<AtomicUsize>,
        Arc<tokio::sync::Mutex<serde_json::Value>>,
        Arc<tokio::sync::Mutex<serde_json::Value>>,
    ),
    Box<dyn std::error::Error>,
> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let build_hits = Arc::new(AtomicUsize::new(0));
    let last_quote = Arc::new(tokio::sync::Mutex::new(serde_json::Value::Null));
    let last_build = Arc::new(tokio::sync::Mutex::new(serde_json::Value::Null));
    let b_hits = Arc::clone(&build_hits);
    let q_ref = Arc::clone(&last_quote);
    let b_ref = Arc::clone(&last_build);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0_u8; 8192];
            let Ok(n) = sock.read(&mut buf).await else {
                continue;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("/");
            let body_part = req.split_once("\r\n\r\n").map_or("", |(_, b)| b);
            let body = if path == "/v1/quotes" {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(body_part) {
                    *q_ref.lock().await = v;
                }
                serde_json::json!({
                    "request_id": "req_rust_dp_1",
                    "pair_class": "same_chain_evm",
                    "best": {
                        "provider": "0xbow_v2",
                        "route_id": "rt_rust_dp_1",
                        "pair_class": "same_chain_evm",
                        "amount_out": "98.0",
                        "min_amount_out": "97.5",
                        "estimated_duration_secs": 7200,
                        "affiliate_fee_bps": 200,
                        "positive_slippage_split_bps": 5000,
                        "requires_tor": true,
                        "custody_class": "permissionless",
                        "refund_guarantee": "pool_ragequit"
                    },
                    "candidates": [],
                    "deep_pool_disclosure": {
                        "settlement_window": "1-4 hours",
                        "requires_acknowledgment": true,
                        "freeze_protection": "Permissionless pool ragequit returns funds to origin.",
                        "summary": disclosure_summary
                    },
                    "expires_at_unix": 1_900_000_300_u64
                })
                .to_string()
            } else if path == "/v1/swap/build" {
                b_hits.fetch_add(1, Ordering::SeqCst);
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(body_part) {
                    *b_ref.lock().await = v;
                }
                serde_json::json!({
                    "swap_id": "swp_rust_dp_1",
                    "deposit_address": "0xPoolDepositRust",
                    "deposit_chain": "ethereum",
                    "deposit_asset": "USDC",
                    "expected_amount_in": "100",
                    "min_amount_out": "97.5",
                    "expires_at_unix": 1_900_000_900_u64
                })
                .to_string()
            } else {
                "{}".to_owned()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    Ok((format!("http://{addr}"), build_hits, last_quote, last_build))
}

#[tokio::test]
async fn deep_pool_disclosure_ack_and_freeze_proof_fields() -> Result<(), Box<dyn std::error::Error>>
{
    let disclosure_summary =
        "Deep Pool settles in 1-4 hours with full self-custodial ragequit protection.";
    let (base_url, build_hits, last_quote, last_build) =
        spawn_deep_pool_mock(disclosure_summary).await?;
    let client = KawausoClient::new(base_url)?;

    let rejected = client
        .create_payment(
            &CreatePaymentRequest::new(
                "USDC",
                "USDC",
                "100",
                "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
            )
            .with_mode("deep_pool"),
        )
        .await;
    match rejected {
        Err(ClientError::DeepPoolAcknowledgmentRequired {
            request_id,
            disclosure,
        }) => {
            assert_eq!(request_id, "req_rust_dp_1");
            assert_eq!(disclosure.settlement_window, "1-4 hours");
            assert_eq!(disclosure.summary, disclosure_summary);
        }
        other => {
            return Err(format!("expected DeepPoolAcknowledgmentRequired, got {other:?}").into());
        }
    }
    assert_eq!(build_hits.load(Ordering::SeqCst), 0);
    assert!(
        last_quote
            .lock()
            .await
            .get("allow_custodial_exchanges")
            .is_none()
    );

    let payment = client
        .create_payment(
            &CreatePaymentRequest::new(
                "USDC",
                "USDC",
                "100",
                "0x55649E01B5Df198D18D95b5cc5051630cfD45564",
            )
            .with_mode("deep_pool")
            .with_allow_custodial_exchanges(true)
            .with_acknowledge_deep_pool(true),
        )
        .await?;
    assert_eq!(build_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        last_quote.lock().await.get("allow_custodial_exchanges"),
        Some(&serde_json::Value::Bool(true))
    );
    assert_eq!(
        last_build.lock().await.get("acknowledge_deep_pool"),
        Some(&serde_json::Value::Bool(true))
    );
    assert_eq!(payment.swap_id, "swp_rust_dp_1");
    assert_eq!(
        payment
            .raw
            .quote
            .deep_pool_disclosure
            .as_ref()
            .map(|d| d.summary.as_str()),
        Some(disclosure_summary)
    );
    assert_eq!(
        payment
            .raw
            .quote
            .best
            .as_ref()
            .and_then(|b| b.custody_class.as_deref()),
        Some("permissionless")
    );
    assert_eq!(
        payment
            .raw
            .quote
            .best
            .as_ref()
            .and_then(|b| b.refund_guarantee.as_deref()),
        Some("pool_ragequit")
    );
    Ok(())
}

#[tokio::test]
async fn wait_for_payment_and_poll_resolve_on_refunded_and_pool_rejected()
-> Result<(), Box<dyn std::error::Error>> {
    for (terminal_status, recovery_action, recovery_note) in [
        (
            "refunded",
            "protocol_auto_refund",
            "Returned automatically to refund address.",
        ),
        (
            "pool_rejected",
            "pool_ragequit",
            "Invoke permissionless ragequit to reclaim deposit to origin.",
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0_u8; 4096];
                let Ok(_) = sock.read(&mut buf).await else {
                    continue;
                };
                hits_clone.fetch_add(1, Ordering::SeqCst);
                let body = serde_json::json!({
                    "tx_or_request_id": format!("swp_{terminal_status}"),
                    "status": terminal_status,
                    "settlement_rail": "private_usdc",
                    "mode": "deep_pool",
                    "confirmations": 1,
                    "required_confirmations": 1,
                    "amount_in": "100",
                    "recovery_action": recovery_action,
                    "recovery_note": recovery_note,
                    "updated_at_unix": 1_900_001_000_u64
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let client = KawausoClient::new(format!("http://{addr}"))?;
        let waited = client
            .wait_for_payment(
                &format!("swp_{terminal_status}"),
                WaitForPaymentOptions::default()
                    .with_poll_interval(Duration::from_millis(5))
                    .with_timeout(Duration::from_secs(2)),
            )
            .await?;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(waited.status, terminal_status);
        assert_eq!(waited.recovery_action.as_deref(), Some(recovery_action));
        assert_eq!(waited.recovery_note.as_deref(), Some(recovery_note));

        let polled = client
            .poll_until_confirmed(
                &format!("swp_{terminal_status}"),
                Duration::from_millis(5),
                Duration::from_secs(2),
            )
            .await?;
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(polled.status, terminal_status);
        assert_eq!(polled.recovery_action.as_deref(), Some(recovery_action));
    }
    Ok(())
}
