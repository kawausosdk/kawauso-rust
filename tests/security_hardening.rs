//! Security hardening tests for Rust SDK (CRIT-05, CRIT-06, MED-02, MED-03).

use std::error::Error;

use kawauso_sdk::{
    ClientError, DEFAULT_POW_BITS, KawausoClient, WebhookError, format_signature_header,
    parse_pow_bits_header, sign_webhook, validate_base_url, validate_tor_socks5_proxy,
    verify_webhook_signature_with_tolerance,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn tor_proxy_and_url_scheme_validation() -> Result<(), Box<dyn Error>> {
    assert!(validate_base_url("https://api.kawauso.xyz").is_ok());
    assert!(validate_base_url("http://node123456.onion:8081").is_ok());
    assert!(validate_base_url("http://127.0.0.1:8080").is_ok());
    assert!(matches!(
        validate_base_url("http://clearnet.example.com"),
        Err(ClientError::InvalidUrl(_))
    ));
    assert!(matches!(
        validate_base_url("file:///etc/passwd"),
        Err(ClientError::InvalidUrl(_))
    ));

    assert!(validate_tor_socks5_proxy("socks5h://127.0.0.1:9050").is_ok());
    assert!(matches!(
        validate_tor_socks5_proxy("socks5://127.0.0.1:9050"),
        Err(ClientError::InvalidTorProxy(_))
    ));
    assert!(matches!(
        validate_tor_socks5_proxy("http://127.0.0.1:8080"),
        Err(ClientError::InvalidTorProxy(_))
    ));

    let client = KawausoClient::new("https://api.kawauso.xyz")?
        .with_tor_socks5_proxy("socks5h://127.0.0.1:9050")?;
    assert!(client.session_token().is_none());
    Ok(())
}

#[test]
fn webhook_hmac_enforces_replay_window_and_header_match() -> Result<(), WebhookError> {
    let secret = b"whsec_rust_sdk";
    let now = 1_700_000_500_u64;
    let body = br#"{"event_type":"payment_spendable"}"#;
    let sig = sign_webhook(secret, now, body)?;
    let header = format_signature_header(now, &sig);

    verify_webhook_signature_with_tolerance(now, body, &header, secret, Some(300), now)?;
    verify_webhook_signature_with_tolerance(now, body, &sig, secret, Some(300), now + 300)?;
    assert_eq!(
        verify_webhook_signature_with_tolerance(now, body, &header, secret, Some(300), now + 301),
        Err(WebhookError::TimestampOutOfRange)
    );
    verify_webhook_signature_with_tolerance(now, body, &header, secret, None, now + 99_999)?;
    assert_eq!(
        verify_webhook_signature_with_tolerance(now, b"tampered", &header, secret, Some(300), now),
        Err(WebhookError::SignatureMismatch)
    );
    assert_eq!(
        verify_webhook_signature_with_tolerance(now + 1, body, &header, secret, Some(300), now),
        Err(WebhookError::MalformedHeader)
    );
    Ok(())
}

#[test]
fn blake3_2048_vector_matches_cross_sdk_implementations() {
    let input: Vec<u8> = (0_usize..2048)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let digest = hex::encode(blake3::hash(&input).as_bytes());
    assert_eq!(
        digest,
        "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
    );
}

#[test]
fn pow_bits_header_defaults_to_16_and_clamps() {
    assert_eq!(DEFAULT_POW_BITS, 16);
    assert_eq!(parse_pow_bits_header(None), 16);
    assert_eq!(parse_pow_bits_header(Some("invalid")), 16);
    assert_eq!(parse_pow_bits_header(Some("0")), 1);
    assert_eq!(parse_pow_bits_header(Some("12")), 12);
    assert_eq!(parse_pow_bits_header(Some("99")), 24);
}

#[tokio::test]
async fn http_redirects_are_disabled() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0_u8; 1024];
            let _ = sock.read(&mut buf).await;
            let reply = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    let client = KawausoClient::new(format!("http://{addr}"))?;
    let err = client.get_status("swp_redir").await;
    assert!(matches!(err, Err(ClientError::Api { status: 302, .. })));
    Ok(())
}
