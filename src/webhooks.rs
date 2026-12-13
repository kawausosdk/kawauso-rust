//! Constant-time `HMAC-SHA256(secret, "{timestamp}.{raw_body}")` webhook verification.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::Sha256;

pub use crate::webhook_types::WebhookError;

type HmacSha256 = Hmac<Sha256>;

/// Default replay-tolerance window for webhook timestamp verification (5 minutes).
pub const DEFAULT_WEBHOOK_MAX_AGE_SECS: u64 = 300;

/// Compute lowercase hex `HMAC-SHA256(secret, "{timestamp}.{raw_body}")`.
///
/// # Errors
/// Returns [`WebhookError::EmptySecret`] if `secret` is empty.
pub fn sign_webhook(
    secret: &[u8],
    timestamp: u64,
    raw_body: &[u8],
) -> Result<String, WebhookError> {
    if secret.is_empty() {
        return Err(WebhookError::EmptySecret);
    }
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| WebhookError::EmptySecret)?;
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Format an `X-PrivacyPay-Signature` header as `t=<ts>,v1=<hex>`.
pub fn format_signature_header(timestamp: u64, signature_hex: &str) -> String {
    format!(
        "t={timestamp},v1={}",
        signature_hex.trim().to_ascii_lowercase()
    )
}

/// Parse either `t=<ts>,v1=<hex>` or a bare hex digest into `(Option<u64>, String)`.
///
/// # Errors
/// Returns [`WebhookError::MalformedHeader`] if `t=` is non-numeric or the signature is empty.
pub fn parse_signature_header(header: &str) -> Result<(Option<u64>, String), WebhookError> {
    let trimmed = header.trim();
    if !trimmed.contains("v1=") {
        if trimmed.is_empty() {
            return Err(WebhookError::MalformedHeader);
        }
        return Ok((None, trimmed.to_ascii_lowercase()));
    }
    let mut parsed_ts: Option<u64> = None;
    let mut v1_sig: Option<String> = None;
    for part in trimmed.split(',') {
        let item = part.trim();
        if let Some(ts_str) = item.strip_prefix("t=") {
            parsed_ts = Some(
                ts_str
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| WebhookError::MalformedHeader)?,
            );
        } else if let Some(sig) = item.strip_prefix("v1=") {
            let clean = sig.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                v1_sig = Some(clean);
            }
        }
    }
    Ok((parsed_ts, v1_sig.ok_or(WebhookError::MalformedHeader)?))
}

/// Verify an `X-PrivacyPay-Signature` header in constant time with a 300-second replay window.
///
/// # Errors
/// Returns [`WebhookError`] on empty secret, stale timestamp, header mismatch, invalid hex, or bad MAC.
pub fn verify_webhook_signature(
    timestamp: u64,
    raw_body: &[u8],
    signature_header: &str,
    secret: &[u8],
) -> Result<(), WebhookError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    verify_webhook_signature_with_tolerance(
        timestamp,
        raw_body,
        signature_header,
        secret,
        Some(DEFAULT_WEBHOOK_MAX_AGE_SECS),
        now,
    )
}

/// Verify an `X-PrivacyPay-Signature` header in constant time with configurable replay tolerance.
///
/// Pass `max_age_secs = None` to disable timestamp freshness checks for historical test fixtures.
///
/// # Errors
/// Returns [`WebhookError`] on empty secret, timestamp outside window, mismatch, or bad MAC.
pub fn verify_webhook_signature_with_tolerance(
    timestamp: u64,
    raw_body: &[u8],
    signature_header: &str,
    secret: &[u8],
    max_age_secs: Option<u64>,
    now_unix: u64,
) -> Result<(), WebhookError> {
    if secret.is_empty() {
        return Err(WebhookError::EmptySecret);
    }
    let (header_ts, sig_hex) = parse_signature_header(signature_header)?;
    if let Some(ts) = header_ts
        && ts != timestamp
    {
        return Err(WebhookError::MalformedHeader);
    }
    if let Some(max_age) = max_age_secs
        && now_unix.abs_diff(timestamp) > max_age
    {
        return Err(WebhookError::TimestampOutOfRange);
    }
    let expected_bytes = hex::decode(&sig_hex).map_err(|_| WebhookError::InvalidHex)?;
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| WebhookError::EmptySecret)?;
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    mac.verify_slice(&expected_bytes)
        .map_err(|_| WebhookError::SignatureMismatch)
}
