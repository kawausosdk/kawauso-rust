//! One-call webhook request verification and typed [`PaymentWebhookEvent`] parsing.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::types::PaymentWebhookEvent;
use crate::url_guard::MAX_RESPONSE_BYTES;
use crate::webhooks::{WebhookError, verify_webhook_signature_with_tolerance};

/// Hard payload size ceiling enforced prior to HMAC check and JSON parsing (2 MiB).
pub const MAX_WEBHOOK_BODY_BYTES: usize = MAX_RESPONSE_BYTES;

fn extract_header_ci<K, V>(headers: &[(K, V)], target: &str) -> Result<String, WebhookError>
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    let mut found: Option<String> = None;
    for (k, v) in headers {
        if k.as_ref().eq_ignore_ascii_case(target) {
            if found.is_some() {
                return Err(WebhookError::MalformedHeader);
            }
            let val = v.as_ref().trim();
            if !val.is_empty() {
                found = Some(val.to_owned());
            }
        }
    }
    found.ok_or_else(|| WebhookError::MissingHeader(target.to_owned()))
}

fn validate_webhook_event(event: &PaymentWebhookEvent) -> Result<(), WebhookError> {
    if event.event_id.trim().is_empty() {
        return Err(WebhookError::InvalidPayload(
            "event_id must not be empty".to_owned(),
        ));
    }
    if !matches!(
        event.event_type.as_str(),
        "payment_detected" | "payment_confirmed" | "payment_spendable"
    ) {
        return Err(WebhookError::InvalidPayload(format!(
            "unsupported event_type: {}",
            event.event_type
        )));
    }
    if event.swap_id.trim().is_empty() {
        return Err(WebhookError::InvalidPayload(
            "swap_id must not be empty".to_owned(),
        ));
    }
    if !matches!(
        event.settlement_rail.as_str(),
        "native_xmr" | "private_usdc" | "universal_private"
    ) {
        return Err(WebhookError::InvalidPayload(format!(
            "unsupported settlement_rail: {}",
            event.settlement_rail
        )));
    }
    if event.asset.trim().is_empty() || event.amount.trim().is_empty() {
        return Err(WebhookError::InvalidPayload(
            "asset and amount must not be empty".to_owned(),
        ));
    }
    Ok(())
}

/// Verify headers, enforce the 2 MiB body cap, check HMAC-SHA256 + replay window, and parse JSON.
///
/// # Errors
/// Returns [`WebhookError`] on oversize payload, missing/malformed headers, bad MAC, replay, or invalid JSON.
pub fn verify_webhook_request<K, V>(
    raw_body: &[u8],
    headers: &[(K, V)],
    secret: &str,
    max_age_secs: u64,
) -> Result<PaymentWebhookEvent, WebhookError>
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    verify_webhook_request_at(raw_body, headers, secret, max_age_secs, now)
}

/// Deterministic variant of [`verify_webhook_request`] accepting an explicit `now_unix` timestamp.
///
/// # Errors
/// Returns [`WebhookError`] on oversize payload, missing/malformed headers, bad MAC, replay, or invalid JSON.
pub fn verify_webhook_request_at<K, V>(
    raw_body: &[u8],
    headers: &[(K, V)],
    secret: &str,
    max_age_secs: u64,
    now_unix: u64,
) -> Result<PaymentWebhookEvent, WebhookError>
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    if raw_body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(WebhookError::PayloadTooLarge(MAX_WEBHOOK_BODY_BYTES));
    }
    let ts_raw = extract_header_ci(headers, "X-PrivacyPay-Timestamp")?;
    let sig_raw = extract_header_ci(headers, "X-PrivacyPay-Signature")?;
    let timestamp = ts_raw
        .parse::<u64>()
        .ok()
        .filter(|&ts| ts > 0)
        .ok_or(WebhookError::MalformedHeader)?;
    let max_age = (max_age_secs > 0).then_some(max_age_secs);
    verify_webhook_signature_with_tolerance(
        timestamp,
        raw_body,
        &sig_raw,
        secret.as_bytes(),
        max_age,
        now_unix,
    )?;
    let event: PaymentWebhookEvent = serde_json::from_slice(raw_body)
        .map_err(|err| WebhookError::InvalidPayload(err.to_string()))?;
    validate_webhook_event(&event)?;
    Ok(event)
}
