//! Webhook event, sidecar relay wire types, and [`WebhookError`].

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned when signing or verifying Kawauso webhooks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WebhookError {
    #[error("webhook secret must not be empty")]
    EmptySecret,
    #[error("missing required webhook header: {0}")]
    MissingHeader(String),
    #[error("malformed webhook signature header")]
    MalformedHeader,
    #[error("invalid hex in signature")]
    InvalidHex,
    #[error("webhook timestamp outside allowed replay window")]
    TimestampOutOfRange,
    #[error("webhook HMAC signature mismatch")]
    SignatureMismatch,
    #[error("webhook payload exceeds maximum size ({0} bytes)")]
    PayloadTooLarge(usize),
    #[error("invalid webhook JSON payload: {0}")]
    InvalidPayload(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentWebhookEvent {
    pub event_id: String,
    pub event_type: String,
    pub swap_id: String,
    pub settlement_rail: String,
    pub asset: String,
    pub amount: String,
    pub confirmations: u32,
    pub tx_hash: String,
    pub occurred_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayWebhookRequest {
    pub target_url: String,
    pub event: PaymentWebhookEvent,
    pub hmac_timestamp_unix: u64,
    pub hmac_signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayWebhookResponse {
    pub relayed: bool,
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub buffered_in_ram: bool,
}
