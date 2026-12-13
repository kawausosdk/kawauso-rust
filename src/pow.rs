//! Client error type and SHA-256 Proof-of-Work challenge solver.

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::types::DeepPoolDisclosure;
use crate::webhooks::WebhookError;

/// Convenience alias for [`ClientError`].
pub type SdkError = ClientError;

/// Errors returned by [`crate::KawausoClient`].
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("HTTP transport error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Kawauso API {status}: {body}")]
    Api { status: u16, body: String },
    #[error("PoW challenge budget exhausted")]
    PowExhausted,
    #[error("timed out polling swap {0}")]
    PollTimeout(String),
    #[error("node attestation failed for {base_url}: {reasons}")]
    AttestationFailed { base_url: String, reasons: String },
    #[error("invalid payment request: {0}")]
    InvalidPayment(String),
    #[error("invalid SDK configuration: {0}")]
    InvalidConfig(String),
    #[error("no eligible swap routes returned")]
    NoRoutesAvailable,
    #[error("quote rejected: {0}")]
    QuoteRejected(String),
    #[error(
        "deep pool settlement acknowledgment required (set acknowledge_deep_pool = true to proceed): {}",
        disclosure.summary
    )]
    DeepPoolAcknowledgmentRequired {
        request_id: String,
        disclosure: Box<DeepPoolDisclosure>,
    },
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("invalid Tor SOCKS5h proxy: {0}")]
    InvalidTorProxy(String),
    #[error("HTTP response exceeded maximum size ({0} bytes)")]
    ResponseTooLarge(usize),
    #[error("JSON decode error: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Webhook(#[from] WebhookError),
}

/// Default Proof-of-Work leading zero bits when `X-Kawauso-Pow-Bits` is absent.
pub const DEFAULT_POW_BITS: u32 = 16;

/// Parse `X-Kawauso-Pow-Bits` header, clamped to `1..=24` (defaults to [`DEFAULT_POW_BITS`]).
#[must_use]
pub fn parse_pow_bits_header(raw: Option<&str>) -> u32 {
    raw.and_then(|s| s.trim().parse::<u32>().ok())
        .map_or(DEFAULT_POW_BITS, |v| v.clamp(1, 24))
}

/// Solve an `X-Kawauso-Pow-Challenge` with `difficulty_bits` leading zero bits in SHA-256.
///
/// # Errors
/// Returns [`ClientError::PowExhausted`] if no nonce is found within 5,000,000 iterations.
pub fn solve_pow_header(challenge: &str, difficulty_bits: u32) -> Result<String, ClientError> {
    let full = (difficulty_bits / 8) as usize;
    let rem = difficulty_bits % 8;
    let mask = if rem > 0 { 0xff_u8 << (8 - rem) } else { 0 };
    for nonce in 0_u32..5_000_000 {
        let candidate = format!("{challenge}:{nonce}");
        let digest = Sha256::digest(candidate.as_bytes());
        let zeros_ok = digest
            .get(..full)
            .is_some_and(|s| s.iter().all(|&b| b == 0));
        let rem_ok = rem == 0 || digest.get(full).is_some_and(|&b| (b & mask) == 0);
        if zeros_ok && rem_ok {
            return Ok(candidate);
        }
    }
    Err(ClientError::PowExhausted)
}
