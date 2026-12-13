//! Wire types matching `crates/types` and `crates/api` endpoints.

use serde::{Deserialize, Serialize};

pub use crate::auth_types::{
    AuthChallengeRequest, AuthChallengeResponse, AuthVerifyRequest, AuthVerifyResponse,
};
pub use crate::webhook_types::{PaymentWebhookEvent, RelayWebhookRequest, RelayWebhookResponse};

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepPoolDisclosure {
    pub settlement_window: String,
    pub requires_acknowledgment: bool,
    pub freeze_protection: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteRequest {
    pub source_chain: String,
    pub source_asset: String,
    pub destination_chain: String,
    pub destination_asset: String,
    pub amount_in: String,
    pub settlement_rail: String,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slippage_bps: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_pool: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_custodial_exchanges: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteCandidate {
    pub provider: String,
    pub route_id: String,
    pub pair_class: String,
    pub amount_out: String,
    pub min_amount_out: String,
    pub estimated_duration_secs: u32,
    pub affiliate_fee_bps: u16,
    pub positive_slippage_split_bps: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_estimate_usd: Option<String>,
    pub requires_tor: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_pool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_tvl_usd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool_protocol_fee_bps: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overflow_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_guarantee: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedQuoteResponse {
    pub request_id: String,
    pub pair_class: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best: Option<QuoteCandidate>,
    pub candidates: Vec<QuoteCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_pool_disclosure: Option<DeepPoolDisclosure>,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSwapRequest {
    pub request_id: String,
    pub route_id: String,
    pub destination_address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refund_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stealth_meta_address: Option<String>,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_pool: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub acknowledge_deep_pool: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildSwapResponse {
    pub swap_id: String,
    pub deposit_address: String,
    pub deposit_chain: String,
    pub deposit_asset: String,
    pub expected_amount_in: String,
    pub min_amount_out: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_calldata: Option<String>,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapStatusResponse {
    pub tx_or_request_id: String,
    pub status: String,
    pub settlement_rail: String,
    pub mode: String,
    pub confirmations: u32,
    pub required_confirmations: u32,
    pub amount_in: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_out: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_note: Option<String>,
    pub updated_at_unix: u64,
}
