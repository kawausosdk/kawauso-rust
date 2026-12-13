//! High-level payment request and result types for [`crate::KawausoClient::create_payment`].

use serde::{Deserialize, Serialize};

use crate::types::{BuildSwapResponse, UnifiedQuoteResponse};

/// Input parameters for [`crate::KawausoClient::create_payment`].
#[must_use]
#[derive(Debug, Clone, PartialEq, Default)]
pub struct CreatePaymentRequest {
    pub pay_coin: String,
    pub receive_coin: String,
    /// Amount in source-asset units (e.g. `"0.05"` ETH, `"0.001"` BTC, `"100"` USDC).
    pub amount_in: Option<String>,
    /// Deprecated: only allowed when `pay_coin` is a USD stablecoin (`USDC`, `USDT`, `DAI`, `PYUSD`, `USDE`).
    pub amount_usd: Option<f64>,
    pub to_address: String,
    pub mode: Option<String>,
    pub pay_chain: Option<String>,
    pub receive_chain: Option<String>,
    pub refund_address: Option<String>,
    pub stealth_meta_address: Option<String>,
    pub slippage_bps: Option<u16>,
    pub privacy_pool: Option<String>,
    pub max_fee_bps: Option<u16>,
    pub allow_custodial_exchanges: bool,
    pub acknowledge_deep_pool: bool,
}

impl CreatePaymentRequest {
    /// Construct a minimal payment request using `amount_in` in source-asset units and default `"stream"` mode.
    pub fn new(
        pay_coin: impl Into<String>,
        receive_coin: impl Into<String>,
        amount_in: impl Into<String>,
        to_address: impl Into<String>,
    ) -> Self {
        Self {
            pay_coin: pay_coin.into(),
            receive_coin: receive_coin.into(),
            amount_in: Some(amount_in.into()),
            amount_usd: None,
            to_address: to_address.into(),
            ..Self::default()
        }
    }

    /// Construct a payment request using deprecated `amount_usd` (only permitted for USD stablecoins).
    pub fn with_stablecoin_usd(
        pay_coin: impl Into<String>,
        receive_coin: impl Into<String>,
        amount_usd: f64,
        to_address: impl Into<String>,
    ) -> Self {
        Self {
            pay_coin: pay_coin.into(),
            receive_coin: receive_coin.into(),
            amount_in: None,
            amount_usd: Some(amount_usd),
            to_address: to_address.into(),
            ..Self::default()
        }
    }

    pub fn with_mode(mut self, mode: impl Into<String>) -> Self {
        self.mode = Some(mode.into());
        self
    }

    pub fn with_pay_chain(mut self, chain: impl Into<String>) -> Self {
        self.pay_chain = Some(chain.into());
        self
    }

    pub fn with_receive_chain(mut self, chain: impl Into<String>) -> Self {
        self.receive_chain = Some(chain.into());
        self
    }

    pub fn with_refund_address(mut self, refund_address: impl Into<String>) -> Self {
        self.refund_address = Some(refund_address.into());
        self
    }

    pub fn with_stealth_meta_address(mut self, stealth_meta_address: impl Into<String>) -> Self {
        self.stealth_meta_address = Some(stealth_meta_address.into());
        self
    }

    pub fn with_slippage_bps(mut self, slippage_bps: u16) -> Self {
        self.slippage_bps = Some(slippage_bps);
        self
    }

    pub fn with_privacy_pool(mut self, privacy_pool: impl Into<String>) -> Self {
        self.privacy_pool = Some(privacy_pool.into());
        self
    }

    pub fn with_max_fee_bps(mut self, max_fee_bps: u16) -> Self {
        self.max_fee_bps = Some(max_fee_bps);
        self
    }

    pub fn with_allow_custodial_exchanges(mut self, allow: bool) -> Self {
        self.allow_custodial_exchanges = allow;
        self
    }

    pub fn with_acknowledge_deep_pool(mut self, acknowledge: bool) -> Self {
        self.acknowledge_deep_pool = acknowledge;
        self
    }
}

/// Raw quote and swap build payloads retained on [`CreatePaymentResult`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatePaymentRaw {
    pub quote: UnifiedQuoteResponse,
    pub swap: BuildSwapResponse,
}

/// Streamlined deposit instruction returned by [`crate::KawausoClient::create_payment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatePaymentResult {
    pub swap_id: String,
    pub deposit_address: String,
    pub pay_coin: String,
    pub expected_amount_in: String,
    pub min_amount_out: String,
    pub expires_at_unix: u64,
    pub raw: CreatePaymentRaw,
}
