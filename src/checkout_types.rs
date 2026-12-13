//! Blind `#fragment` checkout payload types and builder for [`crate::create_checkout_link`].

use serde::{Deserialize, Serialize};

use crate::checkout_theme::CheckoutTheme;

/// Default checkout invoice expiry window (30 minutes).
pub const DEFAULT_CHECKOUT_EXPIRES_IN_SECS: u64 = 1800;

/// Stateless invoice payload carried strictly inside `window.location.hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckoutFragmentPayload {
    pub destination: String,
    pub amount: String,
    pub settlement_rail: String,
    pub asset: String,
    pub encrypted_order_ref: String,
    pub merchant_pubkey_hybrid: String,
    pub merchant_sig_hybrid: String,
    pub mode: String,
    pub expires_at_unix: u64,
    #[serde(rename = "t", skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(rename = "bn", skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    #[serde(rename = "ac", skip_serializing_if = "Option::is_none")]
    pub accent: Option<String>,
    #[serde(rename = "bgMode", skip_serializing_if = "Option::is_none")]
    pub bg_mode: Option<String>,
    #[serde(rename = "bgColor", skip_serializing_if = "Option::is_none")]
    pub bg_color: Option<String>,
    #[serde(rename = "bg", skip_serializing_if = "Option::is_none")]
    pub bg_url: Option<String>,
    #[serde(rename = "borderColor", skip_serializing_if = "Option::is_none")]
    pub border_color: Option<String>,
    #[serde(rename = "av", skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    #[serde(rename = "okTitle", skip_serializing_if = "Option::is_none")]
    pub success_title: Option<String>,
    #[serde(rename = "okSub", skip_serializing_if = "Option::is_none")]
    pub success_subtitle: Option<String>,
}

/// Request options for [`crate::create_checkout_link`].
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CreateCheckoutLinkRequest {
    pub base_url: Option<String>,
    pub destination: String,
    pub amount: String,
    pub receive_coin: String,
    pub mode: Option<String>,
    pub expires_in_secs: Option<u64>,
    pub encrypted_order_ref: Option<String>,
    pub merchant_pubkey_hybrid: Option<String>,
    pub merchant_sig_hybrid: Option<String>,
    pub now_unix: Option<u64>,
    pub theme: Option<CheckoutTheme>,
}

impl CreateCheckoutLinkRequest {
    pub fn new(
        destination: impl Into<String>,
        amount: impl Into<String>,
        receive_coin: impl Into<String>,
    ) -> Self {
        Self {
            destination: destination.into(),
            amount: amount.into(),
            receive_coin: receive_coin.into(),
            ..Self::default()
        }
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    pub fn with_mode(mut self, mode: impl Into<String>) -> Self {
        self.mode = Some(mode.into());
        self
    }

    pub fn with_expires_in_secs(mut self, expires_in_secs: u64) -> Self {
        self.expires_in_secs = Some(expires_in_secs);
        self
    }

    pub fn with_encrypted_order_ref(mut self, encrypted_order_ref: impl Into<String>) -> Self {
        self.encrypted_order_ref = Some(encrypted_order_ref.into());
        self
    }

    pub fn with_merchant_pubkey_hybrid(mut self, pubkey: impl Into<String>) -> Self {
        self.merchant_pubkey_hybrid = Some(pubkey.into());
        self
    }

    pub fn with_merchant_sig_hybrid(mut self, sig: impl Into<String>) -> Self {
        self.merchant_sig_hybrid = Some(sig.into());
        self
    }

    pub fn with_now_unix(mut self, now_unix: u64) -> Self {
        self.now_unix = Some(now_unix);
        self
    }

    pub fn with_theme(mut self, theme: CheckoutTheme) -> Self {
        self.theme = Some(theme);
        self
    }
}

/// Result returned by [`crate::create_checkout_link`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckoutLink {
    pub url: String,
    pub fragment: CheckoutFragmentPayload,
}
