//! Concise `/pay#<b64u>` blind checkout link generator and fragment decoder.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::checkout_b64u::{decode_base64url, encode_base64url};
use crate::checkout_theme::apply_checkout_theme;
use crate::checkout_types::{
    CheckoutFragmentPayload, CheckoutLink, CreateCheckoutLinkRequest,
    DEFAULT_CHECKOUT_EXPIRES_IN_SECS,
};
use crate::client::KawausoClient;
use crate::payment_helpers::is_positive_decimal;
use crate::pow::ClientError;
use crate::url_guard::validate_base_url;

/// Generate a blind `/pay#<b64u>` checkout URL in one call.
///
/// Auto-maps `receive_coin` (`XMR`, `ZEC`, `USDC`) to (`settlement_rail`, `asset`) and sets
/// `expires_at_unix = now + expires_in_secs` (default `1800`).
///
/// # Errors
/// Returns [`ClientError`] on invalid base URL, destination, amount, coin, mode, or expiry.
pub fn create_checkout_link(req: &CreateCheckoutLinkRequest) -> Result<CheckoutLink, ClientError> {
    let destination = req.destination.trim();
    if destination.is_empty() {
        return Err(ClientError::InvalidPayment(
            "destination must not be empty".to_owned(),
        ));
    }
    let amount = req.amount.trim();
    if !is_positive_decimal(amount) {
        return Err(ClientError::InvalidPayment(
            "amount must be a positive finite decimal".to_owned(),
        ));
    }
    let asset = req.receive_coin.trim().to_ascii_uppercase();
    let settlement_rail = match asset.as_str() {
        "XMR" => "native_xmr",
        "ZEC" => "universal_private",
        "USDC" => "private_usdc",
        _ => {
            return Err(ClientError::InvalidPayment(format!(
                "unsupported checkout receive_coin: {} (expected XMR, ZEC, or USDC)",
                req.receive_coin
            )));
        }
    };
    let mode = req
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("stream");
    if mode != "stream" && mode != "deep_pool" {
        return Err(ClientError::InvalidPayment(format!(
            "unsupported mode: {mode}"
        )));
    }
    let expires_in = req
        .expires_in_secs
        .unwrap_or(DEFAULT_CHECKOUT_EXPIRES_IN_SECS);
    if expires_in == 0 {
        return Err(ClientError::InvalidPayment(
            "expires_in_secs must be positive".to_owned(),
        ));
    }
    let now = req.now_unix.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    });
    let mut fragment = CheckoutFragmentPayload {
        destination: destination.to_owned(),
        amount: amount.to_owned(),
        settlement_rail: settlement_rail.to_owned(),
        asset,
        encrypted_order_ref: req.encrypted_order_ref.clone().unwrap_or_default(),
        merchant_pubkey_hybrid: req.merchant_pubkey_hybrid.clone().unwrap_or_default(),
        merchant_sig_hybrid: req.merchant_sig_hybrid.clone().unwrap_or_default(),
        mode: mode.to_owned(),
        expires_at_unix: now.saturating_add(expires_in),
        title: None,
        brand: None,
        accent: None,
        bg_mode: None,
        bg_color: None,
        bg_url: None,
        border_color: None,
        avatar_url: None,
        success_title: None,
        success_subtitle: None,
    };
    if let Some(theme) = req.theme.as_ref() {
        apply_checkout_theme(&mut fragment, theme)?;
    }
    let encoded = encode_base64url(&serde_json::to_vec(&fragment)?);
    let prefix = match req
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => format!(
            "{}/pay",
            validate_base_url(raw)?.as_str().trim_end_matches('/')
        ),
        None => "/pay".to_owned(),
    };
    Ok(CheckoutLink {
        url: format!("{prefix}#{encoded}"),
        fragment,
    })
}

/// Decode a `/pay#<b64u>` URL or raw base64url fragment back into [`CheckoutFragmentPayload`].
///
/// # Errors
/// Returns [`ClientError`] on invalid base64url or JSON payload.
pub fn decode_checkout_fragment(url_or_hash: &str) -> Result<CheckoutFragmentPayload, ClientError> {
    let raw = url_or_hash
        .rsplit_once('#')
        .map_or(url_or_hash, |(_, frag)| frag);
    let bytes = decode_base64url(raw)?;
    Ok(serde_json::from_slice(&bytes)?)
}

impl KawausoClient {
    /// Generate a checkout link using the client's base URL and default payout address when omitted.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid checkout parameters.
    pub fn create_checkout_link(
        &self,
        mut req: CreateCheckoutLinkRequest,
    ) -> Result<CheckoutLink, ClientError> {
        if req.base_url.as_deref().map_or("", str::trim).is_empty() {
            req.base_url = Some(self.base_url.clone());
        }
        if req.destination.trim().is_empty()
            && let Some(addr) = self.default_payout_address(&req.receive_coin)
        {
            req.destination = addr.to_owned();
        }
        create_checkout_link(&req)
    }
}
