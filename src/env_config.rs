//! Zero-config environment constructor and default payout address helpers for [`KawausoClient`].

use std::collections::HashMap;

use crate::client::KawausoClient;
use crate::pow::ClientError;

/// Default Kawauso production API base URL used when `KAWAUSO_API_URL` is unset.
pub const DEFAULT_API_URL: &str = "https://api.kawauso.cash";

/// Parse comma-separated 64-character SHA-256 hex hashes from `KAWAUSO_APPROVED_BINARY_HASHES`.
///
/// # Errors
/// Returns [`ClientError::InvalidConfig`] if any entry is malformed or no valid hashes remain.
pub(crate) fn parse_approved_binary_hashes_env(raw: &str) -> Result<Vec<String>, ClientError> {
    let mut hashes = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let clean = lower.strip_prefix("0x").unwrap_or(&lower);
        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ClientError::InvalidConfig(format!(
                "invalid SHA-256 hash in KAWAUSO_APPROVED_BINARY_HASHES: {trimmed}"
            )));
        }
        hashes.push(clean.to_owned());
    }
    if hashes.is_empty() {
        return Err(ClientError::InvalidConfig(
            "KAWAUSO_APPROVED_BINARY_HASHES was set but contained no valid SHA-256 hashes"
                .to_owned(),
        ));
    }
    Ok(hashes)
}

fn non_empty_env<F: Fn(&str) -> Option<String>>(lookup: &F, key: &str) -> Option<String> {
    lookup(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

impl KawausoClient {
    /// Construct a client from standard Kawauso environment variables:
    /// - `KAWAUSO_API_URL` (default `https://api.kawauso.cash`, validated fail-closed)
    /// - `TOR_SOCKS5_PROXY` (fallback `KAWAUSO_TOR_PROXY`, validated `socks5h://`)
    /// - `KAWAUSO_APPROVED_BINARY_HASHES` (comma-separated 64-char SHA-256 hex hashes; auto-enables attestation)
    /// - `KAWAUSO_PAYOUT_XMR`, `KAWAUSO_PAYOUT_ZEC`, `KAWAUSO_PAYOUT_USDC` (optional default destinations)
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid URL, Tor proxy, or malformed binary hash list.
    pub fn from_env() -> Result<Self, ClientError> {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Construct a client using a custom environment lookup closure (useful for deterministic tests).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid URL, Tor proxy, or malformed binary hash list.
    pub fn from_env_with<F>(lookup: F) -> Result<Self, ClientError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let api_url =
            non_empty_env(&lookup, "KAWAUSO_API_URL").unwrap_or_else(|| DEFAULT_API_URL.to_owned());
        let mut client = Self::new(api_url)?;

        if let Some(proxy) = non_empty_env(&lookup, "TOR_SOCKS5_PROXY")
            .or_else(|| non_empty_env(&lookup, "KAWAUSO_TOR_PROXY"))
        {
            client = client.with_tor_socks5_proxy(proxy)?;
        }

        if let Some(raw_hashes) = non_empty_env(&lookup, "KAWAUSO_APPROVED_BINARY_HASHES") {
            let hashes = parse_approved_binary_hashes_env(&raw_hashes)?;
            client = client.with_approved_binary_hashes(hashes);
        }

        let mut payouts = HashMap::new();
        for (coin, env_key) in [
            ("XMR", "KAWAUSO_PAYOUT_XMR"),
            ("ZEC", "KAWAUSO_PAYOUT_ZEC"),
            ("USDC", "KAWAUSO_PAYOUT_USDC"),
        ] {
            if let Some(addr) = non_empty_env(&lookup, env_key) {
                payouts.insert(coin.to_owned(), addr);
            }
        }
        client.default_payout_addresses = payouts;
        Ok(client)
    }

    /// Register a default payout destination for `coin` (e.g. `"XMR"`, `"ZEC"`, `"USDC"`).
    pub fn with_default_payout_address(
        mut self,
        coin: impl AsRef<str>,
        address: impl Into<String>,
    ) -> Self {
        let key = coin.as_ref().trim().to_ascii_uppercase();
        let addr = address.into().trim().to_owned();
        if !key.is_empty() && !addr.is_empty() {
            self.default_payout_addresses.insert(key, addr);
        }
        self
    }

    /// Return the configured default payout address for `coin` (case-insensitive, supports `chain:ASSET`).
    pub fn default_payout_address(&self, coin: &str) -> Option<&str> {
        let trimmed = coin.trim();
        let asset = trimmed
            .split_once(':')
            .map_or(trimmed, |(_, a)| a)
            .trim()
            .to_ascii_uppercase();
        self.default_payout_addresses
            .get(&asset)
            .map(String::as_str)
    }
}
