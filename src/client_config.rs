//! Builder and configuration helpers for [`crate::KawausoClient`].

use std::time::{Duration, Instant};

use reqwest::{Client, Proxy, redirect::Policy};

use crate::client::KawausoClient;
use crate::integrity::{NodeIntegrityVerdict, TeeSignatureVerifier};
use crate::pow::ClientError;
use crate::url_guard::validate_tor_socks5_proxy;

impl KawausoClient {
    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = Some(token.into());
        self
    }

    /// Route all HTTP requests (including node attestation) over a validated `socks5h://` Tor proxy.
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidTorProxy`] or [`ClientError::Http`] if the proxy URL is invalid.
    pub fn with_tor_socks5_proxy(
        mut self,
        socks5h_proxy: impl Into<String>,
    ) -> Result<Self, ClientError> {
        let clean = validate_tor_socks5_proxy(&socks5h_proxy.into())?;
        let proxy = Proxy::all(&clean)?;
        self.http = Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(Policy::none())
            .no_proxy()
            .proxy(proxy)
            .build()?;
        self.verify_opts.tor_socks5_proxy = Some(clean);
        Ok(self)
    }

    pub fn with_auto_verify(mut self, enabled: bool) -> Self {
        self.auto_verify_explicit = Some(enabled);
        self.auto_verify = enabled || self.require_attestation;
        self
    }

    pub fn with_require_attestation(mut self, required: bool) -> Self {
        self.require_attestation = required;
        if required {
            self.auto_verify = true;
        }
        self
    }

    pub fn with_approved_binary_hashes(mut self, hashes: Vec<String>) -> Self {
        self.verify_opts.allow_unpinned_binary_hash = false;
        let non_empty = hashes.iter().any(|h| !h.trim().is_empty());
        self.verify_opts.approved_binary_hashes = hashes;
        if non_empty && self.auto_verify_explicit.is_none() {
            self.auto_verify = true;
        }
        self
    }

    pub fn with_allow_unpinned_binary_hash(mut self, allow: bool) -> Self {
        self.verify_opts.allow_unpinned_binary_hash = allow;
        self
    }

    pub fn with_expected_realm(mut self, realm: impl Into<String>) -> Self {
        self.verify_opts.expected_realm = realm.into();
        self
    }

    pub fn with_require_tee(mut self, require_tee: bool) -> Self {
        self.verify_opts.require_tee = require_tee;
        if require_tee && self.auto_verify_explicit.is_none() {
            self.auto_verify = true;
        }
        self
    }

    pub fn with_approved_tee_measurements(mut self, measurements: Vec<String>) -> Self {
        let non_empty = measurements.iter().any(|m| !m.trim().is_empty());
        self.verify_opts.approved_tee_measurements = measurements;
        if non_empty && self.auto_verify_explicit.is_none() {
            self.auto_verify = true;
        }
        self
    }

    pub fn with_tee_signature_verifier(mut self, verifier: TeeSignatureVerifier) -> Self {
        self.verify_opts.tee_signature_verifier = Some(verifier);
        self
    }

    pub fn with_allow_unverified_crypto(mut self, allow: bool) -> Self {
        self.verify_opts.allow_unverified_crypto = allow;
        self
    }

    pub fn with_attestation_cache_ttl(mut self, ttl: Duration) -> Self {
        if !ttl.is_zero() {
            self.attestation_cache_ttl = ttl;
        }
        self
    }

    pub fn session_token(&self) -> Option<&str> {
        self.session_token.as_deref()
    }

    pub(crate) fn cached_verdict(&self) -> Option<NodeIntegrityVerdict> {
        let guard = self.verified.read().ok()?;
        let (verdict, expires_at) = guard.as_ref()?;
        (Instant::now() < *expires_at).then(|| verdict.clone())
    }

    pub fn node_verdict(&self) -> Option<NodeIntegrityVerdict> {
        self.cached_verdict()
    }
}
