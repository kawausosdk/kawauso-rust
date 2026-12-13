//! Core async HTTP client definition and lazy cached node attestation.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use reqwest::{Client, redirect::Policy};
use tokio::sync::Mutex;

use crate::integrity::{NodeIntegrityVerdict, VerifyNodeOptions, verify_node_with_client};
use crate::pow::ClientError;
use crate::url_guard::validate_base_url;

/// Default TTL (`1800s` / 30 minutes) before a cached node attestation verdict is refreshed.
pub const DEFAULT_ATTESTATION_CACHE_TTL: Duration = Duration::from_secs(1800);

/// Async client for the Kawauso privacy payment and routing API.
#[must_use]
#[derive(Debug, Clone)]
pub struct KawausoClient {
    pub(crate) base_url: String,
    pub(crate) http: Client,
    pub(crate) session_token: Option<String>,
    pub(crate) auto_verify: bool,
    pub(crate) auto_verify_explicit: Option<bool>,
    pub(crate) require_attestation: bool,
    pub(crate) verify_opts: VerifyNodeOptions,
    pub(crate) attestation_cache_ttl: Duration,
    pub(crate) verified: Arc<RwLock<Option<(NodeIntegrityVerdict, Instant)>>>,
    pub(crate) verify_flight: Arc<Mutex<()>>,
    pub(crate) default_payout_addresses: HashMap<String, String>,
}

impl KawausoClient {
    /// Construct a new Kawauso API client (unpinned by default; auto-verifies once pinned or required).
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidUrl`] or [`ClientError::Http`] if configuration fails.
    pub fn new(base_url: impl Into<String>) -> Result<Self, ClientError> {
        let raw_base = base_url.into();
        let clean_base = validate_base_url(&raw_base)?
            .as_str()
            .trim_end_matches('/')
            .to_owned();
        let http = Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(Policy::none())
            .build()?;
        Ok(Self {
            base_url: clean_base,
            http,
            session_token: None,
            auto_verify: false,
            auto_verify_explicit: None,
            require_attestation: false,
            verify_opts: VerifyNodeOptions::new(Vec::new()),
            attestation_cache_ttl: DEFAULT_ATTESTATION_CACHE_TTL,
            verified: Arc::new(RwLock::new(None)),
            verify_flight: Arc::new(Mutex::new(())),
            default_payout_addresses: HashMap::new(),
        })
    }

    /// Lazily verify `GET /v1/node/attestation` and cache the result for `attestation_cache_ttl`.
    ///
    /// # Errors
    /// Returns [`ClientError::AttestationFailed`] if the node fails integrity verification.
    pub async fn ensure_node_verified(&self) -> Result<Option<NodeIntegrityVerdict>, ClientError> {
        if !self.auto_verify {
            return Ok(None);
        }
        if let Some(cached) = self.cached_verdict() {
            return Ok(Some(cached));
        }
        let _flight = self.verify_flight.lock().await;
        if let Some(cached) = self.cached_verdict() {
            return Ok(Some(cached));
        }
        let res = verify_node_with_client(&self.http, &self.base_url, &self.verify_opts).await;
        if !res.ok {
            return Err(ClientError::AttestationFailed {
                base_url: res.base_url,
                reasons: res.reasons.join("; "),
            });
        }
        if let Ok(mut guard) = self.verified.write() {
            *guard = Some((res.clone(), Instant::now() + self.attestation_cache_ttl));
        }
        Ok(Some(res))
    }
}
