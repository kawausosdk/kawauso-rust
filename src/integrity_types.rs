//! Types and hex helpers for `/v1/node/attestation` verification.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::attestation_crypto::KAWAUSO_NETWORK_REALM;

const MIN_NONCE_BYTES: usize = 16;
const MAX_NONCE_BYTES: usize = 64;

/// Optional cryptographic verifier callback for hardware TEE quote signatures.
pub type TeeSignatureVerifier =
    Arc<dyn Fn(&str, &[u8], &[u8; 48], &[u8; 32]) -> bool + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeAttestation {
    pub kind: String,
    pub measurement_hex: String,
    pub quote_b64: String,
    pub report_data_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAttestationResponse {
    #[serde(default)]
    pub network_realm: String,
    pub release_version: String,
    pub binary_sha256: String,
    pub landlock_active: bool,
    pub seccomp_active: bool,
    pub ram_only: bool,
    pub nonce: String,
    pub pubkey_ed25519: String,
    pub pubkey_mldsa65: String,
    pub signature_hybrid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tee: Option<TeeAttestation>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone)]
pub struct VerifyNodeOptions {
    pub approved_binary_hashes: Vec<String>,
    pub allow_unpinned_binary_hash: bool,
    pub expected_realm: String,
    pub nonce_hex: Option<String>,
    pub require_tee: bool,
    pub approved_tee_measurements: Vec<String>,
    pub tee_signature_verifier: Option<TeeSignatureVerifier>,
    pub allow_unverified_crypto: bool,
    pub require_no_store_cache_control: bool,
    pub tor_socks5_proxy: Option<String>,
    pub timeout: Duration,
}

impl fmt::Debug for VerifyNodeOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyNodeOptions")
            .field("approved_binary_hashes", &self.approved_binary_hashes)
            .field(
                "allow_unpinned_binary_hash",
                &self.allow_unpinned_binary_hash,
            )
            .field("expected_realm", &self.expected_realm)
            .field("nonce_hex", &self.nonce_hex)
            .field("require_tee", &self.require_tee)
            .field("approved_tee_measurements", &self.approved_tee_measurements)
            .field(
                "tee_signature_verifier",
                &self.tee_signature_verifier.as_ref().map(|_| "<fn>"),
            )
            .field("allow_unverified_crypto", &self.allow_unverified_crypto)
            .field(
                "require_no_store_cache_control",
                &self.require_no_store_cache_control,
            )
            .field("tor_socks5_proxy", &self.tor_socks5_proxy)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl VerifyNodeOptions {
    pub fn new(approved_binary_hashes: Vec<String>) -> Self {
        Self {
            approved_binary_hashes,
            allow_unpinned_binary_hash: false,
            expected_realm: KAWAUSO_NETWORK_REALM.to_owned(),
            nonce_hex: None,
            require_tee: false,
            approved_tee_measurements: Vec::new(),
            tee_signature_verifier: None,
            allow_unverified_crypto: false,
            require_no_store_cache_control: true,
            tor_socks5_proxy: None,
            timeout: Duration::from_secs(8),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NodeIntegrityVerdict {
    pub ok: bool,
    pub base_url: String,
    pub nonce: String,
    pub release_version: Option<String>,
    pub binary_sha256: Option<String>,
    pub tracking_headers_detected: Vec<String>,
    pub reasons: Vec<String>,
    pub attestation: Option<NodeAttestationResponse>,
}

pub(crate) fn normalize_hex(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    trimmed.strip_prefix("0x").unwrap_or(&trimmed).to_owned()
}

pub(crate) fn decode_exact_hex<const N: usize>(raw: &str) -> Option<[u8; N]> {
    let bytes = hex::decode(normalize_hex(raw)).ok()?;
    bytes.try_into().ok()
}

pub(crate) fn decode_nonce_bytes(raw: &str) -> Option<Vec<u8>> {
    let bytes = hex::decode(normalize_hex(raw)).ok()?;
    (MIN_NONCE_BYTES..=MAX_NONCE_BYTES)
        .contains(&bytes.len())
        .then_some(bytes)
}
