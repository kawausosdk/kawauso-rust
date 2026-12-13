//! Realm-bound BLAKE3 attestation digests and hybrid Ed25519 + ML-DSA-65 signature verification.

use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use ml_dsa::{
    EncodedVerifyingKey, MlDsa65, Signature as MlSignature, VerifyingKey as MlVerifyingKey,
    signature::Verifier,
};

use crate::integrity_types::TeeAttestation;

/// Canonical production Kawauso swarm network realm identifier.
pub const KAWAUSO_NETWORK_REALM: &str = "kawauso-mainnet-v1";

const NODE_ATTEST_DOMAIN: &[u8] = b"kawauso.node_attest.v2\0";
const REALM_DOMAIN_PREFIX: &[u8] = b"kawauso.realm.v1\0";
const TEE_BIND_DOMAIN: &[u8] = b"kawauso.tee_bind.v1\0";

pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA65_PK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + MLDSA65_SIG_LEN;

/// Build the canonical realm domain-separation tag matching `p2p-discovery::realm_domain_tag`.
pub fn realm_domain_tag(scope: &str, network_realm: &str) -> Vec<u8> {
    let realm = network_realm.trim();
    let mut out = Vec::with_capacity(REALM_DOMAIN_PREFIX.len() + scope.len() + realm.len() + 2);
    out.extend_from_slice(REALM_DOMAIN_PREFIX);
    out.extend_from_slice(scope.as_bytes());
    out.push(0);
    out.extend_from_slice(realm.as_bytes());
    out.push(0);
    out
}

fn push_len(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    hasher.update(&len.to_be_bytes()).update(bytes);
}

fn tee_kind_byte(kind: &str) -> Result<u8, &'static str> {
    match kind {
        "none" => Ok(0),
        "amd_sev_snp" => Ok(1),
        "intel_tdx" => Ok(2),
        _ => Err("unsupported TEE kind"),
    }
}

/// Compute length-prefixed canonical v2 `BLAKE3` attestation digest matching
/// `crates/relay-node/src/attestation_digest.rs::attestation_signing_digest_for_realm`.
///
/// # Errors
/// Returns a static error reason if `tee` has an unsupported `kind`.
#[expect(clippy::too_many_arguments, reason = "explicit attestation fields")]
pub fn attestation_signing_digest_for_realm(
    network_realm: &str,
    nonce: &[u8],
    release_version: &str,
    binary_sha256: &[u8; 32],
    landlock_active: bool,
    seccomp_active: bool,
    ram_only: bool,
    tee: Option<&TeeAttestation>,
) -> Result<[u8; 32], &'static str> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(NODE_ATTEST_DOMAIN);
    push_len(&mut hasher, &realm_domain_tag("node_attest", network_realm));
    push_len(&mut hasher, nonce);
    push_len(&mut hasher, release_version.as_bytes());
    hasher.update(binary_sha256).update(&[
        u8::from(landlock_active),
        u8::from(seccomp_active),
        u8::from(ram_only),
    ]);
    match tee {
        Some(t) => {
            hasher.update(&[1, tee_kind_byte(&t.kind)?]);
            push_len(&mut hasher, t.measurement_hex.as_bytes());
            push_len(&mut hasher, t.quote_b64.as_bytes());
            push_len(&mut hasher, t.report_data_hex.as_bytes());
        }
        None => {
            hasher.update(&[0]);
        }
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Compute `BLAKE3("kawauso.tee_bind.v1\0" || ed25519_pk || mldsa65_pk || binary_sha256)`.
/// Matches `crates/p2p-discovery/src/integrity.rs::expected_tee_report_data`.
pub fn expected_tee_report_data(
    ed_pk: &[u8; ED25519_PK_LEN],
    ml_pk: &[u8],
    binary_sha256: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher
        .update(TEE_BIND_DOMAIN)
        .update(ed_pk)
        .update(ml_pk)
        .update(binary_sha256);
    *hasher.finalize().as_bytes()
}

/// Verify both Ed25519 (strict) and ML-DSA-65 (FIPS 204) signatures over `digest`.
///
/// # Errors
/// Returns a static error reason if either signature fails cryptographic verification.
pub fn verify_hybrid_attestation_signature(
    ed_pk: &[u8; ED25519_PK_LEN],
    ml_pk: &[u8; MLDSA65_PK_LEN],
    digest: &[u8; 32],
    hybrid_sig: &[u8; HYBRID_SIG_LEN],
) -> Result<(), &'static str> {
    let ed_verifier =
        EdVerifyingKey::from_bytes(ed_pk).map_err(|_| "malformed Ed25519 public key")?;
    let mut ed_sig_arr = [0_u8; ED25519_SIG_LEN];
    ed_sig_arr.copy_from_slice(&hybrid_sig[..ED25519_SIG_LEN]);
    let ed_sig = EdSignature::from_bytes(&ed_sig_arr);
    ed_verifier
        .verify_strict(digest, &ed_sig)
        .map_err(|_| "invalid Ed25519 attestation signature")?;

    let encoded_key = EncodedVerifyingKey::<MlDsa65>::from(*ml_pk);
    let ml_verifier = MlVerifyingKey::<MlDsa65>::decode(&encoded_key);
    let ml_sig = MlSignature::<MlDsa65>::try_from(&hybrid_sig[ED25519_SIG_LEN..])
        .map_err(|_| "malformed ML-DSA-65 attestation signature")?;
    ml_verifier
        .verify(digest, &ml_sig)
        .map_err(|_| "invalid ML-DSA-65 attestation signature")
}
