//! Pure cryptographic and policy field validators for `/v1/node/attestation`.

use std::collections::HashSet;

use crate::attestation_crypto::{
    ED25519_PK_LEN, HYBRID_SIG_LEN, MLDSA65_PK_LEN, attestation_signing_digest_for_realm,
    verify_hybrid_attestation_signature,
};
use crate::integrity_tee::validate_tee;
use crate::integrity_types::{
    NodeAttestationResponse, VerifyNodeOptions, decode_exact_hex, normalize_hex,
};

pub(crate) fn validate_attestation_fields(
    att: &NodeAttestationResponse,
    nonce: &str,
    nonce_bytes: &[u8],
    approved_set: &HashSet<String>,
    opts: &VerifyNodeOptions,
    reasons: &mut Vec<String>,
) -> String {
    let realm = att.network_realm.trim();
    let expected_realm = opts.expected_realm.trim();
    if realm.is_empty() || expected_realm.is_empty() || realm != expected_realm {
        reasons.push(format!(
            "network_realm mismatch (expected {expected_realm}, got {realm})"
        ));
    }
    if normalize_hex(&att.nonce) != nonce {
        reasons.push("attestation nonce echo mismatch".to_owned());
    }
    let binary_sha256 = normalize_hex(&att.binary_sha256);
    let bin_bytes = decode_exact_hex::<32>(&binary_sha256);
    if bin_bytes.is_none() {
        reasons.push("invalid binary_sha256 hex".to_owned());
    } else if !approved_set.is_empty() && !approved_set.contains(&binary_sha256) {
        reasons.push("binary_sha256 is not in the approved release allowlist".to_owned());
    }
    if !att.landlock_active {
        reasons.push("landlock_active must be true".to_owned());
    }
    if !att.seccomp_active {
        reasons.push("seccomp_active must be true".to_owned());
    }
    if !att.ram_only {
        reasons.push("ram_only must be true".to_owned());
    }
    let ed_pk = decode_exact_hex::<ED25519_PK_LEN>(&att.pubkey_ed25519);
    if ed_pk.is_none() {
        reasons.push("invalid pubkey_ed25519 hex".to_owned());
    }
    let ml_pk = decode_exact_hex::<MLDSA65_PK_LEN>(&att.pubkey_mldsa65);
    if ml_pk.is_none() {
        reasons.push("invalid pubkey_mldsa65 hex".to_owned());
    }
    let sig = decode_exact_hex::<HYBRID_SIG_LEN>(&att.signature_hybrid);
    if sig.is_none() {
        reasons.push("invalid signature_hybrid hex".to_owned());
    }
    if let (Some(bin), Some(ed), Some(ml), Some(s)) = (bin_bytes, ed_pk, ml_pk, sig)
        && !realm.is_empty()
    {
        match attestation_signing_digest_for_realm(
            realm,
            nonce_bytes,
            &att.release_version,
            &bin,
            att.landlock_active,
            att.seccomp_active,
            att.ram_only,
            att.tee.as_ref(),
        ) {
            Ok(digest) => {
                if let Err(msg) = verify_hybrid_attestation_signature(&ed, &ml, &digest, &s) {
                    reasons.push(msg.to_owned());
                }
            }
            Err(msg) => reasons.push(msg.to_owned()),
        }
    }
    validate_tee(
        att.tee.as_ref(),
        opts,
        ed_pk.as_ref(),
        ml_pk.as_ref(),
        bin_bytes.as_ref(),
        reasons,
    );
    binary_sha256
}
