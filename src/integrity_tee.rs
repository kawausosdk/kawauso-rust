//! Hardware TEE quote verification helpers for `/v1/node/attestation`.

use std::collections::HashSet;

use crate::attestation_crypto::{ED25519_PK_LEN, MLDSA65_PK_LEN, expected_tee_report_data};
use crate::integrity_types::{TeeAttestation, VerifyNodeOptions, decode_exact_hex, normalize_hex};
use crate::tee_quote::parse_and_validate_tee_quote;

pub(crate) fn validate_tee(
    tee: Option<&TeeAttestation>,
    opts: &VerifyNodeOptions,
    ed_pk: Option<&[u8; ED25519_PK_LEN]>,
    ml_pk: Option<&[u8; MLDSA65_PK_LEN]>,
    bin: Option<&[u8; 32]>,
    reasons: &mut Vec<String>,
) {
    let Some(info) = tee else {
        if opts.require_tee {
            reasons.push("hardware TEE attestation required".to_owned());
        }
        return;
    };
    let parsed = match parse_and_validate_tee_quote(&info.kind, &info.quote_b64) {
        Ok(q) => q,
        Err(msg) => {
            reasons.push(msg.to_owned());
            return;
        }
    };
    match decode_exact_hex::<32>(&info.report_data_hex) {
        None => reasons.push("invalid TEE report_data_hex".to_owned()),
        Some(rd) => {
            if rd != parsed.report_data {
                reasons.push(
                    "TEE quote embedded report_data does not match report_data_hex".to_owned(),
                );
            }
            if let (Some(ed), Some(ml), Some(b)) = (ed_pk, ml_pk, bin) {
                let expected = expected_tee_report_data(ed, ml, b);
                if rd != expected || parsed.report_data != expected {
                    reasons.push("TEE report_data_hex binding mismatch".to_owned());
                }
            }
        }
    }
    match decode_exact_hex::<48>(&info.measurement_hex) {
        None => reasons.push("invalid TEE measurement_hex (expected 48 bytes)".to_owned()),
        Some(m) if m != parsed.measurement => {
            reasons
                .push("TEE quote embedded measurement does not match measurement_hex".to_owned());
        }
        Some(_) => {}
    }
    if !opts.approved_tee_measurements.is_empty() {
        let allowed: HashSet<String> = opts
            .approved_tee_measurements
            .iter()
            .map(|m| normalize_hex(m))
            .filter(|m| !m.is_empty())
            .collect();
        if !allowed.contains(&normalize_hex(&info.measurement_hex)) {
            reasons.push("TEE measurement_hex is not allowlisted".to_owned());
        }
    }
    if let Some(verifier) = &opts.tee_signature_verifier {
        if !verifier(
            &info.kind,
            &parsed.raw,
            &parsed.measurement,
            &parsed.report_data,
        ) {
            reasons.push("invalid TEE hardware quote signature".to_owned());
        }
    } else if opts.require_tee && !opts.allow_unverified_crypto {
        reasons.push("TEE hardware signature verifier required when requireTee=true".to_owned());
    }
}
