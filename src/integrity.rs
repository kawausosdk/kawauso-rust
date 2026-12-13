//! Live `/v1/node/attestation` integrity verification for community nodes.

use reqwest::Client;

use crate::integrity_http::{
    build_attestation_client, collect_approved_hashes, failed_verdict, inspect_attestation_headers,
    random_nonce_hex,
};
pub use crate::integrity_types::{
    NodeAttestationResponse, NodeIntegrityVerdict, TeeAttestation, TeeSignatureVerifier,
    VerifyNodeOptions,
};
use crate::integrity_types::{decode_nonce_bytes, normalize_hex};
use crate::integrity_validate::validate_attestation_fields;
use crate::url_guard::{MAX_RESPONSE_BYTES, build_endpoint_url, read_response_bytes_bounded};

/// Challenge `GET /v1/node/attestation?nonce=<hex>` before trusting a community node.
pub async fn verify_node_before_use(
    base_url: &str,
    opts: &VerifyNodeOptions,
) -> NodeIntegrityVerdict {
    let clean_base = base_url.trim_end_matches('/').to_owned();
    let client = match build_attestation_client(opts) {
        Ok(c) => c,
        Err(reason) => return failed_verdict(clean_base, String::new(), vec![], vec![reason]),
    };
    verify_node_with_client(&client, base_url, opts).await
}

/// Challenge `GET /v1/node/attestation?nonce=<hex>` using an existing configured `reqwest::Client`.
pub async fn verify_node_with_client(
    client: &Client,
    base_url: &str,
    opts: &VerifyNodeOptions,
) -> NodeIntegrityVerdict {
    let clean_base = base_url.trim_end_matches('/').to_owned();
    let nonce = match &opts.nonce_hex {
        Some(n) if !n.trim().is_empty() => normalize_hex(n),
        _ => match random_nonce_hex() {
            Ok(n) => n,
            Err(reason) => return failed_verdict(clean_base, String::new(), vec![], vec![reason]),
        },
    };
    let Some(nonce_bytes) = decode_nonce_bytes(&nonce) else {
        return failed_verdict(
            clean_base,
            nonce,
            vec![],
            vec!["nonce must be 16..=64 bytes".to_owned()],
        );
    };
    let approved_set = collect_approved_hashes(opts);
    if approved_set.is_empty() && !opts.allow_unpinned_binary_hash {
        return failed_verdict(
            clean_base,
            nonce,
            vec![],
            vec!["approved_binary_hashes allowlist is empty".to_owned()],
        );
    }
    let url = match build_endpoint_url(
        &clean_base,
        &["v1", "node", "attestation"],
        &[("nonce", &nonce)],
    ) {
        Ok(u) => u,
        Err(e) => return failed_verdict(clean_base, nonce, vec![], vec![e.to_string()]),
    };
    let resp = match client
        .get(url)
        .header("accept", "application/json")
        .header("cache-control", "no-store")
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("attestation request failed: {e}");
            return failed_verdict(clean_base, nonce, vec![], vec![msg]);
        }
    };
    let mut reasons = Vec::new();
    let tracking = inspect_attestation_headers(&resp, opts, &mut reasons);
    let status = resp.status();
    if status.is_redirection() {
        reasons.push(format!(
            "HTTP redirects are disabled (HTTP {})",
            status.as_u16()
        ));
        return failed_verdict(clean_base, nonce, tracking, reasons);
    }
    if !status.is_success() {
        reasons.push(format!(
            "attestation endpoint returned HTTP {}",
            status.as_u16()
        ));
        return failed_verdict(clean_base, nonce, tracking, reasons);
    }
    let raw = match read_response_bytes_bounded(resp, MAX_RESPONSE_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            reasons.push(e.to_string());
            return failed_verdict(clean_base, nonce, tracking, reasons);
        }
    };
    let Ok(att) = serde_json::from_slice::<NodeAttestationResponse>(&raw) else {
        reasons.push("invalid JSON attestation body".to_owned());
        return failed_verdict(clean_base, nonce, tracking, reasons);
    };
    let sha = validate_attestation_fields(
        &att,
        &nonce,
        &nonce_bytes,
        &approved_set,
        opts,
        &mut reasons,
    );
    NodeIntegrityVerdict {
        ok: reasons.is_empty(),
        base_url: clean_base,
        nonce,
        release_version: Some(att.release_version.clone()),
        binary_sha256: Some(sha),
        tracking_headers_detected: tracking,
        reasons,
        attestation: Some(att),
    }
}
