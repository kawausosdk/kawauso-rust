//! HTTP client construction and header inspection helpers for node attestation.

use std::collections::HashSet;

use reqwest::{Client, Proxy, Response, redirect::Policy};

use crate::integrity_types::{NodeIntegrityVerdict, VerifyNodeOptions, normalize_hex};
use crate::url_guard::validate_tor_socks5_proxy;

pub(crate) fn random_nonce_hex() -> Result<String, String> {
    let mut buf = [0_u8; 32];
    getrandom::fill(&mut buf).map_err(|e| format!("random nonce failed: {e}"))?;
    Ok(hex::encode(buf))
}

pub(crate) fn failed_verdict(
    base_url: String,
    nonce: String,
    tracking_headers_detected: Vec<String>,
    reasons: Vec<String>,
) -> NodeIntegrityVerdict {
    NodeIntegrityVerdict {
        ok: false,
        base_url,
        nonce,
        release_version: None,
        binary_sha256: None,
        tracking_headers_detected,
        reasons,
        attestation: None,
    }
}

pub(crate) fn build_attestation_client(opts: &VerifyNodeOptions) -> Result<Client, String> {
    let mut builder = Client::builder()
        .timeout(opts.timeout)
        .redirect(Policy::none());
    if let Some(raw_proxy) = &opts.tor_socks5_proxy {
        let clean = validate_tor_socks5_proxy(raw_proxy).map_err(|e| e.to_string())?;
        let proxy = Proxy::all(&clean).map_err(|e| format!("tor proxy error: {e}"))?;
        builder = builder.no_proxy().proxy(proxy);
    }
    builder.build().map_err(|e| format!("http client: {e}"))
}

pub(crate) fn collect_approved_hashes(opts: &VerifyNodeOptions) -> HashSet<String> {
    opts.approved_binary_hashes
        .iter()
        .map(|h| normalize_hex(h))
        .filter(|h| !h.is_empty())
        .collect()
}

pub(crate) fn inspect_attestation_headers(
    resp: &Response,
    opts: &VerifyNodeOptions,
    reasons: &mut Vec<String>,
) -> Vec<String> {
    let mut tracking = Vec::new();
    for hdr in ["set-cookie", "etag"] {
        if resp.headers().contains_key(hdr) {
            tracking.push(hdr.to_owned());
            reasons.push(format!("forbidden tracking header present: {hdr}"));
        }
    }
    if opts.require_no_store_cache_control {
        let cc = resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !cc.contains("no-store") {
            reasons.push("missing Cache-Control: no-store header".to_owned());
        }
    }
    tracking
}
