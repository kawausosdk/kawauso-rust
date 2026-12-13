//! URL scheme validation, percent-encoding, Tor `SOCKS5h` validation, and bounded HTTP body reads.

use reqwest::{Response, Url};

use crate::pow::ClientError;

/// Maximum permitted HTTP response body size (2 MiB).
pub const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Validate an API/node base URL: allows `https://`, `http://*.onion`, or explicit loopback.
///
/// # Errors
/// Returns [`ClientError::InvalidUrl`] on invalid syntax or disallowed scheme/host.
pub fn validate_base_url(raw: &str) -> Result<Url, ClientError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url = Url::parse(trimmed).map_err(|e| ClientError::InvalidUrl(e.to_string()))?;
    let host = url
        .host_str()
        .ok_or_else(|| ClientError::InvalidUrl("missing host".to_owned()))?
        .to_ascii_lowercase();
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            let is_onion = host
                .rsplit_once('.')
                .is_some_and(|(label, tld)| !label.is_empty() && tld == "onion");
            let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "[::1]";
            if is_onion || is_loopback {
                Ok(url)
            } else {
                Err(ClientError::InvalidUrl(
                    "http:// is only permitted for .onion or loopback hosts".to_owned(),
                ))
            }
        }
        other => Err(ClientError::InvalidUrl(format!(
            "unsupported URL scheme: {other}"
        ))),
    }
}

/// Validate that a Tor proxy URL uses `socks5h://` (remote DNS resolution) with a host.
///
/// # Errors
/// Returns [`ClientError::InvalidTorProxy`] on non-`socks5h://` schemes or missing host.
pub fn validate_tor_socks5_proxy(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    let url = Url::parse(trimmed).map_err(|e| ClientError::InvalidTorProxy(e.to_string()))?;
    if url.scheme() != "socks5h" {
        return Err(ClientError::InvalidTorProxy(
            "Tor proxy must use socks5h:// scheme to prevent DNS leaks".to_owned(),
        ));
    }
    if url.host_str().is_none() {
        return Err(ClientError::InvalidTorProxy(
            "Tor proxy URL missing host".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Build an endpoint URL using safe percent-encoded path segments and query pairs.
///
/// # Errors
/// Returns [`ClientError::InvalidUrl`] if `base_url` is invalid or cannot take path segments.
pub fn build_endpoint_url(
    base_url: &str,
    segments: &[&str],
    query: &[(&str, &str)],
) -> Result<Url, ClientError> {
    let mut url = validate_base_url(base_url)?;
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|()| ClientError::InvalidUrl("base URL cannot be a base".to_owned()))?;
        path.pop_if_empty();
        for seg in segments {
            path.push(seg);
        }
    }
    if !query.is_empty() {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in query {
            pairs.append_pair(k, v);
        }
    }
    Ok(url)
}

/// Read an HTTP response body into memory while enforcing a hard `max_bytes` ceiling.
///
/// # Errors
/// Returns [`ClientError::ResponseTooLarge`] or [`ClientError::Http`] on overflow or I/O error.
pub async fn read_response_bytes_bounded(
    mut resp: Response,
    max_bytes: usize,
) -> Result<Vec<u8>, ClientError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(ClientError::ResponseTooLarge(max_bytes));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ClientError::ResponseTooLarge(max_bytes));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}
