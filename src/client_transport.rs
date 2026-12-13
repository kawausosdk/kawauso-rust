//! JSON HTTP transport with bounded reads, redirect refusal, and 429 `PoW` solving.

use std::time::Duration;

use reqwest::{Method, StatusCode, Url};
use serde::{Serialize, de::DeserializeOwned};

use crate::client::KawausoClient;
use crate::pow::{ClientError, parse_pow_bits_header, solve_pow_header};
use crate::url_guard::{MAX_RESPONSE_BYTES, build_endpoint_url, read_response_bytes_bounded};

impl KawausoClient {
    pub(crate) async fn send_json<B: Serialize + Sync, R: DeserializeOwned>(
        &self,
        method: Method,
        segments: &[&str],
        body: Option<&B>,
    ) -> Result<R, ClientError> {
        let url = build_endpoint_url(&self.base_url, segments, &[])?;
        self.send_json_url(method, url, body).await
    }

    async fn send_json_url<B: Serialize + Sync, R: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<&B>,
    ) -> Result<R, ClientError> {
        self.ensure_node_verified().await?;
        let mut pow_hdr: Option<String> = None;
        for attempt in 0_u8..3 {
            let mut req = self
                .http
                .request(method.clone(), url.clone())
                .header("accept", "application/json");
            if let Some(tok) = &self.session_token {
                req = req.bearer_auth(tok);
            }
            if let Some(pow) = &pow_hdr {
                req = req.header("x-kawauso-pow", pow);
            }
            if let Some(payload) = body {
                req = req.json(payload);
            }
            let resp = req.send().await?;
            if resp.status() == StatusCode::TOO_MANY_REQUESTS && attempt < 2 {
                if let Some(chal) = resp
                    .headers()
                    .get("x-kawauso-pow-challenge")
                    .and_then(|v| v.to_str().ok())
                {
                    let bits = parse_pow_bits_header(
                        resp.headers()
                            .get("x-kawauso-pow-bits")
                            .and_then(|v| v.to_str().ok()),
                    );
                    pow_hdr = Some(solve_pow_header(chal, bits)?);
                    continue;
                }
                let secs = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(1)
                    .min(10);
                tokio::time::sleep(Duration::from_secs(secs)).await;
                continue;
            }
            let status = resp.status();
            if status.is_redirection() {
                return Err(ClientError::Api {
                    status: status.as_u16(),
                    body: "HTTP redirects are disabled".to_owned(),
                });
            }
            let raw = read_response_bytes_bounded(resp, MAX_RESPONSE_BYTES).await?;
            if !status.is_success() {
                let text = String::from_utf8_lossy(&raw).into_owned();
                return Err(ClientError::Api {
                    status: status.as_u16(),
                    body: text,
                });
            }
            return Ok(serde_json::from_slice::<R>(&raw)?);
        }
        Err(ClientError::PowExhausted)
    }
}
