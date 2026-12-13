//! REST endpoint methods on [`crate::KawausoClient`].

use std::time::{Duration, Instant};

use reqwest::Method;

use crate::client::KawausoClient;
use crate::pow::ClientError;
use crate::types::{
    AuthChallengeRequest, AuthChallengeResponse, AuthVerifyRequest, AuthVerifyResponse,
    BuildSwapRequest, BuildSwapResponse, QuoteRequest, RelayWebhookRequest, RelayWebhookResponse,
    SwapStatusResponse, UnifiedQuoteResponse,
};

impl KawausoClient {
    /// `POST /v1/auth/challenge`
    ///
    /// # Errors
    /// Returns [`ClientError`] on network or API error.
    pub async fn request_auth_challenge(
        &self,
        req: &AuthChallengeRequest,
    ) -> Result<AuthChallengeResponse, ClientError> {
        self.send_json(Method::POST, &["v1", "auth", "challenge"], Some(req))
            .await
    }

    /// `POST /v1/auth/verify` and store the returned session token.
    ///
    /// # Errors
    /// Returns [`ClientError`] on network or API error.
    pub async fn verify_auth(
        &mut self,
        req: &AuthVerifyRequest,
    ) -> Result<AuthVerifyResponse, ClientError> {
        let res: AuthVerifyResponse = self
            .send_json(Method::POST, &["v1", "auth", "verify"], Some(req))
            .await?;
        self.session_token = Some(res.session_token.clone());
        Ok(res)
    }

    /// Full challenge/verify flow using a caller-supplied hybrid signing closure.
    ///
    /// # Errors
    /// Returns [`ClientError`] on network or API error.
    pub async fn authenticate<F>(
        &mut self,
        req: &AuthChallengeRequest,
        sign_fn: F,
    ) -> Result<AuthVerifyResponse, ClientError>
    where
        F: FnOnce(&str, &str) -> (String, String),
    {
        let chal = self.request_auth_challenge(req).await?;
        let (ed25519_sig, ml_dsa_sig) = sign_fn(&chal.nonce, &chal.challenge_domain);
        self.verify_auth(&AuthVerifyRequest {
            nonce: chal.nonce,
            ed25519_pubkey: req.ed25519_pubkey.clone(),
            ml_dsa_pubkey: req.ml_dsa_pubkey.clone(),
            ed25519_sig,
            ml_dsa_sig,
        })
        .await
    }

    /// `POST /v1/quotes`
    ///
    /// # Errors
    /// Returns [`ClientError`] on network or API error.
    pub async fn get_quotes(
        &self,
        req: &QuoteRequest,
    ) -> Result<UnifiedQuoteResponse, ClientError> {
        self.send_json(Method::POST, &["v1", "quotes"], Some(req))
            .await
    }

    /// `POST /v1/swap/build`
    ///
    /// # Errors
    /// Returns [`ClientError`] on network or API error.
    pub async fn build_swap(
        &self,
        req: &BuildSwapRequest,
    ) -> Result<BuildSwapResponse, ClientError> {
        self.send_json(Method::POST, &["v1", "swap", "build"], Some(req))
            .await
    }

    /// `GET /v1/status/{id}` (percent-encodes `id` as a single path segment).
    ///
    /// # Errors
    /// Returns [`ClientError`] on network or API error.
    pub async fn get_status(&self, id: &str) -> Result<SwapStatusResponse, ClientError> {
        self.send_json::<(), SwapStatusResponse>(Method::GET, &["v1", "status", id], None)
            .await
    }

    /// `POST /v1/sidecar/relay`
    ///
    /// # Errors
    /// Returns [`ClientError`] on network or API error.
    pub async fn relay_sidecar_webhook(
        &self,
        req: &RelayWebhookRequest,
    ) -> Result<RelayWebhookResponse, ClientError> {
        self.send_json(Method::POST, &["v1", "sidecar", "relay"], Some(req))
            .await
    }

    /// Poll `GET /v1/status/{id}` until `completed`, `failed`, `expired`, `refunded`, or
    /// `pool_rejected`.
    ///
    /// # Errors
    /// Returns [`ClientError::PollTimeout`] or underlying transport/API errors.
    pub async fn poll_until_confirmed(
        &self,
        id: &str,
        interval: Duration,
        timeout: Duration,
    ) -> Result<SwapStatusResponse, ClientError> {
        let deadline = Instant::now() + timeout;
        loop {
            let st = self.get_status(id).await?;
            if matches!(
                st.status.as_str(),
                "completed" | "failed" | "expired" | "refunded" | "pool_rejected"
            ) {
                return Ok(st);
            }
            if Instant::now() >= deadline {
                return Err(ClientError::PollTimeout(id.to_owned()));
            }
            tokio::time::sleep(interval).await;
        }
    }
}
