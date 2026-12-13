//! Ergonomic one-call payment status polling with optional progress callback.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::client::KawausoClient;
use crate::pow::ClientError;
use crate::types::SwapStatusResponse;

/// Default poll interval (`3s`) for [`KawausoClient::wait_for_payment`].
pub const DEFAULT_WAIT_POLL_INTERVAL: Duration = Duration::from_secs(3);

/// Default timeout (`1800s` / 30 minutes) for [`KawausoClient::wait_for_payment`].
pub const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(1800);

/// Callback invoked on every status update observed by [`KawausoClient::wait_for_payment`].
pub type StatusUpdateCallback = Arc<dyn Fn(&SwapStatusResponse) + Send + Sync>;

/// Configuration options for [`KawausoClient::wait_for_payment`].
#[must_use]
#[derive(Clone)]
pub struct WaitForPaymentOptions {
    pub poll_interval: Duration,
    pub timeout: Duration,
    pub on_update: Option<StatusUpdateCallback>,
}

impl fmt::Debug for WaitForPaymentOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WaitForPaymentOptions")
            .field("poll_interval", &self.poll_interval)
            .field("timeout", &self.timeout)
            .field("on_update", &self.on_update.as_ref().map(|_| "<callback>"))
            .finish()
    }
}

impl Default for WaitForPaymentOptions {
    fn default() -> Self {
        Self {
            poll_interval: DEFAULT_WAIT_POLL_INTERVAL,
            timeout: DEFAULT_WAIT_TIMEOUT,
            on_update: None,
        }
    }
}

impl WaitForPaymentOptions {
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        if !interval.is_zero() {
            self.poll_interval = interval;
        }
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        if !timeout.is_zero() {
            self.timeout = timeout;
        }
        self
    }

    pub fn with_on_update<F>(mut self, callback: F) -> Self
    where
        F: Fn(&SwapStatusResponse) + Send + Sync + 'static,
    {
        self.on_update = Some(Arc::new(callback));
        self
    }
}

impl KawausoClient {
    /// Poll `GET /v1/status/{id}` until a terminal status (`completed`, `failed`, `expired`,
    /// `refunded`, or `pool_rejected`).
    ///
    /// # Errors
    /// Returns [`ClientError::PollTimeout`] on timeout or underlying transport/API errors.
    pub async fn wait_for_payment(
        &self,
        id: &str,
        opts: WaitForPaymentOptions,
    ) -> Result<SwapStatusResponse, ClientError> {
        let interval = if opts.poll_interval.is_zero() {
            DEFAULT_WAIT_POLL_INTERVAL
        } else {
            opts.poll_interval
        };
        let timeout = if opts.timeout.is_zero() {
            DEFAULT_WAIT_TIMEOUT
        } else {
            opts.timeout
        };
        let deadline = Instant::now() + timeout;
        loop {
            let status = self.get_status(id).await?;
            if let Some(cb) = &opts.on_update {
                cb(&status);
            }
            if matches!(
                status.status.as_str(),
                "completed" | "failed" | "expired" | "refunded" | "pool_rejected"
            ) {
                return Ok(status);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(ClientError::PollTimeout(id.to_owned()));
            }
            tokio::time::sleep(interval.min(deadline - now)).await;
        }
    }
}
