//! Official Rust SDK (`kawauso-sdk`) for the Kawauso post-quantum privacy payment API.

pub mod attestation_crypto;
mod auth_types;
mod checkout;
mod checkout_b64u;
mod checkout_theme;
mod checkout_types;
mod client;
mod client_config;
mod client_endpoints;
mod client_transport;
mod env_config;
pub mod integrity;
mod integrity_http;
mod integrity_tee;
mod integrity_types;
mod integrity_validate;
mod payment;
mod payment_helpers;
mod payment_types;
mod pow;
pub mod tee_quote;
pub mod types;
mod url_guard;
mod wait;
mod webhook_request;
mod webhook_types;
pub mod webhooks;

pub use attestation_crypto::{
    KAWAUSO_NETWORK_REALM, attestation_signing_digest_for_realm, expected_tee_report_data,
    realm_domain_tag, verify_hybrid_attestation_signature,
};
pub use checkout::{create_checkout_link, decode_checkout_fragment};
pub use checkout_theme::CheckoutTheme;
pub use checkout_types::{
    CheckoutFragmentPayload, CheckoutLink, CreateCheckoutLinkRequest,
    DEFAULT_CHECKOUT_EXPIRES_IN_SECS,
};
pub use client::{DEFAULT_ATTESTATION_CACHE_TTL, KawausoClient};
pub use env_config::DEFAULT_API_URL;
pub use integrity::{
    NodeAttestationResponse, NodeIntegrityVerdict, TeeAttestation, TeeSignatureVerifier,
    VerifyNodeOptions, verify_node_before_use, verify_node_with_client,
};
pub use payment_types::{CreatePaymentRaw, CreatePaymentRequest, CreatePaymentResult};
pub use pow::{ClientError, DEFAULT_POW_BITS, SdkError, parse_pow_bits_header, solve_pow_header};
pub use tee_quote::{ParsedTeeQuote, parse_and_validate_tee_quote};
pub use types::{
    AuthChallengeRequest, AuthChallengeResponse, AuthVerifyRequest, AuthVerifyResponse,
    BuildSwapRequest, BuildSwapResponse, DeepPoolDisclosure, PaymentWebhookEvent, QuoteCandidate,
    QuoteRequest, RelayWebhookRequest, RelayWebhookResponse, SwapStatusResponse,
    UnifiedQuoteResponse,
};
pub use url_guard::{MAX_RESPONSE_BYTES, validate_base_url, validate_tor_socks5_proxy};
pub use wait::{
    DEFAULT_WAIT_POLL_INTERVAL, DEFAULT_WAIT_TIMEOUT, StatusUpdateCallback, WaitForPaymentOptions,
};
pub use webhook_request::{
    MAX_WEBHOOK_BODY_BYTES, verify_webhook_request, verify_webhook_request_at,
};
pub use webhooks::{
    DEFAULT_WEBHOOK_MAX_AGE_SECS, WebhookError, format_signature_header, parse_signature_header,
    sign_webhook, verify_webhook_signature, verify_webhook_signature_with_tolerance,
};

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::{ClientError, solve_pow_header};

    #[test]
    fn pow_solver_satisfies_12_leading_zero_bits() -> Result<(), ClientError> {
        let solved = solve_pow_header("kawauso-pow-v1.rust", 12)?;
        let digest = Sha256::digest(solved.as_bytes());
        assert_eq!(digest[0], 0);
        assert_eq!(digest[1] & 0xf0, 0);
        Ok(())
    }
}
