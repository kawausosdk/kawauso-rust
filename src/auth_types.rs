//! Post-quantum hybrid authentication wire types.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthChallengeRequest {
    pub ed25519_pubkey: String,
    pub ml_dsa_pubkey: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthChallengeResponse {
    pub nonce: String,
    pub challenge_domain: String,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthVerifyRequest {
    pub nonce: String,
    pub ed25519_pubkey: String,
    pub ml_dsa_pubkey: String,
    pub ed25519_sig: String,
    pub ml_dsa_sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthVerifyResponse {
    pub session_token: String,
    pub expires_at_unix: u64,
}
