//! Canonical `kawauso.node_attest.v2\0` digest vector and tamper tests for `kawauso-sdk`.

use std::error::Error;
use std::sync::Arc;

use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
use kawauso_sdk::{
    KAWAUSO_NETWORK_REALM, TeeAttestation, VerifyNodeOptions, attestation_signing_digest_for_realm,
    expected_tee_report_data, verify_node_before_use,
};
use ml_dsa::{
    MlDsa65, Seed, SigningKey as MlSigningKey,
    signature::{Keypair, Signer as MlSigner},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn build_sev_snp_quote(report_data: &[u8; 32], measurement: &[u8; 48], debug: bool) -> String {
    let mut raw = vec![0_u8; 1184];
    raw[0..4].copy_from_slice(&2_u32.to_le_bytes());
    if debug {
        raw[0x08..0x10].copy_from_slice(&(1_u64 << 19).to_le_bytes());
    }
    raw[0x50..0x70].copy_from_slice(report_data);
    raw[0x90..0xC0].copy_from_slice(measurement);
    raw[0x2A0..0x2E8].fill(0x11);
    raw[0x2E8..0x330].fill(0x22);
    encode_base64(&raw)
}

fn build_tdx_quote(report_data: &[u8; 32], measurement: &[u8; 48], debug: bool) -> String {
    let mut raw = vec![0_u8; 1020];
    raw[0..2].copy_from_slice(&4_u16.to_le_bytes());
    raw[4..8].copy_from_slice(&0x81_u32.to_le_bytes());
    if debug {
        raw[168..176].copy_from_slice(&1_u64.to_le_bytes());
    }
    raw[184..232].copy_from_slice(measurement);
    raw[568..600].copy_from_slice(report_data);
    raw[632..636].copy_from_slice(&384_u32.to_le_bytes());
    raw[636..1020].fill(0x33);
    encode_base64(&raw)
}

#[test]
fn v2_attestation_digest_matches_canonical_relay_node_vectors() -> Result<(), Box<dyn Error>> {
    let nonce = [0x7f_u8; 32];
    let bin = [0x42_u8; 32];
    let d_none = attestation_signing_digest_for_realm(
        KAWAUSO_NETWORK_REALM,
        &nonce,
        "0.1.0",
        &bin,
        true,
        true,
        true,
        None,
    )?;
    assert_eq!(
        hex::encode(d_none),
        "fda3940e9e2fcd3afa77d2b3555fc2628eea2f3d40c3d68b4f6d0ee076ca2c21"
    );
    let tee_sev = TeeAttestation {
        kind: "amd_sev_snp".to_owned(),
        measurement_hex: "ab".repeat(48),
        quote_b64: "dGVzdC1xdW90ZQ==".to_owned(),
        report_data_hex: "cd".repeat(32),
    };
    let d_sev = attestation_signing_digest_for_realm(
        KAWAUSO_NETWORK_REALM,
        &nonce,
        "0.1.0",
        &bin,
        true,
        true,
        true,
        Some(&tee_sev),
    )?;
    assert_eq!(
        hex::encode(d_sev),
        "5a848367c3a51e89aaaec3d858635dfd74d53d56e77451903c1168737587559b"
    );
    let mut tee_tdx = tee_sev;
    tee_tdx.kind = "intel_tdx".to_owned();
    let d_tdx = attestation_signing_digest_for_realm(
        KAWAUSO_NETWORK_REALM,
        &nonce,
        "0.1.0",
        &bin,
        true,
        true,
        true,
        Some(&tee_tdx),
    )?;
    assert_eq!(
        hex::encode(d_tdx),
        "91451797acb9be32da2eb47d69c7d2b2c9e6e55bf3250c0830406ac7e2153728"
    );
    let tee_none = TeeAttestation {
        kind: "none".to_owned(),
        measurement_hex: String::new(),
        quote_b64: String::new(),
        report_data_hex: String::new(),
    };
    let d_kind_none = attestation_signing_digest_for_realm(
        KAWAUSO_NETWORK_REALM,
        &nonce,
        "0.1.0",
        &bin,
        true,
        true,
        true,
        Some(&tee_none),
    )?;
    assert_eq!(
        hex::encode(d_kind_none),
        "9fdeb039fc3428198d9387bb50f849fac0b20577433006009828213c1746fd25"
    );
    let mut bad_tee = tee_none;
    bad_tee.kind = "unknown_enclave".to_owned();
    assert!(
        attestation_signing_digest_for_realm(
            KAWAUSO_NETWORK_REALM,
            &nonce,
            "0.1.0",
            &bin,
            true,
            true,
            true,
            Some(&bad_tee),
        )
        .is_err()
    );
    Ok(())
}

async fn serve_one_attestation(payload: String) -> Result<String, Box<dyn Error>> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0_u8; 2048];
            let _ = sock.read(&mut buf).await;
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            let _ = sock.write_all(reply.as_bytes()).await;
        }
    });
    Ok(format!("http://{addr}"))
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn verify_node_rejects_tampered_release_version_and_stripped_tee()
-> Result<(), Box<dyn Error>> {
    let ed_signing = EdSigningKey::from_bytes(&[0x42_u8; 32]);
    let ml_signing = MlSigningKey::<MlDsa65>::from_seed(&Seed::from([0x24_u8; 32]));
    let ed_verifying = ed_signing.verifying_key().to_bytes();
    let ml_verifying = ml_signing.verifying_key().encode();
    let bin = [0xab_u8; 32];
    let nonce_hex = "7f".repeat(32);
    let nonce_bytes = [0x7f_u8; 32];
    let rd = expected_tee_report_data(&ed_verifying, &ml_verifying, &bin);
    let measurement = [0xcc_u8; 48];
    let tee = TeeAttestation {
        kind: "amd_sev_snp".to_owned(),
        measurement_hex: hex::encode(measurement),
        quote_b64: build_sev_snp_quote(&rd, &measurement, false),
        report_data_hex: hex::encode(rd),
    };
    let digest = attestation_signing_digest_for_realm(
        KAWAUSO_NETWORK_REALM,
        &nonce_bytes,
        "0.1.0",
        &bin,
        true,
        true,
        true,
        Some(&tee),
    )?;
    let mut hybrid = Vec::with_capacity(64 + 3309);
    hybrid.extend_from_slice(&ed_signing.sign(&digest).to_bytes());
    hybrid.extend_from_slice(&ml_signing.try_sign(&digest).map_err(|_| "sign")?.encode());
    let base_json = serde_json::json!({
        "network_realm": KAWAUSO_NETWORK_REALM, "release_version": "0.1.0",
        "binary_sha256": hex::encode(bin), "landlock_active": true, "seccomp_active": true,
        "ram_only": true, "nonce": nonce_hex,
        "pubkey_ed25519": hex::encode(ed_verifying), "pubkey_mldsa65": hex::encode(ml_verifying),
        "signature_hybrid": hex::encode(hybrid), "tee": tee
    });
    let mut opts = VerifyNodeOptions::new(vec![hex::encode(bin)]);
    opts.nonce_hex = Some(nonce_hex.clone());
    opts.require_tee = true;
    opts.approved_tee_measurements = vec![hex::encode(measurement)];

    // require_tee=true without tee_signature_verifier MUST fail closed
    let no_verifier_url = serve_one_attestation(base_json.to_string()).await?;
    let no_verifier_verdict = verify_node_before_use(&no_verifier_url, &opts).await;
    assert!(!no_verifier_verdict.ok);
    assert!(
        no_verifier_verdict
            .reasons
            .iter()
            .any(|r| r.contains("TEE hardware signature verifier required"))
    );

    opts.tee_signature_verifier = Some(Arc::new(|kind, raw, _m, _rd| {
        (kind == "amd_sev_snp" && raw.len() >= 1184) || (kind == "intel_tdx" && raw.len() >= 1020)
    }));
    let ok_url = serve_one_attestation(base_json.to_string()).await?;
    let ok_verdict = verify_node_before_use(&ok_url, &opts).await;
    assert!(ok_verdict.ok, "{:?}", ok_verdict.reasons);

    // Valid TDX quote passes; debug TDX quote fails; kind == "none" fails
    let tdx_tee = TeeAttestation {
        kind: "intel_tdx".to_owned(),
        measurement_hex: hex::encode(measurement),
        quote_b64: build_tdx_quote(&rd, &measurement, false),
        report_data_hex: hex::encode(rd),
    };
    let tdx_digest = attestation_signing_digest_for_realm(
        KAWAUSO_NETWORK_REALM,
        &nonce_bytes,
        "0.1.0",
        &bin,
        true,
        true,
        true,
        Some(&tdx_tee),
    )?;
    let mut tdx_hybrid = Vec::with_capacity(64 + 3309);
    tdx_hybrid.extend_from_slice(&ed_signing.sign(&tdx_digest).to_bytes());
    tdx_hybrid.extend_from_slice(
        &ml_signing
            .try_sign(&tdx_digest)
            .map_err(|_| "sign")?
            .encode(),
    );
    let tdx_json = serde_json::json!({
        "network_realm": KAWAUSO_NETWORK_REALM, "release_version": "0.1.0",
        "binary_sha256": hex::encode(bin), "landlock_active": true, "seccomp_active": true,
        "ram_only": true, "nonce": nonce_hex,
        "pubkey_ed25519": hex::encode(ed_verifying), "pubkey_mldsa65": hex::encode(ml_verifying),
        "signature_hybrid": hex::encode(tdx_hybrid), "tee": tdx_tee
    });
    let tdx_url = serve_one_attestation(tdx_json.to_string()).await?;
    assert!(verify_node_before_use(&tdx_url, &opts).await.ok);

    let mut debug_tdx = tdx_json;
    debug_tdx["tee"]["quote_b64"] =
        serde_json::Value::String(build_tdx_quote(&rd, &measurement, true));
    let debug_tdx_url = serve_one_attestation(debug_tdx.to_string()).await?;
    let debug_verdict = verify_node_before_use(&debug_tdx_url, &opts).await;
    assert!(!debug_verdict.ok);
    assert!(debug_verdict.reasons.iter().any(|r| r.contains("debug")));

    let mut none_tee = base_json.clone();
    none_tee["tee"] = serde_json::json!({
        "kind": "none", "measurement_hex": "", "quote_b64": "", "report_data_hex": ""
    });
    let mut no_req_opts = opts.clone();
    no_req_opts.require_tee = false;
    let none_url = serve_one_attestation(none_tee.to_string()).await?;
    let none_verdict = verify_node_before_use(&none_url, &no_req_opts).await;
    assert!(!none_verdict.ok);
    assert!(none_verdict.reasons.iter().any(|r| r.contains("none")));

    let mut bad_ver = base_json.clone();
    bad_ver["release_version"] = serde_json::Value::String("9.9.9-evil".to_owned());
    let bad_ver_url = serve_one_attestation(bad_ver.to_string()).await?;
    assert!(!verify_node_before_use(&bad_ver_url, &opts).await.ok);

    let mut stripped = base_json;
    stripped["tee"] = serde_json::Value::Null;
    let stripped_url = serve_one_attestation(stripped.to_string()).await?;
    assert!(!verify_node_before_use(&stripped_url, &opts).await.ok);
    Ok(())
}
