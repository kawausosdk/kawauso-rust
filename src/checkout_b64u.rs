//! Zero-dependency RFC 4648 base64url encoder and decoder for checkout fragments.

use crate::pow::ClientError;

const B64U_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(crate) fn encode_base64url(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(B64U_TABLE[usize::from(b0 >> 2)] as char);
        out.push(B64U_TABLE[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
        if chunk.len() > 1 {
            out.push(B64U_TABLE[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char);
        }
        if chunk.len() > 2 {
            out.push(B64U_TABLE[usize::from(b2 & 0x3f)] as char);
        }
    }
    out
}

fn b64u_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

pub(crate) fn decode_base64url(input: &str) -> Result<Vec<u8>, ClientError> {
    let bytes = input.trim().trim_end_matches('=').as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return Err(ClientError::InvalidPayment(
            "invalid base64url checkout fragment".to_owned(),
        ));
    }
    let bad = || ClientError::InvalidPayment("invalid base64url character".to_owned());
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    for chunk in bytes.chunks(4) {
        let a = b64u_val(chunk[0]).ok_or_else(bad)?;
        let b = b64u_val(chunk[1]).ok_or_else(bad)?;
        out.push((a << 2) | (b >> 4));
        if let Some(&c_byte) = chunk.get(2) {
            let c = b64u_val(c_byte).ok_or_else(bad)?;
            out.push((b << 4) | (c >> 2));
            if let Some(&d_byte) = chunk.get(3) {
                let d = b64u_val(d_byte).ok_or_else(bad)?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}
