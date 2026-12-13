//! Hardware TEE quote base64 decoding and structural/policy validation (AMD SEV-SNP / Intel TDX).

/// Minimum byte length of an AMD SEV-SNP attestation report (`0x4A0` = 1184 bytes).
pub const SEV_SNP_REPORT_MIN_LEN: usize = 1184;
/// Minimum byte length of an Intel TDX DCAP Quote v4.
pub const TDX_QUOTE_MIN_LEN: usize = 1020;
const TDX_TEE_TYPE: u32 = 0x0000_0081;

/// Extracted fields from a structurally validated hardware TEE quote payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTeeQuote {
    pub raw: Vec<u8>,
    pub report_data: [u8; 32],
    pub measurement: [u8; 48],
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict standard Base64 decoder (zero external crate dependencies).
pub(crate) fn decode_base64_strict(input: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = input.trim().as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err("invalid TEE quote_b64 base64 encoding");
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let chunks = bytes.chunks_exact(4);
    let total_chunks = chunks.len();
    for (idx, chunk) in chunks.enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = b64_val(chunk[0]).ok_or("invalid TEE quote_b64 base64 encoding")?;
        let b = b64_val(chunk[1]).ok_or("invalid TEE quote_b64 base64 encoding")?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err("invalid TEE quote_b64 base64 encoding");
            }
            continue;
        }
        let c = b64_val(chunk[2]).ok_or("invalid TEE quote_b64 base64 encoding")?;
        out.push((b << 4) | (c >> 2));
        if chunk[3] == b'=' {
            if !is_last {
                return Err("invalid TEE quote_b64 base64 encoding");
            }
            continue;
        }
        let d = b64_val(chunk[3]).ok_or("invalid TEE quote_b64 base64 encoding")?;
        out.push((c << 6) | d);
    }
    Ok(out)
}

/// Decode `quote_b64` and validate hardware quote offsets, debug policy flags, and signature bytes.
///
/// # Errors
/// Returns a static diagnostic string on `kind == "none"`, invalid base64, debug enabled,
/// missing signature bytes, or malformed quote structure.
pub fn parse_and_validate_tee_quote(
    kind: &str,
    quote_b64: &str,
) -> Result<ParsedTeeQuote, &'static str> {
    match kind {
        "amd_sev_snp" => {
            let raw = decode_base64_strict(quote_b64)?;
            parse_sev_snp_report(raw)
        }
        "intel_tdx" => {
            let raw = decode_base64_strict(quote_b64)?;
            parse_tdx_quote(raw)
        }
        _ => Err("TEE kind 'none' or unknown is not allowed when tee is present"),
    }
}

fn parse_sev_snp_report(raw: Vec<u8>) -> Result<ParsedTeeQuote, &'static str> {
    if raw.len() < SEV_SNP_REPORT_MIN_LEN {
        return Err("invalid AMD SEV-SNP report length");
    }
    let version = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if version != 2 {
        return Err("unsupported AMD SEV-SNP report version");
    }
    let policy = u64::from_le_bytes([
        raw[0x08], raw[0x09], raw[0x0A], raw[0x0B], raw[0x0C], raw[0x0D], raw[0x0E], raw[0x0F],
    ]);
    if (policy & (1_u64 << 19)) != 0 {
        return Err("AMD SEV-SNP debug policy bit must be 0");
    }
    let sig_r = &raw[0x2A0..0x2E8];
    let sig_s = &raw[0x2E8..0x330];
    if sig_r.iter().all(|&b| b == 0) || sig_s.iter().all(|&b| b == 0) {
        return Err("AMD SEV-SNP report signature bytes missing");
    }
    let mut report_data = [0_u8; 32];
    report_data.copy_from_slice(&raw[0x50..0x70]);
    let mut measurement = [0_u8; 48];
    measurement.copy_from_slice(&raw[0x90..0xC0]);
    Ok(ParsedTeeQuote {
        raw,
        report_data,
        measurement,
    })
}

fn parse_tdx_quote(raw: Vec<u8>) -> Result<ParsedTeeQuote, &'static str> {
    if raw.len() < TDX_QUOTE_MIN_LEN {
        return Err("invalid Intel TDX quote length");
    }
    let version = u16::from_le_bytes([raw[0], raw[1]]);
    let tee_type = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if version != 4 || tee_type != TDX_TEE_TYPE {
        return Err("invalid Intel TDX quote header");
    }
    let td_attributes = u64::from_le_bytes([
        raw[168], raw[169], raw[170], raw[171], raw[172], raw[173], raw[174], raw[175],
    ]);
    if (td_attributes & 1) != 0 {
        return Err("Intel TDX debug attribute bit must be 0");
    }
    let sig_len = usize::try_from(u32::from_le_bytes([raw[632], raw[633], raw[634], raw[635]]))
        .map_err(|_| "corrupt Intel TDX signature length")?;
    let sig_end = 636_usize.saturating_add(sig_len);
    if sig_len < 64 || raw.len() < sig_end {
        return Err("truncated Intel TDX quote signature");
    }
    if raw[636..sig_end].iter().all(|&b| b == 0) {
        return Err("Intel TDX quote signature bytes missing");
    }
    let mut measurement = [0_u8; 48];
    measurement.copy_from_slice(&raw[184..232]);
    let mut report_data = [0_u8; 32];
    report_data.copy_from_slice(&raw[568..600]);
    Ok(ParsedTeeQuote {
        raw,
        report_data,
        measurement,
    })
}
