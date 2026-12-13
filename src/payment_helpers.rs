//! Pure coin specifier, settlement rail, and amount validation helpers.

use crate::payment_types::CreatePaymentRequest;
use crate::pow::ClientError;

fn default_chain_for_asset(asset: &str) -> Option<&'static str> {
    match asset {
        "BTC" => Some("bitcoin"),
        "XMR" => Some("monero"),
        "ZEC" => Some("zcash"),
        "ETH" | "USDC" | "USDT" => Some("ethereum"),
        "SOL" => Some("solana"),
        "LTC" => Some("litecoin"),
        "BCH" => Some("bitcoincash"),
        "DOGE" => Some("dogecoin"),
        "BNB" => Some("bsc"),
        "POL" | "MATIC" => Some("polygon"),
        "AVAX" => Some("avalanche"),
        "TRX" => Some("tron"),
        "ARB" => Some("arbitrum"),
        "OP" => Some("optimism"),
        _ => None,
    }
}

pub(crate) fn resolve_coin_spec(
    coin: &str,
    chain_override: Option<&str>,
) -> Result<(String, String), ClientError> {
    let raw = coin.trim();
    if raw.is_empty() {
        return Err(ClientError::InvalidPayment(
            "coin ticker must not be empty".to_owned(),
        ));
    }
    let ovr = chain_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    if let Some((chain_part, asset_part)) = raw.split_once(':') {
        let parsed_chain = chain_part.trim().to_ascii_lowercase();
        let asset = asset_part.trim().to_ascii_uppercase();
        if parsed_chain.is_empty() || asset.is_empty() {
            return Err(ClientError::InvalidPayment(format!(
                "invalid coin specifier: {coin}"
            )));
        }
        return Ok((ovr.unwrap_or(parsed_chain), asset));
    }
    let asset = raw.to_ascii_uppercase();
    let chain = ovr.unwrap_or_else(|| {
        default_chain_for_asset(&asset).map_or_else(|| asset.to_ascii_lowercase(), str::to_owned)
    });
    Ok((chain, asset))
}

pub(crate) fn infer_settlement_rail(receive_asset: &str) -> &'static str {
    match receive_asset {
        "XMR" => "native_xmr",
        "USDC" => "private_usdc",
        _ => "universal_private",
    }
}

fn is_usd_stablecoin(asset: &str) -> bool {
    matches!(asset, "USDC" | "USDT" | "DAI" | "PYUSD" | "USDE")
}

pub(crate) fn resolve_payment_amount_in(
    req: &CreatePaymentRequest,
    src_asset: &str,
) -> Result<String, ClientError> {
    match (&req.amount_in, req.amount_usd) {
        (Some(_), Some(_)) => Err(ClientError::InvalidPayment(
            "provide either amount_in or deprecated amount_usd, not both".to_owned(),
        )),
        (Some(raw), None) => {
            let trimmed = raw.trim();
            if !is_positive_decimal(trimmed) {
                return Err(ClientError::InvalidPayment(
                    "amount_in must be a positive finite decimal in source-asset units".to_owned(),
                ));
            }
            Ok(trimmed.to_owned())
        }
        (None, Some(usd)) => {
            if !is_usd_stablecoin(src_asset) {
                return Err(ClientError::InvalidPayment(format!(
                    "amount_usd is only allowed for USD stablecoins (USDC, USDT, DAI, PYUSD, USDE); pass amount_in in source-asset units for {src_asset}"
                )));
            }
            if !usd.is_finite() || usd <= 0.0 {
                return Err(ClientError::InvalidPayment(
                    "amount_usd must be a positive finite number".to_owned(),
                ));
            }
            Ok(usd.to_string())
        }
        (None, None) => Err(ClientError::InvalidPayment(
            "amount_in must be provided in source-asset units".to_owned(),
        )),
    }
}

pub(crate) fn is_positive_decimal(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && trimmed
            .parse::<f64>()
            .is_ok_and(|v| v.is_finite() && v > 0.0)
}
