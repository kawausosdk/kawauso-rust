//! High-level one-call payment creation on [`crate::KawausoClient`].

use crate::client::KawausoClient;
use crate::payment_helpers::{
    infer_settlement_rail, is_positive_decimal, resolve_coin_spec, resolve_payment_amount_in,
};
use crate::payment_types::{CreatePaymentRaw, CreatePaymentRequest, CreatePaymentResult};
use crate::pow::ClientError;
use crate::types::{BuildSwapRequest, QuoteRequest};

impl KawausoClient {
    /// Auto-verify node integrity (cached), quote best route, check fee caps, and build swap.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input, attestation failure, fee cap violation, or API error.
    pub async fn create_payment(
        &self,
        req: &CreatePaymentRequest,
    ) -> Result<CreatePaymentResult, ClientError> {
        let (src_chain, src_asset) = resolve_coin_spec(&req.pay_coin, req.pay_chain.as_deref())?;
        let (dst_chain, dst_asset) =
            resolve_coin_spec(&req.receive_coin, req.receive_chain.as_deref())?;
        let dest = match req.to_address.trim() {
            "" => self
                .default_payout_addresses
                .get(&dst_asset)
                .map_or("", String::as_str),
            explicit => explicit,
        };
        if dest.is_empty() {
            return Err(ClientError::InvalidPayment(
                "to_address must not be empty".to_owned(),
            ));
        }
        let amount_in = resolve_payment_amount_in(req, &src_asset)?;
        let mode = req
            .mode
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("stream");
        if mode != "stream" && mode != "deep_pool" {
            return Err(ClientError::InvalidPayment(format!(
                "unsupported mode: {mode}"
            )));
        }
        let max_fee_bps = req.max_fee_bps.unwrap_or(500);

        let quote = self
            .get_quotes(&QuoteRequest {
                source_chain: src_chain,
                source_asset: src_asset.clone(),
                destination_chain: dst_chain,
                destination_asset: dst_asset.clone(),
                amount_in,
                settlement_rail: infer_settlement_rail(&dst_asset).to_owned(),
                mode: mode.to_owned(),
                slippage_bps: req.slippage_bps,
                privacy_pool: req.privacy_pool.clone(),
                allow_custodial_exchanges: req.allow_custodial_exchanges,
            })
            .await?;

        if mode == "deep_pool"
            && !req.acknowledge_deep_pool
            && let Some(disclosure) = quote.deep_pool_disclosure.as_ref()
            && disclosure.requires_acknowledgment
        {
            return Err(ClientError::DeepPoolAcknowledgmentRequired {
                request_id: quote.request_id.clone(),
                disclosure: Box::new(disclosure.clone()),
            });
        }

        let best = quote
            .best
            .as_ref()
            .or_else(|| quote.candidates.first())
            .ok_or(ClientError::NoRoutesAvailable)?;
        let total_fee = best
            .affiliate_fee_bps
            .saturating_add(best.pool_protocol_fee_bps.unwrap_or(0));
        if total_fee > max_fee_bps {
            return Err(ClientError::QuoteRejected(format!(
                "total fee ({total_fee} bps) exceeds max_fee_bps ({max_fee_bps})"
            )));
        }
        if !is_positive_decimal(&best.min_amount_out) {
            return Err(ClientError::QuoteRejected(
                "min_amount_out must be positive".to_owned(),
            ));
        }

        let swap = self
            .build_swap(&BuildSwapRequest {
                request_id: quote.request_id.clone(),
                route_id: best.route_id.clone(),
                destination_address: dest.to_owned(),
                refund_address: req.refund_address.clone(),
                stealth_meta_address: req.stealth_meta_address.clone(),
                mode: mode.to_owned(),
                privacy_pool: req.privacy_pool.clone(),
                acknowledge_deep_pool: req.acknowledge_deep_pool,
            })
            .await?;

        Ok(CreatePaymentResult {
            swap_id: swap.swap_id.clone(),
            deposit_address: swap.deposit_address.clone(),
            pay_coin: src_asset,
            expected_amount_in: swap.expected_amount_in.clone(),
            min_amount_out: swap.min_amount_out.clone(),
            expires_at_unix: swap.expires_at_unix,
            raw: CreatePaymentRaw { quote, swap },
        })
    }
}
