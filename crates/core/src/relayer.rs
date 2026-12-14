use crate::contracts::RelayerData;
use crate::error::CoreError;
use crate::registry::{PoolSpec, MIN_RELAYER_STAKE_TORN_WEI};
use alloy_primitives::{Address, U256};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifiedRegistryRelayer {
    pub ens_name: String,
    pub relayer_address: Address,
    pub stake_balance_wei: U256,
    pub hostname: String,
    pub base_url: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RelayerHealthField {
    #[serde(default)]
    pub status: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RelayerStatusPayload {
    #[serde(rename = "rewardAccount")]
    pub reward_account: String,
    #[serde(rename = "netId")]
    pub net_id: serde_json::Value,
    #[serde(rename = "tornadoServiceFee")]
    pub tornado_service_fee: f64,
    #[serde(rename = "ethPrices", default)]
    pub eth_prices: HashMap<String, String>,
    #[serde(rename = "currentQueue", default)]
    pub current_queue: Option<u64>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub health: Option<RelayerHealthField>,
}

#[derive(Debug, Clone)]
pub struct VerifiedRelayerQuote {
    pub ens_name: String,
    pub base_url: String,
    pub reward_account: Address,
    pub stake_balance_wei: U256,
    pub service_fee_percent: f64,
    pub total_fee_pool_units: U256,
    pub effective_fee_bps: u32,
}

pub fn validate_aggregator_relayer(
    ens_name: &str,
    registered_addr: Address,
    agg_data: &RelayerData,
    subdomain_idx: usize,
) -> Option<QualifiedRegistryRelayer> {
    if !agg_data.isRegistered {
        return None;
    }
    if agg_data.owner != registered_addr {
        return None;
    }
    let min_stake = U256::from(MIN_RELAYER_STAKE_TORN_WEI);
    if agg_data.balance < min_stake {
        return None;
    }

    let mainnet_record = agg_data.records.first()?.trim();
    let target_record = agg_data.records.get(subdomain_idx)?.trim();
    if mainnet_record.is_empty() || target_record.is_empty() {
        return None;
    }
    if target_record.contains("://") || target_record.contains('/') || target_record.contains(' ') {
        return None;
    }

    let scheme = if target_record.to_ascii_lowercase().ends_with(".onion") {
        "http"
    } else {
        "https"
    };
    let base_url = format!("{scheme}://{target_record}/");

    Some(QualifiedRegistryRelayer {
        ens_name: ens_name.to_string(),
        relayer_address: registered_addr,
        stake_balance_wei: agg_data.balance,
        hostname: target_record.to_string(),
        base_url,
    })
}

pub fn normalize_relayer_base_url(raw_url: &str) -> Result<String, CoreError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(CoreError::RelayerInvalidStatus("empty relayer URL".into()));
    }
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else if trimmed.to_ascii_lowercase().ends_with(".onion") {
        format!("http://{trimmed}")
    } else {
        format!("https://{trimmed}")
    };
    let mut normalized = with_scheme.trim_end_matches('/').to_string();
    normalized.push('/');
    Ok(normalized)
}

#[allow(clippy::too_many_arguments)]
pub fn validate_relayer_status_and_quote(
    ens_name: &str,
    base_url: &str,
    expected_chain_id: u64,
    registered_owner: Option<Address>,
    stake_balance_wei: U256,
    status: &RelayerStatusPayload,
    pool: &PoolSpec,
    gas_price_wei: u128,
    refund_wei: U256,
    max_fee_bps: u32,
) -> Result<VerifiedRelayerQuote, CoreError> {
    let reported_net_id = match &status.net_id {
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| CoreError::RelayerInvalidStatus("invalid netId".into()))?,
        serde_json::Value::String(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| CoreError::RelayerInvalidStatus("invalid netId string".into()))?,
        _ => return Err(CoreError::RelayerInvalidStatus("missing netId".into())),
    };
    if reported_net_id != expected_chain_id {
        return Err(CoreError::RelayerInvalidStatus(format!(
            "wrong netId: expected {expected_chain_id}, got {reported_net_id}"
        )));
    }

    if let Some(q) = status.current_queue {
        if q > 5 {
            return Err(CoreError::RelayerInvalidStatus(format!(
                "relayer queue overloaded ({q})"
            )));
        }
    }

    if let Some(ref h) = status.health {
        match &h.status {
            Some(serde_json::Value::Bool(false)) => {
                return Err(CoreError::RelayerInvalidStatus(
                    "relayer health=false".into(),
                ))
            }
            Some(serde_json::Value::String(s)) if s.eq_ignore_ascii_case("false") => {
                return Err(CoreError::RelayerInvalidStatus(
                    "relayer health=false".into(),
                ))
            }
            _ => {}
        }
    }

    let reward_account = Address::from_str(status.reward_account.trim())
        .map_err(|_| CoreError::RelayerInvalidStatus("invalid rewardAccount".into()))?;
    if reward_account.is_zero() {
        return Err(CoreError::RelayerInvalidStatus("zero rewardAccount".into()));
    }

    if expected_chain_id == 1 {
        if let Some(expected_owner) = registered_owner {
            if reward_account != expected_owner {
                return Err(CoreError::RelayerInvalidStatus(
                    "Mainnet rewardAccount does not match registered relayer owner".into(),
                ));
            }
        }
    }

    if !status.tornado_service_fee.is_finite()
        || status.tornado_service_fee < 0.0
        || status.tornado_service_fee >= 100.0
    {
        return Err(CoreError::RelayerInvalidStatus(
            "invalid tornadoServiceFee".into(),
        ));
    }

    let total_fee = compute_classic_ui_fee(
        pool,
        status.tornado_service_fee,
        &status.eth_prices,
        gas_price_wei,
        refund_wei,
    )?;

    let denom = pool.denomination_u256();
    if total_fee >= denom {
        return Err(CoreError::RelayerFeeTooHigh {
            quoted_bps: 10_000,
            max_bps: max_fee_bps,
        });
    }

    let quoted_bps_u256 = (total_fee
        .saturating_mul(U256::from(10_000u64))
        .saturating_add(denom - U256::from(1u64)))
        / denom;
    let quoted_bps = u32::try_from(quoted_bps_u256).unwrap_or(10_000);
    if quoted_bps > max_fee_bps {
        return Err(CoreError::RelayerFeeTooHigh {
            quoted_bps,
            max_bps: max_fee_bps,
        });
    }

    Ok(VerifiedRelayerQuote {
        ens_name: ens_name.to_string(),
        base_url: base_url.to_string(),
        reward_account,
        stake_balance_wei,
        service_fee_percent: status.tornado_service_fee,
        total_fee_pool_units: total_fee,
        effective_fee_bps: quoted_bps,
    })
}

pub fn compute_classic_ui_fee(
    pool: &PoolSpec,
    service_fee_percent: f64,
    eth_prices: &HashMap<String, String>,
    gas_price_wei: u128,
    refund_wei: U256,
) -> Result<U256, CoreError> {
    let denom = pool.denomination_u256();
    let ppm = (service_fee_percent * 10_000.0).round() as u64;
    let service_fee = denom.saturating_mul(U256::from(ppm)) / U256::from(1_000_000u64);

    let est_gas_units: u128 = if pool.is_native() { 380_000 } else { 440_000 };
    let gas_cost_native_wei =
        U256::from(gas_price_wei.saturating_mul(est_gas_units)).saturating_add(refund_wei);

    let network_fee_in_pool_units = if pool.is_native() {
        gas_cost_native_wei
    } else {
        let price_str = eth_prices
            .get(pool.currency)
            .or_else(|| eth_prices.get(&pool.currency.to_ascii_lowercase()))
            .ok_or_else(|| {
                CoreError::RelayerInvalidStatus(format!(
                    "missing ethPrices entry for {}",
                    pool.currency
                ))
            })?;
        let token_eth_price_wei = parse_u256_dec_or_hex(price_str).ok_or_else(|| {
            CoreError::RelayerInvalidStatus(format!(
                "invalid ethPrices value for {}",
                pool.currency
            ))
        })?;
        if token_eth_price_wei.is_zero() {
            return Err(CoreError::RelayerInvalidStatus(
                "zero token price in ethPrices".into(),
            ));
        }
        let unit_scale = U256::from(10u64).pow(U256::from(pool.decimals));
        gas_cost_native_wei
            .saturating_mul(unit_scale)
            .div_ceil(token_eth_price_wei)
    };

    Ok(service_fee.saturating_add(network_fee_in_pool_units))
}

fn parse_u256_dec_or_hex(raw: &str) -> Option<U256> {
    let t = raw.trim();
    if let Some(hex_part) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        U256::from_str_radix(hex_part, 16).ok()
    } else {
        U256::from_str(t).ok()
    }
}

pub fn calculate_selection_score(quote: &VerifiedRelayerQuote, chain_id: u64) -> u128 {
    let (min_fee, max_fee) = if chain_id == 1 {
        (0.33_f64, 0.53_f64)
    } else {
        (0.01_f64, 0.30_f64)
    };

    let stake_torn_milli: f64 = {
        let milli = quote.stake_balance_wei / U256::from(1_000_000_000_000_000u64);
        u128::try_from(milli).unwrap_or(1_000_000) as f64
    }
    .max(1_000.0);

    let fee = quote.service_fee_percent.max(min_fee);
    let multiplier = if fee >= max_fee {
        0.05
    } else {
        let ratio = (fee - min_fee) / (max_fee - min_fee);
        (1.0 - ratio * ratio).max(0.05)
    };

    ((stake_torn_milli * multiplier).round() as u128).max(1)
}

pub fn pick_weighted_relayer<'a, R: RngCore + ?Sized>(
    quotes: &'a [VerifiedRelayerQuote],
    chain_id: u64,
    rng: &mut R,
) -> Option<&'a VerifiedRelayerQuote> {
    if quotes.is_empty() {
        return None;
    }
    let weights: Vec<u128> = quotes
        .iter()
        .map(|q| calculate_selection_score(q, chain_id))
        .collect();
    let total: u128 = weights.iter().copied().sum();
    if total == 0 {
        return quotes.first();
    }

    let mut rand_bytes = [0u8; 16];
    rng.fill_bytes(&mut rand_bytes);
    let mut ticket = u128::from_le_bytes(rand_bytes) % total;

    for (idx, w) in weights.into_iter().enumerate() {
        if ticket < w {
            return Some(&quotes[idx]);
        }
        ticket -= w;
    }
    quotes.last()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::find_pool;
    use alloy_primitives::address;

    #[test]
    fn validates_relayer_quotes_and_rejects_excessive_fees_or_bad_price() {
        let pool_eth = find_pool(1, "eth", "1").unwrap();
        let owner = address!("1111111111111111111111111111111111111111");
        let good_status = RelayerStatusPayload {
            reward_account: owner.to_checksum(None),
            net_id: serde_json::json!(1),
            tornado_service_fee: 0.35,
            eth_prices: HashMap::new(),
            current_queue: Some(1),
            version: Some("5.0.0".into()),
            health: None,
        };

        let quote = validate_relayer_status_and_quote(
            "good.eth",
            "https://relayer.example.org/",
            1,
            Some(owner),
            U256::from(100_000_000_000_000_000_000u128),
            &good_status,
            pool_eth,
            10_000_000_000,
            U256::ZERO,
            150,
        )
        .unwrap();
        assert!(quote.effective_fee_bps <= 150);

        let gouging_status = RelayerStatusPayload {
            tornado_service_fee: 5.0,
            ..good_status.clone()
        };
        assert!(matches!(
            validate_relayer_status_and_quote(
                "gouge.eth",
                "https://gouge.example.org/",
                1,
                Some(owner),
                U256::from(100_000_000_000_000_000_000u128),
                &gouging_status,
                pool_eth,
                10_000_000_000,
                U256::ZERO,
                150,
            ),
            Err(CoreError::RelayerFeeTooHigh { .. })
        ));

        let pool_dai = find_pool(1, "dai", "100").unwrap();
        let mut manipulated_prices = HashMap::new();
        manipulated_prices.insert("dai".into(), "1".into());
        let bad_price_status = RelayerStatusPayload {
            eth_prices: manipulated_prices,
            ..good_status
        };
        assert!(matches!(
            validate_relayer_status_and_quote(
                "badprice.eth",
                "https://badprice.example.org/",
                1,
                Some(owner),
                U256::from(100_000_000_000_000_000_000u128),
                &bad_price_status,
                pool_dai,
                10_000_000_000,
                U256::ZERO,
                200,
            ),
            Err(CoreError::RelayerFeeTooHigh { .. })
        ));
    }
}
