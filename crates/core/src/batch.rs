use crate::registry::{SupportedChain, CANONICAL_POOLS};
use crate::tx::address_from_private_key;
use alloy_primitives::Address;
use hmac::{Hmac, Mac};
use k256::elliptic_curve::ff::PrimeField;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{FieldBytes, NonZeroScalar, Scalar, SecretKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use std::collections::HashSet;
use zeroize::{Zeroize, Zeroizing};

type HmacSha512 = Hmac<Sha512>;

const PBKDF2_ITERATIONS: u32 = 2048;
const HARDENED_BIT: u32 = 0x8000_0000;
const BIP44_ETH_ACCOUNT_PATH: [u32; 4] = [0x8000_002C, 0x8000_003C, 0x8000_0000, 0];

const FAST_MIN_DELAY_SECS: u64 = 120;
const FAST_JITTER_SPAN_SECS: u64 = 600;

const RARE_INITIAL_MIN_JITTER_SECS: u64 = 60;
const RARE_INITIAL_MAX_JITTER_EXCL_SECS: u64 = 900;
const RARE_MIN_INTERVAL_SECS: u64 = 3_600;
const RARE_MAX_INTERVAL_SECS: u64 = 86_400;
const RARE_DEFAULT_INTERVAL_SECS: u64 = 14_400;
const RARE_MIN_FACTOR_BPS: u64 = 5_000;
const RARE_FACTOR_SPAN_BPS: u64 = 11_000;

const NATIVE_POOL_GAS_FLOOR: u64 = 400_000;
const ERC20_POOL_GAS_FLOOR: u64 = 480_000;
const GAS_LIMIT_ROUNDING_STEP: u64 = 10_000;
const PRIORITY_FEE_GRANULARITY_WEI: u128 = 10_000_000;
const PRIORITY_MIN_FACTOR_BPS: u64 = 9_200;
const PRIORITY_FACTOR_SPAN_BPS: u64 = 1_600;

const SCHEDULE_MODES_EXPLANATION: &str = "\
Withdrawal Batch Scheduling Modes:
Firing multiple Tornado Cash Classic withdrawals back-to-back creates an on-chain temporal cluster \
that can link otherwise independent notes to a single operator session, particularly in pools with \
infrequent organic traffic.

1. fast-session (ScheduleStrategy::FastSession):
   - Intended for active pools (such as 0.1 ETH or 1 ETH) or urgent single-sitting exits under the \
     2026-12-06 BN254 cryptographic advisory when keeping a host scheduled over days is impractical.
   - Item 0 is ready immediately at now_unix; each subsequent note adds a CSPRNG uniform + triangular \
     jitter delay in 120..=720 seconds (2 to 12 minutes) so transactions never land at fixed intervals.

2. rare-pool-spread (ScheduleStrategy::RarePoolSpread):
   - Intended for large-denomination or low-frequency pools (such as 10 ETH, 100 ETH, WBTC, or cDAI) \
     where several withdrawals within one hour would stand out sharply against sparse pool history.
   - Calibrates baseline spacing from recent on-chain withdrawal block gaps multiplied by average block \
     time (clamped to 1h..=24h, defaulting to 4h when fewer than 2 recent withdrawals are observed), \
     applies an initial 60..900s offset when queueing multiple notes, and randomizes every step by \
     0.5x..=1.6x via CSPRNG.
   - Persists staggered not_before timestamps in the encrypted vault so periodic `queue run` calls \
     execute only currently due notes and exit cleanly without keeping a long-lived daemon online.";

struct Bip32ExtendedKey {
    scalar: NonZeroScalar,
    chain_code: Zeroizing<[u8; 32]>,
}

impl Drop for Bip32ExtendedKey {
    fn drop(&mut self) {
        self.scalar.zeroize();
    }
}

fn pbkdf2_hmac_sha512_bip39(
    mnemonic: &str,
    passphrase: &str,
) -> Result<Zeroizing<[u8; 64]>, String> {
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    if !matches!(words.len(), 12 | 15 | 18 | 21 | 24) {
        return Err(format!(
            "invalid BIP-39 mnemonic word count {}: expected 12, 15, 18, 21, or 24 words",
            words.len()
        ));
    }

    let normalized = Zeroizing::new(words.join(" "));
    let salt = Zeroizing::new(format!("mnemonic{passphrase}"));

    let base_mac = HmacSha512::new_from_slice(normalized.as_bytes())
        .map_err(|_| "failed to initialize PBKDF2-HMAC-SHA512 key".to_string())?;

    let mut first_mac = base_mac.clone();
    first_mac.update(salt.as_bytes());
    first_mac.update(&1u32.to_be_bytes());
    let first_block = first_mac.finalize().into_bytes();

    let mut u_prev = Zeroizing::new([0u8; 64]);
    u_prev.copy_from_slice(first_block.as_slice());
    let mut output = Zeroizing::new(*u_prev);

    for _ in 1..PBKDF2_ITERATIONS {
        let mut iter_mac = base_mac.clone();
        iter_mac.update(&*u_prev);
        let next_block = iter_mac.finalize().into_bytes();
        u_prev.copy_from_slice(next_block.as_slice());
        for (acc, &byte) in output.iter_mut().zip(u_prev.iter()) {
            *acc ^= byte;
        }
    }

    Ok(output)
}

fn master_key_from_seed(seed: &[u8; 64]) -> Result<Bip32ExtendedKey, String> {
    let mut mac = HmacSha512::new_from_slice(b"Bitcoin seed")
        .map_err(|_| "failed to initialize BIP-32 master HMAC".to_string())?;
    mac.update(seed);
    let result = mac.finalize().into_bytes();

    let mut il = Zeroizing::new([0u8; 32]);
    let mut ir = Zeroizing::new([0u8; 32]);
    il.copy_from_slice(&result[0..32]);
    ir.copy_from_slice(&result[32..64]);

    let scalar: NonZeroScalar = Option::from(NonZeroScalar::from_repr(FieldBytes::from(*il)))
        .ok_or_else(|| "derived BIP-32 master key is zero or exceeds curve order".to_string())?;

    Ok(Bip32ExtendedKey {
        scalar,
        chain_code: ir,
    })
}

fn ckd_priv(parent: &Bip32ExtendedKey, index: u32) -> Result<Bip32ExtendedKey, String> {
    let parent_sk = SecretKey::from(&parent.scalar);
    let parent_bytes = Zeroizing::new(parent_sk.to_bytes());
    let mut data = Zeroizing::new([0u8; 37]);

    if (index & HARDENED_BIT) != 0 {
        data[0] = 0x00;
        data[1..33].copy_from_slice(parent_bytes.as_slice());
        data[33..37].copy_from_slice(&index.to_be_bytes());
    } else {
        let compressed_pub = parent_sk.public_key().to_encoded_point(true);
        let pub_bytes = compressed_pub.as_bytes();
        if pub_bytes.len() != 33 {
            return Err("unexpected SEC1 compressed public key length".to_string());
        }
        data[0..33].copy_from_slice(pub_bytes);
        data[33..37].copy_from_slice(&index.to_be_bytes());
    }

    let mut mac = HmacSha512::new_from_slice(&*parent.chain_code)
        .map_err(|_| "failed to initialize BIP-32 child HMAC".to_string())?;
    mac.update(&*data);
    let digest = mac.finalize().into_bytes();

    let mut il = Zeroizing::new([0u8; 32]);
    let mut ir = Zeroizing::new([0u8; 32]);
    il.copy_from_slice(&digest[0..32]);
    ir.copy_from_slice(&digest[32..64]);

    let il_scalar: Scalar = Option::from(Scalar::from_repr(FieldBytes::from(*il)))
        .ok_or_else(|| "BIP-32 child IL exceeds secp256k1 scalar order".to_string())?;
    let combined = Scalar::add(&il_scalar, parent.scalar.as_ref());
    let child_scalar: NonZeroScalar = Option::from(NonZeroScalar::new(combined))
        .ok_or_else(|| "BIP-32 derived child private scalar is zero".to_string())?;

    Ok(Bip32ExtendedKey {
        scalar: child_scalar,
        chain_code: ir,
    })
}

fn derive_eth_change_branch(mnemonic: &str, passphrase: &str) -> Result<Bip32ExtendedKey, String> {
    let seed = pbkdf2_hmac_sha512_bip39(mnemonic, passphrase)?;
    let mut current = master_key_from_seed(&seed)?;
    for step in BIP44_ETH_ACCOUNT_PATH {
        current = ckd_priv(&current, step)?;
    }
    Ok(current)
}

fn secret_bytes_from_ext_key(ext: &Bip32ExtendedKey) -> Zeroizing<[u8; 32]> {
    let sk = SecretKey::from(&ext.scalar);
    let fb = Zeroizing::new(sk.to_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(fb.as_slice());
    out
}

pub fn derive_eth_key_from_mnemonic(
    mnemonic: &str,
    passphrase: &str,
    index: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    if index >= HARDENED_BIT {
        return Err(format!(
            "BIP-44 address index {index} must be non-hardened (< {HARDENED_BIT})"
        ));
    }
    let change_branch = derive_eth_change_branch(mnemonic, passphrase)?;
    let leaf = ckd_priv(&change_branch, index)?;
    Ok(secret_bytes_from_ext_key(&leaf))
}

pub fn derive_eth_recipients_from_mnemonic(
    mnemonic: &str,
    passphrase: &str,
    start_index: u32,
    count: usize,
) -> Result<Vec<Address>, String> {
    if count == 0 {
        return Err("recipient derivation count must be at least 1".to_string());
    }
    let end_index = u64::from(start_index)
        .checked_add(count as u64)
        .ok_or_else(|| "recipient derivation index range overflowed".to_string())?;
    if end_index > u64::from(HARDENED_BIT) {
        return Err(format!(
            "BIP-44 derivation range {start_index}..{end_index} exceeds non-hardened index limit"
        ));
    }

    let change_branch = derive_eth_change_branch(mnemonic, passphrase)?;
    let mut recipients = Vec::with_capacity(count);
    for offset in 0..count {
        let child_idx = start_index + (offset as u32);
        let leaf = ckd_priv(&change_branch, child_idx)?;
        let sk_bytes = secret_bytes_from_ext_key(&leaf);
        let addr = address_from_private_key(&sk_bytes).map_err(|e| e.to_string())?;
        recipients.push(addr);
    }
    Ok(recipients)
}

pub fn validate_batch_recipients(recipients: &[Address]) -> Result<(), String> {
    if recipients.is_empty() {
        return Err("recipient batch must not be empty".to_string());
    }

    let mut seen = HashSet::with_capacity(recipients.len());
    for (idx, &addr) in recipients.iter().enumerate() {
        if addr == Address::ZERO {
            return Err(format!(
                "recipient at batch index {idx} is the zero address ({addr})"
            ));
        }
        if CANONICAL_POOLS.iter().any(|pool| pool.address == addr) {
            return Err(format!(
                "recipient {} at batch index {idx} matches a canonical Tornado Cash pool contract",
                addr.to_checksum(None)
            ));
        }
        if SupportedChain::ALL
            .iter()
            .any(|chain| chain.spec().router_address == addr)
        {
            return Err(format!(
                "recipient {} at batch index {idx} matches a canonical Tornado Cash router contract",
                addr.to_checksum(None)
            ));
        }
        if !seen.insert(addr) {
            return Err(format!(
                "duplicate recipient address {} at batch index {idx}: each note must use a distinct recipient",
                addr.to_checksum(None)
            ));
        }
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScheduleStrategy {
    FastSession,
    RarePoolSpread,
}

impl ScheduleStrategy {
    pub const fn as_str(self) -> &'static str {
        match self {
            ScheduleStrategy::FastSession => "fast-session",
            ScheduleStrategy::RarePoolSpread => "rare-pool-spread",
        }
    }

    pub fn parse(input: &str) -> Result<Self, String> {
        match input.trim().to_ascii_lowercase().as_str() {
            "fast" | "fast-session" | "fast_session" => Ok(ScheduleStrategy::FastSession),
            "spread" | "rare" | "rare-pool-spread" | "rare_pool_spread" => {
                Ok(ScheduleStrategy::RarePoolSpread)
            }
            other => Err(format!(
                "unknown schedule strategy '{other}': expected 'fast-session' or 'rare-pool-spread'"
            )),
        }
    }
}

pub fn explain_schedule_modes() -> &'static str {
    SCHEDULE_MODES_EXPLANATION
}

fn sample_uniform_u64<R: RngCore + ?Sized>(rng: &mut R, upper_exclusive: u64) -> u64 {
    if upper_exclusive <= 1 {
        return 0;
    }
    let mut buf = [0u8; 16];
    rng.fill_bytes(&mut buf);
    (u128::from_le_bytes(buf) % u128::from(upper_exclusive)) as u64
}

fn sample_blended_offset<R: RngCore + ?Sized>(rng: &mut R, max_inclusive: u64) -> u64 {
    if max_inclusive == 0 {
        return 0;
    }
    let half_a = max_inclusive / 2;
    let half_b = max_inclusive - half_a;
    let uniform_leg = sample_uniform_u64(rng, max_inclusive + 1);
    let tri_leg = sample_uniform_u64(rng, half_a + 1) + sample_uniform_u64(rng, half_b + 1);
    (uniform_leg + tri_leg) / 2
}

fn estimate_rare_pool_interval_secs(
    recent_withdrawal_blocks: &[u64],
    avg_block_time_secs: u64,
) -> u64 {
    if recent_withdrawal_blocks.len() < 2 {
        return RARE_DEFAULT_INTERVAL_SECS;
    }

    let mut sorted_blocks = recent_withdrawal_blocks.to_vec();
    sorted_blocks.sort_unstable();

    let mut deltas: Vec<u64> = sorted_blocks
        .windows(2)
        .map(|pair| pair[1].saturating_sub(pair[0]))
        .collect();
    deltas.sort_unstable();

    let mid = deltas.len() / 2;
    let median_blocks = if deltas.len() % 2 == 1 {
        deltas[mid]
    } else {
        (deltas[mid - 1].saturating_add(deltas[mid])) / 2
    };

    let block_secs = if avg_block_time_secs == 0 {
        12
    } else {
        avg_block_time_secs
    };

    median_blocks
        .saturating_mul(block_secs)
        .clamp(RARE_MIN_INTERVAL_SECS, RARE_MAX_INTERVAL_SECS)
}

pub fn compute_not_before_schedule<R: RngCore + ?Sized>(
    strategy: ScheduleStrategy,
    count: usize,
    now_unix: u64,
    recent_withdrawal_blocks: &[u64],
    avg_block_time_secs: u64,
    rng: &mut R,
) -> Vec<u64> {
    if count == 0 {
        return Vec::new();
    }

    let mut schedule = Vec::with_capacity(count);
    match strategy {
        ScheduleStrategy::FastSession => {
            let mut cursor = now_unix;
            schedule.push(cursor);
            for _ in 1..count {
                let step = FAST_MIN_DELAY_SECS + sample_blended_offset(rng, FAST_JITTER_SPAN_SECS);
                cursor = cursor.saturating_add(step);
                schedule.push(cursor);
            }
        }
        ScheduleStrategy::RarePoolSpread => {
            let initial_offset = if count > 1 {
                let span = RARE_INITIAL_MAX_JITTER_EXCL_SECS - RARE_INITIAL_MIN_JITTER_SECS;
                RARE_INITIAL_MIN_JITTER_SECS + sample_uniform_u64(rng, span)
            } else {
                0
            };
            let mut cursor = now_unix.saturating_add(initial_offset);
            schedule.push(cursor);

            let base_interval =
                estimate_rare_pool_interval_secs(recent_withdrawal_blocks, avg_block_time_secs);
            for _ in 1..count {
                let factor_bps =
                    RARE_MIN_FACTOR_BPS + sample_blended_offset(rng, RARE_FACTOR_SPAN_BPS);
                let step =
                    ((u128::from(base_interval) * u128::from(factor_bps)) / 10_000u128) as u64;
                cursor = cursor.saturating_add(step.max(1));
                schedule.push(cursor);
            }
        }
    }

    schedule
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlendedGasProfile {
    pub gas_limit: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
}

pub fn compute_blended_gas_profile<R: RngCore + ?Sized>(
    is_native_pool: bool,
    estimated_gas: u64,
    base_or_gas_price_wei: u128,
    network_priority_fee_wei: u128,
    rng: &mut R,
) -> BlendedGasProfile {
    let floor = if is_native_pool {
        NATIVE_POOL_GAS_FLOOR
    } else {
        ERC20_POOL_GAS_FLOOR
    };

    let padded = (u128::from(estimated_gas) * 125) / 100;
    let rounded_padded_u128 = padded
        .div_ceil(u128::from(GAS_LIMIT_ROUNDING_STEP))
        .saturating_mul(u128::from(GAS_LIMIT_ROUNDING_STEP));
    let rounded_padded = u64::try_from(rounded_padded_u128).unwrap_or(u64::MAX);
    let gas_limit = floor.max(rounded_padded);

    let max_priority_fee_per_gas = if network_priority_fee_wei == 0 {
        0
    } else {
        let factor_bps = u128::from(
            PRIORITY_MIN_FACTOR_BPS + sample_uniform_u64(rng, PRIORITY_FACTOR_SPAN_BPS + 1),
        );
        let jittered = network_priority_fee_wei.saturating_mul(factor_bps) / 10_000u128;
        let rounded = jittered
            .saturating_add(PRIORITY_FEE_GRANULARITY_WEI / 2)
            .div_euclid(PRIORITY_FEE_GRANULARITY_WEI)
            .saturating_mul(PRIORITY_FEE_GRANULARITY_WEI);
        rounded.max(PRIORITY_FEE_GRANULARITY_WEI)
    };

    let max_fee_per_gas = base_or_gas_price_wei
        .saturating_mul(2)
        .saturating_add(max_priority_fee_per_gas);

    BlendedGasProfile {
        gas_limit,
        max_priority_fee_per_gas,
        max_fee_per_gas,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    const ANVIL_MNEMONIC: &str = "test test test test test test test test test test test junk";

    #[test]
    fn bip39_bip44_standard_anvil_vector() {
        let k0 = derive_eth_key_from_mnemonic(ANVIL_MNEMONIC, "", 0).unwrap();
        let k1 = derive_eth_key_from_mnemonic(ANVIL_MNEMONIC, "", 1).unwrap();
        assert_eq!(
            hex::encode(*k0),
            "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
        );
        assert_eq!(
            hex::encode(*k1),
            "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
        );

        let addrs = derive_eth_recipients_from_mnemonic(ANVIL_MNEMONIC, "", 0, 2).unwrap();
        assert_eq!(addrs.len(), 2);
        assert_eq!(
            addrs[0],
            address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
        );
        assert_eq!(
            addrs[1],
            address!("70997970C51812dc3A010C7d01b50e0d17dc79C8")
        );
    }

    #[test]
    fn mnemonic_normalization_passphrase_and_validation_bounds() {
        let messy = "  test   test\ntest\ttest test  test test test test test test junk \n ";
        let clean_addrs = derive_eth_recipients_from_mnemonic(ANVIL_MNEMONIC, "", 2, 3).unwrap();
        let messy_addrs = derive_eth_recipients_from_mnemonic(messy, "", 2, 3).unwrap();
        assert_eq!(clean_addrs, messy_addrs);

        let pass_addrs =
            derive_eth_recipients_from_mnemonic(ANVIL_MNEMONIC, "extra-passphrase", 0, 2).unwrap();
        assert_ne!(
            pass_addrs[0],
            address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266")
        );

        assert!(derive_eth_key_from_mnemonic("", "", 0).is_err());
        assert!(derive_eth_key_from_mnemonic("test test junk", "", 0).is_err());
        assert!(derive_eth_key_from_mnemonic(ANVIL_MNEMONIC, "", HARDENED_BIT).is_err());
        assert!(derive_eth_recipients_from_mnemonic(ANVIL_MNEMONIC, "", 0, 0).is_err());
        assert!(
            derive_eth_recipients_from_mnemonic(ANVIL_MNEMONIC, "", HARDENED_BIT - 1, 2).is_err()
        );
    }

    #[test]
    fn batch_recipient_hygiene_rejects_unsafe_targets() {
        assert!(validate_batch_recipients(&[]).is_err());

        let fresh = derive_eth_recipients_from_mnemonic(ANVIL_MNEMONIC, "", 0, 4).unwrap();
        assert!(validate_batch_recipients(&fresh).is_ok());

        assert!(validate_batch_recipients(&[fresh[0], Address::ZERO]).is_err());
        assert!(validate_batch_recipients(&[fresh[0], fresh[1], fresh[0]]).is_err());

        let pool_addr = CANONICAL_POOLS[0].address;
        assert!(validate_batch_recipients(&[fresh[0], pool_addr]).is_err());

        let mainnet_router = SupportedChain::Mainnet.spec().router_address;
        assert!(validate_batch_recipients(&[fresh[0], mainnet_router]).is_err());

        let l2_router = SupportedChain::Arbitrum.spec().router_address;
        assert!(validate_batch_recipients(&[fresh[0], l2_router]).is_err());
    }

    #[test]
    fn schedule_advisor_modes_and_jitter_properties() {
        let explanation = explain_schedule_modes();
        assert!(explanation.lines().count() >= 10);
        assert!(explanation.contains("fast-session"));
        assert!(explanation.contains("rare-pool-spread"));
        assert!(explanation.contains("not_before"));
        assert!(explanation.contains("queue run"));

        assert_eq!(
            ScheduleStrategy::parse("fast-session").unwrap().as_str(),
            "fast-session"
        );
        assert_eq!(
            ScheduleStrategy::parse("rare-pool-spread")
                .unwrap()
                .as_str(),
            "rare-pool-spread"
        );
        assert!(ScheduleStrategy::parse("instant").is_err());

        let mut rng = StdRng::seed_from_u64(0x5EED_CAFE_1234_5678);
        let now = 1_765_000_000u64;

        assert!(compute_not_before_schedule(
            ScheduleStrategy::FastSession,
            0,
            now,
            &[],
            12,
            &mut rng
        )
        .is_empty());
        assert_eq!(
            compute_not_before_schedule(ScheduleStrategy::FastSession, 1, now, &[], 12, &mut rng),
            vec![now]
        );
        assert_eq!(
            compute_not_before_schedule(
                ScheduleStrategy::RarePoolSpread,
                1,
                now,
                &[],
                12,
                &mut rng
            ),
            vec![now]
        );

        let fast =
            compute_not_before_schedule(ScheduleStrategy::FastSession, 8, now, &[], 12, &mut rng);
        assert_eq!(fast.len(), 8);
        assert_eq!(fast[0], now);
        let fast_deltas: Vec<u64> = fast.windows(2).map(|w| w[1] - w[0]).collect();
        for &d in &fast_deltas {
            assert!((120..=720).contains(&d), "unexpected fast delta {d}");
        }
        let unique_fast: HashSet<u64> = fast_deltas.iter().copied().collect();
        assert!(unique_fast.len() > 1);

        let fallback_spread = compute_not_before_schedule(
            ScheduleStrategy::RarePoolSpread,
            6,
            now,
            &[19_000_000],
            12,
            &mut rng,
        );
        assert_eq!(fallback_spread.len(), 6);
        let init_jitter = fallback_spread[0] - now;
        assert!((60..900).contains(&init_jitter));
        let spread_deltas: Vec<u64> = fallback_spread.windows(2).map(|w| w[1] - w[0]).collect();
        for &d in &spread_deltas {
            assert!(
                (7_200..=23_040).contains(&d),
                "unexpected 4h-fallback spread delta {d}"
            );
        }
        let unique_spread: HashSet<u64> = spread_deltas.iter().copied().collect();
        assert!(unique_spread.len() > 1);

        let dense_blocks = [10_300u64, 10_000, 10_100, 10_200];
        let clamped_low = compute_not_before_schedule(
            ScheduleStrategy::RarePoolSpread,
            4,
            now,
            &dense_blocks,
            12,
            &mut rng,
        );
        for pair in clamped_low.windows(2) {
            let d = pair[1] - pair[0];
            assert!((1_800..=5_760).contains(&d));
        }

        let sparse_blocks = [100_000u64, 120_000, 145_000];
        let clamped_high = compute_not_before_schedule(
            ScheduleStrategy::RarePoolSpread,
            4,
            now,
            &sparse_blocks,
            12,
            &mut rng,
        );
        for pair in clamped_high.windows(2) {
            let d = pair[1] - pair[0];
            assert!((43_200..=138_240).contains(&d));
        }
    }

    #[test]
    fn blended_gas_profile_rounds_limits_and_jitters_priority_fees() {
        let mut rng = StdRng::seed_from_u64(0xBEEF_1122_3344_5566);
        let base_fee = 20_000_000_000u128;
        let tip = 1_500_000_000u128;

        let native_std = compute_blended_gas_profile(true, 290_000, base_fee, tip, &mut rng);
        assert_eq!(native_std.gas_limit, 400_000);
        assert_eq!(native_std.max_priority_fee_per_gas % 10_000_000, 0);
        assert!((1_380_000_000..=1_620_000_000).contains(&native_std.max_priority_fee_per_gas));
        assert_eq!(
            native_std.max_fee_per_gas,
            base_fee * 2 + native_std.max_priority_fee_per_gas
        );

        let erc20_std = compute_blended_gas_profile(false, 350_000, base_fee, tip, &mut rng);
        assert_eq!(erc20_std.gas_limit, 480_000);

        let elevated = compute_blended_gas_profile(true, 320_001, base_fee, tip, &mut rng);
        assert_eq!(elevated.gas_limit, 410_000);

        let elevated_erc20 = compute_blended_gas_profile(false, 405_000, base_fee, tip, &mut rng);
        assert_eq!(elevated_erc20.gas_limit, 510_000);

        let mut distinct_tips = HashSet::new();
        for _ in 0..24 {
            let prof = compute_blended_gas_profile(true, 300_000, base_fee, tip, &mut rng);
            assert_eq!(prof.max_priority_fee_per_gas % 10_000_000, 0);
            assert!((1_380_000_000..=1_620_000_000).contains(&prof.max_priority_fee_per_gas));
            distinct_tips.insert(prof.max_priority_fee_per_gas);
        }
        assert!(distinct_tips.len() > 1);

        let zero_tip = compute_blended_gas_profile(true, 280_000, base_fee, 0, &mut rng);
        assert_eq!(zero_tip.max_priority_fee_per_gas, 0);
        assert_eq!(zero_tip.max_fee_per_gas, base_fee * 2);

        let tiny_tip = compute_blended_gas_profile(true, 280_000, base_fee, 1_000_000, &mut rng);
        assert_eq!(tiny_tip.max_priority_fee_per_gas, 10_000_000);
        assert_eq!(tiny_tip.max_fee_per_gas, base_fee * 2 + 10_000_000);
    }
}
