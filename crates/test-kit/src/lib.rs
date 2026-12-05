#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use alloy_primitives::U256;
use alloy_sol_types::SolCall;
use twithdraw_core::contracts::ITornadoInstance;
use twithdraw_core::registry::{
    pools_for_chain, SupportedChain, MERKLE_TREE_HEIGHT, MIN_ROOT_HISTORY_SIZE, ZERO_LEAF_DECIMAL,
};
use twithdraw_state_builder::{ArchiveRpcClient, DotenvEndpoints, EnvRpcError};

pub async fn verify_all_canonical_pools_onchain() -> Result<usize, EnvRpcError> {
    let endpoints = DotenvEndpoints::load_default()?;
    let expected_zero: U256 = ZERO_LEAF_DECIMAL.parse().expect("valid decimal zero leaf");
    let mut verified_count = 0usize;

    for chain in SupportedChain::ALL {
        let endpoint = endpoints.get_chain_rpc(chain)?;
        let client = ArchiveRpcClient::new(endpoint)?;
        let live_chain_id = client.chain_id().await?;
        assert_eq!(
            live_chain_id,
            chain.chain_id(),
            "RPC chain_id mismatch for {}",
            chain.slug()
        );

        let pools = pools_for_chain(chain.chain_id()).expect("valid supported chain");
        for pool in pools {
            let denom_raw = client
                .eth_call_latest(
                    pool.address,
                    ITornadoInstance::denominationCall {}.abi_encode().into(),
                )
                .await?;
            let denom = ITornadoInstance::denominationCall::abi_decode_returns(&denom_raw)
                .expect("decode denomination");
            assert_eq!(
                denom,
                pool.denomination_u256(),
                "denomination mismatch on {} {}",
                chain.slug(),
                pool.pool_slug()
            );

            let levels_raw = client
                .eth_call_latest(
                    pool.address,
                    ITornadoInstance::levelsCall {}.abi_encode().into(),
                )
                .await?;
            let levels = ITornadoInstance::levelsCall::abi_decode_returns(&levels_raw)
                .expect("decode levels");
            assert_eq!(
                levels,
                MERKLE_TREE_HEIGHT,
                "levels mismatch on {} {}",
                chain.slug(),
                pool.pool_slug()
            );

            let rhs_raw = client
                .eth_call_latest(
                    pool.address,
                    ITornadoInstance::ROOT_HISTORY_SIZECall {}
                        .abi_encode()
                        .into(),
                )
                .await?;
            let rhs = ITornadoInstance::ROOT_HISTORY_SIZECall::abi_decode_returns(&rhs_raw)
                .expect("decode ROOT_HISTORY_SIZE");
            assert!(
                rhs == 30 || rhs == 100,
                "unexpected ROOT_HISTORY_SIZE={rhs} (min {MIN_ROOT_HISTORY_SIZE}) on {} {}",
                chain.slug(),
                pool.pool_slug()
            );

            let zero_raw = client
                .eth_call_latest(
                    pool.address,
                    ITornadoInstance::ZERO_VALUECall {}.abi_encode().into(),
                )
                .await?;
            let zero_val = ITornadoInstance::ZERO_VALUECall::abi_decode_returns(&zero_raw)
                .expect("decode ZERO_VALUE");
            assert_eq!(
                zero_val,
                expected_zero,
                "ZERO_VALUE mismatch on {} {}",
                chain.slug(),
                pool.pool_slug()
            );

            let verifier_raw = client
                .eth_call_latest(
                    pool.address,
                    ITornadoInstance::verifierCall {}.abi_encode().into(),
                )
                .await?;
            let verifier_addr = ITornadoInstance::verifierCall::abi_decode_returns(&verifier_raw)
                .expect("decode verifier");
            assert!(
                !verifier_addr.is_zero(),
                "verifier is zero address on {} {}",
                chain.slug(),
                pool.pool_slug()
            );

            if let Some(expected_token) = pool.token_address {
                let token_raw = client
                    .eth_call_latest(
                        pool.address,
                        ITornadoInstance::tokenCall {}.abi_encode().into(),
                    )
                    .await?;
                let actual_token = ITornadoInstance::tokenCall::abi_decode_returns(&token_raw)
                    .expect("decode token");
                assert_eq!(
                    actual_token,
                    expected_token,
                    "token mismatch on {} {}",
                    chain.slug(),
                    pool.pool_slug()
                );
            }

            verified_count += 1;
        }
    }

    Ok(verified_count)
}
