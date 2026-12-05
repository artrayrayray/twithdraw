use twithdraw_core::registry::CANONICAL_POOLS;
use twithdraw_state_builder::EnvRpcError;
use twithdraw_test_kit::verify_all_canonical_pools_onchain;

#[tokio::test]
async fn cross_checks_every_canonical_pool_onchain() {
    match verify_all_canonical_pools_onchain().await {
        Ok(count) => assert_eq!(count, CANONICAL_POOLS.len()),
        Err(EnvRpcError::DotenvNotFound) => {}
        Err(other) => panic!("on-chain pool verification failed: {other}"),
    }
}
