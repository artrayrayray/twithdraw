#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

pub mod anvil_fork;
pub mod socks5h_stub;

use alloy_primitives::U256;
use alloy_sol_types::SolCall;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use twithdraw_core::contracts::ITornadoInstance;
use twithdraw_core::registry::{
    pools_for_chain, SupportedChain, MERKLE_TREE_HEIGHT, MIN_ROOT_HISTORY_SIZE, ZERO_LEAF_DECIMAL,
};
use twithdraw_state_builder::{ArchiveRpcClient, DotenvEndpoints, EnvRpcError};

pub struct MockHttpServer {
    pub addr: SocketAddr,
    task: JoinHandle<()>,
}

pub fn allocate_closed_local_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockHttpServer {
    pub async fn start<F>(handler: F) -> Self
    where
        F: Fn(String, String, Vec<u8>) -> (u16, String, Vec<u8>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock http");
        let addr = listener.local_addr().expect("mock http addr");
        let handler = Arc::new(handler);

        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let h_inner = Arc::clone(&h);
                        async move {
                            let method = req.method().to_string();
                            let path = req
                                .uri()
                                .path_and_query()
                                .map(|pq| pq.as_str().to_string())
                                .unwrap_or_else(|| "/".to_string());
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes().to_vec())
                                .unwrap_or_default();
                            let (status, content_type, out) = h_inner(method, path, body_bytes);
                            let resp = Response::builder()
                                .status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK))
                                .header("content-type", content_type)
                                .body(Full::new(Bytes::from(out)))
                                .unwrap();
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        Self { addr, task }
    }
}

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
