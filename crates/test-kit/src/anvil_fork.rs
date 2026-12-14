use crate::allocate_closed_local_port;
use alloy_primitives::{address, Address, Bytes, B256, U256};
use alloy_sol_types::{sol, SolCall};
use reqwest::Client;
use serde_json::Value;
use std::net::SocketAddr;
use std::process::Child;
use std::time::Duration;
use twithdraw_core::registry::{PoolSpec, RouterKind, SupportedChain};
use twithdraw_state_builder::DotenvEndpoints;

pub const ANVIL_DEFAULT_SENDER: Address = address!("f39Fd6e51aad88F6F4ce6aB8827279cffFb92266");
pub const ANVIL_DEFAULT_PRIVATE_KEY_HEX: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
pub const ANVIL_SECOND_SENDER: Address = address!("70997970C51812dc3A010C7d01b50e0d17dc79C8");
pub const ANVIL_SECOND_PRIVATE_KEY_HEX: &str =
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

sol! {
    interface ITestRouterDeposit {
        function deposit(address tornado, bytes32 commitment, bytes encryptedNote) external payable;
    }

    interface IERC20Test {
        function approve(address spender, uint256 amount) external returns (bool);
        function balanceOf(address account) external view returns (uint256);
    }
}

pub struct AnvilFork {
    pub addr: SocketAddr,
    pub rpc_url: String,
    http: Client,
    child: Child,
}

impl Drop for AnvilFork {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl AnvilFork {
    pub async fn start(chain: SupportedChain, fork_block: Option<u64>) -> Self {
        let endpoints = DotenvEndpoints::load_default().expect("load .env for anvil fork");
        let port = allocate_closed_local_port();
        let child = endpoints
            .spawn_anvil_fork(chain, port, fork_block)
            .expect("spawn anvil fork");
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let rpc_url = format!("http://127.0.0.1:{port}");
        let http = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();

        let fork = Self {
            addr,
            rpc_url,
            http,
            child,
        };
        fork.wait_ready(chain.chain_id()).await;
        fork
    }

    async fn wait_ready(&self, expected_chain_id: u64) {
        for _ in 0..120 {
            if let Ok(val) = self.rpc_call("eth_chainId", serde_json::json!([])).await {
                if let Some(hex_id) = val.as_str() {
                    let cid = u64::from_str_radix(hex_id.trim_start_matches("0x"), 16).unwrap_or(0);
                    if cid == expected_chain_id {
                        return;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("anvil fork failed to become ready in time");
    }

    pub async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, String> {
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let resp: Value = self
            .http
            .post(&self.rpc_url)
            .json(&req)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;
        if let Some(err) = resp.get("error") {
            return Err(err.to_string());
        }
        Ok(resp["result"].clone())
    }

    pub async fn set_balance(&self, account: Address, wei: U256) {
        self.rpc_call(
            "anvil_setBalance",
            serde_json::json!([format!("{account:#x}"), format!("{wei:#x}")]),
        )
        .await
        .expect("anvil_setBalance");
    }

    pub async fn impersonate_account(&self, account: Address) {
        self.rpc_call(
            "anvil_impersonateAccount",
            serde_json::json!([format!("{account:#x}")]),
        )
        .await
        .expect("anvil_impersonateAccount");
    }

    pub async fn get_eth_balance(&self, account: Address) -> U256 {
        let res = self
            .rpc_call(
                "eth_getBalance",
                serde_json::json!([format!("{account:#x}"), "latest"]),
            )
            .await
            .expect("eth_getBalance");
        let hex_s = res.as_str().unwrap().trim_start_matches("0x");
        U256::from_str_radix(hex_s, 16).unwrap()
    }

    pub async fn get_erc20_balance(&self, token: Address, account: Address) -> U256 {
        let data = IERC20Test::balanceOfCall { account }.abi_encode();
        let res = self
            .rpc_call(
                "eth_call",
                serde_json::json!([
                    {
                        "to": format!("{token:#x}"),
                        "data": format!("0x{}", hex::encode(data)),
                    },
                    "latest"
                ]),
            )
            .await
            .expect("erc20 balanceOf");
        let raw = hex::decode(res.as_str().unwrap().trim_start_matches("0x")).unwrap();
        IERC20Test::balanceOfCall::abi_decode_returns(&raw).unwrap()
    }

    pub async fn mine_blocks(&self, count: u64) {
        self.rpc_call("anvil_mine", serde_json::json!([format!("0x{count:x}")]))
            .await
            .expect("anvil_mine");
    }

    pub fn send_tx_blocking_on_url(
        rpc_url: &str,
        from: Address,
        to: Address,
        calldata: &[u8],
    ) -> String {
        let url_owned = rpc_url.to_string();
        let data_hex = format!("0x{}", hex::encode(calldata));
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let client = Client::new();
                let req = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "eth_sendTransaction",
                    "params": [{
                        "from": format!("{from:#x}"),
                        "to": format!("{to:#x}"),
                        "data": data_hex,
                        "gas": "0xc0000"
                    }]
                });
                let resp: Value = client
                    .post(&url_owned)
                    .json(&req)
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                resp["result"]
                    .as_str()
                    .expect("tx hash from anvil")
                    .to_string()
            })
        })
        .join()
        .unwrap()
    }

    pub async fn deposit_native_on_router(
        &self,
        chain: SupportedChain,
        pool: &PoolSpec,
        commitment: B256,
        encrypted_note: Bytes,
    ) -> B256 {
        assert!(pool.is_native());
        let denom = pool.denomination_u256();
        self.set_balance(
            ANVIL_DEFAULT_SENDER,
            denom + U256::from(10_000_000_000_000_000_000u128),
        )
        .await;

        let router = chain.spec().router_address;
        let calldata = match chain.spec().router_kind {
            RouterKind::MainnetRouter | RouterKind::ProxyLight => ITestRouterDeposit::depositCall {
                tornado: pool.address,
                commitment,
                encryptedNote: encrypted_note,
            }
            .abi_encode(),
        };

        let tx_res = self
            .rpc_call(
                "eth_sendTransaction",
                serde_json::json!([{
                    "from": format!("{ANVIL_DEFAULT_SENDER:#x}"),
                    "to": format!("{router:#x}"),
                    "value": format!("{denom:#x}"),
                    "data": format!("0x{}", hex::encode(calldata)),
                    "gas": "0x186a00"
                }]),
            )
            .await
            .expect("eth_sendTransaction deposit");

        let tx_hash: B256 = tx_res.as_str().unwrap().parse().unwrap();
        for _ in 0..50 {
            let receipt = self
                .rpc_call(
                    "eth_getTransactionReceipt",
                    serde_json::json!([format!("{tx_hash:#x}")]),
                )
                .await
                .expect("deposit receipt");
            if !receipt.is_null() {
                assert_eq!(receipt["status"].as_str(), Some("0x1"), "deposit reverted");
                return tx_hash;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("timed out waiting for deposit tx receipt on anvil");
    }
}
