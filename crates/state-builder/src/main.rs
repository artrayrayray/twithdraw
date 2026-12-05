use std::process::ExitCode;
use twithdraw_core::registry::SupportedChain;
use twithdraw_state_builder::{ArchiveRpcClient, DotenvEndpoints};

#[tokio::main]
async fn main() -> ExitCode {
    let endpoints = match DotenvEndpoints::load_default() {
        Ok(ep) => ep,
        Err(err) => {
            eprintln!("state-builder error: {err}");
            return ExitCode::FAILURE;
        }
    };

    for chain in SupportedChain::ALL {
        let rpc = match endpoints.get_chain_rpc(chain) {
            Ok(url) => url,
            Err(err) => {
                eprintln!("state-builder error: {err}");
                return ExitCode::FAILURE;
            }
        };
        let client = match ArchiveRpcClient::new(rpc.clone()) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("state-builder error: {err}");
                return ExitCode::FAILURE;
            }
        };
        match client.chain_id().await {
            Ok(id) => println!("verified {rpc} -> chain_id={id}"),
            Err(err) => {
                eprintln!("state-builder error: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}
