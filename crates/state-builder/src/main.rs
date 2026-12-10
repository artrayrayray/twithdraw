use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;
use twithdraw_core::registry::SupportedChain;
use twithdraw_state_builder::{
    build_chain_snapshots, build_mainnet_relayer_registry_snapshot, ArchiveRpcClient,
    DotenvEndpoints,
};

#[derive(Debug, Parser)]
struct BuilderArgs {
    #[arg(long)]
    chain: Option<String>,

    #[arg(long, default_value_t = false)]
    all_chains: bool,

    #[arg(long, default_value_t = false)]
    eth_only: bool,

    #[arg(long, default_value_t = false)]
    relayer_registry_only: bool,

    #[arg(long, default_value = "state")]
    out_dir: PathBuf,

    #[arg(long, default_value_t = 12)]
    concurrency: usize,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = BuilderArgs::parse();
    let endpoints = match DotenvEndpoints::load_default() {
        Ok(ep) => ep,
        Err(err) => {
            eprintln!("state-builder error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if args.relayer_registry_only {
        let rpc = match endpoints.get_chain_rpc(SupportedChain::Mainnet) {
            Ok(url) => url,
            Err(err) => {
                eprintln!("state-builder error: {err}");
                return ExitCode::FAILURE;
            }
        };
        let client = match ArchiveRpcClient::new(rpc) {
            Ok(c) => c,
            Err(err) => {
                eprintln!("state-builder error: {err}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(err) =
            build_mainnet_relayer_registry_snapshot(&client, &args.out_dir, args.concurrency).await
        {
            eprintln!("state-builder error: {err}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }

    let targets: Vec<SupportedChain> = if args.all_chains {
        SupportedChain::ALL.to_vec()
    } else if let Some(ref c) = args.chain {
        match SupportedChain::parse(c) {
            Ok(parsed) => vec![parsed],
            Err(err) => {
                eprintln!("state-builder error: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        vec![SupportedChain::Mainnet]
    };

    for chain in targets {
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
        if let Err(err) = build_chain_snapshots(
            &client,
            chain,
            &args.out_dir,
            args.eth_only,
            args.concurrency,
        )
        .await
        {
            eprintln!("state-builder error on {}: {err}", chain.slug());
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
