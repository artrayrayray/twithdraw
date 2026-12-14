use clap::Parser;
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;
use twithdraw::{run_cli, Cli};

fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new("info,arti_client=info,tor_dirmgr=info,tor_chanmgr=info,tor_guardmgr=info")
    });
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .init();

    let cli = Cli::parse();
    match run_cli(cli, std::io::stdout(), std::io::stderr()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
