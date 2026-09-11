// Scaffold note: some items (mux frames, the in-memory transport, parts of the
// secure channel) are exercised only by tests until the transport/mux/forwarder
// milestones land. Silence dead-code warnings until then.
#![allow(dead_code)]

mod cli;
mod connect;
mod forward;
mod keys;
mod mux;
mod proto;
mod secure;
mod serve;
mod transport;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use cli::{Cli, Command};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Serve(args) => serve::run(args).await,
        Command::Connect(args) => connect::run(args).await,
        Command::Keygen(args) => keys::keygen(args),
    }
}
