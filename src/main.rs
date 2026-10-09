use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use culvert::cli::{Cli, Command, ConfigCommand};
use culvert::{config, connect, keys, serve};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Serve(args) => serve::run(args).await,
        Command::Connect(args) => connect::run(args).await,
        Command::Keygen(args) => keys::keygen(args),
        Command::Config(ConfigCommand::Schema) => {
            print!("{}", config::schema_json());
            Ok(())
        }
        Command::Config(ConfigCommand::Defaults) => {
            print!("{}", config::Config::defaults_toml());
            Ok(())
        }
    }
}
