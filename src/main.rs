use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

use culvert::cli::Cli;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let logs = tracing_subscriber::fmt().with_env_filter(
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
    );
    if cli.stdout_is_data() {
        logs.with_writer(std::io::stderr).init();
    } else {
        logs.init();
    }
    cli.run().await
}
