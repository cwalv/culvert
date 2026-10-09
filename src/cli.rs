use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::session::Shutdown;
use crate::{config, connect, keys, serve};

#[derive(Parser, Debug)]
#[command(
    name = "culvert",
    version = crate::hello::describe(),
    about = "Long-poll Unix-socket tunnel for locked-down egress cells"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

impl Cli {
    pub async fn run(self) -> Result<()> {
        match self.command {
            Command::Serve(args) => serve::run(args, Shutdown::on_signals()?).await,
            Command::Connect(args) => connect::run(args, Shutdown::on_signals()?).await,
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
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the rendezvous server: listen for a client and expose local sockets.
    Serve(ServeArgs),
    /// Run the client: dial the server out through the egress proxy.
    Connect(ConnectArgs),
    /// Generate a Noise static keypair (writes <out>.key and <out>.pub).
    Keygen(KeygenArgs),
    /// Inspect the tuning config file format.
    #[command(subcommand)]
    Config(ConfigCommand),
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommand {
    /// Print the JSON Schema of the `--config` TOML file.
    Schema,
    /// Print the default config as TOML, loadable with `--config`.
    Defaults,
}

#[derive(Args, Debug)]
pub struct ServeArgs {
    /// Local address for the HTTP transport (nginx proxies to this).
    #[arg(long, default_value = "127.0.0.1:8787")]
    pub listen: String,
    /// URL base path the client targets (must match the nginx location).
    #[arg(long, default_value = "/culvert")]
    pub base_path: String,
    /// This server's Noise private key file.
    #[arg(long)]
    pub our_key: PathBuf,
    /// The pinned client's Noise public key file.
    #[arg(long)]
    pub peer_pub: PathBuf,
    /// Forward spec, e.g. "unix:/local.sock => peer:unix:/remote.sock" (repeatable).
    #[arg(long = "forward")]
    pub forwards: Vec<String>,
    /// Endpoint the peer may ask this side to dial, e.g. "tcp:127.0.0.1:3000"
    /// or "unix:/run/app.sock" (repeatable). Deny by default: with none given,
    /// every peer-requested dial is refused.
    #[arg(long = "allow-dial")]
    pub allow_dial: Vec<String>,
    /// Tuning config (TOML); keys it omits keep their defaults.
    #[arg(long)]
    pub config: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct ConnectArgs {
    /// Server URL, e.g. https://host/culvert (uses https_proxy from the env).
    pub url: String,
    /// This client's Noise private key file.
    #[arg(long)]
    pub our_key: PathBuf,
    /// The pinned server's Noise public key file.
    #[arg(long)]
    pub peer_pub: PathBuf,
    /// Forward spec, e.g. "unix:/local.sock => peer:unix:/remote.sock" (repeatable).
    #[arg(long = "forward")]
    pub forwards: Vec<String>,
    /// Endpoint the peer may ask this side to dial, e.g. "tcp:127.0.0.1:3000"
    /// or "unix:/run/app.sock" (repeatable). Deny by default: with none given,
    /// every peer-requested dial is refused.
    #[arg(long = "allow-dial")]
    pub allow_dial: Vec<String>,
    /// Which transport to use. `auto` tries WebSocket first and falls back to
    /// SSE/POST if it can't be established (proxy refuses CONNECT, WS upgrade
    /// fails, etc).
    #[arg(long, value_enum, default_value_t = TransportKind::Auto)]
    pub transport: TransportKind,
    /// End a live session for this key, which then backs off for
    /// `reconnect.bumped_backoff_ms`, instead of being refused while it lives
    /// (sets `session.take_over`).
    #[arg(long)]
    pub take_over: bool,
    /// Tuning config (TOML); keys it omits keep their defaults.
    #[arg(long)]
    pub config: Option<PathBuf>,
}

#[derive(Args, Debug)]
pub struct KeygenArgs {
    /// Output basename; writes <out>.key (private) and <out>.pub (public).
    #[arg(short, long)]
    pub out: String,
}

/// Transport selection for `culvert connect`.
#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportKind {
    /// Try WebSocket first, fall back to SSE/POST if it can't be established.
    Auto,
    /// WebSocket only; fail if it can't be established.
    Ws,
    /// SSE/POST only.
    Sse,
}
