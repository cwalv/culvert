//! The link-fault proxy for manual runs: put it between `culvert connect`
//! and a throwaway `culvert serve` (never a deployed one), then change its
//! faults by typing commands.
//!
//!   cargo run --example faultproxy -- --target 127.0.0.1:18787 --listen 127.0.0.1:19787
//!   culvert connect http://127.0.0.1:19787 ...
//!
//! Commands on stdin: `pass`, `delay <ms>` (one way), `freeze`, `thaw`,
//! `silence <ms>|off`, `cut`, `reset`, `stats`, `quit`. It runs until `quit`
//! or ctrl-c; at the end of stdin it keeps the faults it has.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::Parser;
use tokio::io::{AsyncBufReadExt, BufReader};

use culvert::faultproxy::{FaultProxy, Faults};

#[derive(Parser)]
struct Args {
    /// Address `culvert serve` listens on.
    #[arg(long)]
    target: String,
    /// Address for `culvert connect` to dial instead.
    #[arg(long, default_value = "127.0.0.1:0")]
    listen: SocketAddr,
    /// Initial one-way delay, in milliseconds.
    #[arg(long, default_value_t = 0)]
    delay_ms: u64,
    /// Initial silence cutoff, in milliseconds.
    #[arg(long)]
    silence_ms: Option<u64>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let target = tokio::net::lookup_host(&args.target)
        .await?
        .next()
        .with_context(|| format!("resolve {}", args.target))?;
    let proxy = FaultProxy::bind(args.listen, target).await?;
    proxy.set_faults(Faults {
        one_way_delay: Duration::from_millis(args.delay_ms),
        frozen: false,
        silence_cutoff: args.silence_ms.map(Duration::from_millis),
    });
    eprintln!(
        "faultproxy {} -> {target}: {:?}",
        proxy.addr(),
        proxy.faults()
    );

    let mut events = proxy.events();
    tokio::spawn(async move {
        while let Ok(e) = events.recv().await {
            eprintln!("{e:?}");
        }
    });

    let commands = async {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Some(line) = lines.next_line().await? {
            match command(&proxy, line.split_whitespace().collect()) {
                Ok(true) => eprintln!("{:?}", proxy.faults()),
                Ok(false) => return Ok(()),
                Err(e) => eprintln!("{e:#}"),
            }
        }
        std::future::pending().await
    };
    tokio::select! {
        r = commands => r,
        r = tokio::signal::ctrl_c() => Ok(r?),
    }
}

/// Apply one command; `false` to quit.
fn command(proxy: &FaultProxy, words: Vec<&str>) -> Result<bool> {
    let millis = |w: Option<&&str>| -> Result<Duration> {
        let w = w.context("missing milliseconds")?;
        Ok(Duration::from_millis(w.parse().context("milliseconds")?))
    };
    match words.as_slice() {
        [] => {}
        ["pass"] => proxy.pass(),
        ["delay", rest @ ..] => proxy.set_delay(millis(rest.first())?),
        ["freeze"] => proxy.freeze(),
        ["thaw"] => proxy.thaw(),
        ["silence", "off"] => proxy.set_silence_cutoff(None),
        ["silence", rest @ ..] => proxy.set_silence_cutoff(Some(millis(rest.first())?)),
        ["cut"] => proxy.cut(),
        ["reset"] => proxy.reset(),
        ["stats"] => eprintln!("{:?}", proxy.stats()),
        ["quit"] => return Ok(false),
        other => bail!("unknown command {other:?}"),
    }
    Ok(true)
}
