//! The harness behind `examples/bench`, also driven by `tests/bench_harness.rs`.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::Parser;
use tokio::time::{timeout, Instant};

use crate::load::{self, Addr};
use crate::procs::Proc;
use crate::report::{self, Row};

const READY_WITHIN: Duration = Duration::from_secs(30);
const SETUP_ATTEMPT: Duration = Duration::from_secs(3);
const SETUP_SETTLE: Duration = Duration::from_millis(300);
const WARM_ECHOES: usize = 10;

#[derive(Parser, Debug)]
#[command(about = "Benchmark culvert serve + connect over loopback")]
pub struct Args {
    /// Output directory for rows.jsonl, logs and sockets [default: target/bench/<unix time>].
    #[arg(long)]
    out: Option<PathBuf>,
    /// Repetitions of every cell.
    #[arg(long, default_value_t = 5)]
    reps: u32,
    #[arg(
        long,
        value_delimiter = ',',
        default_value = "throughput,latency,concurrency,setup"
    )]
    phases: Vec<String>,
    /// culvert transports to measure.
    #[arg(long, value_delimiter = ',', default_value = "ws,sse")]
    transports: Vec<String>,
    /// GET sizes in bytes for the throughput phase.
    #[arg(
        long,
        value_delimiter = ',',
        default_value = "1,10000,100000,1000000,10000000,100000000"
    )]
    sizes: Vec<u64>,
    /// Echoes per latency repetition (after warm-up).
    #[arg(long, default_value_t = 1000)]
    lat_n: usize,
    /// Echo message size in bytes.
    #[arg(long, default_value_t = 200)]
    lat_size: usize,
    /// A latency repetition stops early after this long.
    #[arg(long, default_value_t = 5_000)]
    lat_budget_ms: u64,
    /// Parallel transfer counts for the concurrency phase.
    #[arg(long, value_delimiter = ',', default_value = "16")]
    k: Vec<u32>,
    /// Bytes per parallel transfer.
    #[arg(long, default_value_t = 10_000_000)]
    k_size: u64,
    /// Deadline of every request; a tunnel that misses it is restarted.
    #[arg(long, default_value_t = 30_000)]
    req_timeout_ms: u64,
    /// Round trip added between connect and serve by the fault proxy.
    #[arg(long, default_value_t = 0)]
    rtt_ms: u64,
    /// Measure only targets whose name contains one of these.
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Another culvert binary to measure, for serve and connect, instead of this build.
    #[arg(long)]
    bin: Option<PathBuf>,
    /// The culvert binary for serve alone [default: --bin, else this build].
    #[arg(long)]
    serve_bin: Option<PathBuf>,
    /// The culvert binary for connect alone [default: --bin, else this build].
    #[arg(long)]
    connect_bin: Option<PathBuf>,
    /// culvert `--config` file for serve and connect.
    #[arg(long)]
    config: Option<PathBuf>,
    /// chisel binary: a path, `auto` (PATH lookup) or `off`.
    #[arg(long, default_value = "auto")]
    chisel: String,
    /// Print the summary of an earlier run's rows.jsonl and exit.
    #[arg(long)]
    summarize: Option<PathBuf>,
}

pub fn main() -> Result<()> {
    if let Some(r) = child() {
        return r;
    }
    let args = Args::parse();
    if let Some(path) = &args.summarize {
        let rows = std::fs::read_to_string(path)?
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<Row>, _>>()?;
        print!("{}", report::summary(&rows));
        return Ok(());
    }
    bench(args).map(drop)
}

/// The role this process was re-executed for, run to completion; `None` in
/// the harness itself.
pub fn child() -> Option<Result<()>> {
    let argv: Vec<String> = std::env::args().collect();
    Some(match argv.get(1).map(String::as_str)? {
        "__culvert" => child_culvert(&argv[2..]),
        "__servers" => runtime().and_then(|rt| rt.block_on(load::servers())),
        "__proxy" => runtime().and_then(|rt| rt.block_on(child_proxy(&argv[2..]))),
        _ => return None,
    })
}

/// Run every phase `args` asks for, print the summary, and return the rows.
pub fn bench(args: Args) -> Result<Vec<Row>> {
    runtime()?.block_on(async {
        tokio::select! {
            r = run(args) => r,
            _ = tokio::signal::ctrl_c() => bail!("interrupted"),
        }
    })
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?)
}

/// culvert's own CLI, as the `culvert` binary runs it.
fn child_culvert(args: &[String]) -> Result<()> {
    use clap::Parser as _;
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("info"))
        .with_ansi(false)
        .init();
    let cli = culvert::cli::Cli::parse_from(
        std::iter::once("culvert".to_string()).chain(args.iter().cloned()),
    );
    runtime()?.block_on(cli.run())
}

/// A fault proxy adding `<one way ms>` each way in front of `<target>`;
/// prints its port once listening.
async fn child_proxy(args: &[String]) -> Result<()> {
    let [target, one_way_ms] = args else {
        bail!("usage: __proxy <target> <one way ms>")
    };
    let proxy = culvert::faultproxy::FaultProxy::start(target.parse()?).await?;
    proxy.set_delay(Duration::from_millis(one_way_ms.parse()?));
    println!("{}", proxy.addr().port());
    std::future::pending().await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum System {
    Ws,
    Sse,
    Chisel,
}

impl System {
    fn name(self) -> &'static str {
        match self {
            System::Ws => "ws",
            System::Sse => "sse",
            System::Chisel => "chisel",
        }
    }
}

#[derive(Debug, Clone)]
struct Target {
    name: String,
    system: Option<System>,
    dir: &'static str,
    family: &'static str,
    file: Addr,
    echo: Addr,
}

/// Loopback ports of one tunnel: serve's listener and its four tcp forwards.
#[derive(Debug, Clone, Copy)]
struct Ports {
    serve: u16,
    fwd_file: u16,
    fwd_echo: u16,
    rev_file: u16,
    rev_echo: u16,
}

#[derive(Debug, Clone, Copy)]
struct Cpu {
    serve: f64,
    connect: f64,
}

struct Tunnel {
    serve: Proc,
    connect: Proc,
    proxy: Option<Proc>,
}

impl Tunnel {
    async fn kill(self) {
        self.connect.kill().await;
        self.serve.kill().await;
        if let Some(p) = self.proxy {
            p.kill().await;
        }
    }
}

/// How to run one culvert subcommand, and which of the harness's flags the
/// build accepts: older builds predate `--allow-dial` and `--config`.
#[derive(Debug, Clone)]
struct Culvert {
    argv: Vec<String>,
    allow_dial: bool,
    config: bool,
}

impl Culvert {
    fn probe(bin: Option<&Path>, exe: &Path, sub: &str) -> Result<Culvert> {
        let mut argv = match bin {
            Some(b) => vec![b.display().to_string()],
            None => vec![exe.display().to_string(), "__culvert".into()],
        };
        argv.push(sub.into());
        let help = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .arg("--help")
            .output()
            .with_context(|| format!("run {argv:?} --help"))?;
        if !help.status.success() {
            bail!(
                "{argv:?} --help failed: {}",
                String::from_utf8_lossy(&help.stderr).trim()
            );
        }
        let help = String::from_utf8_lossy(&help.stdout);
        Ok(Culvert {
            allow_dial: help.contains("--allow-dial"),
            config: help.contains("--config"),
            argv,
        })
    }

    fn describe(&self) -> String {
        match self.argv.iter().position(|a| a == "__culvert") {
            Some(_) => "this build".into(),
            None => self.argv[0].clone(),
        }
    }
}

struct Bench {
    args: Args,
    logs: PathBuf,
    keys: PathBuf,
    exe: PathBuf,
    serve: Culvert,
    connect: Culvert,
    chisel: Option<PathBuf>,
    file_port: u16,
    echo_port: u16,
    ports: HashMap<System, Ports>,
    tunnels: HashMap<System, Tunnel>,
    rows: Vec<Row>,
    out: std::fs::File,
}

fn free_port() -> Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

fn loc(port: u16) -> String {
    format!("127.0.0.1:{port}")
}

fn load1() -> f64 {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|v| v.parse().ok()))
        .unwrap_or(0.0)
}

fn rotate<T: Clone>(v: &[T], k: usize) -> Vec<T> {
    (0..v.len()).map(|i| v[(i + k) % v.len()].clone()).collect()
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")?
        .to_str()?
        .split(':')
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

fn git_head() -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["describe", "--always", "--dirty"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

async fn wait_tcp(port: u16, within: Duration) -> Result<()> {
    let deadline = Instant::now() + within;
    while tokio::net::TcpStream::connect(loc(port)).await.is_err() {
        if Instant::now() >= deadline {
            bail!("nothing listening on {port} after {within:?}");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

async fn run(args: Args) -> Result<Vec<Row>> {
    let head = git_head();
    let out_dir = match &args.out {
        Some(d) => d.clone(),
        None => PathBuf::from(format!(
            "target/bench/{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs()
        )),
    };
    std::fs::create_dir_all(out_dir.join("logs"))?;
    std::fs::create_dir_all(out_dir.join("run/s"))?;
    let out_dir = out_dir.canonicalize()?;
    let config = args.config.as_ref().map(|c| c.canonicalize()).transpose()?;
    let exe = std::env::current_exe()?;
    let bin = |side: &Option<PathBuf>| {
        side.as_ref()
            .or(args.bin.as_ref())
            .map(|b| b.canonicalize().with_context(|| b.display().to_string()))
            .transpose()
    };
    let serve = Culvert::probe(bin(&args.serve_bin)?.as_deref(), &exe, "serve")?;
    let connect = Culvert::probe(bin(&args.connect_bin)?.as_deref(), &exe, "connect")?;
    if config.is_some() {
        for c in [&serve, &connect] {
            if !c.config {
                bail!("{:?} takes no --config", c.argv);
            }
        }
    }
    // Unix socket paths stay relative to here: sun_path holds 108 bytes.
    std::env::set_current_dir(out_dir.join("run"))?;
    let keys = out_dir.join("run");
    for (name, kp) in [
        ("server", culvert::keys::generate()?),
        ("client", culvert::keys::generate()?),
    ] {
        std::fs::write(
            keys.join(format!("{name}.key")),
            STANDARD.encode(&kp.private),
        )?;
        std::fs::write(
            keys.join(format!("{name}.pub")),
            STANDARD.encode(&kp.public),
        )?;
    }
    let chisel = match args.chisel.as_str() {
        "off" => None,
        "auto" => which("chisel"),
        path => Some(PathBuf::from(path).canonicalize()?),
    };
    let logs = out_dir.join("logs");
    let (servers, ports) = Proc::spawn_ready(
        "servers",
        &logs,
        &[exe.display().to_string(), "__servers".into()],
        Duration::from_secs(10),
    )
    .await?;
    let mut ports = ports.split_whitespace().map(str::parse::<u16>);
    let (Some(Ok(file_port)), Some(Ok(echo_port))) = (ports.next(), ports.next()) else {
        bail!("servers reported no ports");
    };

    println!("## culvert bench\n");
    println!(
        "- this build: culvert {} at {}; serve: {}; connect: {}",
        env!("CARGO_PKG_VERSION"),
        head.as_deref().unwrap_or("unknown commit"),
        serve.describe(),
        connect.describe()
    );
    println!(
        "- {} reps, rtt {} ms, transports {}, chisel {}, config {}",
        args.reps,
        args.rtt_ms,
        args.transports.join(","),
        chisel
            .as_ref()
            .map_or("absent".into(), |c| c.display().to_string()),
        config
            .as_ref()
            .map_or("defaults".into(), |c| c.display().to_string())
    );
    println!(
        "- host: {} CPUs, load1 {:.2} at start",
        std::thread::available_parallelism().map_or(0, |n| n.get()),
        load1()
    );
    println!("- rows: {}", out_dir.join("rows.jsonl").display());
    std::io::stdout().flush()?;

    let mut bench = Bench {
        args: Args { config, ..args },
        logs,
        keys,
        exe,
        serve,
        connect,
        chisel,
        file_port,
        echo_port,
        ports: HashMap::new(),
        tunnels: HashMap::new(),
        rows: Vec::new(),
        out: std::fs::File::create(out_dir.join("rows.jsonl"))?,
    };
    let result = bench.phases().await;
    for (_, t) in bench.tunnels.drain() {
        t.kill().await;
    }
    servers.kill().await;
    println!("{}", report::summary(&bench.rows));
    result.map(|()| bench.rows)
}

impl Bench {
    fn systems(&self) -> Vec<System> {
        let mut s: Vec<System> = self
            .args
            .transports
            .iter()
            .filter_map(|t| match t.as_str() {
                "ws" => Some(System::Ws),
                "sse" => Some(System::Sse),
                _ => None,
            })
            .collect();
        if self.chisel.is_some() {
            s.push(System::Chisel);
        }
        s
    }

    fn has(&self, phase: &str) -> bool {
        self.args.phases.iter().any(|p| p == phase)
    }

    fn wanted(&self, name: &str) -> bool {
        self.args.only.is_empty() || self.args.only.iter().any(|o| name.contains(o.as_str()))
    }

    fn targets(&self) -> Vec<Target> {
        let mut ts = vec![
            Target {
                name: "direct-tcp".into(),
                system: None,
                dir: "",
                family: "tcp",
                file: Addr::Tcp(loc(self.file_port)),
                echo: Addr::Tcp(loc(self.echo_port)),
            },
            Target {
                name: "direct-unix".into(),
                system: None,
                dir: "",
                family: "unix",
                file: Addr::Unix(load::FILE_SOCK.into()),
                echo: Addr::Unix(load::ECHO_SOCK.into()),
            },
        ];
        for sys in self.systems() {
            let p = self.ports[&sys];
            for (dir, file, echo) in [
                ("fwd", p.fwd_file, p.fwd_echo),
                ("rev", p.rev_file, p.rev_echo),
            ] {
                ts.push(Target {
                    name: format!("{}-{dir}-tcp", sys.name()),
                    system: Some(sys),
                    dir,
                    family: "tcp",
                    file: Addr::Tcp(loc(file)),
                    echo: Addr::Tcp(loc(echo)),
                });
                if sys != System::Chisel {
                    let side = &dir[..1];
                    ts.push(Target {
                        name: format!("{}-{dir}-unix", sys.name()),
                        system: Some(sys),
                        dir,
                        family: "unix",
                        file: Addr::Unix(format!("s/{}-{side}file.sock", sys.name()).into()),
                        echo: Addr::Unix(format!("s/{}-{side}echo.sock", sys.name()).into()),
                    });
                }
            }
        }
        ts.into_iter().filter(|t| self.wanted(&t.name)).collect()
    }

    /// serve and connect command lines for `sys` on `ports`, connect dialing
    /// `dial`; `full` adds every forward, else only the fwd tcp file forward.
    fn argv(
        &self,
        sys: System,
        ports: &Ports,
        dial: u16,
        full: bool,
    ) -> (Vec<String>, Vec<String>) {
        let (fs, ec) = (loc(self.file_port), loc(self.echo_port));
        if sys == System::Chisel {
            let chisel = self.chisel.as_ref().unwrap().display().to_string();
            let serve = [
                &chisel,
                "server",
                "--host",
                "127.0.0.1",
                "--port",
                &ports.serve.to_string(),
                "--auth",
                "bench:bench",
                "--reverse",
            ]
            .map(String::from)
            .to_vec();
            let mut connect: Vec<String> = [
                &chisel,
                "client",
                "--auth",
                "bench:bench",
                &format!("http://{}", loc(dial)),
            ]
            .map(String::from)
            .to_vec();
            connect.push(format!("{}:{fs}", loc(ports.fwd_file)));
            if full {
                connect.push(format!("{}:{ec}", loc(ports.fwd_echo)));
                connect.push(format!("R:{}:{fs}", loc(ports.rev_file)));
                connect.push(format!("R:{}:{ec}", loc(ports.rev_echo)));
            }
            return (serve, connect);
        }
        let key = |n: &str| self.keys.join(n).display().to_string();
        let mut serve = self.serve.argv.clone();
        serve.extend(
            [
                "--listen",
                &loc(ports.serve),
                "--base-path",
                "/culvert",
                "--our-key",
                &key("server.key"),
                "--peer-pub",
                &key("client.pub"),
            ]
            .map(String::from),
        );
        let mut connect = self.connect.argv.clone();
        connect.extend(
            [
                &format!("http://{}/culvert", loc(dial)),
                "--our-key",
                &key("client.key"),
                "--peer-pub",
                &key("server.pub"),
                "--transport",
                sys.name(),
            ]
            .map(String::from),
        );
        let n = sys.name();
        let mut fwd = vec![format!("tcp:{} => peer:tcp:{fs}", loc(ports.fwd_file))];
        let mut rev = vec![];
        let mut allow = vec![format!("tcp:{fs}")];
        if full {
            fwd.push(format!("tcp:{} => peer:tcp:{ec}", loc(ports.fwd_echo)));
            fwd.push(format!(
                "unix:s/{n}-ffile.sock => peer:unix:{}",
                load::FILE_SOCK
            ));
            fwd.push(format!(
                "unix:s/{n}-fecho.sock => peer:unix:{}",
                load::ECHO_SOCK
            ));
            rev.push(format!("tcp:{} => peer:tcp:{fs}", loc(ports.rev_file)));
            rev.push(format!("tcp:{} => peer:tcp:{ec}", loc(ports.rev_echo)));
            rev.push(format!(
                "unix:s/{n}-rfile.sock => peer:unix:{}",
                load::FILE_SOCK
            ));
            rev.push(format!(
                "unix:s/{n}-recho.sock => peer:unix:{}",
                load::ECHO_SOCK
            ));
            allow.push(format!("tcp:{ec}"));
            allow.push(format!("unix:{}", load::FILE_SOCK));
            allow.push(format!("unix:{}", load::ECHO_SOCK));
        }
        for (argv, side, forwards) in [
            (&mut serve, &self.serve, rev),
            (&mut connect, &self.connect, fwd),
        ] {
            for f in forwards {
                argv.extend(["--forward".into(), f]);
            }
            if side.allow_dial {
                for a in &allow {
                    argv.extend(["--allow-dial".into(), a.clone()]);
                }
            }
            if let Some(c) = &self.args.config {
                argv.extend(["--config".into(), c.display().to_string()]);
            }
        }
        (serve, connect)
    }

    /// The fault proxy adding the configured RTT in front of `serve_port`, if
    /// any, and the port connect should dial.
    async fn rtt_proxy(&self, label: &str, serve_port: u16) -> Result<(Option<Proc>, u16)> {
        if self.args.rtt_ms == 0 {
            return Ok((None, serve_port));
        }
        let argv = [
            self.exe.display().to_string(),
            "__proxy".into(),
            loc(serve_port),
            (self.args.rtt_ms / 2).to_string(),
        ];
        let (p, port) = Proc::spawn_ready(
            &format!("{label}-proxy"),
            &self.logs,
            &argv,
            Duration::from_secs(10),
        )
        .await?;
        Ok((Some(p), port.parse()?))
    }

    async fn start_tunnel(&mut self, sys: System) -> Result<()> {
        let ports = self.ports[&sys];
        let label = sys.name();
        let (proxy, dial) = self.rtt_proxy(label, ports.serve).await?;
        let (serve_argv, connect_argv) = self.argv(sys, &ports, dial, true);
        let mut serve = Proc::spawn(&format!("{label}-serve"), &self.logs, &serve_argv)?;
        tokio::select! {
            r = wait_tcp(ports.serve, Duration::from_secs(10)) => r?,
            e = serve.exited() => return Err(e),
        }
        let mut connect = Proc::spawn(&format!("{label}-connect"), &self.logs, &connect_argv)?;
        let targets: Vec<Target> = self
            .targets()
            .into_iter()
            .filter(|t| t.system == Some(sys))
            .collect();
        let up = async {
            for t in &targets {
                wait_get(&t.file)
                    .await
                    .with_context(|| format!("{} never came up", t.name))?;
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            r = up => r?,
            e = serve.exited() => return Err(e),
            e = connect.exited() => return Err(e),
        }
        self.tunnels.insert(
            sys,
            Tunnel {
                serve,
                connect,
                proxy,
            },
        );
        Ok(())
    }

    async fn restart(&mut self, sys: System, why: &str) -> Result<()> {
        eprintln!("restarting the {} tunnel: {why}", sys.name());
        if let Some(t) = self.tunnels.remove(&sys) {
            t.kill().await;
        }
        self.start_tunnel(sys).await
    }

    fn emit(&mut self, mut row: Row) -> Result<()> {
        row.load1 = load1();
        serde_json::to_writer(&mut self.out, &row)?;
        self.out.write_all(b"\n")?;
        self.rows.push(row);
        Ok(())
    }

    fn row(&self, phase: &str, rep: u32, t: &Target) -> Row {
        Row {
            phase: phase.into(),
            rep,
            target: t.name.clone(),
            system: t.system.map_or("direct", System::name).into(),
            dir: t.dir.into(),
            family: t.family.into(),
            ..Row::default()
        }
    }

    fn cpu(&self, sys: Option<System>) -> Option<Cpu> {
        let t = self.tunnels.get(&sys?)?;
        Some(Cpu {
            serve: t.serve.stat().cpu_s,
            connect: t.connect.stat().cpu_s,
        })
    }

    fn charge(&self, row: &mut Row, sys: Option<System>, before: Option<Cpu>) {
        if let (Some(before), Some(now)) = (before, self.cpu(sys)) {
            row.serve_cpu_s = Some(now.serve - before.serve);
            row.connect_cpu_s = Some(now.connect - before.connect);
        }
    }

    fn snapshot(&mut self, at: &str) -> Result<()> {
        for sys in self.systems() {
            let Some(t) = self.tunnels.get(&sys) else {
                continue;
            };
            let (s, c) = (t.serve.stat(), t.connect.stat());
            let row = Row {
                phase: "process".into(),
                system: sys.name().into(),
                variant: Some(at.into()),
                ok: true,
                serve_pid: Some(t.serve.pid()),
                connect_pid: Some(t.connect.pid()),
                serve_rss_kb: Some(s.rss_kb),
                serve_hwm_kb: Some(s.hwm_kb),
                serve_total_cpu_s: Some(s.cpu_s),
                connect_rss_kb: Some(c.rss_kb),
                connect_hwm_kb: Some(c.hwm_kb),
                connect_total_cpu_s: Some(c.cpu_s),
                ..Row::default()
            };
            self.emit(row)?;
        }
        Ok(())
    }

    async fn phases(&mut self) -> Result<()> {
        for sys in self.systems() {
            let ports = Ports {
                serve: free_port()?,
                fwd_file: free_port()?,
                fwd_echo: free_port()?,
                rev_file: free_port()?,
                rev_echo: free_port()?,
            };
            self.ports.insert(sys, ports);
        }
        let persistent = ["throughput", "latency", "concurrency"]
            .iter()
            .any(|p| self.has(p));
        if persistent {
            for sys in self.systems() {
                self.start_tunnel(sys).await?;
            }
            for t in self.targets() {
                for size in [1, 1_000_000] {
                    if let Err(e) = timeout(self.req_timeout(), load::get(&t.file, size))
                        .await
                        .map_err(anyhow::Error::from)
                        .and_then(|r| r)
                    {
                        eprintln!("warm-up {} {size}: {e:#}", t.name);
                    }
                }
            }
            self.snapshot("warm-up")?;
        }
        if self.has("throughput") {
            self.throughput().await?;
            self.snapshot("throughput")?;
        }
        if self.has("latency") {
            self.latency().await?;
            self.snapshot("latency")?;
        }
        if self.has("concurrency") {
            self.concurrency().await?;
            self.snapshot("concurrency")?;
        }
        for (_, t) in self.tunnels.drain() {
            t.kill().await;
        }
        if self.has("setup") {
            self.setup().await?;
        }
        Ok(())
    }

    fn req_timeout(&self) -> Duration {
        Duration::from_millis(self.args.req_timeout_ms)
    }

    async fn throughput(&mut self) -> Result<()> {
        let targets = self.targets();
        let sizes = self.args.sizes.clone();
        for rep in 1..=self.args.reps {
            for (si, &size) in sizes.iter().enumerate() {
                for t in rotate(&targets, (rep as usize) + si) {
                    let mut row = self.row("throughput", rep, &t);
                    row.size = size;
                    let before = self.cpu(t.system);
                    let t0 = Instant::now();
                    let r = timeout(self.req_timeout(), load::get(&t.file, size)).await;
                    row.ms = t0.elapsed().as_secs_f64() * 1e3;
                    self.charge(&mut row, t.system, before);
                    let failure = outcome(&mut row, r);
                    self.emit(row)?;
                    if let (Some(sys), Some(why)) = (t.system, failure) {
                        self.restart(sys, &format!("{} GET {size}: {why}", t.name))
                            .await?;
                    }
                }
            }
            eprintln!(
                "throughput rep {rep}/{} done, load1 {:.2}",
                self.args.reps,
                load1()
            );
        }
        Ok(())
    }

    async fn latency(&mut self) -> Result<()> {
        let targets = self.targets();
        let budget = Duration::from_millis(self.args.lat_budget_ms);
        for rep in 1..=self.args.reps {
            for t in rotate(&targets, rep as usize) {
                let mut row = self.row("latency", rep, &t);
                row.size = self.args.lat_size as u64;
                let before = self.cpu(t.system);
                let t0 = Instant::now();
                let r = timeout(
                    budget + self.req_timeout(),
                    load::echo_rtts(
                        &t.echo,
                        self.args.lat_n,
                        WARM_ECHOES,
                        self.args.lat_size,
                        budget,
                    ),
                )
                .await;
                row.ms = t0.elapsed().as_secs_f64() * 1e3;
                self.charge(&mut row, t.system, before);
                let failure = match r {
                    Ok(Ok(mut rtts)) => {
                        rtts.sort_by(|a, b| a.total_cmp(b));
                        row.p50_us = Some(report::quantile(&rtts, 0.5));
                        row.p99_us = Some(report::quantile(&rtts, 0.99));
                        row.samples = Some(rtts.len() as u32);
                        row.ok = true;
                        None
                    }
                    Ok(Err(e)) => Some(format!("{e:#}")),
                    Err(_) => Some("timed out".into()),
                };
                row.err = failure.clone();
                self.emit(row)?;
                if let (Some(sys), Some(why)) = (t.system, failure) {
                    self.restart(sys, &format!("{} echo: {why}", t.name))
                        .await?;
                }
            }
            eprintln!(
                "latency rep {rep}/{} done, load1 {:.2}",
                self.args.reps,
                load1()
            );
        }
        Ok(())
    }

    async fn concurrency(&mut self) -> Result<()> {
        let targets: Vec<Target> = self
            .targets()
            .into_iter()
            .filter(|t| t.family == "tcp")
            .collect();
        let size = self.args.k_size;
        for rep in 1..=self.args.reps {
            for (ki, k) in self.args.k.clone().into_iter().enumerate() {
                for t in rotate(&targets, rep as usize + ki) {
                    let mut row = self.row("concurrency", rep, &t);
                    row.size = size;
                    row.k = k;
                    let before = self.cpu(t.system);
                    let t0 = Instant::now();
                    let deadline = self.req_timeout();
                    let tasks: Vec<_> = (0..k)
                        .map(|_| {
                            let addr = t.file.clone();
                            tokio::spawn(
                                async move { timeout(deadline, load::get(&addr, size)).await },
                            )
                        })
                        .collect();
                    let mut slowest = Duration::ZERO;
                    let mut failed = 0;
                    let mut first_err = None;
                    for task in tasks {
                        match task.await? {
                            Ok(Ok(d)) => slowest = slowest.max(d),
                            Ok(Err(e)) => {
                                failed += 1;
                                first_err.get_or_insert(format!("{e:#}"));
                            }
                            Err(_) => {
                                failed += 1;
                                first_err.get_or_insert(format!("timed out after {deadline:?}"));
                            }
                        }
                    }
                    row.ms = t0.elapsed().as_secs_f64() * 1e3;
                    self.charge(&mut row, t.system, before);
                    row.slowest_ms = Some(slowest.as_secs_f64() * 1e3);
                    row.failures = Some(failed);
                    row.ok = failed == 0;
                    row.err = first_err.map(|e| format!("{failed} of {k} failed, first: {e}"));
                    let why = row.err.clone();
                    self.emit(row)?;
                    if let (Some(sys), Some(why)) = (t.system, why) {
                        self.restart(sys, &format!("{} K={k}: {why}", t.name))
                            .await?;
                    }
                }
            }
            eprintln!(
                "concurrency rep {rep}/{} done, load1 {:.2}",
                self.args.reps,
                load1()
            );
        }
        Ok(())
    }

    /// A fresh tunnel per measurement with only the fwd tcp file forward.
    async fn setup(&mut self) -> Result<()> {
        let systems: Vec<System> = self
            .systems()
            .into_iter()
            .filter(|s| self.wanted(&format!("{}-fwd-tcp", s.name())))
            .collect();
        for rep in 1..=self.args.reps {
            for (vi, variant) in ["client", "both"].into_iter().enumerate() {
                for sys in rotate(&systems, rep as usize + vi) {
                    let ports = Ports {
                        serve: free_port()?,
                        fwd_file: free_port()?,
                        fwd_echo: 0,
                        rev_file: 0,
                        rev_echo: 0,
                    };
                    let label = format!("{}-setup", sys.name());
                    let (proxy, dial) = self.rtt_proxy(&label, ports.serve).await?;
                    let (serve_argv, connect_argv) = self.argv(sys, &ports, dial, false);
                    let mut row = Row {
                        phase: "setup".into(),
                        rep,
                        target: format!("{}-{variant}", sys.name()),
                        system: sys.name().into(),
                        dir: "fwd".into(),
                        family: "tcp".into(),
                        size: 1,
                        variant: Some(variant.into()),
                        ..Row::default()
                    };
                    let (t0, mut serve, mut connect) = if variant == "client" {
                        let mut serve =
                            Proc::spawn(&format!("{label}-serve"), &self.logs, &serve_argv)?;
                        tokio::select! {
                            r = wait_tcp(ports.serve, Duration::from_secs(10)) => r?,
                            e = serve.exited() => return Err(e),
                        }
                        tokio::time::sleep(SETUP_SETTLE).await;
                        let t0 = Instant::now();
                        let connect =
                            Proc::spawn(&format!("{label}-connect"), &self.logs, &connect_argv)?;
                        (t0, serve, connect)
                    } else {
                        let t0 = Instant::now();
                        let serve =
                            Proc::spawn(&format!("{label}-serve"), &self.logs, &serve_argv)?;
                        let connect =
                            Proc::spawn(&format!("{label}-connect"), &self.logs, &connect_argv)?;
                        (t0, serve, connect)
                    };
                    let file = Addr::Tcp(loc(ports.fwd_file));
                    let r = tokio::select! {
                        r = first_byte(&file, t0 + READY_WITHIN) => r,
                        e = serve.exited() => Err(e),
                        e = connect.exited() => Err(e),
                    };
                    row.ms = t0.elapsed().as_secs_f64() * 1e3;
                    row.serve_rss_kb = Some(serve.stat().rss_kb);
                    row.connect_rss_kb = Some(connect.stat().rss_kb);
                    row.ok = r.is_ok();
                    row.err = r.err().map(|e| format!("{e:#}"));
                    self.emit(row)?;
                    Tunnel {
                        serve,
                        connect,
                        proxy,
                    }
                    .kill()
                    .await;
                }
            }
            eprintln!(
                "setup rep {rep}/{} done, load1 {:.2}",
                self.args.reps,
                load1()
            );
        }
        Ok(())
    }
}

fn outcome(
    row: &mut Row,
    r: Result<Result<Duration>, tokio::time::error::Elapsed>,
) -> Option<String> {
    let failure = match r {
        Ok(Ok(_)) => None,
        Ok(Err(e)) => Some(format!("{e:#}")),
        Err(_) => Some(format!("timed out after {:.0} ms", row.ms)),
    };
    row.ok = failure.is_none();
    row.err = failure.clone();
    failure
}

/// GET one byte until it works or `deadline` passes.
async fn first_byte(file: &Addr, deadline: Instant) -> Result<()> {
    loop {
        let attempt = timeout(SETUP_ATTEMPT, load::get(file, 1)).await;
        match attempt {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) if Instant::now() >= deadline => return Err(e),
            Err(_) if Instant::now() >= deadline => bail!("timed out"),
            _ => tokio::time::sleep(Duration::from_millis(1)).await,
        }
    }
}

async fn wait_get(file: &Addr) -> Result<()> {
    first_byte(file, Instant::now() + READY_WITHIN).await
}
