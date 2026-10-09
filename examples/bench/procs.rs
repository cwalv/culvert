//! Child processes the harness owns: spawned with SIGKILL as their parent-death
//! signal, killed on drop, and measured through `/proc`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

/// `/proc/<pid>/stat` counts CPU time in USER_HZ, which Linux fixes at 100.
const USER_HZ: f64 = 100.0;

pub struct Proc {
    child: Child,
    pid: u32,
    name: String,
    log: PathBuf,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Stat {
    pub cpu_s: f64,
    pub rss_kb: u64,
    pub hwm_kb: u64,
}

impl Proc {
    /// Spawn `argv` with stdout and stderr appended to `<log_dir>/<name>.log`.
    /// Must be called from the thread that outlives every child: the
    /// parent-death signal fires when the spawning thread exits.
    pub fn spawn(name: &str, log_dir: &Path, argv: &[String]) -> Result<Proc> {
        Proc::start(name, log_dir, argv, false)
    }

    /// Spawn `argv` and wait for its first stdout line, which it prints when
    /// ready.
    pub async fn spawn_ready(
        name: &str,
        log_dir: &Path,
        argv: &[String],
        within: Duration,
    ) -> Result<(Proc, String)> {
        let mut p = Proc::start(name, log_dir, argv, true)?;
        let stdout = p.child.stdout.take().context("stdout")?;
        let mut line = String::new();
        let mut stdout = BufReader::new(stdout);
        match tokio::time::timeout(within, stdout.read_line(&mut line)).await {
            Ok(Ok(n)) if n > 0 => Ok((p, line.trim().to_string())),
            _ => bail!("{name} never reported ready"),
        }
    }

    fn start(name: &str, log_dir: &Path, argv: &[String], piped: bool) -> Result<Proc> {
        let log_path = log_dir.join(format!("{name}.log"));
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)?;
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(if piped {
                Stdio::piped()
            } else {
                Stdio::from(log.try_clone()?)
            })
            .stderr(Stdio::from(log))
            .kill_on_drop(true);
        for (k, _) in std::env::vars_os() {
            let lower = k.to_string_lossy().to_ascii_lowercase();
            if lower.ends_with("_proxy") || lower == "rust_log" {
                cmd.env_remove(&k);
            }
        }
        // SAFETY: prctl is async-signal-safe and touches no parent state.
        unsafe {
            cmd.pre_exec(|| {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd
            .spawn()
            .with_context(|| format!("spawn {name}: {argv:?}"))?;
        let pid = child.id().context("child pid")?;
        Ok(Proc {
            child,
            pid,
            name: name.into(),
            log: log_path,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Resolves when the process exits, to an error carrying its status and
    /// the last line of its log.
    pub async fn exited(&mut self) -> anyhow::Error {
        let status = match self.child.wait().await {
            Ok(s) => s.to_string(),
            Err(e) => e.to_string(),
        };
        let text = std::fs::read_to_string(&self.log).unwrap_or_default();
        let last = text.lines().rev().find(|l| !l.trim().is_empty());
        anyhow!(
            "{} {}: {} (log {})",
            self.name,
            status,
            last.unwrap_or("no output"),
            self.log.display()
        )
    }

    pub fn stat(&self) -> Stat {
        let mut s = Stat::default();
        if let Ok(text) = std::fs::read_to_string(format!("/proc/{}/stat", self.pid)) {
            if let Some(rest) = text.rfind(')').map(|i| &text[i + 2..]) {
                let f: Vec<&str> = rest.split_whitespace().collect();
                let ticks = |i: usize| f.get(i).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0);
                s.cpu_s = (ticks(11) + ticks(12)) / USER_HZ;
            }
        }
        if let Ok(text) = std::fs::read_to_string(format!("/proc/{}/status", self.pid)) {
            for line in text.lines() {
                let mut f = line.split_whitespace();
                let (key, value) = (f.next(), f.next().and_then(|v| v.parse().ok()));
                match (key, value) {
                    (Some("VmRSS:"), Some(v)) => s.rss_kb = v,
                    (Some("VmHWM:"), Some(v)) => s.hwm_kb = v,
                    _ => {}
                }
            }
        }
        s
    }

    pub async fn kill(mut self) {
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await;
    }
}
