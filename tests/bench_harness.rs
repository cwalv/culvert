//! A short run of the benchmark harness over ws and sse. This binary is also
//! the harness's re-exec target, so it has no libtest harness: a positional
//! argument that `bench_harness_smoke` does not contain skips it, the way a
//! test filter would.

#[allow(dead_code)]
#[path = "../examples/bench/harness.rs"]
mod harness;
#[path = "../examples/bench/load.rs"]
mod load;
#[path = "../examples/bench/procs.rs"]
mod procs;
#[allow(dead_code)]
#[path = "../examples/bench/report.rs"]
mod report;

use anyhow::{ensure, Result};
use clap::Parser;

const NAME: &str = "bench_harness_smoke";

fn main() -> Result<()> {
    if let Some(r) = harness::child() {
        return r;
    }
    let filters: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    if !filters.is_empty() && !filters.iter().any(|f| NAME.contains(f.as_str())) {
        return Ok(());
    }

    let out = std::env::temp_dir().join(format!("culvert-{NAME}-{}", std::process::id()));
    let result = smoke(&out);
    let _ = std::fs::remove_dir_all(&out);
    result?;
    println!("test {NAME} ... ok");
    Ok(())
}

fn smoke(out: &std::path::Path) -> Result<()> {
    let args = harness::Args::parse_from([
        "bench",
        "--out",
        &out.display().to_string(),
        "--reps",
        "1",
        "--phases",
        "throughput,concurrency",
        "--sizes",
        "1,1000000",
        "--k",
        "2",
        "--k-size",
        "100000",
        "--transports",
        "ws,sse",
        "--chisel",
        "off",
        "--req-timeout-ms",
        "20000",
    ]);
    let rows = harness::bench(args)?;

    let failed: Vec<_> = rows.iter().filter(|r| !r.ok).collect();
    ensure!(failed.is_empty(), "failed rows: {failed:#?}");
    for (phase, n) in [("throughput", 20), ("concurrency", 5)] {
        let got = rows.iter().filter(|r| r.phase == phase).count();
        ensure!(got == n, "{got} {phase} rows, expected {n}");
    }
    for r in rows
        .iter()
        .filter(|r| r.phase != "process" && r.system != "direct")
    {
        ensure!(
            r.serve_cpu_s.is_some() && r.connect_cpu_s.is_some(),
            "{} {} has no CPU per side",
            r.phase,
            r.target
        );
    }
    let processes: Vec<_> = rows.iter().filter(|r| r.phase == "process").collect();
    ensure!(processes.len() == 6, "{} process rows", processes.len());
    for r in processes {
        ensure!(
            r.serve_pid.is_some() && r.serve_pid != r.connect_pid,
            "{} serve pid {:?}, connect pid {:?}",
            r.system,
            r.serve_pid,
            r.connect_pid
        );
    }
    Ok(())
}
