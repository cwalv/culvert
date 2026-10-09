//! Measurement rows (one JSON line each) and the markdown summary built from
//! them: medians with [min-max] across repetitions.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Row {
    pub phase: String,
    pub rep: u32,
    pub target: String,
    pub system: String,
    pub dir: String,
    pub family: String,
    pub size: u64,
    pub k: u32,
    pub ms: f64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub err: Option<String>,
    pub load1: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serve_cpu_s: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_cpu_s: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p50_us: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p99_us: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub samples: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slowest_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failures: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serve_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serve_rss_kb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_rss_kb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serve_hwm_kb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_hwm_kb: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub serve_total_cpu_s: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_total_cpu_s: Option<f64>,
}

pub fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let n = s.len();
    if n % 2 == 1 {
        s[n / 2]
    } else {
        (s[n / 2 - 1] + s[n / 2]) / 2.0
    }
}

/// The nearest-rank `p` quantile of `sorted`, which must not be empty.
pub fn quantile(sorted: &[f64], p: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * p).round() as usize]
}

/// `median [min-max]`, or `-` with no values.
fn cell(v: &[f64], f: impl Fn(f64) -> String) -> String {
    if v.is_empty() {
        return "-".into();
    }
    let min = v.iter().copied().fold(f64::INFINITY, f64::min);
    let max = v.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if v.len() == 1 {
        return f(v[0]);
    }
    format!("{} [{}-{}]", f(median(v)), f(min), f(max))
}

fn dur(ms: f64) -> String {
    if ms >= 1000.0 {
        format!("{:.2}s", ms / 1000.0)
    } else if ms >= 10.0 {
        format!("{ms:.0}ms")
    } else if ms >= 1.0 {
        format!("{ms:.2}ms")
    } else {
        format!("{:.0}us", ms * 1000.0)
    }
}

fn int(v: f64) -> String {
    format!("{v:.0}")
}

fn rate(v: f64) -> String {
    if v >= 10.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.2}")
    }
}

fn two(v: f64) -> String {
    format!("{v:.2}")
}

pub fn size_name(n: u64) -> String {
    match n {
        n if n >= 1_000_000 && n % 1_000_000 == 0 => format!("{}MB", n / 1_000_000),
        n if n >= 1_000 && n % 1_000 == 0 => format!("{}KB", n / 1_000),
        n => format!("{n}B"),
    }
}

/// Targets in a stable reading order: direct, then each system's fwd/rev.
fn targets<'a>(rows: &[&'a Row]) -> Vec<&'a str> {
    let rank = |t: &str| {
        let sys = ["direct", "ws", "sse", "chisel"]
            .iter()
            .position(|s| t.starts_with(s))
            .unwrap_or(9);
        (sys, t.ends_with("unix"), t.contains("rev"))
    };
    let mut ts: Vec<&str> = rows
        .iter()
        .map(|r| r.target.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    ts.sort_by_key(|t| rank(t));
    ts
}

fn of<'a>(rows: &'a [Row], phase: &str) -> Vec<&'a Row> {
    rows.iter().filter(|r| r.phase == phase).collect()
}

fn failures(rs: &[&Row]) -> String {
    let failed: Vec<&&Row> = rs.iter().filter(|r| !r.ok).collect();
    if failed.is_empty() {
        return format!("0/{}", rs.len());
    }
    let timed_out = failed
        .iter()
        .filter(|r| r.err.as_deref().is_some_and(|e| e.contains("timed out")))
        .count();
    format!("**{}/{}** ({timed_out} timed out)", failed.len(), rs.len())
}

pub fn summary(rows: &[Row]) -> String {
    let mut o = String::new();
    throughput(&mut o, &of(rows, "throughput"));
    latency(&mut o, &of(rows, "latency"));
    concurrency(&mut o, &of(rows, "concurrency"));
    setup(&mut o, &of(rows, "setup"));
    memory(&mut o, &of(rows, "process"));
    let errs: Vec<&Row> = rows.iter().filter(|r| !r.ok).collect();
    if !errs.is_empty() {
        let _ = writeln!(o, "\n### Failures ({})\n", errs.len());
        for r in errs.iter().take(20) {
            let _ = writeln!(
                o,
                "- {} {} rep {} size {} k {}, after {}: {}",
                r.phase,
                r.target,
                r.rep,
                size_name(r.size),
                r.k,
                dur(r.ms),
                r.err.as_deref().unwrap_or("?")
            );
        }
    }
    o
}

fn throughput(o: &mut String, rows: &[&Row]) {
    if rows.is_empty() {
        return;
    }
    let ok: Vec<&Row> = rows.iter().copied().filter(|r| r.ok).collect();
    let sizes: Vec<u64> = rows
        .iter()
        .map(|r| r.size)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let _ = writeln!(o, "\n### GET N bytes: wall time per request\n");
    let _ = writeln!(
        o,
        "| target | {} | failures |",
        sizes
            .iter()
            .map(|s| size_name(*s))
            .collect::<Vec<_>>()
            .join(" | ")
    );
    let _ = writeln!(o, "|---|{}---|", "---|".repeat(sizes.len()));
    for t in targets(rows) {
        let cells: Vec<String> = sizes
            .iter()
            .map(|s| {
                let v: Vec<f64> = ok
                    .iter()
                    .filter(|r| r.target == t && r.size == *s)
                    .map(|r| r.ms)
                    .collect();
                cell(&v, dur)
            })
            .collect();
        let all: Vec<&Row> = rows.iter().copied().filter(|r| r.target == t).collect();
        let _ = writeln!(o, "| {t} | {} | {} |", cells.join(" | "), failures(&all));
    }

    let big = *sizes.last().unwrap();
    let _ = writeln!(
        o,
        "\n### {} GET: rate and tunnel CPU\n\nCPU is per 100 MB moved, from `/proc/<pid>/stat` of each process, which counts in 10 ms ticks.\n",
        size_name(big)
    );
    let _ = writeln!(o, "| target | MB/s | serve CPU-s | connect CPU-s |");
    let _ = writeln!(o, "|---|---|---|---|");
    for t in targets(rows) {
        let rs: Vec<&Row> = ok
            .iter()
            .copied()
            .filter(|r| r.target == t && r.size == big)
            .collect();
        let per100 = 1e8 / big as f64;
        let rates: Vec<f64> = rs
            .iter()
            .map(|r| big as f64 / 1e6 / (r.ms / 1000.0))
            .collect();
        let serve: Vec<f64> = rs
            .iter()
            .filter_map(|r| r.serve_cpu_s)
            .map(|c| c * per100)
            .collect();
        let connect: Vec<f64> = rs
            .iter()
            .filter_map(|r| r.connect_cpu_s)
            .map(|c| c * per100)
            .collect();
        let _ = writeln!(
            o,
            "| {t} | {} | {} | {} |",
            cell(&rates, rate),
            cell(&serve, two),
            cell(&connect, two)
        );
    }
}

fn latency(o: &mut String, rows: &[&Row]) {
    if rows.is_empty() {
        return;
    }
    let size = rows[0].size;
    let _ = writeln!(
        o,
        "\n### Echo round trip, {size} B messages on one persistent stream\n\nPer repetition p50 and p99; the cells are their median [min-max] across repetitions.\n"
    );
    let _ = writeln!(o, "| target | p50 | p99 | echoes per rep | failures |");
    let _ = writeln!(o, "|---|---|---|---|---|");
    for t in targets(rows) {
        let all: Vec<&Row> = rows.iter().copied().filter(|r| r.target == t).collect();
        let ok: Vec<&Row> = all.iter().copied().filter(|r| r.ok).collect();
        let us = |f: fn(&Row) -> Option<f64>| -> Vec<f64> {
            ok.iter().filter_map(|r| f(r)).map(|v| v / 1000.0).collect()
        };
        let n: Vec<f64> = ok.iter().filter_map(|r| r.samples).map(f64::from).collect();
        let _ = writeln!(
            o,
            "| {t} | {} | {} | {} | {} |",
            cell(&us(|r| r.p50_us), dur),
            cell(&us(|r| r.p99_us), dur),
            cell(&n, int),
            failures(&all)
        );
    }
}

fn concurrency(o: &mut String, rows: &[&Row]) {
    if rows.is_empty() {
        return;
    }
    let size = rows[0].size;
    let _ = writeln!(
        o,
        "\n### K parallel {} GETs over one tunnel\n\nA failed repetition is one where any of the K transfers failed or timed out; its tunnel is then restarted.\n",
        size_name(size)
    );
    let _ = writeln!(o, "| K | target | wall | aggregate MB/s | slowest transfer | serve CPU-s | connect CPU-s | failed reps |");
    let _ = writeln!(o, "|---|---|---|---|---|---|---|---|");
    let ks: BTreeSet<u32> = rows.iter().map(|r| r.k).collect();
    for k in ks {
        for t in targets(rows) {
            let all: Vec<&Row> = rows
                .iter()
                .copied()
                .filter(|r| r.target == t && r.k == k)
                .collect();
            let ok: Vec<&Row> = all.iter().copied().filter(|r| r.ok).collect();
            let wall: Vec<f64> = ok.iter().map(|r| r.ms).collect();
            let agg: Vec<f64> = ok
                .iter()
                .map(|r| k as f64 * r.size as f64 / 1e6 / (r.ms / 1000.0))
                .collect();
            let slow: Vec<f64> = ok.iter().filter_map(|r| r.slowest_ms).collect();
            let serve: Vec<f64> = ok.iter().filter_map(|r| r.serve_cpu_s).collect();
            let connect: Vec<f64> = ok.iter().filter_map(|r| r.connect_cpu_s).collect();
            let _ = writeln!(
                o,
                "| {k} | {t} | {} | {} | {} | {} | {} | {} |",
                cell(&wall, dur),
                cell(&agg, rate),
                cell(&slow, dur),
                cell(&serve, two),
                cell(&connect, two),
                failures(&all)
            );
        }
    }
}

fn setup(o: &mut String, rows: &[&Row]) {
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(
        o,
        "\n### Tunnel start to first byte\n\n`client`: serve already listening, timed from spawning connect. `both`: timed from spawning serve, connect spawned right after.\n"
    );
    let _ = writeln!(
        o,
        "| system | variant | start to first byte | serve RSS KB | connect RSS KB | failures |"
    );
    let _ = writeln!(o, "|---|---|---|---|---|---|");
    let systems: BTreeSet<&str> = rows.iter().map(|r| r.system.as_str()).collect();
    for sys in systems {
        for variant in ["client", "both"] {
            let all: Vec<&Row> = rows
                .iter()
                .copied()
                .filter(|r| r.system == sys && r.variant.as_deref() == Some(variant))
                .collect();
            if all.is_empty() {
                continue;
            }
            let ok: Vec<&Row> = all.iter().copied().filter(|r| r.ok).collect();
            let wall: Vec<f64> = ok.iter().map(|r| r.ms).collect();
            let srss: Vec<f64> = ok
                .iter()
                .filter_map(|r| r.serve_rss_kb)
                .map(|v| v as f64)
                .collect();
            let crss: Vec<f64> = ok
                .iter()
                .filter_map(|r| r.connect_rss_kb)
                .map(|v| v as f64)
                .collect();
            let _ = writeln!(
                o,
                "| {sys} | {variant} | {} | {} | {} | {} |",
                cell(&wall, dur),
                cell(&srss, int),
                cell(&crss, int),
                failures(&all)
            );
        }
    }
}

fn memory(o: &mut String, rows: &[&Row]) {
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(
        o,
        "\n### Tunnel processes after each phase\n\nRSS now and peak (VmHWM) in KB, and CPU-s since spawn. A restarted tunnel starts these over.\n"
    );
    let _ = writeln!(o, "| system | after | serve RSS | serve peak | serve CPU-s | connect RSS | connect peak | connect CPU-s |");
    let _ = writeln!(o, "|---|---|---|---|---|---|---|---|");
    for r in rows {
        let kb = |v: Option<u64>| v.map_or("-".into(), |v| v.to_string());
        let s = |v: Option<f64>| v.map_or("-".into(), two);
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            r.system,
            r.variant.as_deref().unwrap_or("-"),
            kb(r.serve_rss_kb),
            kb(r.serve_hwm_kb),
            s(r.serve_total_cpu_s),
            kb(r.connect_rss_kb),
            kb(r.connect_hwm_kb),
            s(r.connect_total_cpu_s)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_of_odd_and_even_counts() {
        assert_eq!(median(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&[4.0, 1.0, 3.0, 2.0]), 2.5);
        assert_eq!(median(&[7.0]), 7.0);
    }

    #[test]
    fn quantile_is_nearest_rank() {
        let v: Vec<f64> = (1..=1000).map(f64::from).collect();
        assert_eq!(quantile(&v, 0.5), 501.0);
        assert_eq!(quantile(&v, 0.99), 990.0);
        assert_eq!(quantile(&v, 0.0), 1.0);
        assert_eq!(quantile(&v, 1.0), 1000.0);
        assert_eq!(quantile(&[5.0], 0.99), 5.0);
    }

    #[test]
    fn cell_is_median_with_range() {
        assert_eq!(cell(&[], two), "-");
        assert_eq!(cell(&[1.5], two), "1.50");
        assert_eq!(cell(&[3.0, 1.0, 2.0], two), "2.00 [1.00-3.00]");
        assert_eq!(cell(&[0.5, 20.0, 1500.0], dur), "20ms [500us-1.50s]");
    }

    fn row(target: &str, size: u64, ms: f64, serve: f64, connect: f64) -> Row {
        Row {
            phase: "throughput".into(),
            target: target.into(),
            size,
            ms,
            ok: true,
            serve_cpu_s: Some(serve),
            connect_cpu_s: Some(connect),
            ..Row::default()
        }
    }

    #[test]
    fn rate_table_scales_cpu_per_100_mb_in_its_own_column() {
        let rows = [
            row("ws-fwd-tcp", 10_000_000, 100.0, 0.01, 0.03),
            row("ws-fwd-tcp", 10_000_000, 200.0, 0.02, 0.04),
            row("ws-fwd-tcp", 10_000_000, 400.0, 0.03, 0.05),
        ];
        let out = summary(&rows);
        assert!(
            out.contains("| ws-fwd-tcp | 50 [25-100] | 0.20 [0.10-0.30] | 0.40 [0.30-0.50] |"),
            "{out}"
        );
    }
}
