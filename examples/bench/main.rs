//! culvert benchmark harness: one command runs `culvert serve` and `culvert
//! connect` as real processes on loopback and measures them over ws and sse,
//! printing a markdown summary on stdout and every measurement as a JSON line
//! in `<out>/rows.jsonl`.
//!
//!   cargo run --release --example bench -- [--reps 5] [--rtt-ms 40] ...
//!
//! Phases: throughput (one GET of N bytes, both directions, through a tcp:
//! and a unix: forward), latency (small-message echo on one stream),
//! concurrency (K parallel GETs), setup (process start to first byte).
//! Targets are interleaved: their order rotates every repetition and size.
//! `fwd` targets listen on the connect side (payload flows serve to
//! connect, down the SSE stream); `rev` targets listen on the serve side.
//! chisel joins as a reference when a `chisel` binary is on PATH.
//!
//! By default the tunnel processes are this binary re-executing culvert's
//! own CLI, so the library under test is the one this example was built
//! from; `--bin` measures another culvert build instead.

mod harness;
mod load;
mod procs;
mod report;

fn main() -> anyhow::Result<()> {
    harness::main()
}
