//! Per-forward telemetry (data-plane health), separate from transport/keepalive
//! liveness. The transport keepalive proves the culvert<->culvert pipe is up; it
//! says nothing about whether an individual forward's target is reachable. This
//! module tracks, per forward (keyed by its dial spec):
//!
//! - passive counters from real traffic (connections, bytes, dial failures), and
//! - the result of an idle-gated active dial-check probe (see `forward.rs`).
//!
//! Design constraint (operator): the active probe must add no traffic except in
//! quiet times — it fires only when a forward has no live connection AND has been
//! silent past a threshold. Real traffic always suppresses it.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Monotonic process clock base, for `last_activity` idle math.
fn base() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

/// Milliseconds since process start (monotonic).
fn now_ms() -> u64 {
    base().elapsed().as_millis() as u64
}

/// Per-forward counters + last-known probe/dial result. All counters are additive
/// and cheap; the string fields are last-value diagnostics behind a small mutex.
#[derive(Debug, Default)]
pub struct ForwardStat {
    pub conns_opened: AtomicU64,
    pub conns_closed: AtomicU64,
    /// Currently-open connections for this forward. Idle ⇔ this is 0.
    pub conns_active: AtomicU64,
    /// Bytes local→peer (into the tunnel) and peer→local (out of the tunnel),
    /// summed across connections as each closes.
    pub bytes_to_peer: AtomicU64,
    pub bytes_from_peer: AtomicU64,
    /// Real (non-probe) dial failures observed on the accepting side.
    pub dial_failures: AtomicU64,
    /// Active dial-check probe outcomes.
    pub probes_ok: AtomicU64,
    pub probes_fail: AtomicU64,
    /// ms-since-start of the last real (non-probe) activity: a connection open
    /// or close. Used only for idle-gating the probe.
    last_activity_ms: AtomicU64,
    /// Last probe result string, e.g. "ok" or "err:refused". Diagnostic only.
    last_probe: Mutex<Option<String>>,
    /// Last real dial-failure reason seen for this forward. Diagnostic only.
    last_dial_error: Mutex<Option<String>>,
}

impl ForwardStat {
    fn touch(&self) {
        self.last_activity_ms.store(now_ms(), Ordering::Relaxed);
    }

    /// A connection for this forward has just opened.
    pub fn on_open(&self) {
        self.conns_opened.fetch_add(1, Ordering::Relaxed);
        self.conns_active.fetch_add(1, Ordering::Relaxed);
        self.touch();
    }

    /// A connection for this forward has closed, having moved these byte counts.
    pub fn on_close(&self, to_peer: u64, from_peer: u64) {
        self.conns_closed.fetch_add(1, Ordering::Relaxed);
        self.conns_active.fetch_sub(1, Ordering::Relaxed);
        self.bytes_to_peer.fetch_add(to_peer, Ordering::Relaxed);
        self.bytes_from_peer.fetch_add(from_peer, Ordering::Relaxed);
        self.touch();
    }

    /// A real (non-probe) dial failed on the accepting side.
    pub fn on_dial_failure(&self, reason: &str) {
        self.dial_failures.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut g) = self.last_dial_error.lock() {
            *g = Some(reason.to_string());
        }
    }

    pub fn on_probe(&self, result: &str) {
        if result == "ok" {
            self.probes_ok.fetch_add(1, Ordering::Relaxed);
        } else {
            self.probes_fail.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut g) = self.last_probe.lock() {
            *g = Some(result.to_string());
        }
    }

    /// True iff no connection is currently open and the last activity was at
    /// least `idle` ago. Probe fires only when this holds.
    pub fn is_idle(&self, idle: Duration) -> bool {
        if self.conns_active.load(Ordering::Relaxed) != 0 {
            return false;
        }
        let last = self.last_activity_ms.load(Ordering::Relaxed);
        now_ms().saturating_sub(last) >= idle.as_millis() as u64
    }

    /// One-line snapshot for periodic logging.
    pub fn summary(&self) -> String {
        let probe = self
            .last_probe
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "none".into());
        format!(
            "opened={} closed={} active={} bytes(to/from)={}/{} dial_fail={} probes(ok/fail)={}/{} last_probe={}",
            self.conns_opened.load(Ordering::Relaxed),
            self.conns_closed.load(Ordering::Relaxed),
            self.conns_active.load(Ordering::Relaxed),
            self.bytes_to_peer.load(Ordering::Relaxed),
            self.bytes_from_peer.load(Ordering::Relaxed),
            self.dial_failures.load(Ordering::Relaxed),
            self.probes_ok.load(Ordering::Relaxed),
            self.probes_fail.load(Ordering::Relaxed),
            probe,
        )
    }
}

/// Process-global per-forward registry. Forwards are inherently process-scoped,
/// so a global avoids threading a handle through serve/connect signatures.
#[derive(Default)]
pub struct Metrics {
    forwards: Mutex<HashMap<String, &'static ForwardStat>>,
}

impl Metrics {
    /// Get (or create) the stat for a forward keyed by its dial spec. The stat is
    /// leaked to obtain a `'static` handle — there is a small, fixed number of
    /// forwards per process, so this never grows unbounded.
    pub fn forward(&self, spec: &str) -> &'static ForwardStat {
        let mut map = self.forwards.lock().expect("metrics registry poisoned");
        if let Some(s) = map.get(spec) {
            return s;
        }
        let leaked: &'static ForwardStat = Box::leak(Box::new(ForwardStat::default()));
        map.insert(spec.to_string(), leaked);
        leaked
    }

    /// Snapshot of every known forward's summary, for periodic logging.
    pub fn all(&self) -> Vec<(String, String)> {
        let map = self.forwards.lock().expect("metrics registry poisoned");
        let mut out: Vec<_> = map
            .iter()
            .map(|(k, v)| (k.clone(), v.summary()))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// The process-global metrics registry.
pub fn registry() -> &'static Metrics {
    static REG: OnceLock<Metrics> = OnceLock::new();
    REG.get_or_init(Metrics::default)
}
