//! The resource and anomaly detectors (`AnomalyEpisodes`, `MemoryPressure`,
//! `GpuThermal`, `GpuAwakeOnBattery`, `LowDiskSpace`, `UploadBurst`, `BackgroundCpu`, `Leaks`,
//! `SystemCrash`) with episode recurrence coalescing and OLS leak trend fitting, and
//! `RuleEngine`, which runs them. `UiFreeze` lives in [`crate::freezes`], `PortExhaustion` in
//! [`crate::ports`] and `DeviceErrors` in [`crate::devlog`].

pub use crate::freezes::UiFreeze;

use crate::config::MonitorConfig;
use crate::crashlog::{
    bugcheck_category, bugcheck_full_name, raptor_lake_microcode_outdated, Crash, LogEvent,
    PreCrashContext, RAPTOR_LAKE_STABILITY_MICROCODE,
};
use crate::detector::{pct_str, AnomalyModel};
use crate::devlog::{DeviceError, DeviceErrors};
use crate::events::{fmt_duration, Event, EventSink};
use crate::features::{
    fmt_bytes, get_metric, get_metric_or, map_to_feature_array, nanmedian, MetricMap, NUM_FEATURES,
};
use crate::ports::{PortExhaustion, PortUsage};
use crate::processes::{ProcKey, ProcStats};
use crate::responsiveness::Freeze;
use crate::storage::EventRecord;
use chrono::{Local, TimeZone};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

/// Interface provided by the monitor (or test/replay harness) to detectors.
pub trait MonitorContext {
    fn cfg(&self) -> &MonitorConfig;
    fn model(&self) -> Option<&AnomalyModel>;
    fn activity(&self, since: f64) -> Value;
    fn cpu_seconds(&self, pid: u32) -> Option<f64>;
    fn name_for_pid(&self, pid: u32) -> Option<String>;
    fn foreground_pid(&self) -> Option<u32>;
    fn with_events<F, R>(&mut self, f: F) -> R
    where
        F: FnOnce(&mut dyn EventSink) -> R;
}

pub fn is_ignored(cfg: &MonitorConfig, proc_name: &str) -> bool {
    let lower = proc_name.to_ascii_lowercase();
    let base = lower.split(" [").next().unwrap_or(&lower);
    cfg.ignore_processes.iter().any(|ig| {
        let ig_l = ig.to_ascii_lowercase();
        ig_l == lower || ig_l == base
    })
}

fn fmt_top_procs(act: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(top_cpu) = act.get("top_cpu").and_then(|v| v.as_array()) {
        if let Some(c0) = top_cpu.first() {
            let cores = c0.get("cores").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let name = c0.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            if cores >= 0.25 {
                parts.push(format!("top CPU: {} ({:.1} cores)", name, cores));
            }
        }
    }
    if let Some(top_io) = act.get("top_io").and_then(|v| v.as_array()) {
        if let Some(io0) = top_io.first() {
            let r = io0.get("read_mb_s").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let w = io0
                .get("write_mb_s")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let name = io0.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            if r + w >= 1.0 {
                parts.push(format!("top I/O: {} ({:.1}R/{:.1}W MB/s)", name, r, w));
            }
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!("; {}", parts.join(", "))
    }
}

fn gpu_clients(act: &Value) -> Vec<Value> {
    act["gpu_clients"].as_array().cloned().unwrap_or_default()
}

/// Name and load of an entry in `gpu_clients`. Only the name if the load is not known.
fn gpu_client(v: &Value) -> Option<(&str, Option<f64>)> {
    match v.as_str() {
        Some(name) => Some((name, None)),
        None => Some((v["name"].as_str()?, v["sm_util_pct"].as_f64())),
    }
}

/// The programs using the GPU, for a title. A desktop has dozens of them, so only the busy ones
/// if there are any, and never more than a few.
fn fmt_gpu_clients(clients: &[Value]) -> String {
    const SHOWN: usize = 4;
    let busy = |load: Option<f64>| load.is_some_and(|l| l >= 1.0);
    let mut clients: Vec<_> = clients.iter().filter_map(gpu_client).collect();
    if clients.iter().any(|&(_, load)| busy(load)) {
        clients.retain(|&(_, load)| busy(load));
    }
    let names: Vec<String> = clients
        .iter()
        .take(SHOWN)
        .map(|(name, load)| match load {
            Some(load) if *load >= 1.0 => format!("{} ({:.0}%)", name, load),
            _ => name.to_string(),
        })
        .collect();
    let more = match clients.len().saturating_sub(SHOWN) {
        0 => String::new(),
        n => format!(" +{} more", n),
    };
    format!("{}{}", names.join(", "), more)
}

// ── 1. AnomalyEpisodes (ML kNN detector over 10 s windows) ────────────────

pub struct AnomalyEpisodes {
    streak: Vec<MetricMap>,
    gap: usize,
    pub open_ev: Option<Event>,
    peak_score: f64,
    peak_w: Option<MetricMap>,
    peak_x: Option<[f64; NUM_FEATURES]>,
    notified: bool,
    last_closed: Option<Event>,
}

impl Default for AnomalyEpisodes {
    fn default() -> Self {
        Self::new()
    }
}

impl AnomalyEpisodes {
    pub const TOAST_SUSTAIN_SEC: f64 = 60.0;
    pub const REPEAT_MERGE_SEC: f64 = 600.0;

    pub fn new() -> Self {
        Self {
            streak: Vec::new(),
            gap: 0,
            open_ev: None,
            peak_score: 0.0,
            peak_w: None,
            peak_x: None,
            notified: false,
            last_closed: None,
        }
    }

    pub fn reset(&mut self) {
        self.streak.clear();
        self.gap = 0;
    }

    pub fn close_open(&mut self, ctx: &mut impl MonitorContext, ts: f64) {
        if let Some(mut ev) = self.open_ev.take() {
            let close_ts = ts.max(ev.ts_start);
            let (sev, title, details) = self.describe(ctx, ev.ts_start, close_ts);
            ctx.with_events(|es| {
                es.close(&mut ev, close_ts, Some(&title), Some(&sev), Some(details))
            });
            self.last_closed = Some(ev);
        }
        self.reset();
    }

    pub fn on_window(
        &mut self,
        ctx: &mut impl MonitorContext,
        w: &MetricMap,
        x_opt: Option<&[f64; NUM_FEATURES]>,
        now: f64,
    ) {
        let Some(x) = x_opt else {
            return;
        };
        if ctx.model().is_none() {
            return;
        }
        let anomalous = get_metric_or(w, "anomalous", 0.0) >= 0.5;
        let score = get_metric_or(w, "score", 0.0);
        let min_consec = ctx.cfg().min_consecutive_windows;
        let max_gap = ctx.cfg().episode_gap_windows;
        let win_sec = ctx.cfg().window_sec as f64;

        if self.open_ev.is_none() {
            if anomalous {
                self.streak.push(w.clone());
                if self.streak.len() >= min_consec {
                    self.start_episode(ctx, w, now);
                }
            } else {
                self.streak.clear();
            }
            return;
        }

        if anomalous {
            self.gap = 0;
            if score >= self.peak_score {
                self.peak_score = score;
                self.peak_w = Some(w.clone());
                self.peak_x = Some(*x);
            }
            self.refresh_episode(ctx, now, false);
        } else {
            self.gap += 1;
            if self.gap >= max_gap {
                let end_ts = get_metric_or(w, "ts", now) - ((self.gap - 1) as f64) * win_sec;
                self.refresh_episode(ctx, end_ts, true);
                self.last_closed = self.open_ev.take();
                self.streak.clear();
                self.gap = 0;
            }
        }
    }

    fn start_episode(&mut self, ctx: &mut impl MonitorContext, w: &MetricMap, now: f64) {
        let ts_start = self
            .streak
            .first()
            .map(|s| get_metric_or(s, "ts", now))
            .unwrap_or(now);
        let peak_w = self
            .streak
            .iter()
            .max_by(|a, b| {
                get_metric_or(a, "score", 0.0)
                    .partial_cmp(&get_metric_or(b, "score", 0.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .cloned()
            .unwrap_or_else(|| w.clone());
        let score = get_metric_or(&peak_w, "score", 0.0);
        let merges = self
            .last_closed
            .as_ref()
            .is_some_and(|prev| ts_start - prev.ts_end <= Self::REPEAT_MERGE_SEC);
        // A milder recurrence must not replace the peak of the episode it is merged into.
        if !merges || score >= self.peak_score {
            self.peak_score = score;
            self.peak_x = Some(crate::features::to_matrix_row(&map_to_feature_array(
                &peak_w,
            )));
            self.peak_w = Some(peak_w);
        }

        if let Some(ref mut prev) = self.last_closed {
            if merges {
                ctx.with_events(|es| es.reopen(prev, now));
                self.open_ev = self.last_closed.take();
                self.refresh_episode(ctx, now, false);
                return;
            }
        }

        self.notified = false;
        let (sev, title, details) = self.describe(ctx, ts_start, now);
        let mut ev =
            ctx.with_events(|es| es.open("anomaly", &sev, &title, ts_start, details, false));
        ctx.with_events(|es| es.update(&mut ev, now, None, None, None, false));
        self.open_ev = Some(ev);
        self.maybe_notify(ctx, now);
    }

    fn refresh_episode(&mut self, ctx: &mut impl MonitorContext, ts: f64, closing: bool) {
        let Some(ref ev_snapshot) = self.open_ev else {
            return;
        };
        let ts_start = ev_snapshot.ts_start;
        let (sev, title, details) = self.describe(ctx, ts_start, ts);
        if let Some(ref mut ev) = self.open_ev {
            if closing {
                ctx.with_events(|es| es.close(ev, ts, Some(&title), Some(&sev), Some(details)));
            } else {
                ctx.with_events(|es| {
                    es.update(ev, ts, Some(&title), Some(&sev), Some(details), false)
                });
                self.maybe_notify(ctx, ts);
            }
        }
    }

    fn maybe_notify(&mut self, ctx: &mut impl MonitorContext, now: f64) {
        if self.notified {
            return;
        }
        let Some(ref mut ev) = self.open_ev else {
            return;
        };
        if now - ev.ts_start >= Self::TOAST_SUSTAIN_SEC || ev.severity == "warning" {
            ctx.with_events(|es| {
                es.update(ev, now, None, Some("warning"), None, false);
                es.notify(ev);
            });
            self.notified = true;
        }
    }

    fn describe(
        &self,
        ctx: &impl MonitorContext,
        ts_start: f64,
        ts_end: f64,
    ) -> (String, String, Value) {
        let mut reasons = Vec::new();
        let mut rarity = 0.0;
        let mut severe = false;
        if let (Some(model), Some(ref px), Some(pw)) =
            (ctx.model(), self.peak_x, self.peak_w.as_ref())
        {
            reasons = model.explain(px, pw, 3);
            rarity = model.rarity(self.peak_score);
            severe = self.peak_score >= model.severe_threshold;
        }
        let act = ctx.activity(ts_start);
        let dur = fmt_duration(ts_end - ts_start);
        let headline = if !reasons.is_empty() {
            reasons
                .iter()
                .take(2)
                .filter_map(|r| r.get("text").and_then(|v| v.as_str()))
                .collect::<Vec<_>>()
                .join("; ")
        } else if rarity > 0.0 {
            format!(
                "unusual metric combination (rarer than {} of history)",
                pct_str(1.0 - rarity)
            )
        } else {
            "a combination of readings never seen before".to_string()
        };
        let title = format!(
            "Unusual activity ({}): {}{}",
            dur,
            headline,
            fmt_top_procs(&act)
        );
        let sev = if severe || (ts_end - ts_start >= Self::TOAST_SUSTAIN_SEC) {
            "warning".to_string()
        } else {
            "info".to_string()
        };
        let details = json!({
            "peak_score": (self.peak_score * 100.0).round() / 100.0,
            "rarity_pct": ((1.0 - rarity) * 10000.0).round() / 100.0,
            "deviated_features": reasons,
            "activity": act,
        });
        (sev, title, details)
    }
}

// ── Sustained Rule State Helper (with 10-min Recurrence Coalescing) ───────

#[derive(Default)]
pub(crate) struct SustainedState {
    pub(crate) since: Option<f64>,
    pub(crate) open_ev: Option<Event>,
    pub(crate) peak: f64,
    pub(crate) last_closed: Option<Event>,
    pub(crate) last_closed_peak: f64,
}

impl SustainedState {
    const REPEAT_MERGE_SEC: f64 = 600.0;

    pub(crate) fn reset(&mut self) {
        self.since = None;
    }

    pub(crate) fn will_reopen(&self, since: f64) -> bool {
        self.last_closed
            .as_ref()
            .map(|prev| since - prev.ts_end <= Self::REPEAT_MERGE_SEC)
            .unwrap_or(false)
    }

    pub(crate) fn effective_start(&self, since: f64) -> f64 {
        if self.will_reopen(since) {
            self.last_closed
                .as_ref()
                .map(|prev| prev.ts_start)
                .unwrap_or(since)
        } else {
            since
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_or_reopen(
        &mut self,
        ctx: &mut impl MonitorContext,
        kind: &str,
        sev: &str,
        title: &str,
        since: f64,
        now: f64,
        details: Value,
    ) {
        if let Some(ref mut prev) = self.last_closed {
            if since - prev.ts_end <= Self::REPEAT_MERGE_SEC {
                ctx.with_events(|es| {
                    es.reopen(prev, now);
                    es.update(prev, now, Some(title), Some(sev), Some(details), true);
                });
                self.open_ev = self.last_closed.take();
                return;
            }
        }
        let mut ev = ctx.with_events(|es| es.open(kind, sev, title, since, details, true));
        ctx.with_events(|es| es.update(&mut ev, now, None, None, None, false));
        self.open_ev = Some(ev);
    }

    pub(crate) fn close_episode(
        &mut self,
        ctx: &mut impl MonitorContext,
        now: f64,
        title: &str,
        sev: &str,
        details: Value,
    ) {
        if let Some(mut ev) = self.open_ev.take() {
            ctx.with_events(|es| es.close(&mut ev, now, Some(title), Some(sev), Some(details)));
            self.last_closed_peak = self.peak;
            self.last_closed = Some(ev);
        }
        self.since = None;
        self.peak = 0.0;
    }

    pub(crate) fn close_open(&mut self, ctx: &mut impl MonitorContext, ts: f64) {
        if let Some(mut ev) = self.open_ev.take() {
            let close_ts = ts.max(ev.ts_start);
            ctx.with_events(|es| es.close(&mut ev, close_ts, None, None, None));
            self.last_closed_peak = self.peak;
            self.last_closed = Some(ev);
        }
        self.since = None;
        self.peak = 0.0;
    }
}

// ── 2. MemoryPressure ─────────────────────────────────────────────────────

/// The worst moment of an episode. The programs that caused it may be gone once it is over.
#[derive(Default, Clone)]
struct MemoryPeak {
    ram_pct: f64,
    commit_pct: f64,
    /// The highest rate of the episode, not of that moment.
    hard_faults_ps: f64,
    activity: Value,
}

#[derive(Default)]
pub struct MemoryPressure {
    /// `state.peak` is the higher one of both shares in `peak`.
    state: SustainedState,
    peak: MemoryPeak,
    last_closed: MemoryPeak,
}

impl MemoryPressure {
    /// From this commit charge on, programs are about to be refused memory and to crash. Say so
    /// while there is time to close something.
    const URGENT_COMMIT_PCT: f64 = 97.0;
    const URGENT_SUSTAIN_SEC: f64 = 10.0;

    pub fn reset(&mut self) {
        self.state.reset();
    }

    pub fn close_open(&mut self, ctx: &mut impl MonitorContext, ts: f64) {
        let peak = std::mem::take(&mut self.peak);
        if self.state.open_ev.is_some() {
            self.last_closed = peak;
        }
        self.state.close_open(ctx, ts);
    }

    pub fn on_sample(&mut self, ctx: &mut impl MonitorContext, s: &MetricMap, now: f64) {
        let ram = get_metric_or(s, "ram_pct", 0.0);
        let commit = get_metric_or(s, "commit_pct", 0.0);
        let ram_hi = ctx.cfg().ram_high_pct;
        let com_hi = ctx.cfg().commit_high_pct;
        let mut sustain = ctx.cfg().memory_sustain_sec;
        if commit >= Self::URGENT_COMMIT_PCT {
            sustain = sustain.min(Self::URGENT_SUSTAIN_SEC);
        }

        if ram >= ram_hi || commit >= com_hi {
            let since = *self.state.since.get_or_insert(now);
            let faults = get_metric_or(s, "hard_faults_ps", 0.0);
            if ram.max(commit) > self.state.peak {
                let peak = MemoryPeak {
                    ram_pct: ram,
                    commit_pct: commit,
                    hard_faults_ps: faults,
                    activity: ctx.activity(since),
                };
                self.raise_peak(ram.max(commit), peak);
            }
            self.peak.hard_faults_ps = self.peak.hard_faults_ps.max(faults);

            if let Some(start) = self.state.open_ev.as_ref().map(|e| e.ts_start) {
                let (sev, title, details) = self.describe(com_hi, now - start);
                if let Some(ref mut ev) = self.state.open_ev {
                    ctx.with_events(|es| {
                        es.update(ev, now, Some(&title), Some(sev), Some(details), true)
                    });
                }
            } else if now - since >= sustain {
                if self.state.will_reopen(since) {
                    let earlier = std::mem::take(&mut self.last_closed);
                    self.raise_peak(self.state.last_closed_peak, earlier);
                }
                let start = self.state.effective_start(since);
                let (sev, title, details) = self.describe(com_hi, now - start);
                self.state
                    .open_or_reopen(ctx, "memory_pressure", sev, &title, since, now, details);
            }
        } else if ram < ram_hi - 4.0 && commit < com_hi - 4.0 {
            if let Some(start) = self.state.open_ev.as_ref().map(|e| e.ts_start) {
                let (sev, title, details) = self.describe(com_hi, now - start);
                self.state.close_episode(ctx, now, &title, sev, details);
                self.last_closed = std::mem::take(&mut self.peak);
            }
            self.state.since = None;
            self.state.peak = 0.0;
            self.peak = MemoryPeak::default();
        }
    }

    fn raise_peak(&mut self, value: f64, p: MemoryPeak) {
        let faults = self.peak.hard_faults_ps.max(p.hard_faults_ps);
        if value > self.state.peak {
            self.state.peak = value;
            self.peak = p;
        }
        self.peak.hard_faults_ps = faults;
    }

    fn describe(&self, commit_high_pct: f64, duration: f64) -> (&'static str, String, Value) {
        let p = &self.peak;
        let top = p.activity["top_memory"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let hogs: Vec<String> = top
            .iter()
            .take(3)
            .map(|p| {
                let name = p["name"].as_str().unwrap_or("?");
                format!("{} ({} MB)", name, p["private_mb"].as_i64().unwrap_or(0))
            })
            .collect();
        let hogs = if hogs.is_empty() {
            String::new()
        } else {
            format!("; largest: {}", hogs.join(", "))
        };

        let sev = if p.ram_pct >= 97.0 || p.commit_pct >= 96.0 {
            "critical"
        } else {
            "warning"
        };
        let faults = p.hard_faults_ps;
        let note = if p.commit_pct >= commit_high_pct && p.ram_pct < 80.0 {
            if faults >= 50.0 {
                format!(
                    " [commit limit near exhaustion; {:.0} hard faults/s]",
                    faults
                )
            } else {
                " [commit limit near exhaustion]".to_string()
            }
        } else if faults >= 50.0 {
            format!(" [swap thrashing: {:.0} hard faults/s]", faults)
        } else {
            String::new()
        };
        let title = format!(
            "Memory pressure ({}): RAM {:.0}%, commit {:.0}% at the peak{}{}",
            fmt_duration(duration),
            p.ram_pct,
            p.commit_pct,
            note,
            hogs
        );
        let details = json!({
            "ram_pct": round1(p.ram_pct),
            "commit_pct": round1(p.commit_pct),
            "peak_pct": round1(self.state.peak),
            "peak_hard_faults_ps": round1(faults),
            "ram_gb": p.activity["memory"]["ram_gb"],
            "page_file_gb": p.activity["memory"]["page_file_gb"],
            "top_memory": top,
        });
        (sev, title, details)
    }
}

// ── 3. GpuThermal ─────────────────────────────────────────────────────────

/// Readings at the highest temperature of an episode. 0 if unknown.
#[derive(Default, Clone)]
struct GpuPeak {
    power_w: f64,
    clock_mhz: f64,
    clients: Vec<Value>,
}

#[derive(Default)]
pub struct GpuThermal {
    /// `state.peak` is the highest temperature.
    state: SustainedState,
    peak: GpuPeak,
    last_closed: GpuPeak,
}

impl GpuThermal {
    pub fn reset(&mut self) {
        self.state.reset();
    }

    pub fn close_open(&mut self, ctx: &mut impl MonitorContext, ts: f64) {
        let peak = std::mem::take(&mut self.peak);
        if self.state.open_ev.is_some() {
            self.last_closed = peak;
        }
        self.state.close_open(ctx, ts);
    }

    pub fn on_sample(&mut self, ctx: &mut impl MonitorContext, s: &MetricMap, now: f64) {
        let awake = get_metric_or(s, "gpu_awake", 0.0) >= 0.5;
        let t = get_metric(s, "gpu_temp_c");
        let throttle = get_metric_or(s, "gpu_throttle", 0.0) as u64;
        // SW thermal (0x20) | HW thermal (0x40) only: exclude 0x08 (HwSlowdown) which also
        // fires for laptop power-brake / Dynamic Boost well below thermal limits.
        let min_thr_c = ctx.cfg().gpu_throttle_min_temp_c;
        let thermal_throttle = awake && t.is_finite() && t >= min_thr_c && (throttle & 0x60) != 0;
        let warn_c = ctx.cfg().gpu_temp_warn_c;
        let crit_c = ctx.cfg().gpu_temp_crit_c;
        let sustain = ctx.cfg().gpu_temp_sustain_sec;
        let active = thermal_throttle || (t.is_finite() && t >= warn_c);
        let clear = (!t.is_finite() || t < warn_c - 3.0) && !thermal_throttle;

        if active {
            let since = *self.state.since.get_or_insert(now);
            if t >= self.state.peak {
                self.state.peak = t;
                self.peak = GpuPeak {
                    power_w: get_metric_or(s, "gpu_power_w", self.peak.power_w),
                    clock_mhz: get_metric_or(s, "gpu_clock_mhz", self.peak.clock_mhz),
                    clients: gpu_clients(&ctx.activity(since)),
                };
            }
            if let Some(start) = self.state.open_ev.as_ref().map(|e| e.ts_start) {
                let (sev, title, details) = self.describe(crit_c, now - start);
                if let Some(ref mut ev) = self.state.open_ev {
                    ctx.with_events(|es| {
                        es.update(ev, now, Some(&title), Some(sev), Some(details), true)
                    });
                }
            } else if now - since >= sustain {
                if self.state.will_reopen(since) && self.state.last_closed_peak >= self.state.peak {
                    self.state.peak = self.state.last_closed_peak;
                    self.peak = std::mem::take(&mut self.last_closed);
                }
                let start = self.state.effective_start(since);
                let (sev, title, details) = self.describe(crit_c, now - start);
                self.state
                    .open_or_reopen(ctx, "gpu_thermal", sev, &title, since, now, details);
            }
        } else if clear {
            if let Some(start) = self.state.open_ev.as_ref().map(|e| e.ts_start) {
                let (sev, title, details) = self.describe(crit_c, now - start);
                self.state.close_episode(ctx, now, &title, sev, details);
                self.last_closed = std::mem::take(&mut self.peak);
            }
            self.state.since = None;
            self.state.peak = 0.0;
            self.peak = GpuPeak::default();
        }
    }

    fn describe(&self, crit_c: f64, duration: f64) -> (&'static str, String, Value) {
        let p = &self.peak;
        let sev = if self.state.peak >= crit_c {
            "critical"
        } else {
            "warning"
        };
        let who = if p.clients.is_empty() {
            String::new()
        } else {
            format!("; GPU used by {}", fmt_gpu_clients(&p.clients))
        };
        let title = format!(
            "GPU hot ({}): peak {:.0}°C @ {:.0} W, {:.0} MHz{}",
            fmt_duration(duration),
            self.state.peak,
            p.power_w,
            p.clock_mhz,
            who
        );
        let details = json!({
            "peak_temp_c": self.state.peak,
            "gpu_power_w": p.power_w,
            "gpu_clock_mhz": p.clock_mhz,
            "gpu_clients": p.clients,
        });
        (sev, title, details)
    }
}

// ── 4. GpuAwakeOnBattery ──────────────────────────────────────────────────

/// What was measured while the GPU was awake. Once it sleeps, it uses no power and has no
/// clients anymore.
#[derive(Default, Clone)]
struct IdleDrain {
    watt_sum: f64,
    samples: u32,
    clients: Vec<Value>,
}

impl IdleDrain {
    fn watts(&self) -> f64 {
        self.watt_sum / f64::from(self.samples.max(1))
    }
}

#[derive(Default)]
pub struct GpuAwakeOnBattery {
    state: SustainedState,
    drain: IdleDrain,
    last_closed: IdleDrain,
}

impl GpuAwakeOnBattery {
    pub fn reset(&mut self) {
        self.state.reset();
    }

    pub fn close_open(&mut self, ctx: &mut impl MonitorContext, ts: f64) {
        let drain = std::mem::take(&mut self.drain);
        if self.state.open_ev.is_some() {
            self.last_closed = drain;
        }
        self.state.close_open(ctx, ts);
    }

    pub fn on_sample(&mut self, ctx: &mut impl MonitorContext, s: &MetricMap, now: f64) {
        let on_ac = get_metric_or(s, "on_ac", 1.0) >= 0.5;
        let gpu_awake = get_metric_or(s, "gpu_awake", 0.0) >= 0.5;
        let gpu_util = get_metric_or(s, "gpu_util_pct", 0.0);
        let watts = get_metric(s, "gpu_power_w");
        let sustain = ctx.cfg().gpu_battery_wake_sustain_sec;

        let active = !on_ac && gpu_awake && gpu_util < 5.0;
        let clear = on_ac || !gpu_awake || gpu_util >= 15.0;

        if active {
            let since = *self.state.since.get_or_insert(now);
            if watts.is_finite() {
                self.drain.watt_sum += watts;
                self.drain.samples += 1;
            }
            let clients = gpu_clients(&ctx.activity(since));
            if !clients.is_empty() {
                self.drain.clients = clients;
            }
            if let Some(start) = self.state.open_ev.as_ref().map(|e| e.ts_start) {
                let (title, details) = self.describe(now - start);
                if let Some(ref mut ev) = self.state.open_ev {
                    ctx.with_events(|es| {
                        es.update(ev, now, Some(&title), None, Some(details), true)
                    });
                }
            } else if now - since >= sustain {
                if self.state.will_reopen(since) {
                    let earlier = std::mem::take(&mut self.last_closed);
                    self.drain.watt_sum += earlier.watt_sum;
                    self.drain.samples += earlier.samples;
                }
                let start = self.state.effective_start(since);
                let (title, details) = self.describe(now - start);
                self.state.open_or_reopen(
                    ctx,
                    "gpu_battery_drain",
                    "warning",
                    &title,
                    since,
                    now,
                    details,
                );
            }
        } else if clear {
            if let Some(start) = self.state.open_ev.as_ref().map(|e| e.ts_start) {
                let (title, details) = self.describe(now - start);
                self.state
                    .close_episode(ctx, now, &title, "warning", details);
                self.last_closed = std::mem::take(&mut self.drain);
            }
            self.state.since = None;
            self.drain = IdleDrain::default();
        }
    }

    fn describe(&self, duration: f64) -> (String, Value) {
        let clients = &self.drain.clients;
        let users = if clients.is_empty() {
            "an unknown program".to_string()
        } else {
            fmt_gpu_clients(clients)
        };
        let title = format!(
            "Discrete GPU kept awake on battery ({}, ~{:.0} W idle drain), in use by {}",
            fmt_duration(duration),
            self.drain.watts(),
            users
        );
        let details = json!({
            "gpu_power_w": round1(self.drain.watts()),
            "gpu_clients": clients,
        });
        (title, details)
    }
}

// ── 5. LowDiskSpace ───────────────────────────────────────────────────────

pub struct LowDiskSpace {
    alerted_severity: Option<String>,
    last_alert_at: f64,
}

impl Default for LowDiskSpace {
    fn default() -> Self {
        Self::new()
    }
}

impl LowDiskSpace {
    pub const COOLDOWN_SEC: f64 = 12.0 * 3600.0;

    pub fn new() -> Self {
        Self {
            alerted_severity: None,
            last_alert_at: 0.0,
        }
    }

    pub fn on_sample(&mut self, ctx: &mut impl MonitorContext, s: &MetricMap, now: f64) {
        let free = get_metric(s, "disk_free_gb");
        if !free.is_finite() {
            return;
        }
        let warn_gb = ctx.cfg().disk_free_warn_gb;
        let crit_gb = ctx.cfg().disk_free_crit_gb;

        if free > warn_gb + 2.0 {
            self.alerted_severity = None;
            return;
        }
        let sev = if free <= crit_gb {
            "critical"
        } else if free <= warn_gb {
            "warning"
        } else {
            return;
        };

        let is_escalation =
            self.alerted_severity.as_deref() == Some("warning") && sev == "critical";
        if self.alerted_severity.is_none()
            || is_escalation
            || (now - self.last_alert_at >= Self::COOLDOWN_SEC)
        {
            self.alerted_severity = Some(sev.to_string());
            self.last_alert_at = now;
            let title = format!("Low disk space on system drive: {:.1} GB free", free);
            let details = json!({ "disk_free_gb": (free * 100.0).round() / 100.0 });
            ctx.with_events(|es| {
                es.point("low_disk_space", sev, &title, now, details);
            });
        }
    }
}

// ── 6. UploadBurst ────────────────────────────────────────────────────────

#[derive(Default)]
pub struct UploadBurst {
    state: SustainedState,
    sent_bytes: f64,
    last_closed_sent_bytes: f64,
    last_ts: Option<f64>,
}

impl UploadBurst {
    const MAX_GAP_SEC: f64 = 300.0;

    pub fn reset(&mut self) {
        self.state.reset();
        self.last_ts = None;
    }

    pub fn close_open(&mut self, ctx: &mut impl MonitorContext, ts: f64) {
        if self.state.open_ev.is_some() {
            self.last_closed_sent_bytes = self.sent_bytes;
        }
        self.state.close_open(ctx, ts);
        self.sent_bytes = 0.0;
        self.last_ts = None;
    }

    pub fn on_sample(&mut self, ctx: &mut impl MonitorContext, s: &MetricMap, now: f64) {
        let rate = get_metric(s, "net_sent_bps");
        if rate.is_nan() {
            return;
        }
        // Rates are averages since the last known one, also if that was a while ago.
        let dt = self
            .last_ts
            .map(|lt| (now - lt).clamp(0.0, Self::MAX_GAP_SEC))
            .unwrap_or(1.0);
        self.last_ts = Some(now);

        let floor = ctx.cfg().net_upload_floor_mbps * 1_048_576.0;
        let sustain = ctx.cfg().net_upload_sustain_sec;

        // Count dips below the floor too, as long as they do not end the burst.
        if rate >= floor || (self.state.since.is_some() && rate >= floor * 0.25) {
            self.sent_bytes += rate * dt;
        }

        if rate >= floor {
            let since = *self.state.since.get_or_insert(now);
            self.state.peak = self.state.peak.max(rate);
            if self.state.open_ev.is_none() && now - since >= sustain {
                if self.state.will_reopen(since) {
                    self.state.peak = self.state.peak.max(self.state.last_closed_peak);
                    self.sent_bytes += self.last_closed_sent_bytes;
                }
                let eff_start = self.state.effective_start(since);
                let (sev, title, details) = self.describe(ctx, eff_start, now);
                self.state
                    .open_or_reopen(ctx, "upload_burst", &sev, &title, since, now, details);
            } else if let Some(eff_start) = self.state.open_ev.as_ref().map(|e| e.ts_start) {
                let (sev, title, details) = self.describe(ctx, eff_start, now);
                if let Some(ref mut ev) = self.state.open_ev {
                    ctx.with_events(|es| {
                        es.update(ev, now, Some(&title), Some(&sev), Some(details), true)
                    });
                }
            }
        } else if rate < floor * 0.25 {
            if let Some(ref ev) = self.state.open_ev {
                let since = ev.ts_start;
                let (sev, title, details) = self.describe(ctx, since, now);
                self.last_closed_sent_bytes = self.sent_bytes;
                self.state.close_episode(ctx, now, &title, &sev, details);
            } else {
                self.state.since = None;
                self.state.peak = 0.0;
            }
            self.sent_bytes = 0.0;
        }
    }

    fn describe(
        &self,
        ctx: &impl MonitorContext,
        ts_start: f64,
        ts_end: f64,
    ) -> (String, String, Value) {
        let act = ctx.activity(ts_start);
        let title = format!(
            "Sustained upload ({}): peak {}, ~{} sent{}",
            fmt_duration(ts_end - ts_start),
            fmt_bytes(self.state.peak, true),
            fmt_bytes(self.sent_bytes, false),
            fmt_top_procs(&act)
        );
        let details = json!({
            "peak_bps": self.state.peak.round(),
            "total_mb": (self.sent_bytes / 1_048_576.0 * 10.0).round() / 10.0,
            "activity": act,
        });
        ("warning".to_string(), title, details)
    }
}

// ── 7. BackgroundCpu ──────────────────────────────────────────────────────

/// CPU use of the processes with one label at one time.
#[derive(Clone, Copy)]
struct CpuUse {
    ts: f64,
    cores: f64,
    /// In the foreground, or busy on the GPU: the user is waiting for it.
    in_use: bool,
}

/// Processes with the same label in one sweep.
#[derive(Default)]
struct ProcGroup {
    /// The busiest process.
    name: String,
    pid: u32,
    busiest_cores: f64,
    processes: usize,
    cores: f64,
    in_use: bool,
}

/// Programs that keep the CPU busy without being used. All processes with the same label count
/// together: a pool of workers can fill the CPU while each of them stays below the limit.
#[derive(Default)]
pub struct BackgroundCpu {
    hist: BTreeMap<String, VecDeque<CpuUse>>,
    open_ev: BTreeMap<String, (Event, Vec<f64>)>,
    cooldown: HashMap<String, f64>,
}

impl BackgroundCpu {
    pub const COOLDOWN_SEC: f64 = 1800.0;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_sweep(&mut self, ctx: &mut impl MonitorContext, stats: &[ProcStats], now: f64) {
        let win = ctx.cfg().background_cpu_sustain_sec;
        let thr = ctx.cfg().background_cpu_cores;
        let min_samples = (win / ctx.cfg().process_interval_sec * 0.7).max(3.0) as usize;
        self.cooldown.retain(|_, until| now < *until);

        let groups = Self::group(ctx, stats, now);
        for (label, g) in &groups {
            let h = self.hist.entry(label.clone()).or_default();
            h.push_back(CpuUse {
                ts: now,
                cores: g.cores,
                in_use: g.in_use,
            });
            while h.front().is_some_and(|u| u.ts < now - win) {
                h.pop_front();
            }

            if self.open_ev.contains_key(label) {
                let recent: Vec<CpuUse> = h.iter().rev().take(6).copied().collect();
                self.update_open(ctx, label, g, &recent, now, thr);
                continue;
            }
            let start = h.front().map_or(now, |u| u.ts);
            if h.len() < min_samples || start > now - win * 0.8 || self.cooldown.contains_key(label)
            {
                continue;
            }
            let share = |n: usize| n as f64 / h.len() as f64;
            let avg_cores = h.iter().map(|u| u.cores).sum::<f64>() / h.len() as f64;
            let busy = share(h.iter().filter(|u| u.cores >= thr * 0.7).count());
            if h.iter().any(|u| u.in_use) || avg_cores < thr || busy < 0.8 {
                continue;
            }

            let title = format!(
                "{} using {:.1} CPU cores in the background for {}{}",
                g.name,
                avg_cores,
                fmt_duration(now - start),
                of_processes(g.processes)
            );
            let details = json!({
                "process": g.name,
                "pid": g.pid,
                "processes": g.processes,
                "avg_cores": (avg_cores * 100.0).round() / 100.0,
            });
            let ev = ctx.with_events(|es| {
                let mut ev = es.open("background_cpu", "warning", &title, start, details, true);
                es.update(&mut ev, now, None, None, None, false);
                ev
            });
            let cores = h.iter().map(|u| u.cores).collect();
            self.open_ev.insert(label.clone(), (ev, cores));
        }

        self.hist.retain(|label, _| groups.contains_key(label));
        let ended: Vec<String> = self
            .open_ev
            .keys()
            .filter(|label| !groups.contains_key(*label))
            .cloned()
            .collect();
        for label in ended {
            self.close_label(ctx, &label, now, "process exited");
        }
    }

    fn group(
        ctx: &impl MonitorContext,
        stats: &[ProcStats],
        now: f64,
    ) -> BTreeMap<String, ProcGroup> {
        let mut in_use: HashSet<String> = HashSet::new();
        for client in &gpu_clients(&ctx.activity(now - 30.0)) {
            // Nearly every program with a window has something open on the GPU.
            match gpu_client(client) {
                Some((name, load)) if load.is_none_or(|l| l >= 1.0) => {
                    in_use.insert(name.to_ascii_lowercase());
                }
                _ => {}
            }
        }
        for s in stats.iter().filter(|s| s.foreground) {
            in_use.insert(s.name.to_ascii_lowercase());
            in_use.insert(s.base_name.to_ascii_lowercase());
        }

        let mut groups: BTreeMap<String, ProcGroup> = BTreeMap::new();
        for s in stats.iter().filter(|s| !is_ignored(ctx.cfg(), &s.name)) {
            let label = s.name.to_ascii_lowercase();
            let used =
                in_use.contains(&label) || in_use.contains(&s.base_name.to_ascii_lowercase());
            let g = groups.entry(label).or_default();
            g.processes += 1;
            g.cores += s.cpu_cores;
            g.in_use |= used;
            if g.processes == 1 || s.cpu_cores > g.busiest_cores {
                g.name = s.name.clone();
                g.pid = s.pid();
                g.busiest_cores = s.cpu_cores;
            }
        }
        groups
    }

    /// `recent` are the latest readings, the newest first.
    fn update_open(
        &mut self,
        ctx: &mut impl MonitorContext,
        label: &str,
        g: &ProcGroup,
        recent: &[CpuUse],
        now: f64,
        thr: f64,
    ) {
        let n = recent.len().max(1) as f64;
        let cores = recent.iter().map(|u| u.cores).sum::<f64>() / n;
        let used = recent.iter().filter(|u| u.in_use).count() as f64 / n;
        if cores < thr / 2.0 {
            self.close_label(ctx, label, now, "CPU use dropped");
        } else if used > 0.5 {
            self.close_label(ctx, label, now, "brought to the foreground");
        } else if let Some((ref mut ev, ref mut cores)) = self.open_ev.get_mut(label) {
            cores.push(g.cores);
            if cores.len() % 12 == 0 {
                let avg = cores.iter().sum::<f64>() / (cores.len() as f64);
                let title = format!(
                    "{} used {:.1} CPU cores in the background for {}{}",
                    g.name,
                    avg,
                    fmt_duration(now - ev.ts_start),
                    of_processes(g.processes)
                );
                let details = json!({
                    "avg_cores": (avg * 100.0).round() / 100.0,
                    "pid": g.pid,
                    "processes": g.processes,
                });
                ctx.with_events(|es| es.update(ev, now, Some(&title), None, Some(details), false));
            }
        }
    }

    pub fn close_open(&mut self, ctx: &mut impl MonitorContext, ts: f64) {
        for label in self.open_ev.keys().cloned().collect::<Vec<_>>() {
            self.close_label(ctx, &label, ts, "system sleep");
        }
        self.hist.clear();
    }

    fn close_label(&mut self, ctx: &mut impl MonitorContext, label: &str, now: f64, why: &str) {
        let Some((mut ev, cores)) = self.open_ev.remove(label) else {
            return;
        };
        let avg = cores.iter().sum::<f64>() / (cores.len().max(1) as f64);
        let title = format!(
            "{} used {:.1} CPU cores in the background for {}{}",
            ev.details["process"].as_str().unwrap_or(label),
            avg,
            fmt_duration(now - ev.ts_start),
            of_processes(ev.details["processes"].as_u64().unwrap_or(1) as usize)
        );
        let details = json!({
            "avg_cores": (avg * 100.0).round() / 100.0,
            "ended": why,
        });
        ctx.with_events(|es| es.close(&mut ev, now, Some(&title), None, Some(details)));
        self.cooldown
            .insert(label.to_string(), now + Self::COOLDOWN_SEC);
    }
}

/// `" (8 processes)"`, or nothing for a single one.
fn of_processes(n: usize) -> String {
    if n > 1 {
        format!(" ({} processes)", n)
    } else {
        String::new()
    }
}

// ── 8. Leaks (Memory & Handle OLS Linear Regression) ──────────────────────

const NOT_MEMORY_LEAKS: [&str; 7] = [
    "memory compression",
    "memcompression",
    "registry",
    "system",
    "secure system",
    "vmmem",
    "vmmemwsl",
];

/// Compute `(slope_per_hour, r2, monotone_by_thirds)` of series `(t, y)`.
pub fn trend(t: &[f64], y: &[f64]) -> (f64, f64, bool) {
    let n = t.len().min(y.len());
    if n < 3 {
        return (0.0, 0.0, false);
    }
    let t0 = t[0];
    let th: Vec<f64> = t[..n].iter().map(|&ti| (ti - t0) / 3600.0).collect();
    let mean_x = th.iter().sum::<f64>() / (n as f64);
    let mean_y = y[..n].iter().sum::<f64>() / (n as f64);

    let mut num = 0.0f64;
    let mut den = 0.0f64;
    for i in 0..n {
        let dx = th[i] - mean_x;
        let dy = y[i] - mean_y;
        num += dx * dy;
        den += dx * dx;
    }
    let slope = if den > 1e-12 { num / den } else { 0.0 };
    let intercept = mean_y - slope * mean_x;

    let mut ss_res = 0.0f64;
    let mut ss_tot = 0.0f64;
    for i in 0..n {
        let pred = slope * th[i] + intercept;
        let r = y[i] - pred;
        let dy = y[i] - mean_y;
        ss_res += r * r;
        ss_tot += dy * dy;
    }
    let r2 = if ss_tot > 0.0 {
        1.0 - (ss_res / ss_tot)
    } else {
        0.0
    };

    let third = n / 3;
    let a = nanmedian(&y[..third]);
    let b = nanmedian(&y[third..2 * third]);
    let c = nanmedian(&y[2 * third..n]);
    (slope, r2, a < b && b < c)
}

pub struct Leaks {
    hist: HashMap<ProcKey, VecDeque<(f64, f64, f64)>>,
    names: HashMap<ProcKey, (String, String)>, // (enriched_name, base_name)
    pub reported: HashMap<(String, String), (f64, f64)>,
    next_sample: f64,
    next_check: f64,
}

impl Default for Leaks {
    fn default() -> Self {
        Self::new(&[])
    }
}

impl Leaks {
    pub const SAMPLE_SEC: f64 = 120.0;
    pub const CHECK_SEC: f64 = 300.0;
    pub const MIN_R2: f64 = 0.8;
    pub const REMIND_SEC: f64 = 30.0 * 86400.0;
    pub const REMIND_FACTOR: f64 = 2.0;

    pub fn new(recent_leak_events: &[EventRecord]) -> Self {
        let mut reported: HashMap<(String, String), (f64, f64)> = HashMap::new();
        for ev in recent_leak_events {
            let Some(proc_name) = ev.details.get("process").and_then(|v| v.as_str()) else {
                continue;
            };
            let val = if ev.kind == "handle_leak" {
                ev.details
                    .get("handles")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0)
            } else {
                ev.details
                    .get("private_mb")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0)
                    * 1_048_576.0
            };
            let k = (ev.kind.clone(), proc_name.to_ascii_lowercase());
            match reported.get(&k) {
                Some(&(_, prev_ts)) if prev_ts >= ev.ts => {}
                _ => {
                    reported.insert(k, (val, ev.ts));
                }
            }
        }
        Self {
            hist: HashMap::new(),
            names: HashMap::new(),
            reported,
            next_sample: 0.0,
            next_check: 0.0,
        }
    }

    pub fn on_sweep(&mut self, ctx: &mut impl MonitorContext, stats: &[ProcStats], now: f64) {
        if now < self.next_sample {
            return;
        }
        self.next_sample = now + Self::SAMPLE_SEC;
        let horizon = now - ctx.cfg().leak_history_hours * 3600.0;

        let mut seen = HashSet::with_capacity(stats.len());
        for s in stats {
            seen.insert(s.key);
            let h = self.hist.entry(s.key).or_default();
            h.push_back((now, s.private_bytes as f64, s.handles as f64));
            self.names
                .insert(s.key, (s.name.clone(), s.base_name.clone()));
            while let Some(&(t0, _, _)) = h.front() {
                if t0 < horizon {
                    h.pop_front();
                } else {
                    break;
                }
            }
        }

        let dead: Vec<ProcKey> = self
            .hist
            .keys()
            .filter(|k| !seen.contains(*k))
            .copied()
            .collect();
        for k in dead {
            self.hist.remove(&k);
            self.names.remove(&k);
        }

        if now >= self.next_check {
            self.next_check = now + Self::CHECK_SEC;
            let keys: Vec<ProcKey> = self.hist.keys().copied().collect();
            for key in keys {
                let Some((name, base_name)) = self.names.get(&key).cloned() else {
                    continue;
                };
                if is_ignored(ctx.cfg(), &name) {
                    continue;
                }
                let h = self.hist.get(&key).unwrap().clone();
                self.check_handles(ctx, key, &name, &base_name, &h, now);
                if !NOT_MEMORY_LEAKS.contains(&base_name.to_ascii_lowercase().as_str()) {
                    self.check_memory(ctx, key, &name, &base_name, &h, now);
                }
            }
        }
    }

    fn due(&self, kind: &str, name: &str, base_name: &str, value: f64, now: f64) -> bool {
        let last = self
            .reported
            .get(&(kind.to_string(), name.to_ascii_lowercase()))
            .or_else(|| {
                self.reported
                    .get(&(kind.to_string(), base_name.to_ascii_lowercase()))
            });
        match last {
            None => true,
            Some(&(prev_val, prev_ts)) => {
                now - prev_ts >= Self::REMIND_SEC || value >= Self::REMIND_FACTOR * prev_val
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn report(
        &mut self,
        ctx: &mut impl MonitorContext,
        kind: &str,
        name: &str,
        value: f64,
        now: f64,
        title: String,
        details: Value,
    ) {
        self.reported
            .insert((kind.to_string(), name.to_ascii_lowercase()), (value, now));
        ctx.with_events(|es| {
            es.point(kind, "warning", &title, now, details);
        });
    }

    fn check_memory(
        &mut self,
        ctx: &mut impl MonitorContext,
        key: ProcKey,
        name: &str,
        base_name: &str,
        h: &VecDeque<(f64, f64, f64)>,
        now: f64,
    ) {
        if h.len() < 6 {
            return;
        }
        let min_growth = ctx.cfg().leak_min_growth_mb * 1_048_576.0;
        let t: Vec<f64> = h.iter().map(|x| x.0).collect();
        let y: Vec<f64> = h.iter().map(|x| x.1).collect();
        let span_h = (t[t.len() - 1] - t[0]) / 3600.0;
        let cur_val = y[y.len() - 1];

        if span_h < ctx.cfg().leak_min_history_hours || cur_val - y[0] < 0.75 * min_growth {
            return;
        }
        if !self.due("memory_leak", name, base_name, cur_val, now) {
            return;
        }
        let actual_growth = (cur_val - y[0]).max(0.0);
        let (slope, r2, monotone) = trend(&t, &y);
        let ols_growth = slope * span_h;
        if ols_growth >= min_growth
            && actual_growth >= 0.75 * min_growth
            && r2 >= Self::MIN_R2
            && monotone
        {
            let title = format!(
                "{} memory growing steadily: +{:.0} MB in {:.1} h ({:.0} MB/h), now {:.0} MB",
                name,
                actual_growth / 1_048_576.0,
                span_h,
                slope / 1_048_576.0,
                cur_val / 1_048_576.0
            );
            let details = json!({
                "process": name,
                "pid": key.0,
                "create_time": key.1,
                "private_mb": (cur_val / 1_048_576.0).round() as i64,
                "growth_mb": (actual_growth / 1_048_576.0).round() as i64,
                "mb_per_hour": (slope / 1_048_576.0 * 10.0).round() / 10.0,
                "r2": (r2 * 1000.0).round() / 1000.0,
                "hours_observed": (span_h * 100.0).round() / 100.0,
            });
            self.report(ctx, "memory_leak", name, cur_val, now, title, details);
        }
    }

    fn check_handles(
        &mut self,
        ctx: &mut impl MonitorContext,
        key: ProcKey,
        name: &str,
        base_name: &str,
        h: &VecDeque<(f64, f64, f64)>,
        now: f64,
    ) {
        let Some(&(_, _, current)) = h.back() else {
            return;
        };
        if current < ctx.cfg().handle_growth_min_count {
            return;
        }
        let t: Vec<f64> = h.iter().map(|x| x.0).collect();
        let y: Vec<f64> = h.iter().map(|x| x.2).collect();
        let span_h = if t.len() > 1 {
            (t[t.len() - 1] - t[0]) / 3600.0
        } else {
            0.0
        };

        let mut rate = None;
        if h.len() >= 6 && span_h >= ctx.cfg().leak_min_history_hours {
            let (slope, r2, monotone) = trend(&t, &y);
            if r2 >= Self::MIN_R2 && monotone && slope * span_h >= ctx.cfg().handle_leak_min_growth
            {
                rate = Some(slope);
            }
        }

        let mut why = if current >= ctx.cfg().handle_absolute_limit {
            format!("holds {:.0} handles (typical apps use < 10,000)", current)
        } else if rate.is_some() {
            format!("handle count growing steadily, now {:.0}", current)
        } else {
            return;
        };

        if !self.due("handle_leak", name, base_name, current, now) {
            return;
        }
        if let Some(r) = rate {
            why.push_str(&format!(" (+{:.0}/h)", r));
        }
        let title = format!("{} {}", name, why);
        let details = json!({
            "process": name,
            "pid": key.0,
            "create_time": key.1,
            "handles": current.round() as i64,
            "handles_per_hour": rate.map(|r| r.round() as i64),
            "hours_observed": (span_h * 100.0).round() / 100.0,
            "note": "Handle leaks slowly exhaust kernel memory; restarting the process frees them.",
        });
        self.report(ctx, "handle_leak", name, current, now, title, details);
    }
}

// ── 9. SystemCrash (bugchecks & unexpected shutdowns from the System event log) ──

fn fmt_local_ts(ts: f64) -> String {
    Local
        .timestamp_opt(ts as i64, 0)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

/// Turns each crash found by `crashlog` into one `system_crash` event with a likely cause and
/// what resmon saw in the minute before it. Stateless: `crashlog::CrashTracker` dedupes.
#[derive(Default)]
pub struct SystemCrash;

impl SystemCrash {
    /// Older crashes (found on a first scan of the log) are recorded without a toast.
    pub const NOTIFY_WITHIN_SEC: f64 = 24.0 * 3600.0;

    pub fn report(
        &mut self,
        ctx: &mut impl MonitorContext,
        crash: &Crash,
        pre: &PreCrashContext,
        now: f64,
    ) -> Event {
        let (sev, title, details) = Self::describe(crash, pre);
        let ts = details["crash_ts"].as_f64().unwrap_or(crash.boot_ts);
        let notify = now - crash.boot_ts <= Self::NOTIFY_WITHIN_SEC;
        ctx.with_events(|es| {
            let mut ev = es.open("system_crash", &sev, &title, ts, details, notify);
            es.close(&mut ev, ts, None, None, None);
            ev
        })
    }

    /// `(severity, title, details)` for `crash`.
    pub fn describe(crash: &Crash, pre: &PreCrashContext) -> (String, String, Value) {
        let last_ts = pre
            .samples
            .last()
            .map(|s| get_metric(s, "ts"))
            .filter(|t| t.is_finite());
        let (ts, time_source) = match (crash.crash_ts, last_ts) {
            (Some(t), _) => (t.min(crash.boot_ts), "eventlog_6008"),
            (None, Some(l)) => (l, "last_sample"),
            (None, None) => (crash.boot_ts, "boot"),
        };
        let (cause, cause_text, factors) = Self::classify_cause(crash, pre, ts);
        let (last_seen, last_seen_text) = Self::last_seen(pre, ts);

        let head = if crash.is_bugcheck() {
            format!("Blue screen {}", crash.label())
        } else {
            "Unexpected shutdown (no bugcheck)".to_string()
        };
        let title = format!(
            "{} at {}; likely cause: {}; {}",
            head,
            fmt_local_ts(ts),
            cause_text,
            last_seen_text
        );

        let code = crash.bugcheck.filter(|&c| c != 0);
        let events_before: Vec<Value> = pre
            .events_before
            .iter()
            .map(|e| {
                json!({
                    "id": e.id,
                    "kind": e.kind,
                    "severity": e.severity,
                    "offset_sec": round1(e.ts - ts),
                    "title": e.title.chars().take(160).collect::<String>(),
                })
            })
            .collect();
        let details = json!({
            "bugcheck": crash.is_bugcheck(),
            "bugcheck_code": code,
            "bugcheck_hex": code.map(|c| format!("0x{:X}", c)),
            "bugcheck_name": code.and_then(bugcheck_full_name),
            "bugcheck_params": code.map(|_| {
                crash.params.iter().map(|p| format!("0x{:X}", p)).collect::<Vec<_>>()
            }),
            "hung_processor": crash.hung_processor(),
            "dump_path": crash.dump_path,
            "report_id": crash.report_id,
            "crash_ts": ts,
            "crash_time": fmt_local_ts(ts),
            "crash_time_source": time_source,
            "boot_ts": crash.boot_ts,
            "boot_time": fmt_local_ts(crash.boot_ts),
            "sleep_in_progress": crash.sleep_state,
            "power_button": crash.power_button,
            "cause": cause,
            "cause_explanation": cause_text,
            "factors": factors,
            "last_seen": last_seen,
            "events_before": events_before,
            "cpu": pre.cpu,
            "event_log": {
                "kernel_power_41": crash.has_kernel_power,
                "unexpected_shutdown_6008": crash.has_unexpected_shutdown,
                "wer_1001": crash.has_wer,
                "record_ids": crash.record_ids,
            },
        });
        ("critical".to_string(), title, details)
    }

    fn classify_cause(
        crash: &Crash,
        pre: &PreCrashContext,
        crash_ts: f64,
    ) -> (String, String, Vec<&'static str>) {
        let code = crash.bugcheck.unwrap_or(0);
        let cause = if crash.is_bugcheck() {
            bugcheck_category(code)
        } else {
            "unexpected_shutdown"
        };
        let p = crash.params;
        let base = match cause {
            "cpu_watchdog" => format!(
                "logical CPU {} stopped answering clock interrupts (hung processor: CPU/firmware instability or a driver spinning with interrupts off)",
                p[3]
            ),
            "hardware_error" => "uncorrectable hardware error reported by the CPU/chipset (machine check in a core, cache, memory controller or PCIe link), typically unstable voltage/clocks, heat or failing hardware".to_string(),
            "dpc_watchdog" if code == 0x133 && p[0] == 1 => {
                "kernel driver DPCs ran too long in total (DPC watchdog)".to_string()
            }
            "dpc_watchdog" if code == 0x133 => {
                "a single kernel driver DPC/ISR ran past its time limit (DPC watchdog)".to_string()
            }
            "dpc_watchdog" => "a kernel watchdog caught a driver stuck on a CPU".to_string(),
            "gpu_driver" => {
                "graphics driver / GPU scheduler failure (dxgkrnl with the Intel or NVIDIA driver)"
                    .to_string()
            }
            "driver_power" => "a driver did not finish a power transition (sleep/wake or device power state) in time".to_string(),
            "driver_fault" => {
                "a kernel driver touched invalid memory or raised an unhandled exception"
                    .to_string()
            }
            "memory_corruption" => {
                "kernel memory corruption (a faulty driver, or unstable/failing RAM)".to_string()
            }
            "storage_io" => "the kernel could not read data back from disk (storage driver, SSD or file-system error)".to_string(),
            "critical_process" => {
                "a process Windows cannot run without (csrss, wininit, smss, services) died"
                    .to_string()
            }
            "manual" => {
                "crash triggered on purpose (keyboard crash dump, NotMyFault or a debugger)"
                    .to_string()
            }
            "unexpected_shutdown" => "power was cut or the machine was forced off without a bugcheck (hard hang, held power button, or power/battery loss)".to_string(),
            _ => format!("bugcheck {} (the dump names the faulting module)", crash.label()),
        };
        let mut reasons = vec![base];
        let mut factors = Vec::new();

        if crash.power_button {
            factors.push("power_button");
            reasons.push(
                "the power button was pressed before the restart (forced power-off)".to_string(),
            );
        }
        if crash.sleep_state != 0 {
            factors.push("sleep_transition");
            reasons.push(format!(
                "it happened while the system was entering sleep or hibernation (SleepInProgress = {})",
                crash.sleep_state
            ));
        }

        let ac: Vec<bool> = pre
            .samples
            .iter()
            .map(|s| get_metric(s, "on_ac"))
            .filter(|v| v.is_finite())
            .map(|v| v >= 0.5)
            .collect();
        if ac.windows(2).any(|w| w[0] != w[1]) {
            factors.push("power_source_change");
            reasons.push(
                "the power source switched between AC and battery in the minute before".to_string(),
            );
        }
        let battery = pre
            .samples
            .iter()
            .rev()
            .map(|s| get_metric(s, "battery_pct"))
            .find(|v| v.is_finite());
        if !crash.is_bugcheck() && ac.last() == Some(&false) {
            if let Some(b) = battery.filter(|&b| b <= 5.0) {
                factors.push("battery_empty");
                reasons.push(format!(
                    "it was running on battery at {:.0}%: the battery likely ran out",
                    b
                ));
            }
        }

        if let Some(e) = pre
            .events_before
            .iter()
            .rev()
            .find(|e| e.kind == "dpc_storm")
        {
            factors.push("dpc_storm_before");
            reasons.push(format!(
                "a kernel DPC/ISR storm was recorded {} before",
                fmt_duration(crash_ts - e.ts)
            ));
        }
        let freezes: Vec<&EventRecord> = pre
            .events_before
            .iter()
            .filter(|e| e.kind == "ui_freeze")
            .collect();
        if let Some(latest) = freezes.last() {
            factors.push("ui_freezes_before");
            reasons.push(format!(
                "{} UI freeze event(s) in the 5 min before (latest {} before)",
                freezes.len(),
                fmt_duration(crash_ts - latest.ts)
            ));
        }
        if let Some(e) = pre
            .events_before
            .iter()
            .rev()
            .find(|e| e.kind == "device_error")
        {
            factors.push("device_error_before");
            reasons.push(format!(
                "Windows logged device errors just before: {}",
                e.title
            ));
        }
        if pre
            .events_before
            .iter()
            .any(|e| e.kind == "memory_pressure")
        {
            factors.push("memory_pressure_before");
            reasons.push("memory pressure was active just before".to_string());
        }

        if matches!(cause, "cpu_watchdog" | "hardware_error") {
            if let Some(cpu) = pre
                .cpu
                .as_ref()
                .filter(|c| raptor_lake_microcode_outdated(c))
            {
                factors.push("old_microcode");
                reasons.push(format!(
                    "CPU microcode {} predates Intel's Raptor Lake stability updates (0x{:X} and later)",
                    cpu["microcode"].as_str().unwrap_or("?"),
                    RAPTOR_LAKE_STABILITY_MICROCODE
                ));
            }
        }

        (cause.to_string(), reasons.join("; plus "), factors)
    }

    /// Summary of the samples (or windows) and `state.json` activity before the crash.
    fn last_seen(pre: &PreCrashContext, crash_ts: f64) -> (Value, String) {
        let rows = &pre.samples;
        let act = pre.activity.as_ref();
        if rows.is_empty() && act.is_none() {
            return (
                Value::Null,
                "resmon recorded nothing in the 10 min before it".to_string(),
            );
        }
        let vals = |col: &str| -> Vec<f64> {
            rows.iter()
                .map(|s| get_metric(s, col))
                .filter(|v| v.is_finite())
                .collect()
        };
        let last = |col: &str| -> Option<f64> {
            rows.iter()
                .rev()
                .map(|s| get_metric(s, col))
                .find(|v| v.is_finite())
        };
        let max_of = |v: &[f64]| v.iter().copied().reduce(f64::max);
        let mean_of = |v: &[f64]| (!v.is_empty()).then(|| v.iter().sum::<f64>() / v.len() as f64);
        let mean_max = |v: &[f64]| match (mean_of(v), max_of(v)) {
            (Some(m), Some(x)) => json!({ "mean": round1(m), "max": round1(x) }),
            _ => Value::Null,
        };

        let cpu = vals("cpu_pct");
        let dpc_isr: Vec<f64> = rows
            .iter()
            .filter_map(|s| {
                let parts: Vec<f64> = [get_metric(s, "dpc_pct"), get_metric(s, "isr_pct")]
                    .into_iter()
                    .filter(|v| v.is_finite())
                    .collect();
                (!parts.is_empty()).then(|| parts.iter().sum())
            })
            .collect();
        let ram = last("ram_pct");
        let on_ac = last("on_ac").map(|v| v >= 0.5);
        let battery = last("battery_pct");
        let gpu_awake = last("gpu_awake").map(|v| v >= 0.5);
        let last_ts = rows
            .last()
            .map(|s| get_metric(s, "ts"))
            .filter(|t| t.is_finite());
        let first_ts = rows
            .first()
            .map(|s| get_metric(s, "ts"))
            .filter(|t| t.is_finite());

        let names = |key: &str, unit: fn(&Value) -> String| -> Vec<String> {
            act.and_then(|a| a[key].as_array())
                .map(|arr| {
                    arr.iter()
                        .take(3)
                        .filter_map(|p| {
                            if let Some(s) = p.as_str() {
                                return Some(s.to_string());
                            }
                            let n = p["name"].as_str()?;
                            Some(format!("{}{}", n, unit(p)))
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let top_cpu = names("top_cpu", |p| {
            format!(" ({:.1} cores)", p["cores"].as_f64().unwrap_or(0.0))
        });
        let top_mem = names("top_memory", |p| {
            format!(" ({} MB)", p["private_mb"].as_i64().unwrap_or(0))
        });
        let gpu_clients = names("gpu_clients", |_| String::new());
        let foreground = act
            .and_then(|a| a["foreground"].as_str())
            .filter(|s| !s.is_empty());

        let mut parts = Vec::new();
        if let (Some(m), Some(x)) = (mean_of(&cpu), max_of(&cpu)) {
            parts.push(format!("CPU {:.0}% (peak {:.0}%)", m, x));
        }
        if let Some(r) = ram {
            parts.push(format!("RAM {:.0}%", r));
        }
        match (on_ac, battery) {
            (Some(true), _) => parts.push("on AC".to_string()),
            (Some(false), Some(b)) => parts.push(format!("on battery {:.0}%", b)),
            (Some(false), None) => parts.push("on battery".to_string()),
            _ => {}
        }
        if let Some(g) = gpu_awake {
            parts.push(if g { "dGPU awake" } else { "dGPU asleep" }.to_string());
        }
        if let (Some(m), Some(x)) = (mean_of(&dpc_isr), max_of(&dpc_isr)) {
            parts.push(format!("DPC/ISR {:.1}% (peak {:.1}%)", m, x));
        }
        if let Some(fg) = foreground {
            parts.push(format!("foreground {}", fg));
        }
        if let Some(top) = top_cpu.first() {
            parts.push(format!("top CPU {}", top));
        }
        let gap = last_ts.map(|l| crash_ts - l);
        let when = match gap {
            Some(g) if g > 30.0 => format!("last seen {} before", fmt_duration(g)),
            _ => "last seen".to_string(),
        };
        let text = if parts.is_empty() {
            format!("{}: no metrics", when)
        } else {
            format!("{}: {}", when, parts.join(", "))
        };

        let summary = json!({
            "source": if rows.is_empty() { "state.json" } else { pre.source.as_str() },
            "samples": rows.len(),
            "span_sec": match (first_ts, last_ts) {
                (Some(a), Some(b)) => Some(round1(b - a)),
                _ => None,
            },
            "last_sample_ts": last_ts,
            "last_sample_time": last_ts.map(fmt_local_ts),
            "gap_sec": gap.map(round1),
            "cpu_pct": mean_max(&cpu),
            "core_max_pct": max_of(&vals("core_max_pct")).map(round1),
            "dpc_isr_pct": mean_max(&dpc_isr),
            "dpc_max_core_pct": max_of(&vals("dpc_max_core_pct")).map(round1),
            "ram_pct": ram.map(round1),
            "commit_pct": last("commit_pct").map(round1),
            "hard_faults_ps": max_of(&vals("hard_faults_ps")).map(round1),
            "on_ac": on_ac,
            "battery_pct": battery.map(round1),
            "battery_rate_w": last("battery_rate_w").map(round1),
            "gpu_awake": gpu_awake,
            "gpu_util_pct": max_of(&vals("gpu_util_pct")).map(round1),
            "gpu_temp_c": max_of(&vals("gpu_temp_c")).map(round1),
            "cpu_mhz": last("cpu_mhz").map(round1),
            "user_active": last("user_active").map(|v| v >= 0.5),
            "foreground": foreground,
            "top_cpu": top_cpu,
            "top_memory": top_mem,
            "gpu_clients": gpu_clients,
        });
        (summary, text)
    }
}

/// All detectors of the live monitor.
pub struct RuleEngine {
    pub anomaly: AnomalyEpisodes,
    pub mem_pressure: MemoryPressure,
    pub gpu_thermal: GpuThermal,
    pub gpu_battery: GpuAwakeOnBattery,
    pub low_disk: LowDiskSpace,
    pub upload_burst: UploadBurst,
    pub ports: PortExhaustion,
    pub ui_freeze: UiFreeze,
    pub bg_cpu: BackgroundCpu,
    pub leaks: Leaks,
    pub device_errors: DeviceErrors,
    pub system_crash: SystemCrash,
}

impl RuleEngine {
    pub fn new(recent_leak_events: &[EventRecord]) -> Self {
        Self {
            anomaly: AnomalyEpisodes::new(),
            mem_pressure: MemoryPressure::default(),
            gpu_thermal: GpuThermal::default(),
            gpu_battery: GpuAwakeOnBattery::default(),
            low_disk: LowDiskSpace::new(),
            upload_burst: UploadBurst::default(),
            ports: PortExhaustion::default(),
            ui_freeze: UiFreeze::new(),
            bg_cpu: BackgroundCpu::new(),
            leaks: Leaks::new(recent_leak_events),
            device_errors: DeviceErrors::default(),
            system_crash: SystemCrash,
        }
    }

    pub fn reset(&mut self) {
        self.anomaly.reset();
        self.mem_pressure.reset();
        self.gpu_thermal.reset();
        self.gpu_battery.reset();
        self.upload_burst.reset();
        self.ports.reset();
        self.ui_freeze.reset();
    }

    pub fn set_resume_grace(&mut self, until_ts: f64) {
        self.ui_freeze.set_resume_grace(until_ts);
    }

    pub fn close_open_on_sleep(&mut self, ctx: &mut impl MonitorContext, ts: f64) {
        self.anomaly.close_open(ctx, ts);
        self.mem_pressure.close_open(ctx, ts);
        self.gpu_thermal.close_open(ctx, ts);
        self.gpu_battery.close_open(ctx, ts);
        self.upload_burst.close_open(ctx, ts);
        self.ports.close_open(ctx, ts);
        self.ui_freeze.close_open(ctx, ts);
        self.bg_cpu.close_open(ctx, ts);
    }

    pub fn on_sample(&mut self, ctx: &mut impl MonitorContext, s: &MetricMap, now: f64) {
        self.mem_pressure.on_sample(ctx, s, now);
        self.gpu_thermal.on_sample(ctx, s, now);
        self.gpu_battery.on_sample(ctx, s, now);
        self.low_disk.on_sample(ctx, s, now);
        self.upload_burst.on_sample(ctx, s, now);
        self.ui_freeze.on_sample(ctx, s, now);
    }

    pub fn on_window(
        &mut self,
        ctx: &mut impl MonitorContext,
        w: &MetricMap,
        x_opt: Option<&[f64; NUM_FEATURES]>,
        now: f64,
    ) {
        self.anomaly.on_window(ctx, w, x_opt, now);
    }

    pub fn on_sweep(&mut self, ctx: &mut impl MonitorContext, stats: &[ProcStats], now: f64) {
        self.bg_cpu.on_sweep(ctx, stats, now);
        self.leaks.on_sweep(ctx, stats, now);
    }

    pub fn on_ports(
        &mut self,
        ctx: &mut impl MonitorContext,
        usage: &PortUsage,
        refusals: &[LogEvent],
        now: f64,
    ) {
        self.ports.on_usage(ctx, usage, refusals, now);
    }

    /// To be called regularly, also without new errors: an event ends some time after the last.
    pub fn on_device_errors(
        &mut self,
        ctx: &mut impl MonitorContext,
        errors: &[DeviceError],
        now: f64,
    ) {
        self.ui_freeze.on_device_errors(errors);
        self.device_errors.on_errors(ctx, errors, now);
    }

    pub fn on_freezes(
        &mut self,
        ctx: &mut impl MonitorContext,
        completed: &[Freeze],
        ongoing: &[Freeze],
        now: f64,
    ) {
        self.ui_freeze.on_freezes(ctx, completed, ongoing, now);
    }
}

/// One-line human summary of a sample (used by `status` and `state.json`).
pub fn summarize_rates(s: &MetricMap) -> String {
    let gpu_awake = get_metric(s, "gpu_awake");
    let gpu = if !gpu_awake.is_finite() {
        "absent".to_string()
    } else if gpu_awake < 0.5 {
        "asleep".to_string()
    } else if !get_metric(s, "gpu_util_pct").is_finite() {
        "on, but its driver does not answer".to_string()
    } else {
        format!(
            "{:.0}% @ {:.0}°C, {:.0} W",
            get_metric_or(s, "gpu_util_pct", 0.0),
            get_metric_or(s, "gpu_temp_c", 0.0),
            get_metric_or(s, "gpu_power_w", 0.0)
        )
    };
    let is_ac = get_metric_or(s, "on_ac", 1.0) >= 0.5;
    let bat_pct = get_metric(s, "battery_pct");
    let bat_w = get_metric(s, "battery_rate_w");
    let pwr = if bat_pct.is_finite() {
        let base = if is_ac {
            format!("AC ({:.0}%", bat_pct)
        } else {
            format!("battery {:.0}%", bat_pct)
        };
        let rate_note = if bat_w.is_finite() && bat_w.abs() >= 0.5 {
            if is_ac {
                format!(", {:+.1} W)", bat_w)
            } else {
                format!(" ({:+.1} W)", bat_w)
            }
        } else if is_ac {
            ")".to_string()
        } else {
            String::new()
        };
        format!("{}{}", base, rate_note)
    } else if is_ac {
        "AC".to_string()
    } else {
        "battery".to_string()
    };
    let cpu_mhz = get_metric(s, "cpu_mhz");
    let cpu_max_mhz = get_metric(s, "cpu_max_mhz");
    let cpu_lim_mhz = get_metric(s, "cpu_mhz_limit");
    // Many laptops always report a limit a little below the base clock.
    const CAP_SHOWN_BELOW: f64 = 0.85;
    let freq_str = if cpu_mhz.is_finite() && cpu_mhz > 0.0 {
        if cpu_max_mhz.is_finite()
            && cpu_lim_mhz.is_finite()
            && cpu_max_mhz > 0.0
            && cpu_lim_mhz < cpu_max_mhz * CAP_SHOWN_BELOW
        {
            format!(
                " @ {:.2} GHz [cap {:.2}]",
                cpu_mhz / 1000.0,
                cpu_lim_mhz / 1000.0
            )
        } else {
            format!(" @ {:.2} GHz", cpu_mhz / 1000.0)
        }
    } else {
        String::new()
    };
    let hf = get_metric_or(s, "hard_faults_ps", 0.0);
    let hf_str = if hf >= 10.0 {
        format!(", {:.0} page faults/s", hf)
    } else {
        String::new()
    };
    format!(
        "CPU {:.0}%{} (busiest core {:.0}%), RAM {:.0}%, commit {:.0}%{}, disk {} read / {} write, net {} down / {} up, GPU {}, {}",
        get_metric_or(s, "cpu_pct", 0.0),
        freq_str,
        get_metric_or(s, "core_max_pct", 0.0),
        get_metric_or(s, "ram_pct", 0.0),
        get_metric_or(s, "commit_pct", 0.0),
        hf_str,
        fmt_bytes(get_metric(s, "disk_read_bps"), true),
        fmt_bytes(get_metric(s, "disk_write_bps"), true),
        fmt_bytes(get_metric(s, "net_recv_bps"), true),
        fmt_bytes(get_metric(s, "net_sent_bps"), true),
        gpu,
        pwr
    )
}

/// Helper to evaluate a `MetricMap` window with `AnomalyModel` if present.
pub fn score_window(model: Option<&AnomalyModel>, w: &mut MetricMap) -> [f64; NUM_FEATURES] {
    let raw_arr = map_to_feature_array(w);
    let x = crate::features::to_matrix_row(&raw_arr);
    if let Some(m) = model {
        let (score, anom) = m.evaluate_row(&x);
        w.insert("score".to_string(), score);
        w.insert("anomalous".to_string(), if anom { 1.0 } else { 0.0 });
    }
    x
}
