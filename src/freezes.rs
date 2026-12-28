//! UI freezes (`UiFreeze`) and their likely causes, and sustained driver interrupt load
//! (`DpcStorm`).

use crate::devlog::{DeviceClass, DeviceError};
use crate::events::{fmt_duration, Event};
use crate::features::{fmt_bytes, get_metric, get_metric_or, MetricMap};
use crate::hangcapture;
use crate::responsiveness::Freeze;
use crate::rules::{is_ignored, MonitorContext, SustainedState};
use crate::winapi;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};

/// What a freeze was observed on: probe name and window handle.
type FreezeKey = (String, usize);

/// Turns stalls of the foreground window, the taskbar and the compositor into `ui_freeze`
/// events. Whatever is frozen at the same time belongs to one incident and one event.
pub struct UiFreeze {
    recent_samples: VecDeque<MetricMap>,
    device_errors: VecDeque<DeviceError>,
    incident: Option<Incident>,
    start_proc_cpu: HashMap<FreezeKey, Option<f64>>,
    dpc: DpcStorm,
}

struct Incident {
    ev: Event,
    ts_start: f64,
    ts_end: f64,
    victims: Vec<Victim>,
}

/// One frozen window (or the compositor) with its own diagnosis.
struct Victim {
    key: FreezeKey,
    frozen: bool,
    freeze: Freeze,
    cause: Cause,
    metrics: Value,
}

struct Cause {
    code: String,
    text: String,
    basis: Basis,
}

/// How a cause was found, weakest first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Basis {
    /// Only the absence of anything else.
    Guess,
    /// The state of the system at that time.
    System,
    /// What the frozen thread was waiting for.
    Capture,
}

impl Default for UiFreeze {
    fn default() -> Self {
        Self::new()
    }
}

impl UiFreeze {
    pub const SAMPLE_RING: usize = 30;
    /// Freezes this close together (seconds) are the same incident.
    const INCIDENT_GAP_SEC: f64 = 2.0;
    /// Keep an incident open this long after its end. A stall is only reported as finished about
    /// 3 s later, and the other windows it hit may still follow.
    const INCIDENT_SETTLE_SEC: f64 = 5.0;
    /// Average response time from which a disk can hold up a UI thread. SSDs answer in well
    /// under 1 ms, hard disks in about 10 ms.
    const DISK_SLOW_MS: f64 = 25.0;
    /// A driver reports an error this long before or after the freeze it causes: it first waits
    /// for the device, and Windows may write the record once everything works again.
    const DEVICE_ERROR_SEC: f64 = 10.0;
    const DEVICE_ERRORS_KEPT: usize = 50;

    pub fn new() -> Self {
        Self {
            recent_samples: VecDeque::with_capacity(Self::SAMPLE_RING + 2),
            device_errors: VecDeque::new(),
            incident: None,
            start_proc_cpu: HashMap::new(),
            dpc: DpcStorm::default(),
        }
    }

    /// Suppress transient DPC/ISR interrupt bursts until `until_ts` (e.g. after S0ix resume).
    pub fn set_resume_grace(&mut self, until_ts: f64) {
        self.dpc.grace_until = self.dpc.grace_until.max(until_ts);
        self.dpc.reset();
    }

    pub fn reset(&mut self) {
        self.dpc.reset();
    }

    pub fn close_open(&mut self, ctx: &mut impl MonitorContext, ts: f64) {
        self.close_incident(ctx, ts);
        self.start_proc_cpu.clear();
        self.dpc.close_open(ctx, ts);
    }

    pub fn on_sample(&mut self, ctx: &mut impl MonitorContext, s: &MetricMap, now: f64) {
        if self.recent_samples.len() >= Self::SAMPLE_RING {
            self.recent_samples.pop_front();
        }
        self.recent_samples.push_back(s.clone());
        self.dpc.on_sample(ctx, s, now);
    }

    pub fn on_device_errors(&mut self, errors: &[DeviceError]) {
        self.device_errors.extend(errors.iter().cloned());
        let excess = self
            .device_errors
            .len()
            .saturating_sub(Self::DEVICE_ERRORS_KEPT);
        self.device_errors.drain(..excess);
    }

    pub fn on_freezes(
        &mut self,
        ctx: &mut impl MonitorContext,
        completed: &[Freeze],
        ongoing: &[Freeze],
        now: f64,
    ) {
        let key_of = |f: &Freeze| (f.source.clone(), f.hwnd);
        for f in ongoing {
            self.start_proc_cpu
                .entry(key_of(f))
                .or_insert_with(|| ctx.cpu_seconds(f.pid));
        }
        let live: HashSet<FreezeKey> = ongoing.iter().map(key_of).collect();
        if let Some(incident) = self.incident.as_mut() {
            for v in &mut incident.victims {
                v.frozen = live.contains(&v.key);
            }
        }

        // Oldest first: an incident has to be finished before the next one begins.
        let mut states: Vec<(&Freeze, bool)> = ongoing
            .iter()
            .map(|f| (f, true))
            .chain(completed.iter().map(|f| (f, false)))
            .collect();
        states.sort_by(|a, b| a.0.ts_start.total_cmp(&b.0.ts_start));
        for (f, frozen) in states {
            if self.worth_reporting(ctx, f) {
                self.record(ctx, f, frozen);
            }
        }
        for f in completed {
            self.start_proc_cpu.remove(&key_of(f));
        }

        let settled = self.incident.as_ref().is_some_and(|i| {
            i.victims.iter().all(|v| !v.frozen) && now >= i.ts_end + Self::INCIDENT_SETTLE_SEC
        });
        if settled {
            self.close_incident(ctx, now);
        }
    }

    fn worth_reporting(&self, ctx: &impl MonitorContext, f: &Freeze) -> bool {
        if !f.process.is_empty() && is_ignored(ctx.cfg(), &f.process) {
            return false;
        }
        f.timed_out || f.hung || f.duration() >= ctx.cfg().ui_freeze_sustain_sec
    }

    /// Add a freeze to the current incident, or start a new one with it.
    fn record(&mut self, ctx: &mut impl MonitorContext, f: &Freeze, frozen: bool) {
        let is_over_before = |i: &Incident| f.ts_end < i.ts_start - Self::INCIDENT_GAP_SEC;
        if self.incident.as_ref().is_some_and(is_over_before) {
            self.record_earlier(ctx, f, frozen);
            return;
        }
        let (cause, metrics) = self.classify(ctx, f);
        let victim = Victim {
            key: (f.source.clone(), f.hwnd),
            frozen,
            freeze: f.clone(),
            cause,
            metrics,
        };
        // As long as a window may still be frozen, the incident is not over.
        let same_incident = self.incident.as_ref().is_some_and(|i| {
            f.ts_start <= i.ts_end + Self::INCIDENT_GAP_SEC || i.victims.iter().any(|v| v.frozen)
        });
        if !same_incident {
            if let Some(ended) = self.incident.as_ref().map(|i| i.ts_end) {
                self.close_incident(ctx, ended);
            }
        }

        let severe = ctx.cfg().ui_severe_freeze_sec;
        if let Some(incident) = self.incident.as_mut() {
            match incident.victims.iter_mut().find(|v| v.key == victim.key) {
                // The same window can freeze twice in a row; keep its longer freeze.
                Some(known)
                    if known.freeze.ts_start != f.ts_start
                        && known.freeze.duration() > f.duration() =>
                {
                    known.frozen = frozen;
                }
                Some(known) => *known = victim,
                None => incident.victims.push(victim),
            }
            incident.ts_start = incident.ts_start.min(f.ts_start);
            incident.ts_end = incident.ts_end.max(f.ts_end);
            let (sev, title, details) = describe(
                &incident.victims,
                incident.ts_start,
                incident.ts_end,
                severe,
            );
            incident.ev.ts_start = incident.ts_start;
            ctx.with_events(|es| {
                es.update(
                    &mut incident.ev,
                    incident.ts_end,
                    Some(&title),
                    Some(sev),
                    Some(details),
                    true,
                )
            });
        } else {
            let victims = vec![victim];
            let (sev, title, details) = describe(&victims, f.ts_start, f.ts_end, severe);
            let ev =
                ctx.with_events(|es| es.open("ui_freeze", sev, &title, f.ts_start, details, true));
            self.incident = Some(Incident {
                ev,
                ts_start: f.ts_start,
                ts_end: f.ts_end,
                victims,
            });
        }
    }

    /// Report a freeze that only became known after the next incident began, without touching
    /// that one.
    fn record_earlier(&self, ctx: &mut impl MonitorContext, f: &Freeze, frozen: bool) {
        if frozen {
            return; // It is reported once it is over.
        }
        let (cause, metrics) = self.classify(ctx, f);
        let victim = Victim {
            key: (f.source.clone(), f.hwnd),
            frozen,
            freeze: f.clone(),
            cause,
            metrics,
        };
        let severe = ctx.cfg().ui_severe_freeze_sec;
        let (sev, title, details) = describe(&[victim], f.ts_start, f.ts_end, severe);
        ctx.with_events(|es| {
            let mut ev = es.open("ui_freeze", sev, &title, f.ts_start, details, true);
            es.close(&mut ev, f.ts_end, None, None, None);
        });
    }

    /// Close the incident at its own end, or at `now` if something is still frozen.
    fn close_incident(&mut self, ctx: &mut impl MonitorContext, now: f64) {
        if let Some(mut incident) = self.incident.take() {
            let end = if incident.victims.iter().any(|v| v.frozen) {
                now.max(incident.ts_start)
            } else {
                incident.ts_end
            };
            ctx.with_events(|es| es.close(&mut incident.ev, end, None, None, None));
        }
    }

    fn classify(&self, ctx: &impl MonitorContext, f: &Freeze) -> (Cause, Value) {
        let mut window: Vec<&MetricMap> = self
            .recent_samples
            .iter()
            .filter(|s| {
                let ts = get_metric_or(s, "ts", 0.0);
                ts >= f.ts_start - 2.0 && ts <= f.ts_end + 2.0
            })
            .collect();
        if window.is_empty() {
            window = self.recent_samples.iter().rev().take(5).collect();
        }
        let peak = |col: &str| -> f64 {
            window
                .iter()
                .map(|s| get_metric(s, col))
                .filter(|v| v.is_finite())
                .fold(0.0f64, f64::max)
        };

        let dpc = peak("dpc_pct");
        let isr = peak("isr_pct");
        let dpc_core = peak("dpc_max_core_pct");
        let cpu = peak("cpu_pct");
        let core_max = peak("core_max_pct");
        let ram = peak("ram_pct");
        let commit = peak("commit_pct");
        let disk_r = peak("disk_read_bps");
        let disk_w = peak("disk_write_bps");
        let disk_ms = peak("disk_latency_ms");
        let hf = peak("hard_faults_ps");
        let gpu = peak("gpu_util_pct");

        let act = ctx.activity(f.ts_start - 5.0);
        let top = |list: &str, n: usize| -> Vec<&Value> {
            act.get(list)
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().take(n).collect())
                .unwrap_or_default()
        };
        let name = |p: &Value| p["name"].as_str().unwrap_or("?").to_string();

        let key = (f.source.clone(), f.hwnd);
        let c0 = self.start_proc_cpu.get(&key).copied().flatten();
        let c1 = ctx.cpu_seconds(f.pid);
        let proc_cores = match (c0, c1) {
            (Some(a), Some(b)) if b >= a => Some((b - a) / f.duration().max(0.25)),
            _ => None,
        };

        let round1 = |v: f64| (v * 10.0).round() / 10.0;
        let metrics = json!({
            "cpu_pct": round1(cpu),
            "core_max_pct": round1(core_max),
            "dpc_pct": round1(dpc),
            "isr_pct": round1(isr),
            "dpc_max_core_pct": round1(dpc_core),
            "ram_pct": round1(ram),
            "commit_pct": round1(commit),
            "disk_read_mb_s": round1(disk_r / 1_048_576.0),
            "disk_write_mb_s": round1(disk_w / 1_048_576.0),
            "disk_latency_ms": round1(disk_ms),
            "hard_faults_ps": round1(hf),
            "gpu_util_pct": round1(gpu),
            "stalled_proc_cores": proc_cores.map(|c| (c * 100.0).round() / 100.0),
            "activity": act,
        });

        let evidence = f
            .capture
            .as_ref()
            .and_then(|cap| hangcapture::evidence(cap, f.pid));

        // Everything that was wrong at the time, most likely cause first.
        let mut found: Vec<(&str, String, Basis)> = Vec::new();

        // Plugging/unplugging the charger makes Windows switch power plans, broadcast to
        // every window and possibly change the panel refresh rate, all under the window
        // manager's lock. Look a little further back: that work lags the switch by seconds.
        let ac_states: Vec<bool> = self
            .recent_samples
            .iter()
            .filter(|s| {
                let ts = get_metric_or(s, "ts", 0.0);
                ts >= f.ts_start - 5.0 && ts <= f.ts_end + 1.0
            })
            .map(|s| get_metric(s, "on_ac"))
            .filter(|v| v.is_finite())
            .map(|v| v >= 0.5)
            .collect();
        let power_flips = ac_states.windows(2).filter(|w| w[0] != w[1]).count();
        if power_flips > 0 {
            let times = match power_flips {
                1 => "once".to_string(),
                n => format!("{} times", n),
            };
            let flicker = if power_flips >= 3 {
                ", the charger connection is flickering"
            } else {
                ""
            };
            found.push((
                "power_source_change",
                format!(
                    "power source switched between AC and battery {} at that moment (power-plan / display refresh change){}",
                    times, flicker
                ),
                Basis::System,
            ));
        }
        let device_error = |class: DeviceClass| {
            self.device_errors.iter().rev().find(|e| {
                e.class == class
                    && e.ts >= f.ts_start - Self::DEVICE_ERROR_SEC
                    && e.ts <= f.ts_end + Self::DEVICE_ERROR_SEC
            })
        };
        for (class, code) in [
            (DeviceClass::Graphics, "gpu_driver_reset"),
            (DeviceClass::Disk, "disk_error"),
            (DeviceClass::FileSystem, "disk_error"),
        ] {
            if let Some(e) = device_error(class) {
                found.push((
                    code,
                    format!("{}: {} (System log: {})", e.device, e.what, e.record),
                    Basis::System,
                ));
            }
        }
        if dpc + isr >= ctx.cfg().dpc_storm_pct || dpc_core >= DpcStorm::CORE_WARN_PCT {
            found.push((
                "dpc_storm",
                format!(
                    "kernel driver DPC/ISR storm ({:.0}% CPU, busiest core {:.0}%)",
                    dpc + isr,
                    dpc_core
                ),
                Basis::System,
            ));
        }
        if f.source == "scheduler" {
            found.push((
                "scheduler_starvation",
                format!(
                    "high-priority probe thread delayed {:.0} ms by kernel/driver activity",
                    f.max_latency_ms
                ),
                Basis::System,
            ));
        }
        if ram >= ctx.cfg().ram_high_pct
            || commit >= ctx.cfg().commit_high_pct
            || ((ram >= 75.0 || commit >= 75.0) && hf >= 150.0)
        {
            let hogs: Vec<String> = top("top_memory", 2).into_iter().map(name).collect();
            let hogs = if hogs.is_empty() {
                String::new()
            } else {
                format!("; top RAM: {}", hogs.join(", "))
            };
            let faults = if hf >= 50.0 {
                format!(", {:.0} hard page faults/s", hf)
            } else {
                String::new()
            };
            found.push((
                "memory_paging",
                format!(
                    "memory pressure / pagefile thrashing (RAM {:.0}%, commit {:.0}%{}{})",
                    ram, commit, faults, hogs
                ),
                Basis::System,
            ));
        }
        if let Some((code, text)) = evidence {
            let who = if f.process.is_empty() {
                "the app"
            } else {
                f.process.as_str()
            };
            let text = if code == "win32k_lock" {
                format!(
                    "window-manager (win32k) lock held by another thread, a system-wide stall rather than {}'s own code{}",
                    who, text
                )
            } else {
                format!("{}'s UI thread was {}", who, text)
            };
            found.push((code, text, Basis::Capture));
        }
        if disk_ms >= Self::DISK_SLOW_MS {
            let by = top("top_io", 1)
                .first()
                .map(|p| format!(", most I/O by {}", name(p)))
                .unwrap_or_default();
            found.push((
                "disk_io_stall",
                format!(
                    "slow disk (requests took {:.0} ms on average at {} read, {} written{})",
                    disk_ms,
                    fmt_bytes(disk_r, true),
                    fmt_bytes(disk_w, true),
                    by
                ),
                Basis::System,
            ));
        }
        if f.source == "compositor" || gpu >= 95.0 {
            found.push((
                "gpu_compositor_stall",
                format!("GPU / DWM composition stall (GPU load {:.0}%)", gpu),
                Basis::System,
            ));
        }
        if cpu >= 85.0 {
            let hog = top("top_cpu", 1)
                .first()
                .map(|c| {
                    format!(
                        ", top: {} ({:.1} cores)",
                        name(c),
                        c["cores"].as_f64().unwrap_or(0.0)
                    )
                })
                .unwrap_or_default();
            found.push((
                "cpu_saturation",
                format!("system-wide CPU saturation ({:.0}%{})", cpu, hog),
                Basis::System,
            ));
        }
        if found.is_empty() {
            found.push(guess_cause(f, proc_cores, core_max, cpu, ram));
        }

        let (code, _, basis) = found[0].clone();
        let mut text = found
            .into_iter()
            .map(|(_, t, _)| t)
            .collect::<Vec<_>>()
            .join("; plus ");
        if basis == Basis::Guess {
            let headline = f.capture.as_ref().and_then(|c| c["headline"].as_str());
            if let Some(h) = headline.filter(|h| !h.is_empty()) {
                text = format!("{}; captured: {}", text, h);
            }
        }
        let cause = Cause {
            code: code.to_string(),
            text,
            basis,
        };
        (cause, metrics)
    }
}

/// Without any trace of a cause, at least tell a busy UI thread from a blocked one.
fn guess_cause(
    f: &Freeze,
    proc_cores: Option<f64>,
    core_max: f64,
    cpu: f64,
    ram: f64,
) -> (&'static str, String, Basis) {
    let who = if f.process.is_empty() {
        "UI thread"
    } else {
        f.process.as_str()
    };
    let (code, text) = match proc_cores {
        Some(used) if used >= 0.7 => (
            "ui_thread_cpu_spin",
            format!(
                "{} burning CPU on its UI thread ({:.2} cores used during stall, single core {:.0}%)",
                who, used, core_max
            ),
        ),
        Some(used) if used < 0.05 => (
            "ui_thread_blocked_wait",
            format!(
                "{} UI thread sleeping on a lock, synchronous file/registry call, or network request (0 CPU used during stall)",
                who
            ),
        ),
        _ if core_max >= 90.0 => (
            "ui_thread_cpu_spin",
            format!(
                "{} main thread pegging one CPU core ({:.0}% on busiest core, system CPU {:.0}%)",
                who, core_max, cpu
            ),
        ),
        _ => (
            "ui_thread_blocked",
            format!(
                "{} main thread blocked (system CPU {:.0}%, RAM {:.0}%)",
                who, cpu, ram
            ),
        ),
    };
    (code, text, Basis::Guess)
}

/// Severity, title and details of an incident. The victim with the best-founded cause is
/// described in full, the others are listed under `affected`.
fn describe(
    victims: &[Victim],
    ts_start: f64,
    ts_end: f64,
    severe_sec: f64,
) -> (&'static str, String, Value) {
    let source_rank = |v: &Victim| match v.freeze.source.as_str() {
        "foreground" => 3,
        "taskbar" => 2,
        "compositor" => 1,
        _ => 0,
    };
    let main = victims
        .iter()
        .max_by(|a, b| {
            (a.cause.basis, source_rank(a))
                .cmp(&(b.cause.basis, source_rank(b)))
                .then(a.freeze.duration().total_cmp(&b.freeze.duration()))
        })
        .expect("an incident has a victim");
    let others: Vec<&Victim> = victims.iter().filter(|v| v.key != main.key).collect();
    let f = &main.freeze;
    let dur = victims
        .iter()
        .map(|v| v.freeze.duration())
        .fold(ts_end - ts_start, f64::max);
    let sev = if dur >= severe_sec || victims.iter().any(|v| v.freeze.source == "scheduler") {
        "critical"
    } else {
        "warning"
    };

    let mut who = vec![victim_label(f, true)];
    for o in &others {
        let label = victim_label(&o.freeze, false);
        if !who.contains(&label) {
            who.push(label);
        }
    }
    let last = who.pop().unwrap_or_default();
    let who = if who.is_empty() {
        last
    } else {
        format!("{} and {}", who.join(", "), last)
    };

    let mut flags = Vec::new();
    if victims.iter().any(|v| v.freeze.hung) {
        flags.push("marked Not Responding");
    }
    if victims.iter().any(|v| v.freeze.timed_out) {
        flags.push("ping timed out");
    }
    let flags = if flags.is_empty() {
        String::new()
    } else {
        format!(" [{}]", flags.join(", "))
    };
    let max_latency = victims
        .iter()
        .map(|v| v.freeze.max_latency_ms)
        .fold(0.0f64, f64::max);
    let title = format!(
        "UI freeze ({}): {} stalled (peak {:.0} ms){}; likely cause: {}",
        fmt_duration(dur),
        who,
        max_latency,
        flags,
        main.cause.text
    );

    let round1 = |v: f64| (v * 10.0).round() / 10.0;
    let round2 = |v: f64| (v * 100.0).round() / 100.0;
    let affected: Vec<Value> = others
        .iter()
        .map(|v| {
            json!({
                "source": v.freeze.source,
                "process": v.freeze.process,
                "pid": v.freeze.pid,
                "tid": v.freeze.tid,
                "window_title": v.freeze.title,
                "duration_sec": round2(v.freeze.duration()),
                "max_latency_ms": round1(v.freeze.max_latency_ms),
                "cause": v.cause.code,
                "hang_capture": v.freeze.capture,
            })
        })
        .collect();
    // Always set every key: updates are merged into the event, and a value left over from a
    // previous main victim would describe the wrong window.
    let details = json!({
        "source": f.source,
        "process": f.process,
        "pid": f.pid,
        "tid": f.tid,
        "window_title": f.title,
        "duration_sec": round2(dur),
        "max_latency_ms": round1(max_latency),
        "pings": f.pings,
        "timed_out": victims.iter().any(|v| v.freeze.timed_out),
        "hung": victims.iter().any(|v| v.freeze.hung),
        "cause": main.cause.code,
        "cause_explanation": main.cause.text,
        "concurrent": main.metrics,
        "hang_capture": f.capture,
        "affected": affected,
    });
    (sev, title, details)
}

fn victim_label(f: &Freeze, with_window: bool) -> String {
    match f.source.as_str() {
        "taskbar" => "Windows shell (explorer.exe taskbar)".to_string(),
        "compositor" => "Desktop compositor (dwm.exe)".to_string(),
        "scheduler" => "System scheduler (OS-wide stall)".to_string(),
        _ => {
            let who = if f.process.is_empty() {
                format!("PID {}", f.pid)
            } else {
                f.process.clone()
            };
            if with_window && !f.title.is_empty() {
                let short: String = f.title.chars().take(40).collect();
                format!("{} ({:?})", who, short)
            } else {
                who
            }
        }
    }
}

/// Peaks of one DPC/ISR episode, kept so that a recurrence merged into it carries them on.
#[derive(Default, Clone, Copy)]
struct DpcPeaks {
    /// Busiest single core in DPCs/ISRs, percent of that core.
    core_pct: f64,
    /// Longest uninterrupted burst.
    burst_sec: f64,
    disk_bps: f64,
    net_bps: f64,
}

/// Sustained time in driver interrupts: either across the whole CPU (`dpc_storm_pct`) or on one
/// core, which is what stalls the threads scheduled there.
#[derive(Default)]
struct DpcStorm {
    /// `state.peak` is the peak share of total CPU time.
    state: SustainedState,
    peaks: DpcPeaks,
    last_closed_peaks: DpcPeaks,
    drivers: Vec<String>,
    grace_until: f64,
}

impl DpcStorm {
    const MIN_SEC: f64 = 3.0;
    /// One core spending this share of its time in DPCs/ISRs counts as a storm.
    const CORE_PCT: f64 = 50.0;
    /// Below this a single busy core still has room for normal threads: recorded as "info".
    const CORE_WARN_PCT: f64 = 75.0;
    const CORE_CRIT_PCT: f64 = 90.0;
    const TOTAL_CRIT_PCT: f64 = 35.0;
    const CRIT_BURST_SEC: f64 = 15.0;

    fn reset(&mut self) {
        self.state.reset();
        self.state.peak = 0.0;
        self.peaks = DpcPeaks::default();
    }

    fn close_open(&mut self, ctx: &mut impl MonitorContext, ts: f64) {
        if self.state.open_ev.is_some() {
            self.last_closed_peaks = self.peaks;
        }
        self.state.close_open(ctx, ts);
        self.peaks = DpcPeaks::default();
    }

    fn on_sample(&mut self, ctx: &mut impl MonitorContext, s: &MetricMap, now: f64) {
        if now < self.grace_until {
            self.reset();
            return;
        }
        let total = get_metric_or(s, "dpc_pct", 0.0) + get_metric_or(s, "isr_pct", 0.0);
        let core = get_metric_or(s, "dpc_max_core_pct", 0.0);
        let storm_thr = ctx.cfg().dpc_storm_pct;
        let active = total >= storm_thr || core >= Self::CORE_PCT;
        let clear = total < storm_thr * 0.5 && core < Self::CORE_PCT * 0.5;

        if active {
            let since = *self.state.since.get_or_insert(now);
            let burst = now - since;
            let disk =
                get_metric_or(s, "disk_read_bps", 0.0) + get_metric_or(s, "disk_write_bps", 0.0);
            let net = get_metric_or(s, "net_recv_bps", 0.0) + get_metric_or(s, "net_sent_bps", 0.0);
            self.state.peak = self.state.peak.max(total);
            self.raise_peaks(DpcPeaks {
                core_pct: core,
                burst_sec: burst,
                disk_bps: disk,
                net_bps: net,
            });

            if let Some(start) = self.state.open_ev.as_ref().map(|e| e.ts_start) {
                let (sev, title, details) = self.describe(storm_thr, s, start, now);
                if let Some(ref mut ev) = self.state.open_ev {
                    ctx.with_events(|es| {
                        es.update(ev, now, Some(&title), Some(sev), Some(details), true)
                    });
                }
            } else if burst >= Self::MIN_SEC {
                if self.state.will_reopen(since) {
                    self.state.peak = self.state.peak.max(self.state.last_closed_peak);
                    self.raise_peaks(self.last_closed_peaks);
                } else {
                    self.drivers = winapi::loaded_third_party_drivers()
                        .into_iter()
                        .take(8)
                        .collect();
                }
                let start = self.state.effective_start(since);
                let (sev, title, details) = self.describe(storm_thr, s, start, now);
                self.state
                    .open_or_reopen(ctx, "dpc_storm", sev, &title, since, now, details);
            }
        } else if clear {
            if let Some(start) = self.state.open_ev.as_ref().map(|e| e.ts_start) {
                let (sev, title, details) = self.describe(storm_thr, s, start, now);
                self.last_closed_peaks = self.peaks;
                self.state.close_episode(ctx, now, &title, sev, details);
            }
            self.reset();
        }
    }

    fn raise_peaks(&mut self, p: DpcPeaks) {
        self.peaks.core_pct = self.peaks.core_pct.max(p.core_pct);
        self.peaks.burst_sec = self.peaks.burst_sec.max(p.burst_sec);
        self.peaks.disk_bps = self.peaks.disk_bps.max(p.disk_bps);
        self.peaks.net_bps = self.peaks.net_bps.max(p.net_bps);
    }

    fn severity(&self, storm_thr: f64) -> &'static str {
        let p = &self.peaks;
        let total = self.state.peak;
        let long = p.burst_sec >= Self::CRIT_BURST_SEC;
        if total >= Self::TOTAL_CRIT_PCT
            || (long && (total >= storm_thr || p.core_pct >= Self::CORE_CRIT_PCT))
        {
            "critical"
        } else if total >= storm_thr || p.core_pct >= Self::CORE_WARN_PCT {
            "warning"
        } else {
            "info"
        }
    }

    fn describe(
        &self,
        storm_thr: f64,
        s: &MetricMap,
        ts_start: f64,
        ts_end: f64,
    ) -> (&'static str, String, Value) {
        let p = &self.peaks;
        let mut load = Vec::new();
        if p.disk_bps >= 50.0 * 1_048_576.0 {
            load.push(format!("disk I/O up to {}", fmt_bytes(p.disk_bps, true)));
        }
        if p.net_bps >= 10.0 * 1_048_576.0 {
            load.push(format!("network up to {}", fmt_bytes(p.net_bps, true)));
        }
        let during = if load.is_empty() {
            String::new()
        } else {
            format!(", during {}", load.join(" and "))
        };
        let round1 = |v: f64| (v * 10.0).round() / 10.0;
        let title = format!(
            "Kernel DPC/ISR load ({}): busiest core peaked at {:.0}% in driver interrupts, {:.0}% of total CPU{}",
            fmt_duration(ts_end - ts_start),
            p.core_pct,
            self.state.peak,
            during
        );
        let details = json!({
            "dpc_pct": round1(get_metric_or(s, "dpc_pct", 0.0)),
            "isr_pct": round1(get_metric_or(s, "isr_pct", 0.0)),
            "peak_pct": round1(self.state.peak),
            "dpc_max_core_pct": round1(p.core_pct),
            "longest_burst_sec": round1(p.burst_sec),
            "peak_disk_mb_s": round1(p.disk_bps / 1_048_576.0),
            "peak_net_mb_s": round1(p.net_bps / 1_048_576.0),
            "loaded_third_party_drivers": self.drivers,
            "note": "Time in DPCs/ISRs belongs to a kernel driver (network, storage, GPU, audio). It delays threads on the affected core even when the CPU is otherwise idle.",
        });
        (self.severity(storm_thr), title, details)
    }
}
