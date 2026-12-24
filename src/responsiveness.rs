//! UI and compositor responsiveness probe (`ResponsivenessProbe`) and the merging of its
//! stalls into freezes (`StallTracker`).
//!
//! Three threads probe the foreground window, the taskbar and the compositor. They run at
//! `THREAD_PRIORITY_HIGHEST` and opt out of EcoQoS, so that a delay they measure is the
//! target's and not their own.

use crate::hangcapture;
use crate::sampler::{mono_now, unix_now};
use crate::winapi;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// One responsiveness hiccup observed on a single probe tick.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stall {
    pub ts: f64,
    pub source: String, // "foreground" | "taskbar" | "compositor" | "scheduler"
    pub latency_ms: f64,
    pub timed_out: bool,
    pub hung: bool,
    pub pid: u32,
    pub tid: u32,
    pub process: String,
    pub title: String,
    pub hwnd: usize,
}

/// Coalesced episode of consecutive stalls on the same target `(source, hwnd)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Freeze {
    pub source: String,
    pub ts_start: f64,
    pub ts_end: f64,
    pub max_latency_ms: f64,
    pub timed_out: bool,
    pub hung: bool,
    pub pid: u32,
    pub tid: u32,
    pub process: String,
    pub title: String,
    pub hwnd: usize,
    pub pings: usize,
    pub last_seen: f64,
    /// Forensic snapshot of the frozen thread taken mid-stall (see `hangcapture`).
    #[serde(default)]
    pub capture: Option<Value>,
}

impl Freeze {
    pub fn duration(&self) -> f64 {
        (self.ts_end - self.ts_start).max(self.max_latency_ms / 1000.0)
    }

    pub fn absorb(&mut self, s: &Stall) {
        self.ts_end = self.ts_end.max(s.ts);
        self.last_seen = s.ts;
        self.max_latency_ms = self.max_latency_ms.max(s.latency_ms);
        self.timed_out |= s.timed_out;
        self.hung |= s.hung;
        self.pings += 1;
        if !s.process.is_empty() {
            self.process = s.process.clone();
        }
        if !s.title.is_empty() {
            self.title = s.title.clone();
        }
    }
}

/// Pure state machine that turns raw per-tick `Stall`s into `Freeze` episodes.
pub struct StallTracker {
    pub interval_ms: u64,
    pub ping_timeout_ms: u64,
    pub stall_warn_ms: f64,
    pub active: HashMap<(String, usize), Freeze>,
    pub completed: Vec<Freeze>,
    clocks: Option<(f64, f64)>,
    grace_until: f64,
}

impl StallTracker {
    pub const MERGE_GAP_SEC: f64 = 3.0;
    pub const RESUME_GRACE_SEC: f64 = 5.0;

    pub fn new(interval_ms: u64, ping_timeout_ms: u64, stall_warn_ms: f64) -> Self {
        Self {
            interval_ms,
            ping_timeout_ms,
            stall_warn_ms,
            active: HashMap::new(),
            completed: Vec::new(),
            clocks: None,
            grace_until: 0.0,
        }
    }

    /// Returns `true` if the machine slept between the previous check and now.
    pub fn check_sleep(&mut self, now: f64, clock_pair: (f64, f64)) -> bool {
        let (up, unb) = clock_pair;
        let prev = self.clocks;
        self.clocks = Some((up, unb));
        if let Some((p_up, p_unb)) = prev {
            if (up - p_up) - (unb - p_unb) > 1.0 {
                self.active.clear();
                self.grace_until = now + Self::RESUME_GRACE_SEC;
                return true;
            }
        }
        false
    }

    pub fn check_wakeup(&self, late_wakeup_ms: f64, now: f64) -> Option<Stall> {
        let floor = ((2 * self.interval_ms) as f64).max(self.stall_warn_ms);
        if late_wakeup_ms >= floor {
            Some(Stall {
                ts: now,
                source: "scheduler".to_string(),
                latency_ms: late_wakeup_ms,
                timed_out: late_wakeup_ms >= (self.ping_timeout_ms as f64),
                hung: false,
                pid: 0,
                tid: 0,
                process: String::new(),
                title: String::new(),
                hwnd: 0,
            })
        } else {
            None
        }
    }

    pub fn step(&mut self, stalls: &[Stall], now: f64, clock_pair: Option<(f64, f64)>) {
        if let Some(cp) = clock_pair {
            if self.check_sleep(now, cp) {
                return;
            }
        }
        if now >= self.grace_until {
            for s in stalls {
                let key = (s.source.clone(), s.hwnd);
                let merge_existing = self
                    .active
                    .get(&key)
                    .map(|f| s.ts - f.last_seen <= Self::MERGE_GAP_SEC)
                    .unwrap_or(false);
                if merge_existing {
                    if let Some(f) = self.active.get_mut(&key) {
                        f.absorb(s);
                    }
                } else {
                    if let Some(old) = self.active.remove(&key) {
                        self.completed.push(old);
                    }
                    let start = s.ts - (s.latency_ms / 1000.0);
                    self.active.insert(
                        key,
                        Freeze {
                            source: s.source.clone(),
                            ts_start: start,
                            ts_end: s.ts,
                            max_latency_ms: s.latency_ms,
                            timed_out: s.timed_out,
                            hung: s.hung,
                            pid: s.pid,
                            tid: s.tid,
                            process: s.process.clone(),
                            title: s.title.clone(),
                            hwnd: s.hwnd,
                            pings: 1,
                            last_seen: s.ts,
                            capture: None,
                        },
                    );
                }
            }
        }

        let expired_keys: Vec<(String, usize)> = self
            .active
            .iter()
            .filter(|(_, f)| now - f.last_seen >= Self::MERGE_GAP_SEC)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired_keys {
            if let Some(f) = self.active.remove(&k) {
                self.completed.push(f);
            }
        }
    }

    /// Attach a mid-stall capture of `(source, hwnd)` taken at `cap_ts` to the freeze it
    /// belongs to (first capture wins). Returns `false` if no matching freeze exists yet.
    pub fn attach_capture(&mut self, source: &str, hwnd: usize, cap_ts: f64, cap: &Value) -> bool {
        let fits = |f: &Freeze| {
            f.source == source
                && f.hwnd == hwnd
                && f.capture.is_none()
                && cap_ts >= f.ts_start - 2.0
                && cap_ts <= f.ts_end + 5.0
        };
        if let Some(f) = self.active.get_mut(&(source.to_string(), hwnd)) {
            if fits(f) {
                f.capture = Some(cap.clone());
                return true;
            }
        }
        if let Some(f) = self.completed.iter_mut().rev().find(|f| fits(f)) {
            f.capture = Some(cap.clone());
            return true;
        }
        false
    }

    pub fn drain(&mut self) -> (Vec<Freeze>, Vec<Freeze>) {
        let done = std::mem::take(&mut self.completed);
        let ongoing: Vec<Freeze> = self.active.values().cloned().collect();
        (done, ongoing)
    }
}

#[derive(Debug, Clone)]
pub struct ThreadProbeState {
    pub source: String,
    pub ts: f64,
    pub started_at: f64,
    pub busy: bool,
    pub latency_ms: f64,
    pub timed_out: bool,
    pub hung: bool,
    pub late_ms: f64,
    /// Worst `late_ms` since the last [`ResponsivenessProbe::poll`].
    late_peak_ms: f64,
    pub pid: u32,
    pub tid: u32,
    pub process: String,
    pub title: String,
    pub hwnd: usize,
}

impl ThreadProbeState {
    fn new(source: &str) -> Self {
        let now = unix_now();
        Self {
            source: source.to_string(),
            ts: now,
            started_at: now,
            busy: false,
            latency_ms: 0.0,
            timed_out: false,
            hung: false,
            late_ms: 0.0,
            late_peak_ms: 0.0,
            pid: 0,
            tid: 0,
            process: String::new(),
            title: String::new(),
            hwnd: 0,
        }
    }

    fn set_late(&mut self, late_ms: f64) {
        self.late_ms = late_ms;
        self.late_peak_ms = self.late_peak_ms.max(late_ms);
    }

    pub fn to_json(&self) -> Value {
        json!({
            "source": self.source,
            "ts": self.ts,
            "started_at": self.started_at,
            "busy": self.busy,
            "latency_ms": (self.latency_ms * 10.0).round() / 10.0,
            "timed_out": self.timed_out,
            "hung": self.hung,
            "late_ms": (self.late_ms * 10.0).round() / 10.0,
            "pid": self.pid,
            "tid": self.tid,
            "process": self.process,
            "title": self.title,
            "hwnd": self.hwnd,
        })
    }
}

struct SharedProbeState {
    boosted: bool,
    threads: HashMap<String, ThreadProbeState>,
    pending_stalls: Vec<Stall>,
    /// Process name and lookup time per PID (short-lived: Windows reuses PIDs).
    pid_names: HashMap<u32, (String, f64)>,
    /// `(source, hwnd, captured_at, capture)` produced by the `probe-capture` thread.
    captures: Vec<(String, usize, f64, Value)>,
}

const PID_NAME_TTL_SEC: f64 = 30.0;
/// How often the capture thread looks for blocked probes.
pub const CAPTURE_POLL_MS: u64 = 200;
/// Minimum gap between two captures of the same thread.
pub const CAPTURE_PER_THREAD_GAP_SEC: f64 = 15.0;
/// Hard ceiling on captures per hour (a permanently hung app can't cause a capture storm).
pub const CAPTURE_MAX_PER_HOUR: usize = 40;
/// Unattached captures older than this are dropped.
pub const CAPTURE_ATTACH_TTL_SEC: f64 = 30.0;

/// A probed UI thread blocked long enough to be worth a forensic capture.
#[derive(Debug, Clone, PartialEq)]
pub struct CaptureTarget {
    /// `(source, hwnd, probe started_at)` of every probe currently stuck on this thread.
    pub sources: Vec<(String, usize, f64)>,
    pub pid: u32,
    pub tid: u32,
    pub blocked_ms: f64,
}

/// Pick in-flight `foreground` / `taskbar` probes blocked for at least `after_ms` that have
/// not been captured yet (`done`: source → probe `started_at` already handled). Probes stuck
/// on the same thread (e.g. explorer's taskbar and desktop) yield a single target.
pub fn select_due_captures(
    threads: &HashMap<String, ThreadProbeState>,
    now: f64,
    after_ms: f64,
    done: &HashMap<String, f64>,
) -> Vec<CaptureTarget> {
    let mut out: Vec<CaptureTarget> = Vec::new();
    let mut keys: Vec<&String> = threads.keys().collect();
    keys.sort();
    for k in keys {
        let st = &threads[k];
        if st.source == "compositor" || !st.busy || st.pid == 0 || st.tid == 0 {
            continue;
        }
        let blocked_ms = (now - st.started_at).max(0.0) * 1000.0;
        if blocked_ms < after_ms {
            continue;
        }
        if done.get(&st.source).is_some_and(|&t| t == st.started_at) {
            continue;
        }
        let src = (st.source.clone(), st.hwnd, st.started_at);
        if let Some(t) = out.iter_mut().find(|t| t.pid == st.pid && t.tid == st.tid) {
            t.sources.push(src);
            t.blocked_ms = t.blocked_ms.max(blocked_ms);
        } else {
            out.push(CaptureTarget {
                sources: vec![src],
                pid: st.pid,
                tid: st.tid,
                blocked_ms,
            });
        }
    }
    out
}

/// Rate limiter for hang captures: per-thread spacing plus an hourly ceiling.
pub struct CaptureBudget {
    per_thread_gap_sec: f64,
    max_per_hour: usize,
    last_by_tid: HashMap<u32, f64>,
    recent: VecDeque<f64>,
}

impl CaptureBudget {
    pub fn new(per_thread_gap_sec: f64, max_per_hour: usize) -> Self {
        Self {
            per_thread_gap_sec,
            max_per_hour,
            last_by_tid: HashMap::new(),
            recent: VecDeque::new(),
        }
    }

    pub fn try_take(&mut self, tid: u32, now: f64) -> bool {
        while self.recent.front().is_some_and(|&t| now - t >= 3600.0) {
            self.recent.pop_front();
        }
        if self.recent.len() >= self.max_per_hour {
            return false;
        }
        if self
            .last_by_tid
            .get(&tid)
            .is_some_and(|&t| now - t < self.per_thread_gap_sec)
        {
            return false;
        }
        self.last_by_tid.insert(tid, now);
        self.recent.push_back(now);
        if self.last_by_tid.len() > 256 {
            let gap = self.per_thread_gap_sec;
            self.last_by_tid.retain(|_, t| now - *t < gap);
        }
        true
    }
}

pub const COMPOSITOR_MIN_WARN_MS: f64 = 750.0;
pub const COMPOSITOR_IDLE_SUPPRESS_SEC: f64 = 60.0;

/// Decide whether a `DwmFlush()` latency sample represents a real user-visible
/// compositor stall rather than a lock-screen, display-off, or 2 Hz PSR heartbeat.
pub fn should_record_compositor_stall(
    lat_ms: f64,
    warn_ms: f64,
    locked_or_secure: bool,
    user_idle_sec: f64,
) -> bool {
    if locked_or_secure || user_idle_sec >= COMPOSITOR_IDLE_SUPPRESS_SEC {
        return false;
    }
    lat_ms >= warn_ms.max(COMPOSITOR_MIN_WARN_MS)
}

/// Decide whether a `SendMessageTimeoutW(WM_NULL)` probe on `foreground` or `taskbar`
/// represents a real user-visible UI stall rather than a lock-screen / secure-desktop artifact.
pub fn should_record_window_stall(
    lat_ms: f64,
    warn_ms: f64,
    timed_out: bool,
    hung: bool,
    alive: bool,
    locked_or_secure: bool,
) -> bool {
    if !alive || locked_or_secure {
        return false;
    }
    lat_ms >= warn_ms || timed_out || hung
}

/// HighQoS multi-threaded UI & compositor responsiveness probe.
pub struct ResponsivenessProbe {
    pub interval_ms: u64,
    pub ping_timeout_ms: u64,
    pub stall_warn_ms: f64,
    pub tracker: StallTracker,
    /// Capture wait chain + stack of foreground/taskbar threads while they are frozen.
    pub hang_capture: bool,
    stop: Arc<AtomicBool>,
    shared: Arc<Mutex<SharedProbeState>>,
    handles: Vec<JoinHandle<()>>,
    pending_captures: Vec<(String, usize, f64, Value)>,
}

impl ResponsivenessProbe {
    pub fn with_hang_capture(mut self, enabled: bool) -> Self {
        self.hang_capture = enabled;
        self
    }

    /// Blocked time after which a frozen probe target is captured: early enough to land
    /// inside a stall that ends when the ping times out.
    pub fn capture_after_ms(&self) -> f64 {
        ((self.ping_timeout_ms as f64) * 0.6).min(1000.0)
    }

    pub fn new(interval_ms: u64, ping_timeout_ms: u64, stall_warn_ms: f64) -> Self {
        let mut threads = HashMap::new();
        for src in ["foreground", "taskbar", "compositor"] {
            threads.insert(src.to_string(), ThreadProbeState::new(src));
        }
        Self {
            interval_ms,
            ping_timeout_ms,
            stall_warn_ms,
            tracker: StallTracker::new(interval_ms, ping_timeout_ms, stall_warn_ms),
            hang_capture: false,
            stop: Arc::new(AtomicBool::new(false)),
            shared: Arc::new(Mutex::new(SharedProbeState {
                boosted: false,
                threads,
                pending_stalls: Vec::new(),
                pid_names: HashMap::new(),
                captures: Vec::new(),
            })),
            handles: Vec::new(),
            pending_captures: Vec::new(),
        }
    }

    pub fn start(&mut self) {
        if !self.handles.is_empty() {
            return;
        }
        self.stop.store(false, Ordering::SeqCst);

        for source in ["foreground", "taskbar", "compositor"] {
            let stop_flag = Arc::clone(&self.stop);
            let shared_ref = Arc::clone(&self.shared);
            let interval_ms = self.interval_ms;
            let timeout_ms = self.ping_timeout_ms as u32;
            let warn_ms = self.stall_warn_ms;
            let src_name = source.to_string();

            let h = thread::Builder::new()
                .name(format!("probe-{}", source))
                .spawn(move || {
                    let b = winapi::boost_current_thread();
                    if b {
                        if let Ok(mut g) = shared_ref.lock() {
                            g.boosted = true;
                        }
                    }
                    probe_worker_loop(
                        &src_name,
                        interval_ms,
                        timeout_ms,
                        warn_ms,
                        stop_flag,
                        shared_ref,
                    );
                });
            if let Ok(handle) = h {
                self.handles.push(handle);
            }
        }

        if self.hang_capture {
            let stop_flag = Arc::clone(&self.stop);
            let shared_ref = Arc::clone(&self.shared);
            let after_ms = self.capture_after_ms();
            let h = thread::Builder::new()
                .name("probe-capture".to_string())
                .spawn(move || {
                    let _ = winapi::boost_current_thread();
                    capture_watch_loop(after_ms, stop_flag, shared_ref);
                });
            if let Ok(handle) = h {
                self.handles.push(handle);
            }
        }
    }

    pub fn close(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Probe threads may be inside SendMessageTimeoutW for up to ping_timeout_ms;
        // detach or join quickly without blocking shutdown if a target window is hung.
        self.handles.clear();
    }

    pub fn snapshot(&self) -> Value {
        if let Ok(g) = self.shared.lock() {
            let mut th_map = serde_json::Map::new();
            for (k, v) in &g.threads {
                th_map.insert(k.clone(), v.to_json());
            }
            json!({
                "alive": !self.handles.is_empty() && !self.stop.load(Ordering::Relaxed),
                "boosted": g.boosted,
                "hang_capture": self.hang_capture,
                "threads": Value::Object(th_map),
            })
        } else {
            json!({ "alive": false })
        }
    }

    pub fn poll(&mut self, now: f64) -> (Vec<Freeze>, Vec<Freeze>) {
        let mut stalls = Vec::new();
        let mut max_late = 0.0f64;
        let locked_or_secure = winapi::is_session_locked_or_secure_desktop();
        let comp_suppressed =
            locked_or_secure || winapi::user_idle_seconds() >= COMPOSITOR_IDLE_SUPPRESS_SEC;

        if let Ok(mut g) = self.shared.lock() {
            stalls.append(&mut g.pending_stalls);
            self.pending_captures.append(&mut g.captures);
            for st in g.threads.values_mut() {
                // Probes run several cycles per poll, and one stuck in a call keeps its old
                // value: take the worst since the last poll, exactly once.
                max_late = max_late.max(std::mem::take(&mut st.late_peak_ms));
                // Also synthesize an in-flight stall if a thread is currently blocked inside a call
                // for longer than stall_warn_ms
                if st.busy {
                    let min_warn = if st.source == "compositor" {
                        if comp_suppressed {
                            continue;
                        }
                        self.stall_warn_ms.max(COMPOSITOR_MIN_WARN_MS)
                    } else {
                        if locked_or_secure {
                            continue;
                        }
                        self.stall_warn_ms
                    };
                    let blocked_ms = (now - st.started_at).max(0.0) * 1000.0;
                    if blocked_ms >= min_warn {
                        stalls.push(Stall {
                            ts: now,
                            source: st.source.clone(),
                            latency_ms: blocked_ms,
                            timed_out: blocked_ms >= (self.ping_timeout_ms as f64),
                            hung: st.hung,
                            pid: st.pid,
                            tid: st.tid,
                            process: st.process.clone(),
                            title: st.title.clone(),
                            hwnd: st.hwnd,
                        });
                    }
                }
            }
        }

        if let Some(sched) = self.tracker.check_wakeup(max_late, now) {
            stalls.push(sched);
        }
        self.tracker
            .step(&stalls, now, Some(winapi::sleep_clocks()));
        let tracker = &mut self.tracker;
        self.pending_captures.retain(|(src, hwnd, ts, cap)| {
            !tracker.attach_capture(src, *hwnd, *ts, cap) && now - *ts < CAPTURE_ATTACH_TTL_SEC
        });
        self.tracker.drain()
    }
}

/// `probe-capture` thread: snapshot frozen foreground/taskbar threads while they are stuck.
fn capture_watch_loop(after_ms: f64, stop: Arc<AtomicBool>, shared: Arc<Mutex<SharedProbeState>>) {
    let mut done: HashMap<String, f64> = HashMap::new();
    let mut budget = CaptureBudget::new(CAPTURE_PER_THREAD_GAP_SEC, CAPTURE_MAX_PER_HOUR);
    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(CAPTURE_POLL_MS));
        let now = unix_now();
        let due = match shared.lock() {
            Ok(g) => select_due_captures(&g.threads, now, after_ms, &done),
            Err(_) => continue,
        };
        for t in due {
            for (src, _, started) in &t.sources {
                done.insert(src.clone(), *started);
            }
            if !budget.try_take(t.tid, now) || winapi::is_session_locked_or_secure_desktop() {
                continue;
            }
            let mut cap = hangcapture::capture_thread(t.pid, t.tid);
            cap["blocked_ms_at_capture"] = json!(t.blocked_ms.round());
            cap["sources"] = json!(t.sources.iter().map(|s| s.0.clone()).collect::<Vec<_>>());
            let ts = cap["captured_at"].as_f64().unwrap_or(now);
            if let Ok(mut g) = shared.lock() {
                for (src, hwnd, _) in &t.sources {
                    g.captures.push((src.clone(), *hwnd, ts, cap.clone()));
                }
                let excess = g.captures.len().saturating_sub(32);
                if excess > 0 {
                    g.captures.drain(..excess);
                }
            }
        }
    }
}

impl Drop for ResponsivenessProbe {
    fn drop(&mut self) {
        self.close();
    }
}

fn probe_worker_loop(
    source: &str,
    interval_ms: u64,
    timeout_ms: u32,
    warn_ms: f64,
    stop: Arc<AtomicBool>,
    shared: Arc<Mutex<SharedProbeState>>,
) {
    let interval_sec = (interval_ms as f64) / 1000.0;
    let my_pid = winapi::current_pid();
    let mut next_tick = mono_now();

    while !stop.load(Ordering::Relaxed) {
        let now_mono = mono_now();
        let late_ms = ((now_mono - next_tick) * 1000.0).max(0.0);
        let wall_start = unix_now();

        if source == "compositor" {
            if winapi::is_session_locked_or_secure_desktop()
                || winapi::user_idle_seconds() >= COMPOSITOR_IDLE_SUPPRESS_SEC
            {
                mark_idle(&shared, source, wall_start, late_ms);
            } else {
                if let Ok(mut g) = shared.lock() {
                    if let Some(st) = g.threads.get_mut(source) {
                        st.started_at = wall_start;
                        st.busy = true;
                        st.set_late(late_ms);
                        st.process = "dwm.exe".to_string();
                    }
                }
                let t0 = mono_now();
                let hr = winapi::dwm_flush();
                let raw_lat_ms = if hr == 0 {
                    (mono_now() - t0) * 1000.0
                } else {
                    0.0
                };
                let locked_after = winapi::is_session_locked_or_secure_desktop();
                let idle_after = winapi::user_idle_seconds();
                let suppressed = locked_after || idle_after >= COMPOSITOR_IDLE_SUPPRESS_SEC;
                let lat_ms = if suppressed { 0.0 } else { raw_lat_ms };
                let wall_end = unix_now();
                if let Ok(mut g) = shared.lock() {
                    if let Some(st) = g.threads.get_mut(source) {
                        st.ts = wall_end;
                        st.busy = false;
                        st.latency_ms = lat_ms;
                        st.timed_out = !suppressed && lat_ms >= (timeout_ms as f64);
                        st.hung = false;
                    }
                    if should_record_compositor_stall(raw_lat_ms, warn_ms, locked_after, idle_after)
                    {
                        g.pending_stalls.push(Stall {
                            ts: wall_end,
                            source: source.to_string(),
                            latency_ms: raw_lat_ms,
                            timed_out: raw_lat_ms >= (timeout_ms as f64),
                            hung: false,
                            pid: 0,
                            tid: 0,
                            process: "dwm.exe".to_string(),
                            title: String::new(),
                            hwnd: 0,
                        });
                    }
                }
            }
        } else if winapi::is_session_locked_or_secure_desktop() {
            mark_idle(&shared, source, wall_start, late_ms);
        } else {
            let hwnd_opt = if source == "foreground" {
                winapi::foreground_window()
            } else {
                winapi::taskbar_window()
            };

            if let Some(mut hwnd) = hwnd_opt {
                if let Some(real) = winapi::real_window_from_ghost(hwnd) {
                    hwnd = real;
                }
                let (pid, tid) = winapi::window_owner(hwnd);
                if pid != 0 && pid != my_pid {
                    let proc_name = resolve_cached_name(&shared, pid);
                    if source == "foreground" && winapi::is_lock_screen_process(&proc_name) {
                        mark_idle(&shared, source, wall_start, late_ms);
                    } else {
                        let title = winapi::window_title(hwnd);
                        let hung_before = winapi::is_hung_window(hwnd);

                        if let Ok(mut g) = shared.lock() {
                            if let Some(st) = g.threads.get_mut(source) {
                                st.started_at = wall_start;
                                st.busy = true;
                                st.set_late(late_ms);
                                st.hwnd = hwnd;
                                st.pid = pid;
                                st.tid = tid;
                                st.process = proc_name.clone();
                                st.title = title.clone();
                                st.hung = hung_before;
                            }
                        }

                        let t0 = mono_now();
                        let (ok, err) = winapi::send_null(hwnd, timeout_ms);
                        let raw_lat_ms = (mono_now() - t0) * 1000.0;
                        let timed_out = !ok && err == 1460;
                        let hung = hung_before || winapi::is_hung_window(hwnd);
                        let alive = ok || timed_out || winapi::window_owner(hwnd).0 != 0;
                        let locked_after = winapi::is_session_locked_or_secure_desktop();
                        let suppressed = !alive || locked_after;
                        let lat_ms = if suppressed { 0.0 } else { raw_lat_ms };
                        let wall_end = unix_now();

                        if let Ok(mut g) = shared.lock() {
                            if let Some(st) = g.threads.get_mut(source) {
                                st.ts = wall_end;
                                st.busy = false;
                                st.latency_ms = lat_ms;
                                st.timed_out = timed_out && !suppressed;
                                st.hung = hung && !suppressed;
                            }
                            if should_record_window_stall(
                                raw_lat_ms,
                                warn_ms,
                                timed_out,
                                hung,
                                alive,
                                locked_after,
                            ) {
                                g.pending_stalls.push(Stall {
                                    ts: wall_end,
                                    source: source.to_string(),
                                    latency_ms: raw_lat_ms.max(if hung { warn_ms } else { 0.0 }),
                                    timed_out,
                                    hung,
                                    pid,
                                    tid,
                                    process: proc_name,
                                    title,
                                    hwnd,
                                });
                            }
                        }
                    }
                } else {
                    mark_idle(&shared, source, wall_start, late_ms);
                }
            } else {
                mark_idle(&shared, source, wall_start, late_ms);
            }
        }

        next_tick += interval_sec;
        let now2 = mono_now();
        if next_tick < now2 {
            next_tick = now2 + interval_sec;
        }
        let sleep_s = (next_tick - now2).max(0.005);
        thread::sleep(Duration::from_secs_f64(sleep_s));
    }
}

fn mark_idle(shared: &Arc<Mutex<SharedProbeState>>, source: &str, ts: f64, late_ms: f64) {
    if let Ok(mut g) = shared.lock() {
        if let Some(st) = g.threads.get_mut(source) {
            st.ts = ts;
            st.busy = false;
            st.latency_ms = 0.0;
            st.timed_out = false;
            st.hung = false;
            st.set_late(late_ms);
            st.hwnd = 0;
            st.pid = 0;
            st.tid = 0;
            st.process.clear();
            st.title.clear();
        }
    }
}

fn resolve_cached_name(shared: &Arc<Mutex<SharedProbeState>>, pid: u32) -> String {
    if let Ok(g) = shared.lock() {
        if let Some((name, at)) = g.pid_names.get(&pid) {
            if mono_now() - at < PID_NAME_TTL_SEC {
                return name.clone();
            }
        }
    }
    let name = winapi::process_image_name(pid).unwrap_or_default();
    if !name.is_empty() {
        if let Ok(mut g) = shared.lock() {
            if g.pid_names.len() > 512 {
                g.pid_names.clear();
            }
            g.pid_names.insert(pid, (name.clone(), mono_now()));
        }
    }
    name
}

#[cfg(test)]
mod capture_tests {
    use super::*;

    fn busy(source: &str, pid: u32, tid: u32, hwnd: usize, started_at: f64) -> ThreadProbeState {
        let mut st = ThreadProbeState::new(source);
        st.busy = true;
        st.pid = pid;
        st.tid = tid;
        st.hwnd = hwnd;
        st.started_at = started_at;
        st
    }

    #[test]
    fn due_captures_need_block_time_skip_compositor_and_merge_shared_threads() {
        let mut threads = HashMap::new();
        threads.insert("taskbar".to_string(), busy("taskbar", 7, 70, 0x10, 100.0));
        threads.insert(
            "foreground".to_string(),
            busy("foreground", 7, 70, 0x20, 100.2),
        );
        let mut comp = busy("compositor", 9, 90, 0, 99.0);
        comp.process = "dwm.exe".into();
        threads.insert("compositor".to_string(), comp);
        let mut done = HashMap::new();

        // 0.9 s into the stall: not yet.
        assert!(select_due_captures(&threads, 100.9, 1000.0, &done).is_empty());

        // 1.1 s: one target for the shared explorer thread, carrying both probes.
        let due = select_due_captures(&threads, 101.25, 1000.0, &done);
        assert_eq!(due.len(), 1);
        assert_eq!((due[0].pid, due[0].tid), (7, 70));
        assert_eq!(due[0].sources.len(), 2);
        assert!((due[0].blocked_ms - 1250.0).abs() < 1.0);

        // Once handled, the same in-flight probes are not captured again...
        for (src, _, started) in &due[0].sources {
            done.insert(src.clone(), *started);
        }
        assert!(select_due_captures(&threads, 101.8, 1000.0, &done).is_empty());

        // ...but the next stuck probe (new started_at) is.
        threads.get_mut("taskbar").unwrap().started_at = 102.1;
        let due = select_due_captures(&threads, 103.2, 1000.0, &done);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].sources[0].0, "taskbar");

        // Idle probes are never due.
        threads.get_mut("taskbar").unwrap().busy = false;
        threads.get_mut("foreground").unwrap().busy = false;
        assert!(select_due_captures(&threads, 110.0, 1000.0, &HashMap::new()).is_empty());
    }

    #[test]
    fn capture_budget_spaces_per_thread_and_caps_per_hour() {
        let mut b = CaptureBudget::new(15.0, 3);
        assert!(b.try_take(1, 0.0));
        assert!(!b.try_take(1, 10.0), "same thread within 15 s");
        assert!(b.try_take(2, 10.0));
        assert!(b.try_take(1, 16.0));
        assert!(!b.try_take(3, 20.0), "hourly cap of 3 reached");
        assert!(b.try_take(3, 3600.5), "first capture aged out of the hour");
    }

    #[test]
    fn capture_attaches_to_matching_freeze_once() {
        let mut tr = StallTracker::new(250, 2000, 500.0);
        let stall = |ts: f64, lat: f64| Stall {
            ts,
            source: "taskbar".into(),
            latency_ms: lat,
            timed_out: false,
            hung: false,
            pid: 7,
            tid: 70,
            process: "explorer.exe".into(),
            title: String::new(),
            hwnd: 0x10,
        };
        tr.step(&[stall(100.6, 600.0)], 100.6, None);
        let cap = json!({ "headline": "waiting on ALPC → svchost.exe" });
        let other = json!({ "headline": "second" });

        assert!(
            !tr.attach_capture("taskbar", 0x99, 101.1, &cap),
            "wrong hwnd"
        );
        assert!(
            !tr.attach_capture("taskbar", 0x10, 200.0, &cap),
            "outside the freeze window"
        );
        assert!(tr.attach_capture("taskbar", 0x10, 101.1, &cap));
        assert!(
            !tr.attach_capture("taskbar", 0x10, 101.2, &other),
            "first capture wins"
        );

        tr.step(&[stall(102.0, 2000.0)], 102.0, None);
        tr.step(&[], 106.0, None);
        let (done, ongoing) = tr.drain();
        assert!(ongoing.is_empty());
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].capture.as_ref(), Some(&cap));
    }
}
