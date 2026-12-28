//! Main 1 Hz monitoring engine (`Monitor`), single-instance lock (`InstanceLock`),
//! atomic `state.json` writer, and crash (bugcheck) detection at startup.

use crate::config::MonitorConfig;
use crate::crashlog::{self, CrashTracker, LogEvent, LogWatch};
use crate::detector::{AnomalyModel, Trainer};
use crate::devlog::{self, DeviceError};
use crate::events::{EventManager, EventSink, LiveEventSink};
use crate::features::{get_metric, get_metric_or, MetricMap, WindowAggregator};
use crate::logfile;
use crate::ports;
use crate::processes::ProcessTracker;
use crate::responsiveness::ResponsivenessProbe;
use crate::rules::{summarize_rates, MonitorContext, RuleEngine};
use crate::sampler::{mono_now, unix_now, SystemSampler};
use crate::storage::{Storage, META_FAILED_UPDATE};
use crate::tray::{self, TrayController};
use crate::update::{self, Outcome, Version};
use crate::winapi;
use chrono::{Local, TimeZone};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Prevents two monitor daemons from writing to the same `data/` directory.
///
/// The lock is the open file handle: nobody else can open the file for writing while it is
/// held, and Windows closes it when the process ends, however it ends. The PID stored inside
/// only names the holder.
pub struct InstanceLock {
    pub path: PathBuf,
    file: Option<std::fs::File>,
}

impl InstanceLock {
    const FILE_SHARE_READ: u32 = 0x1;
    const ERROR_SHARING_VIOLATION: i32 = 32;

    pub fn new(path: PathBuf) -> Self {
        Self { path, file: None }
    }

    pub fn acquire(&mut self) -> Result<(), String> {
        use std::os::windows::fs::OpenOptionsExt;

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let already_running = |pid: Option<u32>| {
            format!(
                "Monitor is already running{}. Stop it first or inspect with `resmon status`.",
                pid.map(|p| format!(" (PID {})", p)).unwrap_or_default()
            )
        };
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(Self::FILE_SHARE_READ)
            .open(&self.path)
        {
            Ok(f) => f,
            Err(e) if e.raw_os_error() == Some(Self::ERROR_SHARING_VIOLATION) => {
                return Err(already_running(self.stored_pid()));
            }
            Err(e) => {
                return Err(format!(
                    "Failed to open lock file {}: {}",
                    self.path.display(),
                    e
                ))
            }
        };
        // Releases up to 4.0.0 only stored a PID. Honour it if it still belongs to a monitor;
        // after a crash or reboot the number may have gone to an unrelated process.
        if let Some(pid) = self.stored_pid() {
            if pid != winapi::current_pid() && is_monitor_process(pid) {
                return Err(already_running(Some(pid)));
            }
        }
        file.set_len(0)
            .and_then(|_| file.write_all(winapi::current_pid().to_string().as_bytes()))
            .map_err(|e| format!("Failed to write lock file {}: {}", self.path.display(), e))?;
        self.file = Some(file);
        Ok(())
    }

    fn stored_pid(&self) -> Option<u32> {
        std::fs::read_to_string(&self.path)
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    pub fn release(&mut self) {
        if self.file.take().is_some() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// `true` if `pid` is a running `resmon.exe` / `resmonw.exe`.
pub(crate) fn is_monitor_process(pid: u32) -> bool {
    winapi::process_image_name(pid).is_some_and(|n| {
        matches!(
            n.to_ascii_lowercase().as_str(),
            "resmon.exe" | "resmonw.exe"
        )
    })
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        self.release();
    }
}

/// Core state accessible to detectors via `MonitorContext`.
pub struct MonitorCore {
    pub cfg: MonitorConfig,
    pub storage: Storage,
    pub sampler: SystemSampler,
    pub aggregator: WindowAggregator,
    pub procs: ProcessTracker,
    pub events: EventManager,
    pub trainer: Trainer,
    pub model: Option<AnomalyModel>,
    pub ui_probe: Option<ResponsivenessProbe>,
    pub last_sample: Option<MetricMap>,
}

impl MonitorContext for MonitorCore {
    fn cfg(&self) -> &MonitorConfig {
        &self.cfg
    }

    fn model(&self) -> Option<&AnomalyModel> {
        self.model.as_ref()
    }

    fn activity(&self, since: f64) -> Value {
        let (top_cpu, top_io) = self.procs.top_activity(since, 4);
        let top_mem = self.procs.top_memory(5);
        let gpu_clients = self.sampler.gpu.clients().into_iter().map(|c| {
            let name = self.procs.name_for_pid(c.pid);
            let name = name.unwrap_or_else(|| format!("PID {}", c.pid));
            (name, c.load_pct)
        });
        let memory = winapi::memory_status();
        let gb = |bytes: f64| (bytes / f64::from(1u32 << 30) * 10.0).round() / 10.0;
        let user_idle = self
            .last_sample
            .as_ref()
            .map(|s| get_metric_or(s, "user_active", 1.0) < 0.5)
            .unwrap_or(false);
        json!({
            "top_cpu": top_cpu,
            "top_io": top_io,
            "top_memory": top_mem,
            "gpu_clients": gpu_clients_by_name(gpu_clients),
            "foreground": self.procs.foreground_name(),
            "user_idle": user_idle,
            "memory": {
                "ram_gb": gb(memory.ram_bytes),
                "page_file_gb": gb(memory.commit_limit_bytes - memory.ram_bytes),
            },
        })
    }

    fn cpu_seconds(&self, pid: u32) -> Option<f64> {
        self.procs.cpu_seconds(pid)
    }

    fn name_for_pid(&self, pid: u32) -> Option<String> {
        self.procs.name_for_pid(pid)
    }

    fn foreground_pid(&self) -> Option<u32> {
        self.procs.foreground_pid
    }

    fn with_events<F, R>(&mut self, f: F) -> R
    where
        F: FnOnce(&mut dyn EventSink) -> R,
    {
        let mut sink = LiveEventSink {
            storage: &mut self.storage,
            events: &mut self.events,
        };
        f(&mut sink)
    }
}

/// Programs using the GPU, the busiest first. Processes with the same name count as one.
pub fn gpu_clients_by_name(clients: impl Iterator<Item = (String, Option<f64>)>) -> Vec<Value> {
    let mut by_name: Vec<(String, Option<f64>)> = Vec::new();
    for (name, load) in clients {
        match by_name.iter_mut().find(|(known, _)| *known == name) {
            Some((_, sum)) => {
                *sum = match (*sum, load) {
                    (Some(a), Some(b)) => Some(a + b),
                    (a, b) => a.or(b),
                }
            }
            None => by_name.push((name, load)),
        }
    }
    by_name.sort_by(|a, b| b.1.unwrap_or(0.0).total_cmp(&a.1.unwrap_or(0.0)));
    by_name
        .into_iter()
        .map(|(name, load)| json!({"name": name, "sm_util_pct": load.map(f64::round)}))
        .collect()
}

/// Why two samples are further apart than planned.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Gap {
    /// The PC slept for this many seconds.
    Slept(f64),
    /// The clock was set forward by this many seconds.
    ClockForward(f64),
    /// The PC was awake, but the monitor could not take a sample for this many seconds.
    Stalled(f64),
}

/// Being awake this long without a sample is worth a line in the log.
pub const STALL_SEC: f64 = 10.0;

/// `wall_gap` is the time between two samples by the clock of the PC, `before` and `now` what
/// [`winapi::sleep_clocks`] returned with them. If the PC was only busy, the readings are still
/// good, so that must not be mistaken for sleep.
pub fn classify_gap(
    wall_gap: f64,
    threshold: f64,
    before: Option<(f64, f64)>,
    now: (f64, f64),
) -> Option<Gap> {
    let Some((up_before, awake_before)) = before else {
        return (wall_gap > threshold).then_some(Gap::Slept(wall_gap));
    };
    let up = now.0 - up_before;
    let awake = now.1 - awake_before;
    if up - awake > 1.0 {
        Some(Gap::Slept(up - awake))
    } else if wall_gap - up > threshold {
        Some(Gap::ClockForward(wall_gap - up))
    } else if awake >= STALL_SEC {
        Some(Gap::Stalled(awake))
    } else {
        None
    }
}

/// When to take the next sample (all times by [`mono_now`]). A late one does not move those
/// after it, and is not followed by a burst that catches up: that would measure rates over
/// almost no time. Beats that cannot be met are left out.
pub fn next_beat(planned: f64, started: f64, now: f64, interval: f64) -> f64 {
    let earliest = (started + 0.5 * interval).max(now);
    let next = planned + interval;
    if next < earliest {
        next + ((earliest - next) / interval).ceil() * interval
    } else {
        next
    }
}

pub struct Monitor {
    pub core: MonitorCore,
    pub rules: RuleEngine,
    pub stop: Arc<AtomicBool>,
    tray: Option<TrayController>,
    started_at: f64,
    grace_until: f64,
    last_tick_ts: Option<f64>,
    last_sleep_clocks: Option<(f64, f64)>,
    next_proc_sweep: f64,
    /// Since the start: how often the PC was awake but no sample was taken for [`STALL_SEC`],
    /// and the longest time between two samples.
    stalls: u32,
    longest_gap_sec: f64,
    /// Windows' own records about programs that got no network port.
    port_refusals: Result<LogWatch, String>,
    /// And about errors of disks, graphics and other devices.
    device_log: Result<LogWatch, String>,
    /// Records of it that were read at the start. The watch may deliver them once more.
    device_records_read: HashSet<u64>,
    next_flush: f64,
    next_train: f64,
    next_prune: f64,
    next_update_check: f64,
    /// When to delete the files of the version before an update.
    clean_up_at: f64,
    crash_tracker: CrashTracker,
    next_crash_check: f64,
    crash_log_error: Option<String>,
    /// `state.json` as the previous session left it (read before the first tick replaces it):
    /// its `activity` is the "top / foreground process" seen just before a crash.
    pre_crash_state: Option<Value>,
}

impl Monitor {
    pub const FLUSH_EVERY_SEC: f64 = 10.0;
    pub const PRUNE_EVERY_SEC: f64 = 3600.0;
    /// Look for a new version this long after the start, once the network is up, and then twice
    /// a day. Only with automatic updates turned on.
    pub const FIRST_UPDATE_CHECK_SEC: f64 = 300.0;
    pub const UPDATE_CHECK_EVERY_SEC: f64 = 43_200.0;
    /// Try again after this time if GitHub could not be reached.
    pub const UPDATE_RETRY_SEC: f64 = 3600.0;
    /// The previous version watches the new one start, and can take over again until then.
    pub const CLEAN_UP_AFTER_SEC: f64 = 90.0;
    /// Re-read the System log for new crash records this often (a bugcheck's WER dump record
    /// can land minutes after boot).
    pub const CRASH_CHECK_EVERY_SEC: f64 = 600.0;
    /// A wall clock that moves back further than this was changed by hand or by time sync.
    pub const CLOCK_BACK_SEC: f64 = 5.0;
    /// At the start, look this far back for errors of devices that nobody has seen yet, and
    /// only this far the first time.
    pub const DEVICE_LOG_DAYS: f64 = 7.0;
    pub const DEVICE_LOG_FIRST_SEC: f64 = 3600.0;

    pub fn new(cfg: MonitorConfig) -> Result<Self, String> {
        let storage = Storage::new(&cfg.db_path())?;
        let sampler = SystemSampler::new(&cfg);
        let aggregator = WindowAggregator::new(cfg.window_sec, cfg.sample_interval_sec);
        let proc_hist_sec = (cfg.window_sec as f64 * 6.0).max(120.0);
        let mut procs = ProcessTracker::new(proc_hist_sec);
        procs.cmdline_attribution = cfg.cmdline_attribution;
        let mut events = EventManager::new(&cfg);
        if let Some(saved) = storage.get_notifications_enabled() {
            events.notifier.enabled = saved;
        }
        let crash_tracker = CrashTracker::load(&storage);
        let trainer = Trainer::new(&cfg.data_dir);
        let model = trainer.load_saved(cfg.retrain_interval_min * 60.0 * 4.0);

        let recent_leaks = events.recent(&storage, &["memory_leak", "handle_leak"], 30.0);
        let rules = RuleEngine::new(&recent_leaks);

        let ui_probe = if cfg.ui_probe_enabled {
            Some(
                ResponsivenessProbe::new(
                    cfg.ui_probe_interval_ms,
                    cfg.ui_ping_timeout_ms,
                    cfg.ui_stall_warn_ms,
                )
                .with_hang_capture(cfg.ui_hang_capture),
            )
        } else {
            None
        };

        let now = unix_now();
        let grace_until = now + cfg.grace_period_sec;
        let next_train = match model {
            Some(ref m) => m.trained_at + cfg.retrain_interval_min * 60.0,
            None => 0.0,
        };

        Ok(Self {
            core: MonitorCore {
                cfg,
                storage,
                sampler,
                aggregator,
                procs,
                events,
                trainer,
                model,
                ui_probe,
                last_sample: None,
            },
            rules,
            stop: Arc::new(AtomicBool::new(false)),
            tray: None,
            started_at: now,
            grace_until,
            last_tick_ts: None,
            last_sleep_clocks: Some(winapi::sleep_clocks()),
            next_proc_sweep: 0.0,
            stalls: 0,
            longest_gap_sec: 0.0,
            port_refusals: LogWatch::new("System", ports::REFUSAL_XPATH),
            device_log: LogWatch::new("System", &devlog::query(None)),
            device_records_read: HashSet::new(),
            next_flush: 0.0,
            next_train,
            next_prune: 0.0,
            next_update_check: now + Self::FIRST_UPDATE_CHECK_SEC,
            clean_up_at: now + Self::CLEAN_UP_AFTER_SEC,
            crash_tracker,
            next_crash_check: 0.0,
            crash_log_error: None,
            pre_crash_state: None,
        })
    }

    pub fn run(&mut self, enable_tray: bool) -> Result<(), String> {
        let mut lock = InstanceLock::new(self.core.cfg.lock_path());
        lock.acquire()?;
        let stale_closed = self.core.storage.close_stale_open_events();
        self.log(
            "INFO",
            &format!(
                "resmon v{} started (PID {}, tray={}, closed_stale_open={})",
                crate::VERSION,
                winapi::current_pid(),
                enable_tray || self.core.cfg.tray_enabled,
                stale_closed
            ),
        );
        for (watch, what) in [
            (&self.port_refusals, "port shortages"),
            (&self.device_log, "device errors"),
        ] {
            if let Err(e) = watch {
                self.log(
                    "WARN",
                    &format!("Not watching the System log for {}: {}", what, e),
                );
            }
        }
        winapi::install_ctrl_handler(Arc::clone(&self.stop));
        if !winapi::set_sampler_priority() {
            self.log("WARN", "Could not set the thread priority");
        }

        if enable_tray || self.core.cfg.tray_enabled {
            self.tray = Some(TrayController::start(
                Arc::clone(&self.stop),
                self.core.events.notifier.enabled,
            ));
        }

        update::set_auto(self.core.storage.get_auto_update());
        // Left over if it was made while no monitor was running.
        let _ = self.core.storage.take_restart_request();
        self.report_update();

        // Crashes since the last run, before the first tick replaces the `state.json` the
        // crashed session left behind.
        self.load_pre_crash_state();
        self.catch_up_on_device_errors(unix_now());
        self.check_crashes(unix_now());

        let now = unix_now();
        self.started_at = now;
        self.grace_until = now + self.core.cfg.grace_period_sec;
        let _ = self.core.procs.sweep(now);
        if let Some(ref mut probe) = self.core.ui_probe {
            probe.start();
        }
        if self.core.model.is_none() || now >= self.next_train {
            self.maybe_train(now);
        }

        let interval = self.core.cfg.sample_interval_sec;
        // Starting up took a while, which is not what the first sample should measure.
        self.core.sampler.prime();
        let mut next = mono_now() + interval;
        while self.wait_until(next) {
            let started = mono_now();
            self.tick();
            next = next_beat(next, started, mono_now(), interval);
        }

        self.save_and_stop();
        lock.release();
        // Windows may be ending the session and waiting for exactly this (`WM_ENDSESSION`, or a
        // console close event). Joining the tray thread before this point would deadlock with it.
        winapi::signal_shutdown_done();
        self.close_threads();
        Ok(())
    }

    /// Returns `false` as soon as the monitor should stop.
    fn wait_until(&self, at: f64) -> bool {
        const CHECK_STOP_SEC: f64 = 1.0;
        while !self.stop.load(Ordering::Relaxed) {
            let left = at - mono_now();
            if left <= 0.0 {
                return true;
            }
            std::thread::sleep(Duration::from_secs_f64(left.min(CHECK_STOP_SEC)));
        }
        false
    }

    fn log(&self, level: &str, msg: &str) {
        logfile::append(&self.core.cfg.data_dir, level, msg);
    }

    pub fn tick(&mut self) {
        match self.core.trainer.poll() {
            Ok(Some(fresh)) => self.core.model = Some(fresh),
            Ok(None) => {}
            Err(e) => self.log("ERROR", &format!("Model training failed: {}", e)),
        }

        if let Some(ref tray) = self.tray {
            self.core.events.notifier.paused_until = tray.paused_until();
            if tray.take_notify_changed() {
                let enabled = tray.notifications_enabled();
                self.core.events.notifier.enabled = enabled;
                let _ = self.core.storage.set_notifications_enabled(enabled);
                self.log(
                    "INFO",
                    &format!(
                        "Notifications toggled {} via tray",
                        if enabled { "ON" } else { "OFF" }
                    ),
                );
                self.next_flush = 0.0;
            }
        }
        if update::take_auto_changed() {
            let enabled = update::auto_enabled();
            let _ = self.core.storage.set_auto_update(enabled);
            self.log(
                "INFO",
                &format!(
                    "Automatic updates turned {} via tray",
                    if enabled { "ON" } else { "OFF" }
                ),
            );
            self.next_update_check = 0.0;
        }

        let s = self.core.sampler.sample();
        let now = get_metric_or(&s, "ts", unix_now());
        let curr_clocks = winapi::sleep_clocks();

        if let Some(last_ts) = self.last_tick_ts {
            if now < last_ts - Self::CLOCK_BACK_SEC {
                self.on_clock_set_back(last_ts - now, now);
                self.last_sleep_clocks = Some(curr_clocks);
                return;
            }
            let threshold = (5.0 * self.core.cfg.sample_interval_sec).max(30.0);
            let gap = classify_gap(
                now - last_ts,
                threshold,
                self.last_sleep_clocks,
                curr_clocks,
            );
            match gap {
                Some(Gap::Slept(sec)) => {
                    self.log(
                        "INFO",
                        &format!("Back from sleep ({:.0} s); closed active episodes", sec),
                    );
                    let short = sec < 15.0;
                    let ml_grace = if short {
                        15.0
                    } else {
                        self.core.cfg.grace_period_sec
                    };
                    self.restart_after_gap(last_ts, now, ml_grace);
                }
                Some(Gap::ClockForward(sec)) => {
                    self.log(
                        "INFO",
                        &format!(
                            "System clock moved forward {:.0} s; closed active episodes",
                            sec
                        ),
                    );
                    self.restart_after_gap(last_ts, now, 0.0);
                }
                Some(Gap::Stalled(sec)) => {
                    self.stalls += 1;
                    self.log(
                        "WARN",
                        &format!(
                            "No sample for {:.0} s although the PC was awake (CPU {:.0}%, RAM {:.0}%, commit {:.0}%)",
                            sec,
                            get_metric(&s, "cpu_pct"),
                            get_metric(&s, "ram_pct"),
                            get_metric(&s, "commit_pct")
                        ),
                    );
                }
                None => {}
            }
            if matches!(gap, Some(Gap::Slept(_) | Gap::ClockForward(_))) {
                self.last_tick_ts = Some(now);
                self.last_sleep_clocks = Some(curr_clocks);
                return;
            }
            self.longest_gap_sec = self.longest_gap_sec.max(now - last_ts);
        }
        self.last_tick_ts = Some(now);
        self.last_sleep_clocks = Some(curr_clocks);
        self.core.last_sample = Some(s.clone());

        let sweep_due = now >= self.next_proc_sweep;
        if sweep_due {
            self.next_proc_sweep = now + self.core.cfg.process_interval_sec;
            let stats = self.core.procs.sweep(now);
            self.rules.on_sweep(&mut self.core, &stats, now);
        }
        let refusals = match self.port_refusals {
            Ok(ref mut watch) => watch.poll(),
            Err(_) => Vec::new(),
        };
        if sweep_due || !refusals.is_empty() {
            let usage = ports::current_usage();
            if usage.is_some() || !refusals.is_empty() {
                let usage = usage.unwrap_or_default();
                self.rules.on_ports(&mut self.core, &usage, &refusals, now);
            }
        }

        let records = match self.device_log {
            Ok(ref mut watch) => watch.poll(),
            Err(_) => Vec::new(),
        };
        if sweep_due || !records.is_empty() {
            self.on_device_records(&records, now);
        }

        self.core.storage.add_sample(&s);
        self.rules.on_sample(&mut self.core, &s, now);

        if let Some(ref mut probe) = self.core.ui_probe {
            let (completed, ongoing) = probe.poll(now);
            self.rules
                .on_freezes(&mut self.core, &completed, &ongoing, now);
        }

        if let Some(mut cw) = self.core.aggregator.add(s.clone()) {
            let mut x_opt = None;
            if let Some(ref model) = self.core.model {
                if now >= self.grace_until {
                    let (score, anom) = model.evaluate_row(&cw.ml_features);
                    cw.row.insert("score".to_string(), score);
                    cw.row
                        .insert("anomalous".to_string(), if anom { 1.0 } else { 0.0 });
                    x_opt = Some(cw.ml_features);
                }
            }
            self.core.storage.add_window(&cw.row);
            self.rules
                .on_window(&mut self.core, &cw.row, x_opt.as_ref(), now);
        }

        if now >= self.next_flush {
            self.next_flush = now + Self::FLUSH_EVERY_SEC;
            self.core.storage.flush();
            if let Some(db_enabled) = self.core.storage.get_notifications_enabled() {
                if db_enabled != self.core.events.notifier.enabled {
                    self.core.events.notifier.enabled = db_enabled;
                    if let Some(ref tray) = self.tray {
                        tray.set_notifications_enabled(db_enabled);
                    }
                    self.log(
                        "INFO",
                        &format!(
                            "Notifications synced {} from storage",
                            if db_enabled { "ON" } else { "OFF" }
                        ),
                    );
                }
            }
            self.check_updates(now);
            self.write_state(&s, now);
            if let Some(ref tray) = self.tray {
                let bat = get_metric(&s, "battery_pct");
                let bat_w = get_metric(&s, "battery_rate_w");
                let pwr_tag = if bat.is_finite() {
                    if bat_w.is_finite() && bat_w.abs() >= 0.5 {
                        format!(" | Bat {:.0}% ({:+.0}W)", bat, bat_w)
                    } else {
                        format!(" | Bat {:.0}%", bat)
                    }
                } else {
                    String::new()
                };
                let alert_tag = if !self.core.events.notifier.enabled {
                    " [muted]"
                } else if self.core.events.notifier.paused_until > mono_now() {
                    " [paused]"
                } else {
                    ""
                };
                let tip = format!(
                    "resmon {}: CPU {:.0}%, RAM {:.0}%, Commit {:.0}%{} ({} alerts{})",
                    crate::VERSION,
                    get_metric_or(&s, "cpu_pct", 0.0),
                    get_metric_or(&s, "ram_pct", 0.0),
                    get_metric_or(&s, "commit_pct", 0.0),
                    pwr_tag,
                    self.core.events.open_events.len(),
                    alert_tag
                );
                tray.set_tooltip(&tip);
            }
        }

        if now >= self.next_train {
            self.maybe_train(now);
        }

        if now >= self.next_crash_check {
            self.check_crashes(now);
        }

        if now >= self.next_prune {
            self.next_prune = now + Self::PRUNE_EVERY_SEC;
            self.core.storage.prune(
                self.core.cfg.retain_samples_days,
                self.core.cfg.retain_windows_days,
                self.core.cfg.retain_events_days,
            );
        }
    }

    /// Say how the update that started this process went.
    fn report_update(&mut self) {
        let Some(outcome) = Outcome::take() else {
            return;
        };
        let (level, text, severity, notify) = match outcome {
            Outcome::Updated { from, notify } => (
                "INFO",
                format!("Updated from {} to {}", from, crate::VERSION),
                "info",
                notify,
            ),
            Outcome::Failed { version, notify } => {
                let _ = self.core.storage.set_meta(META_FAILED_UPDATE, &version);
                (
                    "ERROR",
                    format!(
                        "Version {} did not start. {} is running again.",
                        version,
                        crate::VERSION
                    ),
                    "warning",
                    notify,
                )
            }
        };
        self.log(level, &text);
        if notify {
            tray::show_balloon_notification("resmon", &text, severity);
        }
    }

    /// Follow `resmon update`, and look for new versions if the user wants that.
    fn check_updates(&mut self, now: f64) {
        let auto = self.core.storage.get_auto_update();
        if auto && !update::auto_enabled() {
            self.next_update_check = 0.0;
        }
        update::set_auto(auto);
        if update::take_auto_failed() {
            self.next_update_check = now + Self::UPDATE_RETRY_SEC;
        }

        if now >= self.clean_up_at {
            self.clean_up_at = f64::INFINITY;
            if let Ok(dir) = update::program_dir() {
                update::clean_up(&dir);
            }
        }
        let replaced = || update::program_dir().is_ok_and(|dir| update::was_replaced(&dir));
        if self.core.storage.take_restart_request() && replaced() {
            self.log("INFO", "Another version was installed, restarting");
            update::request_restart(&self.stop, false);
        } else if auto && now >= self.next_update_check {
            self.next_update_check = now + Self::UPDATE_CHECK_EVERY_SEC;
            let failed = self.core.storage.get_meta(META_FAILED_UPDATE);
            update::update_in_background(
                self.core.cfg.data_dir.clone(),
                Arc::clone(&self.stop),
                failed.as_deref().and_then(Version::parse),
                self.core.events.notifier.enabled,
            );
        }
    }

    /// Nothing is known about the time since `last_ts`: end what was going on then, and measure
    /// from here on.
    fn restart_after_gap(&mut self, last_ts: f64, now: f64, ml_grace: f64) {
        self.rules.close_open_on_sleep(&mut self.core, last_ts);
        self.core.sampler.prime();
        self.core.aggregator.reset();
        self.core.procs.reset();
        self.rules.reset();
        self.rules.set_resume_grace(now + 10.0);
        self.grace_until = self.grace_until.max(now + ml_grace);
    }

    /// Report the errors of devices that Windows logged while no monitor was running.
    fn catch_up_on_device_errors(&mut self, now: f64) {
        let read_until = self.core.storage.get_meta(devlog::META_READ_UNTIL);
        let since = match read_until.and_then(|v| v.trim().parse::<f64>().ok()) {
            Some(t) if t <= now => t.max(now - Self::DEVICE_LOG_DAYS * 86400.0),
            _ => now - Self::DEVICE_LOG_FIRST_SEC,
        };
        match crashlog::query_log("System", &devlog::query(Some(since))) {
            Ok(records) => {
                self.on_device_records(&records, now);
                self.device_records_read = records.iter().map(|r| r.record_id).collect();
                self.set_device_log_read_until(now);
            }
            Err(e) => self.log(
                "WARN",
                &format!("Cannot search the System log for device errors: {}", e),
            ),
        }
    }

    fn on_device_records(&mut self, records: &[LogEvent], now: f64) {
        let errors: Vec<DeviceError> = records
            .iter()
            .filter(|r| !self.device_records_read.contains(&r.record_id))
            .filter_map(devlog::parse)
            .collect();
        self.rules.on_device_errors(&mut self.core, &errors, now);
        if let Some(last) = errors.iter().map(|e| e.ts).reduce(f64::max) {
            // Times in the log are more precise than ours: do not read the last one again.
            self.set_device_log_read_until(last + 0.001);
        }
    }

    fn set_device_log_read_until(&mut self, ts: f64) {
        let value = format!("{:.6}", ts);
        let _ = self.core.storage.set_meta(devlog::META_READ_UNTIL, &value);
    }

    /// All schedules and open episodes are in wall-clock time. After the clock is set back they
    /// would sit in the future, pausing sweeps, training and pruning until it caught up again.
    fn on_clock_set_back(&mut self, by_sec: f64, now: f64) {
        self.log(
            "INFO",
            &format!(
                "System clock moved back {:.0}s; restarted schedules and closed active episodes",
                by_sec
            ),
        );
        self.rules.close_open_on_sleep(&mut self.core, now);
        self.rules.device_errors.close_open(&mut self.core, now);
        self.core.sampler.prime();
        self.core.aggregator.reset();
        self.core.procs.reset();
        self.rules.reset();
        self.next_proc_sweep = 0.0;
        self.next_flush = 0.0;
        self.next_prune = now + Self::PRUNE_EVERY_SEC;
        self.next_crash_check = now + Self::CRASH_CHECK_EVERY_SEC;
        self.next_update_check = self
            .next_update_check
            .min(now + Self::UPDATE_CHECK_EVERY_SEC);
        if self.clean_up_at.is_finite() {
            self.clean_up_at = now + Self::CLEAN_UP_AFTER_SEC;
        }
        self.next_train = self
            .next_train
            .min(now + self.core.cfg.retrain_interval_min * 60.0);
        self.grace_until = self.grace_until.min(now + self.core.cfg.grace_period_sec);
        self.last_tick_ts = Some(now);
    }

    /// Keep the `state.json` left by the previous session so a crash found later (once its
    /// WER dump record appears) can still report what was running just before it.
    pub fn load_pre_crash_state(&mut self) {
        self.pre_crash_state = read_state_file(&self.core.cfg.state_path());
    }

    /// Read new Kernel-Power 41 / EventLog 6008 / WER 1001 records from the System log and
    /// report each crash once. Returns the number of crashes reported.
    pub fn check_crashes(&mut self, now: f64) -> usize {
        self.next_crash_check = now + Self::CRASH_CHECK_EVERY_SEC;
        let lookback_days = self.core.cfg.retain_events_days.max(1) as f64;
        let since = self.crash_tracker.query_since(now, lookback_days);
        match crashlog::query_system_log(since) {
            Ok(events) => {
                self.crash_log_error = None;
                self.ingest_crash_events(&events, now)
            }
            Err(e) => {
                if self.crash_log_error.as_deref() != Some(e.as_str()) {
                    self.log(
                        "WARN",
                        &format!("Crash detection: cannot read the System event log: {}", e),
                    );
                    self.crash_log_error = Some(e);
                }
                0
            }
        }
    }

    /// Group System-log crash records, report the crashes not reported before (oldest first)
    /// as `system_crash` events, and remember them in `meta`.
    pub fn ingest_crash_events(&mut self, events: &[LogEvent], now: f64) -> usize {
        let crashes = crashlog::group_crashes(events);
        let ready = self.crash_tracker.pending(&crashes, now);
        if ready.is_empty() {
            return 0;
        }
        let cpu = crashlog::cpu_identity();
        for crash in &ready {
            let mut pre = crashlog::gather_pre_crash(
                &self.core.storage,
                crash,
                self.pre_crash_state.as_ref(),
            );
            pre.cpu = cpu.clone();
            let ev = self
                .rules
                .system_crash
                .report(&mut self.core, crash, &pre, now);
            self.crash_tracker
                .mark_reported(&mut self.core.storage, crash);
            self.log("WARN", &format!("Recorded event #{}: {}", ev.id, ev.title));
        }
        ready.len()
    }

    fn maybe_train(&mut self, now: f64) {
        let min_windows = ((self.core.cfg.min_training_hours * 3600.0)
            / (self.core.cfg.window_sec as f64))
            .max(1.0) as usize;
        let db_path = self.core.storage.path.clone();
        let days = self.core.cfg.training_days;
        let max_rows = self.core.cfg.max_training_windows;
        let q = self.core.cfg.alert_quantile;
        let win_sec = self.core.cfg.window_sec as f64;

        let load_fn = move || {
            let (ts, raw) = Storage::load_training_windows_from_path(&db_path, days, max_rows, 0)?;
            if raw.len() < min_windows {
                return None;
            }
            Some((ts, raw))
        };

        self.core.trainer.start(load_fn, q, win_sec);
        let interval = if self.core.model.is_some() {
            self.core.cfg.retrain_interval_min * 60.0
        } else {
            300.0
        };
        self.next_train = now + interval;
    }

    /// Close open events and write everything out. Must stay quick: at logoff Windows ends the
    /// process a few seconds after asking it to stop.
    pub fn save_and_stop(&mut self) {
        let now = unix_now();
        self.rules.device_errors.close_open(&mut self.core, now);
        let open_list: Vec<_> = self.core.events.open_events.values().cloned().collect();
        for mut ev in open_list {
            self.core.events.close_with_storage(
                &mut self.core.storage,
                &mut ev,
                now,
                None,
                None,
                None,
            );
        }
        self.core.storage.flush();
        if let Some(ref sample) = self.core.last_sample {
            self.write_state_with_stopped(sample, now, true);
        }
        self.log(
            "INFO",
            &format!("resmon stopped cleanly (PID {})", winapi::current_pid()),
        );
    }

    /// Stop the probe and tray threads. Training is not waited for: it can take a while, and
    /// the model file is replaced in one step or not at all.
    fn close_threads(&mut self) {
        if let Some(ref mut probe) = self.core.ui_probe {
            probe.close();
        }
        if let Some(ref mut tray) = self.tray {
            tray.close();
        }
    }

    pub fn write_state(&self, sample: &MetricMap, now: f64) {
        self.write_state_with_stopped(sample, now, false);
    }

    fn write_state_with_stopped(&self, sample: &MetricMap, now: f64, stopped: bool) {
        let model_info = if let Some(ref m) = self.core.model {
            json!({
                "ready": true,
                "windows": m.n_windows,
                "hours_of_data": (m.hours_of_data * 10.0).round() / 10.0,
                "threshold": (m.threshold * 100.0).round() / 100.0,
                "severe_threshold": (m.severe_threshold * 100.0).round() / 100.0,
                "trained_ago_min": ((now - m.trained_at) / 60.0 * 10.0).round() / 10.0,
                "training": self.core.trainer.busy(),
            })
        } else {
            json!({
                "ready": false,
                "min_training_hours": self.core.cfg.min_training_hours,
                "training": self.core.trainer.busy(),
            })
        };

        let mut clean_sample = serde_json::Map::new();
        for (k, &v) in sample {
            if v.is_finite() {
                clean_sample.insert(k.clone(), json!((v * 100.0).round() / 100.0));
            } else {
                clean_sample.insert(k.clone(), Value::Null);
            }
        }

        let open_evs: Vec<Value> = self
            .core
            .events
            .open_events
            .values()
            .map(|e| e.to_dict())
            .collect();
        let resp_snap = self
            .core
            .ui_probe
            .as_ref()
            .map(|p| p.snapshot())
            .unwrap_or_else(|| json!({ "enabled": false }));

        let updated_iso = Local
            .timestamp_opt(now as i64, 0)
            .single()
            .map(|dt| dt.format("%Y-%m-%dT%H:%M:%S").to_string())
            .unwrap_or_default();

        let paused_sec = (self.core.events.notifier.paused_until - mono_now())
            .max(0.0)
            .round() as u64;

        let state = json!({
            "pid": winapi::current_pid(),
            "engine": "rust-v4",
            "version": crate::VERSION,
            "stopped": stopped,
            "started_at": self.started_at,
            "updated_at": now,
            "updated_iso": updated_iso,
            "in_grace_period": now < self.grace_until,
            "sampling": {
                "stalls": self.stalls,
                "longest_gap_sec": (self.longest_gap_sec * 10.0).round() / 10.0,
            },
            "summary": summarize_rates(sample),
            "sample": Value::Object(clean_sample),
            "activity": self.core.activity(now - 30.0),
            "responsiveness": resp_snap,
            "model": model_info,
            "notifications": {
                "enabled": self.core.events.notifier.enabled,
                "paused_sec": paused_sec,
                "min_severity": self.core.cfg.toast_min_severity,
            },
            "open_events": open_evs,
        });

        let p = self.core.cfg.state_path();
        let tmp = p.with_extension("json.tmp");
        if let Ok(bytes) = serde_json::to_vec_pretty(&state) {
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &p);
            }
        }
    }
}

pub fn read_state_file(path: &Path) -> Option<Value> {
    let txt = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&txt).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_errors_found_twice_are_counted_once() {
        let dir = std::env::temp_dir().join(format!("resmon_device_log_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut mon = Monitor::new(MonitorConfig {
            data_dir: dir.clone(),
            toast_notifications: false,
            ui_probe_enabled: false,
            ..MonitorConfig::default()
        })
        .unwrap();
        let now = unix_now();
        let record = |record_id: u64, ts: f64| LogEvent {
            provider: "disk".to_string(),
            event_id: 51,
            record_id,
            ts,
            data: vec![(String::new(), r"\Device\Harddisk91\DR1".to_string())],
            ..LogEvent::default()
        };

        // The first record was found by the search at the start, and arrives once more.
        let first = record(7, now - 5.0);
        mon.on_device_records(std::slice::from_ref(&first), now);
        mon.device_records_read = HashSet::from([7]);
        mon.on_device_records(&[first, record(8, now - 1.0)], now);
        mon.save_and_stop();

        let events = mon.core.storage.query_events(0.0, Some("device_error"), 10);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].details["count"], json!(2));
        assert!(!events[0].is_open);
        let read_until = mon.core.storage.get_meta(devlog::META_READ_UNTIL).unwrap();
        let read_until: f64 = read_until.parse().unwrap();
        assert!((read_until - (now - 1.0)).abs() < 0.01, "{read_until}");
        drop(mon);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
