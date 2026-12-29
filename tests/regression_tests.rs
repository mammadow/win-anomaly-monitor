//! Regression tests: each one covers a bug that once reached a release.

use resmon::cli::cmd_reset;
use resmon::config::{known_fields, load_config, load_config_with_warnings, MonitorConfig};
use resmon::detector::{fit_model, pct_str, K_NEIGHBOURS};
use resmon::diagnostics::{
    ask_question, audit_system_health, build_event_context, match_question_events,
    offline_explain_event, summarise_samples,
};
use resmon::engine::{classify_gap, gpu_clients_by_name, next_beat, Gap, InstanceLock};
use resmon::events::{EventManager, EventSink, LiveEventSink};
use resmon::features::{get_metric, MetricMap, WindowAggregator, ML_FEATURES, NUM_FEATURES};
use resmon::network::{adapters, traffic_between};
use resmon::processes::ProcStats;
use resmon::replay::ReplayMonitor;
use resmon::rules::{
    summarize_rates, AnomalyEpisodes, BackgroundCpu, GpuAwakeOnBattery, MemoryPressure, UiFreeze,
    UploadBurst,
};
use resmon::sampler::{clock_pct, unix_now, CpuLoad};
use resmon::storage::{EventRecord, Storage};
use resmon::winapi::{start_in_own_window, ClockTicks, CoreTickTimes, NetCounters};
use serde_json::json;
use std::ffi::OsStr;
use std::io::{IsTerminal, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MB: f64 = 1_048_576.0;

/// Test directory, removed again when the test ends.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("resmon_{}_{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn metrics(pairs: &[(&str, f64)]) -> MetricMap {
    pairs.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

fn event(id: i64, kind: &str, ts: f64) -> EventRecord {
    EventRecord {
        id,
        ts,
        ts_end: ts,
        kind: kind.to_string(),
        severity: "warning".to_string(),
        title: kind.to_string(),
        details: json!({}),
        is_open: false,
    }
}

fn kinds(events: &[EventRecord], question: &str) -> Vec<String> {
    match_question_events(events, question)
        .into_iter()
        .map(|e| e.kind)
        .collect()
}

// ── Sampling ─────────────────────────────────────────────────────────────

#[test]
fn a_busy_pc_is_not_taken_for_a_sleeping_one() {
    // Seconds since the start, with and without sleep.
    let before = Some((1000.0, 900.0));
    let gap = |wall: f64, up: f64, awake: f64| {
        classify_gap(wall, 30.0, before, (1000.0 + up, 900.0 + awake))
    };
    assert_eq!(gap(1.0, 1.0, 1.0), None);
    assert_eq!(gap(9.0, 9.0, 9.0), None);
    assert_eq!(gap(45.0, 45.0, 45.0), Some(Gap::Stalled(45.0)));
    assert_eq!(gap(3.0, 3.0, 0.5), Some(Gap::Slept(2.5)), "modern standby");
    assert_eq!(gap(3600.0, 3600.0, 2.0), Some(Gap::Slept(3598.0)));
    assert_eq!(gap(3601.0, 1.0, 1.0), Some(Gap::ClockForward(3600.0)));
    let unknown = classify_gap(45.0, 30.0, None, (1000.0, 900.0));
    assert_eq!(unknown, Some(Gap::Slept(45.0)));
}

/// Two samples a few milliseconds apart once showed 2.7 GB/s of network traffic.
#[test]
fn a_late_sample_is_not_followed_by_a_burst() {
    for (started, now, expected) in [
        (10.0, 10.01, 11.0),
        (10.3, 10.31, 11.0),
        (10.7, 10.71, 12.0),
        (10.0, 10.99, 11.0),
        (10.0, 15.4, 16.0),
        (100.0, 100.1, 101.0),
    ] {
        let next = next_beat(10.0, started, now, 1.0);
        assert!((next - expected).abs() < 1e-9, "{started} {now}: {next}");
        assert!(next - started >= 0.5);
    }
}

#[test]
fn a_quiet_core_is_not_fully_busy() {
    let core = |idle: i64, kernel: i64| CoreTickTimes {
        idle,
        kernel,
        ..CoreTickTimes::default()
    };
    let start = [core(0, 0); 2];
    // Windows updated the first core only once in this second.
    let quiet = [core(0, 156_250), core(10_000_000, 10_000_000)];
    let load = CpuLoad::between(&start, &quiet, 1.0);
    assert!((load.busiest_core - 1.5625).abs() < 1e-6, "{load:?}");
    // Counters that catch up on two seconds do not make 200%.
    let late = [core(0, 20_000_000), core(20_000_000, 20_000_000)];
    let load = CpuLoad::between(&start, &late, 1.0);
    assert_eq!((load.busiest_core, load.total), (100.0, 50.0));
    assert!(CpuLoad::between(&start[..1], &quiet, 1.0).total.is_nan());
}

/// The nominal clock was shown before: the same number whatever the processor did.
#[test]
fn the_clock_is_an_average_over_the_time_the_processor_worked() {
    let ticks = |busy: u64, busy_x_pct: u64| ClockTicks { busy, busy_x_pct };
    let start = ticks(1_000_000, 90_000_000);
    // 300 ms at 200% and 100 ms at 40% of the base clock.
    let later = ticks(1_400_000, 90_000_000 + 60_000_000 + 4_000_000);
    assert_eq!(clock_pct(&start, &later), 160.0);
    assert!(clock_pct(&start, &start).is_nan(), "nothing was running");
}

#[test]
fn only_new_traffic_of_known_adapters_counts() {
    let link = |luid: u64, hardware: bool, sent: u64, received: u64| NetCounters {
        luid,
        hardware,
        sent,
        received,
    };
    let before = [link(1, true, 100, 1000), link(2, false, 50, 500)];
    // The VPN (2) sends through the adapter (1).
    let now = adapters(vec![link(1, true, 160, 1600), link(2, false, 90, 900)]);
    assert_eq!(traffic_between(&before, &now), (60, 600));
    let vpn_only = adapters(vec![link(2, false, 90, 900)]);
    assert_eq!(traffic_between(&before, &vpn_only), (40, 400));
    // A dock was connected, and the Wi-Fi driver restarted.
    let changed = [link(1, true, 5, 5), link(3, true, 9_000_000, 9_000_000)];
    assert_eq!(traffic_between(&before, &changed), (0, 0));
}

#[test]
fn windows_are_built_at_every_sampling_rate() {
    let feed = |interval: f64, times: &[f64]| {
        let mut windows = WindowAggregator::new(10, interval);
        let samples = times
            .iter()
            .map(|&ts| metrics(&[("ts", ts), ("cpu_pct", 5.0)]));
        samples.filter_map(|s| windows.add(s)).count()
    };
    assert_eq!(feed(5.0, &[100.0, 105.0, 110.0, 115.0, 120.0]), 2);
    assert_eq!(feed(10.0, &[100.0, 110.0, 120.0]), 2);
    let sparse = [100.0, 101.0, 102.0, 110.0];
    assert_eq!(feed(1.0, &sparse), 0, "three of ten samples are too few");
}

#[test]
fn processes_with_the_same_name_are_one_gpu_client() {
    let clients = [
        ("chrome.exe", Some(3.0)),
        ("python.exe [train.py]", Some(40.0)),
        ("chrome.exe", None),
        ("python.exe [train.py]", Some(35.4)),
        ("dwm.exe", None),
    ];
    let list = gpu_clients_by_name(clients.into_iter().map(|(n, l)| (n.to_string(), l)));
    assert_eq!(
        json!(list),
        json!([
            {"name": "python.exe [train.py]", "sm_util_pct": 75.0},
            {"name": "chrome.exe", "sm_util_pct": 3.0},
            {"name": "dwm.exe", "sm_util_pct": null},
        ])
    );
}

// ── Rules ────────────────────────────────────────────────────────────────

/// Once the event ends, memory is free again and the largest programs may be gone.
#[test]
fn memory_pressure_describes_its_peak() {
    let mut mon = ReplayMonitor::new(MonitorConfig {
        memory_sustain_sec: 5.0,
        ..MonitorConfig::default()
    });
    let mut rule = MemoryPressure::default();
    for (ts, ram, commit, largest) in [
        (100.0, 60.0, 91.0, "early.exe"),
        (110.0, 88.0, 95.0, "hungry.exe"),
        (120.0, 70.0, 91.0, "late.exe"),
        (130.0, 40.0, 45.0, "calm.exe"),
    ] {
        mon.activity["top_memory"] = json!([{"name": largest, "private_mb": 9000}]);
        mon.activity["memory"] = json!({"ram_gb": 31.7, "page_file_gb": 16.0});
        let sample = metrics(&[("ram_pct", ram), ("commit_pct", commit)]);
        rule.on_sample(&mut mon, &sample, ts);
    }
    assert_eq!(mon.events.events.len(), 1);
    let ev = &mon.events.events[0];
    assert!(!ev.is_open);
    assert!(ev.title.contains("RAM 88%, commit 95%"), "{}", ev.title);
    assert!(ev.title.contains("hungry.exe (9000 MB)"), "{}", ev.title);
    assert_eq!(ev.details["peak_pct"], json!(95.0));
    assert_eq!(ev.details["top_memory"][0]["name"], json!("hungry.exe"));
    assert_eq!(ev.details["page_file_gb"], json!(16.0));
}

#[test]
fn a_nearly_exhausted_commit_limit_is_urgent() {
    let alert_after = |commit: f64| {
        let mut mon = ReplayMonitor::new(MonitorConfig::default());
        let mut rule = MemoryPressure::default();
        let sample = metrics(&[("ram_pct", 60.0), ("commit_pct", commit)]);
        (0..600).find(|&sec| {
            rule.on_sample(&mut mon, &sample, 1000.0 + f64::from(sec));
            !mon.events.events.is_empty()
        })
    };
    assert_eq!(alert_after(98.0), Some(10));
    let usual = MonitorConfig::default().memory_sustain_sec;
    assert_eq!(alert_after(93.0).map(f64::from), Some(usual));
}

/// The event ends when the GPU falls asleep, and then nothing uses it anymore.
#[test]
fn a_gpu_awake_on_battery_keeps_its_users() {
    let mut mon = ReplayMonitor::new(MonitorConfig {
        gpu_battery_wake_sustain_sec: 5.0,
        ..MonitorConfig::default()
    });
    let mut rule = GpuAwakeOnBattery::default();
    let awake = metrics(&[
        ("on_ac", 0.0),
        ("gpu_awake", 1.0),
        ("gpu_util_pct", 0.0),
        ("gpu_power_w", 12.0),
    ]);
    mon.activity["gpu_clients"] = json!([{"name": "player.exe", "sm_util_pct": 2.0}]);
    for ts in 100..110 {
        rule.on_sample(&mut mon, &awake, f64::from(ts));
    }
    mon.activity["gpu_clients"] = json!([]);
    let asleep = metrics(&[("on_ac", 0.0), ("gpu_awake", 0.0), ("gpu_power_w", 0.0)]);
    rule.on_sample(&mut mon, &asleep, 110.0);

    let ev = &mon.events.events[0];
    assert!(!ev.is_open);
    assert!(ev.title.contains("~12 W"), "{}", ev.title);
    assert!(ev.title.contains("player.exe"), "{}", ev.title);
    assert_eq!(ev.details["gpu_power_w"], json!(12.0));
}

fn process(pid: u32, name: &str, cores: f64) -> ProcStats {
    ProcStats {
        key: (pid, 1),
        name: name.to_string(),
        base_name: name.split(" [").next().unwrap_or(name).to_string(),
        cpu_cores: cores,
        cpu_pct: cores,
        read_bps: 0.0,
        write_bps: 0.0,
        other_bps: 0.0,
        hard_faults_ps: 0.0,
        private_bytes: 0,
        working_set: 0,
        threads: 1,
        handles: 1,
        foreground: false,
    }
}

/// Sweep `processes` for as long as background load has to last, and return the events.
fn background_events(processes: &[ProcStats], gpu_clients: serde_json::Value) -> Vec<String> {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    mon.activity["gpu_clients"] = gpu_clients;
    let mut rule = BackgroundCpu::new();
    let step = mon.cfg.process_interval_sec;
    let sweeps = (mon.cfg.background_cpu_sustain_sec / step) as i32 + 2;
    for i in 0..sweeps {
        rule.on_sweep(&mut mon, processes, 1000.0 + f64::from(i) * step);
    }
    mon.events.events.into_iter().map(|e| e.title).collect()
}

#[test]
fn a_pool_of_small_workers_is_one_background_load() {
    let limit = MonitorConfig::default().background_cpu_cores;
    let pool: Vec<ProcStats> = (0..8)
        .map(|i| process(100 + i, "python.exe [batch.py]", limit / 4.0))
        .collect();
    let titles = background_events(&pool, json!([]));
    assert_eq!(titles.len(), 1, "{titles:?}");
    assert!(
        titles[0].starts_with("python.exe [batch.py] "),
        "{titles:?}"
    );
    assert!(titles[0].ends_with("(8 processes)"), "{titles:?}");
    assert!(background_events(&pool[..2], json!([])).is_empty());
}

#[test]
fn an_idle_gpu_client_can_still_be_a_background_load() {
    let limit = MonitorConfig::default().background_cpu_cores;
    let busy = [process(100, "helper.exe", limit * 2.0)];
    let gpu = |load: serde_json::Value| json!([{"name": "helper.exe", "sm_util_pct": load}]);
    assert_eq!(background_events(&busy, gpu(json!(0.0))).len(), 1);
    assert!(background_events(&busy, gpu(json!(30.0))).is_empty());
    assert!(background_events(&busy, gpu(json!(null))).is_empty());
}

#[test]
fn an_upload_is_counted_across_a_missing_minute() {
    let mut mon = ReplayMonitor::new(MonitorConfig {
        net_upload_sustain_sec: 5.0,
        ..MonitorConfig::default()
    });
    let mut rule = UploadBurst::default();
    let sent = metrics(&[("net_sent_bps", 10.0 * MB)]);
    for ts in [1000.0, 1001.0, 1061.0, 1062.0] {
        rule.on_sample(&mut mon, &sent, ts);
    }
    let total = mon.events.events[0].details["total_mb"].as_f64().unwrap();
    assert!((620.0..=640.0).contains(&total), "{total} MB");
}

#[test]
fn an_unknown_network_rate_does_not_end_an_upload() {
    let mut mon = ReplayMonitor::new(MonitorConfig {
        net_upload_sustain_sec: 20.0,
        ..MonitorConfig::default()
    });
    let mut rule = UploadBurst::default();
    // The network driver only answers every third time.
    for i in 0..=30 {
        let rate = if i % 3 == 0 { 10.0 * MB } else { f64::NAN };
        rule.on_sample(
            &mut mon,
            &metrics(&[("net_sent_bps", rate)]),
            1000.0 + f64::from(i),
        );
    }
    assert_eq!(mon.events.events.len(), 1);
    let total = mon.events.events[0].details["total_mb"].as_f64().unwrap();
    assert!((300.0..=320.0).contains(&total), "{total} MB");
}

#[test]
fn nothing_is_rarer_than_all_of_history() {
    for (share, expected) in [
        (1.0, "99.99%"),
        (0.99999, "99.99%"),
        (0.9995, "99.95%"),
        (0.5, "50.0%"),
        (0.0005, "0.05%"),
        (0.0, "0.01%"),
    ] {
        assert_eq!(pct_str(share), expected);
    }
    let history: Vec<[f64; NUM_FEATURES]> = (0..400)
        .map(|i| {
            let mut row = [0.0; NUM_FEATURES];
            row[0] = 10.0 + f64::from(i % 17) * 0.3;
            row
        })
        .collect();
    let model = fit_model(&history, None, 0.001, 10.0, K_NEIGHBOURS);
    let mut spike = history[0];
    spike[0] = 100.0;
    let raw = metrics(&[(ML_FEATURES[0].column, 100.0)]);
    let reasons = json!(model.explain(&spike, &raw, 3)).to_string();
    assert!(reasons.contains("higher than ever before"), "{reasons}");
}

#[test]
fn anomalies_raise_a_notification() {
    let cfg = MonitorConfig::default();
    let base = 1_700_000_000.0;
    let quiet: Vec<[f64; NUM_FEATURES]> = (0..400)
        .map(|i| {
            let mut row = [0.0; NUM_FEATURES];
            row[0] = 10.0 + f64::from(i % 17) * 0.3;
            row
        })
        .collect();
    let mut mon = ReplayMonitor::new(cfg.clone());
    mon.model = Some(fit_model(
        &quiet,
        None,
        cfg.alert_quantile,
        10.0,
        K_NEIGHBOURS,
    ));

    let mut spike = quiet[0];
    spike[0] = 100.0;
    let mut window = metrics(&[("score", 50.0), ("anomalous", 1.0)]);
    for (f, v) in ML_FEATURES.iter().zip(spike) {
        window.insert(f.column.to_string(), v);
    }
    let mut episodes = AnomalyEpisodes::new();
    for i in 0..5 {
        let ts = base + f64::from(i) * 10.0;
        window.insert("ts".to_string(), ts);
        episodes.on_window(&mut mon, &window, Some(&spike), ts + 10.0);
    }

    assert_eq!(mon.events.events.len(), 1);
    assert_eq!(mon.events.events[0].kind, "anomaly");
    assert_eq!(mon.events.notified, vec![1]);
}

fn feed_dpc(
    rule: &mut UiFreeze,
    mon: &mut ReplayMonitor,
    start: f64,
    secs: i32,
    core: f64,
    total: f64,
    disk: f64,
) {
    for i in 0..secs {
        let sample = metrics(&[
            ("dpc_pct", total),
            ("isr_pct", 0.0),
            ("dpc_max_core_pct", core),
            ("disk_read_bps", disk),
        ]);
        rule.on_sample(mon, &sample, start + f64::from(i));
    }
    let idle = metrics(&[("dpc_pct", 0.5), ("dpc_max_core_pct", 2.0)]);
    rule.on_sample(mon, &idle, start + f64::from(secs));
}

#[test]
fn recurring_dpc_load_is_one_event() {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = UiFreeze::new();
    feed_dpc(&mut rule, &mut mon, 1000.0, 5, 60.0, 4.0, 200.0 * MB);
    feed_dpc(&mut rule, &mut mon, 1100.0, 9, 55.0, 4.0, 0.0);

    assert_eq!(mon.events.events.len(), 1, "a recurrence joins the episode");
    let ev = &mon.events.events[0];
    assert_eq!(ev.kind, "dpc_storm");
    assert_eq!(ev.severity, "info", "one half-busy core is not a warning");
    assert_eq!(ev.details["recurrences"], json!(1));
    assert_eq!(ev.details["dpc_max_core_pct"], json!(60.0));
    assert_eq!(ev.details["longest_burst_sec"], json!(8.0));
    assert!(ev.title.contains("during disk I/O"), "{}", ev.title);
    assert!(!ev.is_open);

    feed_dpc(&mut rule, &mut mon, 9000.0, 5, 60.0, 4.0, 0.0);
    assert_eq!(mon.events.events.len(), 2, "hours later is a new episode");
}

#[test]
fn dpc_severity_follows_the_load() {
    for (core, total, secs, expected) in [
        (60.0, 4.0, 20, "info"),
        (80.0, 6.0, 5, "warning"),
        (40.0, 20.0, 5, "warning"),
        (95.0, 7.0, 20, "critical"),
        (100.0, 40.0, 5, "critical"),
    ] {
        let mut mon = ReplayMonitor::new(MonitorConfig::default());
        feed_dpc(
            &mut UiFreeze::new(),
            &mut mon,
            1000.0,
            secs,
            core,
            total,
            0.0,
        );
        assert_eq!(
            mon.events.events[0].severity, expected,
            "core {core}% total {total}% for {secs}s"
        );
    }
}

#[test]
fn merged_upload_burst_keeps_its_total() {
    let mut mon = ReplayMonitor::new(MonitorConfig {
        net_upload_sustain_sec: 5.0,
        ..MonitorConfig::default()
    });
    let mut rule = UploadBurst::default();
    for start in [1000.0, 1100.0] {
        for i in 0..=10 {
            let sent = metrics(&[("net_sent_bps", 10.0 * MB)]);
            rule.on_sample(&mut mon, &sent, start + f64::from(i));
        }
        let quiet = metrics(&[("net_sent_bps", 0.0)]);
        rule.on_sample(&mut mon, &quiet, start + 11.0);
    }
    assert_eq!(mon.events.events.len(), 1);
    let total = mon.events.events[0].details["total_mb"].as_f64().unwrap();
    assert!(total >= 200.0, "both bursts must be counted, got {total}");
}

// ── Instance lock ────────────────────────────────────────────────────────

#[test]
fn instance_lock_is_exclusive_and_survives_stale_pids() {
    let dir = TempDir::new("lock");
    let path = dir.write("monitor.lock", "4");

    // PID 4 (System) always runs, but it is not a monitor: the file is stale.
    let mut first = InstanceLock::new(path.clone());
    first.acquire().expect("a stale lock must not block");

    let mut second = InstanceLock::new(path.clone());
    let err = second.acquire().unwrap_err();
    assert!(err.contains(&std::process::id().to_string()), "{err}");

    first.release();
    assert!(!path.exists());
    second.acquire().expect("free again after release");
}

// ── Windows opened from the tray menu ────────────────────────────────────

/// After an update the monitor has `NUL` as its input and output. The windows that it opened got
/// the same: the dashboard stayed empty, and the one that waits for Enter closed at once.
#[test]
fn a_window_opened_by_the_monitor_has_its_own_screen() {
    const NAME: &str = "a_window_opened_by_the_monitor_has_its_own_screen";
    const PART: &str = "RESMON_TEST_PART";
    const RESULT: &str = "RESMON_TEST_RESULT";
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    let arguments = [
        "--exact",
        NAME,
        r"C:\with space\",
        r#"a "quoted\" word"#,
        "",
    ];

    // This program starts itself again to be the monitor, and that one again to be the window.
    let this = std::env::current_exe().unwrap();
    match std::env::var(PART).as_deref() {
        Err(_) => {
            let dir = TempDir::new("own_window");
            let result = dir.0.join("result.txt");
            let monitor = Command::new(&this)
                .args(["--exact", NAME])
                .env(PART, "monitor")
                .env(RESULT, &result)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(DETACHED_PROCESS)
                .status()
                .unwrap();
            assert!(monitor.success());

            let started = Instant::now();
            let mut seen = String::new();
            while seen.is_empty() && started.elapsed() < Duration::from_secs(30) {
                std::thread::sleep(Duration::from_millis(20));
                seen = std::fs::read_to_string(&result).unwrap_or_default();
            }
            assert_eq!(seen, "text appears: true, keyboard: true, arguments: true");
        }
        Ok("monitor") => {
            std::env::set_var(PART, "window");
            start_in_own_window(&this, &arguments.map(OsStr::new), false).unwrap();
        }
        Ok(_) => {
            let row = || crossterm::cursor::position().unwrap().1;
            let before = row();
            // The test framework would hold back what println! writes.
            std::io::stdout().write_all(b"one\ntwo\n").unwrap();
            let seen = format!(
                "text appears: {}, keyboard: {}, arguments: {}",
                row() == before + 2,
                std::io::stdin().is_terminal(),
                std::env::args().skip(1).eq(arguments),
            );
            std::fs::write(std::env::var_os(RESULT).unwrap(), seen).unwrap();
        }
    }
}

// ── Configuration ────────────────────────────────────────────────────────

#[test]
fn invalid_settings_are_rejected() {
    let dir = TempDir::new("bad_config");
    for (setting, name) in [
        ("sample_interval_sec = nan", "sample_interval_sec"),
        ("retain_events_days = 0", "retain_events_days"),
        ("toast_min_severity = \"loud\"", "toast_min_severity"),
        (
            "gpu_temp_crit_c = 60.0\ngpu_temp_warn_c = 80.0",
            "gpu_temp_crit_c",
        ),
    ] {
        let path = dir.write("config.toml", setting);
        let err = load_config(Some(&path)).unwrap_err();
        assert!(err.contains(name), "{setting}: {err}");
    }
    assert!(load_config(Some(&dir.0.join("missing.toml"))).is_err());
}

#[test]
fn old_and_unknown_settings_are_reported() {
    let dir = TempDir::new("old_config");
    let path = dir.write(
        "config.toml",
        "raw_retention_hours = 72\nml_mature_hours = 24\nram_hihg_pct = 90\n",
    );
    let (cfg, warnings) = load_config_with_warnings(Some(&path)).unwrap();
    assert_eq!(cfg.retain_samples_days, 3);
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings.iter().any(|w| w.contains("ml_mature_hours")));
    assert!(warnings.iter().any(|w| w.contains("ram_hihg_pct")));
}

/// Every setting shown in the example must exist and show its real default.
#[test]
fn example_config_matches_the_defaults() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
    let text = std::fs::read_to_string(example).unwrap();
    let uncommented: String = text
        .lines()
        .filter_map(|l| {
            let l = l.strip_prefix("# ").unwrap_or(l);
            let key = l.split_once(" = ")?.0;
            key.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
                .then(|| format!("{l}\n"))
        })
        .collect();
    let shown: toml::Table = toml::from_str(&uncommented).unwrap();
    let defaults = toml::Table::try_from(MonitorConfig::default()).unwrap();
    for (key, value) in &shown {
        assert_eq!(Some(value), defaults.get(key), "{key}");
    }
    let missing: Vec<_> = known_fields()
        .into_iter()
        .filter(|k| !shown.contains_key(k))
        .collect();
    assert!(
        missing.is_empty(),
        "not in config.example.toml: {missing:?}"
    );
}

// ── Storage and events ───────────────────────────────────────────────────

#[test]
fn failed_flush_keeps_the_rows() {
    let dir = TempDir::new("flush_retry");
    let db = dir.0.join("metrics.db");
    let mut storage = Storage::new(&db).unwrap();
    let now = unix_now();
    storage.add_sample(&metrics(&[("ts", now), ("cpu_pct", 5.0)]));

    let other = rusqlite::Connection::open(&db).unwrap();
    other
        .execute_batch("ALTER TABLE samples RENAME TO hidden")
        .unwrap();
    storage.flush();
    assert!(storage.query_samples(now - 1.0, now + 1.0, 10).is_empty());

    other
        .execute_batch("ALTER TABLE hidden RENAME TO samples")
        .unwrap();
    storage.flush();
    assert_eq!(storage.query_samples(now - 1.0, now + 1.0, 10).len(), 1);
}

#[test]
fn thinned_samples_cover_the_whole_range() {
    let dir = TempDir::new("thinning");
    let mut storage = Storage::new(&dir.0.join("metrics.db")).unwrap();
    for i in 0..199 {
        storage.add_sample(&metrics(&[("ts", 1000.0 + f64::from(i))]));
    }
    storage.flush();
    let rows = storage.query_samples(0.0, 5000.0, 100);
    assert!(rows.len() <= 100);
    let last = get_metric(rows.last().unwrap(), "ts");
    assert!(last >= 1196.0, "tail cut off at {last}");
}

#[test]
fn rare_events_are_found_among_many() {
    let dir = TempDir::new("recent");
    let cfg = MonitorConfig {
        data_dir: dir.0.clone(),
        toast_notifications: false,
        ..MonitorConfig::default()
    };
    let mut storage = Storage::new(&cfg.db_path()).unwrap();
    let mut events = EventManager::new(&cfg);
    let now = unix_now();
    let mut sink = LiveEventSink {
        storage: &mut storage,
        events: &mut events,
    };
    let leak = sink.point("handle_leak", "warning", "leak", now - 5000.0, json!({}));
    let near = sink.point("anomaly", "info", "near", now - 4990.0, json!({}));
    for i in 0..600 {
        let ts = now - 3000.0 + f64::from(i);
        sink.point("dpc_storm", "info", "dpc", ts, json!({}));
    }

    let found = events.recent(&storage, &["handle_leak", "dpc_storm"], 1.0);
    assert!(found.iter().any(|e| e.id == leak.id));

    let ctx = build_event_context(&storage, &cfg, Some(leak.id), None).unwrap();
    let nearby = ctx["nearby_events"].as_array().unwrap();
    assert!(
        nearby.iter().any(|e| e["id"] == json!(near.id)),
        "newer events must not hide the ones around an old event: {nearby:?}"
    );
}

#[test]
fn the_event_file_is_rotated() {
    let dir = TempDir::new("event_file");
    let cfg = MonitorConfig {
        data_dir: dir.0.clone(),
        toast_notifications: false,
        ..MonitorConfig::default()
    };
    let file = cfg.events_jsonl_path();
    let full = std::fs::File::create(&file).unwrap();
    full.set_len(EventManager::MAX_JSONL_BYTES).unwrap();
    drop(full);

    let mut storage = Storage::new(&cfg.db_path()).unwrap();
    let mut events = EventManager::new(&cfg);
    let mut sink = LiveEventSink {
        storage: &mut storage,
        events: &mut events,
    };
    sink.point("anomaly", "info", "first", unix_now(), json!({}));
    let text = std::fs::read_to_string(&file).unwrap();
    assert_eq!(text.lines().count(), 1, "a new file was begun");
    let old = dir.0.join("events.jsonl.1");
    assert_eq!(old.metadata().unwrap().len(), EventManager::MAX_JSONL_BYTES);

    drop(storage);
    assert_eq!(cmd_reset(&cfg, true), 0);
    assert!(!file.exists() && !old.exists(), "reset deletes both");
}

#[test]
fn redundant_indexes_are_dropped() {
    let dir = TempDir::new("indexes");
    let db = dir.0.join("metrics.db");
    drop(Storage::new(&db).unwrap());
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE INDEX idx_samples_ts ON samples(ts); CREATE INDEX idx_windows_ts ON windows(ts);",
    )
    .unwrap();
    drop(Storage::new(&db).unwrap());
    let left: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'idx_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0);
}

/// An idle PC with a few harmless notes is healthy.
#[test]
fn harmless_events_are_no_warning() {
    let dir = TempDir::new("healthy");
    let cfg = MonitorConfig {
        data_dir: dir.0.clone(),
        ..MonitorConfig::default()
    };
    let mut storage = Storage::new(&cfg.db_path()).unwrap();
    let now = unix_now();
    let mut add = |kind: &str, severity: &str, details: serde_json::Value| {
        storage.insert_event(now - 60.0, now, kind, severity, kind, &details);
        audit_system_health(&storage, &cfg, 1.0)["status"].clone()
    };
    assert_eq!(add("anomaly", "info", json!({})), json!("HEALTHY"));
    let thermal = json!({"peak_temp_c": 88.0});
    assert_eq!(add("gpu_thermal", "warning", thermal), json!("WARNING"));
}

#[test]
fn the_page_file_advice_fits_this_pc() {
    let dir = TempDir::new("page_file");
    let cfg = MonitorConfig {
        data_dir: dir.0.clone(),
        ..MonitorConfig::default()
    };
    let mut storage = Storage::new(&cfg.db_path()).unwrap();
    let now = unix_now();
    for (page_gb, wanted) in [(16.0, "32 GB (32768 MB)"), (32.0, "48 GB (49152 MB)")] {
        let details = json!({
            "ram_pct": 60.0,
            "commit_pct": 98.0,
            "peak_pct": 98.0,
            "ram_gb": 31.7,
            "page_file_gb": page_gb,
        });
        let title = "Memory pressure";
        let id = storage.insert_event(now, now, "memory_pressure", "critical", title, &details);
        let ctx = build_event_context(&storage, &cfg, Some(id), None).unwrap();
        let text = offline_explain_event(&ctx, None);
        assert!(text.contains(wanted), "{text}");
    }
}

// ── Questions ────────────────────────────────────────────────────────────

#[test]
fn questions_match_whole_words() {
    let events: Vec<EventRecord> = [
        "ui_freeze",
        "memory_pressure",
        "memory_leak",
        "low_disk_space",
        "dpc_storm",
        "system_crash",
    ]
    .iter()
    .enumerate()
    .map(|(i, k)| event(i as i64 + 1, k, 1000.0))
    .collect();

    assert_eq!(
        kinds(&events, "why does everything keep freezing?"),
        ["ui_freeze"]
    );
    assert_eq!(kinds(&events, "Is my RAM full?"), ["memory_pressure"]);
    assert_eq!(
        kinds(&events, "which driver raises interrupts"),
        ["dpc_storm"]
    );
    // Contains "ui" (build) and "ram" (program), but asks about neither.
    assert_eq!(
        kinds(&events, "did my build program crash the PC"),
        ["system_crash"]
    );
}

#[test]
fn the_explanation_shows_the_clock_only_if_it_was_measured() {
    let sample = |ts: f64, mhz: f64| metrics(&[("ts", ts), ("cpu_pct", 30.0), ("cpu_mhz", mhz)]);
    let clock =
        |samples: &[MetricMap]| summarise_samples(samples, 0.0)["metrics"]["cpu_mhz"].clone();
    let measured = clock(&[sample(1.0, 800.0), sample(2.0, 4200.0), sample(3.0, 4000.0)]);
    assert_eq!(
        measured,
        json!({"min": 800.0, "mean": 3000.0, "max": 4200.0})
    );
    // Up to version 4.3 it was always the nominal clock.
    assert!(clock(&[sample(1.0, 1900.0), sample(2.0, 1900.0)]).is_null());
}

/// The Wi-Fi question used to be answered with an analysis of the CPU load.
#[test]
fn a_question_is_not_answered_with_unrelated_events() {
    let dir = TempDir::new("unrelated");
    let cfg = MonitorConfig {
        data_dir: dir.0.clone(),
        ..MonitorConfig::default()
    };
    let mut storage = Storage::new(&cfg.db_path()).unwrap();
    let ask = |storage: &Storage, question: &str| {
        let result = ask_question(storage, &cfg, question, 24.0, true);
        let count = result["matched_events"].as_u64().unwrap();
        (count, result["answer"].as_str().unwrap().to_string())
    };
    let (_, answer) = ask(&storage, "why is my Wi-Fi not working?");
    assert_eq!(answer, "Nothing was recorded in the last 24 h.");

    let now = unix_now();
    for i in 0..7 {
        let ts = now - 60.0 * f64::from(i + 1);
        let title = format!("tool{i}.exe used 7 CPU cores");
        storage.insert_event(ts, ts, "background_cpu", "warning", &title, &json!({}));
    }
    let (count, answer) = ask(&storage, "why is my Wi-Fi not working?");
    assert_eq!(count, 0);
    assert!(answer.starts_with("Nothing about that"), "{answer}");
    assert!(answer.contains("tool0.exe"), "{answer}");
    assert!(answer.contains("2 more"), "{answer}");
    assert!(!answer.contains("Root Cause"), "{answer}");

    let (count, answer) = ask(&storage, "why was the CPU so busy?");
    assert_eq!(count, 7);
    assert!(answer.starts_with("7 event(s) about that"), "{answer}");
    assert!(answer.contains("Root Cause"), "{answer}");
    // Names no particular problem.
    assert_eq!(ask(&storage, "what happened today?").0, 7);
}

/// A driver that did not answer in time does not mean that nothing was sent.
#[test]
fn unknown_rates_are_not_shown_as_zero() {
    let summary = summarize_rates(&metrics(&[
        ("disk_read_bps", 2.0 * MB),
        ("net_recv_bps", f64::NAN),
        ("net_sent_bps", 0.0),
    ]));
    assert!(
        summary.contains("disk 2.0 MB/s read / n/a write"),
        "{summary}"
    );
    assert!(summary.contains("net n/a down / 0 B/s up"), "{summary}");
}

/// Ending `System` or `csrss.exe` crashes Windows, so that must never be the advice.
#[test]
fn core_windows_processes_are_not_to_be_restarted() {
    let dir = TempDir::new("core_process");
    let cfg = MonitorConfig {
        data_dir: dir.0.clone(),
        ..MonitorConfig::default()
    };
    let mut storage = Storage::new(&cfg.db_path()).unwrap();
    let now = unix_now();
    for (kind, process) in [("handle_leak", "System"), ("memory_leak", "csrss.exe")] {
        let details = json!({"process": process, "pid": 4, "handles": 11_000});
        let id = storage.insert_event(now - 60.0, now, kind, "warning", "leak", &details);
        let ctx = build_event_context(&storage, &cfg, Some(id), None).unwrap();
        let text = offline_explain_event(&ctx, None);
        assert!(!text.contains("Restart `"), "{text}");
        assert!(text.contains("must not be ended"), "{text}");
    }
    let audit = audit_system_health(&storage, &cfg, 24.0).to_string();
    assert!(!audit.contains("Restart "), "{audit}");
    assert!(audit.contains("must not be ended"), "{audit}");
}
