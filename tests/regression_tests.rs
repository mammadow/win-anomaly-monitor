//! Regression tests: each one covers a bug that once reached a release.

use resmon::config::{known_fields, load_config, load_config_with_warnings, MonitorConfig};
use resmon::detector::{fit_model, K_NEIGHBOURS};
use resmon::diagnostics::{
    audit_system_health, build_event_context, match_question_events, offline_explain_event,
};
use resmon::engine::InstanceLock;
use resmon::events::{EventManager, EventSink, LiveEventSink};
use resmon::features::{get_metric, MetricMap, ML_FEATURES, NUM_FEATURES};
use resmon::replay::ReplayMonitor;
use resmon::rules::{AnomalyEpisodes, UiFreeze, UploadBurst};
use resmon::sampler::unix_now;
use resmon::storage::{EventRecord, Storage};
use serde_json::json;
use std::path::{Path, PathBuf};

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

// ── Rules ────────────────────────────────────────────────────────────────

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
