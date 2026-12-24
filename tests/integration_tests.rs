//! Integration tests: detectors, storage, diagnostics and CLI commands together.

use resmon::cli::{
    cmd_ask, cmd_diagnose, cmd_explain, cmd_notify, cmd_report, cmd_reset, cmd_status,
};
use resmon::config::{load_config, MonitorConfig};
use resmon::detector::{fit_model, sq_dist, sq_dist_scalar, AnomalyModel, Trainer, K_NEIGHBOURS};
use resmon::diagnostics::{
    ask_question, audit_system_health, build_event_context, explain_event, offline_explain_event,
};
use resmon::engine::{detect_sleep_gap, InstanceLock, Monitor};
use resmon::features::{
    fmt_bytes, fmt_feature, get_metric, to_matrix_row, MetricMap, WindowAggregator, ML_FEATURES,
    NUM_FEATURES,
};
use resmon::processes::{ProcStats, ProcessTracker};
use resmon::replay::{replay, tune_grid, ReplayMonitor};
use resmon::responsiveness::{
    should_record_compositor_stall, should_record_window_stall, ResponsivenessProbe, Stall,
    StallTracker,
};
use resmon::rules::{
    summarize_rates, trend, BackgroundCpu, GpuAwakeOnBattery, GpuThermal, Leaks, LowDiskSpace,
    MemoryPressure, UiFreeze, UploadBurst,
};
use resmon::sampler::{unix_now, SystemSampler};
use resmon::storage::{db_summary, Storage};
use resmon::winapi;
use serde_json::json;
use std::path::PathBuf;
use std::time::Duration;

fn temp_test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "resmon_rust_test_{}_{}_{}",
        name,
        winapi::current_pid(),
        (unix_now() * 1000.0) as u64
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_sample(ts: f64, cpu: f64, ram: f64) -> MetricMap {
    let mut m = MetricMap::new();
    m.insert("ts".to_string(), ts);
    m.insert("cpu_pct".to_string(), cpu);
    m.insert("core_max_pct".to_string(), (cpu * 1.5).min(100.0));
    m.insert("dpc_pct".to_string(), 0.5);
    m.insert("isr_pct".to_string(), 0.2);
    m.insert("dpc_max_core_pct".to_string(), 2.0);
    m.insert("ram_pct".to_string(), ram);
    m.insert("commit_pct".to_string(), ram);
    m.insert("disk_read_bps".to_string(), 10_000.0);
    m.insert("disk_write_bps".to_string(), 20_000.0);
    m.insert("net_sent_bps".to_string(), 5_000.0);
    m.insert("net_recv_bps".to_string(), 15_000.0);
    m.insert("hard_faults_ps".to_string(), 0.0);
    m.insert("disk_free_gb".to_string(), 120.0);
    m.insert("on_ac".to_string(), 1.0);
    m.insert("user_active".to_string(), 1.0);
    m.insert("gpu_awake".to_string(), 0.0);
    m.insert("gpu_util_pct".to_string(), f64::NAN);
    m.insert("gpu_power_w".to_string(), f64::NAN);
    m.insert("gpu_temp_c".to_string(), f64::NAN);
    m.insert("gpu_vram_pct".to_string(), f64::NAN);
    m.insert("gpu_clock_mhz".to_string(), f64::NAN);
    m
}

#[test]
fn test_config_validation_and_toml_loading() {
    let dir = temp_test_dir("config");
    let toml_path = dir.join("config.toml");
    std::fs::write(
        &toml_path,
        r#"
        [sampling]
        sample_interval_sec = 1.0
        window_sec = 10
        [ai]
        ai_provider = "offline"
        "#,
    )
    .unwrap();

    let cfg = load_config(Some(&toml_path)).unwrap();
    assert_eq!(cfg.window_sec, 10);
    assert_eq!(cfg.ai_provider, "offline");

    let bad_cfg = MonitorConfig {
        alert_quantile: 0.9,
        ..MonitorConfig::default()
    };
    assert!(bad_cfg.validate().is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_features_and_window_aggregator() {
    let mut raw = [0.0f64; NUM_FEATURES];
    raw[0] = 25.0; // cpu_pct
    raw[10] = 55.0; // gpu_temp_c
    raw[13] = 0.0; // gpu_awake = 0 -> temp should become 0 in ML space
    let x = to_matrix_row(&raw);
    assert_eq!(x[0], 25.0);
    assert_eq!(x[10], 0.0);

    raw[13] = 1.0; // gpu_awake = 1 -> temp preserved
    let x2 = to_matrix_row(&raw);
    assert_eq!(x2[10], 55.0);

    assert_eq!(fmt_bytes(1_048_576.0, true), "1.0 MB/s");
    assert_eq!(fmt_feature(&ML_FEATURES[0], 42.3), "42%");
    assert_eq!(fmt_feature(&ML_FEATURES[10], f64::NAN), "GPU asleep");

    let mut agg = WindowAggregator::new(10);
    for t in 100..110 {
        assert!(agg.add(make_sample(t as f64, 20.0, 50.0)).is_none());
    }
    let cw = agg
        .add(make_sample(110.0, 30.0, 50.0))
        .expect("bucket 100..110 should flush at t=110");
    assert_eq!(get_metric(&cw.row, "ts"), 100.0);
    assert!((get_metric(&cw.row, "cpu_pct") - 20.0).abs() < 1e-6);
    assert!(get_metric(&cw.row, "cpu_p95").is_finite());
}

#[test]
fn test_knn_detector_catches_incidents_and_persists() {
    let dir = temp_test_dir("detector");
    let n = 400;
    let mut raw = Vec::with_capacity(n);
    let mut ts = Vec::with_capacity(n);
    for i in 0..n {
        let t = 1_700_000_000.0 + (i as f64) * 10.0;
        ts.push(t);
        let wobble = (((i * 73 + 19) % 101) as f64) * 0.15 + (i as f64) * 0.01;
        let wobble2 = (((i * 37 + 11) % 89) as f64) * 0.12;
        let mut row = [0.0f64; NUM_FEATURES];
        row[0] = 8.0 + wobble; // cpu_pct
        row[1] = 20.0 + wobble * 1.3; // core_max_pct
        row[2] = 55.0 + wobble2; // ram_pct
        row[3] = 60.0 + wobble2; // commit_pct
        row[4] = 20_000.0;
        row[5] = 30_000.0;
        row[6] = 10_000.0;
        row[7] = 50_000.0;
        row[8] = f64::NAN;
        row[9] = f64::NAN;
        row[10] = f64::NAN;
        row[11] = f64::NAN;
        row[12] = f64::NAN;
        row[13] = 0.0; // gpu_awake
        row[14] = 1.0; // on_ac
        row[15] = 1.0; // user_active
        raw.push(row);
    }

    let model = fit_model(&raw, Some(&ts), 0.01, 10.0, K_NEIGHBOURS);
    assert_eq!(model.n_windows, n);
    assert!(model.threshold > 0.0);

    // Normal window should not be flagged
    let normal_x = to_matrix_row(&raw[0]);
    let (_, normal_flag) = model.evaluate_row(&normal_x);
    assert!(!normal_flag);

    // Heavy CPU + Disk write anomaly should be flagged and explained
    let mut spike = raw[0];
    spike[0] = 85.0; // CPU 85%
    spike[1] = 100.0;
    spike[5] = 250_000_000.0; // 250 MB/s disk write
    let spike_x = to_matrix_row(&spike);
    let (score, anom) = model.evaluate_row(&spike_x);
    assert!(anom, "spike should be anomalous (score={})", score);

    let mut raw_map = MetricMap::new();
    for (j, f) in ML_FEATURES.iter().enumerate() {
        raw_map.insert(f.column.to_string(), spike[j]);
    }
    let reasons = model.explain(&spike_x, &raw_map, 3);
    assert!(!reasons.is_empty());

    // Save & load round-trip
    let model_path = dir.join("model.bin");
    model.save(&model_path).unwrap();
    let loaded = AnomalyModel::load(&model_path).unwrap();
    let (score2, anom2) = loaded.evaluate_row(&spike_x);
    assert!((score - score2).abs() < 1e-5);
    assert_eq!(anom, anom2);

    // Background trainer test
    let mut trainer = Trainer::new(&dir);
    let raw_clone = raw.clone();
    let ts_clone = ts.clone();
    assert!(trainer.start(move || Some((ts_clone, raw_clone)), 0.01, 10.0));
    trainer.join();
    let polled = trainer.poll().unwrap();
    assert!(polled.is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_rules_recurrence_coalescing_and_leaks() {
    let cfg = MonitorConfig {
        memory_sustain_sec: 10.0,
        ..MonitorConfig::default()
    };
    let mut mon = ReplayMonitor::new(cfg);
    let mut mp = MemoryPressure::default();

    // First high-memory episode (t = 100..120)
    let mut s_hi = make_sample(100.0, 20.0, 95.0);
    s_hi.insert("hard_faults_ps".to_string(), 120.0);
    mp.on_sample(&mut mon, &s_hi, 100.0);
    mp.on_sample(&mut mon, &s_hi, 115.0);
    assert_eq!(mon.events.events.len(), 1);
    assert!(mon.events.events[0].title.contains("swap thrashing"));

    // Clear at t = 130
    let s_lo = make_sample(130.0, 10.0, 70.0);
    mp.on_sample(&mut mon, &s_lo, 130.0);
    assert!(!mon.events.events[0].is_open);

    // Second high-memory episode within 10 minutes (t = 300..315) -> should coalesce into event #1!
    mp.on_sample(&mut mon, &s_hi, 300.0);
    mp.on_sample(&mut mon, &s_hi, 315.0);
    assert_eq!(
        mon.events.events.len(),
        1,
        "recurrence within 10 minutes must reopen existing episode instead of spamming a new event"
    );
    assert!(mon.events.events[0].is_open);
    assert_eq!(mon.events.events[0].details["recurrences"], json!(1));

    // OLS leak trend test
    let t: Vec<f64> = (0..10).map(|i| (i as f64) * 600.0).collect();
    let y: Vec<f64> = (0..10)
        .map(|i| 200_000_000.0 + (i as f64) * 100_000_000.0)
        .collect();
    let (slope, r2, monotone) = trend(&t, &y);
    assert!(r2 > 0.99);
    assert!(monotone);
    assert!(slope > 500_000_000.0);
}

#[test]
fn test_other_detectors_and_background_cpu() {
    let cfg = MonitorConfig {
        gpu_temp_sustain_sec: 5.0,
        gpu_battery_wake_sustain_sec: 5.0,
        net_upload_sustain_sec: 5.0,
        background_cpu_sustain_sec: 20.0,
        process_interval_sec: 5.0,
        ..MonitorConfig::default()
    };
    let mut mon = ReplayMonitor::new(cfg);

    // LowDiskSpace
    let mut lds = LowDiskSpace::new();
    let mut s = make_sample(100.0, 10.0, 50.0);
    s.insert("disk_free_gb".to_string(), 10.0);
    lds.on_sample(&mut mon, &s, 100.0);
    assert!(mon.events.events.iter().any(|e| e.kind == "low_disk_space"));

    // GpuThermal
    let mut gt = GpuThermal::default();
    s.insert("gpu_awake".to_string(), 1.0);
    s.insert("gpu_temp_c".to_string(), 88.0);
    s.insert("gpu_power_w".to_string(), 65.0);
    gt.on_sample(&mut mon, &s, 100.0);
    gt.on_sample(&mut mon, &s, 110.0);
    assert!(mon.events.events.iter().any(|e| e.kind == "gpu_thermal"));

    // GpuAwakeOnBattery
    let mut gb = GpuAwakeOnBattery::default();
    s.insert("on_ac".to_string(), 0.0);
    s.insert("gpu_util_pct".to_string(), 1.0);
    s.insert("gpu_power_w".to_string(), 18.0);
    gb.on_sample(&mut mon, &s, 200.0);
    gb.on_sample(&mut mon, &s, 210.0);
    assert!(mon
        .events
        .events
        .iter()
        .any(|e| e.kind == "gpu_battery_drain"));

    // UploadBurst
    let mut ub = UploadBurst::default();
    s.insert("net_sent_bps".to_string(), 15.0 * 1_048_576.0);
    ub.on_sample(&mut mon, &s, 300.0);
    ub.on_sample(&mut mon, &s, 310.0);
    assert!(mon.events.events.iter().any(|e| e.kind == "upload_burst"));

    // BackgroundCpu
    let mut bg = BackgroundCpu::new();
    for step in 0..6 {
        let now = 500.0 + (step as f64) * 5.0;
        let stats = vec![ProcStats {
            key: (4444, 12345),
            name: "python.exe [worker.py]".to_string(),
            base_name: "python.exe".to_string(),
            cpu_cores: 2.5,
            cpu_pct: 15.0,
            read_bps: 0.0,
            write_bps: 0.0,
            other_bps: 0.0,
            hard_faults_ps: 0.0,
            private_bytes: 500 * 1_048_576,
            working_set: 500 * 1_048_576,
            threads: 8,
            handles: 300,
            foreground: false,
        }];
        bg.on_sweep(&mut mon, &stats, now);
    }
    let bg_ev = mon
        .events
        .events
        .iter()
        .find(|e| e.kind == "background_cpu")
        .expect("background_cpu should trigger");
    assert!(bg_ev.title.contains("python.exe [worker.py]"));
}

#[test]
fn test_stall_tracker_and_ui_freeze_attribution() {
    let mut tracker = StallTracker::new(250, 2000, 500.0);
    let stall1 = Stall {
        ts: 100.0,
        source: "foreground".to_string(),
        latency_ms: 800.0,
        timed_out: false,
        hung: false,
        pid: 1234,
        tid: 5678,
        process: "chrome.exe".to_string(),
        title: "Tab".to_string(),
        hwnd: 0xABCD,
    };
    let stall2 = Stall {
        ts: 101.0,
        latency_ms: 1500.0,
        timed_out: false,
        hung: true,
        ..stall1.clone()
    };

    tracker.step(&[stall1], 100.0, Some((100.0, 100.0)));
    tracker.step(&[stall2], 101.0, Some((101.0, 101.0)));
    let (done, ongoing) = tracker.drain();
    assert!(done.is_empty());
    assert_eq!(ongoing.len(), 1);
    assert_eq!(ongoing[0].pings, 2);
    assert!(ongoing[0].hung);

    // Expire after MERGE_GAP_SEC (3s)
    tracker.step(&[], 105.0, Some((105.0, 105.0)));
    let (done2, ongoing2) = tracker.drain();
    assert_eq!(done2.len(), 1);
    assert!(ongoing2.is_empty());

    // Classify UI freeze cause via UiFreeze
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut uif = UiFreeze::new();
    let mut s = make_sample(100.5, 92.0, 60.0);
    s.insert("dpc_pct".to_string(), 22.0);
    uif.on_sample(&mut mon, &s, 100.5);
    uif.on_freezes(&mut mon, &done2, &[], 105.0);
    let ev = mon
        .events
        .events
        .iter()
        .find(|e| e.kind == "ui_freeze")
        .expect("ui_freeze should be emitted");
    assert_eq!(ev.details["cause"], json!("dpc_storm"));
}

#[test]
fn test_winapi_and_responsiveness_probe_live() {
    // Command-line tag parser
    assert_eq!(
        winapi::extract_cmdline_tag(r#""C:\Python312\python.exe" -u -m uvicorn app.main:app"#),
        Some("uvicorn".to_string())
    );
    assert_eq!(
        winapi::extract_cmdline_tag(r#"node.exe "C:\projects\web\src\server.js" --port 3000"#),
        Some("src/server.js".to_string())
    );

    // Sleep clocks with 50 ms quantum tolerance
    let (up, unbiased) = winapi::sleep_clocks();
    assert!(up >= unbiased - 0.05 && unbiased > 0.0);

    // DPC and ISR sampling with >= 0.8s window
    let cfg = MonitorConfig::default();
    let mut sm = SystemSampler::new(&cfg);
    std::thread::sleep(Duration::from_millis(800));
    let sample = sm.sample();
    let dpc = get_metric(&sample, "dpc_pct");
    let isr = get_metric(&sample, "isr_pct");
    assert!(dpc.is_finite() && (0.0..=100.0).contains(&dpc));
    assert!(isr.is_finite() && (0.0..=100.0).contains(&isr));

    // ProcessTracker sweep & Deep Attribution
    let mut pt = ProcessTracker::new(30.0);
    let _ = pt.sweep(unix_now());
    std::thread::sleep(Duration::from_millis(100));
    let stats = pt.sweep(unix_now());
    assert!(!stats.is_empty());

    // Live ResponsivenessProbe
    let mut probe = ResponsivenessProbe::new(100, 1000, 500.0);
    probe.start();
    std::thread::sleep(Duration::from_millis(250));
    let snap = probe.snapshot();
    assert_eq!(snap["alive"], json!(true));
    assert!(snap["threads"]["compositor"].is_object());
    let _ = probe.poll(unix_now());
    probe.close();
}

#[test]
fn test_storage_diagnostics_and_cli_commands() {
    let dir = temp_test_dir("storage_diag");
    let cfg = MonitorConfig {
        data_dir: dir.clone(),
        ai_provider: "offline".to_string(),
        ..MonitorConfig::default()
    };

    let mut st = Storage::new(&cfg.db_path()).unwrap();
    let now = unix_now();
    for i in 0..10 {
        let mut s = make_sample(now - (10 - i) as f64, 35.0, 82.0);
        s.insert("hard_faults_ps".to_string(), 45.0);
        st.add_sample(&s);
    }
    st.flush();

    let ev_id = st.insert_event(
        now - 5.0,
        now,
        "handle_leak",
        "warning",
        "AcerCentralService.exe holds 2,500,000 handles (+20,000/h)",
        &json!({
            "process": "AcerCentralService.exe",
            "pid": 4120,
            "handles": 2_500_000,
            "handles_per_hour": 20_000,
            "hours_observed": 12.5
        }),
    );
    assert!(ev_id > 0);

    let sum = db_summary(&cfg.db_path());
    assert_eq!(sum["samples"], json!(10));
    assert_eq!(sum["events"], json!(1));

    // Forensic explain
    let ctx = build_event_context(&st, &cfg, Some(ev_id), None).unwrap();
    let rca = offline_explain_event(&ctx, Some("how do I fix this?"));
    assert!(rca.contains("AcerCentralService.exe"));
    assert!(rca.contains("Recommended Actions:"));

    let exp = explain_event(&st, &cfg, None, None, None, true).unwrap();
    assert_eq!(exp["engine"], json!("offline-rca"));

    // Ask
    let ask_res = ask_question(&st, &cfg, "which process is leaking handles?", 24.0, true);
    assert_eq!(ask_res["matched_events"], json!(1));

    // Health audit
    let audit = audit_system_health(&st, &cfg, 24.0);
    assert_eq!(audit["status"], json!("CRITICAL"));

    // CLI commands
    assert_eq!(cmd_status(&cfg), 0);
    assert_eq!(cmd_report(&cfg, 24.0, None, 200, true, false), 0);
    assert_eq!(
        cmd_explain(&cfg, "latest", None, None, true, false, false),
        0
    );
    assert_eq!(cmd_ask(&cfg, "handle leak", 24.0, true, false), 0);
    assert_eq!(cmd_diagnose(&cfg, 24.0, false), 0);

    // InstanceLock test
    let mut lock = InstanceLock::new(cfg.lock_path());
    assert!(lock.acquire().is_ok());
    lock.release();

    // Reset
    drop(st);
    assert_eq!(cmd_reset(&cfg, true), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_replay_and_tune_grid() {
    let cfg = MonitorConfig {
        min_training_hours: 0.05, // 18 windows of 10s
        window_sec: 10,
        ..MonitorConfig::default()
    };

    let mut windows = Vec::new();
    for i in 0..80 {
        let mut w = make_sample(1_700_000_000.0 + (i as f64) * 10.0, 12.0, 50.0);
        if (50..55).contains(&i) {
            w.insert("cpu_pct".to_string(), 95.0);
            w.insert("core_max_pct".to_string(), 100.0);
        }
        windows.push(w);
    }

    let res = replay(&windows, &cfg, 0);
    assert!(res.scored_windows > 0);
    assert!(res.anomalous_windows >= 3);
    assert!(!res.events.is_empty());

    let grid = tune_grid(&windows, &cfg, &[0.01, 0.05], &[2, 3]);
    assert_eq!(grid.len(), 4);
    // Verify lockstep tune_grid matches independent replay() counts identically
    for row in &grid {
        let mut sub = cfg.clone();
        sub.alert_quantile = row["alert_quantile"].as_f64().unwrap();
        sub.min_consecutive_windows = row["min_consecutive_windows"].as_u64().unwrap() as usize;
        let single = replay(&windows, &sub, 0);
        assert_eq!(
            row["events"].as_u64().unwrap() as usize,
            single.events.len(),
            "tune_grid count must match independent replay for {:?}",
            row
        );
    }
}

#[test]
fn test_dual_schema_v3_v4_diagnostics() {
    let dir = temp_test_dir("v3_compat");
    let cfg = MonitorConfig {
        data_dir: dir.clone(),
        ai_provider: "offline".to_string(),
        ..MonitorConfig::default()
    };

    let mut st = Storage::new(&cfg.db_path()).unwrap();
    let now = unix_now();
    // Simulate historical Python v3 upload_burst, memory_pressure, and Optimus ui_freeze events
    let ub_id = st.insert_event(
        now - 40.0,
        now - 10.0,
        "upload_burst",
        "warning",
        "Uploaded 24.4 MB in 30s (peak 2.7 MB/s) — top: NVDisplay.Container.exe",
        &json!({
            "sent_mb": 24.4,
            "peak_mb_s": 2.7,
            "top_net": [{ "name": "NVDisplay.Container.exe", "total_mb": 49.0 }],
            "foreground": "Code.exe",
            "user_driven": false
        }),
    );
    let _mp_id = st.insert_event(
        now - 120.0,
        now - 60.0,
        "memory_pressure",
        "critical",
        "Memory pressure: RAM 72%, commit 97%; largest python.exe (19,259 MB)",
        &json!({
            "peak_ram_pct": 72.0,
            "peak_commit_pct": 97.4,
            "top_memory": [{ "name": "python.exe", "private_mb": 19259 }]
        }),
    );
    let uif_id = st.insert_event(
        now - 180.0,
        now - 178.0,
        "ui_freeze",
        "warning",
        "WhatsApp.Root.exe stopped responding for 2.1 s",
        &json!({
            "process": "WhatsApp.Root.exe",
            "pid": 9001,
            "scope": "app",
            "longest_stall_sec": 2.1,
            "dgpu_transitions": [{ "at_sec": -0.2, "dgpu": "woke up" }],
            "clues": ["dGPU woke up 0.2 s before it began (±1 s)"],
            "around": { "cpu_max_pct": 35, "busiest_core_pct": 90, "ram_max_pct": 70, "commit_max_pct": 85 }
        }),
    );

    let ub_ctx = build_event_context(&st, &cfg, Some(ub_id), None).unwrap();
    let ub_text = offline_explain_event(&ub_ctx, None);
    assert!(ub_text.contains("24.4 MB"), "{}", ub_text);
    assert!(ub_text.contains("NVDisplay.Container.exe"), "{}", ub_text);

    let uif_ctx = build_event_context(&st, &cfg, Some(uif_id), None).unwrap();
    let uif_text = offline_explain_event(&uif_ctx, None);
    assert!(uif_text.contains("dgpu_wake_latency"), "{}", uif_text);

    let audit = audit_system_health(&st, &cfg, 24.0);
    let rep = audit["report"].as_str().unwrap();
    assert!(
        rep.contains("97.4%"),
        "expected v3 peak commit in report: {}",
        rep
    );

    drop(st);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_native_rust_avx2_ecoqos_nvml_and_throttle_benefits() {
    // 1. Verify runtime AVX2 SIMD sq_dist matches scalar reference across random vectors
    let a: [f32; NUM_FEATURES] = [
        1.5, 4.0, 12.25, 18.75, 0.3, 1.1, 2.2, 0.9, 55.0, 42.5, 68.0, 31.2, 4.5, 1.0, 1.0, 0.5,
    ];
    let b: [f32; NUM_FEATURES] = [
        0.5, 2.0, 10.25, 15.0, 0.1, 0.8, 1.0, 0.2, 10.0, 20.5, 50.0, 15.0, 1.5, 0.0, 1.0, 1.0,
    ];
    let d_scalar = sq_dist_scalar(&a, &b);
    let d_simd = sq_dist(&a, &b, true);
    assert!(
        (d_scalar - d_simd).abs() < 1e-3,
        "scalar={} vs simd={}",
        d_scalar,
        d_simd
    );

    // 2. Verify Windows EcoQoS background priority + throttling setter executes cleanly
    assert!(winapi::set_current_thread_eco_qos());

    // 3. Verify NVML asleep state keeps temperature unknown (NaN) and load/power zeroed
    let asleep = winapi::NvmlTelemetry::asleep();
    assert_eq!(asleep.gpu_awake, 0.0);
    assert_eq!(asleep.gpu_util_pct, 0.0);
    assert!(asleep.gpu_temp_c.is_nan());

    // 4. Verify GpuThermal filters idle thermal flag quirks (<65C) but flags real throttle (>=65C)
    let cfg = MonitorConfig {
        gpu_temp_sustain_sec: 5.0,
        ..MonitorConfig::default()
    };
    let mut mon = ReplayMonitor::new(cfg);
    let mut gt = GpuThermal::default();
    let mut cool_quirk = make_sample(100.0, 5.0, 40.0);
    cool_quirk.insert("gpu_awake".to_string(), 1.0);
    cool_quirk.insert("gpu_temp_c".to_string(), 42.0);
    cool_quirk.insert("gpu_throttle".to_string(), 0x20 as f64); // SW_THERMAL at idle temp
    gt.on_sample(&mut mon, &cool_quirk, 100.0);
    gt.on_sample(&mut mon, &cool_quirk, 110.0);
    assert!(mon.events.events.is_empty());

    let mut hot_throttle = make_sample(200.0, 10.0, 50.0);
    hot_throttle.insert("gpu_awake".to_string(), 1.0);
    hot_throttle.insert("gpu_temp_c".to_string(), 72.0);
    hot_throttle.insert("gpu_throttle".to_string(), 0x20 as f64);
    gt.on_sample(&mut mon, &hot_throttle, 200.0);
    gt.on_sample(&mut mon, &hot_throttle, 210.0);
    assert!(mon.events.events.iter().any(|e| e.kind == "gpu_thermal"));

    // 5. Verify ghost-window check & cmdline_attribution toggle
    assert!(winapi::real_window_from_ghost(0).is_none());
    let mut pt_no_cmd = ProcessTracker::new(30.0);
    pt_no_cmd.cmdline_attribution = false;
    let _ = pt_no_cmd.sweep(unix_now());

    // 6. Verify powrprof PowerTelemetry (CPU clocks + battery if present) and rate summary formatting
    let pwr = winapi::power_telemetry();
    assert!(pwr.cpu_mhz.is_nan() || pwr.cpu_mhz > 0.0);
    assert!(pwr.battery_pct.is_nan() || (0.0..=100.0).contains(&pwr.battery_pct));

    let mut summary_sample = make_sample(300.0, 22.0, 61.0);
    summary_sample.insert("on_ac".to_string(), 0.0);
    summary_sample.insert("battery_pct".to_string(), 74.0);
    summary_sample.insert("battery_rate_w".to_string(), -18.5);
    summary_sample.insert("cpu_mhz".to_string(), 1950.0);
    summary_sample.insert("cpu_max_mhz".to_string(), 2200.0);
    summary_sample.insert("cpu_mhz_limit".to_string(), 1800.0);
    let summary = summarize_rates(&summary_sample);
    assert!(summary.contains("1.95 GHz [cap 1.80]"), "{}", summary);
    assert!(summary.contains("battery 74% (-18.5 W)"), "{}", summary);

    // 7. Verify DLL search-order hardening & System32-strict NVML initialization
    assert!(winapi::harden_dll_search_order());
    assert!(winapi::system_drive_free_gb().is_finite());
    // Must not fail or panic if GPU is asleep/present/absent after System32 hardening
    let _ = winapi::NvmlClient::try_new();
}

#[test]
fn test_compositor_suppression_and_lock_screen() {
    assert!(!should_record_compositor_stall(1050.0, 500.0, true, 0.0));
    assert!(!should_record_compositor_stall(1050.0, 500.0, false, 65.0));
    assert!(!should_record_compositor_stall(530.0, 500.0, false, 2.0));
    assert!(should_record_compositor_stall(1050.0, 500.0, false, 2.0));

    assert!(winapi::is_lock_screen_process("LockApp.exe"));
    assert!(winapi::is_lock_screen_process("LogonUI.exe"));
    assert!(!winapi::is_lock_screen_process("brave.exe"));
}

#[test]
fn test_ui_freeze_no_false_memory_paging_at_low_ram() {
    // Low RAM/commit with cold binary hard faults must NOT blame memory_paging
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut uif = UiFreeze::new();
    let mut s_low = make_sample(100.5, 15.0, 39.0);
    s_low.insert("commit_pct".to_string(), 32.0);
    s_low.insert("hard_faults_ps".to_string(), 900.0);
    uif.on_sample(&mut mon, &s_low, 100.5);

    let freeze_low = resmon::responsiveness::Freeze {
        source: "foreground".to_string(),
        ts_start: 100.0,
        ts_end: 102.0,
        max_latency_ms: 1700.0,
        timed_out: false,
        hung: false,
        pid: 1234,
        tid: 5678,
        process: "ShellHost.exe".to_string(),
        title: "Quick settings".to_string(),
        hwnd: 0x1111,
        pings: 2,
        last_seen: 102.0,
        capture: None,
    };
    uif.on_freezes(&mut mon, &[freeze_low], &[], 102.0);
    let ev_low = mon
        .events
        .events
        .iter()
        .find(|e| e.kind == "ui_freeze")
        .expect("low-RAM freeze recorded");
    assert_ne!(ev_low.details["cause"], json!("memory_paging"));

    // High RAM/commit with hard faults MUST classify as memory_paging
    let mut mon2 = ReplayMonitor::new(MonitorConfig::default());
    let mut uif2 = UiFreeze::new();
    let mut s_hi = make_sample(200.5, 25.0, 80.0);
    s_hi.insert("commit_pct".to_string(), 78.0);
    s_hi.insert("hard_faults_ps".to_string(), 200.0);
    uif2.on_sample(&mut mon2, &s_hi, 200.5);

    let freeze_hi = resmon::responsiveness::Freeze {
        source: "foreground".to_string(),
        ts_start: 200.0,
        ts_end: 202.0,
        max_latency_ms: 1700.0,
        timed_out: false,
        hung: false,
        pid: 1234,
        tid: 5678,
        process: "Code.exe".to_string(),
        title: "Editor".to_string(),
        hwnd: 0x2222,
        pings: 2,
        last_seen: 202.0,
        capture: None,
    };
    uif2.on_freezes(&mut mon2, &[freeze_hi], &[], 202.0);
    let ev_hi = mon2
        .events
        .events
        .iter()
        .find(|e| e.kind == "ui_freeze")
        .expect("high-RAM freeze recorded");
    assert_eq!(ev_hi.details["cause"], json!("memory_paging"));
}

#[test]
fn test_ui_freeze_power_switch_and_win32k_lock_causes() {
    let freeze = |ts: f64, capture: Option<serde_json::Value>| resmon::responsiveness::Freeze {
        source: "taskbar".to_string(),
        ts_start: ts,
        ts_end: ts + 2.0,
        max_latency_ms: 2400.0,
        timed_out: true,
        hung: false,
        pid: 4321,
        tid: 8765,
        process: "explorer.exe".to_string(),
        title: String::new(),
        hwnd: 0x3333,
        pings: 1,
        last_seen: ts + 2.0,
        capture,
    };

    // Charger flickering (AC → battery → AC → battery) just before the stall.
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut uif = UiFreeze::new();
    for (i, ac) in [1.0, 0.0, 1.0, 0.0, 0.0].iter().enumerate() {
        let mut s = make_sample(96.0 + i as f64, 3.0, 40.0);
        s.insert("on_ac".to_string(), *ac);
        uif.on_sample(&mut mon, &s, 96.0 + i as f64);
    }
    uif.on_freezes(&mut mon, &[freeze(100.0, None)], &[], 102.0);
    let ev = mon
        .events
        .events
        .iter()
        .find(|e| e.kind == "ui_freeze")
        .expect("freeze recorded");
    assert_eq!(
        ev.details["cause"],
        json!("power_source_change"),
        "{}",
        ev.title
    );
    assert!(ev.title.contains("3 times"), "{}", ev.title);
    assert!(ev.title.contains("flickering"), "{}", ev.title);

    // Steady AC, but the capture shows the thread queued on win32k's lock with others.
    let mut mon2 = ReplayMonitor::new(MonitorConfig::default());
    let mut uif2 = UiFreeze::new();
    uif2.on_sample(&mut mon2, &make_sample(200.5, 3.0, 40.0), 200.5);
    let cap = json!({
        "headline": "queued for the window-manager (win32k) lock in NtUserPeekMessage (via Explorer.EXE+0x8bf7e)",
        "win32k_lock": true,
        "lock_census": {
            "interval_ms": 150.0,
            "lock_waiter_threads": 4,
            "lock_waiters": [
                {"process": "explorer.exe", "pid": 4321, "threads": 1},
                {"process": "slack.exe", "pid": 99, "threads": 3}
            ],
            "kernel_busy": [
                {"process": "csrss.exe", "pid": 700, "tid": 812, "kernel_ms": 140.0, "state": "Running"}
            ],
            "other_lock_waits": []
        }
    });
    uif2.on_freezes(&mut mon2, &[freeze(200.0, Some(cap))], &[], 202.0);
    let ev2 = mon2
        .events
        .events
        .iter()
        .find(|e| e.kind == "ui_freeze")
        .expect("freeze recorded");
    assert_eq!(ev2.details["cause"], json!("win32k_lock"), "{}", ev2.title);
    assert!(
        ev2.title
            .contains("also stuck on it: slack.exe ×3; busy in kernel: csrss.exe tid 812 (140 ms)"),
        "{}",
        ev2.title
    );
    assert!(ev2.details["hang_capture"]["lock_census"].is_object());
}

#[test]
fn test_gpu_thermal_hw_slowdown_filter_and_reopen_peak() {
    let cfg = MonitorConfig {
        gpu_temp_sustain_sec: 5.0,
        ..MonitorConfig::default()
    };
    let mut mon = ReplayMonitor::new(cfg);
    let mut gt = GpuThermal::default();

    // HwSlowdown (0x08) at 71C must NOT trigger gpu_thermal
    let mut pwr_brake = make_sample(100.0, 10.0, 50.0);
    pwr_brake.insert("gpu_awake".to_string(), 1.0);
    pwr_brake.insert("gpu_temp_c".to_string(), 71.0);
    pwr_brake.insert("gpu_throttle".to_string(), 0x08 as f64);
    gt.on_sample(&mut mon, &pwr_brake, 100.0);
    gt.on_sample(&mut mon, &pwr_brake, 110.0);
    assert!(mon.events.events.is_empty());

    // Real thermal excursion to 87C @ 85W, then cooling to 80C @ 30W
    let mut hot = make_sample(200.0, 20.0, 50.0);
    hot.insert("gpu_awake".to_string(), 1.0);
    hot.insert("gpu_temp_c".to_string(), 87.0);
    hot.insert("gpu_power_w".to_string(), 85.0);
    hot.insert("gpu_clock_mhz".to_string(), 2400.0);
    gt.on_sample(&mut mon, &hot, 200.0);
    gt.on_sample(&mut mon, &hot, 210.0);

    let mut cool = make_sample(220.0, 10.0, 50.0);
    cool.insert("gpu_awake".to_string(), 1.0);
    cool.insert("gpu_temp_c".to_string(), 80.0);
    cool.insert("gpu_power_w".to_string(), 30.0);
    cool.insert("gpu_clock_mhz".to_string(), 1200.0);
    gt.on_sample(&mut mon, &cool, 220.0);

    assert_eq!(mon.events.events.len(), 1);
    assert!(!mon.events.events[0].is_open);
    assert_eq!(mon.events.events[0].details["peak_temp_c"], json!(87.0));
    assert_eq!(mon.events.events[0].details["gpu_power_w"], json!(85.0));

    // Reopen within 10 minutes at 85C @ 78W -> peak_temp_c must stay 87.0
    let mut warm = make_sample(300.0, 20.0, 50.0);
    warm.insert("gpu_awake".to_string(), 1.0);
    warm.insert("gpu_temp_c".to_string(), 85.0);
    warm.insert("gpu_power_w".to_string(), 78.0);
    warm.insert("gpu_clock_mhz".to_string(), 2200.0);
    gt.on_sample(&mut mon, &warm, 300.0);
    gt.on_sample(&mut mon, &warm, 310.0);

    assert_eq!(mon.events.events.len(), 1);
    assert!(mon.events.events[0].is_open);
    assert_eq!(mon.events.events[0].details["peak_temp_c"], json!(87.0));
    assert_eq!(mon.events.events[0].details["gpu_power_w"], json!(85.0));
}

#[test]
fn test_memory_leak_growth_consistent_with_current() {
    let cfg = MonitorConfig {
        leak_min_history_hours: 2.0,
        leak_min_growth_mb: 500.0,
        ..MonitorConfig::default()
    };
    let mut mon = ReplayMonitor::new(cfg);
    let mut leaks = Leaks::default();

    // Step-jump monotonic series over 2.0h (7200s) where OLS slope * span_h (~4634) > cur (3800)
    let mib = 1_048_576u64;
    let mem_mb: [u64; 10] = [200, 250, 300, 350, 400, 2800, 3400, 3600, 3750, 3800];
    for (i, &mb) in mem_mb.iter().enumerate() {
        let now = 1000.0 + (i as f64) * 800.0;
        let stats = vec![ProcStats {
            key: (9999, 55555),
            name: "leaky.exe".to_string(),
            base_name: "leaky.exe".to_string(),
            cpu_cores: 0.1,
            cpu_pct: 1.0,
            read_bps: 0.0,
            write_bps: 0.0,
            other_bps: 0.0,
            hard_faults_ps: 0.0,
            private_bytes: mb * mib,
            working_set: mb * mib,
            threads: 4,
            handles: 200,
            foreground: false,
        }];
        leaks.on_sweep(&mut mon, &stats, now);
    }

    let ev = mon
        .events
        .events
        .iter()
        .find(|e| e.kind == "memory_leak")
        .expect("memory_leak should trigger");
    let growth = ev.details["growth_mb"].as_i64().unwrap();
    let current = ev.details["private_mb"].as_i64().unwrap();
    assert!(growth <= current, "growth={} > current={}", growth, current);
    assert_eq!(growth, 3600);
    assert_eq!(current, 3800);
}

#[test]
fn test_storage_stale_open_events_and_schema_compat() {
    let dir = temp_test_dir("storage_compat");
    let db_path = dir.join("metrics.db");

    {
        let mut st = Storage::new(&db_path).unwrap();
        let now = unix_now();
        st.insert_event(
            now - 20.0,
            now - 10.0,
            "ui_freeze",
            "warning",
            "stale 1",
            &json!({}),
        );
        st.insert_event(
            now - 15.0,
            now - 5.0,
            "gpu_battery_drain",
            "warning",
            "stale 2",
            &json!({}),
        );

        assert_eq!(st.close_stale_open_events(), 2);
        assert_eq!(st.close_stale_open_events(), 0);

        let mut s = make_sample(now, 25.0, 48.0);
        s.insert("battery_pct".to_string(), 82.5);
        s.insert("battery_rate_w".to_string(), -12.4);
        s.insert("cpu_mhz".to_string(), 2100.0);
        s.insert("cpu_mhz_limit".to_string(), 2200.0);
        s.insert("gpu_throttle".to_string(), 0.0);
        st.add_sample(&s);
        st.flush();

        let rows = st.query_samples(now - 5.0, now + 5.0, 10);
        assert_eq!(rows.len(), 1);
        assert!((get_metric(&rows[0], "battery_pct") - 82.5).abs() < 1e-6);
        assert!((get_metric(&rows[0], "battery_rate_w") - (-12.4)).abs() < 1e-6);
        assert!((get_metric(&rows[0], "cpu_mhz") - 2100.0).abs() < 1e-6);
        assert!((get_metric(&rows[0], "cpu_mhz_limit") - 2200.0).abs() < 1e-6);
        assert!((get_metric(&rows[0], "gpu_throttle") - 0.0).abs() < 1e-6);
    }

    // Verify open_readonly succeeds on a synthetic legacy DB missing new sample columns
    let legacy_path = dir.join("legacy.db");
    {
        let conn = rusqlite::Connection::open(&legacy_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE samples (ts REAL PRIMARY KEY, cpu_pct REAL, ram_pct REAL) WITHOUT ROWID;
             INSERT INTO samples VALUES (1000.0, 12.5, 44.0);",
        )
        .unwrap();
    }
    let ro = Storage::open_readonly(&legacy_path).unwrap();
    let legacy_rows = ro.query_samples(900.0, 1100.0, 10);
    assert_eq!(legacy_rows.len(), 1);
    assert!((get_metric(&legacy_rows[0], "cpu_pct") - 12.5).abs() < 1e-6);

    drop(ro);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_winapi_drivers_and_network_filters() {
    let drivers = winapi::loaded_third_party_drivers();
    assert!(
        !drivers.is_empty(),
        "expected active non-inbox kernel drivers on Windows 11"
    );
    assert!(winapi::network_octets().is_some());

    let dir = temp_test_dir("cfg_thr");
    let toml_path = dir.join("config.toml");
    std::fs::write(&toml_path, "gpu_throttle_min_temp_c = 75\n").unwrap();
    let cfg = load_config(Some(&toml_path)).unwrap();
    assert!((cfg.gpu_throttle_min_temp_c - 75.0).abs() < 1e-6);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_notification_toggle_cli_and_persistence() {
    let dir = temp_test_dir("notify_toggle");
    let cfg = MonitorConfig {
        data_dir: dir.clone(),
        ..MonitorConfig::default()
    };

    assert_eq!(cmd_notify(&cfg, "status"), 0);

    // Mute and verify persistence across Storage::open_readonly and Monitor::new
    assert_eq!(cmd_notify(&cfg, "off"), 0);
    {
        let ro = Storage::open_readonly(&cfg.db_path()).unwrap();
        assert_eq!(ro.get_notifications_enabled(), Some(false));
    }
    {
        let mon = Monitor::new(cfg.clone()).unwrap();
        assert!(!mon.core.events.notifier.enabled);
    }

    // Toggle back on, toggle off again, force on, and reject invalid action
    assert_eq!(cmd_notify(&cfg, "toggle"), 0);
    assert_eq!(
        Storage::open_readonly(&cfg.db_path())
            .unwrap()
            .get_notifications_enabled(),
        Some(true)
    );
    assert_eq!(cmd_notify(&cfg, "toggle"), 0);
    assert_eq!(
        Storage::open_readonly(&cfg.db_path())
            .unwrap()
            .get_notifications_enabled(),
        Some(false)
    );
    assert_eq!(cmd_notify(&cfg, "on"), 0);
    assert_eq!(
        Storage::open_readonly(&cfg.db_path())
            .unwrap()
            .get_notifications_enabled(),
        Some(true)
    );
    assert_eq!(cmd_notify(&cfg, "invalid"), 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_window_stall_lock_suppression_s0ix_sleep_and_commit_starvation() {
    // 1. Lock-screen / secure-desktop suppression for taskbar & foreground probes
    assert!(!should_record_window_stall(
        3100.0, 500.0, true, true, true, true
    ));
    assert!(!should_record_window_stall(
        3100.0, 500.0, true, false, false, false
    ));
    assert!(!should_record_window_stall(
        120.0, 500.0, false, false, true, false
    ));
    assert!(should_record_window_stall(
        1200.0, 500.0, false, false, true, false
    ));
    assert!(should_record_window_stall(
        200.0, 500.0, true, false, true, false
    ));

    // 2. Short Modern Standby (S0ix) sleep detection via unbiased clock drift
    assert!(detect_sleep_gap(1.0, 30.0, Some((100.0, 100.0)), (101.0, 101.0)).is_none());
    let s0ix = detect_sleep_gap(3.0, 30.0, Some((100.0, 100.0)), (103.0, 100.5))
        .expect("2.5s S0ix sleep must be detected even below 30s wall threshold");
    assert!((s0ix - 2.5).abs() < 1e-6);
    let wall = detect_sleep_gap(45.0, 30.0, Some((100.0, 100.0)), (145.0, 145.0))
        .expect("large wall gap must be detected");
    assert!((wall - 45.0).abs() < 1e-6);

    // 3. Post-resume DPC storm grace suppresses brief wake-up spikes, then detects real storms
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut uif = UiFreeze::new();
    uif.set_resume_grace(110.0);
    for t in [101.0, 103.0, 105.0, 108.0] {
        let mut s = make_sample(t, 30.0, 45.0);
        s.insert("dpc_pct".to_string(), 22.0);
        s.insert("dpc_max_core_pct".to_string(), 55.0);
        uif.on_sample(&mut mon, &s, t);
    }
    assert!(
        mon.events.events.is_empty(),
        "DPC burst during post-resume grace must be suppressed"
    );
    for t in [111.0, 113.0, 115.0] {
        let mut s = make_sample(t, 30.0, 45.0);
        s.insert("dpc_pct".to_string(), 22.0);
        s.insert("dpc_max_core_pct".to_string(), 55.0);
        uif.on_sample(&mut mon, &s, t);
    }
    assert!(
        mon.events.events.iter().any(|e| e.kind == "dpc_storm"),
        "real DPC storm after resume grace expires must be reported"
    );

    // 4. Commit-limit starvation (high commit, moderate RAM) distinguishes itself from RAM swap thrashing
    let cfg = MonitorConfig {
        memory_sustain_sec: 5.0,
        ..MonitorConfig::default()
    };
    let mut mon_mem = ReplayMonitor::new(cfg.clone());
    let mut mp = MemoryPressure::default();
    let mut s_commit = make_sample(200.0, 20.0, 72.0);
    s_commit.insert("commit_pct".to_string(), 96.5);
    s_commit.insert("hard_faults_ps".to_string(), 400.0);
    mp.on_sample(&mut mon_mem, &s_commit, 200.0);
    mp.on_sample(&mut mon_mem, &s_commit, 210.0);
    assert_eq!(mon_mem.events.events.len(), 1);
    assert!(
        mon_mem.events.events[0]
            .title
            .contains("commit limit near exhaustion"),
        "unexpected title: {}",
        mon_mem.events.events[0].title
    );
    assert!(
        !mon_mem.events.events[0].title.contains("swap thrashing"),
        "moderate-RAM commit starvation must not claim swap thrashing: {}",
        mon_mem.events.events[0].title
    );

    // Verify offline RCA recommends enlarging pagefile for commit-limit starvation
    // even on closed episodes whose closing commit_pct dropped below 90%
    let dir = temp_test_dir("commit_rca");
    let mut st = Storage::new(&dir.join("metrics.db")).unwrap();
    let now = unix_now();
    let mut closed_details = mon_mem.events.events[0].details.clone();
    closed_details["ram_pct"] = json!(63.5);
    closed_details["commit_pct"] = json!(84.4);
    closed_details["peak_pct"] = json!(98.1);
    let ev_id = st.insert_event(
        now - 120.0,
        now,
        "memory_pressure",
        "critical",
        &mon_mem.events.events[0].title,
        &closed_details,
    );
    let rca_ctx = build_event_context(&st, &cfg, Some(ev_id), None).unwrap();
    let rca = offline_explain_event(&rca_ctx, None);
    assert!(rca.contains("Commit-limit starvation"), "{}", rca);
    assert!(rca.contains("16384"), "{}", rca);

    drop(st);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `TimeCreated SystemTime` text for a unix time, as `EvtRender` writes it.
fn evt_time(t: f64) -> String {
    chrono::DateTime::from_timestamp_millis((t * 1000.0) as i64)
        .unwrap()
        .format("%Y-%m-%dT%H:%M:%S%.6fZ")
        .to_string()
}

/// Hex `SYSTEMTIME` (UTC) for a unix time, as in EventLog 6008's binary payload.
fn systemtime_hex(t: f64) -> String {
    use chrono::{Datelike, Timelike};
    let dt = chrono::DateTime::from_timestamp_millis((t * 1000.0) as i64).unwrap();
    [
        dt.year() as u16,
        dt.month() as u16,
        dt.weekday().num_days_from_sunday() as u16,
        dt.day() as u16,
        dt.hour() as u16,
        dt.minute() as u16,
        dt.second() as u16,
        (dt.timestamp_subsec_millis()) as u16,
    ]
    .iter()
    .flat_map(|w| w.to_le_bytes())
    .map(|b| format!("{:02X}", b))
    .collect()
}

fn kernel_power_41_xml(
    boot: f64,
    record: u64,
    code: u32,
    params: [&str; 4],
    power_button: u64,
) -> String {
    format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Kernel-Power' Guid='{{331c3b3a-2005-44c2-ac5e-77220c37d6b4}}'/><EventID>41</EventID><Version>10</Version><Level>1</Level><TimeCreated SystemTime='{}'/><EventRecordID>{}</EventRecordID><Channel>System</Channel></System><EventData><Data Name='BugcheckCode'>{}</Data><Data Name='BugcheckParameter1'>{}</Data><Data Name='BugcheckParameter2'>{}</Data><Data Name='BugcheckParameter3'>{}</Data><Data Name='BugcheckParameter4'>{}</Data><Data Name='SleepInProgress'>0</Data><Data Name='PowerButtonTimestamp'>{}</Data><Data Name='LongPowerButtonPressDetected'>false</Data></EventData></Event>",
        evt_time(boot), record, code, params[0], params[1], params[2], params[3], power_button
    )
}

#[test]
fn test_system_crash_detection_from_event_log_records() {
    use resmon::crashlog::{parse_event_xml, LogEvent, META_CRASH_LAST_BOOT};
    use resmon::diagnostics::match_question_events;

    let dir = temp_test_dir("system_crash");
    let cfg = MonitorConfig {
        data_dir: dir.clone(),
        ai_provider: "offline".to_string(),
        toast_notifications: false,
        ui_probe_enabled: false,
        ..MonitorConfig::default()
    };
    let now = unix_now();
    let boot = now - 120.0;
    let crash = boot - 47.0;

    let mut mon = Monitor::new(cfg.clone()).unwrap();
    // The crashed session: an old busy sample outside the last minute, a quiet last minute
    // ending 12 s before the crash, then a sample from the new session after the reboot.
    let mut old = make_sample(crash - 200.0, 90.0, 61.0);
    old.insert("dpc_pct".to_string(), 30.0);
    mon.core.storage.add_sample(&old);
    for i in 0..49 {
        let mut s = make_sample(crash - 60.0 + i as f64, 3.0 + (i % 5) as f64, 61.0);
        s.insert("battery_pct".to_string(), 80.0);
        mon.core.storage.add_sample(&s);
    }
    mon.core
        .storage
        .add_sample(&make_sample(boot + 60.0, 50.0, 38.0));
    mon.core.storage.flush();
    mon.core.storage.insert_event(
        crash - 190.0,
        crash - 189.0,
        "ui_freeze",
        "critical",
        "UI freeze (1s): Windows shell (explorer.exe taskbar) stalled",
        &json!({ "source": "taskbar" }),
    );
    // Many newer events (the new session) must not crowd out the one before the crash.
    for i in 0..120 {
        let t = boot + 1.0 + i as f64 * 0.1;
        mon.core
            .storage
            .insert_event(t, t, "upload_burst", "info", "noise", &json!({}));
    }
    // What the crashed session's last state.json said was running.
    std::fs::write(
        cfg.state_path(),
        serde_json::to_vec(&json!({
            "stopped": false,
            "updated_at": crash - 8.0,
            "activity": {
                "foreground": "explorer.exe",
                "top_cpu": [{ "name": "python.exe [train.py]", "cores": 0.3, "pid": 1 }],
                "top_memory": [{ "name": "slack.exe", "private_mb": 1625, "pid": 2 }],
                "gpu_clients": [],
            },
        }))
        .unwrap(),
    )
    .unwrap();
    mon.load_pre_crash_state();

    let kp41 = kernel_power_41_xml(
        boot,
        227_447,
        257,
        ["0x6", "0x0", "0xffffbc814c7e9180", "0x4"],
        0,
    );
    let el6008 = format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='EventLog'/><EventID Qualifiers='32768'>6008</EventID><TimeCreated SystemTime='{}'/><EventRecordID>227409</EventRecordID></System><EventData><Data>2:52:49 PM</Data><Data>12/17/2026</Data><Data></Data><Data></Data><Data>54921</Data><Data></Data><Data></Data><Binary>{}{}3C0000003C000000</Binary></EventData></Event>",
        evt_time(boot + 9.0),
        systemtime_hex(crash),
        systemtime_hex(crash)
    );
    let wer1001 = format!(
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-WER-SystemErrorReporting' Guid='{{abce23e7-de45-4366-8631-84fa6c525952}}'/><EventID>1001</EventID><TimeCreated SystemTime='{}'/><EventRecordID>227541</EventRecordID></System><EventData><Data Name='param1'>0x00000101 (0x0000000000000006, 0x0000000000000000, 0xffffbc814c7e9180, 0x0000000000000004)</Data><Data Name='param2'>C:\\WINDOWS\\Minidump\\121726-11250-01.dmp</Data><Data Name='param3'>58b2d16e-332a-4567-9da0-36707cda9482</Data></EventData></Event>",
        evt_time(boot + 8.0)
    );
    let parse = |xs: &[&String]| -> Vec<LogEvent> {
        xs.iter().map(|x| parse_event_xml(x).unwrap()).collect()
    };

    // Two minutes after boot WER has not written the dump record yet: wait for it.
    assert_eq!(mon.ingest_crash_events(&parse(&[&kp41, &el6008]), now), 0);
    let crashes = |st: &Storage| st.query_events(0.0, Some("system_crash"), 10);
    assert!(crashes(&mon.core.storage).is_empty());

    // Once it is there the crash is reported once, with everything joined.
    let all = parse(&[&wer1001, &el6008, &kp41]);
    assert_eq!(mon.ingest_crash_events(&all, now + 60.0), 1);
    let evs = crashes(&mon.core.storage);
    assert_eq!(evs.len(), 1);
    let ev = &evs[0];
    let d = &ev.details;
    assert_eq!(ev.severity, "critical");
    assert!(!ev.is_open);
    assert!((ev.ts - crash).abs() < 0.01, "crash time from 6008");
    assert!(
        ev.title
            .starts_with("Blue screen 0x101 CLOCK_WATCHDOG_TIMEOUT at "),
        "{}",
        ev.title
    );
    assert!(
        ev.title
            .contains("logical CPU 4 stopped answering clock interrupts"),
        "{}",
        ev.title
    );
    assert!(ev.title.contains("last seen: CPU 5% (peak 7%), RAM 61%, on AC, dGPU asleep, DPC/ISR 0.7% (peak 0.7%), foreground explorer.exe, top CPU python.exe [train.py] (0.3 cores)"), "{}", ev.title);
    assert_eq!(d["bugcheck_code"], json!(257));
    assert_eq!(d["bugcheck_hex"], json!("0x101"));
    assert_eq!(d["bugcheck_name"], json!("CLOCK_WATCHDOG_TIMEOUT"));
    assert_eq!(
        d["bugcheck_params"],
        json!(["0x6", "0x0", "0xFFFFBC814C7E9180", "0x4"])
    );
    assert_eq!(d["hung_processor"], json!(4));
    assert_eq!(
        d["dump_path"],
        json!(r"C:\WINDOWS\Minidump\121726-11250-01.dmp")
    );
    assert_eq!(d["crash_time_source"], json!("eventlog_6008"));
    assert_eq!(d["cause"], json!("cpu_watchdog"));
    let ls = &d["last_seen"];
    assert_eq!(ls["source"], json!("samples"));
    assert_eq!(
        ls["samples"],
        json!(49),
        "last minute only, nothing after the reboot"
    );
    assert_eq!(ls["gap_sec"], json!(12.0));
    assert_eq!(ls["cpu_pct"]["max"], json!(7.0));
    assert_eq!(ls["ram_pct"], json!(61.0));
    assert_eq!(ls["on_ac"], json!(true));
    assert_eq!(ls["gpu_awake"], json!(false));
    assert_eq!(ls["dpc_isr_pct"]["max"], json!(0.7));
    assert_eq!(ls["foreground"], json!("explorer.exe"));
    assert_eq!(ls["top_memory"], json!(["slack.exe (1625 MB)"]));
    assert_eq!(d["events_before"][0]["kind"], json!("ui_freeze"));
    let factors = d["factors"].as_array().unwrap();
    assert!(
        factors.contains(&json!("ui_freezes_before")),
        "{:?}",
        factors
    );
    assert_eq!(d["event_log"]["record_ids"].as_array().unwrap().len(), 3);

    // Reported once: not again from this monitor, nor after a restart (`meta`).
    assert_eq!(mon.ingest_crash_events(&all, now + 120.0), 0);
    assert!(mon.core.storage.get_meta(META_CRASH_LAST_BOOT).is_some());
    drop(mon);
    let mut mon = Monitor::new(cfg.clone()).unwrap();
    assert_eq!(mon.ingest_crash_events(&all, now + 180.0), 0);
    assert_eq!(crashes(&mon.core.storage).len(), 1);

    // A later hard power-off (Kernel-Power 41 with no bugcheck, power button pressed) needs no
    // dump and is reported at once.
    let off = kernel_power_41_xml(now + 100.0, 230_000, 0, ["0x0"; 4], 131_234_567);
    let mut with_off = all.clone();
    with_off.push(parse_event_xml(&off).unwrap());
    assert_eq!(mon.ingest_crash_events(&with_off, now + 130.0), 1);
    let evs = crashes(&mon.core.storage);
    assert_eq!(evs.len(), 2);
    let off_ev = &evs[0];
    assert!(
        off_ev
            .title
            .starts_with("Unexpected shutdown (no bugcheck) at "),
        "{}",
        off_ev.title
    );
    assert_eq!(off_ev.details["cause"], json!("unexpected_shutdown"));
    assert_eq!(off_ev.details["bugcheck"], json!(false));
    assert!(off_ev.details["bugcheck_code"].is_null());
    assert!(off_ev.details["factors"]
        .as_array()
        .unwrap()
        .contains(&json!("power_button")));

    // Diagnostics: explain, ask and the health audit all surface the crash.
    let ctx = build_event_context(&mon.core.storage, &cfg, Some(ev.id), None).unwrap();
    let rca = offline_explain_event(&ctx, None);
    assert!(
        rca.contains("bugcheck 0x101 CLOCK_WATCHDOG_TIMEOUT"),
        "{}",
        rca
    );
    assert!(
        rca.contains("Hung processor (parameter 4): logical CPU 4"),
        "{}",
        rca
    );
    assert!(rca.contains("121726-11250-01.dmp"), "{}", rca);
    assert!(rca.contains("`~4s`"), "{}", rca);
    let off_rca = offline_explain_event(
        &build_event_context(&mon.core.storage, &cfg, Some(off_ev.id), None).unwrap(),
        None,
    );
    assert!(off_rca.contains("held the power button"), "{}", off_rca);
    let recent = mon.core.storage.query_events(0.0, None, 50);
    let asked = match_question_events(&recent, "why did my laptop blue screen?");
    assert!(asked.iter().all(|e| e.kind == "system_crash") && !asked.is_empty());
    let audit = audit_system_health(&mon.core.storage, &cfg, 24.0);
    assert_eq!(audit["status"], json!("CRITICAL"));
    assert_eq!(audit["findings"][0]["category"], json!("system_crash"));
    assert!(audit["findings"][0]["summary"]
        .as_str()
        .unwrap()
        .contains("2 system crash(es): unexpected shutdown at"));

    drop(mon);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_crashlog_reads_live_system_log() {
    use resmon::crashlog::{cpu_identity, group_crashes, query_system_log};
    // Readable without elevation; whatever it finds must be one of the three crash records.
    let events = query_system_log(unix_now() - 30.0 * 86400.0).expect("System log query");
    assert!(events.iter().all(|e| e.is_kernel_power_41()
        || e.is_unexpected_shutdown_6008()
        || e.is_wer_bugcheck_1001()));
    let crashes = group_crashes(&events);
    assert!(crashes.len() <= events.len());
    for c in &crashes {
        println!(
            "crash: boot {:.0} crash_ts {:?} {} dump {:?}",
            c.boot_ts,
            c.crash_ts,
            c.label(),
            c.dump_path
        );
    }
    let cpu = cpu_identity().expect("CPU identity from the registry");
    assert!(!cpu["name"].as_str().unwrap_or("").is_empty());
}
