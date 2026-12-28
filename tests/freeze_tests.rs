//! UI freezes: which cause is named, and how freezes that belong together become one event.

use resmon::config::MonitorConfig;
use resmon::devlog::{DeviceClass, DeviceError};
use resmon::events::Event;
use resmon::features::MetricMap;
use resmon::hangcapture::evidence;
use resmon::replay::ReplayMonitor;
use resmon::responsiveness::Freeze;
use resmon::rules::UiFreeze;
use serde_json::{json, Value};

const MB: f64 = 1_048_576.0;
const PID: u32 = 1234;

fn sample(ts: f64, pairs: &[(&str, f64)]) -> MetricMap {
    let calm = [("ts", ts), ("cpu_pct", 5.0), ("ram_pct", 40.0)];
    calm.iter()
        .chain(pairs)
        .map(|(k, v)| (k.to_string(), *v))
        .collect()
}

fn freeze(source: &str, process: &str, hwnd: usize, start: f64, secs: f64) -> Freeze {
    Freeze {
        source: source.to_string(),
        ts_start: start,
        ts_end: start + secs,
        max_latency_ms: secs * 1000.0,
        timed_out: false,
        hung: false,
        pid: PID,
        tid: 5678,
        process: process.to_string(),
        title: String::new(),
        hwnd,
        pings: 2,
        last_seen: start + secs,
        capture: None,
    }
}

fn app(start: f64, secs: f64) -> Freeze {
    freeze("foreground", "app.exe", 0x10, start, secs)
}

fn with_capture(mut f: Freeze, capture: Value) -> Freeze {
    f.capture = Some(capture);
    f
}

/// A capture of a waiting thread with the given wait reason and stack, top frame first.
fn capture(wait_reason: &str, frames: &[(&str, Option<&str>)]) -> Value {
    let frames: Vec<Value> = frames
        .iter()
        .map(|(module, symbol)| {
            let frame = match symbol {
                Some(symbol) => format!("{module}!{symbol}"),
                None => format!("{module}+0x1000"),
            };
            json!({"module": module, "frame": frame, "rva": "0x1000", "os": false})
        })
        .collect();
    json!({
        "headline": "blocked somewhere",
        "win32k_lock": false,
        "thread": {
            "state": "Waiting",
            "wait_reason": wait_reason,
            "context_switches_during_capture": 0,
        },
        "wait_chain": [],
        "stack": {"frames": frames},
    })
}

/// Run one finished freeze through the rule, with a sample of `metrics` taken during it.
fn classify(f: Freeze, metrics: &[(&str, f64)]) -> Event {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = UiFreeze::new();
    rule.on_sample(
        &mut mon,
        &sample(f.ts_start + 0.5, metrics),
        f.ts_start + 0.5,
    );
    let now = f.ts_end + 1.0;
    rule.on_freezes(&mut mon, &[f], &[], now);
    assert_eq!(mon.events.events.len(), 1);
    mon.events.events.remove(0)
}

fn code(cap: &Value) -> Option<&'static str> {
    evidence(cap, PID).map(|(code, _)| code)
}

// ── Causes ───────────────────────────────────────────────────────────────

#[test]
fn a_fast_disk_is_not_blamed_for_its_throughput() {
    let busy = classify(
        app(100.0, 2.0),
        &[
            ("disk_read_bps", 900.0 * MB),
            ("disk_write_bps", 400.0 * MB),
            ("disk_latency_ms", 0.4),
        ],
    );
    assert_ne!(
        busy.details["cause"],
        json!("disk_io_stall"),
        "{}",
        busy.title
    );

    let slow = classify(
        app(100.0, 2.0),
        &[("disk_write_bps", 3.0 * MB), ("disk_latency_ms", 480.0)],
    );
    assert_eq!(
        slow.details["cause"],
        json!("disk_io_stall"),
        "{}",
        slow.title
    );
    assert!(slow.title.contains("480 ms"), "{}", slow.title);
    assert_eq!(slow.details["concurrent"]["disk_latency_ms"], json!(480.0));
}

#[test]
fn the_captured_stack_beats_a_busy_system() {
    let cap = capture(
        "WrPushLock",
        &[
            ("win32u.dll", Some("NtGdiDdDDIEscape+0x14")),
            ("nvdxgdmal64.dll", None),
            ("app.exe", None),
        ],
    );
    let ev = classify(with_capture(app(100.0, 3.0), cap), &[("cpu_pct", 97.0)]);
    assert_eq!(ev.details["cause"], json!("graphics_driver_wait"));
    assert!(ev.title.contains("nvdxgdmal64.dll"), "{}", ev.title);
    assert!(
        ev.title.contains("plus system-wide CPU saturation"),
        "the rest is still mentioned: {}",
        ev.title
    );
}

#[test]
fn an_unclear_capture_is_quoted_with_the_guess() {
    let cap = capture(
        "UserRequest",
        &[("ntdll.dll", Some("NtWaitForSingleObject+0x14"))],
    );
    let ev = classify(with_capture(app(100.0, 2.0), cap), &[]);
    assert_eq!(ev.details["cause"], json!("ui_thread_blocked"));
    assert!(
        ev.title.contains("captured: blocked somewhere"),
        "{}",
        ev.title
    );
}

#[test]
fn evidence_reads_wait_reason_and_stack() {
    let ntdll = |f: &'static str| [("ntdll.dll", Some(f)), ("app.exe", None)];
    assert_eq!(code(&capture("WrPageIn", &[])), Some("page_in"));
    assert_eq!(code(&capture("Suspended", &[])), Some("thread_suspended"));
    assert_eq!(
        code(&capture("Executive", &ntdll("NtReadFile+0x14"))),
        Some("sync_file_io")
    );
    assert_eq!(
        code(&capture("Executive", &ntdll("NtDeviceIoControlFile+0x14"))),
        Some("device_call")
    );
    assert_eq!(
        code(&capture("DelayExecution", &ntdll("NtDelayExecution+0x14"))),
        Some("thread_sleeping")
    );
    assert_eq!(
        code(&capture(
            "UserRequest",
            &ntdll("NtWaitForSingleObject+0x14")
        )),
        None,
        "an unnamed event says nothing about the cause"
    );
}

#[test]
fn evidence_ignores_threads_that_were_not_stuck() {
    let mut awake = capture("UserRequest", &[("d3d11.dll", None)]);
    awake["thread"]["context_switches_during_capture"] = json!(12);
    assert_eq!(code(&awake), None);

    let mut running = capture("WrPageIn", &[]);
    running["thread"]["state"] = json!("Running");
    assert_eq!(code(&running), None);

    assert_eq!(
        code(&capture(
            "WrUserRequest",
            &[
                ("win32u.dll", Some("NtUserGetMessage+0x14")),
                ("nvwgf2umx.dll", None)
            ]
        )),
        None,
        "waiting for the next message is what an idle UI thread does"
    );
    assert_eq!(code(&json!({})), None);
}

#[test]
fn many_small_file_operations_are_recognised() {
    let mut cap = capture(
        "Executive",
        &[
            ("ntdll.dll", Some("NtCreateFile+0x14")),
            ("avhook64.dll", None),
        ],
    );
    let (code, text) = evidence(&cap, PID).unwrap();
    assert_eq!(code, "sync_file_io");
    assert!(text.contains("NtCreateFile via avhook64.dll"), "{text}");

    cap["thread"]["context_switches_during_capture"] = json!(69);
    let (code, text) = evidence(&cap, PID).unwrap();
    assert_eq!(code, "sync_file_io");
    assert!(text.contains("one file operation after another"), "{text}");
}

#[test]
fn evidence_follows_the_wait_chain_to_its_owner() {
    let chain = |owner_pid: u32, owner: &str| {
        let node = |kind: &str, pid: u32, process: &str| {
            json!({"type": kind, "status": "Blocked", "pid": pid, "tid": 1, "wait_ms": 900,
                   "name": "", "process": process})
        };
        let mut cap = capture("WrLpcReply", &[]);
        cap["wait_chain"] = json!([
            node("Thread", PID, "app.exe"),
            node("ALPC", 0, ""),
            node("Thread", owner_pid, owner),
        ]);
        cap
    };
    let (code, text) = evidence(&chain(77, "server.exe"), PID).unwrap();
    assert_eq!(code, "waiting_on_process");
    assert!(text.contains("server.exe (PID 77)"), "{text}");
    let (code, _) = evidence(&chain(PID, "app.exe"), PID).unwrap();
    assert_eq!(code, "waiting_on_own_thread");
}

#[test]
fn a_device_error_at_the_same_time_is_the_cause() {
    let error = |class: DeviceClass, ts: f64| DeviceError {
        ts,
        class,
        key: "device".to_string(),
        device: "Disk 1".to_string(),
        what: "reading or writing failed",
        severity: "warning",
        record: "disk 51".to_string(),
    };
    let cause = |e: DeviceError| {
        let mut mon = ReplayMonitor::new(MonitorConfig::default());
        let mut rule = UiFreeze::new();
        rule.on_sample(&mut mon, &sample(100.5, &[]), 100.5);
        rule.on_device_errors(&[e]);
        rule.on_freezes(&mut mon, &[app(100.0, 3.0)], &[], 104.0);
        mon.events.events.remove(0)
    };
    let ev = cause(error(DeviceClass::Disk, 101.0));
    assert_eq!(ev.details["cause"], json!("disk_error"));
    assert!(ev.title.contains("Disk 1: reading"), "{}", ev.title);
    let ev = cause(error(DeviceClass::Graphics, 101.0));
    assert_eq!(ev.details["cause"], json!("gpu_driver_reset"));
    let ev = cause(error(DeviceClass::Disk, 40.0));
    assert_ne!(ev.details["cause"], json!("disk_error"), "a minute before");
    let ev = cause(error(DeviceClass::Network, 101.0));
    assert!(
        !ev.title.contains("reading"),
        "a window does not wait for the network adapter"
    );
}

// ── Incidents ────────────────────────────────────────────────────────────

#[test]
fn windows_frozen_together_are_one_event() {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = UiFreeze::new();
    rule.on_sample(&mut mon, &sample(101.0, &[]), 101.0);

    let lock = json!({"win32k_lock": true, "headline": "queued for the lock"});
    let window = app(100.5, 2.0);
    let taskbar = with_capture(freeze("taskbar", "explorer.exe", 0x20, 100.0, 3.0), lock);
    let dwm = freeze("compositor", "dwm.exe", 0, 101.0, 1.5);
    rule.on_freezes(&mut mon, &[], std::slice::from_ref(&window), 101.5);
    rule.on_freezes(&mut mon, &[window], &[taskbar.clone(), dwm.clone()], 102.5);
    rule.on_freezes(&mut mon, &[taskbar, dwm], &[], 106.0);
    rule.on_freezes(&mut mon, &[], &[], 109.0);

    assert_eq!(mon.events.events.len(), 1, "one stall, one event");
    assert_eq!(mon.events.notified.len(), 1, "one stall, one notification");
    let ev = &mon.events.events[0];
    assert!(!ev.is_open);
    assert_eq!((ev.ts_start, ev.ts_end), (100.0, 103.0));
    assert_eq!(ev.details["cause"], json!("win32k_lock"), "{}", ev.title);
    assert_eq!(
        ev.details["source"],
        json!("taskbar"),
        "best-founded cause first"
    );
    assert!(ev.title.contains("app.exe"), "{}", ev.title);
    let affected: Vec<&str> = ev.details["affected"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["process"].as_str())
        .collect();
    assert_eq!(affected, ["app.exe", "dwm.exe"]);
}

#[test]
fn separate_freezes_stay_separate_events() {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = UiFreeze::new();
    for start in [100.0, 110.0] {
        rule.on_freezes(&mut mon, &[app(start, 2.0)], &[], start + 5.0);
    }
    rule.on_freezes(&mut mon, &[], &[], 130.0);
    assert_eq!(mon.events.events.len(), 2);
    assert!(mon.events.events.iter().all(|e| !e.is_open));
    assert_eq!(
        mon.events.events[0].ts_end, 102.0,
        "ends when the window came back"
    );
}

/// The probe can report the end of one freeze and the start of the next at the same time.
#[test]
fn a_freeze_that_follows_another_is_reported_once() {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = UiFreeze::new();
    let (first, second) = (app(100.0, 4.0), app(110.0, 3.0));
    rule.on_freezes(&mut mon, &[], std::slice::from_ref(&first), 103.0);
    rule.on_freezes(&mut mon, &[first], &[app(110.0, 1.0)], 111.0);
    rule.on_freezes(&mut mon, &[second], &[], 113.5);
    rule.on_freezes(&mut mon, &[], &[], 130.0);

    let times: Vec<(f64, f64)> = mon
        .events
        .events
        .iter()
        .map(|e| (e.ts_start, e.ts_end))
        .collect();
    assert_eq!(times, [(100.0, 104.0), (110.0, 113.0)]);
    assert!(mon.events.events.iter().all(|e| !e.is_open));
}

#[test]
fn an_incident_stays_open_while_a_window_is_frozen() {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = UiFreeze::new();
    for secs in [2.0, 6.0, 30.0] {
        rule.on_freezes(&mut mon, &[], &[app(100.0, secs)], 100.0 + secs);
    }
    assert_eq!(mon.events.events.len(), 1);
    assert!(mon.events.events[0].is_open);
    rule.close_open(&mut mon, 131.0);
    assert!(!mon.events.events[0].is_open);
    assert_eq!(mon.events.events[0].ts_end, 131.0);
}

#[test]
fn severity_depends_on_duration_not_on_the_window() {
    let severity = |f: Freeze| classify(f, &[]).severity;
    let taskbar = |secs: f64| freeze("taskbar", "explorer.exe", 0x20, 100.0, secs);
    assert_eq!(severity(taskbar(1.5)), "warning");
    assert_eq!(severity(taskbar(30.0)), "critical");
    assert_eq!(severity(app(100.0, 1.5)), "warning");
    assert_eq!(severity(app(100.0, 30.0)), "critical");
}
