//! Network port exhaustion: counting the ports, the rule, and its explanation.

use resmon::config::MonitorConfig;
use resmon::crashlog::{LogEvent, LogWatch};
use resmon::diagnostics::{audit_system_health, build_event_context, offline_explain_event};
use resmon::ports::{Endpoint, PortExhaustion, PortUsage, DYNAMIC_PORTS, DYNAMIC_START};
use resmon::replay::ReplayMonitor;
use resmon::sampler::unix_now;
use resmon::storage::Storage;
use serde_json::json;
use std::time::Duration;

const LISTEN: u32 = 2;
const ESTABLISHED: u32 = 5;
const TIME_WAIT: u32 = 11;

fn socket(tcp: bool, state: u32, local_port: u16, remote: &str, pid: u32) -> Endpoint {
    Endpoint {
        tcp,
        state,
        local_port,
        remote: remote.parse().ok(),
        pid,
    }
}

/// `n` connections of process `pid`, on the first dynamic ports.
fn connections(n: usize, pid: u32) -> PortUsage {
    let sockets: Vec<Endpoint> = (0..n)
        .map(|i| {
            let port = DYNAMIC_START + i as u16;
            socket(true, ESTABLISHED, port, "192.0.2.1:443", pid)
        })
        .collect();
    PortUsage::of(&sockets)
}

fn percent(p: f64) -> usize {
    (DYNAMIC_PORTS as f64 * p / 100.0) as usize
}

fn refusal(event_id: u32) -> LogEvent {
    LogEvent {
        provider: "Tcpip".to_string(),
        event_id,
        ..LogEvent::default()
    }
}

#[test]
fn every_port_counts_once() {
    let usage = PortUsage::of(&[
        socket(true, LISTEN, 5432, "", 40),
        // The same connection, seen as a bound and as a connected socket.
        socket(true, 100, 50000, "", 7),
        socket(true, ESTABLISHED, 50000, "192.0.2.1:443", 7),
        socket(true, ESTABLISHED, 50001, "192.0.2.1:443", 7),
        socket(false, 0, 50001, "", 8),
        // Closed connections belong to nobody any more.
        socket(true, TIME_WAIT, 50002, "127.0.0.1:5432", 0),
        socket(true, TIME_WAIT, 50003, "127.0.0.1:5432", 0),
        socket(true, TIME_WAIT, 50004, "192.0.2.9:80", 0),
        // Unless the port is already in use again.
        socket(true, TIME_WAIT, 50001, "192.0.2.9:80", 0),
        socket(true, ESTABLISHED, 5432, "127.0.0.1:50009", 40),
    ]);
    assert_eq!((usage.tcp, usage.udp, usage.time_wait), (5, 1, 3));
    assert_eq!(usage.by_pid, [(7, 2), (8, 1)]);
    assert_eq!(usage.by_remote[0].remote, "127.0.0.1:5432".parse().unwrap());
    assert_eq!(usage.by_remote[0].ports, 2);
    assert_eq!(usage.by_remote[0].server_pid, Some(40), "the local server");
    assert_eq!(usage.by_remote[1].server_pid, None);
}

#[test]
fn a_filling_range_is_reported_until_it_empties() {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = PortExhaustion::default();
    let mut feed = |pct: f64, ts: f64, mon: &mut ReplayMonitor| {
        rule.on_usage(mon, &connections(percent(pct), 77), &[], ts);
    };
    feed(50.0, 100.0, &mut mon);
    feed(75.0, 105.0, &mut mon);
    feed(40.0, 110.0, &mut mon);
    assert!(mon.events.events.is_empty(), "a short peak is no event");

    for (pct, ts) in [(75.0, 200.0), (80.0, 205.0), (85.0, 210.0)] {
        feed(pct, ts, &mut mon);
    }
    assert_eq!(mon.events.events.len(), 1);
    assert_eq!(mon.events.events[0].severity, "warning");
    feed(97.0, 215.0, &mut mon);
    assert_eq!(mon.events.events[0].severity, "critical");
    feed(65.0, 220.0, &mut mon);
    assert!(mon.events.events[0].is_open, "just below the limit");
    feed(20.0, 225.0, &mut mon);

    let ev = &mon.events.events[0];
    assert!(!ev.is_open);
    assert_eq!((ev.ts_start, ev.ts_end), (200.0, 225.0));
    assert_eq!(ev.details["tcp_ports"], json!(percent(97.0)), "the peak");
    assert_eq!(ev.details["top_processes"][0]["pid"], json!(77));
    assert!(ev.title.contains("most by PID 77"), "{}", ev.title);
}

#[test]
fn a_refused_port_is_reported_at_once() {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = PortExhaustion::default();
    let calm = connections(300, 77);
    rule.on_usage(&mut mon, &calm, &[refusal(4231)], 100.0);
    assert_eq!(mon.events.events.len(), 1);
    let ev = &mon.events.events[0];
    assert_eq!(ev.severity, "warning", "nearly all ports are free");
    assert!(ev.title.contains("a TCP port once"), "{}", ev.title);
    assert!(
        !ev.title.contains("PID 77"),
        "whoever holds a few ports now is not to blame: {}",
        ev.title
    );

    rule.on_usage(&mut mon, &calm, &[], 105.0);
    rule.on_usage(&mut mon, &calm, &[refusal(4266)], 130.0);
    assert!(mon.events.events[0].is_open);
    rule.on_usage(&mut mon, &calm, &[], 200.0);
    assert_eq!(mon.events.events.len(), 1);
    let ev = &mon.events.events[0];
    assert!(!ev.is_open);
    assert_eq!(ev.details["refused_tcp"], json!(1));
    assert_eq!(ev.details["refused_udp"], json!(1));

    // Again a few minutes later: the same episode, with everything counted.
    rule.on_usage(&mut mon, &calm, &[refusal(4231)], 500.0);
    assert_eq!(mon.events.events.len(), 1);
    assert_eq!(mon.events.events[0].details["refused_tcp"], json!(2));
}

#[test]
fn a_refused_port_is_critical_if_the_range_is_full() {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = PortExhaustion::default();
    let full = connections(percent(99.0), 77);
    rule.on_usage(&mut mon, &full, &[refusal(4231)], 100.0);
    let ev = &mon.events.events[0];
    assert_eq!(ev.severity, "critical");
    assert!(ev.title.contains("no free TCP port"), "{}", ev.title);
    assert!(ev.title.contains("most by PID 77"), "{}", ev.title);
}

/// A program that holds nine ports must not be restarted because another one got none.
#[test]
fn a_single_refusal_blames_nobody() {
    let dir = std::env::temp_dir().join(format!("resmon_refusal_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = MonitorConfig {
        data_dir: dir.clone(),
        ..MonitorConfig::default()
    };
    let mut mon = ReplayMonitor::new(cfg.clone());
    let now = unix_now();
    PortExhaustion::default().on_usage(
        &mut mon,
        &connections(120, 77),
        &[refusal(4231)],
        now - 60.0,
    );
    let ev = &mon.events.events[0];
    let mut storage = Storage::new(&cfg.db_path()).unwrap();
    storage.insert_event(
        ev.ts_start,
        ev.ts_end,
        &ev.kind,
        &ev.severity,
        &ev.title,
        &ev.details,
    );
    let ctx = build_event_context(&storage, &cfg, None, Some("port_exhaustion")).unwrap();
    let text = offline_explain_event(&ctx, None);
    assert!(!text.contains("Restart"), "{text}");
    assert!(!text.contains("PID 77"), "{text}");
    assert!(text.contains("does not record which program"), "{text}");

    // Up to version 4.3, a single refusal was critical and named the program with most ports.
    storage.insert_event(
        now - 30.0,
        now - 30.0,
        "port_exhaustion",
        "critical",
        "No free TCP port left, most in use by example.exe (20)",
        &ev.details,
    );
    let audit = audit_system_health(&storage, &cfg, 1.0);
    assert_eq!(audit["status"], json!("WARNING"), "{audit}");
    let summary = audit["findings"][0]["summary"].as_str().unwrap();
    assert!(summary.contains("2 time(s)"), "{summary}");
    assert!(!summary.contains("example.exe"), "{summary}");
    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_explanation_names_who_holds_the_ports() {
    let dir = std::env::temp_dir().join(format!("resmon_ports_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = MonitorConfig {
        data_dir: dir.clone(),
        ..MonitorConfig::default()
    };
    let mut sockets = vec![socket(true, LISTEN, 5432, "", 40)];
    sockets.extend((0..12_000).map(|i| {
        let port = DYNAMIC_START + i as u16;
        socket(true, TIME_WAIT, port, "127.0.0.1:5432", 0)
    }));
    let mut mon = ReplayMonitor::new(cfg.clone());
    let mut rule = PortExhaustion::default();
    let usage = PortUsage::of(&sockets);
    let now = unix_now();
    rule.on_usage(&mut mon, &usage, &[], now - 60.0);
    rule.on_usage(&mut mon, &usage, &[], now - 45.0);
    let ev = &mon.events.events[0];
    assert!(ev.title.contains("127.0.0.1:5432 (PID 40)"), "{}", ev.title);

    let mut storage = Storage::new(&cfg.db_path()).unwrap();
    storage.insert_event(
        ev.ts_start,
        ev.ts_end,
        &ev.kind,
        &ev.severity,
        &ev.title,
        &ev.details,
    );
    let ctx = build_event_context(&storage, &cfg, None, Some("port_exhaustion")).unwrap();
    let text = offline_explain_event(&ctx, None);
    assert!(
        text.contains("12000 ports belonged to closed connections"),
        "{text}"
    );
    assert!(text.contains("reuse connections"), "{text}");
    let audit = audit_system_health(&storage, &cfg, 1.0);
    assert!(
        audit["findings"].to_string().contains("port_exhaustion"),
        "{audit}"
    );
    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_log_watch_delivers_new_records_only() {
    // Every start of PowerShell is written to its own log.
    let mut watch = LogWatch::new("Windows PowerShell", "*").unwrap();
    assert!(watch.poll().is_empty(), "old records are not reported");
    for _ in 0..2 {
        std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "1 | Out-Null"])
            .status()
            .unwrap();
        let mut new = Vec::new();
        for _ in 0..100 {
            new.extend(watch.poll());
            if !new.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(new.iter().any(|e| e.provider == "PowerShell"), "{new:?}");
        while !watch.poll().is_empty() {}
    }
}
