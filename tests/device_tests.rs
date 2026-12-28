//! Device errors from the System event log: reading the records, the rule, and what is said
//! about them.

use resmon::config::MonitorConfig;
use resmon::crashlog::{parse_event_xml, query_log, LogEvent, LogWatch};
use resmon::devlog::{self, DeviceClass, DeviceError, DeviceErrors};
use resmon::diagnostics::{
    audit_system_health, build_event_context, match_question_events, offline_explain_event,
};
use resmon::replay::ReplayMonitor;
use resmon::sampler::unix_now;
use resmon::storage::Storage;
use serde_json::json;

/// A record with unnamed data items. The disk numbers in these tests are higher than any
/// computer has, because the model of an existing disk becomes part of its name.
fn record(provider: &str, event_id: u32, data: &[&str]) -> LogEvent {
    LogEvent {
        provider: provider.to_string(),
        event_id,
        ts: 1000.0,
        data: data
            .iter()
            .map(|v| (String::new(), v.to_string()))
            .collect(),
        ..LogEvent::default()
    }
}

fn error(device: &str, ts: f64) -> DeviceError {
    DeviceError {
        ts,
        class: DeviceClass::Disk,
        key: device.to_string(),
        device: device.to_string(),
        what: "reading or writing failed",
        severity: "warning",
        record: "disk 51".to_string(),
    }
}

// ── Records ──────────────────────────────────────────────────────────────

#[test]
fn records_are_put_into_words() {
    let adapter = "Intel(R) Wi-Fi 6E AX211 160MHz";
    let gpu = "Error occurred on GPUID: 100";
    use DeviceClass::{Disk, FileSystem, Graphics, Hardware, Network};
    for (provider, id, data, class, device, what) in [
        (
            "disk",
            51,
            &[r"\Device\Harddisk93\DR23"][..],
            Disk,
            "Disk 93",
            "failed",
        ),
        (
            "disk",
            153,
            &[r"\DR3", "0x610f90", "91", r"\Device\00000140"],
            Disk,
            "Disk 91",
            "repeated",
        ),
        (
            "disk",
            157,
            &[r"\Device\Harddisk91\DR1", "91"],
            Disk,
            "Disk 91",
            "disappeared",
        ),
        (
            "stornvme",
            129,
            &[r"\Device\RaidPort2"],
            Disk,
            "Storage controller (stornvme, RaidPort2)",
            "reset",
        ),
        (
            "Ntfs",
            50,
            &["", r"X:\$Mft"],
            FileSystem,
            "Drive X:",
            "lost",
        ),
        (
            "nvlddmkm",
            153,
            &[r"\Device\000000ff", gpu],
            Graphics,
            "NVIDIA graphics",
            "recovered",
        ),
        (
            "Display",
            4101,
            &["igfxn", ""],
            Graphics,
            "Intel graphics",
            "restarted",
        ),
        (
            "Netwtw14",
            5002,
            &[r"\Device\NDMP7", adapter],
            Network,
            adapter,
            "work properly",
        ),
        (
            "Microsoft-Windows-WHEA-Logger",
            19,
            &[],
            Hardware,
            "Processor",
            "corrected",
        ),
    ] {
        let e = devlog::parse(&record(provider, id, data))
            .unwrap_or_else(|| panic!("{provider} {id} was not recognised"));
        assert_eq!((e.class, e.device.as_str()), (class, device));
        assert!(e.what.contains(what), "{provider} {id}: {}", e.what);
        assert_eq!(e.record, format!("{provider} {id}"));
    }
}

#[test]
fn named_items_of_a_record_are_used() {
    let xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>\
        <Provider Name='Microsoft-Windows-Ntfs' Guid='{3ff37a1c-a68d-4d6e-8c9b-f79e8b16c482}'/>\
        <EventID>140</EventID><Level>3</Level>\
        <TimeCreated SystemTime='2026-12-06T10:00:00.5000000Z'/>\
        <EventRecordID>42</EventRecordID></System><EventData>\
        <Data Name='VolumeId'>X:</Data>\
        <Data Name='DeviceName'>\\Device\\HarddiskVolume9</Data>\
        <Data Name='Error'>0xc000000e</Data>\
        <Data Name='VendorId'>NVMe    </Data>\
        <Data Name='ProductId'>Example 4TB     </Data></EventData></Event>";
    let e = devlog::parse(&parse_event_xml(xml).unwrap()).unwrap();
    assert_eq!(e.device, "Drive X: (Example 4TB)");
    assert_eq!((e.class, e.severity), (DeviceClass::FileSystem, "critical"));
    assert_eq!(e.ts, 1_796_551_200.5);

    let mut bus = record("Microsoft-Windows-WHEA-Logger", 17, &[]);
    for (name, value) in [("Bus", "0x3"), ("Device", "0x0"), ("Function", "0x1")] {
        bus.data.push((name.to_string(), value.to_string()));
    }
    let e = devlog::parse(&bus).unwrap();
    assert!(e.device.contains("bus 0x3, device 0x0, function 0x1"));
}

#[test]
fn other_records_are_left_alone() {
    for e in [
        record("disk", 158, &[r"\Device\Harddisk91\DR1"]),
        record("Ntfs", 98, &["X:"]),
        record("Microsoft-Windows-Kernel-Power", 51, &[]),
        record("Display", 4107, &[]),
    ] {
        assert_eq!(devlog::parse(&e), None, "{} {}", e.provider, e.event_id);
    }
}

/// Windows refuses a query that has too many terms.
#[test]
fn windows_accepts_the_query() {
    let since = unix_now() - 7.0 * 86400.0;
    let records = query_log("System", &devlog::query(Some(since))).expect("query");
    for r in &records {
        assert!(r.ts > since, "{} {} is older", r.provider, r.event_id);
        assert!(
            devlog::parse(r).is_some(),
            "{} {} is not understood",
            r.provider,
            r.event_id
        );
    }
    let mut watch = LogWatch::new("System", &devlog::query(None)).expect("watch");
    watch.poll();
}

// ── Rule ─────────────────────────────────────────────────────────────────

#[test]
fn errors_of_one_device_are_one_event() {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = DeviceErrors::default();
    let first = [error("Disk 91", 1000.0), error("Disk 92", 1001.0)];
    rule.on_errors(&mut mon, &first, 1002.0);
    rule.on_errors(&mut mon, &[error("Disk 91", 1500.0)], 1501.0);
    rule.on_errors(&mut mon, &[], 1505.0);
    assert_eq!(mon.events.events.len(), 2);
    let ev = &mon.events.events[0];
    assert!(ev.is_open);
    assert_eq!(ev.kind, "device_error");
    assert_eq!(
        ev.title,
        "Disk 91: reading or writing failed (2 errors in 8.3 min)"
    );
    assert_eq!(ev.details["count"], json!(2));
    assert_eq!(ev.details["class"], json!("disk"));
    assert_eq!(ev.details["errors"][0]["record"], json!("disk 51"));
    assert_eq!(
        mon.events.events[1].title,
        "Disk 92: reading or writing failed"
    );

    rule.on_errors(&mut mon, &[], 1500.0 + DeviceErrors::QUIET_SEC + 1.0);
    let ev = &mon.events.events[0];
    assert!(!ev.is_open);
    assert_eq!(
        (ev.ts_start, ev.ts_end),
        (1000.0, 1500.0),
        "it ends with the last error"
    );
    assert_eq!(mon.events.notified.len(), 2);

    let later = 1500.0 + 2.0 * DeviceErrors::QUIET_SEC;
    rule.on_errors(&mut mon, &[error("Disk 91", later)], later);
    assert_eq!(mon.events.events.len(), 3, "a new episode");
}

/// The first look into the log can find a whole week at once.
#[test]
fn errors_of_earlier_days_are_told_apart() {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = DeviceErrors::default();
    let day = 86400.0;
    let now = 10.0 * day;
    let found = [
        error("Disk 91", 5.0 * day),
        error("Disk 91", 5.0 * day + 60.0),
        error("Disk 91", 7.0 * day),
        error("Disk 91", now - 3600.0),
    ];
    rule.on_errors(&mut mon, &found, now);
    let counts: Vec<_> = mon
        .events
        .events
        .iter()
        .map(|e| e.details["count"].as_u64().unwrap())
        .collect();
    assert_eq!(counts, [2, 1, 1]);
    assert!(mon.events.events.iter().all(|e| !e.is_open));
    assert_eq!(
        mon.events.notified,
        [3],
        "only the one of today is news to the user"
    );
}

#[test]
fn many_errors_are_critical() {
    let mut mon = ReplayMonitor::new(MonitorConfig::default());
    let mut rule = DeviceErrors::default();
    let errors: Vec<_> = (0..25)
        .map(|i| error("Disk 91", 1000.0 + f64::from(i)))
        .collect();
    rule.on_errors(&mut mon, &errors[..3], 1003.0);
    assert_eq!(mon.events.events[0].severity, "warning");
    rule.on_errors(&mut mon, &errors[3..], 1025.0);
    assert_eq!(mon.events.events[0].severity, "critical");
    rule.close_open(&mut mon, 1026.0);
    assert!(!mon.events.events[0].is_open);
}

// ── Explanations ─────────────────────────────────────────────────────────

#[test]
fn explanations_say_what_to_do() {
    let dir = std::env::temp_dir().join(format!("resmon_devices_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = MonitorConfig {
        data_dir: dir.clone(),
        ..MonitorConfig::default()
    };
    let mut storage = Storage::new(&cfg.db_path()).unwrap();
    let now = unix_now();
    for (class, advice) in [
        ("disk", "Back up"),
        ("file_system", "chkdsk"),
        ("graphics", "graphics driver"),
        ("network", "driver from the maker"),
        ("hardware", "BIOS"),
    ] {
        let details = json!({
            "device": format!("Example {class}"),
            "class": class,
            "count": 3,
            "errors": [{"record": "disk 51", "count": 3, "what": "reading or writing failed"}],
        });
        let title = format!("Example {class}: reading or writing failed");
        let id = storage.insert_event(
            now - 60.0,
            now - 50.0,
            "device_error",
            "warning",
            &title,
            &details,
        );
        let ctx = build_event_context(&storage, &cfg, Some(id), None).unwrap();
        let text = offline_explain_event(&ctx, None);
        assert!(text.contains(advice), "{class}: {text}");
        assert!(text.contains("3 × disk 51"), "{class}: {text}");
    }

    let audit = audit_system_health(&storage, &cfg, 1.0);
    assert_eq!(audit["status"], json!("WARNING"));
    let findings = audit["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 5, "one for each device: {findings:?}");
    assert!(findings.iter().all(|f| f["category"] == "device_error"));

    let events = storage.query_events(0.0, None, 10);
    for question in ["is my disk failing?", "what is wrong with my Wi-Fi?"] {
        let found = match_question_events(&events, question);
        assert!(found.iter().any(|e| e.kind == "device_error"), "{question}");
    }
    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}
