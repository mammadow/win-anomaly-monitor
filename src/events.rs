//! Event lifecycle (`Event`, `EventSink`, `EventManager`), JSONL logging,
//! and non-blocking Windows 11 toast notifications (`Notifier`).

use crate::config::MonitorConfig;
use crate::logfile;
use crate::sampler::mono_now;
use crate::storage::{EventRecord, Storage};
use chrono::{Local, TimeZone};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

pub fn severity_rank(sev: &str) -> i32 {
    match sev {
        "critical" => 2,
        "warning" => 1,
        _ => 0,
    }
}

pub fn fmt_duration(sec: f64) -> String {
    let sec = sec.max(0.0);
    if sec < 60.0 {
        format!("{:.0}s", sec)
    } else if sec < 3600.0 {
        format!("{:.1} min", sec / 60.0)
    } else {
        format!("{:.1} h", sec / 3600.0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: i64,
    pub kind: String,
    pub severity: String,
    pub title: String,
    pub ts_start: f64,
    pub ts_end: f64,
    pub details: Value,
    pub is_open: bool,
}

impl Event {
    pub fn duration(&self) -> f64 {
        (self.ts_end - self.ts_start).max(0.0)
    }

    pub fn to_dict(&self) -> Value {
        let iso = Local
            .timestamp_opt(self.ts_start as i64, 0)
            .single()
            .map(|dt| dt.format("%Y-%m-%dT%H:%M:%S").to_string())
            .unwrap_or_default();
        json!({
            "id": self.id,
            "time": iso,
            "ts": (self.ts_start * 100.0).round() / 100.0,
            "ts_end": (self.ts_end * 100.0).round() / 100.0,
            "duration_sec": (self.duration() * 10.0).round() / 10.0,
            "open": self.is_open,
            "kind": self.kind,
            "severity": self.severity,
            "title": self.title,
            "details": self.details,
        })
    }
}

pub fn merge_details(target: &mut Value, extra: Value) {
    if let (Value::Object(ref mut t_map), Value::Object(e_map)) = (target, extra) {
        for (k, v) in e_map {
            t_map.insert(k, v);
        }
    }
}

/// Trait abstracting event recording so both live `EventManager` and offline `replay`
/// share identical episode logic.
pub trait EventSink {
    fn open(
        &mut self,
        kind: &str,
        severity: &str,
        title: &str,
        ts: f64,
        details: Value,
        notify: bool,
    ) -> Event;

    fn update(
        &mut self,
        ev: &mut Event,
        ts: f64,
        title: Option<&str>,
        severity: Option<&str>,
        details: Option<Value>,
        notify_on_escalate: bool,
    );

    fn reopen(&mut self, ev: &mut Event, ts: f64);

    fn close(
        &mut self,
        ev: &mut Event,
        ts: f64,
        title: Option<&str>,
        severity: Option<&str>,
        details: Option<Value>,
    );

    fn point(&mut self, kind: &str, severity: &str, title: &str, ts: f64, details: Value) -> Event;

    /// Show a notification for an event that was opened silently (subject to the usual
    /// severity threshold, cooldown and pause).
    fn notify(&mut self, ev: &Event);
}

/// Rate-limited Windows balloon/toast notifier via native Win32 `Shell_NotifyIconW` (`NIF_INFO`).
pub struct Notifier {
    pub enabled: bool,
    pub min_rank: i32,
    pub cooldown_sec: f64,
    pub paused_until: f64,
    /// Per event kind: time and severity rank of the last notification.
    last_sent: HashMap<String, (f64, i32)>,
}

impl Notifier {
    pub fn new(enabled: bool, min_severity: &str, cooldown_sec: f64) -> Self {
        Self {
            enabled,
            min_rank: severity_rank(min_severity),
            cooldown_sec,
            paused_until: 0.0,
            last_sent: HashMap::new(),
        }
    }

    /// Whether the cooldown allows another notification of this kind; if so, starts it anew.
    /// Something worse than what was last shown always gets through.
    fn is_due(&mut self, kind: &str, rank: i32, now: f64) -> bool {
        let cooling = self
            .last_sent
            .get(kind)
            .is_some_and(|&(last, shown)| now - last < self.cooldown_sec && rank <= shown);
        if !cooling {
            self.last_sent.insert(kind.to_string(), (now, rank));
        }
        !cooling
    }

    pub fn send(&mut self, ev: &Event) {
        if !self.enabled || severity_rank(&ev.severity) < self.min_rank {
            return;
        }
        let now = mono_now();
        if now < self.paused_until {
            return;
        }
        if !self.is_due(&ev.kind, severity_rank(&ev.severity), now) {
            return;
        }
        let title = format!(
            "Resource Monitor: {} ({})",
            ev.kind.replace('_', " "),
            ev.severity
        );
        crate::tray::show_balloon_notification(&title, &ev.title, &ev.severity);
    }
}

pub struct EventManager {
    pub jsonl_path: PathBuf,
    pub notifier: Notifier,
    pub open_events: HashMap<i64, Event>,
    /// When each open event was last written to SQLite (`mono_now`).
    last_saved: HashMap<i64, f64>,
    next_unsaved_id: i64,
}

impl EventManager {
    /// Open events change every second (duration, title); write them through at most this
    /// often. Opening, escalating, reopening and closing always write at once.
    pub const SAVE_EVERY_SEC: f64 = 5.0;
    /// `events.jsonl` is renamed to `events.jsonl.1` (replacing the previous one) past this
    /// size. The database keeps every event.
    pub const MAX_JSONL_BYTES: u64 = 10 * 1024 * 1024;

    pub fn new(cfg: &MonitorConfig) -> Self {
        Self {
            jsonl_path: cfg.events_jsonl_path(),
            notifier: Notifier::new(
                cfg.toast_notifications,
                &cfg.toast_min_severity,
                cfg.notification_cooldown_sec,
            ),
            open_events: HashMap::new(),
            last_saved: HashMap::new(),
            next_unsaved_id: -1,
        }
    }

    /// Write `ev` to SQLite. An event whose insert failed (database locked or disk full) has a
    /// negative id until a later save succeeds.
    fn save(&mut self, storage: &mut Storage, ev: &mut Event) {
        if ev.id <= 0 {
            let id = storage.insert_event(
                ev.ts_start,
                ev.ts_end,
                &ev.kind,
                &ev.severity,
                &ev.title,
                &ev.details,
            );
            if id > 0 {
                self.open_events.remove(&ev.id);
                self.last_saved.remove(&ev.id);
                ev.id = id;
            }
        }
        if ev.id > 0 {
            storage.update_event(ev);
        }
        if ev.is_open {
            self.last_saved.insert(ev.id, mono_now());
        } else {
            self.last_saved.remove(&ev.id);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_with_storage(
        &mut self,
        storage: &mut Storage,
        kind: &str,
        severity: &str,
        title: &str,
        ts: f64,
        details: Value,
        notify: bool,
    ) -> Event {
        let mut id = storage.insert_event(ts, ts, kind, severity, title, &details);
        if id <= 0 {
            id = self.next_unsaved_id;
            self.next_unsaved_id -= 1;
        }
        let ev = Event {
            id,
            kind: kind.to_string(),
            severity: severity.to_string(),
            title: title.to_string(),
            ts_start: ts,
            ts_end: ts,
            details,
            is_open: true,
        };
        self.open_events.insert(id, ev.clone());
        self.last_saved.insert(id, mono_now());
        self.write_jsonl(&ev);
        if notify {
            self.notifier.send(&ev);
        }
        ev
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_with_storage(
        &mut self,
        storage: &mut Storage,
        ev: &mut Event,
        ts: f64,
        title: Option<&str>,
        severity: Option<&str>,
        details: Option<Value>,
        notify_on_escalate: bool,
    ) {
        ev.ts_end = ev.ts_end.max(ts);
        if let Some(t) = title {
            ev.title = t.to_string();
        }
        if let Some(d) = details {
            merge_details(&mut ev.details, d);
        }
        let mut escalated = false;
        if let Some(sev) = severity {
            if severity_rank(sev) > severity_rank(&ev.severity) {
                ev.severity = sev.to_string();
                escalated = true;
            }
        }
        let due = self
            .last_saved
            .get(&ev.id)
            .is_none_or(|&t| mono_now() - t >= Self::SAVE_EVERY_SEC);
        if escalated || !ev.is_open || due {
            self.save(storage, ev);
        }
        if ev.is_open {
            self.open_events.insert(ev.id, ev.clone());
        }
        if escalated && notify_on_escalate {
            self.notifier.send(ev);
        }
    }

    pub fn reopen_with_storage(&mut self, storage: &mut Storage, ev: &mut Event, ts: f64) {
        ev.is_open = true;
        ev.ts_end = ev.ts_end.max(ts);
        let rec = ev
            .details
            .get("recurrences")
            .and_then(|v| v.as_i64())
            .unwrap_or(0)
            + 1;
        merge_details(&mut ev.details, json!({ "recurrences": rec }));
        self.save(storage, ev);
        self.open_events.insert(ev.id, ev.clone());
    }

    pub fn close_with_storage(
        &mut self,
        storage: &mut Storage,
        ev: &mut Event,
        ts: f64,
        title: Option<&str>,
        severity: Option<&str>,
        details: Option<Value>,
    ) {
        ev.is_open = false;
        self.update_with_storage(storage, ev, ts, title, severity, details, false);
        self.open_events.remove(&ev.id);
        self.write_jsonl(ev);
    }

    pub fn point_with_storage(
        &mut self,
        storage: &mut Storage,
        kind: &str,
        severity: &str,
        title: &str,
        ts: f64,
        details: Value,
    ) -> Event {
        let mut ev = self.open_with_storage(storage, kind, severity, title, ts, details, true);
        ev.is_open = false;
        self.open_events.remove(&ev.id);
        self.save(storage, &mut ev);
        ev
    }

    /// Events of the given kinds from the last `days`. Queried per kind, so frequent events of
    /// other kinds cannot push rare ones past the row limit.
    pub fn recent(&self, storage: &Storage, kinds: &[&str], days: f64) -> Vec<EventRecord> {
        let since = crate::sampler::unix_now() - days * 86400.0;
        kinds
            .iter()
            .flat_map(|k| storage.query_events(since, Some(k), 500))
            .collect()
    }

    fn write_jsonl(&self, ev: &Event) {
        if let Some(parent) = self.jsonl_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        logfile::rotate(&self.jsonl_path, Self::MAX_JSONL_BYTES);
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.jsonl_path)
        {
            if let Ok(line) = serde_json::to_string(&ev.to_dict()) {
                let _ = writeln!(f, "{}", line);
            }
        }
    }
}

/// Bundled `(&mut Storage, &mut EventManager)` implementing `EventSink`.
pub struct LiveEventSink<'a> {
    pub storage: &'a mut Storage,
    pub events: &'a mut EventManager,
}

impl<'a> EventSink for LiveEventSink<'a> {
    fn open(
        &mut self,
        kind: &str,
        severity: &str,
        title: &str,
        ts: f64,
        details: Value,
        notify: bool,
    ) -> Event {
        self.events
            .open_with_storage(self.storage, kind, severity, title, ts, details, notify)
    }

    fn update(
        &mut self,
        ev: &mut Event,
        ts: f64,
        title: Option<&str>,
        severity: Option<&str>,
        details: Option<Value>,
        notify_on_escalate: bool,
    ) {
        self.events.update_with_storage(
            self.storage,
            ev,
            ts,
            title,
            severity,
            details,
            notify_on_escalate,
        );
    }

    fn reopen(&mut self, ev: &mut Event, ts: f64) {
        self.events.reopen_with_storage(self.storage, ev, ts);
    }

    fn close(
        &mut self,
        ev: &mut Event,
        ts: f64,
        title: Option<&str>,
        severity: Option<&str>,
        details: Option<Value>,
    ) {
        self.events
            .close_with_storage(self.storage, ev, ts, title, severity, details);
    }

    fn point(&mut self, kind: &str, severity: &str, title: &str, ts: f64, details: Value) -> Event {
        self.events
            .point_with_storage(self.storage, kind, severity, title, ts, details)
    }

    fn notify(&mut self, ev: &Event) {
        self.events.notifier.send(ev);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escalation_ignores_the_notification_cooldown() {
        let mut n = Notifier::new(true, "warning", 600.0);
        let (warning, critical) = (severity_rank("warning"), severity_rank("critical"));
        assert!(n.is_due("memory_pressure", warning, 1000.0));
        assert!(!n.is_due("memory_pressure", warning, 1100.0));
        assert!(n.is_due("memory_pressure", critical, 1200.0));
        assert!(!n.is_due("memory_pressure", critical, 1300.0));
        assert!(!n.is_due("memory_pressure", warning, 1300.0));
        assert!(n.is_due("ui_freeze", warning, 1300.0));
        assert!(n.is_due("memory_pressure", warning, 1900.0));
    }
}
