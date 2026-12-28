//! Errors of disks, graphics and other devices, and the `device_error` rule.
//!
//! When a disk fails to read, or the graphics driver has to restart a hung GPU, Windows writes
//! that to the System event log and tells nobody. These records often explain freezes, crashes
//! and lost data, and failing disks announce themselves here first.

use crate::crashlog::LogEvent;
use crate::disk;
use crate::events::{fmt_duration, severity_rank, Event};
use crate::rules::MonitorContext;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// `meta` key: time (unix s) up to which the log was read.
pub const META_READ_UNTIL: &str = "device_errors_read_until";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceClass {
    Graphics,
    Disk,
    FileSystem,
    Network,
    Hardware,
}

impl DeviceClass {
    pub fn code(self) -> &'static str {
        match self {
            Self::Graphics => "graphics",
            Self::Disk => "disk",
            Self::FileSystem => "file_system",
            Self::Network => "network",
            Self::Hardware => "hardware",
        }
    }
}

/// One error record, in words.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceError {
    pub ts: f64,
    pub class: DeviceClass,
    /// Tells devices apart.
    pub key: String,
    /// Name of the device for the user.
    pub device: String,
    pub what: &'static str,
    pub severity: &'static str,
    /// Provider and number of the record, to look it up with.
    pub record: String,
}

// ── Which records ─────────────────────────────────────────────────────────

const DISK: &[&str] = &["disk"];
const STORAGE_PORTS: &[&str] = &[
    "storahci",
    "stornvme",
    "iaStorVD",
    "iaStorAC",
    "iaStorAVC",
    "iaStorA",
    "UASPStor",
    "secnvme",
    "rcraid",
];
const NTFS: &[&str] = &["Ntfs", "Microsoft-Windows-Ntfs"];
const NVIDIA: &[&str] = &["nvlddmkm"];
const DISPLAY: &[&str] = &["Display"];
const WHEA: &[&str] = &["Microsoft-Windows-WHEA-Logger"];
const NDIS: &[&str] = &["Microsoft-Windows-NDIS"];
const INTEL_WIFI: &[&str] = &[
    "Netwtw04", "Netwtw06", "Netwtw08", "Netwtw10", "Netwtw12", "Netwtw14", "Netwtw16",
];

const WATCHED: &[(&[&str], &[u32])] = &[
    (DISK, &[7, 11, 15, 51, 52, 153, 154, 157]),
    (STORAGE_PORTS, &[11, 129]),
    (NTFS, &[50, 55, 140]),
    (NVIDIA, &[13, 14, 153]),
    (DISPLAY, &[4101]),
    (WHEA, &[1, 17, 18, 19, 20, 46, 47]),
    (NDIS, &[10317, 10400]),
    (INTEL_WIFI, &[5002, 5005, 5007, 5010]),
];

/// Structured query for all of them. A single XPath expression may only have about 20 terms.
/// With `since` (unix s), only records written after it.
pub fn query(since: Option<f64>) -> String {
    let any = |attr: &str, values: Vec<String>| {
        let terms: Vec<String> = values.iter().map(|v| format!("{}={}", attr, v)).collect();
        terms.join(" or ")
    };
    let after = since
        .and_then(|t| chrono::DateTime::from_timestamp_micros((t * 1e6) as i64))
        .map(|t| {
            format!(
                " and TimeCreated[@SystemTime&gt;'{}']",
                t.format("%Y-%m-%dT%H:%M:%S%.6fZ")
            )
        })
        .unwrap_or_default();
    let selects: String = WATCHED
        .iter()
        .map(|(providers, ids)| {
            format!(
                "<Select Path=\"System\">*[System[Provider[{}] and ({}) \
                 and Level&gt;=1 and Level&lt;=3{}]]</Select>",
                any(
                    "@Name",
                    providers.iter().map(|p| format!("'{}'", p)).collect()
                ),
                any("EventID", ids.iter().map(u32::to_string).collect()),
                after
            )
        })
        .collect();
    format!(
        "<QueryList><Query Id=\"0\" Path=\"System\">{}</Query></QueryList>",
        selects
    )
}

// ── What they mean ────────────────────────────────────────────────────────

/// Translate a record. `None` for anything that is not an error of a device.
pub fn parse(e: &LogEvent) -> Option<DeviceError> {
    let from = |providers: &[&str]| {
        providers
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&e.provider))
    };
    let item = |i: usize| e.data.get(i).map(|(_, v)| v.trim()).unwrap_or("");
    let (class, key, device, what, severity) = if from(DISK) {
        let (what, severity) = match e.event_id {
            7 => ("a block could not be read or written", "critical"),
            11 => ("the disk controller reported an error", "warning"),
            15 => ("the disk was not ready", "warning"),
            51 => ("reading or writing failed", "warning"),
            52 => ("the disk predicts that it will fail soon", "critical"),
            153 => ("a request got no answer and had to be repeated", "warning"),
            154 => ("a request failed because of a hardware error", "critical"),
            // Normal for a USB disk that was unplugged without ejecting it.
            157 => ("the disk disappeared without being ejected", "info"),
            _ => return None,
        };
        // Usually `\Device\Harddisk3\DR23`; 153 has the number as an item of its own.
        let number: Option<u32> = e
            .data
            .iter()
            .find_map(|(_, v)| digits_after(v, "Harddisk"))
            .or_else(|| (e.event_id == 153).then(|| item(2).parse().ok())?);
        let device = match number {
            Some(n) => match disk::label(n) {
                Some(label) => format!("Disk {} ({})", n, label),
                None => format!("Disk {}", n),
            },
            None => "A disk".to_string(),
        };
        let key = format!("disk {}", number.map_or(-1, i64::from));
        (DeviceClass::Disk, key, device, what, severity)
    } else if from(STORAGE_PORTS) {
        let what = match e.event_id {
            11 => "the storage controller reported an error",
            129 => "the drive did not answer and was reset",
            _ => return None,
        };
        let port = item(0).rsplit('\\').next().unwrap_or("");
        let device = format!("Storage controller ({}, {})", e.provider, port);
        (DeviceClass::Disk, device.clone(), device, what, "warning")
    } else if from(NTFS) {
        let what = match e.event_id {
            50 => "data could not be written and was lost",
            55 => "the file system is damaged",
            140 => "changes could not be written to the disk",
            _ => return None,
        };
        let volume = ["VolumeId", "DriveName"]
            .iter()
            .find_map(|n| e.get(n))
            .or_else(|| e.data.iter().find_map(|(_, v)| drive_letter(v)))
            .unwrap_or("?");
        let model = e.get("ProductId").map(str::trim).unwrap_or("");
        let device = if model.is_empty() {
            format!("Drive {}", volume)
        } else {
            format!("Drive {} ({})", volume, model)
        };
        let key = format!("volume {}", volume);
        (DeviceClass::FileSystem, key, device, what, "critical")
    } else if from(NVIDIA) {
        let what = match e.event_id {
            13 | 14 => "the GPU reported an error",
            153 => "the GPU stopped responding or had an error, and its driver recovered it",
            _ => return None,
        };
        let device = "NVIDIA graphics".to_string();
        (
            DeviceClass::Graphics,
            device.clone(),
            device,
            what,
            "warning",
        )
    } else if from(DISPLAY) {
        if e.event_id != 4101 {
            return None;
        }
        let driver = item(0).to_ascii_lowercase();
        let device = if driver.starts_with("nv") {
            "NVIDIA graphics".to_string()
        } else if driver.starts_with("ig") {
            "Intel graphics".to_string()
        } else if driver.starts_with("am") || driver.starts_with("ati") {
            "AMD graphics".to_string()
        } else {
            format!("Graphics driver {}", driver).trim_end().to_string()
        };
        let what = "the graphics driver stopped responding and was restarted";
        (
            DeviceClass::Graphics,
            device.clone(),
            device,
            what,
            "warning",
        )
    } else if from(WHEA) {
        let (what, severity) = match e.event_id {
            17 | 19 | 47 => ("a hardware error was corrected", "warning"),
            1 | 18 | 20 | 46 => ("a fatal hardware error occurred", "critical"),
            _ => return None,
        };
        let device = match e.event_id {
            17 => match (e.get("Bus"), e.get("Device"), e.get("Function")) {
                (Some(b), Some(d), Some(f)) => {
                    format!(
                        "PCI Express device at bus {}, device {}, function {}",
                        b, d, f
                    )
                }
                _ => "PCI Express device".to_string(),
            },
            18 | 19 => "Processor".to_string(),
            46 | 47 => "Memory".to_string(),
            _ => "Hardware".to_string(),
        };
        (
            DeviceClass::Hardware,
            device.clone(),
            device,
            what,
            severity,
        )
    } else if from(NDIS) || from(INTEL_WIFI) {
        let what = match e.event_id {
            5002 => "the network adapter does not work properly",
            10317 => "the network adapter could not be switched on",
            10400 => "the network adapter was reset",
            _ => "the network driver had an internal error",
        };
        let name = e
            .get("AdapterName")
            .or_else(|| {
                e.data
                    .iter()
                    .map(|(_, v)| v.trim())
                    .find(|v| !v.is_empty() && !v.starts_with('\\'))
            })
            .unwrap_or("Network adapter");
        let key = format!("network {}", name);
        (DeviceClass::Network, key, name.to_string(), what, "warning")
    } else {
        return None;
    };
    Some(DeviceError {
        ts: e.ts,
        class,
        key,
        device,
        what,
        severity,
        record: format!("{} {}", e.provider, e.event_id),
    })
}

fn digits_after(text: &str, marker: &str) -> Option<u32> {
    let (_, rest) = text.split_once(marker)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// `D:` for `D:\$Mft`.
fn drive_letter(text: &str) -> Option<&str> {
    let b = text.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':').then(|| &text[..2])
}

// ── Rule ──────────────────────────────────────────────────────────────────

struct Episode {
    /// `None` until it was reported.
    ev: Option<Event>,
    class: DeviceClass,
    device: String,
    count: usize,
    first: f64,
    last: f64,
    severity: &'static str,
    /// What happened and how often, by record.
    kinds: BTreeMap<String, (usize, &'static str)>,
    changed: bool,
}

/// One event per device for as long as it keeps having errors.
#[derive(Default)]
pub struct DeviceErrors {
    episodes: BTreeMap<String, Episode>,
}

impl DeviceErrors {
    /// An episode ends once there was no error for this long.
    pub const QUIET_SEC: f64 = 1800.0;
    /// So many errors are serious, whatever each of them says.
    const MANY: usize = 20;
    /// Errors found in the log later than this are recorded without a notification.
    const NOTIFY_WITHIN_SEC: f64 = 86_400.0;

    pub fn on_errors(&mut self, ctx: &mut impl MonitorContext, errors: &[DeviceError], now: f64) {
        for e in errors {
            if self
                .episodes
                .get(&e.key)
                .is_some_and(|ep| e.ts - ep.last > Self::QUIET_SEC)
            {
                self.close(ctx, &e.key, now);
            }
            self.episodes
                .entry(e.key.clone())
                .or_insert_with(|| Episode::new(e))
                .add(e);
        }
        for ep in self.episodes.values_mut().filter(|ep| ep.changed) {
            ep.report(ctx, now);
        }
        let quiet: Vec<String> = self
            .episodes
            .iter()
            .filter(|(_, ep)| now - ep.last > Self::QUIET_SEC)
            .map(|(key, _)| key.clone())
            .collect();
        for key in quiet {
            self.close(ctx, &key, now);
        }
    }

    pub fn close_open(&mut self, ctx: &mut impl MonitorContext, now: f64) {
        for key in self.episodes.keys().cloned().collect::<Vec<_>>() {
            self.close(ctx, &key, now);
        }
    }

    /// The event ends with the last error, not when the silence after it is noticed.
    fn close(&mut self, ctx: &mut impl MonitorContext, key: &str, now: f64) {
        let Some(mut ep) = self.episodes.remove(key) else {
            return;
        };
        if ep.changed {
            ep.report(ctx, now);
        }
        if let Some(mut ev) = ep.ev {
            ctx.with_events(|es| es.close(&mut ev, ep.last, None, None, None));
        }
    }
}

impl Episode {
    fn new(e: &DeviceError) -> Self {
        Self {
            ev: None,
            class: e.class,
            device: e.device.clone(),
            count: 0,
            first: e.ts,
            last: e.ts,
            severity: "info",
            kinds: BTreeMap::new(),
            changed: false,
        }
    }

    fn add(&mut self, e: &DeviceError) {
        self.changed = true;
        self.count += 1;
        self.last = self.last.max(e.ts);
        // The model is only known while the disk is connected.
        if e.device.len() > self.device.len() {
            self.device = e.device.clone();
        }
        if severity_rank(e.severity) > severity_rank(self.severity) {
            self.severity = e.severity;
        }
        self.kinds.entry(e.record.clone()).or_insert((0, e.what)).0 += 1;
    }

    /// Write the current state to the event, and open one if there is none yet.
    fn report(&mut self, ctx: &mut impl MonitorContext, now: f64) {
        self.changed = false;
        let (sev, title, details) = self.describe();
        let (first, last) = (self.first, self.last);
        let notify = now - last < DeviceErrors::NOTIFY_WITHIN_SEC;
        ctx.with_events(|es| match self.ev {
            Some(ref mut ev) => {
                es.update(ev, last, Some(&title), Some(sev), Some(details), notify);
            }
            None => {
                let mut ev = es.open("device_error", sev, &title, first, details, notify);
                es.update(&mut ev, last, None, None, None, false);
                self.ev = Some(ev);
            }
        });
    }

    fn describe(&self) -> (&'static str, String, Value) {
        let serious = matches!(self.class, DeviceClass::Disk | DeviceClass::Graphics);
        let severity = if serious && self.count >= DeviceErrors::MANY {
            "critical"
        } else {
            self.severity
        };
        let mut kinds: Vec<(&String, &(usize, &'static str))> = self.kinds.iter().collect();
        kinds.sort_by_key(|(record, (n, _))| (std::cmp::Reverse(*n), *record));
        let what = kinds.first().map_or("", |(_, (_, what))| *what);
        let times = if self.count == 1 {
            String::new()
        } else {
            format!(
                " ({} errors in {})",
                self.count,
                fmt_duration(self.last - self.first)
            )
        };
        let title = format!("{}: {}{}", self.device, what, times);
        let errors: Vec<Value> = kinds
            .iter()
            .map(|(record, (n, what))| json!({"record": record, "count": n, "what": what}))
            .collect();
        let details = json!({
            "device": self.device,
            "class": self.class.code(),
            "count": self.count,
            "errors": errors,
        });
        (severity, title, details)
    }
}
