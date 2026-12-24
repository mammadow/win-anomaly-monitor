//! Blue-screen (bugcheck) and unexpected-shutdown detection from the Windows System log.
//!
//! A crash leaves no trace in resmon's own data: the sampler simply stops. At the next boot
//! Windows writes three System-log records about it, readable without elevation:
//!
//! * `Microsoft-Windows-Kernel-Power` 41 ("rebooted without cleanly shutting down first"):
//!   `BugcheckCode` (decimal) and `BugcheckParameter1..4`, plus `SleepInProgress` and
//!   `PowerButtonTimestamp`. Code 0 means no bugcheck: power loss, a forced power-off or a
//!   hang too hard to bugcheck.
//! * `EventLog` 6008 ("the previous system shutdown at ... was unexpected"): its binary
//!   payload holds that time as a local and a UTC `SYSTEMTIME`.
//! * `Microsoft-Windows-WER-SystemErrorReporting` 1001: the bugcheck string
//!   `0x00000101 (0x..., 0x..., 0x..., 0x...)` and the dump file path, written once WER has
//!   pulled the dump out of the page file (seconds to minutes after boot).
//!
//! [`query_system_log`] reads them with `wevtapi` (rendered to XML), [`group_crashes`] folds
//! the records of one boot into a [`Crash`], [`gather_pre_crash`] collects what resmon saw in
//! the minute before it, and `rules::SystemCrash` turns that into a `system_crash` event.
//! [`CrashTracker`] keeps the boot time of the last reported crash in the `meta` table so a
//! crash is reported once, across restarts.

#![allow(non_snake_case, clippy::upper_case_acronyms)]

use crate::features::{get_metric, MetricMap};
use crate::storage::{EventRecord, Storage};
use crate::winapi::{BOOL, DWORD, HANDLE};
use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, TimeZone};
use serde_json::{json, Value};
use std::ffi::c_void;
use std::ptr::null_mut;

pub const PROVIDER_KERNEL_POWER: &str = "Microsoft-Windows-Kernel-Power";
pub const PROVIDER_EVENTLOG: &str = "EventLog";
pub const PROVIDER_WER_SYSTEM: &str = "Microsoft-Windows-WER-SystemErrorReporting";

/// `meta` key: boot time (unix s) of the newest crash already reported.
pub const META_CRASH_LAST_BOOT: &str = "crash_last_boot_ts";

/// How long a bugcheck waits for its WER 1001 record (dump path) before it is reported
/// without one (the dump may have failed to write).
pub const DUMP_SETTLE_SEC: f64 = 900.0;
/// Length of the "last seen before the crash" window.
pub const LAST_SEEN_SEC: f64 = 60.0;
/// How far before the crash to look for resmon's last sample.
pub const LAST_SAMPLE_SEARCH_SEC: f64 = 600.0;
/// Events resmon recorded this long before the crash are listed with it.
pub const EVENTS_BEFORE_SEC: f64 = 300.0;
/// At most this many (the latest) of them.
pub const MAX_EVENTS_BEFORE: usize = 20;

/// Kernel-Power 41 and EventLog 6008 of one boot are written within seconds of each other.
const BOOT_CLUSTER_SEC: f64 = 300.0;
/// WER 1001 belongs to the latest boot at most this long before it.
const WER_ATTACH_SEC: f64 = 3600.0;
/// Tolerance for a WER 1001 stamped slightly before its boot's Kernel-Power 41.
const WER_EARLY_SEC: f64 = 120.0;
/// Re-read this far before the last reported boot / last scan so late WER records still group.
const QUERY_MARGIN_SEC: f64 = 2.0 * WER_ATTACH_SEC;

const EVT_QUERY_CHANNEL_PATH: DWORD = 0x1;
const EVT_SUBSCRIBE_TO_FUTURE_EVENTS: DWORD = 1;
const EVT_QUERY_FORWARD_DIRECTION: DWORD = 0x100;
const EVT_RENDER_EVENT_XML: DWORD = 1;
const EVT_NEXT_TIMEOUT_MS: DWORD = 5000;
const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
const ERROR_NO_MORE_ITEMS: DWORD = 259;

/// `HKEY_LOCAL_MACHINE`, sign-extended like the SDK's `(HKEY)(ULONG_PTR)(LONG)0x80000002`.
const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
const RRF_RT_REG_SZ: DWORD = 0x0000_0002;
const RRF_RT_REG_BINARY: DWORD = 0x0000_0008;
const CPU0_KEY: &str = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0";

#[link(name = "wevtapi")]
extern "system" {
    fn EvtQuery(Session: HANDLE, Path: *const u16, Query: *const u16, Flags: DWORD) -> HANDLE;
    fn EvtNext(
        ResultSet: HANDLE,
        EventsSize: DWORD,
        Events: *mut HANDLE,
        Timeout: DWORD,
        Flags: DWORD,
        Returned: *mut DWORD,
    ) -> BOOL;
    fn EvtRender(
        Context: HANDLE,
        Fragment: HANDLE,
        Flags: DWORD,
        BufferSize: DWORD,
        Buffer: *mut c_void,
        BufferUsed: *mut DWORD,
        PropertyCount: *mut DWORD,
    ) -> BOOL;
    fn EvtSubscribe(
        Session: HANDLE,
        SignalEvent: HANDLE,
        ChannelPath: *const u16,
        Query: *const u16,
        Bookmark: HANDLE,
        Context: *mut c_void,
        Callback: *const c_void,
        Flags: DWORD,
    ) -> HANDLE;
    fn EvtClose(Object: HANDLE) -> BOOL;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetLastError() -> DWORD;
    fn CreateEventW(attrs: *mut c_void, manual: BOOL, initial: BOOL, name: *const u16) -> HANDLE;
    fn ResetEvent(h: HANDLE) -> BOOL;
    fn WaitForSingleObject(h: HANDLE, ms: DWORD) -> DWORD;
    fn CloseHandle(h: HANDLE) -> BOOL;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegGetValueW(
        hkey: HANDLE,
        lpSubKey: *const u16,
        lpValue: *const u16,
        dwFlags: DWORD,
        pdwType: *mut DWORD,
        pvData: *mut c_void,
        pcbData: *mut DWORD,
    ) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct EvtHandle(HANDLE);

impl Drop for EvtHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = EvtClose(self.0);
            }
        }
    }
}

// ── Event records ───────────────────────────────────────────────────────────

/// One System-log record, reduced to what crash detection needs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LogEvent {
    pub provider: String,
    pub event_id: u32,
    pub record_id: u64,
    /// `TimeCreated` (unix seconds).
    pub ts: f64,
    /// `EventData` `<Data>` items as `(Name, value)`; `Name` is empty for unnamed items.
    pub data: Vec<(String, String)>,
    /// `EventData` `<Binary>` payload.
    pub binary: Option<Vec<u8>>,
}

impl LogEvent {
    /// Value of the named `<Data Name='...'>` item.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.data
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn is(&self, provider: &str, id: u32) -> bool {
        self.event_id == id && self.provider.eq_ignore_ascii_case(provider)
    }

    pub fn is_kernel_power_41(&self) -> bool {
        self.is(PROVIDER_KERNEL_POWER, 41)
    }

    pub fn is_unexpected_shutdown_6008(&self) -> bool {
        self.is(PROVIDER_EVENTLOG, 6008)
    }

    pub fn is_wer_bugcheck_1001(&self) -> bool {
        self.is(PROVIDER_WER_SYSTEM, 1001)
    }
}

/// Position of the next `<tag` (followed by whitespace, `>` or `/`) at or after `from`.
fn find_tag(xml: &str, tag: &str, from: usize) -> Option<usize> {
    let pat = format!("<{}", tag);
    let mut pos = from;
    while pos <= xml.len() {
        let at = pos + xml[pos..].find(&pat)?;
        let after = at + pat.len();
        match xml[after..].chars().next() {
            Some(c) if c.is_whitespace() || c == '>' || c == '/' => return Some(at),
            _ => pos = after,
        }
    }
    None
}

/// Value of attribute `name` in the opening tag that starts at `tag_start`.
fn attr_in_tag<'a>(xml: &'a str, tag_start: usize, name: &str) -> Option<&'a str> {
    let end = tag_start + xml[tag_start..].find('>')?;
    let tag = &xml[tag_start..end];
    let mut pos = 0;
    while let Some(i) = tag[pos..].find(name) {
        let at = pos + i;
        pos = at + name.len();
        if at == 0 || !tag.as_bytes()[at - 1].is_ascii_whitespace() {
            continue;
        }
        let Some(rest) = tag[pos..].trim_start().strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let quote = rest.chars().next()?;
        if quote != '\'' && quote != '"' {
            return None;
        }
        let close = rest[1..].find(quote)?;
        return Some(&rest[1..1 + close]);
    }
    None
}

/// Inner text of the first `<tag>...</tag>` element (`""` for a self-closing tag).
fn element_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = find_tag(xml, tag, 0)?;
    let gt = open + xml[open..].find('>')?;
    if xml[..gt].ends_with('/') {
        return Some("");
    }
    let close = gt + 1 + xml[gt + 1..].find(&format!("</{}>", tag))?;
    Some(&xml[gt + 1..close])
}

fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn parse_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Event-log `SystemTime` (`2026-12-17T10:53:44.6266979Z`) as unix seconds.
pub fn parse_system_time(s: &str) -> Option<f64> {
    let dt = DateTime::parse_from_rfc3339(s.trim()).ok()?;
    Some(dt.timestamp_micros() as f64 / 1e6)
}

/// `0x1A2B` (hex) or `257` (decimal).
pub fn parse_num(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

/// Parse one event rendered by `EvtRender(EvtRenderEventXml)` (or `wevtutil qe /f:xml`).
pub fn parse_event_xml(xml: &str) -> Option<LogEvent> {
    let p = find_tag(xml, "Provider", 0)?;
    let provider = xml_unescape(attr_in_tag(xml, p, "Name")?);
    let event_id = element_text(xml, "EventID")?.trim().parse().ok()?;
    let record_id = element_text(xml, "EventRecordID")
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let tc = find_tag(xml, "TimeCreated", 0)?;
    let ts = parse_system_time(attr_in_tag(xml, tc, "SystemTime")?)?;

    let mut data = Vec::new();
    let mut binary = None;
    if let Some(start) = find_tag(xml, "EventData", 0) {
        let end = xml[start..]
            .find("</EventData>")
            .map(|i| start + i)
            .unwrap_or(xml.len());
        let section = &xml[start..end];
        let mut pos = 0;
        while let Some(at) = find_tag(section, "Data", pos) {
            let name = attr_in_tag(section, at, "Name")
                .map(xml_unescape)
                .unwrap_or_default();
            let Some(gt) = section[at..].find('>').map(|i| at + i) else {
                break;
            };
            let value = if section[..gt].ends_with('/') {
                pos = gt + 1;
                String::new()
            } else {
                let close = section[gt + 1..]
                    .find("</Data>")
                    .map(|i| gt + 1 + i)
                    .unwrap_or(section.len());
                pos = close;
                xml_unescape(&section[gt + 1..close])
            };
            data.push((name, value));
        }
        binary = element_text(section, "Binary").and_then(parse_hex_bytes);
    }
    Some(LogEvent {
        provider,
        event_id,
        record_id,
        ts,
        data,
        binary,
    })
}

/// WER 1001 `param1`: `0x00000101 (0x0000000000000006, 0x0, 0xffffbc814c7e9180, 0x4)`.
pub fn parse_wer_bugcheck(s: &str) -> Option<(u32, [u64; 4])> {
    let s = s.trim();
    let (code_s, rest) = match s.find('(') {
        Some(i) => (&s[..i], &s[i + 1..]),
        None => (s, ""),
    };
    let code = u32::try_from(parse_num(code_s)?).ok()?;
    let mut params = [0u64; 4];
    let inner = rest.trim_end().trim_end_matches(')');
    for (slot, p) in params.iter_mut().zip(inner.split(',')) {
        *slot = parse_num(p).unwrap_or(0);
    }
    Some((code, params))
}

fn systemtime_naive(b: &[u8]) -> Option<NaiveDateTime> {
    if b.len() < 16 {
        return None;
    }
    let w = |i: usize| u32::from(u16::from_le_bytes([b[2 * i], b[2 * i + 1]]));
    // SYSTEMTIME: wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds.
    if w(0) < 2000 {
        return None;
    }
    NaiveDate::from_ymd_opt(w(0) as i32, w(1), w(3))?.and_hms_milli_opt(w(4), w(5), w(6), w(7))
}

/// Unexpected-shutdown time (unix s) from EventLog 6008's binary payload: two `SYSTEMTIME`s,
/// local then UTC. A payload with only the local one is read in the current time zone.
pub fn parse_6008_time(binary: &[u8]) -> Option<f64> {
    if let Some(utc) = binary.get(16..32).and_then(systemtime_naive) {
        return Some(utc.and_utc().timestamp_millis() as f64 / 1000.0);
    }
    let local = systemtime_naive(binary.get(..16)?)?;
    let dt = Local.from_local_datetime(&local).earliest()?;
    Some(dt.timestamp_millis() as f64 / 1000.0)
}

// ── Bugcheck codes ──────────────────────────────────────────────────────────

/// Bugchecks with bit 28 set (`0x1000007E`, `0x1000008E`, ...) are the `_M` twins of the code
/// without it.
fn base_code(code: u32) -> u32 {
    if code & 0x1000_0000 != 0 && code < 0x2000_0000 {
        code & 0x0FFF_FFFF
    } else {
        code
    }
}

/// Symbolic name of a Windows bugcheck code, as shown on the blue screen and by WinDbg.
pub fn bugcheck_name(code: u32) -> Option<&'static str> {
    Some(match code {
        0x0A => "IRQL_NOT_LESS_OR_EQUAL",
        0x19 => "BAD_POOL_HEADER",
        0x1A => "MEMORY_MANAGEMENT",
        0x1E => "KMODE_EXCEPTION_NOT_HANDLED",
        0x24 => "NTFS_FILE_SYSTEM",
        0x3B => "SYSTEM_SERVICE_EXCEPTION",
        0x50 => "PAGE_FAULT_IN_NONPAGED_AREA",
        0x77 => "KERNEL_STACK_INPAGE_ERROR",
        0x7A => "KERNEL_DATA_INPAGE_ERROR",
        0x7B => "INACCESSIBLE_BOOT_DEVICE",
        0x7E => "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
        0x7F => "UNEXPECTED_KERNEL_MODE_TRAP",
        0x8E => "KERNEL_MODE_EXCEPTION_NOT_HANDLED",
        0x9C => "MACHINE_CHECK_EXCEPTION",
        0x9F => "DRIVER_POWER_STATE_FAILURE",
        0xA0 => "INTERNAL_POWER_ERROR",
        0xBE => "ATTEMPTED_WRITE_TO_READONLY_MEMORY",
        0xC2 => "BAD_POOL_CALLER",
        0xC4 => "DRIVER_VERIFIER_DETECTED_VIOLATION",
        0xC5 => "DRIVER_CORRUPTED_EXPOOL",
        0xCE => "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS",
        0xD1 => "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        0xD5 => "DRIVER_PAGE_FAULT_IN_FREED_SPECIAL_POOL",
        0xE2 => "MANUALLY_INITIATED_CRASH",
        0xEA => "THREAD_STUCK_IN_DEVICE_DRIVER",
        0xED => "UNMOUNTABLE_BOOT_VOLUME",
        0xEF => "CRITICAL_PROCESS_DIED",
        0xF4 => "CRITICAL_OBJECT_TERMINATION",
        0xF7 => "DRIVER_OVERRAN_STACK_BUFFER",
        0xFC => "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
        0x101 => "CLOCK_WATCHDOG_TIMEOUT",
        0x109 => "CRITICAL_STRUCTURE_CORRUPTION",
        0x10D => "WDF_VIOLATION",
        0x10E => "VIDEO_MEMORY_MANAGEMENT_INTERNAL",
        0x113 => "VIDEO_DXGKRNL_FATAL_ERROR",
        0x116 => "VIDEO_TDR_FAILURE",
        0x117 => "VIDEO_TDR_TIMEOUT_DETECTED",
        0x119 => "VIDEO_SCHEDULER_INTERNAL_ERROR",
        0x124 => "WHEA_UNCORRECTABLE_ERROR",
        0x12B => "FAULTY_HARDWARE_CORRUPTED_PAGE",
        0x133 => "DPC_WATCHDOG_VIOLATION",
        0x139 => "KERNEL_SECURITY_CHECK_FAILURE",
        0x13A => "KERNEL_MODE_HEAP_CORRUPTION",
        0x141 => "VIDEO_ENGINE_TIMEOUT_DETECTED",
        0x144 => "BUGCODE_USB3_DRIVER",
        0x154 => "UNEXPECTED_STORE_EXCEPTION",
        0x157 => "KERNEL_THREAD_PRIORITY_FLOOR_VIOLATION",
        0x18B => "SECURE_KERNEL_ERROR",
        0x1C7 => "STORE_DATA_STRUCTURE_CORRUPTION",
        0x1CA => "SYNTHETIC_WATCHDOG_TIMEOUT",
        0xDEAD_DEAD => "MANUALLY_INITIATED_CRASH1",
        _ => return None,
    })
}

/// [`bugcheck_name`], plus `_M` names for the bit-28 variants of known codes.
pub fn bugcheck_full_name(code: u32) -> Option<String> {
    if let Some(name) = bugcheck_name(code) {
        return Some(name.to_string());
    }
    let base = base_code(code);
    (base != code)
        .then(|| bugcheck_name(base))
        .flatten()
        .map(|name| format!("{}_M", name))
}

/// `"0x101 CLOCK_WATCHDOG_TIMEOUT"`, `"0x1000007E SYSTEM_THREAD_EXCEPTION_NOT_HANDLED_M"`,
/// or just `"0x1234"` for codes not in the table.
pub fn bugcheck_label(code: u32) -> String {
    match bugcheck_full_name(code) {
        Some(name) => format!("0x{:X} {}", code, name),
        None => format!("0x{:X}", code),
    }
}

/// Coarse cause class of a bugcheck, used as the `system_crash` event's `cause`.
pub fn bugcheck_category(code: u32) -> &'static str {
    match base_code(code) {
        0x101 => "cpu_watchdog",
        0x124 | 0x9C | 0x12B => "hardware_error",
        0x133 | 0x1CA => "dpc_watchdog",
        0x116 | 0x117 | 0x119 | 0x10E | 0x113 | 0x141 | 0xEA => "gpu_driver",
        0x9F | 0xA0 => "driver_power",
        0x0A | 0xD1 | 0xCE | 0xFC | 0xC4 | 0xC5 | 0xD5 | 0xF7 | 0x10D | 0x144 | 0x1E | 0x7E
        | 0x7F | 0x8E | 0x3B => "driver_fault",
        0x1A | 0x50 | 0x19 | 0xC2 | 0xBE | 0x109 | 0x139 | 0x13A | 0x1C7 | 0x157 | 0x18B => {
            "memory_corruption"
        }
        0x24 | 0x77 | 0x7A | 0x7B | 0xED | 0x154 => "storage_io",
        0xEF | 0xF4 => "critical_process",
        0xE2 | 0xDEAD_DEAD => "manual",
        _ => "unknown_bugcheck",
    }
}

// ── Crash grouping ──────────────────────────────────────────────────────────

/// One crash: the Kernel-Power 41 / EventLog 6008 / WER 1001 records of a single boot.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Crash {
    /// `TimeCreated` of the boot's first Kernel-Power 41 / 6008 record (of the WER 1001 when
    /// that is all there is). Identifies the crash for deduplication.
    pub boot_ts: f64,
    /// When the previous session died (EventLog 6008), unix s.
    pub crash_ts: Option<f64>,
    /// `Some(0)`: Windows restarted without a bugcheck. `None`: only a 6008 record was found.
    pub bugcheck: Option<u32>,
    pub params: [u64; 4],
    pub dump_path: Option<String>,
    pub report_id: Option<String>,
    /// Kernel-Power 41 `SleepInProgress` (0 = not entering sleep, else the target S-state).
    pub sleep_state: u32,
    /// The power button was pressed before the reboot (Kernel-Power 41).
    pub power_button: bool,
    pub has_kernel_power: bool,
    pub has_unexpected_shutdown: bool,
    pub has_wer: bool,
    pub record_ids: Vec<u64>,
}

impl Crash {
    fn new(boot_ts: f64) -> Self {
        Self {
            boot_ts,
            ..Self::default()
        }
    }

    pub fn is_bugcheck(&self) -> bool {
        matches!(self.bugcheck, Some(c) if c != 0)
    }

    /// For 0x101 CLOCK_WATCHDOG_TIMEOUT: index of the processor that stopped answering
    /// clock interrupts (bugcheck parameter 4).
    pub fn hung_processor(&self) -> Option<u64> {
        (self.bugcheck.map(base_code) == Some(0x101)).then_some(self.params[3])
    }

    /// `"0x101 CLOCK_WATCHDOG_TIMEOUT"` or `"unexpected shutdown (no bugcheck)"`.
    pub fn label(&self) -> String {
        match self.bugcheck {
            Some(c) if c != 0 => bugcheck_label(c),
            _ => "unexpected shutdown (no bugcheck)".to_string(),
        }
    }

    /// A bugcheck whose WER dump record has not appeared yet, recently enough that it still may.
    pub fn awaiting_dump(&self, now: f64) -> bool {
        !self.has_wer
            && (self.is_bugcheck() || !self.has_kernel_power)
            && now - self.boot_ts < DUMP_SETTLE_SEC
    }

    fn absorb(&mut self, e: &LogEvent) {
        self.record_ids.push(e.record_id);
        let num = |name: &str| e.get(name).and_then(parse_num).unwrap_or(0);
        if e.is_kernel_power_41() {
            self.has_kernel_power = true;
            let code = u32::try_from(num("BugcheckCode")).unwrap_or(0);
            if code != 0 {
                self.bugcheck = Some(code);
                for (i, slot) in self.params.iter_mut().enumerate() {
                    *slot = num(&format!("BugcheckParameter{}", i + 1));
                }
            } else if self.bugcheck.is_none() {
                self.bugcheck = Some(0);
            }
            self.sleep_state = u32::try_from(num("SleepInProgress")).unwrap_or(0);
            self.power_button = num("PowerButtonTimestamp") != 0
                || e.get("LongPowerButtonPressDetected")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        } else if e.is_unexpected_shutdown_6008() {
            self.has_unexpected_shutdown = true;
            self.crash_ts = e.binary.as_deref().and_then(parse_6008_time);
        } else if e.is_wer_bugcheck_1001() {
            self.has_wer = true;
            let param1 = e
                .get("param1")
                .or_else(|| e.data.first().map(|(_, v)| v.as_str()));
            if let Some((code, params)) = param1.and_then(parse_wer_bugcheck) {
                if !self.is_bugcheck() && code != 0 {
                    self.bugcheck = Some(code);
                    self.params = params;
                }
            }
            let text = |name: &str, idx: usize| {
                e.get(name)
                    .or_else(|| e.data.get(idx).map(|(_, v)| v.as_str()))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            };
            self.dump_path = text("param2", 1);
            self.report_id = text("param3", 2);
        }
    }
}

/// Fold Kernel-Power 41, EventLog 6008 and WER 1001 records into one [`Crash`] per boot,
/// oldest first. Records of other kinds are ignored.
pub fn group_crashes(events: &[LogEvent]) -> Vec<Crash> {
    let mut sorted: Vec<&LogEvent> = events
        .iter()
        .filter(|e| {
            e.is_kernel_power_41() || e.is_unexpected_shutdown_6008() || e.is_wer_bugcheck_1001()
        })
        .collect();
    sorted.sort_by(|a, b| a.ts.total_cmp(&b.ts));

    // Boots first: a 41 and a 6008 close together are the same boot; a second record of the
    // same kind starts a new one (crash loops reboot within minutes).
    let mut crashes: Vec<Crash> = Vec::new();
    for e in sorted.iter().filter(|e| !e.is_wer_bugcheck_1001()) {
        let joins = crashes.last().is_some_and(|c| {
            e.ts - c.boot_ts <= BOOT_CLUSTER_SEC
                && !(e.is_kernel_power_41() && c.has_kernel_power)
                && !(e.is_unexpected_shutdown_6008() && c.has_unexpected_shutdown)
        });
        if !joins {
            crashes.push(Crash::new(e.ts));
        }
        if let Some(c) = crashes.last_mut() {
            c.absorb(e);
        }
    }

    // Then each WER report onto a boot shortly before it that has none yet: the one with the
    // same bugcheck code if there is one (crash loops), else the latest.
    let boots = crashes.len();
    for e in sorted.iter().filter(|e| e.is_wer_bugcheck_1001()) {
        let code = e.get("param1").and_then(parse_wer_bugcheck).map(|(c, _)| c);
        let candidates: Vec<usize> = (0..boots)
            .filter(|&i| {
                let c = &crashes[i];
                !c.has_wer
                    && c.boot_ts <= e.ts + WER_EARLY_SEC
                    && e.ts - c.boot_ts <= WER_ATTACH_SEC
            })
            .collect();
        let idx = candidates
            .iter()
            .rev()
            .find(|&&i| code.is_some() && crashes[i].bugcheck == code)
            .or(candidates.last())
            .copied();
        match idx {
            Some(i) => crashes[i].absorb(e),
            None => {
                let mut c = Crash::new(e.ts);
                c.absorb(e);
                crashes.push(c);
            }
        }
    }
    crashes.sort_by(|a, b| a.boot_ts.total_cmp(&b.boot_ts));
    crashes
}

// ── Reading the System log ──────────────────────────────────────────────────

/// XPath selecting the three crash records written at or after `since` (unix s).
pub fn crash_query_xpath(since: f64) -> String {
    let since_iso = DateTime::from_timestamp(since.max(0.0) as i64, 0)
        .map(|d| d.format("%Y-%m-%dT%H:%M:%S.000Z").to_string())
        .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".to_string());
    format!(
        "*[System[((Provider[@Name='{}'] and EventID=41) or (Provider[@Name='{}'] and EventID=6008) \
         or (Provider[@Name='{}'] and EventID=1001)) and TimeCreated[@SystemTime>='{}']]]",
        PROVIDER_KERNEL_POWER, PROVIDER_EVENTLOG, PROVIDER_WER_SYSTEM, since_iso
    )
}

fn render_xml(event: HANDLE, buf: &mut Vec<u16>) -> Option<String> {
    for _ in 0..2 {
        let mut used: DWORD = 0;
        let mut props: DWORD = 0;
        let ok = unsafe {
            EvtRender(
                null_mut(),
                event,
                EVT_RENDER_EVENT_XML,
                (buf.len() * 2) as DWORD,
                buf.as_mut_ptr().cast(),
                &mut used,
                &mut props,
            )
        };
        if ok != 0 {
            let mut s = &buf[..(used as usize / 2).min(buf.len())];
            while let Some((&0, rest)) = s.split_last() {
                s = rest;
            }
            return Some(String::from_utf16_lossy(s));
        }
        if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        buf.resize(used as usize / 2 + 1, 0);
    }
    None
}

/// Read Kernel-Power 41, EventLog 6008 and WER 1001 records written at or after `since`
/// (unix s) from the System log, oldest first. Needs no elevation.
pub fn query_system_log(since: f64) -> Result<Vec<LogEvent>, String> {
    let path = wide("System");
    let query = wide(&crash_query_xpath(since));
    let rs = unsafe {
        EvtQuery(
            null_mut(),
            path.as_ptr(),
            query.as_ptr(),
            EVT_QUERY_CHANNEL_PATH | EVT_QUERY_FORWARD_DIRECTION,
        )
    };
    if rs.is_null() {
        return Err(format!("EvtQuery(System) failed: error {}", unsafe {
            GetLastError()
        }));
    }
    let mut out = Vec::new();
    read_events(&EvtHandle(rs), EVT_NEXT_TIMEOUT_MS, &mut out)?;
    Ok(out)
}

/// Read what is left of a query result or subscription.
fn read_events(rs: &EvtHandle, timeout_ms: DWORD, out: &mut Vec<LogEvent>) -> Result<(), String> {
    let mut buf: Vec<u16> = vec![0; 8192];
    loop {
        let mut handles: [HANDLE; 16] = [null_mut(); 16];
        let mut returned: DWORD = 0;
        let ok = unsafe {
            EvtNext(
                rs.0,
                handles.len() as DWORD,
                handles.as_mut_ptr(),
                timeout_ms,
                0,
                &mut returned,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_ITEMS {
                break;
            }
            return Err(format!("EvtNext failed: error {}", err));
        }
        for &h in &handles[..(returned as usize).min(handles.len())] {
            let ev = EvtHandle(h);
            if let Some(e) = render_xml(ev.0, &mut buf).and_then(|x| parse_event_xml(&x)) {
                out.push(e);
            }
        }
    }
    Ok(())
}

/// Collects the records written to an event log from now on, without searching the log.
pub struct LogWatch {
    subscription: EvtHandle,
    /// Signalled by the event log service when there is something to read.
    signal: HANDLE,
    /// The signal is only used once everything before it was read.
    caught_up: bool,
}

// Both handles may be used from any thread.
unsafe impl Send for LogWatch {}

impl LogWatch {
    pub fn new(channel: &str, xpath: &str) -> Result<Self, String> {
        let (path, query) = (wide(channel), wide(xpath));
        unsafe {
            let signal = CreateEventW(null_mut(), 1, 0, null_mut());
            if signal.is_null() {
                return Err(format!("CreateEvent failed: error {}", GetLastError()));
            }
            let subscription = EvtSubscribe(
                null_mut(),
                signal,
                path.as_ptr(),
                query.as_ptr(),
                null_mut(),
                null_mut(),
                null_mut(),
                EVT_SUBSCRIBE_TO_FUTURE_EVENTS,
            );
            if subscription.is_null() {
                let err = GetLastError();
                CloseHandle(signal);
                return Err(format!("EvtSubscribe({}) failed: error {}", channel, err));
            }
            Ok(Self {
                subscription: EvtHandle(subscription),
                signal,
                caught_up: false,
            })
        }
    }

    /// Records written since the last call. Returns at once.
    pub fn poll(&mut self) -> Vec<LogEvent> {
        unsafe {
            if self.caught_up && WaitForSingleObject(self.signal, 0) != 0 {
                return Vec::new();
            }
            ResetEvent(self.signal);
        }
        let mut out = Vec::new();
        self.caught_up = read_events(&self.subscription, 0, &mut out).is_ok();
        out
    }
}

impl Drop for LogWatch {
    fn drop(&mut self) {
        unsafe {
            // The subscription refers to the event, so it goes first.
            EvtClose(std::mem::replace(&mut self.subscription.0, null_mut()));
            CloseHandle(self.signal);
        }
    }
}

// ── CPU identity (for 0x101 / 0x124) ────────────────────────────────────────

fn reg_value(key: &str, value: &str, flags: DWORD) -> Option<Vec<u8>> {
    let k = wide(key);
    let v = wide(value);
    let mut buf = vec![0u8; 512];
    let mut size = buf.len() as DWORD;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE as HANDLE,
            k.as_ptr(),
            v.as_ptr(),
            flags,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(size as usize);
    Some(buf)
}

fn reg_string(key: &str, value: &str) -> Option<String> {
    let b = reg_value(key, value, RRF_RT_REG_SZ)?;
    let w: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&c| c != 0)
        .collect();
    Some(String::from_utf16_lossy(&w).trim().to_string())
}

/// Microcode revision from the `Update Revision` registry value: Intel keeps it in the high
/// DWORD of an 8-byte value; some builds store only the 4-byte revision.
pub fn microcode_revision(b: &[u8]) -> Option<u32> {
    let dword = |s: &[u8]| u32::from_le_bytes([s[0], s[1], s[2], s[3]]);
    match b.len() {
        n if n >= 8 => Some(match dword(&b[4..8]) {
            0 => dword(&b[0..4]),
            hi => hi,
        }),
        n if n >= 4 => Some(dword(&b[0..4])),
        _ => None,
    }
}

/// `{"name", "identifier", "microcode"}` of CPU 0 from
/// `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` (no elevation needed).
pub fn cpu_identity() -> Option<Value> {
    let name = reg_string(CPU0_KEY, "ProcessorNameString")?;
    let identifier = reg_string(CPU0_KEY, "Identifier").unwrap_or_default();
    let microcode = reg_value(CPU0_KEY, "Update Revision", RRF_RT_REG_BINARY)
        .and_then(|b| microcode_revision(&b))
        .map(|r| format!("0x{:X}", r));
    Some(json!({
        "name": name,
        "identifier": identifier,
        "microcode": microcode,
    }))
}

/// Intel's 2024 Raptor Lake stability microcode starts at revision 0x129.
pub const RAPTOR_LAKE_STABILITY_MICROCODE: u32 = 0x129;

/// `true` for a Raptor Lake-S/HX CPU (family 6, model 183 or 191) whose loaded microcode
/// predates Intel's 2024 stability updates.
pub fn raptor_lake_microcode_outdated(cpu: &Value) -> bool {
    let ident = cpu["identifier"].as_str().unwrap_or("");
    let raptor = ident.contains("Family 6 Model 183 ") || ident.contains("Family 6 Model 191 ");
    let rev = cpu["microcode"]
        .as_str()
        .and_then(parse_num)
        .unwrap_or(u64::MAX);
    raptor && rev < u64::from(RAPTOR_LAKE_STABILITY_MICROCODE)
}

// ── Pre-crash context & deduplication ───────────────────────────────────────

/// What resmon itself recorded just before a crash.
#[derive(Debug, Clone, Default)]
pub struct PreCrashContext {
    /// 1 Hz samples (10 s windows once samples are pruned) from the [`LAST_SEEN_SEC`] before
    /// resmon's last record of the old session, oldest first.
    pub samples: Vec<MetricMap>,
    /// `"samples"`, `"windows"` or `""` (nothing recorded).
    pub source: String,
    /// `activity` block of the `state.json` written just before the crash, if any.
    pub activity: Option<Value>,
    /// Events resmon recorded in the [`EVENTS_BEFORE_SEC`] before the crash, oldest first.
    pub events_before: Vec<EventRecord>,
    /// CPU name and microcode ([`cpu_identity`]).
    pub cpu: Option<Value>,
}

/// Collect the samples, events and pre-crash `state.json` activity around `crash`.
/// `state` is the `state.json` content found when the monitor started, before it was
/// overwritten.
pub fn gather_pre_crash(
    storage: &Storage,
    crash: &Crash,
    state: Option<&Value>,
) -> PreCrashContext {
    let boot = crash.boot_ts;
    let died = crash.crash_ts.unwrap_or(boot).min(boot);
    // Anything stamped before the reboot belongs to the session that crashed.
    let (t0, t1) = (died - LAST_SAMPLE_SEARCH_SEC, boot - 1.0);
    let mut rows = storage.query_samples(t0, t1, 0);
    let mut source = "samples";
    if rows.is_empty() {
        rows = storage.query_windows_range(t0, t1);
        source = "windows";
    }
    let last_ts = rows
        .last()
        .map(|r| get_metric(r, "ts"))
        .filter(|t| t.is_finite());
    if let Some(last) = last_ts {
        rows.retain(|r| get_metric(r, "ts") >= last - LAST_SEEN_SEC);
    } else {
        source = "";
    }

    let until = last_ts.map_or(died, |l| l.max(died));
    // Bounded on both sides: when back-filling an old crash, newer events must not crowd out
    // the ones just before it.
    let mut events_before: Vec<EventRecord> = storage
        .query_events_between(died - EVENTS_BEFORE_SEC, until + 1.0, MAX_EVENTS_BEFORE)
        .into_iter()
        .filter(|e| e.kind != "system_crash")
        .collect();
    events_before.reverse();

    let activity = state
        .filter(|s| !s["stopped"].as_bool().unwrap_or(false))
        .filter(|s| {
            s["updated_at"]
                .as_f64()
                .is_some_and(|u| u >= until - 120.0 && u < boot)
        })
        .and_then(|s| s.get("activity"))
        .filter(|a| a.is_object())
        .cloned();

    PreCrashContext {
        samples: rows,
        source: source.to_string(),
        activity,
        events_before,
        cpu: None,
    }
}

/// Remembers which crashes were reported (boot time in `meta`) and how far the log was read.
#[derive(Debug, Clone, Default)]
pub struct CrashTracker {
    /// Boot time (unix s) of the newest crash already reported.
    pub last_boot_ts: Option<f64>,
    /// In-memory scan position so periodic checks only re-read recent records.
    scanned_to: Option<f64>,
}

impl CrashTracker {
    pub fn load(storage: &Storage) -> Self {
        Self {
            last_boot_ts: storage
                .get_meta(META_CRASH_LAST_BOOT)
                .and_then(|v| v.trim().parse().ok())
                .filter(|t: &f64| t.is_finite()),
            scanned_to: None,
        }
    }

    /// Start of the next System-log query: `lookback_days` on a first scan, otherwise a margin
    /// before the last reported boot / last scan.
    pub fn query_since(&self, now: f64, lookback_days: f64) -> f64 {
        let floor = now - lookback_days.max(1.0) * 86400.0;
        match self
            .last_boot_ts
            .into_iter()
            .chain(self.scanned_to)
            .reduce(f64::max)
        {
            Some(t) => floor.max(t - QUERY_MARGIN_SEC),
            None => floor,
        }
    }

    /// Crashes from [`group_crashes`] not reported yet, oldest first. Stops at a bugcheck still
    /// waiting for its WER dump record so it is reported once, complete.
    pub fn pending(&mut self, crashes: &[Crash], now: f64) -> Vec<Crash> {
        let mut out = Vec::new();
        let mut hold = None;
        for c in crashes {
            if self.last_boot_ts.is_some_and(|t| c.boot_ts <= t + 1.0) {
                continue;
            }
            if c.awaiting_dump(now) {
                hold = Some(c.boot_ts);
                break;
            }
            out.push(c.clone());
        }
        self.scanned_to = Some(hold.unwrap_or(now));
        out
    }

    /// Record `crash` as reported (persisted in `meta`).
    pub fn mark_reported(&mut self, storage: &mut Storage, crash: &Crash) {
        let t = self
            .last_boot_ts
            .map_or(crash.boot_ts, |t| t.max(crash.boot_ts));
        self.last_boot_ts = Some(t);
        let _ = storage.set_meta(META_CRASH_LAST_BOOT, &format!("{:.3}", t));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WER_1001: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-WER-SystemErrorReporting' Guid='{abce23e7-de45-4366-8631-84fa6c525952}'/><EventID>1001</EventID><Version>1</Version><Level>2</Level><TimeCreated SystemTime='2026-12-17T10:53:44.6266979Z'/><EventRecordID>227541</EventRecordID><Channel>System</Channel></System><EventData><Data Name='param1'>0x00000101 (0x0000000000000006, 0x0000000000000000, 0xffffbc814c7e9180, 0x0000000000000004)</Data><Data Name='param2'>C:\\WINDOWS\\Minidump\\121726-11250-01.dmp</Data><Data Name='param3'>58b2d16e-332a-4567-9da0-36707cda9482</Data></EventData></Event>";
    const KP_41: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Kernel-Power' Guid='{331c3b3a-2005-44c2-ac5e-77220c37d6b4}'/><EventID>41</EventID><Version>10</Version><TimeCreated SystemTime='2026-12-17T10:53:36.8663375Z'/><EventRecordID>227447</EventRecordID></System><EventData><Data Name='BugcheckCode'>257</Data><Data Name='BugcheckParameter1'>0x6</Data><Data Name='BugcheckParameter2'>0x0</Data><Data Name='BugcheckParameter3'>0xffffbc814c7e9180</Data><Data Name='BugcheckParameter4'>0x4</Data><Data Name='SleepInProgress'>0</Data><Data Name='PowerButtonTimestamp'>0</Data><Data Name='LongPowerButtonPressDetected'>false</Data></EventData></Event>";
    const EL_6008: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='EventLog'/><EventID Qualifiers='32768'>6008</EventID><TimeCreated SystemTime='2026-12-17T10:53:45.8417291Z'/><EventRecordID>227409</EventRecordID><Security/></System><EventData><Data>2:52:49 PM</Data><Data>\u{200e}12/\u{200e}17/\u{200e}2026</Data><Data></Data><Data/><Data>54921</Data><Binary>EA070C00040011000E0034003100A900EA070C00040011000A0034003100A9003C0000003C000000000000000000000000000000000000000100000001000000</Binary></EventData></Event>";

    fn utc(s: &str) -> f64 {
        parse_system_time(s).unwrap()
    }

    #[test]
    fn parses_event_xml() {
        let kp = parse_event_xml(KP_41).unwrap();
        assert!(kp.is_kernel_power_41());
        assert_eq!(kp.record_id, 227447);
        assert_eq!(kp.get("BugcheckCode"), Some("257"));
        assert_eq!(kp.get("BugcheckParameter3"), Some("0xffffbc814c7e9180"));
        assert!((kp.ts - utc("2026-12-17T10:53:36.866Z")).abs() < 0.01);

        let el = parse_event_xml(EL_6008).unwrap();
        assert!(el.is_unexpected_shutdown_6008());
        assert_eq!(el.data.len(), 5);
        assert_eq!(el.data[0], (String::new(), "2:52:49 PM".to_string()));
        assert_eq!(el.data[3].1, "");
        assert_eq!(el.binary.as_ref().map(Vec::len), Some(64));

        let wer = parse_event_xml(WER_1001).unwrap();
        assert!(wer.is_wer_bugcheck_1001());
        assert_eq!(
            wer.get("param2"),
            Some(r"C:\WINDOWS\Minidump\121726-11250-01.dmp")
        );

        let esc = parse_event_xml(
            "<Event><System><Provider Name=\"X&amp;Y\"/><EventID>7</EventID><TimeCreated SystemTime=\"2026-01-01T00:00:00Z\"/></System><EventData><Data Name=\"a\">1 &lt; 2</Data></EventData></Event>",
        )
        .unwrap();
        assert_eq!(esc.provider, "X&Y");
        assert_eq!(esc.get("a"), Some("1 < 2"));
        assert!(parse_event_xml("<Event><System></System></Event>").is_none());
    }

    #[test]
    fn parses_numbers_bugcheck_strings_and_6008_time() {
        assert_eq!(parse_num("0x6"), Some(6));
        assert_eq!(parse_num(" 257 "), Some(257));
        assert_eq!(parse_num("0xffffbc814c7e9180"), Some(0xffff_bc81_4c7e_9180));
        assert_eq!(parse_num("abc"), None);

        let (code, p) = parse_wer_bugcheck(
            "0x00000119 (0x000000000000f001, 0xffffe6065be44000, 0x0000000000000000, 0x0000000000000000)",
        )
        .unwrap();
        assert_eq!(code, 0x119);
        assert_eq!(p, [0xf001, 0xffff_e606_5be4_4000, 0, 0]);
        assert_eq!(parse_wer_bugcheck("0x0000009f").unwrap().0, 0x9F);
        assert!(parse_wer_bugcheck("garbage").is_none());

        let bin =
            parse_hex_bytes("EA070C00040011000E0034003100A900EA070C00040011000A0034003100A900")
                .unwrap();
        let t = parse_6008_time(&bin).unwrap();
        assert!((t - utc("2026-12-17T10:52:49.169Z")).abs() < 0.001);
        assert!(parse_6008_time(&[0u8; 32]).is_none());
        assert!(parse_hex_bytes("ABC").is_none());
    }

    #[test]
    fn maps_bugcheck_names_and_categories() {
        for (code, name, cat) in [
            (0x101, "CLOCK_WATCHDOG_TIMEOUT", "cpu_watchdog"),
            (0x119, "VIDEO_SCHEDULER_INTERNAL_ERROR", "gpu_driver"),
            (0x116, "VIDEO_TDR_FAILURE", "gpu_driver"),
            (0x117, "VIDEO_TDR_TIMEOUT_DETECTED", "gpu_driver"),
            (0x124, "WHEA_UNCORRECTABLE_ERROR", "hardware_error"),
            (0x133, "DPC_WATCHDOG_VIOLATION", "dpc_watchdog"),
            (0x9F, "DRIVER_POWER_STATE_FAILURE", "driver_power"),
            (0xEF, "CRITICAL_PROCESS_DIED", "critical_process"),
            (0x50, "PAGE_FAULT_IN_NONPAGED_AREA", "memory_corruption"),
            (
                0xFC,
                "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
                "driver_fault",
            ),
            (
                0xCE,
                "DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS",
                "driver_fault",
            ),
            (0x1A, "MEMORY_MANAGEMENT", "memory_corruption"),
            (0x3B, "SYSTEM_SERVICE_EXCEPTION", "driver_fault"),
            (0xD1, "DRIVER_IRQL_NOT_LESS_OR_EQUAL", "driver_fault"),
            (0x7E, "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "driver_fault"),
        ] {
            assert_eq!(bugcheck_name(code), Some(name), "0x{:X}", code);
            assert_eq!(bugcheck_category(code), cat, "0x{:X}", code);
        }
        assert_eq!(bugcheck_label(0x101), "0x101 CLOCK_WATCHDOG_TIMEOUT");
        assert_eq!(
            bugcheck_label(0x1000_007E),
            "0x1000007E SYSTEM_THREAD_EXCEPTION_NOT_HANDLED_M"
        );
        assert_eq!(bugcheck_category(0x1000_007E), "driver_fault");
        assert_eq!(
            bugcheck_label(0xDEAD_DEAD),
            "0xDEADDEAD MANUALLY_INITIATED_CRASH1"
        );
        assert_eq!(bugcheck_category(0xDEAD_DEAD), "manual");
        assert_eq!(bugcheck_label(0x4242), "0x4242");
        assert_eq!(bugcheck_category(0x4242), "unknown_bugcheck");
    }

    #[test]
    fn groups_one_boot_into_one_crash() {
        let events: Vec<LogEvent> = [WER_1001, EL_6008, KP_41]
            .iter()
            .map(|x| parse_event_xml(x).unwrap())
            .collect();
        let crashes = group_crashes(&events);
        assert_eq!(crashes.len(), 1);
        let c = &crashes[0];
        assert!(c.is_bugcheck());
        assert_eq!(c.bugcheck, Some(0x101));
        assert_eq!(c.params, [6, 0, 0xffff_bc81_4c7e_9180, 4]);
        assert_eq!(c.hung_processor(), Some(4));
        assert_eq!(
            c.dump_path.as_deref(),
            Some(r"C:\WINDOWS\Minidump\121726-11250-01.dmp")
        );
        assert!((c.boot_ts - utc("2026-12-17T10:53:36.866Z")).abs() < 0.01);
        assert!((c.crash_ts.unwrap() - utc("2026-12-17T10:52:49.169Z")).abs() < 0.01);
        assert!(c.has_kernel_power && c.has_unexpected_shutdown && c.has_wer);
        assert!(!c.power_button);
        assert_eq!(c.record_ids.len(), 3);
        assert_eq!(c.label(), "0x101 CLOCK_WATCHDOG_TIMEOUT");
    }

    fn kp41(ts: f64, code: u32) -> LogEvent {
        LogEvent {
            provider: PROVIDER_KERNEL_POWER.to_string(),
            event_id: 41,
            ts,
            data: vec![
                ("BugcheckCode".to_string(), code.to_string()),
                ("BugcheckParameter1".to_string(), "0x1".to_string()),
                ("PowerButtonTimestamp".to_string(), "0".to_string()),
            ],
            ..LogEvent::default()
        }
    }

    fn wer(ts: f64, code: u32, dump: &str) -> LogEvent {
        LogEvent {
            provider: PROVIDER_WER_SYSTEM.to_string(),
            event_id: 1001,
            ts,
            data: vec![
                (
                    "param1".to_string(),
                    format!("0x{:08x} (0x1, 0x2, 0x3, 0x4)", code),
                ),
                ("param2".to_string(), dump.to_string()),
            ],
            ..LogEvent::default()
        }
    }

    #[test]
    fn groups_crash_loops_and_late_or_lone_wer_reports() {
        // Two crashes two minutes apart (crash loop), both WER reports after the second boot:
        // each goes to the boot with the matching bugcheck code.
        let events = vec![
            kp41(1000.0, 0x133),
            kp41(1120.0, 0x9F),
            wer(1130.0, 0x9F, "b.dmp"),
            wer(1400.0, 0x133, "a.dmp"),
        ];
        let crashes = group_crashes(&events);
        assert_eq!(crashes.len(), 2, "{:?}", crashes);
        assert_eq!(crashes[0].bugcheck, Some(0x133));
        assert_eq!(crashes[0].dump_path.as_deref(), Some("a.dmp"));
        assert_eq!(crashes[1].bugcheck, Some(0x9F));
        assert_eq!(crashes[1].dump_path.as_deref(), Some("b.dmp"));

        // A WER report with no boot record at all stands alone.
        let lone = group_crashes(&[wer(7000.0, 0x116, "t.dmp")]);
        assert_eq!(lone.len(), 1);
        assert_eq!(lone[0].bugcheck, Some(0x116));
        assert!(!lone[0].has_kernel_power);
        assert!((lone[0].boot_ts - 7000.0).abs() < 1e-9);

        // No bugcheck in Kernel-Power 41 but WER found a dump: take WER's code.
        let c = &group_crashes(&[kp41(5000.0, 0), wer(5010.0, 0x124, "w.dmp")])[0];
        assert_eq!(c.bugcheck, Some(0x124));
        assert_eq!(c.params, [1, 2, 3, 4]);
        assert_eq!(c.hung_processor(), None);

        // Power loss: code 0, power button pressed.
        let mut off = kp41(9000.0, 0);
        off.data[2].1 = "131234567".to_string();
        let c = &group_crashes(&[off])[0];
        assert_eq!(c.bugcheck, Some(0));
        assert!(!c.is_bugcheck());
        assert!(c.power_button);
        assert_eq!(c.label(), "unexpected shutdown (no bugcheck)");

        // WER more than an hour after the boot belongs to no boot.
        assert_eq!(
            group_crashes(&[kp41(100.0, 0x50), wer(100.0 + 4000.0, 0x50, "x.dmp")]).len(),
            2
        );
    }

    #[test]
    fn tracker_settles_dumps_and_dedupes() {
        let mut t = CrashTracker::default();
        let crashes = group_crashes(&[kp41(1000.0, 0x101)]);
        // Bugcheck 60 s after boot without its WER record: wait.
        assert!(t.pending(&crashes, 1060.0).is_empty());
        assert_eq!(t.query_since(1060.0, 30.0), 1000.0 - QUERY_MARGIN_SEC);
        // After the settle time it is reported without a dump path.
        let ready = t.pending(&crashes, 1000.0 + DUMP_SETTLE_SEC + 1.0);
        assert_eq!(ready.len(), 1);
        t.last_boot_ts = Some(ready[0].boot_ts);
        assert!(t.pending(&crashes, 99_999.0).is_empty());

        // A power loss (no bugcheck expected) is reported right away.
        let mut t2 = CrashTracker::default();
        assert_eq!(t2.pending(&group_crashes(&[kp41(50.0, 0)]), 60.0).len(), 1);
        // The next query only re-reads from shortly before that scan.
        assert_eq!(t2.query_since(1e6, 30.0), 60.0 - QUERY_MARGIN_SEC);
        assert_eq!(
            CrashTracker::default().query_since(1e7, 30.0),
            1e7 - 30.0 * 86400.0
        );
    }

    #[test]
    fn microcode_and_raptor_lake_check() {
        assert_eq!(microcode_revision(&[0x23, 0x01, 0, 0]), Some(0x123));
        assert_eq!(
            microcode_revision(&[0, 0, 0, 0, 0x2B, 0x01, 0, 0]),
            Some(0x12B)
        );
        assert_eq!(microcode_revision(&[1, 2]), None);
        let cpu = |ident: &str, mc: &str| json!({"identifier": ident, "microcode": mc});
        assert!(raptor_lake_microcode_outdated(&cpu(
            "Intel64 Family 6 Model 183 Stepping 1",
            "0x123"
        )));
        assert!(!raptor_lake_microcode_outdated(&cpu(
            "Intel64 Family 6 Model 183 Stepping 1",
            "0x12F"
        )));
        assert!(!raptor_lake_microcode_outdated(&cpu(
            "Intel64 Family 6 Model 186 Stepping 2",
            "0x100"
        )));
    }

    #[test]
    fn xpath_uses_utc_iso_time() {
        let q = crash_query_xpath(utc("2026-12-17T10:00:00Z"));
        assert!(q.contains("TimeCreated[@SystemTime>='2026-12-17T10:00:00.000Z']"));
        assert!(q.contains("EventID=6008"));
    }
}
