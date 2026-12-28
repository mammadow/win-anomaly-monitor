//! Root-cause analysis of recorded events (`explain`), questions about them (`ask`) and the
//! health audit (`diagnose`). All of it is rule-based and works offline; `explain` and `ask`
//! can optionally hand the same data to a language model (see [`call_llm`]).

use crate::config::MonitorConfig;
use crate::detector::pct_str;
use crate::events::{fmt_duration, severity_rank};
use crate::features::{fmt_bytes, get_metric, nanmedian, percentile, MetricMap};
use crate::sampler::unix_now;
use crate::storage::{EventRecord, Storage};
use chrono::{Local, TimeZone};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

pub const SYSTEM_PROMPT: &str = "\
You are a senior Windows 11 systems performance engineer analyzing real-time \
telemetry from `resmon` (a kernel/hardware/UI anomaly monitor).

Rules:
1. Ground every claim strictly in the provided JSON telemetry (event details, \
   concurrent 1 Hz samples, 10 s windows, nearby events, and process attribution).
2. Name the specific executable (`process`), PID, script/service tag, window title, \
   or hardware subsystem responsible.
3. Explain the physical mechanism clearly (e.g. UI message-pump starvation vs \
   synchronous I/O wait vs kernel DPC/ISR storm vs hard-fault pagefile thrashing \
   vs Optimus D3cold wake lock vs handle table growth).
4. Finish with 2-3 concrete, prioritized remediation steps the user can take on Windows.";

fn fmt_ts(ts: f64) -> String {
    Local
        .timestamp_opt(ts as i64, 0)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

fn detail_f64(d: &Value, keys: &[&str]) -> Option<f64> {
    for &k in keys {
        if let Some(v) = d.get(k).and_then(|x| x.as_f64()).filter(|v| v.is_finite()) {
            return Some(v);
        }
    }
    None
}

fn extract_client_names(v: &Value) -> Vec<String> {
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            if let Some(s) = item.as_str() {
                Some(s.to_string())
            } else {
                item.get("name").and_then(|n| n.as_str()).map(|n| {
                    match item.get("sm_util_pct").and_then(|u| u.as_f64()) {
                        Some(u) if u > 0.0 => format!("{} ({:.0}%)", n, u),
                        _ => n.to_string(),
                    }
                })
            }
        })
        .collect()
}

fn memory_pressure_peak(ev: &EventRecord) -> (f64, f64, f64) {
    let d = &ev.details;
    let ram = detail_f64(d, &["ram_pct", "peak_ram_pct"]).unwrap_or(0.0);
    let commit = detail_f64(d, &["commit_pct", "peak_commit_pct"]).unwrap_or(0.0);
    let mut peak = detail_f64(d, &["peak_pct"]).unwrap_or_else(|| ram.max(commit));
    if peak <= 0.0 {
        // Parse fallback from headline e.g. "RAM 72%, commit 97%"
        for part in ev.title.split('%') {
            let digits: String = part
                .chars()
                .rev()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if let Ok(v) = digits.parse::<f64>() {
                peak = peak.max(v);
            }
        }
    }
    (ram, commit, peak)
}

pub fn summarise_samples(samples: &[MetricMap], ref_ts: f64) -> Value {
    if samples.is_empty() {
        return json!({ "count": 0 });
    }
    let cols = [
        "cpu_pct",
        "core_max_pct",
        "dpc_pct",
        "isr_pct",
        "dpc_max_core_pct",
        "ram_pct",
        "commit_pct",
        "disk_read_bps",
        "disk_write_bps",
        "disk_latency_ms",
        "net_sent_bps",
        "net_recv_bps",
        "hard_faults_ps",
        "gpu_util_pct",
        "gpu_power_w",
        "gpu_temp_c",
        "gpu_vram_pct",
        "gpu_clock_mhz",
    ];
    let mut metrics = serde_json::Map::new();
    for col in cols {
        let vals: Vec<f64> = samples
            .iter()
            .map(|s| get_metric(s, col))
            .filter(|v| v.is_finite())
            .collect();
        if vals.is_empty() {
            continue;
        }
        let mean = vals.iter().sum::<f64>() / (vals.len() as f64);
        let p95 = percentile(&vals, 95.0);
        let max = vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        metrics.insert(
            col.to_string(),
            json!({
                "mean": (mean * 100.0).round() / 100.0,
                "p95": (p95 * 100.0).round() / 100.0,
                "max": (max * 100.0).round() / 100.0,
            }),
        );
    }

    let clocks: Vec<f64> = samples
        .iter()
        .map(|s| get_metric(s, "cpu_mhz"))
        .filter(|v| v.is_finite())
        .collect();
    let min = clocks.iter().copied().fold(f64::INFINITY, f64::min);
    let max = clocks.iter().copied().fold(0.0, f64::max);
    // Up to version 4.3 it was always the nominal clock.
    if max > min {
        let mean = clocks.iter().sum::<f64>() / clocks.len() as f64;
        metrics.insert(
            "cpu_mhz".to_string(),
            json!({ "min": min.round(), "mean": mean.round(), "max": max.round() }),
        );
    }

    let mut gpu_transitions = Vec::new();
    let mut prev_awake: Option<bool> = None;
    for s in samples {
        let awake_v = get_metric(s, "gpu_awake");
        if !awake_v.is_finite() {
            continue;
        }
        let cur = awake_v >= 0.5;
        if let Some(prev) = prev_awake {
            if prev != cur {
                let rel = get_metric(s, "ts") - ref_ts;
                gpu_transitions.push(format!(
                    "{} at {:+.1}s",
                    if cur { "woke up" } else { "powered off" },
                    rel
                ));
            }
        }
        prev_awake = Some(cur);
    }

    let t0 = get_metric(&samples[0], "ts");
    let t1 = get_metric(&samples[samples.len() - 1], "ts");
    json!({
        "count": samples.len(),
        "span_sec": ((t1 - t0).max(0.0) * 10.0).round() / 10.0,
        "metrics": Value::Object(metrics),
        "gpu_transitions": gpu_transitions,
    })
}

pub fn summarise_windows(windows: &[MetricMap]) -> Value {
    if windows.is_empty() {
        return json!({ "count": 0 });
    }
    let scores: Vec<f64> = windows
        .iter()
        .map(|w| get_metric(w, "score"))
        .filter(|v| v.is_finite())
        .collect();
    let anom_count = windows
        .iter()
        .filter(|w| get_metric(w, "anomalous") >= 0.5)
        .count();
    let peak_score = if scores.is_empty() {
        Value::Null
    } else {
        let m = scores.iter().copied().fold(0.0f64, f64::max);
        json!((m * 100.0).round() / 100.0)
    };
    let median_score = if scores.is_empty() {
        Value::Null
    } else {
        json!((nanmedian(&scores) * 100.0).round() / 100.0)
    };
    json!({
        "count": windows.len(),
        "anomalous_windows": anom_count,
        "peak_score": peak_score,
        "median_score": median_score,
    })
}

pub fn event_record_to_json(ev: &EventRecord) -> Value {
    let dur = (ev.ts_end - ev.ts).max(0.0);
    json!({
        "id": ev.id,
        "time": fmt_ts(ev.ts),
        "ts": ev.ts,
        "ts_end": ev.ts_end,
        "duration_sec": (dur * 10.0).round() / 10.0,
        "kind": ev.kind,
        "severity": ev.severity,
        "title": ev.title,
        "details": ev.details,
    })
}

/// Assemble a self-contained forensic packet around a specific (or latest) event.
pub fn build_event_context(
    storage: &Storage,
    cfg: &MonitorConfig,
    event_id: Option<i64>,
    kind: Option<&str>,
) -> Option<Value> {
    let ev = if let Some(id) = event_id {
        storage.get_event(id)?
    } else {
        storage.latest_event(kind)?
    };

    let pad = (cfg.ai_context_minutes.max(1) as f64) * 60.0;
    let t0 = ev.ts;
    let t1 = ev.ts_end.max(t0);

    // Bounded on both sides: an old event must not have its neighbours crowded out by newer ones.
    let nearby_raw = storage.query_events_between(t0 - pad, t1 + pad, 50);
    let nearby: Vec<Value> = nearby_raw
        .into_iter()
        .filter(|e| e.id != ev.id)
        .take(15)
        .map(|e| {
            json!({
                "id": e.id,
                "time": fmt_ts(e.ts),
                "offset_sec": ((e.ts - t0) * 10.0).round() / 10.0,
                "duration_sec": (((e.ts_end - e.ts).max(0.0)) * 10.0).round() / 10.0,
                "kind": e.kind,
                "severity": e.severity,
                "title": e.title,
            })
        })
        .collect();

    let samples = storage.query_samples(t0 - 120.0, t1 + 60.0, 300);
    let windows = storage.query_windows_range(t0 - 600.0, t1 + 120.0);

    let mut live_state = Value::Null;
    let state_path = cfg.state_path();
    if state_path.exists() && (unix_now() - t1).abs() < 1800.0 {
        if let Ok(txt) = std::fs::read_to_string(&state_path) {
            if let Ok(st) = serde_json::from_str::<Value>(&txt) {
                live_state = json!({
                    "summary": st.get("summary").cloned().unwrap_or(Value::Null),
                    "activity": st.get("activity").cloned().unwrap_or(Value::Null),
                    "responsiveness": st.get("responsiveness").cloned().unwrap_or(Value::Null),
                });
            }
        }
    }

    Some(json!({
        "event": event_record_to_json(&ev),
        "nearby_events": nearby,
        "sample_summary": summarise_samples(&samples, t0),
        "window_summary": summarise_windows(&windows),
        "live_state": live_state,
    }))
}

/// Deterministic offline root-cause analyzer covering all event kinds.
pub fn offline_explain_event(ctx: &Value, question: Option<&str>) -> String {
    let ev = &ctx["event"];
    let d = &ev["details"];
    let kind = ev["kind"].as_str().unwrap_or("unknown");
    let sev = ev["severity"].as_str().unwrap_or("info").to_uppercase();
    let dur = ev["duration_sec"].as_f64().unwrap_or(0.0);
    let samples = &ctx["sample_summary"]["metrics"];
    let nearby = ctx["nearby_events"].as_array().cloned().unwrap_or_default();

    let mut lines = vec![
        format!(
            "Event #{}: {} [{}] at {} (duration: {})",
            ev["id"].as_i64().unwrap_or(0),
            kind,
            sev,
            ev["time"].as_str().unwrap_or(""),
            fmt_duration(dur)
        ),
        format!("Headline: {}", ev["title"].as_str().unwrap_or("")),
        String::new(),
    ];

    let mut root_cause = Vec::new();
    let mut evidence = Vec::new();
    let mut actions = Vec::new();

    match kind {
        "ui_freeze" => {
            let src_raw = d
                .get("source")
                .or_else(|| d.get("scope"))
                .and_then(|v| v.as_str())
                .unwrap_or("foreground");
            let src = match src_raw {
                "desktop" => "taskbar",
                "display" => "compositor",
                other => other,
            };
            let proc_name = d["process"].as_str().unwrap_or("unknown process");
            let pid = d["pid"].as_u64().unwrap_or(0);
            let peak_ms = detail_f64(d, &["max_latency_ms"])
                .or_else(|| detail_f64(d, &["longest_stall_sec"]).map(|s| s * 1000.0))
                .unwrap_or(dur * 1000.0);

            let has_dgpu_wake = d["dgpu_transitions"]
                .as_array()
                .map(|arr| {
                    arr.iter().any(|t| {
                        t["dgpu"]
                            .as_str()
                            .map(|s| s.contains("woke"))
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
                || ctx["sample_summary"]["gpu_transitions"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .any(|t| t.as_str().map(|s| s.contains("woke")).unwrap_or(false))
                    })
                    .unwrap_or(false);

            let around = &d["around"];
            let conc = &d["concurrent"];
            let cause = d["cause"].as_str().unwrap_or_else(|| {
                if has_dgpu_wake {
                    "dgpu_wake_latency"
                } else if d["dpc_isr_spike"].as_bool().unwrap_or(false) {
                    "dpc_storm"
                } else if around["monitor_loop_gap_sec"].as_f64().unwrap_or(0.0) >= 2.0 {
                    "scheduler_starvation"
                } else if around["commit_max_pct"].as_f64().unwrap_or(0.0) >= 90.0 {
                    "memory_paging"
                } else {
                    "unclassified"
                }
            });
            let v3_clues: Vec<&str> = d["clues"]
                .as_array()
                .map(|arr| arr.iter().filter_map(|c| c.as_str()).collect())
                .unwrap_or_default();
            let cause_exp = d["cause_explanation"]
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| {
                    if !v3_clues.is_empty() {
                        v3_clues.join("; ")
                    } else if has_dgpu_wake {
                        "NVIDIA discrete GPU PCIe D3cold -> D0 wake transition stalled message/display path".to_string()
                    } else {
                        "transient UI message-pump stall".to_string()
                    }
                });

            let target_desc = match src {
                "taskbar" => "Windows Shell (`explorer.exe` taskbar)".to_string(),
                "compositor" => "Desktop Window Manager (`dwm.exe`)".to_string(),
                "scheduler" => "OS Kernel Thread Scheduler".to_string(),
                _ => format!("`{}` (PID {})", proc_name, pid),
            };
            root_cause.push(format!(
                "{} stopped pumping window messages for {:.0} ms (total episode {}).",
                target_desc,
                peak_ms,
                fmt_duration(dur)
            ));
            root_cause.push(format!(
                "Primary mechanism classified as `{}`: {}.",
                cause, cause_exp
            ));

            let app_cores_opt = conc["stalled_proc_cores"]
                .as_f64()
                .or_else(|| d["app_cpu_sec"].as_f64().map(|c| c / dur.max(0.25)));
            if let Some(sc) = app_cores_opt {
                if sc >= 0.7 {
                    evidence.push(format!(
                        "`{}` consumed {:.2} CPU cores during the stall: its UI thread was executing a tight synchronous loop.",
                        proc_name, sc
                    ));
                } else if sc < 0.05 {
                    evidence.push(format!(
                        "`{}` used ~0 CPU during the stall: its UI thread was blocked waiting on an OS lock, synchronous disk/network I/O, or cross-process COM/IPC call.",
                        proc_name
                    ));
                }
            }
            if conc.is_object() {
                let hf = conc["hard_faults_ps"].as_f64().unwrap_or(0.0);
                let hf_str = if hf >= 10.0 {
                    format!(", Hard faults {:.0}/s", hf)
                } else {
                    String::new()
                };
                evidence.push(format!(
                    "Concurrent system telemetry: CPU {:.0}% (busiest core {:.0}%), DPC {:.1}% + ISR {:.1}%, RAM {:.0}%, Commit {:.0}%{}, Disk {:.1}R/{:.1}W MB/s{}, GPU {:.0}%.",
                    conc["cpu_pct"].as_f64().unwrap_or(0.0),
                    conc["core_max_pct"].as_f64().unwrap_or(0.0),
                    conc["dpc_pct"].as_f64().unwrap_or(0.0),
                    conc["isr_pct"].as_f64().unwrap_or(0.0),
                    conc["ram_pct"].as_f64().unwrap_or(0.0),
                    conc["commit_pct"].as_f64().unwrap_or(0.0),
                    hf_str,
                    conc["disk_read_mb_s"].as_f64().unwrap_or(0.0),
                    conc["disk_write_mb_s"].as_f64().unwrap_or(0.0),
                    conc["disk_latency_ms"]
                        .as_f64()
                        .map(|ms| format!(" at {:.1} ms per request", ms))
                        .unwrap_or_default(),
                    conc["gpu_util_pct"].as_f64().unwrap_or(0.0),
                ));
            } else if around.is_object() {
                evidence.push(format!(
                    "Concurrent system telemetry: CPU max {:.0}% (busiest core {:.0}%), DPC {:.2}% + ISR {:.2}%, RAM {:.0}%, Commit {:.0}%, Disk {} R / {} W, GPU {:.0}%.",
                    around["cpu_max_pct"].as_f64().unwrap_or(0.0),
                    around["busiest_core_pct"].as_f64().unwrap_or(0.0),
                    around["dpc_max_pct"].as_f64().unwrap_or(0.0),
                    around["isr_max_pct"].as_f64().unwrap_or(0.0),
                    around["ram_max_pct"].as_f64().unwrap_or(0.0),
                    around["commit_max_pct"].as_f64().unwrap_or(0.0),
                    around["disk_read_max"].as_str().unwrap_or("0 B/s"),
                    around["disk_write_max"].as_str().unwrap_or("0 B/s"),
                    around["gpu_util_max_pct"].as_f64().unwrap_or(0.0),
                ));
            }
            let also: Vec<String> = d["affected"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|a| {
                    let who = match a["source"].as_str().unwrap_or("") {
                        "compositor" => "dwm.exe",
                        _ => a["process"].as_str().unwrap_or("?"),
                    };
                    format!(
                        "`{}` ({}, `{}`)",
                        who,
                        fmt_duration(a["duration_sec"].as_f64().unwrap_or(0.0)),
                        a["cause"].as_str().unwrap_or("unknown")
                    )
                })
                .collect();
            if !also.is_empty() {
                evidence.push(format!("Frozen at the same time: {}.", also.join(", ")));
            }
            match cause {
                "dgpu_wake_latency" => {
                    actions.push(format!(
                        "Set `{}` to 'Power saving' (integrated GPU) in Windows Settings -> System -> Display -> Graphics if it does not require dedicated 3D acceleration.",
                        proc_name
                    ));
                }
                "gpu_driver_reset" => {
                    actions.push("The graphics card stopped responding for a moment and its driver restarted it; nothing can be drawn during that time. Look at the `device_error` event of the same minute for the details.".to_string());
                    actions.push("If it repeats, install the current graphics driver, undo any GPU tuning, and run fewer programs at once that need a lot of video memory.".to_string());
                }
                "disk_error" => {
                    actions.push("A disk failed to read or write at that moment, and the program had to wait for it. Look at the `device_error` event of the same minute: it names the disk.".to_string());
                    actions.push("Back up that disk before anything else, then check its health, cable and port.".to_string());
                }
                "scheduler_starvation" => {
                    actions.push("Not even a thread with high priority got to run, so the reason lies below the programs: drivers or the firmware. Update the BIOS and the chipset, graphics, network and storage drivers.".to_string());
                    actions.push("If the CPU load was near 100% (`concurrent.cpu_pct`), look for a program with real-time priority in `concurrent.activity.top_cpu`.".to_string());
                }
                "cpu_saturation" => {
                    actions.push("Other programs used all processors (`concurrent.activity.top_cpu`). Let heavy background jobs use fewer workers, or lower their priority (Task Manager → Details → Set priority → Below normal).".to_string());
                }
                "dpc_storm" => {
                    actions.push("Update network (Wi-Fi/Ethernet), GPU, and storage NVMe drivers; high DPC/ISR latency preempts user-mode threads.".to_string());
                    actions.push("Disable PCIe Link State Power Management or USB selective suspend if stalls correlate with device wakeups.".to_string());
                }
                "memory_paging" => {
                    actions.push("Close or restart top memory-consuming processes so Windows stops paging active UI working sets to disk.".to_string());
                }
                "disk_io_stall" => {
                    actions.push("The disk itself answered slowly (`concurrent.disk_latency_ms`). See which process caused the load in `concurrent.activity.top_io`.".to_string());
                    actions.push("If requests take this long under little load, check the drive's health (SMART) and its firmware version with the manufacturer's tool.".to_string());
                }
                "graphics_driver_wait" => {
                    actions.push("The thread was waiting inside the graphics driver. Update the GPU driver, or go back to the laptop maker's version if this started after an update.".to_string());
                    actions.push(format!(
                        "On a laptop with two GPUs, set `{}` to 'Power saving' in Settings → System → Display → Graphics if it does not need the discrete GPU: waking that GPU up takes time.",
                        proc_name
                    ));
                }
                "page_in" => {
                    actions.push(format!(
                        "Part of `{}` had been moved out of RAM and had to be read back. Once after a long idle time is normal; if it repeats, free some memory (`concurrent.activity.top_memory`).",
                        proc_name
                    ));
                }
                "sync_file_io" => {
                    actions.push(format!(
                        "`{}` opens or reads files on its UI thread. Check whether they are on a network share, a cloud folder or a drive that has gone to sleep, and whether an antivirus scan was running.",
                        proc_name
                    ));
                }
                "device_call" => {
                    actions.push("A device or its driver answered late. Look for errors in Device Manager, and unplug USB devices one at a time to find the one responsible.".to_string());
                }
                "waiting_on_process" => {
                    actions.push("The process named in the cause kept this window waiting. Update or restart that one; the frozen program is only its victim.".to_string());
                }
                "waiting_on_own_thread" | "thread_sleeping" => {
                    actions.push(format!(
                        "This is a problem in `{}` itself. Update it, and if it continues send its developer the captured stack (`resmon report -v`).",
                        proc_name
                    ));
                }
                "thread_suspended" => {
                    actions.push("Something paused the program: Windows does this to Store apps in the background, otherwise look for a debugger, a security tool or a \"game booster\".".to_string());
                }
                "gpu_compositor_stall" => {
                    actions.push("Check GPU driver stability or press Win+Ctrl+Shift+B to reset the display driver if DWM stalls recur.".to_string());
                }
                "win32k_lock" => {
                    actions.push("This app was a victim: another thread held the window manager's global (win32k) lock. In `hang_capture.lock_census`, `kernel_busy` names threads that were executing in the kernel during the stall (likeliest holders), `lock_waiters` the other apps frozen with it.".to_string());
                    actions.push("Typical holders are display reconfiguration (refresh-rate/mode changes, hybrid-GPU switches), power-plan switches, and apps that poll display/monitor settings; compare the stall time against charger plug/unplug and dGPU wake events.".to_string());
                }
                "power_source_change" => {
                    actions.push("The stall coincided with an AC/battery switch. If you did not plug or unplug the charger, reseat the cable or try another charger/port: a flickering connection repeats the power-plan switch every time.".to_string());
                    actions.push("If the panel changes refresh rate on battery (Settings → Display → Advanced display → Dynamic refresh rate, or the GPU control panel), keeping one rate avoids a display mode change on every switch.".to_string());
                }
                _ => {
                    actions.push(format!(
                        "If `{}` freezes repeatedly, check its extensions/plugins or add it to `ignore_processes` in `config.toml` if expected during heavy loads.",
                        proc_name
                    ));
                }
            }
        }
        "system_crash" => {
            let cause = d["cause"].as_str().unwrap_or("unexpected_shutdown");
            let is_bugcheck = d["bugcheck"].as_bool().unwrap_or(false);
            let when = d["crash_time"].as_str().unwrap_or("");
            if is_bugcheck {
                root_cause.push(format!(
                    "Windows stopped with bugcheck {} {} at {}.",
                    d["bugcheck_hex"].as_str().unwrap_or("?"),
                    d["bugcheck_name"].as_str().unwrap_or(""),
                    when
                ));
            } else {
                root_cause.push(format!(
                    "Windows restarted at {} without a clean shutdown and recorded no bugcheck (the session ended around {}).",
                    d["boot_time"].as_str().unwrap_or("?"),
                    when
                ));
            }
            if let Some(expl) = d["cause_explanation"].as_str() {
                root_cause.push(format!("Likely cause: {}.", expl));
            }

            if let Some(params) = d["bugcheck_params"].as_array() {
                let p: Vec<&str> = params.iter().filter_map(|v| v.as_str()).collect();
                evidence.push(format!("Bugcheck parameters: {}.", p.join(", ")));
            }
            let hung_cpu = d["hung_processor"].as_u64();
            if let Some(n) = hung_cpu {
                evidence.push(format!("Hung processor (parameter 4): logical CPU {}.", n));
            }
            match d["dump_path"].as_str() {
                Some(p) => evidence.push(format!(
                    "Dump file: {} (reading it needs an elevated WinDbg).",
                    p
                )),
                None if is_bugcheck => evidence.push(
                    "WER reported no dump file (dump writing failed or is turned off).".to_string(),
                ),
                None => {}
            }
            let ls = &d["last_seen"];
            if ls.is_object() {
                let mut parts = Vec::new();
                if let Some(c) = ls["cpu_pct"].as_object() {
                    parts.push(format!(
                        "CPU mean {:.0}% / max {:.0}%",
                        c.get("mean").and_then(|v| v.as_f64()).unwrap_or(0.0),
                        c.get("max").and_then(|v| v.as_f64()).unwrap_or(0.0)
                    ));
                }
                if let Some(r) = ls["ram_pct"].as_f64() {
                    parts.push(format!("RAM {:.0}%", r));
                }
                if let Some(x) = ls["dpc_isr_pct"]["max"].as_f64() {
                    parts.push(format!("DPC/ISR max {:.1}%", x));
                }
                match ls["on_ac"].as_bool() {
                    Some(true) => parts.push("on AC".to_string()),
                    Some(false) => parts.push(match ls["battery_pct"].as_f64() {
                        Some(b) => format!("on battery ({:.0}%)", b),
                        None => "on battery".to_string(),
                    }),
                    None => {}
                }
                if let Some(g) = ls["gpu_awake"].as_bool() {
                    parts.push(if g { "dGPU awake" } else { "dGPU asleep" }.to_string());
                }
                if let Some(fg) = ls["foreground"].as_str() {
                    parts.push(format!("foreground {}", fg));
                }
                let top: Vec<&str> = ls["top_cpu"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                if !top.is_empty() {
                    parts.push(format!("top CPU {}", top.join(", ")));
                }
                evidence.push(format!(
                    "Last seen by resmon ({} {}, {}s before the crash): {}.",
                    ls["samples"].as_u64().unwrap_or(0),
                    ls["source"].as_str().unwrap_or("samples"),
                    ls["gap_sec"].as_f64().unwrap_or(0.0).round(),
                    if parts.is_empty() {
                        "no metrics".to_string()
                    } else {
                        parts.join(", ")
                    }
                ));
            } else {
                evidence.push("resmon recorded nothing in the 10 minutes before the crash (it was not running, or the system was asleep).".to_string());
            }
            if let Some(evs) = d["events_before"].as_array().filter(|a| !a.is_empty()) {
                let list: Vec<String> = evs
                    .iter()
                    .map(|e| {
                        format!(
                            "#{} {} ({:+.0}s)",
                            e["id"].as_i64().unwrap_or(0),
                            e["kind"].as_str().unwrap_or(""),
                            e["offset_sec"].as_f64().unwrap_or(0.0)
                        )
                    })
                    .collect();
                evidence.push(format!(
                    "Events in the 5 minutes before: {}.",
                    list.join(", ")
                ));
            }
            if let Some(name) = d["cpu"]["name"].as_str() {
                evidence.push(format!(
                    "CPU: {} (microcode {}).",
                    name,
                    d["cpu"]["microcode"].as_str().unwrap_or("unknown")
                ));
            }

            let factors: Vec<&str> = d["factors"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                .unwrap_or_default();
            match cause {
                "cpu_watchdog" => {
                    let n = hung_cpu
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "N".to_string());
                    actions.push(format!(
                        "A minidump rarely holds the hung CPU's state. With a kernel memory dump (System Properties → Advanced → Startup and Recovery), WinDbg `!analyze -v`, then `~{}s` and `k`, shows what logical CPU {} was running.",
                        n, n
                    ));
                    actions.push("Update the BIOS from the laptop vendor (CPU microcode, ACPI/EC firmware) and undo any CPU tuning (undervolt or overclock in XTU, ThrottleStop or the vendor's gaming app). 0x101 at light load points to CPU/firmware instability more than to load.".to_string());
                    if factors.contains(&"old_microcode") {
                        actions.push(format!(
                            "The loaded microcode ({}) is older than Intel's Raptor Lake stability microcode (0x129 and later); only a BIOS update from the vendor brings it.",
                            d["cpu"]["microcode"].as_str().unwrap_or("?")
                        ));
                    }
                    actions.push("Compare the hung CPU index across crashes: the same index every time points at one physical core (hardware); changing indices point at firmware, power delivery or a driver.".to_string());
                }
                "hardware_error" => {
                    actions.push("In Event Viewer → Windows Logs → System, look for WHEA-Logger events at the crash time (ids 18, 19, 47): they name the failing unit (processor core, cache, bus/interconnect, PCIe device, memory).".to_string());
                    actions.push("Reset CPU/RAM tuning (undervolt, overclock, XMP) to defaults, check temperatures under load, and update the BIOS (CPU microcode).".to_string());
                    if factors.contains(&"old_microcode") {
                        actions.push(format!(
                            "The loaded microcode ({}) is older than Intel's Raptor Lake stability microcode (0x129 and later); only a BIOS update from the vendor brings it.",
                            d["cpu"]["microcode"].as_str().unwrap_or("?")
                        ));
                    }
                }
                "dpc_watchdog" => {
                    actions.push("Run `!analyze -v` on the dump: for 0x133 it names the driver whose DPC ran too long.".to_string());
                    actions.push("Update storage (NVMe / Intel RST), network (Wi-Fi/Ethernet), GPU and audio drivers; `dpc_storm` events before the crash show whether interrupt load was building up.".to_string());
                }
                "gpu_driver" => {
                    actions.push("Clean-install current graphics drivers for both GPUs (Intel iGPU and NVIDIA dGPU) from the vendors: display-stack bugchecks (0x116/0x117/0x119/0x10E/0x113) come from dxgkrnl and the GPU driver.".to_string());
                    actions.push("If crashes follow dGPU wake/sleep or display mode changes, check `ui_freeze` and GPU events just before it and try a fixed refresh rate / dGPU-only (MUX) mode to see whether the switching is the trigger.".to_string());
                }
                "driver_power" => {
                    actions.push("Run `!analyze -v` on the dump: for 0x9F it names the device whose driver held the power request.".to_string());
                    actions.push("Update chipset, Intel Management Engine, Wi-Fi/Bluetooth and GPU drivers; as a workaround turn off Fast Startup and USB selective suspend.".to_string());
                }
                "driver_fault" => {
                    actions.push("Run `!analyze -v` on the dump in WinDbg: `MODULE_NAME` / `IMAGE_NAME` names the faulting driver; update or remove it (recent drivers, anti-cheat, VPN and security software are frequent culprits).".to_string());
                    actions.push("If the faulting module differs between crashes, suspect memory instead: test RAM with `mdsched.exe` or MemTest86.".to_string());
                }
                "memory_corruption" => {
                    actions.push("Test RAM (Windows Memory Diagnostic `mdsched.exe` or MemTest86) with XMP/EXPO turned off.".to_string());
                    actions.push("If RAM passes, run Driver Verifier on non-Microsoft drivers (`verifier`, then `verifier /reset` afterwards) to catch the driver that corrupts memory.".to_string());
                }
                "storage_io" => {
                    actions.push("Check SSD health (vendor tool, or `Get-PhysicalDisk | Get-StorageReliabilityCounter` in PowerShell), update NVMe firmware and the storage driver, then run `chkdsk C: /scan`.".to_string());
                }
                "critical_process" => {
                    actions.push("Run `sfc /scannow` and `DISM /Online /Cleanup-Image /RestoreHealth`; check the Application log around the crash time for the process that died.".to_string());
                    actions.push("Run a full malware scan: security software that is tampered with, or malware, can kill critical processes.".to_string());
                }
                "manual" => {
                    actions
                        .push("This crash was triggered on purpose; nothing to fix.".to_string());
                }
                "unexpected_shutdown" => {
                    actions.push("No bugcheck was written: the machine lost power or was forced off. If you held the power button because it had frozen, investigate the freeze (the `ui_freeze` / `dpc_storm` events and last-seen metrics above).".to_string());
                    actions.push("Otherwise check the charger and battery (sudden power loss) and temperatures (thermal shutdown).".to_string());
                }
                _ => {
                    actions.push("Run `!analyze -v` on the dump in WinDbg to identify the faulting driver or component.".to_string());
                }
            }
        }
        "dpc_storm" => {
            let peak = d["peak_pct"].as_f64().unwrap_or(0.0);
            let core = d["dpc_max_core_pct"].as_f64().unwrap_or(0.0);
            root_cause.push(format!(
                "Kernel Deferred Procedure Calls (DPC) + Interrupt Service Routines (ISR) consumed {:.1}% of total CPU ({:.1}% on the busiest core).",
                peak, core
            ));
            root_cause.push(
                if ev["severity"] == "info" {
                    "The load sat on one core that still had time for normal threads: at most brief hitches in audio or input handled on that core."
                } else {
                    "Interrupt handlers run above all normal thread priorities, so mouse input, audio buffers and window messages on the affected cores wait for them."
                }
                .to_string(),
            );
            if let Some(b) = d["longest_burst_sec"].as_f64() {
                evidence.push(format!("Longest uninterrupted burst: {}.", fmt_duration(b)));
            }
            let disk = d["peak_disk_mb_s"].as_f64().unwrap_or(0.0);
            let net = d["peak_net_mb_s"].as_f64().unwrap_or(0.0);
            if disk >= 50.0 || net >= 10.0 {
                evidence.push(format!(
                    "At the same time: disk I/O up to {:.0} MB/s, network up to {:.0} MB/s.",
                    disk, net
                ));
            }
            if let Some(drivers) = d["loaded_third_party_drivers"].as_array() {
                let drv_list: Vec<&str> = drivers.iter().filter_map(|v| v.as_str()).collect();
                if !drv_list.is_empty() {
                    evidence.push(format!(
                        "Loaded non-inbox kernel drivers: {}.",
                        drv_list.join(", ")
                    ));
                }
            }
            actions.push("Find the driver: record a trace while it happens (`wpr -start CPU`, then `wpr -stop dpc.etl`) and open it in Windows Performance Analyzer under DPC/ISR.".to_string());
            actions.push(if disk >= 50.0 && net < 10.0 {
                "The load came with heavy disk I/O: start with the storage (NVMe/RST/VMD) driver and SSD firmware.".to_string()
            } else if net >= 10.0 && disk < 50.0 {
                "The load came with network traffic: start with the Wi-Fi/Ethernet driver and any VPN or packet-filter driver.".to_string()
            } else {
                "Update network adapter, GPU (`nvlddmkm.sys`), and chipset drivers.".to_string()
            });
            actions.push(
                "On a dock or USB hub, test whether unplugging it stops the spikes.".to_string(),
            );
        }
        "memory_pressure" => {
            let mut ram = detail_f64(d, &["ram_pct", "peak_ram_pct"])
                .or_else(|| samples["ram_pct"]["max"].as_f64())
                .unwrap_or(0.0);
            let mut commit = detail_f64(d, &["commit_pct", "peak_commit_pct"])
                .or_else(|| samples["commit_pct"]["max"].as_f64())
                .unwrap_or(0.0);
            if ram == 0.0 && commit == 0.0 {
                let title = ev["title"].as_str().unwrap_or("");
                if let Some(r_idx) = title.find("RAM ") {
                    if let Ok(v) = title[r_idx + 4..]
                        .split('%')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .parse::<f64>()
                    {
                        ram = v;
                    }
                }
                if let Some(c_idx) = title.find("commit ") {
                    if let Ok(v) = title[c_idx + 7..]
                        .split('%')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .parse::<f64>()
                    {
                        commit = v;
                    }
                }
            }
            let peak = detail_f64(d, &["peak_pct"]).unwrap_or_else(|| ram.max(commit));
            let ram_peak = samples["ram_pct"]["max"]
                .as_f64()
                .map(|v| v.max(ram))
                .unwrap_or(ram);
            let commit_peak = samples["commit_pct"]["max"]
                .as_f64()
                .map(|v| v.max(commit))
                .unwrap_or_else(|| {
                    if commit > ram {
                        peak.max(commit)
                    } else {
                        commit
                    }
                });
            let hf = detail_f64(d, &["peak_hard_faults_ps"])
                .or_else(|| samples["hard_faults_ps"]["max"].as_f64())
                .unwrap_or(0.0);
            let commit_bound = commit_peak >= 90.0 && ram_peak < 80.0;
            root_cause.push(format!(
                "System physical RAM ({:.1}%) or virtual commit charge ({:.1}%, peak {:.1}%) crossed safety thresholds for {}.",
                ram, commit, peak, fmt_duration(dur)
            ));
            if commit_bound {
                root_cause.push(
                    "Commit-limit starvation detected: virtual commit approached 100% while physical RAM still had free headroom (typically caused by a small initial Windows pagefile under heavy virtual reservations)."
                        .to_string(),
                );
                if hf >= 50.0 {
                    root_cause.push(format!(
                        "Elevated disk-backed hard page faults observed ({:.0}/s, combining memory-mapped file reads and paging).",
                        hf
                    ));
                }
            } else if hf >= 50.0 {
                root_cause.push(format!(
                    "Swap thrashing confirmed: system experienced {:.0} hard page faults/sec while paging memory to/from disk.",
                    hf
                ));
            }
            if let Some(top_mem) = d["top_memory"].as_array() {
                let fmt_list: Vec<String> = top_mem
                    .iter()
                    .take(5)
                    .map(|p| {
                        let extra = if let Some(h) = p.get("handles").and_then(|v| v.as_i64()) {
                            format!(", {} handles", h)
                        } else {
                            String::new()
                        };
                        format!(
                            "{} ({} MB across {} proc{})",
                            p["name"].as_str().unwrap_or("?"),
                            p["private_mb"].as_i64().unwrap_or(0),
                            p["processes"].as_i64().unwrap_or(1),
                            extra
                        )
                    })
                    .collect();
                if !fmt_list.is_empty() {
                    evidence.push(format!("Top memory consumers: {}.", fmt_list.join("; ")));
                }
            }
            actions.push(
                "Close or cap worker counts for the largest memory consumers listed above."
                    .to_string(),
            );
            if commit_bound {
                actions.push(match (d["ram_gb"].as_f64(), d["page_file_gb"].as_f64()) {
                    (Some(ram_gb), Some(page_gb)) => page_file_advice(ram_gb, page_gb),
                    _ => "Increase the Windows pagefile initial/max size (e.g. 16384–32768 MB on your NVMe C: drive) so Commit Limit does not starve while physical RAM is free."
                        .to_string(),
                });
            } else {
                actions.push("Ensure Windows pagefile is system-managed on a fast NVMe drive with at least 15 GB free space.".to_string());
            }
        }
        "anomaly" => {
            let score = d["peak_score"].as_f64().unwrap_or(0.0);
            if let Some(rarity) = d["rarity_pct"].as_f64() {
                root_cause.push(format!(
                    "Adaptive kNN detector flagged a resource regime rarer than {} of your historical baseline (peak LOF score {:.2}).",
                    pct_str(rarity / 100.0),
                    score
                ));
            } else if let Some(r_str) = d["rarity"].as_str() {
                root_cause.push(format!(
                    "Adaptive kNN detector flagged a resource regime ({}, peak score {:.2}).",
                    r_str, score
                ));
            } else {
                root_cause.push(format!(
                    "Adaptive kNN detector flagged an unusual resource regime (peak LOF score {:.2}).",
                    score
                ));
            }
            let feats_arr = d
                .get("deviated_features")
                .or_else(|| d.get(" deviated_features"))
                .or_else(|| d.get("why"))
                .and_then(|v| v.as_array());
            if let Some(feats) = feats_arr {
                for f in feats {
                    if let Some(txt) = f["text"].as_str() {
                        let units = f["units_off"].as_f64().unwrap_or(0.0);
                        if units > 0.0 {
                            evidence.push(format!(
                                "Deviated metric: {} (+{} meaningful units above similar historical moments).",
                                txt, units
                            ));
                        } else {
                            evidence.push(format!("Deviated metric: {}.", txt));
                        }
                    }
                }
            }
            let top_cpu_arr = d["activity"]["top_cpu"]
                .as_array()
                .or_else(|| d["top_cpu"].as_array());
            if let Some(top_cpu) = top_cpu_arr {
                if !top_cpu.is_empty() {
                    let s: Vec<String> = top_cpu
                        .iter()
                        .take(3)
                        .map(|c| {
                            let cores = detail_f64(c, &["cores", "avg_cores"]).unwrap_or(0.0);
                            format!(
                                "{} ({:.1} cores, {} MB)",
                                c["name"].as_str().unwrap_or("?"),
                                cores,
                                c["private_mb"].as_i64().unwrap_or(0)
                            )
                        })
                        .collect();
                    evidence.push(format!("Concurrent top CPU processes: {}.", s.join(", ")));
                }
            }
            let top_io_arr = d["activity"]["top_io"]
                .as_array()
                .or_else(|| d["top_io"].as_array());
            if let Some(top_io) = top_io_arr {
                if !top_io.is_empty() {
                    let s: Vec<String> = top_io
                        .iter()
                        .take(3)
                        .map(|c| {
                            if let Some(avg_mb) = c.get("avg_mb_s").and_then(|v| v.as_f64()) {
                                format!(
                                    "{} ({:.1} MB/s)",
                                    c["name"].as_str().unwrap_or("?"),
                                    avg_mb
                                )
                            } else {
                                format!(
                                    "{} ({:.1}R/{:.1}W MB/s)",
                                    c["name"].as_str().unwrap_or("?"),
                                    c["read_mb_s"].as_f64().unwrap_or(0.0),
                                    c["write_mb_s"].as_f64().unwrap_or(0.0)
                                )
                            }
                        })
                        .collect();
                    evidence.push(format!("Concurrent top I/O processes: {}.", s.join(", ")));
                }
            }
            actions.push("Inspect the top CPU/I/O processes above to verify whether this workload was intentional.".to_string());
            actions.push("Run `resmon tune` if you want to adjust `alert_quantile` or `min_consecutive_windows`.".to_string());
        }
        "memory_leak" | "handle_leak" => {
            let proc_name = d["process"].as_str().unwrap_or("unknown");
            let pid = d["pid"].as_u64().unwrap_or(0);
            let hrs = d["hours_observed"].as_f64().unwrap_or(0.0);
            if kind == "memory_leak" {
                root_cause.push(format!(
                    "`{}` (PID {}) exhibited monotonic private memory growth (+{} MB over {} h at {} MB/h, R²={}, now {} MB).",
                    proc_name,
                    pid,
                    d["growth_mb"].as_i64().unwrap_or(0),
                    hrs,
                    d["mb_per_hour"].as_f64().unwrap_or(0.0),
                    d["r2"].as_f64().unwrap_or(0.0),
                    d["private_mb"].as_i64().unwrap_or(0)
                ));
            } else {
                let rate = d["handles_per_hour"].as_i64();
                let rate_str = rate.map(|r| format!(" (+{}/h)", r)).unwrap_or_default();
                root_cause.push(format!(
                    "`{}` (PID {}) holds {} kernel handles{} after {} h of observation.",
                    proc_name,
                    pid,
                    d["handles"].as_i64().unwrap_or(0),
                    rate_str,
                    hrs
                ));
                root_cause.push("Unclosed kernel handles exhaust paged/non-paged kernel pool memory and degrade system-wide handle table lookups.".to_string());
            }
            if is_core_windows_process(proc_name) {
                actions.push(core_process_leak_advice(proc_name));
            } else {
                actions.push(format!(
                    "Restart `{}` (or its Windows service) to immediately reclaim leaked memory/handles.",
                    proc_name
                ));
                actions.push(format!(
                    "Check for updates to `{}` or disable unnecessary OEM background services if it is vendor bloatware.",
                    proc_name
                ));
            }
        }
        "gpu_thermal" | "gpu_battery_drain" | "gpu_awake_on_battery" => {
            let clients = extract_client_names(&d["gpu_clients"]);
            let c_str = if clients.is_empty() {
                "unknown process".to_string()
            } else {
                clients.join(", ")
            };
            let pwr = detail_f64(d, &["gpu_power_w", "peak_power_w", "avg_power_w"])
                .or_else(|| samples["gpu_power_w"]["mean"].as_f64())
                .unwrap_or(0.0);
            if kind == "gpu_thermal" {
                root_cause.push(format!(
                    "Discrete GPU reached {}°C drawing {:.1} W @ {} MHz (active clients: {}).",
                    d["peak_temp_c"].as_f64().unwrap_or(0.0),
                    pwr,
                    d["gpu_clock_mhz"].as_f64().unwrap_or(0.0),
                    c_str
                ));
                actions.push(
                    "Ensure laptop vents are unobstructed and fan curves are functioning."
                        .to_string(),
                );
            } else if clients.is_empty() {
                root_cause.push(format!(
                    "The discrete GPU stayed awake on battery (~{:.1} W) with almost nothing to do. No program using it was found.",
                    pwr
                ));
                actions.push("If a monitor is connected to a port that belongs to the discrete GPU, it cannot sleep; otherwise restart the PC and see whether it falls asleep then.".to_string());
            } else {
                root_cause.push(format!(
                    "Discrete GPU was held awake in P-state on battery power (~{:.1} W idle drain) by `{}` despite <5% GPU utilization.",
                    pwr,
                    c_str
                ));
                actions.push(format!(
                    "Close `{}` on battery or assign it to the Integrated GPU in Windows Settings -> System -> Display -> Graphics.",
                    c_str
                ));
            }
        }
        "background_cpu" => {
            let proc_name = d["process"].as_str().unwrap_or("unknown");
            let pid = d["pid"].as_u64().unwrap_or(0);
            let cores = d["avg_cores"].as_f64().unwrap_or(0.0);
            let which = match d["processes"].as_u64() {
                Some(n) if n > 1 => format!("{} processes, PID {} the busiest", n, pid),
                _ => format!("PID {}", pid),
            };
            root_cause.push(format!(
                "`{}` ({}) consumed an average of {:.2} CPU cores continuously in the background for {} without an active foreground window.",
                proc_name,
                which,
                cores,
                fmt_duration(dur)
            ));
            actions.push(format!(
                "Inspect `{}` ({}) in `resmon top` or Task Manager; terminate it if stuck or add it to `ignore_processes` in `config.toml` if expected.",
                proc_name, which
            ));
        }
        "upload_burst" => {
            let total_mb = detail_f64(d, &["total_mb", "sent_mb"]).unwrap_or(0.0);
            let peak_bps = detail_f64(d, &["peak_bps"])
                .or_else(|| detail_f64(d, &["peak_mb_s"]).map(|m| m * 1_000_000.0))
                .or_else(|| samples["net_sent_bps"]["max"].as_f64())
                .unwrap_or(0.0);
            root_cause.push(format!(
                "Sustained outbound network transfer (~{:.1} MB total, peak {}) lasted {}.",
                total_mb,
                fmt_bytes(peak_bps, true),
                fmt_duration(dur)
            ));
            let mut top_name = String::new();
            if let Some(top_net) = d["top_net"].as_array() {
                let s: Vec<String> = top_net
                    .iter()
                    .take(3)
                    .map(|p| {
                        let nm = p["name"].as_str().unwrap_or("?");
                        if top_name.is_empty() {
                            top_name = nm.to_string();
                        }
                        format!(
                            "{} (≈{:.1} MB net/other I/O)",
                            nm,
                            p["total_mb"].as_f64().unwrap_or(0.0)
                        )
                    })
                    .collect();
                if !s.is_empty() {
                    evidence.push(format!("Top network I/O processes: {}.", s.join(", ")));
                }
            } else if let Some(top_io) = d["activity"]["top_io"].as_array() {
                if let Some(p0) = top_io.first() {
                    let nm = p0["name"].as_str().unwrap_or("?");
                    top_name = nm.to_string();
                    evidence.push(format!("Top concurrent I/O process: `{}`.", nm));
                }
            }
            if let Some(fg) = d["foreground"]
                .as_str()
                .or_else(|| d["activity"]["foreground"].as_str())
            {
                let driven = d["user_driven"].as_bool().unwrap_or(false);
                evidence.push(format!(
                    "Foreground app: `{}` ({}).",
                    fg,
                    if driven {
                        "user-driven upload"
                    } else {
                        "background transfer"
                    }
                ));
            }
            if !top_name.is_empty() {
                actions.push(format!(
                    "Verify whether `{}` was performing an intentional sync/upload; add to `ignore_processes` in `config.toml` if expected.",
                    top_name
                ));
            } else {
                actions.push("Review concurrent processes in event details to verify whether cloud sync, backup, or telemetry upload was expected.".to_string());
            }
        }
        "port_exhaustion" => {
            let available = detail_f64(d, &["ports_available"]).unwrap_or(16384.0);
            let refused = detail_f64(d, &["refused_tcp"]).unwrap_or(0.0)
                + detail_f64(d, &["refused_udp"]).unwrap_or(0.0);
            // Whoever holds the few ports in use now did not cause the refusal.
            let passing = refused > 0.0 && detail_f64(d, &["peak_pct"]).unwrap_or(0.0) < 50.0;
            root_cause.push(format!(
                "Programs held {:.0} TCP and {:.0} UDP ports of the {:.0} that Windows hands out for each.",
                detail_f64(d, &["tcp_ports"]).unwrap_or(0.0),
                detail_f64(d, &["udp_ports"]).unwrap_or(0.0),
                available
            ));
            root_cause.push(if passing {
                format!("Windows refused a program a port {:.0} time(s) because all were taken, but nearly all were free when they were counted a moment later. One connection failed; most programs simply try again.", refused)
            } else if refused > 0.0 {
                format!("Windows refused a port {:.0} time(s): new connections failed in every program, although the network itself worked.", refused)
            } else {
                "Once none is left, new connections fail in every program, although the network itself works.".to_string()
            });

            let top = &d["top_processes"][0];
            let top_ports = top["ports"].as_f64().unwrap_or(0.0);
            let holders: Vec<String> = d["top_processes"]
                .as_array()
                .into_iter()
                .flatten()
                .take(3)
                .map(|p| {
                    format!(
                        "`{}` (PID {}): {}",
                        p["name"].as_str().unwrap_or("?"),
                        p["pid"],
                        p["ports"]
                    )
                })
                .collect();
            if !holders.is_empty() && !passing {
                evidence.push(format!("Ports by program: {}.", holders.join(", ")));
            }
            let closed = detail_f64(d, &["time_wait_ports"]).unwrap_or(0.0);
            let remotes: Vec<String> = d["top_time_wait"]
                .as_array()
                .into_iter()
                .flatten()
                .take(3)
                .map(|r| {
                    let server = match r["process"].as_str() {
                        Some(name) => format!(" (`{}` on this PC)", name),
                        None => String::new(),
                    };
                    format!(
                        "{}{}: {}",
                        r["remote"].as_str().unwrap_or("?"),
                        server,
                        r["ports"]
                    )
                })
                .collect();
            if !remotes.is_empty() && !passing {
                evidence.push(format!(
                    "{:.0} ports belonged to closed connections (TIME_WAIT), most of them to {}.",
                    closed,
                    remotes.join(", ")
                ));
            }

            if passing {
                actions.push("If no program complained, there is nothing to do. Windows does not record which program was refused.".to_string());
                actions.push("If it happens often, look at what was started just before: port scanners, torrent clients, test tools and virtual machines ask for many ports at once.".to_string());
            } else if closed > top_ports {
                actions.push("A program opens a new connection for every request, and each one blocks its port for up to two minutes after closing. Find the client of the address above and let it reuse connections (keep-alive, a connection pool).".to_string());
            } else if let Some(name) = top["name"].as_str() {
                actions.push(format!(
                    "Restart `{}` to free its ports. If their number climbs again, it does not close its sockets: update it or report the problem to its developer.",
                    name
                ));
            }
            actions
                .push("`netstat -anoq` lists every port with the PID that holds it.".to_string());
        }
        "device_error" => {
            let device = d["device"].as_str().unwrap_or("a device");
            root_cause.push(format!(
                "Windows wrote {} error(s) of `{}` to its System log.",
                d["count"].as_u64().unwrap_or(1),
                device
            ));
            for e in d["errors"].as_array().into_iter().flatten() {
                evidence.push(format!(
                    "{} × {}: {}.",
                    e["count"].as_u64().unwrap_or(1),
                    e["record"].as_str().unwrap_or("?"),
                    e["what"].as_str().unwrap_or("?")
                ));
            }
            let check_health = "Check its health with the manufacturer's tool, or with `Get-PhysicalDisk | Get-StorageReliabilityCounter` in an elevated PowerShell.";
            match d["class"].as_str().unwrap_or("") {
                "graphics" => {
                    root_cause.push("Until the driver has restarted the GPU, the screen can stand still, and programs that use the GPU can crash or lose their work.".to_string());
                    if let Some(vram) = samples["gpu_vram_pct"]["max"].as_f64() {
                        evidence.push(format!("Video memory was up to {:.0}% full.", vram));
                        if vram >= 90.0 {
                            actions.push("Leave some video memory free: run fewer GPU jobs at once, or smaller ones.".to_string());
                        }
                    }
                    actions.push("Install the current graphics driver. If the errors began with an update, go back to the version before it.".to_string());
                    actions.push("Undo any overclocking or undervolting of the GPU, and check how hot it gets under load.".to_string());
                }
                "disk" => {
                    root_cause.push("Programs that needed this disk had to wait or got an error. Repeated errors often come before a disk, its cable or its port fails for good.".to_string());
                    actions.push("Back up what matters on this disk now.".to_string());
                    actions.push(check_health.to_string());
                    actions.push("External disk: try another cable and another port, without a hub. Internal disk: reseat it and update its firmware.".to_string());
                }
                "file_system" => {
                    root_cause.push("Files that were being written at that moment can be incomplete, although the program that wrote them got no error.".to_string());
                    actions.push("Back up what matters on this drive now, and check the files written at that time.".to_string());
                    actions
                        .push("Run `chkdsk <drive>: /scan` in an elevated terminal.".to_string());
                    actions.push(check_health.to_string());
                }
                "network" => {
                    root_cause.push(
                        "Connections break off while the adapter or its driver restarts."
                            .to_string(),
                    );
                    actions.push(
                        "Install the current driver from the maker of the adapter or of the PC."
                            .to_string(),
                    );
                    actions.push("If the adapter is missing afterwards, shut Windows down with the Shift key held and unplug the charger for a moment: a normal shutdown does not take all power from it.".to_string());
                }
                _ => {
                    root_cause.push("The hardware itself reported this. A corrected error does no harm, but many of them mean that a part works at its limit.".to_string());
                    actions.push("Undo any tuning of processor and memory (overclocking, undervolting, XMP), and update the BIOS.".to_string());
                    actions.push("Event Viewer → Windows Logs → System shows which part each of the records above is about.".to_string());
                }
            }
        }
        "low_disk_space" => {
            let free_gb = detail_f64(d, &["disk_free_gb", "free_gb"]).unwrap_or(0.0);
            root_cause.push(format!(
                "System drive free space dropped to {:.1} GB, risking pagefile expansion failures and SSD write amplification.",
                free_gb
            ));
            actions.push("Clear temporary build artifacts, temp folders, or old downloads on the system drive.".to_string());
        }
        _ => {
            root_cause.push(format!(
                "Event recorded: {}",
                ev["title"].as_str().unwrap_or("")
            ));
        }
    }

    if samples.is_object() {
        if let Some(cpu_m) = samples.get("cpu_pct") {
            let dpc_max = samples
                .get("dpc_pct")
                .and_then(|x| x.get("max"))
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            let commit_max = samples
                .get("commit_pct")
                .and_then(|x| x.get("max"))
                .and_then(|v| v.as_f64());
            let commit_part = commit_max
                .map(|c| format!(", Commit max {:.1}%", c))
                .unwrap_or_default();
            let clock = &samples["cpu_mhz"];
            let clock_part = match (clock["min"].as_f64(), clock["max"].as_f64()) {
                (Some(min), Some(max)) => {
                    format!(" at {:.1} to {:.1} GHz", min / 1000.0, max / 1000.0)
                }
                _ => String::new(),
            };
            evidence.push(format!(
                "Window sample stats ({}s around event): CPU mean {:.1}% / max {:.1}%{}, RAM max {:.1}%{}, DPC max {:.1}%.",
                ctx["sample_summary"]["span_sec"].as_f64().unwrap_or(0.0).round(),
                cpu_m["mean"].as_f64().unwrap_or(0.0),
                cpu_m["max"].as_f64().unwrap_or(0.0),
                clock_part,
                samples["ram_pct"]["max"].as_f64().unwrap_or(0.0),
                commit_part,
                dpc_max
            ));
        }
    }
    if let Some(trans) = ctx["sample_summary"]["gpu_transitions"].as_array() {
        if !trans.is_empty() {
            let s: Vec<&str> = trans.iter().filter_map(|v| v.as_str()).take(4).collect();
            if !s.is_empty() {
                evidence.push(format!(
                    "dGPU power transitions near event: {}.",
                    s.join(", ")
                ));
            }
        }
    }

    if !nearby.is_empty() {
        let corr: Vec<String> = nearby
            .iter()
            .take(4)
            .map(|e| {
                format!(
                    "#{} {} ({:+.0}s)",
                    e["id"].as_i64().unwrap_or(0),
                    e["kind"].as_str().unwrap_or(""),
                    e["offset_sec"].as_f64().unwrap_or(0.0)
                )
            })
            .collect();
        evidence.push(format!("Correlated nearby events: {}.", corr.join(", ")));
    }

    lines.push("Root Cause Analysis:".to_string());
    for rc in root_cause {
        lines.push(format!("  • {}", rc));
    }
    if !evidence.is_empty() {
        lines.push(String::new());
        lines.push("Supporting Telemetry Evidence:".to_string());
        for item in evidence {
            lines.push(format!("  • {}", item));
        }
    }
    if !actions.is_empty() {
        lines.push(String::new());
        lines.push("Recommended Actions:".to_string());
        for (i, act) in actions.iter().enumerate() {
            lines.push(format!("  {}. {}", i + 1, act));
        }
    }
    if let Some(q) = question {
        if !q.trim().is_empty() {
            lines.push(String::new());
            lines.push(format!("Your question: \"{}\"", q));
            lines.push("  • The built-in analysis above covers the event as a whole. For an answer to a specific question, run Ollama locally or set `ai_provider` in config.toml.".to_string());
        }
    }
    lines.join("\n")
}

/// Ask the configured language model. Returns `(answer, "<provider>:<model>")`.
///
/// `auto` only uses a server the user runs or named: Ollama on this machine or at
/// `ai_endpoint`, or an OpenAI-compatible server at `ai_endpoint` (without sending an API key).
/// Telemetry goes to api.openai.com only with `ai_provider = "openai"`.
pub fn call_llm(
    cfg: &MonitorConfig,
    system_prompt: &str,
    user_prompt: &str,
) -> Result<(String, String), String> {
    let provider = cfg.ai_provider.to_ascii_lowercase();
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(3))
        .timeout(Duration::from_secs_f64(cfg.ai_timeout_sec.max(1.0)))
        .build();
    let messages = json!([
        { "role": "system", "content": system_prompt },
        { "role": "user", "content": user_prompt },
    ]);
    match provider.as_str() {
        "ollama" => call_ollama(&agent, cfg, &messages),
        "openai" => {
            let key = std::env::var(&cfg.ai_api_key_env).unwrap_or_default();
            if key.is_empty() && cfg.ai_endpoint.is_empty() {
                return Err(format!("{} is not set", cfg.ai_api_key_env));
            }
            call_openai(&agent, cfg, &messages, &key)
        }
        "auto" => call_ollama(&agent, cfg, &messages).or_else(|e| {
            if cfg.ai_endpoint.is_empty() {
                Err(e)
            } else {
                call_openai(&agent, cfg, &messages, "")
            }
        }),
        _ => Err("language model disabled".to_string()),
    }
}

fn call_ollama(
    agent: &ureq::Agent,
    cfg: &MonitorConfig,
    messages: &Value,
) -> Result<(String, String), String> {
    let base = if cfg.ai_endpoint.is_empty() {
        "http://127.0.0.1:11434"
    } else {
        cfg.ai_endpoint.trim_end_matches('/')
    };
    let model = if cfg.ai_model.is_empty() {
        detect_ollama_model(agent, base).ok_or_else(|| format!("no Ollama model at {}", base))?
    } else {
        cfg.ai_model.clone()
    };
    let resp = agent
        .post(&format!("{}/api/chat", base))
        .send_json(json!({
            "model": model,
            "stream": false,
            "messages": messages,
            "options": { "temperature": 0.2 },
        }))
        .map_err(|e| e.to_string())?;
    let val: Value = resp.into_json().map_err(|e| e.to_string())?;
    answer_text(&val["message"]["content"]).map(|t| (t, format!("ollama:{}", model)))
}

fn call_openai(
    agent: &ureq::Agent,
    cfg: &MonitorConfig,
    messages: &Value,
    api_key: &str,
) -> Result<(String, String), String> {
    let base = if cfg.ai_endpoint.is_empty() {
        "https://api.openai.com/v1"
    } else {
        cfg.ai_endpoint.trim_end_matches('/')
    };
    let model = if cfg.ai_model.is_empty() {
        "gpt-4o-mini"
    } else {
        cfg.ai_model.as_str()
    };
    let mut req = agent.post(&format!("{}/chat/completions", base));
    if !api_key.is_empty() {
        req = req.set("Authorization", &format!("Bearer {}", api_key));
    }
    let resp = req
        .send_json(json!({ "model": model, "temperature": 0.2, "messages": messages }))
        .map_err(|e| e.to_string())?;
    let val: Value = resp.into_json().map_err(|e| e.to_string())?;
    answer_text(&val["choices"][0]["message"]["content"]).map(|t| (t, format!("openai:{}", model)))
}

fn answer_text(v: &Value) -> Result<String, String> {
    match v.as_str().map(str::trim) {
        Some(t) if !t.is_empty() => Ok(t.to_string()),
        _ => Err("the model returned an empty answer".to_string()),
    }
}

/// What to tell the user when the model was not used: nothing in the default setup, the reason
/// if they configured a provider.
fn llm_failure_note(cfg: &MonitorConfig, err: &str) -> Value {
    if matches!(cfg.ai_provider.as_str(), "ollama" | "openai") {
        json!(format!(
            "{} was not used ({}); this is the built-in analysis.",
            cfg.ai_provider, err
        ))
    } else {
        Value::Null
    }
}

fn detect_ollama_model(agent: &ureq::Agent, base: &str) -> Option<String> {
    let resp = agent
        .get(&format!("{}/api/tags", base))
        .timeout(Duration::from_millis(1500))
        .call()
        .ok()?;
    let val: Value = resp.into_json().ok()?;
    let models = val["models"].as_array()?;
    models.first()?["name"].as_str().map(|s| s.to_string())
}

pub fn explain_event(
    storage: &Storage,
    cfg: &MonitorConfig,
    event_id: Option<i64>,
    kind: Option<&str>,
    question: Option<&str>,
    force_offline: bool,
) -> Option<Value> {
    let ctx = build_event_context(storage, cfg, event_id, kind)?;
    let mut user_prompt = format!(
        "Analyze this Windows resource monitor event and its surrounding telemetry:\n\n{}",
        serde_json::to_string_pretty(&ctx).unwrap_or_default()
    );
    if let Some(q) = question {
        if !q.trim().is_empty() {
            user_prompt.push_str(&format!("\n\nUser question: {}", q));
        }
    }

    let mut note = Value::Null;
    if !force_offline {
        match call_llm(cfg, SYSTEM_PROMPT, &user_prompt) {
            Ok((answer, engine)) => {
                return Some(json!({
                    "engine": engine,
                    "explanation": answer,
                    "context": ctx,
                }))
            }
            Err(e) => note = llm_failure_note(cfg, &e),
        }
    }
    let explanation = offline_explain_event(&ctx, question);
    Some(json!({
        "engine": "offline-rca",
        "explanation": explanation,
        "note": note,
        "context": ctx,
    }))
}

/// The kinds of events a question is about.
fn question_kinds(question: &str) -> Vec<&'static str> {
    let q = question.to_ascii_lowercase();
    let keyword_map: &[(&'static str, &[&str])] = &[
        (
            "ui_freeze",
            &[
                "freeze",
                "freezing",
                "froze",
                "frozen",
                "stutter",
                "lag",
                "lagging",
                "laggy",
                "slow",
                "stall",
                "hung",
                "not responding",
                "ui",
                "mouse",
                "taskbar",
                "dwm",
            ],
        ),
        (
            "system_crash",
            &[
                "crash",
                "bsod",
                "blue screen",
                "bugcheck",
                "bug check",
                "reboot",
                "restart",
                "shutdown",
                "shut down",
                "watchdog",
            ],
        ),
        ("dpc_storm", &["dpc", "isr", "interrupt", "driver", "audio"]),
        (
            "memory_pressure",
            &[
                "ram", "memory", "commit", "pagefile", "paging", "oom", "swap",
            ],
        ),
        ("memory_leak", &["leak", "growing memory"]),
        ("handle_leak", &["handle", "handles", "acer"]),
        (
            "gpu_thermal",
            &["hot", "temp", "temperature", "thermal", "overheat", "gpu"],
        ),
        (
            "gpu_battery_drain",
            &["battery", "drain", "optimus", "awake", "power"],
        ),
        (
            "gpu_awake_on_battery",
            &["battery", "drain", "optimus", "awake", "power"],
        ),
        (
            "upload_burst",
            &["upload", "network", "bandwidth", "net", "sent"],
        ),
        (
            "port_exhaustion",
            &[
                "port",
                "socket",
                "connection",
                "connect",
                "network",
                "internet",
                "offline",
            ],
        ),
        (
            "low_disk_space",
            &["disk", "space", "storage", "drive", "free"],
        ),
        (
            "device_error",
            &[
                "device", "hardware", "error", "driver", "disk", "drive", "ssd", "usb", "gpu",
                "graphics", "wifi", "wi-fi", "network", "corrupt", "damaged", "lost",
            ],
        ),
        ("background_cpu", &["background", "cpu", "fan", "spinning"]),
        (
            "anomaly",
            &["unusual", "anomaly", "strange", "weird", "spike"],
        ),
    ];

    // Whole words with common endings ("leak" in "leaking"): plain substring search would find
    // "ui" in "build" and "ram" in "program".
    let tokens: Vec<&str> = q
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let mentions = |w: &str| {
        if w.contains([' ', '-']) {
            q.contains(w)
        } else {
            tokens.iter().any(|t| {
                t.strip_prefix(w)
                    .is_some_and(|end| matches!(end, "" | "s" | "es" | "ed" | "ing"))
            })
        }
    };
    keyword_map
        .iter()
        .filter(|(_, words)| words.iter().any(|w| mentions(w)))
        .map(|(kind, _)| *kind)
        .collect()
}

/// The events a question is about: all of them if it names no particular problem, none if
/// nothing like it was recorded.
pub fn match_question_events(events: &[EventRecord], question: &str) -> Vec<EventRecord> {
    let kinds = question_kinds(question);
    events
        .iter()
        .filter(|e| kinds.is_empty() || kinds.contains(&e.kind.as_str()))
        .cloned()
        .collect()
}

pub fn ask_question(
    storage: &Storage,
    cfg: &MonitorConfig,
    question: &str,
    hours: f64,
    force_offline: bool,
) -> Value {
    const LISTED: usize = 5;
    let since = unix_now() - hours * 3600.0;
    let events = storage.query_events(since, None, 2000);
    let matched = match_question_events(&events, question);

    let top_ctx = matched
        .first()
        .and_then(|e| build_event_context(storage, cfg, Some(e.id), None));

    let matched_json: Vec<Value> = matched.iter().take(10).map(event_record_to_json).collect();
    let mut payload = json!({
        "question": question,
        "lookback_hours": hours,
        "total_events_in_window": events.len(),
        "matching_events": matched_json,
        "most_recent_match_context": top_ctx,
    });
    if matched.is_empty() {
        let others = events.iter().take(LISTED).map(event_record_to_json);
        payload["events_about_something_else"] = Value::Array(others.collect());
    }

    let mut note = Value::Null;
    if !force_offline {
        let user_prompt = format!(
            "Answer the user's question about their Windows PC using this telemetry:\n\n{}\n\nQuestion: {}",
            serde_json::to_string_pretty(&payload).unwrap_or_default(),
            question
        );
        match call_llm(cfg, SYSTEM_PROMPT, &user_prompt) {
            Ok((answer, engine)) => {
                return json!({
                    "engine": engine,
                    "answer": answer,
                    "matched_events": matched.len(),
                })
            }
            Err(e) => note = llm_failure_note(cfg, &e),
        }
    }

    let kinds = question_kinds(question);
    let (heading, listed) = if events.is_empty() {
        (
            format!("Nothing was recorded in the last {} h.", hours),
            &events,
        )
    } else if matched.is_empty() {
        let heading = format!(
            "Nothing about that was recorded in the last {} h (no {} events). What was recorded, latest first:",
            hours,
            kinds.join(", ")
        );
        (heading, &events)
    } else if kinds.is_empty() {
        let heading = format!(
            "{} event(s) in the last {} h, latest first:",
            events.len(),
            hours
        );
        (heading, &matched)
    } else {
        let heading = format!(
            "{} event(s) about that in the last {} h, latest first:",
            matched.len(),
            hours
        );
        (heading, &matched)
    };
    let mut lines = vec![heading];
    for e in listed.iter().take(LISTED) {
        lines.push(format!(
            "  • #{} [{}] {} ({}): {}",
            e.id,
            e.severity,
            fmt_ts(e.ts),
            e.kind,
            e.title
        ));
    }
    if listed.len() > LISTED {
        lines.push(format!(
            "  … and {} more, see `resmon report -H {}`",
            listed.len() - LISTED,
            hours
        ));
    }
    if let Some(ref tc) = top_ctx {
        lines.push(String::new());
        lines.push("--- The latest of them ---".to_string());
        lines.push(offline_explain_event(tc, Some(question)));
    }
    json!({
        "engine": "offline-rca",
        "answer": lines.join("\n"),
        "note": note,
        "matched_events": matched.len(),
    })
}

/// Processes Windows cannot run without: ending one of them stops the PC.
fn is_core_windows_process(name: &str) -> bool {
    matches!(
        name.split(" [")
            .next()
            .unwrap_or(name)
            .to_ascii_lowercase()
            .as_str(),
        "system"
            | "registry"
            | "memory compression"
            | "smss.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "services.exe"
            | "lsass.exe"
    )
}

/// How far to raise the page file after commit ran out while RAM was free.
fn page_file_advice(ram_gb: f64, page_gb: f64) -> String {
    let wanted = if page_gb < ram_gb {
        ram_gb
    } else {
        page_gb * 1.5
    };
    let wanted = (wanted / 8.0).ceil() * 8.0;
    format!(
        "Windows can promise programs as much memory as RAM and page file have together, here {:.0} + {:.0} GB. Raise the maximum size of the page file to {:.0} GB ({:.0} MB) on a fast internal drive: Settings → System → About → Advanced system settings → Performance → Settings → Advanced → Virtual memory.",
        ram_gb,
        page_gb,
        wanted,
        wanted * 1024.0
    )
}

fn core_process_leak_advice(name: &str) -> String {
    format!(
        "`{}` is part of Windows and must not be ended. Reboot to release what it holds. If it grows again, look for a driver or security product that was installed or updated recently.",
        name
    )
}

/// Health audit across the last `hours` of recorded telemetry & events.
pub fn audit_system_health(storage: &Storage, cfg: &MonitorConfig, hours: f64) -> Value {
    let now = unix_now();
    let since = now - hours * 3600.0;
    let mut events = storage.query_events(since, None, 10_000);
    let peak_pct = |e: &EventRecord| detail_f64(&e.details, &["peak_pct"]).unwrap_or(0.0);
    for e in &mut events {
        // Up to version 4.3, every refused port was critical.
        if e.kind == "port_exhaustion"
            && e.severity == "critical"
            && peak_pct(e) < cfg.ports_high_pct
        {
            e.severity = "warning".to_string();
        }
    }
    let events = events;

    let mut by_kind: HashMap<String, Vec<&EventRecord>> = HashMap::new();
    let mut crit_count = 0usize;
    for e in &events {
        by_kind.entry(e.kind.clone()).or_default().push(e);
        if e.severity == "critical" {
            crit_count += 1;
        }
    }

    let mut findings: Vec<Value> = Vec::new();
    let mut actions = Vec::new();

    if let Some(crashes) = by_kind.get("system_crash") {
        let list: Vec<String> = crashes
            .iter()
            .take(4)
            .map(|e| {
                let what = match (
                    e.details["bugcheck_hex"].as_str(),
                    e.details["bugcheck_name"].as_str(),
                ) {
                    (Some(hex), Some(name)) => format!("{} {}", hex, name),
                    (Some(hex), None) => hex.to_string(),
                    _ => "unexpected shutdown".to_string(),
                };
                format!("{} at {}", what, fmt_ts(e.ts))
            })
            .collect();
        findings.push(json!({
            "severity": "critical",
            "category": "system_crash",
            "summary": format!(
                "{} system crash(es): {}",
                crashes.len(),
                list.join(", ")
            ),
            "event_id": crashes[0].id,
        }));
        actions.push(format!(
            "Run `resmon explain {}` for the latest crash's likely cause and next steps.",
            crashes[0].id
        ));
    }

    if let Some(errors) = by_kind.get("device_error") {
        let mut by_device: BTreeMap<&str, Vec<&EventRecord>> = BTreeMap::new();
        for e in errors {
            let device = e.details["device"].as_str().unwrap_or("A device");
            by_device.entry(device).or_default().push(e);
        }
        for (device, episodes) in by_device {
            let worst = episodes
                .iter()
                .max_by_key(|e| (severity_rank(&e.severity), e.details["count"].as_u64()))
                .unwrap_or(&episodes[0]);
            let summary = if episodes.len() == 1 {
                worst.title.clone()
            } else {
                format!("{}, and {} more like it", worst.title, episodes.len() - 1)
            };
            findings.push(json!({
                "severity": worst.severity,
                "category": "device_error",
                "summary": summary,
                "event_id": worst.id,
            }));
            if severity_rank(&worst.severity) >= 1 {
                actions.push(format!(
                    "Run `resmon explain {}` for what to do about the errors of {}.",
                    worst.id, device
                ));
            }
        }
    }

    if let Some(hleaks) = by_kind.get("handle_leak") {
        let mut by_proc: BTreeMap<String, &EventRecord> = BTreeMap::new();
        for e in hleaks {
            let p = e
                .details
                .get("process")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let replace = match by_proc.get(&p) {
                None => true,
                Some(prev) => {
                    e.details["handles"].as_i64().unwrap_or(0)
                        > prev.details["handles"].as_i64().unwrap_or(0)
                }
            };
            if replace {
                by_proc.insert(p, e);
            }
        }
        for (proc_name, e) in by_proc {
            let h = e.details["handles"].as_i64().unwrap_or(0);
            let rate = e.details["handles_per_hour"].as_i64();
            let rate_str = rate.map(|r| format!(" (+{}/h)", r)).unwrap_or_default();
            findings.push(json!({
                "severity": if h >= 100_000 { "critical" } else { "warning" },
                "category": "handle_leak",
                "summary": format!("`{}` is leaking kernel handles: {} open handles{}", proc_name, h, rate_str),
                "event_id": e.id,
            }));
            actions.push(if is_core_windows_process(&proc_name) {
                core_process_leak_advice(&proc_name)
            } else {
                format!(
                    "Restart or disable `{}` (currently holding {} handles) to prevent kernel pool exhaustion.",
                    proc_name, h
                )
            });
        }
    }

    if let Some(mleaks) = by_kind.get("memory_leak") {
        let mut by_proc: BTreeMap<String, &EventRecord> = BTreeMap::new();
        for e in mleaks {
            let p = e
                .details
                .get("process")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            by_proc.entry(p).or_insert(e);
        }
        for (proc_name, e) in by_proc {
            findings.push(json!({
                "severity": "warning",
                "category": "memory_leak",
                "summary": format!(
                    "`{}` grew by +{} MB ({} MB/h), reaching {} MB",
                    proc_name,
                    e.details["growth_mb"].as_i64().unwrap_or(0),
                    e.details["mb_per_hour"].as_f64().unwrap_or(0.0),
                    e.details["private_mb"].as_i64().unwrap_or(0)
                ),
                "event_id": e.id,
            }));
            actions.push(if is_core_windows_process(&proc_name) {
                core_process_leak_advice(&proc_name)
            } else {
                format!(
                    "Restart `{}` when it has grown too large, and check for an update.",
                    proc_name
                )
            });
        }
    }

    if let Some(mp) = by_kind.get("memory_pressure") {
        let total_dur: f64 = mp.iter().map(|e| (e.ts_end - e.ts).max(0.0)).sum();
        let worst = mp
            .iter()
            .max_by(|a, b| {
                memory_pressure_peak(a)
                    .2
                    .partial_cmp(&memory_pressure_peak(b).2)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap();
        let top_hogs: Vec<String> = worst.details["top_memory"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .take(3)
                    .map(|p| {
                        format!(
                            "{} ({} MB)",
                            p["name"].as_str().unwrap_or("?"),
                            p["private_mb"].as_i64().unwrap_or(0)
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let hogs_str = if top_hogs.is_empty() {
            "n/a".to_string()
        } else {
            top_hogs.join(", ")
        };
        let peak_pct = memory_pressure_peak(worst).2;
        findings.push(json!({
            "severity": if peak_pct >= 97.0 { "critical" } else { "warning" },
            "category": "memory_pressure",
            "summary": format!(
                "{} memory pressure episode(s) totaling {} (peak {:.1}% commit/RAM; top consumers: {})",
                mp.len(),
                fmt_duration(total_dur),
                peak_pct,
                hogs_str
            ),
            "event_id": worst.id,
        }));
        actions.push(format!(
            "Reduce concurrent memory load from {} to keep commit charge below {:.0}%.",
            hogs_str, cfg.commit_high_pct
        ));
    }

    if let Some(dpc) = by_kind.get("dpc_storm") {
        let worst = dpc
            .iter()
            .max_by(|a, b| {
                a.details["peak_pct"]
                    .as_f64()
                    .unwrap_or(0.0)
                    .partial_cmp(&b.details["peak_pct"].as_f64().unwrap_or(0.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap();
        let sev = dpc
            .iter()
            .map(|e| e.severity.as_str())
            .max_by_key(|s| severity_rank(s))
            .unwrap_or("warning");
        let core = dpc
            .iter()
            .filter_map(|e| e.details["dpc_max_core_pct"].as_f64())
            // Up to version 4.3 it could be more.
            .fold(0.0f64, |max, pct| max.max(pct.min(100.0)));
        findings.push(json!({
            "severity": sev,
            "category": "dpc_storm",
            "summary": format!(
                "{} period(s) of high driver interrupt load (peak {:.1}% of total CPU, {:.0}% of one core)",
                dpc.len(),
                worst.details["peak_pct"].as_f64().unwrap_or(0.0),
                core
            ),
            "event_id": worst.id,
        }));
        if severity_rank(sev) >= 1 {
            actions.push(format!(
                "Run `resmon explain {}` to see what the driver interrupt load coincided with.",
                worst.id
            ));
        }
    }

    if let Some(freezes) = by_kind.get("ui_freeze") {
        let mut by_proc: HashMap<String, usize> = HashMap::new();
        let mut by_cause: HashMap<String, usize> = HashMap::new();
        for e in freezes {
            if let Some(cause) = e.details["cause"].as_str() {
                *by_cause.entry(cause.to_string()).or_insert(0) += 1;
            }
            let p = e
                .details
                .get("process")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| e.details.get("source").and_then(|v| v.as_str()))
                .unwrap_or("unknown")
                .to_string();
            *by_proc.entry(p).or_insert(0) += 1;
        }
        let top3 = |counts: HashMap<String, usize>| -> String {
            let mut top: Vec<(String, usize)> = counts.into_iter().collect();
            top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            top.into_iter()
                .take(3)
                .map(|(name, n)| format!("{} ({}x)", name, n))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let causes = match top3(by_cause) {
            c if c.is_empty() => c,
            c => format!("; causes: {}", c),
        };
        findings.push(json!({
            "severity": "warning",
            "category": "ui_freeze",
            "summary": format!(
                "{} UI freeze episode(s) recorded, most often: {}{}",
                freezes.len(),
                top3(by_proc),
                causes
            ),
            "event_id": freezes[0].id,
        }));
    }

    if let Some(gt) = by_kind.get("gpu_thermal") {
        let worst = gt
            .iter()
            .max_by(|a, b| {
                a.details["peak_temp_c"]
                    .as_f64()
                    .unwrap_or(0.0)
                    .partial_cmp(&b.details["peak_temp_c"].as_f64().unwrap_or(0.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap();
        findings.push(json!({
            "severity": "warning",
            "category": "gpu_thermal",
            "summary": format!(
                "{} GPU thermal episode(s) (peak {:.0}°C)",
                gt.len(),
                worst.details["peak_temp_c"].as_f64().unwrap_or(0.0)
            ),
            "event_id": worst.id,
        }));
    }

    let mut gpu_batt: Vec<&EventRecord> = Vec::new();
    if let Some(v) = by_kind.get("gpu_battery_drain") {
        gpu_batt.extend(v.iter().copied());
    }
    if let Some(v) = by_kind.get("gpu_awake_on_battery") {
        gpu_batt.extend(v.iter().copied());
    }
    if !gpu_batt.is_empty() {
        findings.push(json!({
            "severity": "info",
            "category": "gpu_battery_drain",
            "summary": format!(
                "{} dGPU awake-on-battery episode(s)",
                gpu_batt.len()
            ),
            "event_id": gpu_batt[0].id,
        }));
    }

    if let Some(lds) = by_kind.get("low_disk_space") {
        let e0 = lds[0];
        let free = detail_f64(&e0.details, &["disk_free_gb", "free_gb"]).unwrap_or(0.0);
        findings.push(json!({
            "severity": "warning",
            "category": "low_disk_space",
            "summary": format!("System drive low on free space ({:.1} GB free)", free),
            "event_id": e0.id,
        }));
    }

    if let Some(pe) = by_kind.get("port_exhaustion") {
        let refusals = |e: &EventRecord| {
            detail_f64(&e.details, &["refused_tcp"]).unwrap_or(0.0)
                + detail_f64(&e.details, &["refused_udp"]).unwrap_or(0.0)
        };
        let refused: f64 = pe.iter().map(|e| refusals(e)).sum();
        let worst = pe
            .iter()
            .max_by(|a, b| {
                let rank = |e: &EventRecord| severity_rank(&e.severity);
                rank(a)
                    .cmp(&rank(b))
                    .then(peak_pct(a).total_cmp(&peak_pct(b)))
            })
            .unwrap_or(&pe[0]);
        let peak = pe.iter().map(|e| peak_pct(e)).fold(0.0, f64::max);
        let summary = if refused > 0.0 && peak < cfg.ports_high_pct {
            format!(
                "Windows refused a program a network port {} time(s), although at most {} were in use; nothing to do unless a program complained",
                refused,
                pct_str(peak / 100.0)
            )
        } else {
            format!(
                "{} event(s) about network ports, {} of them with a refused connection: {}",
                pe.len(),
                pe.iter().filter(|e| refusals(e) > 0.0).count(),
                worst.title
            )
        };
        findings.push(json!({
            "severity": worst.severity,
            "category": "port_exhaustion",
            "summary": summary,
            "event_id": worst.id,
        }));
        if peak_pct(worst) >= 50.0 {
            actions.push(format!(
                "Run `resmon explain {}` to see which program used up the network ports.",
                worst.id
            ));
        }
    }

    if let Some(ub) = by_kind.get("upload_burst") {
        findings.push(json!({
            "severity": "info",
            "category": "upload_burst",
            "summary": format!("{} sustained upload burst(s) recorded", ub.len()),
            "event_id": ub[0].id,
        }));
    }

    if let Some(bg) = by_kind.get("background_cpu") {
        let mut procs: Vec<String> = bg
            .iter()
            .filter_map(|e| {
                e.details
                    .get("process")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .collect();
        procs.sort();
        procs.dedup();
        findings.push(json!({
            "severity": "info",
            "category": "background_cpu",
            "summary": format!(
                "{} sustained background CPU episode(s) ({})",
                bg.len(),
                procs.join(", ")
            ),
            "event_id": bg[0].id,
        }));
    }

    if let Some(anom) = by_kind.get("anomaly") {
        findings.push(json!({
            "severity": "info",
            "category": "anomaly",
            "summary": format!(
                "{} unusual workload episode(s) flagged by kNN detector",
                anom.len()
            ),
            "event_id": anom[0].id,
        }));
    }

    let worst = findings
        .iter()
        .filter_map(|f| f["severity"].as_str())
        .map(severity_rank)
        .max()
        .unwrap_or(0);
    let status = if crit_count > 0 || worst >= severity_rank("critical") {
        "CRITICAL"
    } else if worst >= severity_rank("warning") {
        "WARNING"
    } else {
        "HEALTHY"
    };

    let mut lines = vec![format!(
        "System Health Audit (last {:.0}h): {} ({} events, {} critical)",
        hours,
        status,
        events.len(),
        crit_count
    )];
    if findings.is_empty() {
        lines.push(
            "  No significant performance anomalies, leaks, or resource pressure detected."
                .to_string(),
        );
    } else {
        lines.push(String::new());
        lines.push("Key Findings:".to_string());
        for f in &findings {
            lines.push(format!(
                "  • [{}] {} (see event #{})",
                f["severity"].as_str().unwrap_or("info").to_uppercase(),
                f["summary"].as_str().unwrap_or(""),
                f["event_id"].as_i64().unwrap_or(0)
            ));
        }
    }
    if !actions.is_empty() {
        lines.push(String::new());
        lines.push("Prioritized Action Plan:".to_string());
        for (i, a) in actions.iter().enumerate() {
            lines.push(format!("  {}. {}", i + 1, a));
        }
    }

    json!({
        "status": status,
        "lookback_hours": hours,
        "total_events": events.len(),
        "critical_events": crit_count,
        "findings": findings,
        "actions": actions,
        "report": lines.join("\n"),
    })
}
