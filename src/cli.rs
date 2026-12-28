//! Command-line interface (`run`, `status`, `report`, `explain`, `ask`,
//! `diagnose`, `tune`, `top`, `reset`).

use crate::config::{load_config_with_warnings, locate_config, MonitorConfig};
use crate::diagnostics::{
    ask_question, audit_system_health, build_event_context, explain_event, SYSTEM_PROMPT,
};
use crate::engine::{is_monitor_process, read_state_file, InstanceLock, Monitor};
use crate::events::fmt_duration;
use crate::logfile;
use crate::replay::tune_grid;
use crate::sampler::unix_now;
use crate::storage::{db_summary, Storage};
use crate::tray;
use crate::tui::run_top;
use crate::update;
use crate::winapi;
use chrono::{Local, TimeZone};
use clap::{Parser, Subcommand};
use std::io::{self, Write};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "resmon",
    version = crate::VERSION,
    about = "Resource and anomaly monitor for Windows 11"
)]
pub struct CliArgs {
    /// Path to config.toml
    #[arg(short = 'c', long = "config", global = true)]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Run the monitor (default command)
    Run {
        /// Show a live system tray icon in the Windows notification area
        #[arg(long = "tray")]
        tray: bool,
    },
    /// Show the running monitor's state, current readings and model readiness
    Status,
    /// Show recent anomaly and safety events
    Report {
        /// Lookback window in hours (default: 24)
        #[arg(short = 'H', long = "hours", default_value_t = 24.0)]
        hours: f64,
        /// Filter by event kind (anomaly, ui_freeze, memory_pressure, etc.)
        #[arg(short = 'k', long = "kind")]
        kind: Option<String>,
        /// Show detailed JSON fields for each event
        #[arg(short = 'v', long = "verbose")]
        verbose: bool,
        /// Show at most this many events, newest first
        #[arg(short = 'n', long = "limit", default_value_t = 200,
              value_parser = clap::value_parser!(u32).range(1..))]
        limit: u32,
        /// Output machine-readable JSON
        #[arg(long = "json")]
        json_out: bool,
    },
    /// Explain the likely cause of one event (default: the latest)
    Explain {
        /// Event ID (e.g. `42` or `#42`) or `latest`
        #[arg(default_value = "latest")]
        target: String,
        /// When target is `latest`, filter by event kind
        #[arg(short = 'k', long = "kind")]
        kind: Option<String>,
        /// Optional follow-up question about this event
        #[arg(short = 'q', long = "question")]
        question: Option<String>,
        /// Use the built-in analysis only, never a language model
        #[arg(long = "offline")]
        offline: bool,
        /// Print the language-model prompt and telemetry JSON without sending it
        #[arg(long = "prompt")]
        prompt: bool,
        /// Output machine-readable JSON
        #[arg(long = "json")]
        json_out: bool,
        /// Wait for Enter before exiting (used when opened from the system tray)
        #[arg(long = "wait", hide = true)]
        wait: bool,
    },
    /// Answer a question about recent events ("why did my PC freeze?")
    Ask {
        /// Question (e.g. "why did my PC freeze?" or "what is eating RAM?")
        #[arg(required = true)]
        question: Vec<String>,
        /// Lookback window in hours (default: 24)
        #[arg(short = 'H', long = "hours", default_value_t = 24.0)]
        hours: f64,
        /// Use the built-in analysis only, never a language model
        #[arg(long = "offline")]
        offline: bool,
        /// Output machine-readable JSON
        #[arg(long = "json")]
        json_out: bool,
    },
    /// Health summary of the recorded events with suggested actions
    Diagnose {
        /// Lookback window in hours (default: 24)
        #[arg(short = 'H', long = "hours", default_value_t = 24.0)]
        hours: f64,
        /// Output machine-readable JSON
        #[arg(long = "json")]
        json_out: bool,
    },
    /// Show how many events other sensitivity settings would have produced
    Tune {
        /// Days of history to replay (default: all)
        #[arg(short = 'd', long = "days")]
        days: Option<f64>,
    },
    /// Live terminal dashboard
    Top,
    /// Delete the learned model and the recorded history
    Reset {
        /// Skip confirmation prompt
        #[arg(short = 'y', long = "yes")]
        yes: bool,
    },
    /// Toggle or check Windows toast notifications (`toggle`, `on`, `off`, `status`)
    Notify {
        /// Action: `toggle` (default), `on`, `off`, or `status`
        #[arg(default_value = "toggle")]
        action: String,
    },
    /// Check for a new version, install it and restart the monitor
    Update {
        /// Only check, without installing anything
        #[arg(long = "check", conflicts_with = "auto")]
        check: bool,
        /// Install without asking
        #[arg(short = 'y', long = "yes", conflicts_with_all = ["check", "auto"])]
        yes: bool,
        /// Let the monitor look for new versions twice a day and install them by itself
        #[arg(long = "auto", value_name = "on|off", value_parser = ["on", "off"])]
        auto: Option<String>,
    },
    /// Snapshot what a UI thread is waiting on right now: wait chain, kernel wait reason
    /// and call stack (default: explorer.exe's taskbar thread)
    Capture {
        /// Thread to capture (default: the taskbar's UI thread)
        #[arg(long = "tid", requires = "pid")]
        tid: Option<u32>,
        /// Process owning --tid
        #[arg(long = "pid", requires = "tid")]
        pid: Option<u32>,
        /// Capture the foreground window's UI thread instead of the taskbar's
        #[arg(long = "foreground", conflicts_with = "tid")]
        foreground: bool,
        /// Output machine-readable JSON
        #[arg(long = "json")]
        json_out: bool,
    },
}

pub fn run_cli(args: CliArgs) -> i32 {
    let command = args.command.unwrap_or(Commands::Run { tray: false });
    // `resmonw.exe` has no console, so what the daemon has to say about its config must also
    // reach monitor.log.
    let is_daemon = matches!(command, Commands::Run { .. });
    let (cfg, warnings) = match load_config_with_warnings(args.config.as_deref()) {
        Ok(loaded) => loaded,
        Err(e) => {
            eprintln!("{}", e);
            if is_daemon {
                let (_, data_dir) = locate_config(args.config.as_deref());
                logfile::append(&data_dir, "ERROR", &format!("Not started: {}", e));
            }
            return 2;
        }
    };
    for w in &warnings {
        eprintln!("WARN: {}", w);
        if is_daemon {
            logfile::append(&cfg.data_dir, "WARN", w);
        }
    }

    match command {
        Commands::Run { tray } => {
            if let Some(path) = &args.config {
                tray::use_config(path);
            }
            cmd_run(cfg, tray)
        }
        Commands::Status => cmd_status(&cfg),
        Commands::Report {
            hours,
            kind,
            verbose,
            limit,
            json_out,
        } => cmd_report(
            &cfg,
            hours,
            kind.as_deref(),
            limit as usize,
            verbose,
            json_out,
        ),
        Commands::Explain {
            target,
            kind,
            question,
            offline,
            prompt,
            json_out,
            wait,
        } => {
            let code = cmd_explain(
                &cfg,
                &target,
                kind.as_deref(),
                question.as_deref(),
                offline,
                prompt,
                json_out,
            );
            if wait {
                println!("\nPress Enter to close...");
                let _ = io::stdout().flush();
                let _ = io::stdin().read_line(&mut String::new());
            }
            code
        }
        Commands::Ask {
            question,
            hours,
            offline,
            json_out,
        } => {
            let q = question.join(" ");
            cmd_ask(&cfg, &q, hours, offline, json_out)
        }
        Commands::Diagnose { hours, json_out } => cmd_diagnose(&cfg, hours, json_out),
        Commands::Tune { days } => cmd_tune(&cfg, days),
        Commands::Top => match run_top(&cfg) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{}", e);
                1
            }
        },
        Commands::Reset { yes } => cmd_reset(&cfg, yes),
        Commands::Notify { action } => cmd_notify(&cfg, &action),
        Commands::Update { check, yes, auto } => match auto {
            Some(auto) => cmd_auto_update(&cfg, auto == "on"),
            None => cmd_update(&cfg, check, yes),
        },
        Commands::Capture {
            tid,
            pid,
            foreground,
            json_out,
        } => cmd_capture(pid, tid, foreground, json_out),
    }
}

pub fn cmd_capture(pid: Option<u32>, tid: Option<u32>, foreground: bool, json_out: bool) -> i32 {
    let (pid, tid) = match (pid, tid) {
        (Some(p), Some(t)) => (p, t),
        _ => {
            let hwnd = if foreground {
                winapi::foreground_window()
            } else {
                winapi::taskbar_window()
            };
            let Some(hwnd) = hwnd else {
                eprintln!(
                    "No {} window found.",
                    if foreground { "foreground" } else { "taskbar" }
                );
                return 1;
            };
            let hwnd = winapi::real_window_from_ghost(hwnd).unwrap_or(hwnd);
            winapi::window_owner(hwnd)
        }
    };
    if pid == 0 || tid == 0 {
        eprintln!("Could not resolve the window's owning thread.");
        return 1;
    }
    let cap = crate::hangcapture::capture_thread(pid, tid);
    if json_out {
        println!("{}", serde_json::to_string_pretty(&cap).unwrap_or_default());
    } else {
        for line in crate::hangcapture::render_lines(&cap) {
            println!("{}", line);
        }
    }
    0
}

pub fn cmd_run(cfg: MonitorConfig, tray: bool) -> i32 {
    let data_dir = cfg.data_dir.clone();
    let append_err = |msg: &str| {
        eprintln!("{}", msg);
        logfile::append(&data_dir, "ERROR", msg);
    };
    let mut mon = match Monitor::new(cfg) {
        Ok(m) => m,
        Err(e) => {
            append_err(&e);
            return 1;
        }
    };
    let state_path = mon.core.cfg.state_path();
    if let Err(e) = mon.run(tray) {
        append_err(&e);
        return 1;
    }
    // Closes the database before another process opens it.
    drop(mon);
    match update::take_restart() {
        Some(restart) => update::hand_over(&data_dir, &state_path, &restart),
        None => 0,
    }
}

fn cmd_auto_update(cfg: &MonitorConfig, enabled: bool) -> i32 {
    if let Err(e) = Storage::new(&cfg.db_path()).and_then(|mut st| st.set_auto_update(enabled)) {
        eprintln!("{}", e);
        return 1;
    }
    if enabled {
        println!(
            "Automatic updates: ON. The monitor asks GitHub twice a day and installs new versions."
        );
    } else {
        println!("Automatic updates: OFF. The monitor does not use the network.");
    }
    0
}

pub fn cmd_update(cfg: &MonitorConfig, check_only: bool, yes: bool) -> i32 {
    let fail = |msg: String| -> i32 {
        eprintln!("{}", msg);
        1
    };
    let release = match update::latest_release() {
        Ok(r) => r,
        Err(e) => return fail(format!("Could not check for updates: {}.", e)),
    };
    if !release.is_newer() {
        println!(
            "resmon {} is up to date (latest release: {}).",
            crate::VERSION,
            release.version
        );
        return 0;
    }
    println!(
        "Version {} is available. You have {}.",
        release.version,
        crate::VERSION
    );
    if !release.summary.is_empty() {
        println!("\n{}\n", release.summary);
    }
    println!("{}", release.page);
    if check_only {
        return 0;
    }
    if !yes {
        print!("\nInstall it now? [y/N] ");
        let _ = io::stdout().flush();
        let mut answer = String::new();
        let _ = io::stdin().read_line(&mut answer);
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("Nothing was changed.");
            return 0;
        }
    }

    println!("Downloading and checking...");
    let dir = match update::program_dir() {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    if let Err(e) = update::install(&release, &dir) {
        return fail(format!("Not installed: {}. Nothing was changed.", e));
    }
    println!("Installed {} in {}.", release.version, dir.display());

    let Some(old_pid) = running_monitor(cfg) else {
        println!("The monitor is not running. The new version is used from the next start on.");
        return 0;
    };
    println!("Restarting the monitor...");
    if let Err(e) = Storage::new(&cfg.db_path()).and_then(|mut st| st.request_restart()) {
        return fail(format!("{}. Restart the monitor yourself.", e));
    }
    for _ in 0..240 {
        std::thread::sleep(std::time::Duration::from_millis(250));
        match running_monitor(cfg) {
            Some(pid) if pid != old_pid => {
                println!("The monitor is running again (PID {}).", pid);
                return 0;
            }
            _ => {}
        }
    }
    fail("The monitor has not restarted. Stop it in the tray menu and start it again.".to_string())
}

/// PID of the monitor that uses this data folder, if there is one.
fn running_monitor(cfg: &MonitorConfig) -> Option<u32> {
    let state = read_state_file(&cfg.state_path())?;
    let pid = u32::try_from(state["pid"].as_u64()?).ok()?;
    (!state["stopped"].as_bool().unwrap_or(false) && is_monitor_process(pid)).then_some(pid)
}

pub fn cmd_status(cfg: &MonitorConfig) -> i32 {
    let state = read_state_file(&cfg.state_path());
    let db = db_summary(&cfg.db_path());

    if let Some(ref st) = state {
        let pid = st["pid"].as_u64().unwrap_or(0) as u32;
        let updated = st["updated_at"].as_f64().unwrap_or_else(|| {
            st["updated"]
                .as_str()
                .and_then(|s| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").ok())
                .and_then(|ndt| ndt.and_local_timezone(Local).single())
                .map(|dt| dt.timestamp() as f64)
                .unwrap_or(0.0)
        });
        let age = (unix_now() - updated).max(0.0);
        let eng = st["engine"].as_str().unwrap_or("python-v3");
        // The number may belong to another program by now.
        let running = !st["stopped"].as_bool().unwrap_or(false)
            && if eng.starts_with("python") {
                winapi::pid_exists(pid)
            } else {
                is_monitor_process(pid)
            };
        let monitor = if !running {
            format!("STOPPED (last update {} ago)", fmt_duration(age))
        } else if age < 60.0 {
            format!("RUNNING (PID {}, updated {:.0}s ago)", pid, age)
        } else {
            format!(
                "NOT RESPONDING (PID {}, last update {} ago)",
                pid,
                fmt_duration(age)
            )
        };
        println!("Monitor: {} [{}]", monitor, eng);
        let stalls = st["sampling"]["stalls"].as_u64().unwrap_or(0);
        if stalls > 0 {
            println!(
                "Gaps:    {} since the start because the PC was too busy (longest {})",
                stalls,
                fmt_duration(st["sampling"]["longest_gap_sec"].as_f64().unwrap_or(0.0))
            );
        }
        if let Some(sum) = st["summary"].as_str() {
            println!("Now:     {}", sum);
        }
        let act = &st["activity"];
        if let Some(fg) = act["foreground"].as_str() {
            let idle_note = if act["user_idle"].as_bool().unwrap_or(false) {
                " (user idle)"
            } else {
                ""
            };
            println!("Active:  foreground = {}{}", fg, idle_note);
        }
        if let Some(top_cpu) = act["top_cpu"].as_array() {
            if !top_cpu.is_empty() {
                let s: Vec<String> = top_cpu
                    .iter()
                    .map(|c| {
                        format!(
                            "{} ({} cores)",
                            c["name"].as_str().unwrap_or("?"),
                            c["cores"].as_f64().unwrap_or(0.0)
                        )
                    })
                    .collect();
                println!("Top CPU: {}", s.join(", "));
            }
        }
        if let Some(top_mem) = act["top_memory"].as_array() {
            if !top_mem.is_empty() {
                let s: Vec<String> = top_mem
                    .iter()
                    .take(3)
                    .map(|p| {
                        format!(
                            "{} ({} MB)",
                            p["name"].as_str().unwrap_or("?"),
                            p["private_mb"].as_i64().unwrap_or(0)
                        )
                    })
                    .collect();
                println!("Top RAM: {}", s.join(", "));
            }
        }

        let resp = &st["responsiveness"];
        if resp["alive"].as_bool().unwrap_or(false) {
            let mut parts = Vec::new();
            for k in ["foreground", "taskbar", "compositor"] {
                let t = &resp["threads"][k];
                if t.is_object() {
                    let mut tag = format!("{:.0} ms", t["latency_ms"].as_f64().unwrap_or(0.0));
                    if t["hung"].as_bool().unwrap_or(false) {
                        tag.push_str(" HUNG");
                    } else if t["timed_out"].as_bool().unwrap_or(false) {
                        tag.push_str(" TIMEOUT");
                    }
                    parts.push(format!("{} {}", k, tag));
                }
            }
            if !parts.is_empty() {
                println!("UI ping: {}", parts.join(", "));
            }
        } else if st["ui_probe"].is_object() {
            let up = &st["ui_probe"];
            println!(
                "UI ping: {} probes, {} freezes, max late {:.2}s (boosted={})",
                up["probes"].as_i64().unwrap_or(0),
                up["freezes"].as_i64().unwrap_or(0),
                up["max_late_sec"].as_f64().unwrap_or(0.0),
                up["boosted"].as_bool().unwrap_or(false)
            );
        }

        let m = &st["model"];
        if m["ready"].as_bool().unwrap_or(false) || m["windows"].as_i64().unwrap_or(0) > 0 {
            let trained_ago_min = m["trained_ago_min"].as_f64().unwrap_or_else(|| {
                m["trained"]
                    .as_str()
                    .and_then(|s| {
                        chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").ok()
                    })
                    .and_then(|ndt| ndt.and_local_timezone(Local).single())
                    .map(|dt| ((unix_now() - dt.timestamp() as f64) / 60.0).max(0.0))
                    .unwrap_or(0.0)
            });
            println!(
                "Model:   ready ({} windows / {:.1} h of history, threshold {:.2}, trained {:.0} min ago)",
                m["windows"].as_i64().unwrap_or(0),
                m["hours_of_data"].as_f64().unwrap_or(0.0),
                m["threshold"].as_f64().unwrap_or(0.0),
                trained_ago_min
            );
        } else {
            println!(
                "Model:   collecting baseline (need {:.1} h; have {:.1} h)",
                m["min_training_hours"]
                    .as_f64()
                    .unwrap_or(cfg.min_training_hours),
                db["span_hours"].as_f64().unwrap_or(0.0)
            );
        }

        if let Some(notif) = st.get("notifications").filter(|v| v.is_object()) {
            let enabled = notif["enabled"]
                .as_bool()
                .unwrap_or(cfg.toast_notifications);
            let paused_sec = notif["paused_sec"].as_u64().unwrap_or(0);
            let min_sev = notif["min_severity"]
                .as_str()
                .unwrap_or(&cfg.toast_min_severity);
            if !enabled {
                println!("Alerts:  MUTED (use tray menu or `resmon notify on` to re-enable)");
            } else if paused_sec > 0 {
                let mins = (paused_sec as f64 / 60.0).ceil() as u64;
                println!("Alerts:  PAUSED ({} min left)", mins);
            } else {
                println!("Alerts:  enabled (min severity: {})", min_sev);
            }
        }

        if let Some(open_evs) = st["open_events"].as_array() {
            if !open_evs.is_empty() {
                println!("Open ({}):", open_evs.len());
                for ev in open_evs {
                    let tag = ev["severity"]
                        .as_str()
                        .or_else(|| ev["kind"].as_str())
                        .unwrap_or("info");
                    println!("  [{}] {}", tag, ev["title"].as_str().unwrap_or(""));
                }
            }
        }
    } else {
        println!("Monitor: not started yet (no state.json)");
    }

    println!(
        "Storage: {} windows ({:.1} h), {} 1s samples, {} total events in {}",
        db["windows"].as_i64().unwrap_or(0),
        db["span_hours"].as_f64().unwrap_or(0.0),
        db["samples"].as_i64().unwrap_or(0),
        db["events"].as_i64().unwrap_or(0),
        cfg.db_path().display()
    );
    0
}

pub fn cmd_report(
    cfg: &MonitorConfig,
    hours: f64,
    kind: Option<&str>,
    limit: usize,
    verbose: bool,
    json_out: bool,
) -> i32 {
    if !cfg.db_path().exists() {
        println!("No database yet. Start the monitor with: resmon");
        return 0;
    }
    let st = match Storage::open_readonly(&cfg.db_path()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let since = unix_now() - hours * 3600.0;
    let mut rows = st.query_events(since, kind, limit + 1);
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".to_string())
        );
        if truncated {
            eprintln!("Only the newest {} events are shown; raise --limit.", limit);
        }
        return 0;
    }
    if rows.is_empty() {
        println!("No events in the last {:.0} h.", hours);
        return 0;
    }
    println!(
        "Events in the last {:.0} h ({}{}):\n",
        hours,
        rows.len(),
        if truncated {
            " newest; use --limit to see more"
        } else {
            ""
        }
    );
    for r in rows {
        let t_str = Local
            .timestamp_opt(r.ts as i64, 0)
            .single()
            .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_default();
        let dur_s = (r.ts_end - r.ts).max(0.0);
        let dur = if dur_s >= 1.0 {
            format!(" ({})", fmt_duration(dur_s))
        } else {
            String::new()
        };
        println!(
            "#{:<4} {}  {:8}  {:18}{}  {}",
            r.id, t_str, r.severity, r.kind, dur, r.title
        );
        if verbose {
            if let Some(obj) = r.details.as_object() {
                for (k, v) in obj {
                    if k == "hang_capture" && v.is_object() {
                        println!("      hang_capture:");
                        for line in crate::hangcapture::render_lines(v) {
                            println!("        {}", line);
                        }
                    } else if let Some(others) = v.as_array().filter(|_| k == "affected") {
                        for other in others {
                            print_affected(other);
                        }
                    } else {
                        println!("      {}: {}", k, v);
                    }
                }
            }
        }
    }
    0
}

/// Another window that froze in the same incident, with its captured stack.
fn print_affected(other: &serde_json::Value) {
    println!(
        "      affected: {} {} pid {}: {} ({})",
        other["source"].as_str().unwrap_or("?"),
        other["process"].as_str().unwrap_or(""),
        other["pid"].as_u64().unwrap_or(0),
        fmt_duration(other["duration_sec"].as_f64().unwrap_or(0.0)),
        other["cause"].as_str().unwrap_or("unknown cause")
    );
    if other["hang_capture"].is_object() {
        for line in crate::hangcapture::render_lines(&other["hang_capture"]) {
            println!("        {}", line);
        }
    }
}

pub fn cmd_explain(
    cfg: &MonitorConfig,
    target: &str,
    kind: Option<&str>,
    question: Option<&str>,
    offline: bool,
    prompt_only: bool,
    json_out: bool,
) -> i32 {
    if !cfg.db_path().exists() {
        println!("No database yet. Start the monitor with: resmon");
        return 0;
    }
    let st = match Storage::open_readonly(&cfg.db_path()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };

    let target_trimmed = target.trim();
    let event_id = if target_trimmed.is_empty() || target_trimmed.eq_ignore_ascii_case("latest") {
        None
    } else {
        match target_trimmed.trim_start_matches('#').parse::<i64>() {
            Ok(id) => Some(id),
            Err(_) => {
                eprintln!(
                    "Invalid event target {:?}: pass an event ID (e.g. `42`) or `latest`.",
                    target
                );
                return 2;
            }
        }
    };

    if prompt_only {
        let Some(ctx) = build_event_context(&st, cfg, event_id, kind) else {
            println!("No matching event found.");
            return 1;
        };
        println!(
            "{}\n\n---\nTelemetry Context:\n{}",
            SYSTEM_PROMPT,
            serde_json::to_string_pretty(&ctx).unwrap_or_default()
        );
        return 0;
    }

    let Some(res) = explain_event(&st, cfg, event_id, kind, question, offline) else {
        println!("No matching event found.");
        return 1;
    };

    if json_out {
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
    } else {
        println!("[{}]\n", res["engine"].as_str().unwrap_or("offline-rca"));
        print_note(&res);
        println!("{}", res["explanation"].as_str().unwrap_or(""));
    }
    0
}

fn print_note(res: &serde_json::Value) {
    if let Some(note) = res["note"].as_str() {
        eprintln!("{}\n", note);
    }
}

pub fn cmd_ask(
    cfg: &MonitorConfig,
    question: &str,
    hours: f64,
    offline: bool,
    json_out: bool,
) -> i32 {
    if !cfg.db_path().exists() {
        println!("No database yet. Start the monitor with: resmon");
        return 0;
    }
    let st = match Storage::open_readonly(&cfg.db_path()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let res = ask_question(&st, cfg, question, hours, offline);
    if json_out {
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
    } else {
        println!("[{}]\n", res["engine"].as_str().unwrap_or("offline-rca"));
        print_note(&res);
        println!("{}", res["answer"].as_str().unwrap_or(""));
    }
    0
}

pub fn cmd_diagnose(cfg: &MonitorConfig, hours: f64, json_out: bool) -> i32 {
    if !cfg.db_path().exists() {
        println!("No database yet. Start the monitor with: resmon");
        return 0;
    }
    let st = match Storage::open_readonly(&cfg.db_path()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let res = audit_system_health(&st, cfg, hours);
    if json_out {
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
    } else {
        println!("{}", res["report"].as_str().unwrap_or(""));
    }
    0
}

pub fn cmd_tune(cfg: &MonitorConfig, days: Option<f64>) -> i32 {
    if !cfg.db_path().exists() {
        println!("No database yet.");
        return 0;
    }
    let st = match Storage::open_readonly(&cfg.db_path()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let windows = st.load_windows(days);
    let min_w = ((cfg.min_training_hours * 3600.0) / (cfg.window_sec as f64)).max(1.0) as usize;
    if windows.len() < min_w * 2 {
        println!(
            "Need at least ~{:.1} h of history to replay; have {:.1} h.",
            cfg.min_training_hours * 2.0,
            (windows.len() as f64) * (cfg.window_sec as f64) / 3600.0
        );
        return 0;
    }
    let rows = tune_grid(&windows, cfg, &[0.0005, 0.001, 0.002, 0.005], &[2, 3, 6]);
    let span_days = rows.first().and_then(|r| r["days"].as_f64()).unwrap_or(0.0);
    println!(
        "Replayed {} windows ({:.2} days):\n",
        windows.len(),
        span_days
    );
    println!("  alert_quantile   min_consecutive_windows   episodes   episodes/day");
    for r in rows {
        let q = r["alert_quantile"].as_f64().unwrap_or(0.0);
        let k = r["min_consecutive_windows"].as_u64().unwrap_or(0) as usize;
        let mark = if (q - cfg.alert_quantile).abs() < 1e-9 && k == cfg.min_consecutive_windows {
            "  <-- current"
        } else {
            ""
        };
        println!(
            "  {:14.4}   {:23}   {:8}   {:12.2}{}",
            q,
            k,
            r["events"].as_u64().unwrap_or(0),
            r["per_day"].as_f64().unwrap_or(0.0),
            mark
        );
    }
    0
}

pub fn cmd_reset(cfg: &MonitorConfig, yes: bool) -> i32 {
    if !yes {
        print!(
            "Delete all recorded metrics, events, and learned model in {:?}? [y/N] ",
            cfg.data_dir
        );
        let _ = io::stdout().flush();
        let mut ans = String::new();
        if io::stdin().read_line(&mut ans).is_err() || !ans.trim().eq_ignore_ascii_case("y") {
            println!("Aborted.");
            return 0;
        }
    }
    // Deleting files under a running monitor would leave it half reset.
    let mut lock = InstanceLock::new(cfg.lock_path());
    if let Err(e) = lock.acquire() {
        eprintln!("{}", e);
        return 1;
    }
    for p in [
        cfg.db_path(),
        cfg.model_path(),
        cfg.data_dir.join("model.npz"),
        cfg.state_path(),
        cfg.events_jsonl_path(),
        logfile::rotated(&cfg.events_jsonl_path()),
    ] {
        for ext in ["", "-wal", "-shm"] {
            let target = PathBuf::from(format!("{}{}", p.display(), ext));
            if target.exists() {
                if let Err(e) = std::fs::remove_file(&target) {
                    eprintln!("Could not remove {}: {}", target.display(), e);
                    return 1;
                }
            }
        }
    }
    println!("Reset complete.");
    0
}

pub fn cmd_notify(cfg: &MonitorConfig, action: &str) -> i32 {
    let act = action.trim().to_ascii_lowercase();
    match act.as_str() {
        "status" => {
            let enabled = if cfg.db_path().exists() {
                Storage::open_readonly(&cfg.db_path())
                    .ok()
                    .and_then(|st| st.get_notifications_enabled())
                    .unwrap_or(cfg.toast_notifications)
            } else {
                cfg.toast_notifications
            };
            let paused_sec = read_state_file(&cfg.state_path())
                .filter(|st| !st["stopped"].as_bool().unwrap_or(true))
                .and_then(|st| st["notifications"]["paused_sec"].as_u64())
                .unwrap_or(0);
            if !enabled {
                println!("Notifications: OFF (muted; events are still logged)");
            } else if paused_sec > 0 {
                let mins = (paused_sec as f64 / 60.0).ceil() as u64;
                println!(
                    "Notifications: PAUSED ({} min left; min severity: {})",
                    mins, cfg.toast_min_severity
                );
            } else {
                println!(
                    "Notifications: ON (min severity: {})",
                    cfg.toast_min_severity
                );
            }
            0
        }
        "on" | "off" | "toggle" => {
            let mut st = match Storage::new(&cfg.db_path()) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{}", e);
                    return 1;
                }
            };
            let cur = st
                .get_notifications_enabled()
                .unwrap_or(cfg.toast_notifications);
            let next = match act.as_str() {
                "on" => true,
                "off" => false,
                _ => !cur,
            };
            if let Err(e) = st.set_notifications_enabled(next) {
                eprintln!("{}", e);
                return 1;
            }
            if next {
                println!(
                    "Notifications: ON (min severity: {})",
                    cfg.toast_min_severity
                );
            } else {
                println!("Notifications: OFF (muted; events are still logged)");
            }
            0
        }
        _ => {
            eprintln!(
                "Invalid action {:?}: expected 'toggle', 'on', 'off', or 'status'.",
                action
            );
            2
        }
    }
}
