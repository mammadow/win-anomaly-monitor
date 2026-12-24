//! Configuration loading and validation (`config.toml`).
//!
//! All settings have sensible defaults so `resmon` works out of the box with no
//! config file. Supports both v4 keys and legacy v3 `config.example.toml` keys.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Complete runtime configuration for `resmon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MonitorConfig {
    pub data_dir: PathBuf,

    // Sampling & aggregation
    pub sample_interval_sec: f64,
    pub window_sec: i64,
    pub process_interval_sec: f64,
    pub user_idle_after_sec: f64,

    // GPU polling (Optimus / D3cold safe)
    pub gpu_poll_when_awake_sec: f64,
    pub gpu_poll_when_asleep_sec: f64,

    // Anomaly detector (adaptive LOF-style kNN)
    pub training_days: i64,
    pub min_training_hours: f64,
    pub retrain_interval_min: f64,
    pub max_training_windows: usize,
    pub alert_quantile: f64,
    pub min_consecutive_windows: usize,
    pub episode_gap_windows: usize,
    pub grace_period_sec: f64,

    // Hard safety ceilings
    pub ram_high_pct: f64,
    pub commit_high_pct: f64,
    pub memory_sustain_sec: f64,
    pub gpu_temp_warn_c: f64,
    pub gpu_temp_crit_c: f64,
    pub gpu_throttle_min_temp_c: f64,
    pub gpu_temp_sustain_sec: f64,
    pub gpu_battery_wake_sustain_sec: f64,
    pub disk_free_warn_gb: f64,
    pub disk_free_crit_gb: f64,
    pub net_upload_floor_mbps: f64,
    pub net_upload_sustain_sec: f64,
    pub ports_high_pct: f64,

    // UI & compositor responsiveness probe
    pub ui_probe_enabled: bool,
    pub ui_probe_interval_ms: u64,
    pub ui_ping_timeout_ms: u64,
    pub ui_stall_warn_ms: f64,
    pub ui_freeze_sustain_sec: f64,
    pub ui_severe_freeze_sec: f64,
    /// Snapshot wait chain + call stack of a frozen foreground/taskbar thread mid-stall.
    pub ui_hang_capture: bool,
    pub dpc_storm_pct: f64,

    // Process behavior detectors
    pub cmdline_attribution: bool,
    pub background_cpu_cores: f64,
    pub background_cpu_sustain_sec: f64,
    pub leak_history_hours: f64,
    pub leak_min_history_hours: f64,
    pub leak_min_growth_mb: f64,
    pub handle_leak_min_growth: f64,
    pub handle_growth_min_count: f64,
    pub handle_absolute_limit: f64,
    pub ignore_processes: Vec<String>,

    // Notifications & system tray
    pub toast_notifications: bool,
    pub toast_min_severity: String,
    pub notification_cooldown_sec: f64,
    pub tray_enabled: bool,

    // Retention
    pub retain_samples_days: i64,
    pub retain_windows_days: i64,
    pub retain_events_days: i64,

    // Optional language model for `explain` / `ask`
    pub ai_provider: String,
    pub ai_endpoint: String,
    pub ai_model: String,
    pub ai_api_key_env: String,
    pub ai_timeout_sec: f64,
    pub ai_context_minutes: i64,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("data"),
            sample_interval_sec: 1.0,
            window_sec: 10,
            process_interval_sec: 5.0,
            user_idle_after_sec: 300.0,
            gpu_poll_when_awake_sec: 2.0,
            gpu_poll_when_asleep_sec: 60.0,
            training_days: 14,
            min_training_hours: 1.0,
            retrain_interval_min: 30.0,
            max_training_windows: 30_000,
            alert_quantile: 0.001,
            min_consecutive_windows: 3,
            episode_gap_windows: 3,
            grace_period_sec: 120.0,
            ram_high_pct: 92.0,
            commit_high_pct: 90.0,
            memory_sustain_sec: 60.0,
            gpu_temp_warn_c: 85.0,
            gpu_temp_crit_c: 92.0,
            gpu_throttle_min_temp_c: 70.0,
            gpu_temp_sustain_sec: 30.0,
            gpu_battery_wake_sustain_sec: 180.0,
            disk_free_warn_gb: 15.0,
            disk_free_crit_gb: 5.0,
            net_upload_floor_mbps: 5.0,
            net_upload_sustain_sec: 120.0,
            ports_high_pct: 70.0,
            ui_probe_enabled: true,
            ui_probe_interval_ms: 250,
            ui_ping_timeout_ms: 2000,
            ui_stall_warn_ms: 500.0,
            ui_freeze_sustain_sec: 1.0,
            ui_severe_freeze_sec: 5.0,
            ui_hang_capture: true,
            dpc_storm_pct: 15.0,
            cmdline_attribution: true,
            background_cpu_cores: 1.5,
            background_cpu_sustain_sec: 600.0,
            leak_history_hours: 6.0,
            leak_min_history_hours: 1.0,
            leak_min_growth_mb: 500.0,
            handle_leak_min_growth: 2000.0,
            handle_growth_min_count: 10_000.0,
            handle_absolute_limit: 50_000.0,
            ignore_processes: Vec::new(),
            toast_notifications: true,
            toast_min_severity: "warning".to_string(),
            notification_cooldown_sec: 600.0,
            tray_enabled: false,
            retain_samples_days: 2,
            retain_windows_days: 30,
            retain_events_days: 180,
            ai_provider: "auto".to_string(),
            ai_endpoint: String::new(),
            ai_model: String::new(),
            ai_api_key_env: "OPENAI_API_KEY".to_string(),
            ai_timeout_sec: 45.0,
            ai_context_minutes: 15,
        }
    }
}

impl MonitorConfig {
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("metrics.db")
    }

    pub fn events_jsonl_path(&self) -> PathBuf {
        self.data_dir.join("events.jsonl")
    }

    pub fn state_path(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }

    pub fn model_path(&self) -> PathBuf {
        self.data_dir.join("model.bin")
    }

    pub fn lock_path(&self) -> PathBuf {
        self.data_dir.join("monitor.lock")
    }

    /// Validate all configuration parameters, returning `Err(String)` if any invariant is violated.
    pub fn validate(&self) -> Result<(), String> {
        let mut bad = Vec::new();

        // NaN fails every comparison, so test for what is allowed, not for what is not.
        let mut positive = |name: &str, v: f64| {
            if !(v.is_finite() && v > 0.0) {
                bad.push(format!("{} must be > 0", name));
            }
        };
        positive("sample_interval_sec", self.sample_interval_sec);
        positive("process_interval_sec", self.process_interval_sec);
        positive("user_idle_after_sec", self.user_idle_after_sec);
        positive("gpu_poll_when_awake_sec", self.gpu_poll_when_awake_sec);
        positive("gpu_poll_when_asleep_sec", self.gpu_poll_when_asleep_sec);
        positive("min_training_hours", self.min_training_hours);
        positive("retrain_interval_min", self.retrain_interval_min);
        positive("ram_high_pct", self.ram_high_pct);
        positive("commit_high_pct", self.commit_high_pct);
        positive("net_upload_floor_mbps", self.net_upload_floor_mbps);
        positive("ui_stall_warn_ms", self.ui_stall_warn_ms);
        positive("ui_freeze_sustain_sec", self.ui_freeze_sustain_sec);
        positive("dpc_storm_pct", self.dpc_storm_pct);
        positive("background_cpu_cores", self.background_cpu_cores);
        positive(
            "background_cpu_sustain_sec",
            self.background_cpu_sustain_sec,
        );
        positive("leak_history_hours", self.leak_history_hours);
        positive("leak_min_history_hours", self.leak_min_history_hours);
        positive("leak_min_growth_mb", self.leak_min_growth_mb);
        positive("handle_leak_min_growth", self.handle_leak_min_growth);
        positive("handle_growth_min_count", self.handle_growth_min_count);
        positive("handle_absolute_limit", self.handle_absolute_limit);
        positive("ai_timeout_sec", self.ai_timeout_sec);

        let mut not_negative = |name: &str, v: f64| {
            if !(v.is_finite() && v >= 0.0) {
                bad.push(format!("{} must be >= 0", name));
            }
        };
        not_negative("grace_period_sec", self.grace_period_sec);
        not_negative("memory_sustain_sec", self.memory_sustain_sec);
        not_negative("gpu_temp_sustain_sec", self.gpu_temp_sustain_sec);
        not_negative(
            "gpu_battery_wake_sustain_sec",
            self.gpu_battery_wake_sustain_sec,
        );
        not_negative("disk_free_crit_gb", self.disk_free_crit_gb);
        not_negative("net_upload_sustain_sec", self.net_upload_sustain_sec);
        not_negative("notification_cooldown_sec", self.notification_cooldown_sec);

        // A retention of 0 or less would delete the whole history on the next prune.
        let mut at_least_one = |name: &str, v: i64| {
            if v < 1 {
                bad.push(format!("{} must be >= 1", name));
            }
        };
        at_least_one("training_days", self.training_days);
        at_least_one("retain_samples_days", self.retain_samples_days);
        at_least_one("retain_windows_days", self.retain_windows_days);
        at_least_one("retain_events_days", self.retain_events_days);
        at_least_one("ai_context_minutes", self.ai_context_minutes);
        at_least_one(
            "min_consecutive_windows",
            self.min_consecutive_windows as i64,
        );
        at_least_one("episode_gap_windows", self.episode_gap_windows as i64);

        let mut require = |ok: bool, msg: &str| {
            if !ok {
                bad.push(msg.to_string());
            }
        };
        require(
            self.window_sec as f64 >= self.sample_interval_sec,
            "window_sec must be >= sample_interval_sec",
        );
        require(
            0.0 < self.alert_quantile && self.alert_quantile < 0.5,
            "alert_quantile must be in (0, 0.5)",
        );
        require(
            self.max_training_windows >= 100,
            "max_training_windows must be >= 100",
        );
        require(
            self.leak_history_hours >= self.leak_min_history_hours,
            "leak_history_hours must be >= leak_min_history_hours",
        );
        require(
            self.gpu_temp_crit_c > self.gpu_temp_warn_c,
            "gpu_temp_crit_c must be > gpu_temp_warn_c",
        );
        require(
            (0.0..=125.0).contains(&self.gpu_throttle_min_temp_c),
            "gpu_throttle_min_temp_c must be in [0, 125]",
        );
        require(
            0.0 < self.ports_high_pct && self.ports_high_pct <= 100.0,
            "ports_high_pct must be in (0, 100]",
        );
        require(
            self.disk_free_crit_gb < self.disk_free_warn_gb,
            "disk_free_crit_gb must be < disk_free_warn_gb",
        );
        require(
            self.ui_probe_interval_ms >= 50,
            "ui_probe_interval_ms must be >= 50",
        );
        require(
            self.ui_ping_timeout_ms as f64 >= self.ui_stall_warn_ms,
            "ui_ping_timeout_ms must be >= ui_stall_warn_ms",
        );
        require(
            self.ui_severe_freeze_sec > self.ui_freeze_sustain_sec,
            "ui_severe_freeze_sec must be > ui_freeze_sustain_sec",
        );
        if !matches!(
            self.toast_min_severity.as_str(),
            "info" | "warning" | "critical"
        ) {
            bad.push("toast_min_severity must be 'info', 'warning', or 'critical'".to_string());
        }
        if !matches!(
            self.ai_provider.as_str(),
            "auto" | "ollama" | "openai" | "offline"
        ) {
            bad.push("ai_provider must be 'auto', 'ollama', 'openai', or 'offline'".to_string());
        }
        if bad.is_empty() {
            Ok(())
        } else {
            Err(format!("Invalid config.toml: {}", bad.join("; ")))
        }
    }
}

/// v3 settings without a v4 equivalent.
const UNSUPPORTED_V3_KEYS: [&str; 9] = [
    "max_event_minutes",
    "ml_cooldown_min",
    "ml_mature_hours",
    "low_disk_free_percent",
    "upload_burst_mb",
    "upload_burst_sec",
    "openai_api_key",
    "efficiency_mode",
    "log_level",
];

/// Flatten any `[section]` tables in `config.toml` and translate legacy v3 keys.
fn flatten_and_normalize_toml(
    value: toml::Value,
    warnings: &mut Vec<String>,
) -> toml::map::Map<String, toml::Value> {
    let mut raw = toml::map::Map::new();
    if let toml::Value::Table(tbl) = value {
        for (k, v) in tbl {
            if let toml::Value::Table(sub) = v {
                for (sk, sv) in sub {
                    raw.insert(sk, sv);
                }
            } else {
                raw.insert(k, v);
            }
        }
    }

    let mut out = toml::map::Map::new();
    for (k, v) in raw {
        match k.as_str() {
            "ram_pressure_percent" => {
                out.insert("ram_high_pct".to_string(), v);
            }
            "commit_pressure_percent" => {
                out.insert("commit_high_pct".to_string(), v);
            }
            "memory_pressure_sec" => {
                out.insert("memory_sustain_sec".to_string(), v);
            }
            "low_disk_free_gb" => {
                out.insert("disk_free_warn_gb".to_string(), v);
            }
            "gpu_thermal_sec" => {
                out.insert("gpu_temp_sustain_sec".to_string(), v);
            }
            "background_cpu_minutes" => {
                if let Some(m) = v.as_float().or_else(|| v.as_integer().map(|i| i as f64)) {
                    out.insert(
                        "background_cpu_sustain_sec".to_string(),
                        toml::Value::Float(m * 60.0),
                    );
                }
            }
            "gpu_awake_idle_minutes" => {
                if let Some(m) = v.as_float().or_else(|| v.as_integer().map(|i| i as f64)) {
                    out.insert(
                        "gpu_battery_wake_sustain_sec".to_string(),
                        toml::Value::Float(m * 60.0),
                    );
                }
            }
            "ui_freeze_probe" => {
                out.insert("ui_probe_enabled".to_string(), v);
            }
            "ui_freeze_sec" => {
                out.insert("ui_freeze_sustain_sec".to_string(), v);
            }
            "ui_probe_interval_sec" => {
                if let Some(s) = v.as_float().or_else(|| v.as_integer().map(|i| i as f64)) {
                    out.insert(
                        "ui_probe_interval_ms".to_string(),
                        toml::Value::Integer((s * 1000.0).round() as i64),
                    );
                }
            }
            "notify" => {
                out.insert("toast_notifications".to_string(), v);
            }
            "notify_min_severity" => {
                out.insert("toast_min_severity".to_string(), v);
            }
            "window_retention_days" => {
                if let Some(d) = v.as_integer().or_else(|| v.as_float().map(|f| f as i64)) {
                    out.insert("retain_windows_days".to_string(), toml::Value::Integer(d));
                }
            }
            "event_retention_days" => {
                if let Some(d) = v.as_integer().or_else(|| v.as_float().map(|f| f as i64)) {
                    out.insert("retain_events_days".to_string(), toml::Value::Integer(d));
                }
            }
            "close_after_normal_windows" => {
                out.insert("episode_gap_windows".to_string(), v);
            }
            "ollama_url" | "openai_base_url" => {
                out.insert("ai_endpoint".to_string(), v);
            }
            "ollama_model" | "openai_model" => {
                out.insert("ai_model".to_string(), v);
            }
            "raw_retention_hours" => {
                if let Some(h) = v.as_float().or_else(|| v.as_integer().map(|i| i as f64)) {
                    out.insert(
                        "retain_samples_days".to_string(),
                        toml::Value::Integer((h / 24.0).ceil() as i64),
                    );
                }
            }
            old if UNSUPPORTED_V3_KEYS.contains(&old) => {
                warnings.push(format!("setting {:?} is from v3 and has no effect", old));
            }
            _ => {
                out.insert(k, v);
            }
        }
    }
    out
}

/// Setting names accepted in `config.toml` (after legacy keys are translated).
pub fn known_fields() -> HashSet<String> {
    match serde_json::to_value(MonitorConfig::default()) {
        Ok(serde_json::Value::Object(m)) => m.into_iter().map(|(k, _)| k).collect(),
        _ => HashSet::new(),
    }
}

/// [`load_config_with_warnings`], printing the warnings to stderr.
pub fn load_config(path: Option<&Path>) -> Result<MonitorConfig, String> {
    let (cfg, warnings) = load_config_with_warnings(path)?;
    for w in &warnings {
        eprintln!("WARN: {}", w);
    }
    Ok(cfg)
}

/// Load `MonitorConfig` from `path`, or auto-discover `config.toml` / `data/` from the current
/// directory or the project directory (when run from elsewhere via `PATH`). Also returns
/// warnings about settings that are unknown or have no effect.
pub fn load_config_with_warnings(
    path: Option<&Path>,
) -> Result<(MonitorConfig, Vec<String>), String> {
    let mut warnings = Vec::new();
    let (target_config, default_data_dir) = locate_config(path);
    if path.is_some() && !target_config.is_file() {
        return Err(format!("Config file {} not found", target_config.display()));
    }
    let mut cfg = MonitorConfig {
        data_dir: default_data_dir,
        ..MonitorConfig::default()
    };

    if target_config.exists() {
        let content = std::fs::read_to_string(&target_config)
            .map_err(|e| format!("Failed to read {}: {}", target_config.display(), e))?;
        let raw_val: toml::Value = toml::from_str(&content)
            .map_err(|e| format!("Failed to parse {}: {}", target_config.display(), e))?;
        let flat = flatten_and_normalize_toml(raw_val, &mut warnings);
        let known = known_fields();
        for key in flat.keys() {
            if !known.contains(key.as_str()) {
                warnings.push(format!("unknown setting {:?}", key));
            }
        }
        for w in &mut warnings {
            *w = format!("{}: {}", target_config.display(), w);
        }
        let default_fallback_data = cfg.data_dir.clone();
        let has_data_dir = flat.contains_key("data_dir");
        let flat_val = toml::Value::Table(flat);
        cfg = flat_val
            .try_into()
            .map_err(|e: toml::de::Error| format!("Invalid config values: {}", e))?;
        if !has_data_dir {
            cfg.data_dir = default_fallback_data;
        } else if cfg.data_dir.is_relative() {
            if let Some(parent) = target_config.parent() {
                if !parent.as_os_str().is_empty() && path.is_none() {
                    cfg.data_dir = parent.join(&cfg.data_dir);
                }
            }
        }
    }

    cfg.validate()?;
    if !cfg.data_dir.exists() {
        let _ = std::fs::create_dir_all(&cfg.data_dir);
    }
    Ok((cfg, warnings))
}

/// `(config.toml path, data directory used unless the config sets one)`. Without an explicit
/// path this is the first of the current directory, the executable's directory and the source
/// checkout that holds a config or recorded data.
pub fn locate_config(path: Option<&Path>) -> (PathBuf, PathBuf) {
    if let Some(explicit) = path {
        return (explicit.to_path_buf(), PathBuf::from("data"));
    }
    let in_use = |dir: &Path| {
        dir.join("config.toml").exists()
            || dir.join("data").join("metrics.db").exists()
            || dir.join("data").join("state.json").exists()
    };
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf));
    let source_dir = option_env!("CARGO_MANIFEST_DIR").map(PathBuf::from);
    [Some(PathBuf::new()), exe_dir, source_dir]
        .into_iter()
        .flatten()
        .find(|dir| in_use(dir))
        .map(|dir| (dir.join("config.toml"), dir.join("data")))
        .unwrap_or_else(|| (PathBuf::from("config.toml"), PathBuf::from("data")))
}
