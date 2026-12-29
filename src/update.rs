//! Looking for a new version and installing it.
//!
//! The network is used only when the user asks (tray menu, `resmon update`) or has turned on
//! automatic updates. A new version comes from the GitHub releases of this repository over
//! HTTPS and is checked against the release's `SHA256SUMS.txt` before anything is replaced.
//!
//! Windows lets a running program be renamed but not overwritten. [`install`] therefore moves
//! the current files to `*.old` and puts the new ones in their place. The monitor then saves,
//! stops, starts the new version ([`hand_over`]) and stays until that one runs. If it does not,
//! the old files are moved back and started again.

use crate::engine::read_state_file;
use crate::logfile;
use crate::winapi;
use serde_json::Value;
use std::ffi::{c_void, OsString};
use std::fs;
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const LATEST_RELEASE: &str =
    "https://api.github.com/repos/mammadow/win-anomaly-monitor/releases/latest";
/// Files are only accepted from here.
const DOWNLOADS: &str = "https://github.com/mammadow/win-anomaly-monitor/releases/download/";
const CHECKSUMS: &str = "SHA256SUMS.txt";

const PROGRAMS: [&str; 2] = ["resmon.exe", "resmonw.exe"];
/// Replaced if it is there. `config.toml` and `data` are never touched.
const EXAMPLE_CONFIG: &str = "config.example.toml";
const STAGING_DIR: &str = "resmon-update";
const MAX_DOWNLOAD: u64 = 64 * 1024 * 1024;
const ATTEMPTS: usize = 3;

/// How the new process learns that it was started by an update.
const RESULT_VAR: &str = "RESMON_UPDATE_RESULT";
/// A new version that neither exits nor reports readings within this time is left running.
const START_TIMEOUT: Duration = Duration::from_secs(60);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

// ── Versions and releases ─────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u64, pub u64, pub u64);

impl Version {
    /// Parse `4.2.0` or `v4.2.0`.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let mut parts = s
            .strip_prefix('v')
            .unwrap_or(s)
            .split('.')
            .map(|p| p.parse().ok());
        let version = Self(parts.next()??, parts.next()??, parts.next()??);
        parts.next().is_none().then_some(version)
    }

    pub fn current() -> Self {
        Self::parse(crate::VERSION).expect("the crate version has three numbers")
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    pub version: Version,
    /// First paragraph of the release notes.
    pub summary: String,
    pub page: String,
    /// `(file name, download address)`.
    assets: Vec<(String, String)>,
}

impl Release {
    /// Read GitHub's description of a release.
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let tag = v["tag_name"].as_str().unwrap_or("");
        let version =
            Version::parse(tag).ok_or_else(|| format!("unexpected release name {:?}", tag))?;
        let assets = v["assets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| {
                let name = a["name"].as_str()?;
                let url = a["browser_download_url"].as_str()?;
                Some((name.to_string(), url.to_string()))
            })
            .filter(|(_, url)| url.starts_with(DOWNLOADS))
            .collect();
        let notes = v["body"].as_str().unwrap_or("").replace("\r\n", "\n");
        let summary = notes.split("\n\n").next().unwrap_or("").trim();
        Ok(Self {
            version,
            summary: if summary.starts_with('#') {
                String::new()
            } else {
                summary.to_string()
            },
            page: v["html_url"].as_str().unwrap_or("").to_string(),
            assets,
        })
    }

    pub fn is_newer(&self) -> bool {
        self.version > Version::current()
    }

    fn url(&self, name: &str) -> Result<&str, String> {
        self.assets
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, url)| url.as_str())
            .ok_or_else(|| format!("release {} has no file {}", self.version, name))
    }
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .https_only(true)
        .timeout_connect(Duration::from_secs(15))
        .timeout_read(Duration::from_secs(30))
        .user_agent(&format!("resmon/{}", crate::VERSION))
        .build()
}

/// Download `url`. A connection that fails or breaks off is tried again.
fn get(agent: &ureq::Agent, url: &str) -> Result<Vec<u8>, String> {
    let mut problem = String::new();
    for attempt in 0..ATTEMPTS {
        if attempt > 0 {
            std::thread::sleep(Duration::from_secs(2));
        }
        let response = match agent.get(url).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(403 | 429, _)) => {
                return Err(
                    "GitHub is limiting requests from this address, try again in an hour"
                        .to_string(),
                )
            }
            Err(ureq::Error::Status(code, _)) => {
                return Err(format!("GitHub answered with status {}", code))
            }
            Err(ureq::Error::Transport(t)) => {
                problem = format!("no connection to GitHub ({})", t.kind());
                continue;
            }
        };
        let mut data = Vec::new();
        match response
            .into_reader()
            .take(MAX_DOWNLOAD + 1)
            .read_to_end(&mut data)
        {
            Ok(_) if data.len() as u64 > MAX_DOWNLOAD => {
                return Err("the download is larger than expected".to_string())
            }
            Ok(_) => return Ok(data),
            Err(e) => problem = format!("the download was interrupted ({})", e),
        }
    }
    Err(problem)
}

/// Ask GitHub for the latest release.
pub fn latest_release() -> Result<Release, String> {
    let answer = get(&agent(), LATEST_RELEASE)?;
    let answer: Value = serde_json::from_slice(&answer)
        .map_err(|e| format!("unreadable answer from GitHub ({})", e))?;
    Release::from_json(&answer)
}

// ── Installing ──────────────────────────────────────────────────────────────

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptHash(
        hAlgorithm: *mut c_void,
        pbSecret: *const u8,
        cbSecret: u32,
        pbInput: *const u8,
        cbInput: u32,
        pbOutput: *mut u8,
        cbOutput: u32,
    ) -> i32;
}

/// SHA-256 of `data` in hexadecimal.
pub fn sha256_hex(data: &[u8]) -> Result<String, String> {
    const BCRYPT_SHA256_ALG_HANDLE: usize = 0x41;
    let len = u32::try_from(data.len()).map_err(|_| "file too large".to_string())?;
    let mut hash = [0u8; 32];
    let status = unsafe {
        BCryptHash(
            std::ptr::without_provenance_mut(BCRYPT_SHA256_ALG_HANDLE),
            std::ptr::null(),
            0,
            data.as_ptr(),
            len,
            hash.as_mut_ptr(),
            hash.len() as u32,
        )
    };
    if status != 0 {
        return Err(format!("BCryptHash failed: 0x{:08x}", status));
    }
    Ok(hash.iter().map(|b| format!("{:02x}", b)).collect())
}

/// The checksum of `name` in the text of a `SHA256SUMS.txt`.
pub fn expected_hash(sums: &str, name: &str) -> Option<String> {
    sums.lines()
        .filter_map(|line| line.split_once(char::is_whitespace))
        .find(|(_, file)| file.trim_start().trim_start_matches('*') == name)
        .map(|(hash, _)| hash.to_ascii_lowercase())
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Removes the staging folder whatever happens.
struct Staging(PathBuf);

impl Staging {
    fn new(dir: &Path) -> Result<Self, String> {
        let path = dir.join(STAGING_DIR);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path)
            .map_err(|e| format!("cannot write to the folder {} ({})", dir.display(), e))?;
        Ok(Self(path))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Folder of the running program.
pub fn program_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "the program has no folder".to_string())
}

/// Download `release`, check it, and put it in place of the programs in `dir`. The version that
/// is running keeps running until it is restarted.
pub fn install(release: &Release, dir: &Path) -> Result<(), String> {
    let mut names: Vec<&str> = PROGRAMS
        .into_iter()
        .filter(|name| dir.join(name).exists())
        .collect();
    if names.is_empty() {
        return Err(format!("there is no resmon.exe in {}", dir.display()));
    }
    clean_up(dir);
    let staging = Staging::new(dir)?;
    let agent = agent();
    let sums = get(&agent, release.url(CHECKSUMS)?)?;
    let sums = String::from_utf8_lossy(&sums).into_owned();
    if dir.join(EXAMPLE_CONFIG).exists() && expected_hash(&sums, EXAMPLE_CONFIG).is_some() {
        names.push(EXAMPLE_CONFIG);
    }
    let fetch = |name: &str| -> Result<(), String> {
        let expected =
            expected_hash(&sums, name).ok_or_else(|| format!("no checksum for {}", name))?;
        let data = get(&agent, release.url(name)?)?;
        if sha256_hex(&data)? != expected {
            return Err(format!("the checksum of {} does not match", name));
        }
        fs::write(staging.0.join(name), data).map_err(|e| format!("cannot save {} ({})", name, e))
    };
    std::thread::scope(|s| {
        let downloads: Vec<_> = names.iter().map(|name| s.spawn(|| fetch(name))).collect();
        downloads.into_iter().try_for_each(|d| {
            d.join()
                .unwrap_or_else(|_| Err("download failed".to_string()))
        })
    })?;
    // Antivirus software may delete or block a program that was just downloaded.
    for name in PROGRAMS.iter().filter(|p| names.contains(p)) {
        let version = reported_version(&staging.0.join(name))
            .map_err(|e| format!("the new {} does not run: {}", name, e))?;
        if version != release.version {
            return Err(format!("the new {} is version {}", name, version));
        }
    }
    swap(&staging.0, dir, &names)
}

/// What `exe --version` prints.
fn reported_version(exe: &Path) -> Result<Version, String> {
    let mut child = Command::new(exe)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| e.to_string())?;
    let started = Instant::now();
    while child.try_wait().map_err(|e| e.to_string())?.is_none() {
        if started.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            return Err("it did not answer".to_string());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut out = String::new();
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_string(&mut out);
    }
    out.split_whitespace()
        .last()
        .and_then(Version::parse)
        .ok_or_else(|| "it does not tell its version".to_string())
}

// ── Replacing the files ───────────────────────────────────────────────────

fn backup(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!("{}.old", name))
}

/// Delete `file`. If it is still running, for example as a dashboard that was left open, move it
/// out of the way for [`clean_up`].
fn discard(dir: &Path, name: &str, file: &Path) -> std::io::Result<()> {
    if !file.exists() || fs::remove_file(file).is_ok() {
        return Ok(());
    }
    let stamp = chrono::Utc::now().timestamp_millis();
    fs::rename(file, dir.join(format!("{}.old{}", name, stamp)))
}

/// Move `names` from `from` to `dir` and keep the previous files as `*.old`. Either all files
/// are replaced or none.
pub fn swap(from: &Path, dir: &Path, names: &[&str]) -> Result<(), String> {
    let step = |name: &str| -> std::io::Result<()> {
        let (target, old) = (dir.join(name), backup(dir, name));
        discard(dir, name, &old)?;
        fs::rename(&target, &old)?;
        fs::rename(from.join(name), &target)
    };
    for (i, name) in names.iter().enumerate() {
        if let Err(e) = step(name) {
            restore(dir, &names[..=i]);
            return Err(format!("cannot replace {} ({})", name, e));
        }
    }
    Ok(())
}

/// Put the `*.old` files back.
fn restore(dir: &Path, names: &[&str]) {
    for name in names {
        let (target, old) = (dir.join(name), backup(dir, name));
        if old.exists() {
            let _ = discard(dir, name, &target);
            let _ = fs::rename(&old, &target);
        }
    }
}

/// Go back to the version before the last [`install`].
pub fn roll_back(dir: &Path) {
    restore(dir, &[PROGRAMS[0], PROGRAMS[1], EXAMPLE_CONFIG]);
}

/// Whether another version was installed since this process started.
pub fn was_replaced(dir: &Path) -> bool {
    PROGRAMS.iter().any(|name| backup(dir, name).exists())
}

/// Whether process `pid` is one of the programs, also after an update has renamed its file.
pub fn is_own_process(pid: u32) -> bool {
    winapi::process_image_name(pid).is_some_and(|file| {
        let file = file.to_ascii_lowercase();
        PROGRAMS
            .iter()
            .any(|name| file == *name || is_previous(&file, name))
    })
}

/// Whether `file` is a previous `name` that an update has moved out of the way.
fn is_previous(file: &str, name: &str) -> bool {
    file.strip_prefix(name)
        .and_then(|rest| rest.strip_prefix(".old"))
        .is_some_and(|stamp| stamp.bytes().all(|b| b.is_ascii_digit()))
}

/// Delete what an update left behind. Files that are still in use stay for the next time.
pub fn clean_up(dir: &Path) {
    let _ = fs::remove_dir_all(dir.join(STAGING_DIR));
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let file = entry.file_name().to_string_lossy().into_owned();
        let ours = PROGRAMS
            .iter()
            .chain([&EXAMPLE_CONFIG])
            .any(|name| is_previous(&file, name));
        if ours {
            let _ = fs::remove_file(entry.path());
        }
    }
}

// ── Restarting into the new version ───────────────────────────────────────

/// A restart that the monitor carries out once it has saved everything.
#[derive(Debug, Clone, PartialEq)]
pub struct Restart {
    /// Tell the user when it is done.
    pub notify: bool,
}

static RESTART: Mutex<Option<Restart>> = Mutex::new(None);
static BUSY: AtomicBool = AtomicBool::new(false);

/// Ask the monitor in this process to stop and start again from its file.
pub fn request_restart(stop: &AtomicBool, notify: bool) {
    if let Ok(mut r) = RESTART.lock() {
        *r = Some(Restart { notify });
    }
    stop.store(true, Ordering::SeqCst);
}

pub fn take_restart() -> Option<Restart> {
    RESTART.lock().ok()?.take()
}

/// What the previous process reports to the one it starts.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// The version before the update.
    Updated { from: String, notify: bool },
    /// The version that did not start.
    Failed { version: String, notify: bool },
}

impl Outcome {
    pub fn encode(&self) -> String {
        let (word, version, notify) = match self {
            Self::Updated { from, notify } => ("updated", from, notify),
            Self::Failed { version, notify } => ("failed", version, notify),
        };
        format!("{} {} {}", word, version, notify)
    }

    pub fn decode(s: &str) -> Option<Self> {
        let mut words = s.split(' ');
        let (word, version) = (words.next()?, words.next()?);
        Version::parse(version)?;
        let version = version.to_string();
        let notify = words.next()? == "true";
        match word {
            "updated" => Some(Self::Updated {
                from: version,
                notify,
            }),
            "failed" => Some(Self::Failed { version, notify }),
            _ => None,
        }
    }

    /// The outcome of the update that started this process, once.
    pub fn take() -> Option<Self> {
        let value = std::env::var(RESULT_VAR).ok()?;
        std::env::remove_var(RESULT_VAR);
        Self::decode(&value)
    }
}

/// Start the installed version in place of this process and make sure that it runs. Everything
/// must be saved and the data folder released before. Returns the exit code for this process.
pub fn hand_over(data_dir: &Path, state_path: &Path, restart: &Restart) -> i32 {
    let log = |level: &str, msg: &str| logfile::append(data_dir, level, msg);
    let (exe, dir) = match (std::env::current_exe(), program_dir()) {
        (Ok(exe), Ok(dir)) => (exe, dir),
        _ => {
            log("ERROR", "Cannot restart: the program's own path is unknown");
            return 1;
        }
    };
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    // In a console the shell waits for this process, so it has to stay until the end.
    let console = exe
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case(PROGRAMS[0]));
    let start = |outcome: &Outcome| -> Result<Child, String> {
        let mut cmd = Command::new(&exe);
        cmd.args(&args).env(RESULT_VAR, outcome.encode());
        if !console {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        }
        cmd.spawn().map_err(|e| e.to_string())
    };
    let finish = |mut child: Child| -> i32 {
        if console {
            child.wait().ok().and_then(|s| s.code()).unwrap_or(1)
        } else {
            0
        }
    };

    let updated = Outcome::Updated {
        from: crate::VERSION.to_string(),
        notify: restart.notify,
    };
    let problem = match start(&updated) {
        Ok(mut child) => match wait_until_running(&mut child, state_path, START_TIMEOUT) {
            Ok(()) => return finish(child),
            Err(e) => e,
        },
        Err(e) => e,
    };

    let failed = reported_version(&exe).map_or("0.0.0".to_string(), |v| v.to_string());
    log(
        "ERROR",
        &format!(
            "The new version {} did not start ({}); going back to {}",
            failed,
            problem,
            crate::VERSION
        ),
    );
    roll_back(&dir);
    let outcome = Outcome::Failed {
        version: failed,
        notify: restart.notify,
    };
    match start(&outcome) {
        Ok(child) => finish(child),
        Err(e) => {
            log("ERROR", &format!("Cannot start {}: {}", exe.display(), e));
            1
        }
    }
}

/// `Ok` as soon as the monitor `child` has written its first readings, or if it is still
/// running after `timeout`.
pub fn wait_until_running(
    child: &mut Child,
    state_path: &Path,
    timeout: Duration,
) -> Result<(), String> {
    let started = Instant::now();
    while started.elapsed() < timeout {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!("it ended with {}", status));
        }
        let running = read_state_file(state_path).is_some_and(|st| {
            st["pid"].as_u64() == Some(u64::from(child.id()))
                && !st["stopped"].as_bool().unwrap_or(false)
        });
        if running {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(())
}

// ── Automatic updates ─────────────────────────────────────────────────────

static AUTO: AtomicBool = AtomicBool::new(false);
static AUTO_CHANGED: AtomicBool = AtomicBool::new(false);
static AUTO_FAILED: AtomicBool = AtomicBool::new(false);

pub fn auto_enabled() -> bool {
    AUTO.load(Ordering::SeqCst)
}

pub fn set_auto(enabled: bool) {
    AUTO.store(enabled, Ordering::SeqCst);
}

/// Switch automatic updates from the tray menu. The monitor saves the new value.
pub fn toggle_auto() {
    AUTO.fetch_xor(true, Ordering::SeqCst);
    AUTO_CHANGED.store(true, Ordering::SeqCst);
}

pub fn take_auto_changed() -> bool {
    AUTO_CHANGED.swap(false, Ordering::SeqCst)
}

/// Whether the last [`update_in_background`] failed, once.
pub fn take_auto_failed() -> bool {
    AUTO_FAILED.swap(false, Ordering::SeqCst)
}

/// Only one check or installation at a time.
pub struct Busy(());

impl Busy {
    pub fn start() -> Option<Self> {
        (!BUSY.swap(true, Ordering::SeqCst)).then_some(Self(()))
    }
}

pub fn is_busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}

impl Drop for Busy {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::SeqCst);
    }
}

/// Look for a new version in the background and install it. `skip` is a version that failed to
/// start before.
pub fn update_in_background(
    data_dir: PathBuf,
    stop: Arc<AtomicBool>,
    skip: Option<Version>,
    notify: bool,
) {
    let _ = std::thread::Builder::new()
        .name("update".to_string())
        .spawn(move || {
            let Some(_busy) = Busy::start() else {
                return;
            };
            let fail = |msg: String| {
                logfile::append(&data_dir, "WARN", &msg);
                AUTO_FAILED.store(true, Ordering::SeqCst);
            };
            let release = match latest_release() {
                Ok(r) if r.is_newer() && Some(r.version) != skip => r,
                Ok(_) => return,
                Err(e) => return fail(format!("Could not check for updates: {}", e)),
            };
            match program_dir().and_then(|dir| install(&release, &dir)) {
                Ok(()) => {
                    let text = format!("Installed {}, restarting", release.version);
                    logfile::append(&data_dir, "INFO", &text);
                    request_restart(&stop, notify);
                }
                Err(e) => fail(format!("Could not install {}: {}", release.version, e)),
            }
        });
}
