//! The updater: which release is accepted, and that replacing the files is safe.

use resmon::cli::running_monitor;
use resmon::config::MonitorConfig;
use resmon::storage::Storage;
use resmon::update::{
    clean_up, expected_hash, roll_back, sha256_hex, swap, wait_until_running, was_replaced,
    Outcome, Release, Version,
};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("resmon_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("new")).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.0.join(name), text).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap_or_else(|_| "missing".to_string())
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n != "new")
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_system_program(name: &str, to: &Path) {
    let system32 = PathBuf::from(std::env::var("SystemRoot").unwrap()).join("System32");
    fs::copy(system32.join(name), to).unwrap();
}

// ── Releases ─────────────────────────────────────────────────────────────

#[test]
fn versions_compare_by_number() {
    let v = |s| Version::parse(s).unwrap();
    assert!(v("v4.10.0") > v("4.9.9"));
    assert!(v("5.0.0") > v("4.99.99"));
    assert_eq!(v("v4.2.0"), v("4.2.0"));
    assert_eq!(v("v4.2.0").to_string(), "4.2.0");
    for bad in ["", "v4", "4.2", "4.2.0.1", "4.2.x", "4.2.0-beta", "latest"] {
        assert_eq!(Version::parse(bad), None, "{bad:?}");
    }
    assert_eq!(Version::current().to_string(), resmon::VERSION);
}

#[test]
fn a_release_is_read_from_the_answer_of_github() {
    let release = Release::from_json(&json!({
        "tag_name": "v99.0.0",
        "html_url": "https://github.com/mammadow/win-anomaly-monitor/releases/tag/v99.0.0",
        "body": "Finds more.\r\n\r\n### Added\r\n\r\n- Things",
        "assets": [],
    }))
    .unwrap();
    assert!(release.is_newer());
    assert_eq!(release.summary, "Finds more.");

    let current = json!({"tag_name": format!("v{}", resmon::VERSION), "body": "### Added"});
    let current = Release::from_json(&current).unwrap();
    assert!(!current.is_newer(), "the same version is not an update");
    assert_eq!(current.summary, "");
    assert!(Release::from_json(&json!({"message": "Not Found"})).is_err());
}

#[test]
fn files_from_elsewhere_are_not_installed() {
    let dir = TempDir::new("update_foreign");
    dir.write("resmon.exe", "current");
    let url = |name: &str| format!("https://example.com/releases/download/v99.0.0/{name}");
    let asset = |name: &str| json!({"name": name, "browser_download_url": url(name)});
    let release = Release::from_json(&json!({
        "tag_name": "v99.0.0",
        "assets": [asset("SHA256SUMS.txt"), asset("resmon.exe"), asset("resmonw.exe")],
    }))
    .unwrap();
    let error = resmon::update::install(&release, &dir.0).unwrap_err();
    assert!(error.contains("has no file SHA256SUMS.txt"), "{error}");
    assert_eq!(dir.files(), ["resmon.exe"]);
    assert_eq!(dir.read("resmon.exe"), "current");
}

#[test]
fn checksums_are_computed_and_looked_up() {
    let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert_eq!(sha256_hex(b"abc").unwrap(), abc);
    let sums = format!(
        "{}  resmon.zip\n{abc}  resmon.exe\nnothash  resmonw.exe\n",
        "0".repeat(64)
    );
    assert_eq!(expected_hash(&sums, "resmon.exe").as_deref(), Some(abc));
    assert_eq!(expected_hash(&sums, "resmonw.exe"), None);
    assert_eq!(expected_hash(&sums, "mon.exe"), None);
}

// ── Replacing files ──────────────────────────────────────────────────────

#[test]
fn files_are_replaced_and_can_be_restored() {
    let dir = TempDir::new("update_swap");
    for name in ["resmon.exe", "resmonw.exe"] {
        dir.write(name, "old");
        dir.write(&format!("new/{name}"), "new");
    }
    dir.write("config.toml", "mine");
    let names = ["resmon.exe", "resmonw.exe"];
    swap(&dir.0.join("new"), &dir.0, &names).unwrap();
    assert_eq!(dir.read("resmon.exe"), "new");
    assert_eq!(dir.read("resmonw.exe"), "new");
    assert!(was_replaced(&dir.0));

    roll_back(&dir.0);
    assert_eq!(dir.read("resmon.exe"), "old");
    assert_eq!(dir.read("resmonw.exe"), "old");
    assert!(!was_replaced(&dir.0));
    assert_eq!(dir.files(), ["config.toml", "resmon.exe", "resmonw.exe"]);
}

#[test]
fn a_failed_replacement_changes_nothing() {
    let dir = TempDir::new("update_half");
    dir.write("resmon.exe", "old");
    dir.write("resmonw.exe", "old");
    dir.write("new/resmon.exe", "new");
    let names = ["resmon.exe", "resmonw.exe"];
    let error = swap(&dir.0.join("new"), &dir.0, &names).unwrap_err();
    assert!(error.contains("resmonw.exe"), "{error}");
    assert_eq!(dir.read("resmon.exe"), "old");
    assert_eq!(dir.read("resmonw.exe"), "old");
    assert_eq!(dir.files(), ["resmon.exe", "resmonw.exe"]);
}

#[test]
fn a_running_program_is_replaced_and_cleaned_up_later() {
    let dir = TempDir::new("update_running");
    let exe = dir.0.join("resmon.exe");
    copy_system_program("PING.EXE", &exe);
    let mut running = Command::new(&exe)
        .args(["-n", "60", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    // Twice, so that the file still in use has to make room a second time.
    for text in ["first", "second"] {
        dir.write("new/resmon.exe", text);
        swap(&dir.0.join("new"), &dir.0, &["resmon.exe"]).unwrap();
        assert_eq!(dir.read("resmon.exe"), text);
    }
    dir.write("resmon.exe.old.txt", "not from the updater");
    clean_up(&dir.0);
    assert_eq!(dir.files().len(), 3, "the running file is still there");

    running.kill().unwrap();
    running.wait().unwrap();
    clean_up(&dir.0);
    assert_eq!(dir.files(), ["resmon.exe", "resmon.exe.old.txt"]);
}

// ── Restart ──────────────────────────────────────────────────────────────

/// `resmon update` first replaces the files and then has the monitor restart. In 4.4.0 it no
/// longer found the monitor, whose file has another name by then, and left the old version running.
#[test]
fn the_monitor_is_found_after_its_file_was_replaced() {
    let dir = TempDir::new("update_find");
    let exe = dir.0.join("resmonw.exe");
    copy_system_program("PING.EXE", &exe);
    let mut monitor = Command::new(&exe)
        .args(["-n", "60", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid = monitor.id();
    let state = json!({"pid": pid, "stopped": false});
    dir.write("state.json", &state.to_string());
    let cfg = MonitorConfig {
        data_dir: dir.0.clone(),
        ..MonitorConfig::default()
    };

    let mut found = vec![running_monitor(&cfg)];
    // Twice, so that the file still in use has to make room a second time.
    for text in ["first", "second"] {
        dir.write("new/resmonw.exe", text);
        swap(&dir.0.join("new"), &dir.0, &["resmonw.exe"]).unwrap();
        found.push(running_monitor(&cfg));
    }
    monitor.kill().unwrap();
    monitor.wait().unwrap();
    assert_eq!(found, [Some(pid); 3]);
}

#[test]
fn a_new_version_that_ends_at_once_is_noticed() {
    let dir = TempDir::new("update_start");
    let state = dir.0.join("state.json");
    let wait = Duration::from_secs(20);

    let mut broken = Command::new("cmd").args(["/c", "exit 3"]).spawn().unwrap();
    let error = wait_until_running(&mut broken, &state, wait).unwrap_err();
    assert!(error.contains('3'), "{error}");

    let mut good = Command::new("PING.EXE")
        .args(["-n", "60", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    // Readings of the previous process do not count.
    dir.write(
        "state.json",
        &json!({"pid": 4, "stopped": false}).to_string(),
    );
    let short = Duration::from_millis(500);
    let started = std::time::Instant::now();
    wait_until_running(&mut good, &state, short).unwrap();
    assert!(started.elapsed() >= short);
    dir.write(
        "state.json",
        &json!({"pid": good.id(), "stopped": false}).to_string(),
    );
    let started = std::time::Instant::now();
    wait_until_running(&mut good, &state, wait).unwrap();
    assert!(started.elapsed() < wait / 2);
    good.kill().unwrap();
    good.wait().unwrap();
}

#[test]
fn the_outcome_reaches_the_next_process() {
    for outcome in [
        Outcome::Updated {
            from: "4.2.0".to_string(),
            notify: true,
        },
        Outcome::Failed {
            version: "4.3.0".to_string(),
            notify: false,
        },
    ] {
        assert_eq!(Outcome::decode(&outcome.encode()), Some(outcome));
    }
    assert_eq!(Outcome::decode("updated"), None);
    assert_eq!(Outcome::decode("updated nonsense true"), None);
}

#[test]
fn update_settings_are_stored() {
    let dir = TempDir::new("update_meta");
    let mut storage = Storage::new(&dir.0.join("metrics.db")).unwrap();
    assert!(
        !storage.get_auto_update(),
        "off unless the user turns it on"
    );
    storage.set_auto_update(true).unwrap();
    assert!(storage.get_auto_update());
    assert!(!storage.take_restart_request());
    storage.request_restart().unwrap();
    assert!(storage.take_restart_request());
    assert!(!storage.take_restart_request(), "only once");
}
