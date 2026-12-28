//! Operational log (`<data_dir>/monitor.log`) shared by the engine, storage and entry points.

use chrono::Local;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const LOG_FILE_NAME: &str = "monitor.log";
/// `monitor.log` is renamed to `monitor.log.1` (replacing the previous one) past this size.
pub const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;

/// Append `<time> [<level>] <msg>` to `<data_dir>/monitor.log`. Never fails loudly: logging
/// must not take the monitor down.
pub fn append(data_dir: &Path, level: &str, msg: &str) {
    if !data_dir.as_os_str().is_empty() && !data_dir.exists() {
        let _ = std::fs::create_dir_all(data_dir);
    }
    let path = data_dir.join(LOG_FILE_NAME);
    rotate(&path, MAX_LOG_BYTES);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
        let _ = writeln!(f, "{} [{}] {}", ts, level, msg);
    }
}

/// Rename a file that has grown past `max_bytes`, replacing the one renamed before.
pub fn rotate(path: &Path, max_bytes: u64) {
    if std::fs::metadata(path).is_ok_and(|m| m.len() >= max_bytes) {
        let _ = std::fs::rename(path, rotated(path));
    }
}

/// Where [`rotate`] puts a file.
pub fn rotated(path: &Path) -> PathBuf {
    let mut old = path.as_os_str().to_os_string();
    old.push(".1");
    PathBuf::from(old)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_and_rotates() {
        let dir = std::env::temp_dir().join(format!("resmon_log_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        append(&dir, "INFO", "first");
        append(&dir, "WARN", "second");
        let path = dir.join(LOG_FILE_NAME);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("[WARN] second"));

        rotate(&path, 10);
        assert!(!path.exists());
        assert!(dir.join("monitor.log.1").exists());
        append(&dir, "INFO", "third");
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
