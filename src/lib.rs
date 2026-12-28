//! `resmon`: resource and anomaly monitor for Windows 11.

/// Crate version, shown by the CLI, dashboard, tray and logs.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod cli;
pub mod config;
pub mod crashlog;
pub mod detector;
pub mod devlog;
pub mod diagnostics;
pub mod disk;
pub mod engine;
pub mod events;
pub mod features;
pub mod freezes;
pub mod gpu;
pub mod hangcapture;
pub mod logfile;
pub mod network;
pub mod ports;
pub mod processes;
pub mod proclabel;
pub mod replay;
pub mod responsiveness;
pub mod rules;
pub mod sampler;
pub mod storage;
pub mod tray;
pub mod tui;
pub mod update;
pub mod winapi;
