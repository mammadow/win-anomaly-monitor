//! Windowless entry point (`resmonw.exe`) for running the monitor in the background, for
//! example from `shell:startup`. Errors go to `data/monitor.log`.

#![windows_subsystem = "windows"]

use clap::Parser;
use resmon::cli::{run_cli, CliArgs, Commands};

fn main() {
    resmon::winapi::harden_dll_search_order();
    let mut args = CliArgs::parse();
    if args.command.is_none() {
        args.command = Some(Commands::Run { tray: true });
    }
    let code = run_cli(args);
    if code != 0 {
        std::process::exit(code);
    }
}
