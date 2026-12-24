//! Console entry point (`resmon.exe`): the CLI, the dashboard and a foreground monitor.

use clap::Parser;
use resmon::cli::{run_cli, CliArgs};

fn main() {
    resmon::winapi::harden_dll_search_order();
    let args = CliArgs::parse();
    let code = run_cli(args);
    if code != 0 {
        std::process::exit(code);
    }
}
