# resmon

[![CI](https://github.com/mammadow/win-anomaly-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/mammadow/win-anomaly-monitor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A background monitor for Windows 11 that records what went wrong on your PC and which process
was behind it: freezes, memory pressure, leaks, overheating, failing hardware, unusual load,
blue screens.

It samples the system once per second, learns what is normal for your machine, and writes an
event when something is not. Later you can ask why the PC froze at 14:05 and get an answer from
recorded data. It is written in Rust, needs no administrator rights, and uses about 50 MB of
memory and well under 0.1 % of the CPU.

## Install

Download the zip from the [latest release](https://github.com/mammadow/win-anomaly-monitor/releases/latest)
and extract it to a folder of its own, or build it yourself with a stable Rust toolchain:

```powershell
cargo build --release    # target\release\resmon.exe and resmonw.exe
```

There are two programs:

- `resmonw.exe` is the monitor. It runs without a window and shows a tray icon. To start it with
  Windows, put a shortcut to it into the `shell:startup` folder.
- `resmon.exe` is the command line for everything else.

To update, choose "Check for Updates..." in the tray menu or run `resmon update`. The new version
is downloaded, compared with its checksum and started in place of the old one; data and settings
stay as they are. If it does not start, the previous version is put back. "Install Updates
Automatically" in the same menu does this without asking and is off by default. Version 4.2.0
and older have to be replaced by hand once.

The binaries are not signed by a commercial publisher, so some antivirus products are
suspicious of them. See [docs/AV-SUBMISSION.md](docs/AV-SUBMISSION.md). From version 4.4.0 on, you
can check with the [GitHub CLI](https://cli.github.com) that a file was built from this
repository:

```powershell
gh attestation verify .\resmonw.exe --repo mammadow/win-anomaly-monitor
```

## Usage

```powershell
resmonw                          # start the monitor
resmon status                    # is it running, and what does it see right now?
resmon top                       # live dashboard
resmon report                    # events of the last 24 hours
resmon explain                   # likely cause of the latest event, and what to do
resmon ask "why did it freeze?"
```

An explanation looks like this (shortened):

```text
Event #27: memory_pressure [CRITICAL] at 2026-12-20 14:05:12 (duration: 3.9 min)

Root Cause Analysis:
  • Commit-limit starvation detected: virtual commit approached 100% while physical RAM
    still had free headroom.

Supporting Telemetry Evidence:
  • Top memory consumers: python.exe [train.py] (21504 MB across 9 proc); vmmemWSL (6144 MB);
    chrome.exe (2458 MB across 24 proc).

Recommended Actions:
  1. Close or cap worker counts for the largest memory consumers listed above.
  2. Windows can promise programs as much memory as RAM and page file have together, here
     32 + 16 GB. Raise the maximum size of the page file to 32 GB on a fast internal drive.
```

| Command | What it does |
|:---|:---|
| `run [--tray]` | Run the monitor in the console instead of using `resmonw.exe` |
| `status` | Whether the monitor runs and responds, current readings, top processes and state of the detector |
| `top` | Dashboard. `Tab` switches between CPU/memory and disk/network, `Up`/`Down` and `Enter` explain an event, `r` refreshes, `q` quits |
| `report [-H HOURS] [-k KIND] [-n LIMIT] [-v]` | List events; `-v` adds all recorded details |
| `explain [ID] [-q QUESTION]` | Analyse one event |
| `ask "QUESTION" [-H HOURS]` | Find the events a question is about and analyse them |
| `diagnose [-H HOURS]` | Health summary with suggested actions |
| `capture [--foreground]` | Show what the taskbar's (or the foreground window's) thread is waiting for right now |
| `notify [on\|off\|toggle\|status]` | Turn notifications on or off |
| `update [--check] [-y] [--auto on\|off]` | Install the latest version and restart the monitor. `--check` only looks, `--auto` turns automatic updates on or off |
| `tune [-d DAYS]` | Show how many events other sensitivity settings would have produced |
| `reset` | Delete the recorded history and the learned model |

`report`, `explain`, `ask`, `diagnose` and `capture` can print JSON with `--json`. Run
`resmon <command> --help` for all options.

## What it detects

| Event | Meaning |
|:---|:---|
| `anomaly` | A combination of readings that is rare for this PC, compared with its last 14 days |
| `ui_freeze` | The foreground window, the taskbar or the compositor stopped responding. The frozen thread's wait chain and call stack are recorded while it hangs, and the cause is taken from them if they show it |
| `dpc_storm` | Drivers kept a CPU core, or the whole CPU, busy with interrupts |
| `memory_pressure` | RAM or commit charge near the limit, with the largest processes |
| `memory_leak`, `handle_leak` | A process whose memory or handle count grows steadily for an hour or more |
| `background_cpu` | A program you are not using keeps several cores busy, alone or with several processes together |
| `gpu_thermal` | High GPU temperature or thermal throttling |
| `gpu_battery_drain` | The discrete GPU stays awake on battery without doing any work |
| `upload_burst` | A long, fast upload |
| `port_exhaustion` | Windows ran out of network ports, or is about to: every program fails to connect although the network works. Names the programs and connections that hold the ports. A single refused port while most are free is a warning |
| `device_error` | Windows logged an error of a disk, file system, graphics card, network adapter or other hardware |
| `low_disk_space` | The system drive is running full |
| `system_crash` | A blue screen or unexpected shutdown, read from the event log at the next start, with the bugcheck code and the last readings before the crash |

Processes are named by what they run where that helps: `python.exe [train.py]`,
`svchost.exe [SysMain]`, `msedgewebview2.exe [Teams.exe]`. An event that comes back within
10 minutes continues the previous one instead of creating a new one.

## Configuration

Everything has a default. To change something, copy
[config.example.toml](config.example.toml) to `config.toml` next to the program and restart the
monitor. The example lists every setting with its default value.

`config.toml` and `data/` are looked for in the current directory, then next to the executable,
then in the source checkout. Use `-c PATH` to name a file explicitly.

## Data and privacy

Everything is stored on your PC, in the `data` folder:

| File | Content |
|:---|:---|
| `metrics.db` | SQLite database: 1 s samples (2 days), 10 s windows (30 days), events (180 days) |
| `events.jsonl` | The same events, one JSON object per line. At 10 MB it becomes `events.jsonl.1`, and a new file is started |
| `state.json` | Latest readings, used by `status`, `top` and the crash report |
| `model.bin` | The learned model |
| `monitor.log` | Start, stop and errors of the monitor itself |

Events contain process names, script names, the titles of windows that froze and, if Windows runs
out of ports, the addresses most connections went to.

The monitor uses the network only to update itself: when you choose "Check for Updates...", or
twice a day if you turned on automatic updates. It asks GitHub for the latest release and sends
nothing but its own version number.

`explain` and `ask` can use a language model of your choice: with the default `ai_provider =
"auto"` they use an [Ollama](https://ollama.com) server on the same PC if there is one, and the
built-in analysis otherwise. A cloud API is only used if you set `ai_provider = "openai"` or point
`ai_endpoint` to it. With `--offline` they never contact anything.

## How it works

- **Sampling** (`sampler.rs`, `disk.rs`, `processes.rs`, `ports.rs`): load of each core, clock,
  DPC/ISR time, memory, hard faults, disk traffic and response time once per second; processes
  and open ports every five seconds. `proclabel.rs` finds out what a script host runs.
- **Drivers that may not answer** (`gpu.rs`, `network.rs`): the GPU and the network adapters are
  read on threads of their own, so that nothing else has to wait for their drivers. The GPU is
  only queried through NVML while Windows reports it as powered on, because querying a sleeping
  Optimus GPU would wake it.
- **Windows event log** (`devlog.rs`, `crashlog.rs`): errors of devices while the monitor runs,
  and blue screens at the next start.
- **Responsiveness** (`responsiveness.rs`, `hangcapture.rs`): three threads send an empty message
  to the foreground window and the taskbar and wait for the compositor. If an answer is late,
  the wait chain and stack of the hanging thread are read without suspending it.
- **Anomaly detector** (`detector.rs`): every 10 s window becomes 16 features, scaled so that one
  unit is a difference a person would notice. Its distance to the 10 nearest past windows is
  compared with how close those windows are to each other. The threshold is calibrated on your
  own history, and the model is retrained every 30 minutes on up to four low-priority threads.
- **Rules** (`rules.rs`, `freezes.rs`): fixed limits and trends for the events above, and the
  likely cause of a freeze.
- **Updates** (`update.rs`): Windows lets a running program be renamed, so the new files are put
  in place while the monitor runs. The old process saves, starts the new one and only ends once
  that one records data.
- **Explanations** (`diagnostics.rs`): rules that combine an event with the samples and events
  around it.

The monitor runs in Windows efficiency mode, except for the threads that measure response times.
The sampling thread has a slightly raised priority, so that no second is missing from the record
while the CPU is fully loaded.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md), and [CHANGELOG.md](CHANGELOG.md) for what changed.
Please report vulnerabilities as described in [SECURITY.md](SECURITY.md).
[`legacy/`](legacy/) contains the earlier Python version (v3). Its database and most of its
settings still work with the current version.

## License

[MIT](LICENSE)
