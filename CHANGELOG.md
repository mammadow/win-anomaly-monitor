# Changelog

## 4.3.0 (unreleased)

### Added

- "Check for Updates..." in the tray menu and `resmon update`. A new version is downloaded from
  the GitHub releases and compared with its checksum. The monitor then restarts with it and keeps
  its data and settings. If the new version does not start, the previous one is put back.
- "Install Updates Automatically" in the tray menu and `resmon update --auto on`: the monitor
  looks for a new version twice a day. Off by default.

## 4.2.0 (2026-12-24)

### Added

- `port_exhaustion` events: Windows ran out of network ports or is about to, and which programs
  or connections hold them. `ports_high_pct` sets the limit.
- Disk response time (`disk_latency_ms`) in the samples and in the explanations.
- Causes of freezes that come from the captured call stack: waiting for the graphics driver, for
  a file, for memory being read back from disk, for a device, for another process, or for another
  thread of the same program.
- `resmon diagnose` lists the most common causes of freezes.

### Changed

- Everything that freezes at the same time is one `ui_freeze` event. The other windows are listed
  under `affected`, with their own cause and call stack. One stall used to create up to three
  events.
- What the frozen thread was waiting for now counts more than how busy the system was. A disk is
  only named as the cause if it answered slowly, not because a lot was read or written.
- A short stall of the taskbar is a warning like any other. Only long freezes are critical.
- Newer versions of SQLite and other libraries, without the known vulnerabilities of the old
  ones.

### Fixed

- Disk rates were wrong on PCs where the Windows performance counters do not work: they included
  network and device traffic. They are now read from the drives directly.

## 4.1.0 (2026-12-24)

### Added

- `system_crash` events: blue screens and unexpected shutdowns are read from the Windows event
  log, with the bugcheck code and the last readings before the crash.
- The wait chain and call stack of a frozen window's thread are recorded while it hangs, and
  `resmon capture` shows them on demand.
- `resmon report --limit`, with a notice when events were left out.
- Warnings for unknown and outdated settings in `config.toml`.

### Changed

- `dpc_storm` events that follow each other within 10 minutes are merged, name the disk or
  network load at the time, and are only a warning if the load can be felt. A single core that is
  half busy with interrupts is now recorded as `info`.
- With `ai_provider = "auto"`, event data goes to an Ollama server or the configured
  `ai_endpoint` only. An `OPENAI_API_KEY` in the environment is no longer enough to use the
  OpenAI API; set `ai_provider = "openai"` for that.
- `config.example.toml` lists every setting with its actual default.
- A file given with `-c` that does not exist is an error.

### Fixed

- Anomalies never raised a notification.
- An event that became critical within the notification cooldown did not raise a second one.
- The monitor was killed at shutdown and logoff before it had saved its data.
- The tray icon was missing after Explorer restarted, or if the monitor started before it.
- After a crash or reboot, the monitor refused to start if another program had been given its old
  process ID.
- Samples were lost if the database was busy while they were written.
- `metrics.db-wal` could grow without limit.
- The monitor stopped recording for a while after the clock was set back.
- `resmon explain` missed the events around an old event, and the end of a long one.
- `resmon ask` matched parts of words, for example "ui" in "build".
- With `ai_provider = "auto"` the configured server was never tried unless Ollama was running.
- `explain` and `diagnose` suggested restarting `System` or other parts of Windows that leak.
- `resmon top` left the terminal unusable after an error.
- `resmon reset` could run while the monitor was starting.
- Invalid values such as `nan`, or a retention of 0 days, are rejected instead of being used.

## 4.0.0

First version in Rust, replacing the Python implementation. It reads the database and settings of
version 3.

## 3.1.0

Last Python version, kept in [`legacy/`](legacy/).
