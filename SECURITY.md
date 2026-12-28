# Security

## Reporting a vulnerability

Please do not describe a vulnerability in a public issue. If the
[Security tab](https://github.com/mammadow/win-anomaly-monitor/security) offers "Report a
vulnerability", use that. Otherwise open an issue that only says that you have a security report,
without any details, and wait for an answer on where to send it.

Say which version you used, what an attacker needs, and what they gain. An example that shows the
problem helps most.

## Supported versions

Only the latest release gets fixes. `resmon update` installs it.

## What to look at

The monitor runs with the rights of the user, without a driver or service, and listens on no
port. These parts handle data that somebody else controls:

- **Updates** (`src/update.rs`): the new version is downloaded over HTTPS from the releases of this
  repository only and compared with its published SHA-256 before it replaces the old one.
- **Names from other programs** (`src/proclabel.rs`, `src/hangcapture.rs`): command lines, window
  titles and module names end up in the terminal, in notifications and in the database.
- **Event log and saved files** (`src/crashlog.rs`, `src/devlog.rs`, `src/storage.rs`): records and
  databases that may be damaged.
- **Libraries**: they are only loaded from `System32`.

Dependencies are checked for known vulnerabilities every week and with every change to
`Cargo.lock`.
