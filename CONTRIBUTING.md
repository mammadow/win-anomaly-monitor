# Contributing

Bug reports and pull requests are welcome.

## Setup

You need Windows 11 (x64) and a stable Rust toolchain with `rustfmt` and `clippy`. If the Windows
SDK is installed, `build.rs` uses its `rc.exe` to embed the icon, manifest and version info;
without it the build works but lacks those.

## Checks

CI runs these, so run them before you open a pull request:

```powershell
cargo fmt --check
```

```powershell
cargo clippy --all-targets --locked -- -D warnings
```

```powershell
cargo test --all-targets --locked
```

A running monitor locks `target\release\resmonw.exe`. Stop it before `cargo build --release`, or
build somewhere else with `--target-dir`.

For changes in `legacy/` (Python 3.11 or newer):

```powershell
cd legacy; pip install -r requirements.txt pytest; python -m pytest tests
```

## Guidelines

- **Tests.** A bug fix comes with a test that fails without it (`tests/regression_tests.rs`).
  Tests use temporary directories and must not depend on the machine they run on.
- **Stay cheap.** The monitor runs all day. No child processes, no polling faster than needed, and
  nothing slow on the 1 Hz thread.
- **Do not wait for drivers.** A call that a driver answers (NVML, the counters of network
  adapters) can take seconds while the PC is busy, which is when the samples matter most. Give it
  a thread of its own, as in `gpu.rs` and `network.rs`.
- **Do not wake the GPU.** Check its power state before any NVML call. Querying an Optimus GPU
  that is asleep wakes it, which costs battery and can stall the desktop.
- **Unknown is not zero.** A reading that failed is NaN, and a rule must not take it for a calm
  moment.
- **Keep old data readable.** `metrics.db`, `events.jsonl` and `config.toml` of earlier versions
  must keep working. New settings go into `config.example.toml` with their default; a test
  compares the two.
- **Keep private data out of the repository.** `data/`, `config.toml` and logs contain process
  names and window titles. They are in `.gitignore`; remove such details from bug reports too.

## Signing local builds

`scripts\sign.ps1` signs the release binaries with a self-signed certificate, which it creates in
your user certificate store if needed. `-TrustLocal` also adds that certificate to your trusted
roots, so only use it on your own machine.
