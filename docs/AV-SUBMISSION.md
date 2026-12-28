# Antivirus exclusions and false positives

`resmon` is a normal user-mode program: no driver, no service, no administrator rights. Its
binaries are not signed by a commercial certificate authority, though, and some of what it does
looks unusual to a behavioural scanner such as Bitdefender Advanced Threat Defense:

- `resmonw.exe` has no window and usually starts at logon from `shell:startup`.
- It reads the command line of script hosts and similar programs (`python.exe`, `node.exe`,
  `pwsh.exe`, `java.exe`, `msedgewebview2.exe`, ...) to name what they run.
- It sends an empty message (`WM_NULL`) to the foreground window and the taskbar every 250 ms to
  measure how quickly they answer.
- When a window hangs, it reads the hanging thread's call stack, for which it opens that process
  with `PROCESS_VM_READ`.

The last three can be turned off in `config.toml`, at the cost of the information they provide:

```toml
cmdline_attribution = false
ui_probe_enabled = false
ui_hang_capture = false
```

## Excluding resmon

Exclude the two executables only, not a whole folder. A folder exclusion also covers anything
else that ends up in it.

- `<folder>\resmon.exe`
- `<folder>\resmonw.exe`

In Bitdefender: *Protection > Antivirus > Open > Settings > Manage exceptions > Add an
exception*, with *Antivirus* and *Advanced Threat Defense* switched on. If a scan already
quarantined a file, also check *Protection > Firewall > Application rules* for a leftover block
rule.

If the scanner deletes test binaries while you build from source, exclude the `target` folder of
your checkout for that time.

Before adding an exclusion, compare the file with the checksum in `SHA256SUMS.txt` on the
[release page](https://github.com/mammadow/win-anomaly-monitor/releases):

```powershell
Get-FileHash .\resmonw.exe -Algorithm SHA256
```

From version 4.4.0 on, the [GitHub CLI](https://cli.github.com) can also tell whether a file was
built from this repository:

```powershell
gh attestation verify .\resmonw.exe --repo mammadow/win-anomaly-monitor
```

## Reporting a false positive

- Bitdefender: <https://www.bitdefender.com/en-us/business/submit>
  ([instructions for home users](https://www.bitdefender.com/consumer/support/answer/29358/)).
  Submit the zip file if the scanner deletes the executables.
- Microsoft Defender and SmartScreen: <https://www.microsoft.com/en-us/wdsi/filesubmission>,
  "Incorrectly detected as malware". Requires a Microsoft account.

Text for the submission form:

```text
resmon (resmon.exe / resmonw.exe) is an open-source resource monitor for Windows 11.
Source code and release: https://github.com/mammadow/win-anomaly-monitor (MIT license)

What a scanner may notice:
1. resmonw.exe runs without a window, shows a tray icon and is usually started at logon.
2. It reads CPU, memory, disk, network, battery and GPU counters (NtQuerySystemInformation,
   IOCTL_DISK_PERFORMANCE, GetIfTable2, CallNtPowerInformation, nvml.dll from System32), and the
   list of open sockets to notice when Windows runs out of ports (GetExtendedTcpTable).
3. It opens processes with PROCESS_QUERY_LIMITED_INFORMATION and reads the command line of script
   hosts to show which script is running. It reads the errors of devices, blue screens and
   refused network ports from the System event log.
4. It sends WM_NULL with SendMessageTimeoutW to detect windows that do not respond, and reads the
   stack of a thread that hangs (PROCESS_VM_READ, dbghelp.dll from System32). It never writes to
   another process, suspends it or injects code.
5. It starts no hidden shells. It uses the network only for updates, when the user asks for them
   or has turned on automatic updates (off by default). It then downloads the new version from the
   GitHub releases of this repository over HTTPS, checks its SHA-256 and replaces its own files.
```
