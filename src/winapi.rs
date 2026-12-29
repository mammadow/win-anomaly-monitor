//! Win32 and NT kernel bindings for system telemetry, process attribution and UI
//! responsiveness probing.

#![allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub type HANDLE = *mut core::ffi::c_void;
pub type HWND = *mut core::ffi::c_void;
pub type BOOL = i32;
pub type ULONG = u32;
pub type DWORD = u32;
pub type USHORT = u16;
pub type NTSTATUS = i32;

const SYSTEM_PERFORMANCE_INFORMATION: ULONG = 2;
const SYSTEM_PROCESS_INFORMATION: ULONG = 5;
const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION: ULONG = 8;
const SYSTEM_PROCESSOR_PERFORMANCE_DISTRIBUTION: ULONG = 100;
const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC0000004u32 as i32;

const PROCESS_QUERY_LIMITED_INFORMATION: DWORD = 0x1000;
const PROCESS_COMMAND_LINE_INFORMATION: ULONG = 60;

const CREATE_NEW_CONSOLE: DWORD = 0x0000_0010;
const STARTF_USESHOWWINDOW: DWORD = 0x0000_0001;
const SW_HIDE: u16 = 0;

const WM_NULL: u32 = 0x0000;
const SMTO_BLOCK: u32 = 0x0001;

const THREAD_PRIORITY_BELOW_NORMAL: i32 = -1;
const THREAD_PRIORITY_ABOVE_NORMAL: i32 = 1;
const THREAD_PRIORITY_HIGHEST: i32 = 2;
/// `ThreadPowerThrottling` in `THREAD_INFORMATION_CLASS`.
const THREAD_POWER_THROTTLING: u32 = 3;
const THREAD_POWER_THROTTLING_CURRENT_VERSION: ULONG = 1;
const THREAD_POWER_THROTTLING_EXECUTION_SPEED: ULONG = 0x1;

const SC_MANAGER_ENUMERATE_SERVICE: DWORD = 0x0004;
const SC_ENUM_PROCESS_INFO: u32 = 0;
const SERVICE_WIN32: DWORD = 0x00000030;
const SERVICE_ACTIVE: DWORD = 0x00000001;
const SERVICE_KERNEL_DRIVER: DWORD = 0x0000_0001;
const ERROR_MORE_DATA: DWORD = 234;
const DESKTOP_READOBJECTS: DWORD = 0x0001;
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const MIB_IF_HARDWARE_INTERFACE: u8 = 0x01;
const MIB_IF_FILTER_INTERFACE: u8 = 0x02;

#[repr(C)]
#[derive(Copy, Clone)]
struct UNICODE_STRING {
    Length: USHORT,
    MaximumLength: USHORT,
    Buffer: *mut u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SYSTEM_PROCESS_INFORMATION_RAW {
    NextEntryOffset: ULONG,
    NumberOfThreads: ULONG,
    WorkingSetPrivateSize: i64,
    HardFaultCount: ULONG,
    NumberOfThreadsHighWatermark: ULONG,
    CycleTime: u64,
    CreateTime: i64,
    UserTime: i64,
    KernelTime: i64,
    ImageName: UNICODE_STRING,
    BasePriority: i32,
    UniqueProcessId: usize,
    InheritedFromUniqueProcessId: usize,
    HandleCount: ULONG,
    SessionId: ULONG,
    UniqueProcessKey: usize,
    PeakVirtualSize: usize,
    VirtualSize: usize,
    PageFaultCount: ULONG,
    PeakWorkingSetSize: usize,
    WorkingSetSize: usize,
    QuotaPeakPagedPoolUsage: usize,
    QuotaPagedPoolUsage: usize,
    QuotaPeakNonPagedPoolUsage: usize,
    QuotaNonPagedPoolUsage: usize,
    PagefileUsage: usize,
    PeakPagefileUsage: usize,
    PrivatePageCount: usize,
    ReadOperationCount: i64,
    WriteOperationCount: i64,
    OtherOperationCount: i64,
    ReadTransferCount: i64,
    WriteTransferCount: i64,
    OtherTransferCount: i64,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_RAW {
    IdleTime: i64,
    KernelTime: i64,
    UserTime: i64,
    DpcTime: i64,
    InterruptTime: i64,
    InterruptCount: ULONG,
}

#[repr(C)]
struct THREAD_POWER_THROTTLING_STATE {
    Version: ULONG,
    ControlMask: ULONG,
    StateMask: ULONG,
}

#[repr(C)]
struct MEMORYSTATUSEX {
    dwLength: DWORD,
    dwMemoryLoad: DWORD,
    ullTotalPhys: u64,
    ullAvailPhys: u64,
    ullTotalPageFile: u64,
    ullAvailPageFile: u64,
    ullTotalVirtual: u64,
    ullAvailVirtual: u64,
    ullAvailExtendedVirtual: u64,
}

#[repr(C)]
struct PERFORMANCE_INFORMATION {
    cb: DWORD,
    CommitTotal: usize,
    CommitLimit: usize,
    CommitPeak: usize,
    PhysicalTotal: usize,
    PhysicalAvailable: usize,
    SystemCache: usize,
    KernelTotal: usize,
    KernelPaged: usize,
    KernelNonpaged: usize,
    PageSize: usize,
    HandleCount: DWORD,
    ProcessCount: DWORD,
    ThreadCount: DWORD,
}

#[repr(C)]
struct SYSTEM_POWER_STATUS {
    ACLineStatus: u8,
    BatteryFlag: u8,
    BatteryLifePercent: u8,
    SystemStatusFlag: u8,
    BatteryLifeTime: DWORD,
    BatteryFullLifeTime: DWORD,
}

#[repr(C)]
struct LASTINPUTINFO {
    cbSize: u32,
    dwTime: DWORD,
}

#[repr(C)]
struct SERVICE_STATUS_PROCESS {
    dwServiceType: DWORD,
    dwCurrentState: DWORD,
    dwControlsAccepted: DWORD,
    dwWin32ExitCode: DWORD,
    dwServiceSpecificExitCode: DWORD,
    dwCheckPoint: DWORD,
    dwWaitHint: DWORD,
    dwProcessId: DWORD,
    dwServiceFlags: DWORD,
}

#[repr(C)]
struct ENUM_SERVICE_STATUS_PROCESSW {
    lpServiceName: *mut u16,
    lpDisplayName: *mut u16,
    ServiceStatusProcess: SERVICE_STATUS_PROCESS,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct SYSTEM_BATTERY_STATE {
    AcOnLine: u8,
    BatteryPresent: u8,
    Charging: u8,
    Discharging: u8,
    Spare1: [u8; 3],
    Tag: u8,
    MaxCapacity: u32,
    RemainingCapacity: u32,
    Rate: i32,
    EstimatedTime: u32,
    DefaultAlert1: u32,
    DefaultAlert2: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct PROCESSOR_POWER_INFORMATION {
    Number: u32,
    MaxMhz: u32,
    CurrentMhz: u32,
    MhzLimit: u32,
    MaxIdleState: u32,
    CurrentIdleState: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MIB_IF_ROW2 {
    InterfaceLuid: u64,
    InterfaceIndex: u32,
    InterfaceGuid: [u8; 16],
    Alias: [u16; 257],
    Description: [u16; 257],
    PhysicalAddressLength: u32,
    PhysicalAddress: [u8; 32],
    PermanentPhysicalAddress: [u8; 32],
    Mtu: u32,
    Type: u32,
    TunnelType: u32,
    MediaType: u32,
    PhysicalMediumType: u32,
    AccessType: u32,
    DirectionType: u32,
    InterfaceAndOperStatusFlags: u8,
    OperStatus: u32,
    AdminStatus: u32,
    MediaConnectState: u32,
    NetworkGuid: [u8; 16],
    ConnectionType: u32,
    TransmitLinkSpeed: u64,
    ReceiveLinkSpeed: u64,
    InOctets: u64,
    InUcastPkts: u64,
    InNUcastPkts: u64,
    InDiscards: u64,
    InErrors: u64,
    InUnknownProtos: u64,
    InUcastOctets: u64,
    InMulticastOctets: u64,
    InBroadcastOctets: u64,
    OutOctets: u64,
    OutUcastPkts: u64,
    OutNUcastPkts: u64,
    OutDiscards: u64,
    OutErrors: u64,
    OutUcastOctets: u64,
    OutMulticastOctets: u64,
    OutBroadcastOctets: u64,
    OutQLen: u64,
}

#[repr(C)]
struct MIB_IF_TABLE2 {
    NumEntries: u32,
    Table: [MIB_IF_ROW2; 1],
}

#[repr(C)]
struct STARTUPINFOW {
    cb: DWORD,
    lpReserved: *mut u16,
    lpDesktop: *mut u16,
    lpTitle: *mut u16,
    dwX: DWORD,
    dwY: DWORD,
    dwXSize: DWORD,
    dwYSize: DWORD,
    dwXCountChars: DWORD,
    dwYCountChars: DWORD,
    dwFillAttribute: DWORD,
    dwFlags: DWORD,
    wShowWindow: u16,
    cbReserved2: u16,
    lpReserved2: *mut u8,
    hStdInput: HANDLE,
    hStdOutput: HANDLE,
    hStdError: HANDLE,
}

#[repr(C)]
struct PROCESS_INFORMATION {
    hProcess: HANDLE,
    hThread: HANDLE,
    dwProcessId: DWORD,
    dwThreadId: DWORD,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        SystemInformationClass: ULONG,
        SystemInformation: *mut core::ffi::c_void,
        SystemInformationLength: ULONG,
        ReturnLength: *mut ULONG,
    ) -> NTSTATUS;

    fn NtQueryInformationProcess(
        ProcessHandle: HANDLE,
        ProcessInformationClass: ULONG,
        ProcessInformation: *mut core::ffi::c_void,
        ProcessInformationLength: ULONG,
        ReturnLength: *mut ULONG,
    ) -> NTSTATUS;
}

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD) -> HANDLE;
    fn CloseHandle(hObject: HANDLE) -> BOOL;
    fn QueryFullProcessImageNameW(
        hProcess: HANDLE,
        dwFlags: DWORD,
        lpExeName: *mut u16,
        lpdwSize: *mut DWORD,
    ) -> BOOL;
    fn GetCurrentThread() -> HANDLE;
    fn SetThreadPriority(hThread: HANDLE, nPriority: i32) -> BOOL;
    fn SetThreadInformation(
        hThread: HANDLE,
        ThreadInformationClass: u32,
        ThreadInformation: *const core::ffi::c_void,
        ThreadInformationSize: DWORD,
    ) -> BOOL;
    fn GetTickCount64() -> u64;
    fn GetTickCount() -> DWORD;
    fn QueryUnbiasedInterruptTime(UnbiasedTime: *mut u64) -> BOOL;
    fn GetLastError() -> DWORD;
    fn GlobalMemoryStatusEx(lpBuffer: *mut MEMORYSTATUSEX) -> BOOL;
    fn GetSystemPowerStatus(lpSystemPowerStatus: *mut SYSTEM_POWER_STATUS) -> BOOL;
    fn GetDiskFreeSpaceExW(
        lpDirectoryName: *const u16,
        lpFreeBytesAvailableToCaller: *mut u64,
        lpTotalNumberOfBytes: *mut u64,
        lpTotalNumberOfFreeBytes: *mut u64,
    ) -> BOOL;
    fn GetCurrentProcessId() -> DWORD;
    fn GetModuleHandleW(lpModuleName: *const u16) -> HANDLE;
    fn GetProcAddress(hModule: HANDLE, lpProcName: *const u8) -> *const core::ffi::c_void;
    fn SetConsoleCtrlHandler(
        HandlerRoutine: Option<unsafe extern "system" fn(DWORD) -> BOOL>,
        Add: BOOL,
    ) -> BOOL;
    fn GetSystemDirectoryW(lpBuffer: *mut u16, uSize: u32) -> u32;
    fn SetDefaultDllDirectories(DirectoryFlags: DWORD) -> BOOL;
    fn CreateProcessW(
        lpApplicationName: *const u16,
        lpCommandLine: *mut u16,
        lpProcessAttributes: *const core::ffi::c_void,
        lpThreadAttributes: *const core::ffi::c_void,
        bInheritHandles: BOOL,
        dwCreationFlags: DWORD,
        lpEnvironment: *const core::ffi::c_void,
        lpCurrentDirectory: *const u16,
        lpStartupInfo: *const STARTUPINFOW,
        lpProcessInformation: *mut PROCESS_INFORMATION,
    ) -> BOOL;
}

#[link(name = "psapi")]
extern "system" {
    fn GetPerformanceInfo(pPerformanceInformation: *mut PERFORMANCE_INFORMATION, cb: DWORD)
        -> BOOL;
}

#[link(name = "powrprof")]
extern "system" {
    fn CallNtPowerInformation(
        InformationLevel: i32,
        InputBuffer: *mut core::ffi::c_void,
        InputBufferLength: u32,
        OutputBuffer: *mut core::ffi::c_void,
        OutputBufferLength: u32,
    ) -> NTSTATUS;
}

#[link(name = "user32")]
extern "system" {
    fn GetForegroundWindow() -> HWND;
    fn FindWindowW(lpClassName: *const u16, lpWindowName: *const u16) -> HWND;
    fn GetWindowThreadProcessId(hWnd: HWND, lpdwProcessId: *mut DWORD) -> DWORD;
    fn GetWindowTextW(hWnd: HWND, lpString: *mut u16, nMaxCount: i32) -> i32;
    fn GetClassNameW(hWnd: HWND, lpClassName: *mut u16, nMaxCount: i32) -> i32;
    fn SendMessageTimeoutW(
        hWnd: HWND,
        Msg: u32,
        wParam: usize,
        lParam: isize,
        fuFlags: u32,
        uTimeout: u32,
        lpdwResult: *mut usize,
    ) -> isize;
    fn IsHungAppWindow(hWnd: HWND) -> BOOL;
    fn GetLastInputInfo(plii: *mut LASTINPUTINFO) -> BOOL;
    fn OpenInputDesktop(dwFlags: DWORD, fInherit: BOOL, dwDesiredAccess: DWORD) -> HANDLE;
    fn CloseDesktop(hDesktop: HANDLE) -> BOOL;
}

#[link(name = "dwmapi")]
extern "system" {
    fn DwmFlush() -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn RegGetValueW(
        hkey: HANDLE,
        lpSubKey: *const u16,
        lpValue: *const u16,
        dwFlags: DWORD,
        pdwType: *mut DWORD,
        pvData: *mut core::ffi::c_void,
        pcbData: *mut DWORD,
    ) -> i32;
    fn OpenSCManagerW(
        lpMachineName: *const u16,
        lpDatabaseName: *const u16,
        dwDesiredAccess: DWORD,
    ) -> HANDLE;
    fn CloseServiceHandle(hSCObject: HANDLE) -> BOOL;
    fn EnumServicesStatusExW(
        hSCManager: HANDLE,
        InfoLevel: u32,
        dwServiceType: DWORD,
        dwServiceState: DWORD,
        lpServices: *mut u8,
        cbBufSize: DWORD,
        pcbBytesNeeded: *mut DWORD,
        lpServicesReturned: *mut DWORD,
        lpResumeHandle: *mut DWORD,
        pszGroupName: *const u16,
    ) -> BOOL;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetIfTable2(Table: *mut *mut MIB_IF_TABLE2) -> DWORD;
    fn GetIfEntry2(Row: *mut MIB_IF_ROW2) -> DWORD;
    fn FreeMibTable(Memory: *mut core::ffi::c_void);
}

/// Raw process entry from `NtQuerySystemInformation(SystemProcessInformation)`.
#[derive(Debug, Clone)]
pub struct RawProc {
    pub pid: u32,
    /// The process that started it. That PID may have gone to another process since.
    pub parent_pid: u32,
    pub create_time: i64,
    pub name: String,
    pub cpu_100ns: i64,
    pub io_read: i64,
    pub io_write: i64,
    pub io_other: i64,
    pub working_set: u64,
    pub private_bytes: u64,
    pub threads: u32,
    pub handles: u32,
    pub hard_faults: u32,
}

/// Snapshot of every running process in one kernel call (~1 ms).
pub fn iter_processes(buf: &mut Vec<u8>) -> Vec<RawProc> {
    if buf.len() < 1024 * 1024 {
        buf.resize(1024 * 1024, 0);
    }
    let mut needed: ULONG = 0;
    loop {
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION,
                buf.as_mut_ptr() as *mut _,
                buf.len() as ULONG,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            let new_len = (needed as usize + 65536).max(buf.len() * 2);
            buf.resize(new_len, 0);
            continue;
        }
        if status != 0 {
            return Vec::new();
        }
        break;
    }

    let mut out = Vec::with_capacity(300);
    let mut offset: usize = 0;
    while offset + size_of::<SYSTEM_PROCESS_INFORMATION_RAW>() <= buf.len() {
        let e = unsafe { &*(buf.as_ptr().add(offset) as *const SYSTEM_PROCESS_INFORMATION_RAW) };
        let pid = e.UniqueProcessId as u32;
        if pid != 0 {
            let name = if !e.ImageName.Buffer.is_null() && e.ImageName.Length > 0 {
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        e.ImageName.Buffer,
                        (e.ImageName.Length / 2) as usize,
                    )
                };
                foreign_text(slice)
            } else {
                "System".to_string()
            };
            out.push(RawProc {
                pid,
                parent_pid: e.InheritedFromUniqueProcessId as u32,
                create_time: e.CreateTime,
                name,
                cpu_100ns: e.UserTime + e.KernelTime,
                io_read: e.ReadTransferCount,
                io_write: e.WriteTransferCount,
                io_other: e.OtherTransferCount,
                working_set: e.WorkingSetSize as u64,
                private_bytes: e.PrivatePageCount as u64,
                threads: e.NumberOfThreads,
                handles: e.HandleCount,
                hard_faults: e.HardFaultCount,
            });
        }
        if e.NextEntryOffset == 0 {
            break;
        }
        offset += e.NextEntryOffset as usize;
    }
    out
}

/// Full command line of a process (`ProcessCommandLineInformation`), without needing rights to
/// read its memory.
pub fn query_process_cmdline_raw(pid: u32) -> Option<String> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut needed: ULONG = 0;
        let mut buf = vec![0u8; 2048];
        let mut status = NtQueryInformationProcess(
            h,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr() as *mut _,
            buf.len() as ULONG,
            &mut needed,
        );
        if status == STATUS_INFO_LENGTH_MISMATCH && needed > 0 && needed < 65536 {
            buf.resize(needed as usize + 16, 0);
            status = NtQueryInformationProcess(
                h,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut _,
                buf.len() as ULONG,
                &mut needed,
            );
        }
        let _ = CloseHandle(h);
        if status != 0 || buf.len() < size_of::<UNICODE_STRING>() {
            return None;
        }
        let ustr = &*(buf.as_ptr() as *const UNICODE_STRING);
        if ustr.Buffer.is_null() || ustr.Length == 0 {
            return None;
        }
        let slice = std::slice::from_raw_parts(ustr.Buffer, (ustr.Length / 2) as usize);
        Some(foreign_text(slice))
    }
}

/// Text that another program chose, such as a window title or a command line. Characters that
/// control a terminal, or turn around what follows them, become spaces.
pub(crate) fn foreign_text(utf16: &[u16]) -> String {
    String::from_utf16_lossy(utf16)
        .chars()
        .map(|c| match c {
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

/// Map `svchost.exe` PIDs to their hosted Windows Service names, cached for 30 seconds.
pub fn svchost_service_map() -> HashMap<u32, String> {
    static CACHE: Mutex<Option<(Instant, HashMap<u32, String>)>> = Mutex::new(None);
    if let Ok(guard) = CACHE.lock() {
        if let Some((ts, ref map)) = *guard {
            if ts.elapsed() < Duration::from_secs(30) {
                return map.clone();
            }
        }
    }
    let map = query_svchost_services();
    if let Ok(mut guard) = CACHE.lock() {
        *guard = Some((Instant::now(), map.clone()));
    }
    map
}

fn query_svchost_services() -> HashMap<u32, String> {
    let mut by_pid: HashMap<u32, Vec<String>> = HashMap::new();
    for (name, pid) in running_services(SERVICE_WIN32) {
        if pid != 0 {
            by_pid.entry(pid).or_default().push(name);
        }
    }

    let mut out = HashMap::new();
    for (pid, mut names) in by_pid {
        names.sort();
        let tag = if names.len() <= 2 {
            names.join(", ")
        } else {
            format!("{}, {} +{}", names[0], names[1], names.len() - 2)
        };
        out.insert(pid, tag);
    }
    out
}

/// Name and PID of every running service of a type. Drivers have no process and get PID 0.
fn running_services(kind: DWORD) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE);
        if scm.is_null() {
            return out;
        }
        let mut buf: Vec<u64> = Vec::new();
        // Services can start between two calls.
        for _ in 0..4 {
            let mut needed: DWORD = 0;
            let mut count: DWORD = 0;
            let mut resume: DWORD = 0;
            let ok = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                kind,
                SERVICE_ACTIVE,
                buf.as_mut_ptr().cast(),
                (buf.len() * size_of::<u64>()) as DWORD,
                &mut needed,
                &mut count,
                &mut resume,
                null(),
            );
            if ok != 0 {
                let entries = std::slice::from_raw_parts(
                    buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                    if buf.is_empty() { 0 } else { count as usize },
                );
                out.extend(entries.iter().filter_map(|e| {
                    let name = wide_ptr_to_string(e.lpServiceName);
                    (!name.is_empty()).then_some((name, e.ServiceStatusProcess.dwProcessId))
                }));
                break;
            }
            if GetLastError() != ERROR_MORE_DATA || needed > 4 * 1024 * 1024 {
                break;
            }
            buf.resize(buf.len() + needed as usize / size_of::<u64>() + 512, 0);
        }
        let _ = CloseServiceHandle(scm);
    }
    out
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 512 && *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    OsString::from_wide(slice).to_string_lossy().into_owned()
}

/// Per-core 100-ns tick counters from `SystemProcessorPerformanceInformation`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CoreTickTimes {
    pub idle: i64,
    pub kernel: i64,
    pub user: i64,
    pub dpc: i64,
    pub interrupt: i64,
}

/// Query per-logical-processor CPU, DPC, and ISR cumulative 100-ns tick counters.
pub fn per_core_times() -> Option<Vec<CoreTickTimes>> {
    const ENTRY: usize = size_of::<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_RAW>();
    // This process may be limited to fewer processors than the PC has.
    let mut entries = vec![SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_RAW::default(); 64];
    loop {
        let mut ret_len: ULONG = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION,
                entries.as_mut_ptr() as *mut _,
                (entries.len() * ENTRY) as ULONG,
                &mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH && entries.len() < 4096 {
            entries.resize(entries.len() * 2, Default::default());
            continue;
        }
        let count = ret_len as usize / ENTRY;
        if status != 0 || count == 0 {
            return None;
        }
        entries.truncate(count);
        break;
    }
    Some(
        entries
            .iter()
            .map(|c| CoreTickTimes {
                idle: c.IdleTime,
                kernel: c.KernelTime,
                user: c.UserTime,
                dpc: c.DpcTime,
                interrupt: c.InterruptTime,
            })
            .collect(),
    )
}

/// How long the processors worked since Windows started, and that time multiplied by their speed
/// in percent of [`base_clock_mhz`]. Both are sums over all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClockTicks {
    pub busy: u64,
    pub busy_x_pct: u64,
}

/// Read what Windows knows about the speed of the processors. The clock rate it returns
/// elsewhere (`CallNtPowerInformation`) is the nominal one on current processors.
pub fn clock_ticks() -> Option<ClockTicks> {
    let mut buf = vec![0u8; 4096];
    loop {
        let mut ret_len: ULONG = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESSOR_PERFORMANCE_DISTRIBUTION,
                buf.as_mut_ptr() as *mut _,
                buf.len() as ULONG,
                &mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        buf.truncate(ret_len as usize);
        return if status == 0 {
            parse_clock_ticks(&buf)
        } else {
            None
        };
    }
}

/// `SYSTEM_PROCESSOR_PERFORMANCE_DISTRIBUTION`: the number of processors and the offset of each
/// one's list, which has the time spent at each speed.
fn parse_clock_ticks(raw: &[u8]) -> Option<ClockTicks> {
    const STATE: usize = 16;
    let u32_at = |at: usize| Some(u32::from_le_bytes(*raw.get(at..)?.first_chunk()?) as usize);
    let u64_at = |at: usize| Some(u64::from_le_bytes(*raw.get(at..)?.first_chunk()?));
    let mut sum = ClockTicks::default();
    for cpu in 0..u32_at(0)? {
        let list = u32_at(4 + 4 * cpu)?;
        for state in 0..u32_at(list + 4)? {
            let entry = list + 8 + STATE * state;
            let time = u64_at(entry)?;
            let pct = u64::from(*raw.get(entry + 8)?);
            sum.busy = sum.busy.saturating_add(time);
            sum.busy_x_pct = sum.busy_x_pct.saturating_add(time.saturating_mul(pct));
        }
    }
    Some(sum)
}

/// Registry key that describes the first processor.
pub(crate) const CPU0_KEY: &str = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0";

/// The clock rate that Windows measured at its start: the base speed in the Task Manager.
pub fn base_clock_mhz() -> Option<f64> {
    let value = reg_value(CPU0_KEY, "~MHz", RRF_RT_REG_DWORD)?;
    let mhz = u32::from_le_bytes(*value.first_chunk()?);
    (mhz > 0).then(|| f64::from(mhz))
}

pub(crate) const RRF_RT_REG_SZ: DWORD = 0x0000_0002;
pub(crate) const RRF_RT_REG_BINARY: DWORD = 0x0000_0008;
pub(crate) const RRF_RT_REG_DWORD: DWORD = 0x0000_0010;

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// A registry value below `HKEY_LOCAL_MACHINE`, if it has the type in `flags`.
pub(crate) fn reg_value(key: &str, value: &str, flags: DWORD) -> Option<Vec<u8>> {
    /// Sign-extended like the SDK's `(HKEY)(ULONG_PTR)(LONG)0x80000002`.
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    let (key, value) = (wide(key), wide(value));
    let mut buf = vec![0u8; 512];
    let mut size = buf.len() as DWORD;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE as HANDLE,
            key.as_ptr(),
            value.as_ptr(),
            flags,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if rc != 0 {
        return None;
    }
    buf.truncate(size as usize);
    Some(buf)
}

/// System-wide count of page reads from disk (hard faults); wraps around.
pub fn hard_fault_count() -> Option<u32> {
    // `PageReadIoCount` in `SYSTEM_PERFORMANCE_INFORMATION`, which grows with Windows versions:
    // four 64-bit counters, then 32-bit ones.
    const PAGE_READ_IO_COUNT: usize = (4 * 8 + 13 * 4) / size_of::<u32>();
    let mut buf = vec![0u32; 256];
    loop {
        let bytes = buf.len() * size_of::<u32>();
        let mut ret_len: ULONG = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PERFORMANCE_INFORMATION,
                buf.as_mut_ptr() as *mut _,
                bytes as ULONG,
                &mut ret_len,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH && (ret_len as usize) > bytes && bytes < 65_536 {
            buf.resize(ret_len as usize / size_of::<u32>() + 1, 0);
            continue;
        }
        return (status == 0).then(|| buf[PAGE_READ_IO_COUNT]);
    }
}

/// Memory in use and what limits it.
#[derive(Debug, Clone, Copy)]
pub struct MemoryStatus {
    pub ram_pct: f64,
    pub commit_pct: f64,
    pub ram_bytes: f64,
    /// RAM and page file together.
    pub commit_limit_bytes: f64,
}

/// Read RAM and commit charge. A value that cannot be read is NaN.
pub fn memory_status() -> MemoryStatus {
    let mut out = MemoryStatus {
        ram_pct: f64::NAN,
        commit_pct: f64::NAN,
        ram_bytes: f64::NAN,
        commit_limit_bytes: f64::NAN,
    };
    unsafe {
        let mut mem: MEMORYSTATUSEX = zeroed();
        mem.dwLength = size_of::<MEMORYSTATUSEX>() as DWORD;
        if GlobalMemoryStatusEx(&mut mem) != 0 && mem.ullTotalPhys > 0 {
            let used = mem.ullTotalPhys.saturating_sub(mem.ullAvailPhys);
            out.ram_bytes = mem.ullTotalPhys as f64;
            out.ram_pct = (used as f64) / out.ram_bytes * 100.0;
        }

        let mut pi: PERFORMANCE_INFORMATION = zeroed();
        pi.cb = size_of::<PERFORMANCE_INFORMATION>() as DWORD;
        if GetPerformanceInfo(&mut pi, pi.cb) != 0 && pi.CommitLimit > 0 {
            out.commit_pct = (pi.CommitTotal as f64) / (pi.CommitLimit as f64) * 100.0;
            out.commit_limit_bytes = (pi.CommitLimit as f64) * (pi.PageSize as f64);
        }
    }
    out
}

/// Traffic counters of one network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetCounters {
    pub luid: u64,
    /// A network adapter, as opposed to a VPN, a virtual switch or a tunnel. Their traffic
    /// passes through an adapter too.
    pub hardware: bool,
    pub sent: u64,
    pub received: u64,
}

/// Byte counters of all network interfaces except loopback, via `GetIfTable2`.
pub fn network_counters() -> Option<Vec<NetCounters>> {
    unsafe {
        let mut table_ptr: *mut MIB_IF_TABLE2 = null_mut();
        if GetIfTable2(&mut table_ptr) != 0 || table_ptr.is_null() {
            return None;
        }
        let num = (*table_ptr).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), num);
        let counters = rows
            .iter()
            // NDIS filter layers repeat the counters of the adapter below them.
            .filter(|row| {
                row.Type != IF_TYPE_SOFTWARE_LOOPBACK
                    && (row.InterfaceAndOperStatusFlags & MIB_IF_FILTER_INTERFACE) == 0
            })
            .map(net_counters)
            .collect();
        FreeMibTable(table_ptr as *mut _);
        Some(counters)
    }
}

/// Byte counters of one network interface, via `GetIfEntry2`. `None` if it does not exist.
pub fn interface_counters(luid: u64) -> Option<NetCounters> {
    unsafe {
        let mut row: MIB_IF_ROW2 = zeroed();
        row.InterfaceLuid = luid;
        (GetIfEntry2(&mut row) == 0).then(|| net_counters(&row))
    }
}

fn net_counters(row: &MIB_IF_ROW2) -> NetCounters {
    NetCounters {
        luid: row.InterfaceLuid,
        hardware: (row.InterfaceAndOperStatusFlags & MIB_IF_HARDWARE_INTERFACE) != 0,
        sent: row.OutOctets,
        received: row.InOctets,
    }
}

/// Lock default Windows DLL search order for bare `LoadLibrary` / delay-load lookups
/// strictly to `%SystemRoot%\System32` (`LOAD_LIBRARY_SEARCH_SYSTEM32`), preventing
/// application-directory or `%PATH%` DLL planting.
pub fn harden_dll_search_order() -> bool {
    const LOAD_LIBRARY_SEARCH_SYSTEM32: DWORD = 0x0000_0800;
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0 }
}

/// Resolve the true OS System32 path via Win32 `GetSystemDirectoryW` without trusting env vars.
pub(crate) fn system32_dir() -> Option<std::path::PathBuf> {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if n > 0 && (n as usize) < buf.len() {
        return Some(std::path::PathBuf::from(OsString::from_wide(
            &buf[..n as usize],
        )));
    }
    None
}

/// Free disk space in GiB on the system drive (`C:\`).
pub fn system_drive_free_gb() -> f64 {
    let root = match system32_dir() {
        Some(p) => {
            let s = p.to_string_lossy();
            let bytes = s.as_bytes();
            if bytes.len() >= 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') {
                format!("{}\\\0", &s[..2])
            } else {
                "C:\\\0".to_string()
            }
        }
        None => "C:\\\0".to_string(),
    };
    let wide: Vec<u16> = root.encode_utf16().collect();
    let mut free_avail: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;
    unsafe {
        if GetDiskFreeSpaceExW(wide.as_ptr(), &mut free_avail, &mut total, &mut total_free) != 0 {
            (free_avail as f64) / ((1u64 << 30) as f64)
        } else {
            f64::NAN
        }
    }
}

/// Returns `1.0` if on AC power (or desktop with no battery), `0.0` if on battery.
pub fn on_ac_power() -> f64 {
    unsafe {
        let mut st: SYSTEM_POWER_STATUS = zeroed();
        if GetSystemPowerStatus(&mut st) != 0 {
            // ACLineStatus == 0 means Offline (on battery); 1 = Online, 255 = Unknown/Desktop
            if st.ACLineStatus == 0 {
                0.0
            } else {
                1.0
            }
        } else {
            1.0
        }
    }
}

/// Live battery state and CPU clock limits from `powrprof.dll`
/// (`CallNtPowerInformation`), requiring zero elevation and zero kernel drivers.
#[derive(Debug, Clone, Copy)]
pub struct PowerTelemetry {
    pub battery_present: bool,
    pub battery_pct: f64,
    pub battery_rate_w: f64,
    pub battery_charging: bool,
    pub battery_discharging: bool,
    pub cpu_max_mhz: f64,
    pub cpu_mhz_limit: f64,
}

impl Default for PowerTelemetry {
    fn default() -> Self {
        Self {
            battery_present: false,
            battery_pct: f64::NAN,
            battery_rate_w: f64::NAN,
            battery_charging: false,
            battery_discharging: false,
            cpu_max_mhz: f64::NAN,
            cpu_mhz_limit: f64::NAN,
        }
    }
}

/// Query battery charge/wattage (`SystemBatteryState = 5`) and CPU clock limits (`ProcessorInformation = 11`).
pub fn power_telemetry() -> PowerTelemetry {
    const SYSTEM_BATTERY_STATE_LEVEL: i32 = 5;
    const PROCESSOR_INFORMATION_LEVEL: i32 = 11;

    let mut out = PowerTelemetry::default();
    unsafe {
        let mut bat = SYSTEM_BATTERY_STATE::default();
        let st_bat = CallNtPowerInformation(
            SYSTEM_BATTERY_STATE_LEVEL,
            null_mut(),
            0,
            (&mut bat as *mut SYSTEM_BATTERY_STATE).cast(),
            size_of::<SYSTEM_BATTERY_STATE>() as u32,
        );
        if st_bat == 0 && bat.BatteryPresent != 0 && bat.MaxCapacity > 0 {
            out.battery_present = true;
            out.battery_pct = ((bat.RemainingCapacity as f64) / (bat.MaxCapacity as f64) * 100.0)
                .clamp(0.0, 100.0);
            out.battery_charging = bat.Charging != 0;
            out.battery_discharging = bat.Discharging != 0;
            // BATTERY_UNKNOWN_RATE is i32::MIN (0x80000000); guard absurd/unknown readings.
            if bat.Rate != i32::MIN && bat.Rate.saturating_abs() <= 500_000 {
                out.battery_rate_w = (bat.Rate as f64) / 1000.0;
            }
        }

        let n_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .clamp(1, 512);
        let mut cpus = vec![PROCESSOR_POWER_INFORMATION::default(); n_cpus];
        let st_cpu = CallNtPowerInformation(
            PROCESSOR_INFORMATION_LEVEL,
            null_mut(),
            0,
            cpus.as_mut_ptr().cast(),
            (size_of::<PROCESSOR_POWER_INFORMATION>() * n_cpus) as u32,
        );
        if st_cpu == 0 {
            let valid: Vec<&PROCESSOR_POWER_INFORMATION> =
                cpus.iter().filter(|c| c.MaxMhz > 0).collect();
            if !valid.is_empty() {
                let cnt = valid.len() as f64;
                out.cpu_max_mhz = valid.iter().map(|c| c.MaxMhz as f64).sum::<f64>() / cnt;
                out.cpu_mhz_limit = valid.iter().map(|c| c.MhzLimit as f64).sum::<f64>() / cnt;
            }
        }
    }
    out
}

/// Seconds since the user last touched keyboard or mouse.
pub fn user_idle_seconds() -> f64 {
    unsafe {
        let mut lii = LASTINPUTINFO {
            cbSize: size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        if GetLastInputInfo(&mut lii) == 0 {
            return 0.0;
        }
        let now_tick = GetTickCount();
        let elapsed_ms = now_tick.wrapping_sub(lii.dwTime);
        (elapsed_ms as f64) / 1000.0
    }
}

/// Returns `true` if `name` is a Windows lock/logon screen executable.
pub fn is_lock_screen_process(name: &str) -> bool {
    name.eq_ignore_ascii_case("lockapp.exe") || name.eq_ignore_ascii_case("logonui.exe")
}

/// Returns `true` when the active input desktop is inaccessible (Winlogon / UAC
/// secure desktop / headless session) or the foreground window belongs to `LockApp.exe` / `LogonUI.exe`.
pub fn is_session_locked_or_secure_desktop() -> bool {
    unsafe {
        let hdesk = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
        if hdesk.is_null() {
            return true;
        }
        let _ = CloseDesktop(hdesk);
    }
    if let Some(hwnd) = foreground_window() {
        let (pid, _) = window_owner(hwnd);
        if pid != 0 {
            if let Some(name) = process_image_name(pid) {
                if is_lock_screen_process(&name) {
                    return true;
                }
            }
        }
    }
    false
}

/// Current foreground window handle (`None` if no window is active).
pub fn foreground_window() -> Option<usize> {
    let h = unsafe { GetForegroundWindow() };
    if h.is_null() {
        None
    } else {
        Some(h as usize)
    }
}

/// Explorer's taskbar window (`Shell_TrayWnd`).
pub fn taskbar_window() -> Option<usize> {
    let cls: Vec<u16> = "Shell_TrayWnd\0".encode_utf16().collect();
    let h = unsafe { FindWindowW(cls.as_ptr(), null()) };
    if h.is_null() {
        None
    } else {
        Some(h as usize)
    }
}

/// `(pid, tid)` owning `hwnd` (`(0, 0)` if invalid).
pub fn window_owner(hwnd: usize) -> (u32, u32) {
    let mut pid: DWORD = 0;
    let tid = unsafe { GetWindowThreadProcessId(hwnd as HWND, &mut pid) };
    if tid == 0 {
        (0, 0)
    } else {
        (pid, tid)
    }
}

/// Window title text (reads window struct without pumping the target thread's message queue).
pub fn window_title(hwnd: usize) -> String {
    let mut buf = [0u16; 256];
    let n = unsafe { GetWindowTextW(hwnd as HWND, buf.as_mut_ptr(), buf.len() as i32) };
    foreign_text(&buf[..n.max(0) as usize])
}

/// Executable basename (e.g. `"chrome.exe"`) for `pid` via `QueryFullProcessImageNameW`.
pub fn process_image_name(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 520];
        let mut size = buf.len() as DWORD;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size);
        let _ = CloseHandle(h);
        if ok == 0 || size == 0 {
            return None;
        }
        let full = foreign_text(&buf[..size as usize]);
        let base = full.rsplit(['\\', '/']).next().unwrap_or(&full).to_string();
        Some(base)
    }
}

/// Check if a PID is currently alive on the system.
pub fn pid_exists(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    process_image_name(pid).is_some()
}

/// Current process ID.
pub fn current_pid() -> u32 {
    unsafe { GetCurrentProcessId() }
}

/// Start a console program in a window of its own, which is also its input and output.
///
/// `std::process::Command` passes on the input and output of this process instead, if it has any.
/// A monitor that was started by an update has `NUL`, and the window would stay empty.
pub fn start_in_own_window(program: &Path, args: &[&OsStr], visible: bool) -> std::io::Result<()> {
    let path: Vec<u16> = program.as_os_str().encode_wide().chain([0]).collect();
    let mut command_line = command_line(program.as_os_str(), args);
    let mut startup: STARTUPINFOW = unsafe { zeroed() };
    startup.cb = size_of::<STARTUPINFOW>() as DWORD;
    if !visible {
        startup.dwFlags = STARTF_USESHOWWINDOW;
        startup.wShowWindow = SW_HIDE;
    }
    let mut process: PROCESS_INFORMATION = unsafe { zeroed() };
    unsafe {
        if CreateProcessW(
            path.as_ptr(),
            command_line.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NEW_CONSOLE,
            null(),
            null(),
            &startup,
            &mut process,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let _ = CloseHandle(process.hThread);
        let _ = CloseHandle(process.hProcess);
    }
    Ok(())
}

/// Command line that `program` splits into exactly these arguments again (the rules of
/// `CommandLineToArgvW`), with the final zero.
fn command_line(program: &OsStr, args: &[&OsStr]) -> Vec<u16> {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    let mut line = Vec::new();
    for part in std::iter::once(&program).chain(args) {
        if !line.is_empty() {
            line.push(u16::from(b' '));
        }
        line.push(QUOTE);
        let mut backslashes = 0;
        for c in part.encode_wide() {
            if c == QUOTE {
                // Backslashes in front of a quote count half, and the quote needs one as well.
                line.resize(line.len() + backslashes + 1, BACKSLASH);
            }
            backslashes = if c == BACKSLASH { backslashes + 1 } else { 0 };
            line.push(c);
        }
        line.resize(line.len() + backslashes, BACKSLASH);
        line.push(QUOTE);
    }
    line.push(0);
    line
}

/// Send `WM_NULL` to `hwnd` with `SMTO_BLOCK`.
/// Returns `(true, 0)` if the window processed the message in time;
/// `(false, ERROR_TIMEOUT=1460)` if its message queue was stalled for `timeout_ms`.
pub fn send_null(hwnd: usize, timeout_ms: u32) -> (bool, u32) {
    let mut res: usize = 0;
    let ok = unsafe {
        SendMessageTimeoutW(
            hwnd as HWND,
            WM_NULL,
            0,
            0,
            SMTO_BLOCK,
            timeout_ms,
            &mut res,
        )
    };
    if ok != 0 {
        (true, 0)
    } else {
        (false, unsafe { GetLastError() })
    }
}

/// `true` if Windows considers `hwnd` hung (~5 s without pumping messages).
pub fn is_hung_window(hwnd: usize) -> bool {
    unsafe { IsHungAppWindow(hwnd as HWND) != 0 }
}

/// Return the Win32 window class name (`""` on failure).
pub fn window_class_name(hwnd: usize) -> String {
    let mut buf = [0u16; 64];
    let n = unsafe { GetClassNameW(hwnd as HWND, buf.as_mut_ptr(), buf.len() as i32) };
    foreign_text(&buf[..n.max(0) as usize])
}

/// If `hwnd` is a `(Not Responding)` DWM `"Ghost"` window, resolve the real underlying hung window.
/// Checks `GetClassNameW` first so responsive non-Ghost windows never trigger `GetProcAddress`.
pub fn real_window_from_ghost(hwnd: usize) -> Option<usize> {
    if window_class_name(hwnd) != "Ghost" {
        return None;
    }
    static FN_PTR: std::sync::OnceLock<Option<unsafe extern "system" fn(HWND) -> HWND>> =
        std::sync::OnceLock::new();
    let func_opt = FN_PTR.get_or_init(|| unsafe {
        let u32_mod: Vec<u16> = "user32.dll\0".encode_utf16().collect();
        let h = GetModuleHandleW(u32_mod.as_ptr());
        if h.is_null() {
            return None;
        }
        let addr = GetProcAddress(h, c"HungWindowFromGhostWindow".as_ptr().cast::<u8>());
        if addr.is_null() {
            None
        } else {
            Some(std::mem::transmute::<
                *const core::ffi::c_void,
                unsafe extern "system" fn(HWND) -> HWND,
            >(addr))
        }
    });
    let func = (*func_opt)?;
    let real = unsafe { func(hwnd as HWND) };
    if real.is_null() {
        None
    } else {
        Some(real as usize)
    }
}

/// Wait for the Desktop Window Manager's next composition pass (`DwmFlush`).
pub fn dwm_flush() -> i32 {
    unsafe { DwmFlush() }
}

/// Set the priority of the calling thread, and whether Windows runs it on efficiency cores at
/// low clock speeds (EcoQoS). Returns whether both took effect.
fn schedule_current_thread(priority: i32, eco: bool) -> bool {
    let state = THREAD_POWER_THROTTLING_STATE {
        Version: THREAD_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: THREAD_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: if eco {
            THREAD_POWER_THROTTLING_EXECUTION_SPEED
        } else {
            0
        },
    };
    unsafe {
        let th = GetCurrentThread();
        let prio_ok = SetThreadPriority(th, priority) != 0;
        let qos_ok = SetThreadInformation(
            th,
            THREAD_POWER_THROTTLING,
            &state as *const _ as *const _,
            size_of::<THREAD_POWER_THROTTLING_STATE>() as DWORD,
        ) != 0;
        prio_ok && qos_ok
    }
}

/// For threads that measure how responsive the PC is: they have to run at once.
pub fn boost_current_thread() -> bool {
    schedule_current_thread(THREAD_PRIORITY_HIGHEST, false)
}

/// For threads that take a reading every second or so. They need little CPU time and stay on
/// efficiency cores, but have to get their turn while the CPU is fully loaded: that is when
/// the readings matter most.
pub fn set_sampler_priority() -> bool {
    schedule_current_thread(THREAD_PRIORITY_ABOVE_NORMAL, true)
}

/// For long calculations, which must not slow anything else down.
pub fn set_background_priority() -> bool {
    schedule_current_thread(THREAD_PRIORITY_BELOW_NORMAL, true)
}

static CTRL_STOP_FLAG: std::sync::Mutex<Option<std::sync::Arc<std::sync::atomic::AtomicBool>>> =
    std::sync::Mutex::new(None);

/// `false` while a monitor that asked for [`install_ctrl_handler`] still has data to save.
static SHUTDOWN_DONE: (std::sync::Mutex<bool>, std::sync::Condvar) =
    (std::sync::Mutex::new(true), std::sync::Condvar::new());

fn set_shutdown_done(done: bool) {
    let mut g = SHUTDOWN_DONE.0.lock().unwrap_or_else(|e| e.into_inner());
    *g = done;
    SHUTDOWN_DONE.1.notify_all();
}

/// Tell [`wait_for_shutdown`] that everything is saved and the process may end.
pub fn signal_shutdown_done() {
    set_shutdown_done(true);
}

/// Block until the monitor has saved its state or `timeout` passes. Windows terminates the
/// process as soon as a console-close handler or `WM_ENDSESSION` returns, so both call this
/// after setting the stop flag. Returns whether the monitor finished in time.
pub fn wait_for_shutdown(timeout: std::time::Duration) -> bool {
    let g = SHUTDOWN_DONE.0.lock().unwrap_or_else(|e| e.into_inner());
    let (g, _) = SHUTDOWN_DONE
        .1
        .wait_timeout_while(g, timeout, |done| !*done)
        .unwrap_or_else(|e| e.into_inner());
    *g
}

/// Windows allows about 5 s for these handlers before it ends the process anyway.
pub const SHUTDOWN_WAIT: std::time::Duration = std::time::Duration::from_millis(4500);

unsafe extern "system" fn console_ctrl_handler(ctrl_type: DWORD) -> BOOL {
    const CTRL_CLOSE_EVENT: DWORD = 2;
    const CTRL_LOGOFF_EVENT: DWORD = 5;
    const CTRL_SHUTDOWN_EVENT: DWORD = 6;
    let flag = CTRL_STOP_FLAG.try_lock().ok().and_then(|g| g.clone());
    let Some(flag) = flag else {
        return 0;
    };
    flag.store(true, std::sync::atomic::Ordering::SeqCst);
    if matches!(
        ctrl_type,
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
    ) {
        wait_for_shutdown(SHUTDOWN_WAIT);
    }
    1
}

/// Register a console Ctrl+C / close handler that sets `stop`. The caller must report the end
/// of its shutdown with [`signal_shutdown_done`].
pub fn install_ctrl_handler(stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    set_shutdown_done(false);
    if let Ok(mut g) = CTRL_STOP_FLAG.lock() {
        let first_install = g.is_none();
        *g = Some(stop);
        if first_install {
            unsafe {
                let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
            }
        }
    }
}

/// `(wall_uptime_s, unbiased_awake_time_s)`:
/// `GetTickCount64` advances across sleep/hibernate; `QueryUnbiasedInterruptTime` pauses during sleep.
pub fn sleep_clocks() -> (f64, f64) {
    unsafe {
        let up = (GetTickCount64() as f64) / 1000.0;
        let mut ticks: u64 = 0;
        let _ = QueryUnbiasedInterruptTime(&mut ticks);
        (up, (ticks as f64) / 1e7)
    }
}

/// Kernel drivers that belong to Windows, by service name.
#[rustfmt::skip]
const INBOX_DRIVERS: &[&str] = &[
    "3ware", "acpi", "acpipagr", "acpipmi", "acpitime", "acx01000", "adp80xx", "afd", "afunix",
    "ahcache", "amdk8", "amdppm", "appvstr", "bam", "basicdisplay", "basicrender", "bcmfn2",
    "beep", "bfs", "bindflt", "bowser", "bthavrcptg", "bthenum", "bthhfenum", "bthleenum",
    "bthmini", "bthmodem", "bthpan", "bthport", "bthusb", "buttonconverter", "cad", "cdfs",
    "cdrom", "cht4iscsi", "cht4vbd", "ci", "cimfs", "circlass", "classpnp", "cldflt", "clfs",
    "clipsp", "cmbatt", "cmimcext", "cng", "cnghwassist", "compositebus", "condrv", "crashdmp",
    "csc", "dam", "dfsc", "disk", "dmvsc", "drmk", "drmkaud", "dxgkrnl", "ebdrv", "ehstorclass",
    "ehstortcgdrv", "errdev", "exfat", "fastfat", "fdc", "filecrypt", "fileinfo", "filetrace",
    "flpydisk", "fltmgr", "fs_rec", "fsdepends", "fvevol", "fwpkclnt", "gameflt", "gencounter",
    "genericusbfn", "gpio_clx", "gpioclx0101", "gpuenergydrv", "hdaudaddservice", "hdaudbus",
    "hidbatt", "hidbth", "hidi2c", "hidinterrupt", "hidirkbd", "hidspi", "hidusb", "hp_samd",
    "http", "hvcrash", "hvservice", "hvsocketcontrol", "hwnclx0101", "i8042prt", "intelide",
    "intelpep", "intelppm", "iorate", "ipfltdrv", "ipmidrv", "ipnat", "ipt", "isapnp",
    "iscsiprt", "itsas35i", "kbdclass", "kbdhid", "kdnic", "ksecdd", "ksecpkg", "ksthunk",
    "lltdio", "lsi_sas", "lsi_sas2i", "lsi_sas3i", "lsi_sss", "luafv", "lxss", "mausbhost",
    "mausbip", "megasas", "megasas2i", "megasas35i", "megasr",
    "microsoft_bluetooth_avrcptransport", "mlx4_bus", "mmcss", "modem", "monitor", "mouclass",
    "mouhid", "mountmgr", "mpsdrv", "mrxsmb", "mrxsmb20", "msbridge", "msfs", "msgpiowin32",
    "mshidkmdf", "mshidumdf", "msisadrv", "mskssrv", "mslldp", "msquic", "msrpc", "mssecflt",
    "mssmbios", "mstape", "mtconfig", "mup", "mvumis", "nativewifip", "ndis", "ndiscap",
    "ndisimplatform", "ndistapi", "ndisuio", "ndisvirtualbus", "ndiswan", "ndiswanlegacy",
    "ndproxy", "ndu", "netadaptercx", "netbios", "netbt", "netvsc", "npfs", "npsvctrig",
    "nsiproxy", "ntfs", "ntosext", "null", "nvdimm", "nvmedisk", "nvraid", "nvstor", "p9rdr",
    "pacer", "parport", "partmgr", "pci", "pciide", "pcmcia", "pcw", "pdc", "peauth",
    "percsas2i", "percsas3i", "pktmon", "pmem", "pnpmanager", "portcls", "pptpminiport", "prm",
    "processor", "psched", "pshed", "qwavedrv", "rasacd", "rasagilevpn", "rasl2tp", "raspppoe",
    "raspptp", "rassstp", "rdbss", "rdpbus", "rdpdr", "rdpvideominiport", "rdyboost", "refs",
    "refsv1", "rfcomm", "rhproxy", "rspndr", "sbp2port", "scfilter", "scmbus", "sdbus", "sdfrd",
    "sdstor", "sercx", "sercx2", "serenum", "serial", "sermouse", "sfloppy", "sgrmagent",
    "sisraid2", "sisraid4", "smartcard", "smb", "spaceport", "spatialgraphfilter", "spbcx",
    "srv2", "srvnet", "stexstor", "storahci", "storflt", "stornvme", "storport", "storqosflt",
    "storufs", "storvsc", "storvsp", "swenum", "synth3dvsc", "tcpip", "tcpip6", "tcpipreg",
    "tdx", "terminpt", "tm", "tpm", "tsusbflt", "tsusbhub", "tunnel", "uaspstor", "ucm",
    "ucmcx0101", "ucmtcpcicx", "ucmucsiacpiclient", "ucmucsicx0101", "ucmusbdevice", "ucpd",
    "ucx01000", "udecx", "udfs", "uefi", "ufx01000", "ufxchipidea", "ufxsynopsys", "umbus",
    "umpass", "unionfs", "urschipidea", "urscx0101", "urssynopsys", "usbaudio", "usbaudio2",
    "usbccgp", "usbcir", "usbehci", "usbhub", "usbhub3", "usbohci", "usbprint", "usbser",
    "usbstor", "usbuhci", "usbvideo", "usbxhci", "vdrvroot", "verifierext", "vfpext", "vhdmp",
    "vhdparser", "vhf", "vid", "vmbus", "vmbushid", "vmbusr", "vmgid", "vmsmp", "vmsnpxy",
    "vmsp", "vmsproxy", "volmgr", "volmgrx", "volsnap", "volume", "vpci", "vpcivsp", "vsmraid",
    "vstxraid", "vwifibus", "vwififlt", "vwifimp", "wacompen", "wanarp", "wanarpv6", "wcifs",
    "wcnfs", "wdboot", "wdf01000", "wdfilter", "wdiwifi", "wdnisdrv", "werkernel", "wfplwfs",
    "wimfsf", "wimmount", "win32k", "win32kbase", "win32kfull", "windowstrustedrt",
    "windowstrustedrtproxy", "winhvr", "winmad", "winnat", "winusb", "winverbs", "wmiacpi",
    "wmilib", "wof", "wpdusb", "wpprecorder", "ws2ifsl", "wtd", "wudfpf", "wudfrd", "wudfwpdfs",
    "wudfwpdmtp", "xboxgip", "xinputhid", "xvdd",
];

/// Kernel drivers in use that did not come with Windows. Those that hold up other work most
/// often come first: graphics, network, storage and sound.
pub fn loaded_third_party_drivers() -> Vec<String> {
    let names = running_services(SERVICE_KERNEL_DRIVER)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    rank_drivers(names)
}

/// Drop the drivers of Windows and sort the others by how likely they are to cause delays.
pub fn rank_drivers(names: Vec<String>) -> Vec<String> {
    const LIKELY: [&[&str]; 4] = [
        &[
            "nvlddmkm", "igfx", "igdkmd", "amdkmd", "amdwddmg", "atikmdag",
        ],
        &[
            "netw", "netr", "e1", "e2", "rt6", "rtu", "rtwlan", "rtl", "kfe", "killer", "bcmw",
            "athw", "mtk", "qcwlan", "aqnic",
        ],
        &["iastor", "secnvme", "rcraid", "amdraid", "asmt", "jraid"],
        &[
            "intc", "rtkv", "nvhda", "amdhda", "cirrus", "cxhda", "nahimic",
        ],
    ];
    let mut seen = HashSet::new();
    let mut ranked: Vec<(usize, String, String)> = names
        .into_iter()
        .filter_map(|name| {
            let lower = name.to_ascii_lowercase();
            if INBOX_DRIVERS.contains(&lower.as_str()) || !seen.insert(lower.clone()) {
                return None;
            }
            let rank = LIKELY
                .iter()
                .position(|kind| kind.iter().any(|p| lower.starts_with(p)))
                .unwrap_or(LIKELY.len());
            Some((rank, lower, name))
        })
        .collect();
    ranked.sort();
    ranked.into_iter().map(|(_, _, name)| name).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetThreadPriority(hThread: HANDLE) -> i32;
        fn GetThreadInformation(
            hThread: HANDLE,
            ThreadInformationClass: u32,
            ThreadInformation: *mut core::ffi::c_void,
            ThreadInformationSize: DWORD,
        ) -> BOOL;
    }

    /// Priority of a new thread after `set`, and whether it runs in efficiency mode.
    fn after(set: fn() -> bool) -> (i32, bool) {
        let thread = std::thread::spawn(move || unsafe {
            assert!(set(), "Windows refused the settings");
            let mut state = THREAD_POWER_THROTTLING_STATE {
                Version: THREAD_POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: 0,
                StateMask: 0,
            };
            let ok = GetThreadInformation(
                GetCurrentThread(),
                THREAD_POWER_THROTTLING,
                std::ptr::addr_of_mut!(state).cast(),
                size_of::<THREAD_POWER_THROTTLING_STATE>() as DWORD,
            );
            assert_ne!(ok, 0);
            let eco = state.StateMask & THREAD_POWER_THROTTLING_EXECUTION_SPEED != 0;
            (GetThreadPriority(GetCurrentThread()), eco)
        });
        thread.join().unwrap()
    }

    #[test]
    fn threads_get_the_priority_and_efficiency_they_ask_for() {
        assert_eq!(after(set_sampler_priority), (1, true));
        assert_eq!(after(set_background_priority), (-1, true));
        assert_eq!(after(boost_current_thread), (2, false));
    }

    /// A web page chooses the title of the browser window, and `resmon report` prints it.
    #[test]
    fn text_from_other_programs_cannot_control_the_terminal() {
        let clean = |text: &str| foreign_text(&text.encode_utf16().collect::<Vec<_>>());
        assert_eq!(clean("Résumé – 日本 🙂.docx"), "Résumé – 日本 🙂.docx");
        assert_eq!(clean("\u{1b}]52;c;aGk=\u{7}Shop"), " ]52;c;aGk= Shop");
        assert_eq!(clean("a\u{9b}2Jb\r\nc\td"), "a 2Jb  c d");
        assert_eq!(clean("photo\u{202e}gpj.exe"), "photo gpj.exe");
        assert_eq!(clean(""), "");
    }

    #[test]
    fn clock_times_are_added_up_over_all_processors() {
        // Two processors, each with one time at 0% and one at 255%.
        let mut raw = Vec::new();
        for n in [2u32, 12, 52] {
            raw.extend(n.to_le_bytes());
        }
        for (cpu, slow, fast) in [(0u32, 100u64, 300u64), (1, 1000, 0)] {
            raw.extend(cpu.to_le_bytes());
            raw.extend(2u32.to_le_bytes());
            for (time, pct) in [(slow, 0u64), (fast, 255)] {
                raw.extend(time.to_le_bytes());
                raw.extend(pct.to_le_bytes());
            }
        }
        let expected = ClockTicks {
            busy: 1400,
            busy_x_pct: 300 * 255,
        };
        assert_eq!(parse_clock_ticks(&raw), Some(expected));
        for len in 0..raw.len() - 8 {
            assert_eq!(parse_clock_ticks(&raw[..len]), None, "{len}");
        }
    }

    #[test]
    fn drivers_that_cause_delays_most_often_come_first() {
        let names = [
            "zebra", "RTKVHD64", "WinUSB", "Netwtw14", "NVLDDMKM", "nvlddmkm", "abc",
        ];
        assert_eq!(
            rank_drivers(names.map(String::from).to_vec()),
            ["NVLDDMKM", "Netwtw14", "RTKVHD64", "abc", "zebra"]
        );
    }
}
