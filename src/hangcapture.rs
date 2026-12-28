//! Snapshot of a stalled UI thread, taken *while* it is frozen.
//!
//! When a probed window (the taskbar or the foreground app) stops answering `WM_NULL`,
//! the responsiveness probe calls [`capture_thread`] on the window's owning thread. It
//! records, without suspending, injecting into, or otherwise touching the target:
//!
//! * the kernel scheduler's view of the thread (state, wait reason, context switches,
//!   CPU used during the capture) from `NtQuerySystemInformation(SystemProcessInformation)`;
//! * the Wait Chain Traversal (WCT) chain: which critical section, mutex, ALPC port,
//!   COM call, `SendMessage`, socket or SMB request the thread is blocked on, and which
//!   thread / process owns it;
//! * the user-mode call stack, walked from the thread's saved register context with
//!   `dbghelp.dll` (loaded from System32 only; export symbols only, never a symbol server).
//!
//! The thread is never suspended. A thread blocked in a wait has a stable saved context;
//! if it wakes up mid-walk the stack is flagged `stack_stable: false`.

#![allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]

use crate::sampler::unix_now;
use crate::winapi::{self, foreign_text, BOOL, DWORD, HANDLE};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, OsString};
use std::mem::size_of;
use std::os::windows::ffi::OsStringExt;
use std::ptr::{null, null_mut};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const PROCESS_QUERY_INFORMATION: DWORD = 0x0400;
const PROCESS_VM_READ: DWORD = 0x0010;
const THREAD_GET_CONTEXT: DWORD = 0x0008;
const THREAD_QUERY_INFORMATION: DWORD = 0x0040;
const LOAD_LIBRARY_SEARCH_SYSTEM32: DWORD = 0x0000_0800;
const ERROR_MORE_DATA: DWORD = 234;
const IMAGE_FILE_MACHINE_AMD64: DWORD = 0x8664;
/// `CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT`.
const CONTEXT_AMD64_FULL: DWORD = 0x0010_000B;
const ADDR_MODE_FLAT: u32 = 3;
const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

/// Offsets inside `SYSTEM_PROCESS_INFORMATION` (x64) and size of its fixed part,
/// after which the `SYSTEM_THREAD_INFORMATION[NumberOfThreads]` array starts.
const SPI_NUMBER_OF_THREADS: usize = 4;
/// `ImageName` (`UNICODE_STRING`): byte length at 0x38, buffer pointer at 0x40. The kernel
/// points the buffer into the caller's own output buffer.
const SPI_IMAGE_NAME_LENGTH: usize = 0x38;
const SPI_IMAGE_NAME_BUFFER: usize = 0x40;
const SPI_UNIQUE_PROCESS_ID: usize = 80;
const SPI_FIXED_SIZE: usize = 256;

/// `KTHREAD_STATE::Waiting` and `KWAIT_REASON::WrResource` (an `ERESOURCE` wait; inside a
/// win32k call that is the window manager's global lock).
const THREAD_STATE_WAITING: u32 = 5;
const WAIT_WR_RESOURCE: u32 = 27;
/// How long the lock census watches the system for when a thread is stuck on win32k's lock.
const LOCK_CENSUS_INTERVAL_MS: u64 = 150;

const MAX_FRAMES: usize = 48;
const WCT_MAX_NODE_COUNT: usize = 16;
/// `WCT_OUT_OF_PROC_FLAG | WCT_OUT_OF_PROC_COM_FLAG | WCT_OUT_OF_PROC_CS_FLAG | WCT_NETWORK_IO_FLAG`.
const WCTP_GETINFO_ALL_FLAGS: DWORD = 0x1 | 0x2 | 0x4 | 0x8;
/// Export symbols further than this from the address are almost certainly the wrong
/// function (no PDBs are loaded), so such frames are shown as `module+0xRVA` instead.
const MAX_TRUSTED_EXPORT_DISPLACEMENT: u64 = 0x1000;

const SYMOPT_UNDNAME: DWORD = 0x0000_0002;
const SYMOPT_DEFERRED_LOADS: DWORD = 0x0000_0004;
const SYMOPT_IGNORE_CVREC: DWORD = 0x0000_0080;
const SYMOPT_FAIL_CRITICAL_ERRORS: DWORD = 0x0000_0200;
const SYMOPT_IGNORE_NT_SYMPATH: DWORD = 0x0000_1000;
const SYMOPT_NO_PROMPTS: DWORD = 0x0008_0000;
const SYMOPT_DISABLE_SYMSRV_AUTODETECT: DWORD = 0x0200_0000;

// ── FFI structures ──────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Copy, Clone)]
struct WCT_LOCK_OBJECT {
    ObjectName: [u16; 128],
    Timeout: i64,
    Alertable: BOOL,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct WCT_THREAD_OBJECT {
    ProcessId: DWORD,
    ThreadId: DWORD,
    WaitTime: DWORD,
    ContextSwitches: DWORD,
}

#[repr(C)]
#[derive(Copy, Clone)]
union WCT_NODE_UNION {
    LockObject: WCT_LOCK_OBJECT,
    ThreadObject: WCT_THREAD_OBJECT,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct WAITCHAIN_NODE_INFO {
    ObjectType: u32,
    ObjectStatus: u32,
    u: WCT_NODE_UNION,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SYSTEM_THREAD_INFORMATION {
    KernelTime: i64,
    UserTime: i64,
    CreateTime: i64,
    WaitTime: u32,
    StartAddress: usize,
    UniqueProcess: usize,
    UniqueThread: usize,
    Priority: i32,
    BasePriority: i32,
    ContextSwitches: u32,
    ThreadState: u32,
    WaitReason: u32,
}

/// x64 `CONTEXT` (1232 bytes, 16-byte aligned); only a few fields are read by offset.
#[repr(C, align(16))]
struct CONTEXT_AMD64 {
    bytes: [u8; 1232],
}

impl CONTEXT_AMD64 {
    const OFF_CONTEXT_FLAGS: usize = 0x30;
    const OFF_RSP: usize = 0x98;
    const OFF_RIP: usize = 0xF8;

    fn new_full() -> Box<Self> {
        let mut c = Box::new(Self { bytes: [0u8; 1232] });
        c.bytes[Self::OFF_CONTEXT_FLAGS..Self::OFF_CONTEXT_FLAGS + 4]
            .copy_from_slice(&CONTEXT_AMD64_FULL.to_le_bytes());
        c
    }

    fn u64_at(&self, off: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.bytes[off..off + 8]);
        u64::from_le_bytes(b)
    }

    fn rip(&self) -> u64 {
        self.u64_at(Self::OFF_RIP)
    }

    fn rsp(&self) -> u64 {
        self.u64_at(Self::OFF_RSP)
    }
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct ADDRESS64 {
    Offset: u64,
    Segment: u16,
    Mode: u32,
}

#[repr(C)]
struct STACKFRAME64 {
    AddrPC: ADDRESS64,
    AddrReturn: ADDRESS64,
    AddrFrame: ADDRESS64,
    AddrStack: ADDRESS64,
    AddrBStore: ADDRESS64,
    FuncTableEntry: *mut c_void,
    Params: [u64; 4],
    Far: BOOL,
    Virtual: BOOL,
    Reserved: [u64; 3],
    /// `KDHELP64` (112 bytes) plus slack so a newer dbghelp can never write past the end.
    KdHelp: [u8; 112 + 64],
}

#[repr(C)]
struct SYMBOL_INFO {
    SizeOfStruct: u32,
    TypeIndex: u32,
    Reserved: [u64; 2],
    Index: u32,
    Size: u32,
    ModBase: u64,
    Flags: u32,
    Value: u64,
    Address: u64,
    Register: u32,
    Scope: u32,
    Tag: u32,
    NameLen: u32,
    MaxNameLen: u32,
    Name: [u8; 1],
}

/// `SYMBOL_INFO` followed by room for the symbol name.
#[repr(C)]
struct SymbolBuf {
    info: SYMBOL_INFO,
    name_tail: [u8; 512],
}

const _: () = assert!(size_of::<WAITCHAIN_NODE_INFO>() == 280);
const _: () = assert!(size_of::<SYSTEM_THREAD_INFORMATION>() == 80);
const _: () = assert!(size_of::<CONTEXT_AMD64>() == 1232);
const _: () = assert!(size_of::<ADDRESS64>() == 16);
const _: () = assert!(size_of::<SYMBOL_INFO>() == 88);

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwProcessId: DWORD) -> HANDLE;
    fn OpenThread(dwDesiredAccess: DWORD, bInheritHandle: BOOL, dwThreadId: DWORD) -> HANDLE;
    fn CloseHandle(hObject: HANDLE) -> BOOL;
    fn GetLastError() -> DWORD;
    fn GetThreadContext(hThread: HANDLE, lpContext: *mut CONTEXT_AMD64) -> BOOL;
    fn IsWow64Process(hProcess: HANDLE, Wow64Process: *mut BOOL) -> BOOL;
    fn LoadLibraryExW(lpLibFileName: *const u16, hFile: HANDLE, dwFlags: DWORD) -> HANDLE;
    fn GetProcAddress(hModule: HANDLE, lpProcName: *const u8) -> *const core::ffi::c_void;
    fn K32GetModuleFileNameExW(
        hProcess: HANDLE,
        hModule: HANDLE,
        lpFilename: *mut u16,
        nSize: DWORD,
    ) -> DWORD;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(
        SystemInformationClass: u32,
        SystemInformation: *mut core::ffi::c_void,
        SystemInformationLength: u32,
        ReturnLength: *mut u32,
    ) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenThreadWaitChainSession(Flags: DWORD, callback: *const c_void) -> HANDLE;
    fn CloseThreadWaitChainSession(WctHandle: HANDLE);
    fn GetThreadWaitChain(
        WctHandle: HANDLE,
        Context: usize,
        Flags: DWORD,
        ThreadId: DWORD,
        NodeCount: *mut DWORD,
        NodeInfoArray: *mut WAITCHAIN_NODE_INFO,
        IsCycle: *mut BOOL,
    ) -> BOOL;
    fn RegisterWaitChainCOMCallback(
        CallStateCallback: *const core::ffi::c_void,
        ActivationStateCallback: *const core::ffi::c_void,
    );
}

// ── dbghelp (dynamically loaded from System32) ─────────────────────────────

type FnFunctionTableAccess = unsafe extern "system" fn(HANDLE, u64) -> *mut c_void;
type FnGetModuleBase = unsafe extern "system" fn(HANDLE, u64) -> u64;

struct DbgHelp {
    set_options: unsafe extern "system" fn(DWORD) -> DWORD,
    initialize: unsafe extern "system" fn(HANDLE, *const u16, BOOL) -> BOOL,
    cleanup: unsafe extern "system" fn(HANDLE) -> BOOL,
    stack_walk: unsafe extern "system" fn(
        DWORD,
        HANDLE,
        HANDLE,
        *mut STACKFRAME64,
        *mut c_void,
        *const c_void,
        Option<FnFunctionTableAccess>,
        Option<FnGetModuleBase>,
        *const c_void,
    ) -> BOOL,
    function_table_access: FnFunctionTableAccess,
    get_module_base: FnGetModuleBase,
    from_addr: unsafe extern "system" fn(HANDLE, u64, *mut u64, *mut SYMBOL_INFO) -> BOOL,
}

/// dbghelp is single-threaded; every capture holds this for its whole duration.
static DBGHELP_LOCK: Mutex<()> = Mutex::new(());

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn load_system32(name: &str) -> HANDLE {
    let w = wide(name);
    unsafe { LoadLibraryExW(w.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) }
}

unsafe fn proc_addr<T: Copy>(module: HANDLE, name: &std::ffi::CStr) -> Option<T> {
    let p = GetProcAddress(module, name.as_ptr().cast::<u8>());
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*const core::ffi::c_void, T>(&p))
    }
}

fn dbghelp() -> Option<&'static DbgHelp> {
    static DBG: OnceLock<Option<DbgHelp>> = OnceLock::new();
    DBG.get_or_init(|| unsafe {
        let m = load_system32("dbghelp.dll");
        if m.is_null() {
            return None;
        }
        Some(DbgHelp {
            set_options: proc_addr(m, c"SymSetOptions")?,
            initialize: proc_addr(m, c"SymInitializeW")?,
            cleanup: proc_addr(m, c"SymCleanup")?,
            stack_walk: proc_addr(m, c"StackWalk64")?,
            function_table_access: proc_addr(m, c"SymFunctionTableAccess64")?,
            get_module_base: proc_addr(m, c"SymGetModuleBase64")?,
            from_addr: proc_addr(m, c"SymFromAddr")?,
        })
    })
    .as_ref()
}

/// Let WCT follow COM calls and activations across processes (needs ole32's state callbacks).
fn ensure_wct_com_callbacks() -> bool {
    static REGISTERED: OnceLock<bool> = OnceLock::new();
    *REGISTERED.get_or_init(|| unsafe {
        let m = load_system32("ole32.dll");
        if m.is_null() {
            return false;
        }
        let call = GetProcAddress(m, c"CoGetCallState".as_ptr().cast::<u8>());
        let act = GetProcAddress(m, c"CoGetActivationState".as_ptr().cast::<u8>());
        if call.is_null() || act.is_null() {
            return false;
        }
        RegisterWaitChainCOMCallback(call, act);
        true
    })
}

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn open_process(pid: u32, access: DWORD) -> Result<Self, String> {
        let h = unsafe { OpenProcess(access, 0, pid) };
        if h.is_null() {
            Err(format!(
                "OpenProcess({}) failed: {}",
                pid,
                last_error_text()
            ))
        } else {
            Ok(Self(h))
        }
    }

    fn open_thread(tid: u32, access: DWORD) -> Result<Self, String> {
        let h = unsafe { OpenThread(access, 0, tid) };
        if h.is_null() {
            Err(format!("OpenThread({}) failed: {}", tid, last_error_text()))
        } else {
            Ok(Self(h))
        }
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn last_error_text() -> String {
    let e = unsafe { GetLastError() };
    match e {
        5 => "access denied (5)".to_string(),
        87 => "invalid parameter / thread gone (87)".to_string(),
        _ => format!("error {}", e),
    }
}

// ── Name tables ─────────────────────────────────────────────────────────────

pub fn wct_object_type_name(t: u32) -> &'static str {
    match t {
        1 => "CriticalSection",
        2 => "SendMessage",
        3 => "Mutex",
        4 => "ALPC",
        5 => "COM",
        6 => "ThreadWait",
        7 => "ProcessWait",
        8 => "Thread",
        9 => "COMActivation",
        10 => "Unknown",
        11 => "SocketIO",
        12 => "SMBIO",
        _ => "?",
    }
}

pub fn wct_status_name(s: u32) -> &'static str {
    match s {
        1 => "NoAccess",
        2 => "Running",
        3 => "Blocked",
        4 => "PidOnly",
        5 => "PidOnlyRpcss",
        6 => "Owned",
        7 => "NotOwned",
        8 => "Abandoned",
        9 => "Unknown",
        10 => "Error",
        _ => "?",
    }
}

pub fn thread_state_name(s: u32) -> &'static str {
    match s {
        0 => "Initialized",
        1 => "Ready",
        2 => "Running",
        3 => "Standby",
        4 => "Terminated",
        5 => "Waiting",
        6 => "Transition",
        7 => "DeferredReady",
        8 => "GateWait",
        9 => "WaitingForProcessInSwap",
        _ => "?",
    }
}

pub fn wait_reason_name(r: u32) -> &'static str {
    const NAMES: [&str; 43] = [
        "Executive",
        "FreePage",
        "PageIn",
        "PoolAllocation",
        "DelayExecution",
        "Suspended",
        "UserRequest",
        "WrExecutive",
        "WrFreePage",
        "WrPageIn",
        "WrPoolAllocation",
        "WrDelayExecution",
        "WrSuspended",
        "WrUserRequest",
        "WrSpare0",
        "WrQueue",
        "WrLpcReceive",
        "WrLpcReply",
        "WrVirtualMemory",
        "WrPageOut",
        "WrRendezvous",
        "WrKeyedEvent",
        "WrTerminated",
        "WrProcessInSwap",
        "WrCpuRateControl",
        "WrCalloutStack",
        "WrKernel",
        "WrResource",
        "WrPushLock",
        "WrMutex",
        "WrQuantumEnd",
        "WrDispatchInt",
        "WrPreempted",
        "WrYieldExecution",
        "WrFastMutex",
        "WrGuardedMutex",
        "WrRundown",
        "WrAlertByThreadId",
        "WrDeferredPreempt",
        "WrPhysicalFault",
        "WrIoRing",
        "WrMdlCache",
        "WrRcu",
    ];
    NAMES.get(r as usize).copied().unwrap_or("?")
}

/// Plain-English gloss of the kernel wait reasons that matter for UI hangs.
pub fn wait_reason_hint(r: u32) -> Option<&'static str> {
    match r {
        0 | 7 => {
            Some("kernel I/O or executive wait (often a synchronous file/registry/device call)")
        }
        2 | 9 | 39 => Some("page fault waiting on disk"),
        6 => Some("waiting on a user-mode object (event/mutex/handle)"),
        13 => Some("waiting for window messages (idle)"),
        16 | 17 => Some("waiting for a reply from another process (ALPC/RPC)"),
        27 | 28 | 29 | 34 | 35 => Some("waiting on a kernel lock (driver/filesystem/registry)"),
        37 => Some("waiting on a user-mode lock (SRW/critical section/condition variable)"),
        4 | 11 => Some("sleeping (Sleep/delay)"),
        _ => None,
    }
}

// ── Kernel scheduler snapshot ───────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ThreadSched {
    pub state: u32,
    pub wait_reason: u32,
    pub context_switches: u32,
    pub cpu_100ns: i64,
    pub priority: i32,
}

/// Raw `SystemProcessInformation` buffer (all processes and their threads), or `None`.
fn query_process_info() -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 2 * 1024 * 1024];
    loop {
        let mut needed: u32 = 0;
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH && buf.len() < 64 * 1024 * 1024 {
            let new_len = (needed as usize + 256 * 1024).max(buf.len() * 2);
            buf.resize(new_len, 0);
            continue;
        }
        return if status == 0 { Some(buf) } else { None };
    }
}

fn buf_u32(buf: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&buf[off..off + 4]);
    u32::from_le_bytes(b)
}

fn buf_usize(buf: &[u8], off: usize) -> usize {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_le_bytes(b) as usize
}

/// Image name of the process entry at `off` ("" for the idle process or a bad pointer).
fn spi_image_name(buf: &[u8], off: usize) -> String {
    let len = (buf_u32(buf, off + SPI_IMAGE_NAME_LENGTH) & 0xFFFF) as usize;
    let ptr = buf_usize(buf, off + SPI_IMAGE_NAME_BUFFER);
    let base = buf.as_ptr() as usize;
    if len == 0 || ptr < base || ptr + len > base + buf.len() {
        return String::new();
    }
    let start = ptr - base;
    let units: Vec<u16> = buf[start..start + len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    foreign_text(&units)
}

/// Call `f(pid, process_entry_offset, threads)` for every process in the buffer.
fn for_each_process(buf: &[u8], mut f: impl FnMut(u32, usize, &[SYSTEM_THREAD_INFORMATION])) {
    let mut offset = 0usize;
    let mut threads: Vec<SYSTEM_THREAD_INFORMATION> = Vec::new();
    while offset + SPI_FIXED_SIZE <= buf.len() {
        let next = buf_u32(buf, offset) as usize;
        let n_threads = buf_u32(buf, offset + SPI_NUMBER_OF_THREADS) as usize;
        let pid = buf_usize(buf, offset + SPI_UNIQUE_PROCESS_ID) as u32;
        threads.clear();
        for i in 0..n_threads {
            let t_off = offset + SPI_FIXED_SIZE + i * size_of::<SYSTEM_THREAD_INFORMATION>();
            if t_off + size_of::<SYSTEM_THREAD_INFORMATION>() > buf.len() {
                break;
            }
            threads.push(unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(t_off) as *const SYSTEM_THREAD_INFORMATION)
            });
        }
        f(pid, offset, &threads);
        if next == 0 {
            break;
        }
        offset += next;
    }
}

/// Scheduler state of the given `(pid, tid)` threads in a single kernel call.
pub fn thread_sched_snapshot(targets: &[(u32, u32)]) -> HashMap<u32, ThreadSched> {
    let mut out = HashMap::new();
    if targets.is_empty() {
        return out;
    }
    let pids: HashSet<u32> = targets.iter().map(|t| t.0).collect();
    let tids: HashSet<u32> = targets.iter().map(|t| t.1).collect();
    let Some(buf) = query_process_info() else {
        return out;
    };
    for_each_process(&buf, |pid, _, threads| {
        if !pids.contains(&pid) {
            return;
        }
        for t in threads {
            let tid = t.UniqueThread as u32;
            if tids.contains(&tid) {
                out.insert(
                    tid,
                    ThreadSched {
                        state: t.ThreadState,
                        wait_reason: t.WaitReason,
                        context_switches: t.ContextSwitches,
                        cpu_100ns: t.KernelTime + t.UserTime,
                        priority: t.Priority,
                    },
                );
            }
        }
    });
    out
}

// ── System-wide lock census ─────────────────────────────────────────────────

/// One thread in a system-wide scheduler snapshot.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SysThread {
    pub pid: u32,
    pub state: u32,
    pub wait_reason: u32,
    pub kernel_100ns: i64,
}

/// Every thread on the system (keyed by TID) plus process image names (keyed by PID).
#[derive(Debug, Clone, Default)]
pub struct SysSnapshot {
    pub names: HashMap<u32, String>,
    pub threads: HashMap<u32, SysThread>,
}

pub fn system_snapshot() -> Option<SysSnapshot> {
    let buf = query_process_info()?;
    let mut snap = SysSnapshot::default();
    for_each_process(&buf, |pid, off, threads| {
        snap.names.insert(pid, spi_image_name(&buf, off));
        for t in threads {
            snap.threads.insert(
                t.UniqueThread as u32,
                SysThread {
                    pid,
                    state: t.ThreadState,
                    wait_reason: t.WaitReason,
                    kernel_100ns: t.KernelTime,
                },
            );
        }
    });
    Some(snap)
}

fn census_name(names: &HashMap<u32, String>, pid: u32) -> String {
    match names.get(&pid).map(|s| s.as_str()) {
        Some("") | None if pid == 4 => "System".to_string(),
        Some("") | None => format!("PID {}", pid),
        Some(n) => n.to_string(),
    }
}

/// Compare two snapshots taken `elapsed_ms` apart while some thread was stuck on win32k's
/// lock. Reports the processes whose threads sat in `WrResource` in *both* snapshots (the
/// other victims; proof the stall is system-wide), threads that spent most of the interval
/// executing in kernel mode (the likeliest lock holders when the holder is busy), and
/// threads parked on other kernel locks the whole time (candidates when the holder is
/// itself blocked). `exclude_pid` (the monitor) and the idle process are left out.
pub fn census_from(a: &SysSnapshot, b: &SysSnapshot, exclude_pid: u32, elapsed_ms: f64) -> Value {
    let mut waiters: HashMap<u32, usize> = HashMap::new();
    let mut other_locks: HashMap<u32, (usize, HashSet<&'static str>)> = HashMap::new();
    let mut busy: Vec<(u32, u32, f64, u32)> = Vec::new();
    for (tid, tb) in &b.threads {
        if tb.pid == 0 || tb.pid == exclude_pid {
            continue;
        }
        let Some(ta) = a.threads.get(tid).filter(|t| t.pid == tb.pid) else {
            continue;
        };
        let both_waiting = ta.state == THREAD_STATE_WAITING && tb.state == THREAD_STATE_WAITING;
        if both_waiting && ta.wait_reason == WAIT_WR_RESOURCE && tb.wait_reason == WAIT_WR_RESOURCE
        {
            *waiters.entry(tb.pid).or_default() += 1;
        } else if both_waiting
            && tb.pid != 4
            && ta.wait_reason == tb.wait_reason
            && matches!(tb.wait_reason, 28 | 29 | 34 | 35)
        {
            let e = other_locks.entry(tb.pid).or_default();
            e.0 += 1;
            e.1.insert(wait_reason_name(tb.wait_reason));
        }
        let kernel_ms = (tb.kernel_100ns - ta.kernel_100ns).max(0) as f64 / 10_000.0;
        if elapsed_ms > 0.0 && kernel_ms >= 0.4 * elapsed_ms {
            busy.push((tb.pid, *tid, kernel_ms, tb.state));
        }
    }

    let mut w: Vec<(u32, usize)> = waiters.into_iter().collect();
    w.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.cmp(&y.0)));
    let waiter_threads: usize = w.iter().map(|x| x.1).sum();
    busy.sort_by(|x, y| y.2.total_cmp(&x.2).then(x.1.cmp(&y.1)));
    let mut o: Vec<(u32, (usize, HashSet<&'static str>))> = other_locks.into_iter().collect();
    o.sort_by(|x, y| y.1 .0.cmp(&x.1 .0).then(x.0.cmp(&y.0)));

    json!({
        "interval_ms": (elapsed_ms * 10.0).round() / 10.0,
        "lock_waiter_threads": waiter_threads,
        "lock_waiters": w.iter().take(10).map(|(pid, n)| json!({
            "process": census_name(&b.names, *pid), "pid": pid, "threads": n,
        })).collect::<Vec<_>>(),
        "kernel_busy": busy.iter().take(6).map(|(pid, tid, ms, st)| json!({
            "process": census_name(&b.names, *pid), "pid": pid, "tid": tid,
            "kernel_ms": (ms * 10.0).round() / 10.0, "state": thread_state_name(*st),
        })).collect::<Vec<_>>(),
        "other_lock_waits": o.iter().take(6).map(|(pid, (n, reasons))| {
            let mut r: Vec<&str> = reasons.iter().copied().collect();
            r.sort_unstable();
            json!({ "process": census_name(&b.names, *pid), "pid": pid, "threads": n, "reasons": r.join("/") })
        }).collect::<Vec<_>>(),
    })
}

/// Two system snapshots [`LOCK_CENSUS_INTERVAL_MS`] apart, compared by [`census_from`].
pub fn lock_census(exclude_pid: u32) -> Value {
    let Some(a) = system_snapshot() else {
        return Value::Null;
    };
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_millis(LOCK_CENSUS_INTERVAL_MS));
    let Some(b) = system_snapshot() else {
        return Value::Null;
    };
    census_from(&a, &b, exclude_pid, t0.elapsed().as_secs_f64() * 1000.0)
}

/// One-line digest of a census, e.g. "also stuck: brave.exe ×3, slack.exe; busy in kernel:
/// csrss.exe tid 812 (140 ms)". `target_pid` is left out of the victim list.
pub fn census_digest(census: &Value, target_pid: u32) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    let others: Vec<String> = census["lock_waiters"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter(|p| p["pid"].as_u64() != Some(target_pid as u64))
                .map(|p| {
                    let name = p["process"].as_str().unwrap_or("?");
                    match p["threads"].as_u64().unwrap_or(1) {
                        1 => name.to_string(),
                        n => format!("{} ×{}", name, n),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    if !others.is_empty() {
        let shown: Vec<String> = others.iter().take(5).cloned().collect();
        let more = if others.len() > 5 {
            format!(" (+{} more)", others.len() - 5)
        } else {
            String::new()
        };
        parts.push(format!("also stuck on it: {}{}", shown.join(", "), more));
    }
    let busy: Vec<String> = census["kernel_busy"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .take(3)
                .map(|t| {
                    format!(
                        "{} tid {} ({:.0} ms)",
                        t["process"].as_str().unwrap_or("?"),
                        t["tid"].as_u64().unwrap_or(0),
                        t["kernel_ms"].as_f64().unwrap_or(0.0)
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    if !busy.is_empty() {
        parts.push(format!("busy in kernel: {}", busy.join(", ")));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

fn sched_json(before: Option<ThreadSched>, after: Option<ThreadSched>) -> Value {
    let Some(b) = before.or(after) else {
        return Value::Null;
    };
    let waiting = b.state == 5;
    let mut v = json!({
        "state": thread_state_name(b.state),
        "wait_reason": if waiting { wait_reason_name(b.wait_reason) } else { "" },
        "wait_hint": if waiting { wait_reason_hint(b.wait_reason) } else { None },
        "priority": b.priority,
    });
    if let (Some(b0), Some(a)) = (before, after) {
        v["context_switches_during_capture"] =
            json!(a.context_switches.wrapping_sub(b0.context_switches));
        v["cpu_ms_during_capture"] =
            json!((((a.cpu_100ns - b0.cpu_100ns).max(0) as f64) / 10_000.0 * 10.0).round() / 10.0);
    }
    v
}

// ── Wait Chain Traversal ────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub struct WaitNode {
    pub kind: String,
    pub status: String,
    pub pid: u32,
    pub tid: u32,
    pub wait_ms: u32,
    pub name: String,
    pub process: String,
}

impl WaitNode {
    pub fn to_json(&self) -> Value {
        let mut v = json!({ "type": self.kind, "status": self.status });
        if self.kind == "Thread" {
            v["pid"] = json!(self.pid);
            v["tid"] = json!(self.tid);
            v["wait_ms"] = json!(self.wait_ms);
            if !self.process.is_empty() {
                v["process"] = json!(self.process);
            }
        } else if !self.name.is_empty() {
            v["name"] = json!(self.name);
        }
        v
    }

    pub fn from_json(v: &Value) -> Self {
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        Self {
            kind: s("type"),
            status: s("status"),
            pid: n("pid"),
            tid: n("tid"),
            wait_ms: n("wait_ms"),
            name: s("name"),
            process: s("process"),
        }
    }
}

/// Walk the wait chain of `tid`. Returns `(nodes, is_cycle)`.
pub fn wait_chain(tid: u32) -> Result<(Vec<WaitNode>, bool), String> {
    ensure_wct_com_callbacks();
    unsafe {
        let session = OpenThreadWaitChainSession(0, null());
        if session.is_null() {
            return Err(format!(
                "OpenThreadWaitChainSession failed: {}",
                last_error_text()
            ));
        }
        let mut nodes: [WAITCHAIN_NODE_INFO; WCT_MAX_NODE_COUNT] = std::mem::zeroed();
        let mut count: DWORD = WCT_MAX_NODE_COUNT as DWORD;
        let mut cycle: BOOL = 0;
        let ok = GetThreadWaitChain(
            session,
            0,
            WCTP_GETINFO_ALL_FLAGS,
            tid,
            &mut count,
            nodes.as_mut_ptr(),
            &mut cycle,
        );
        let err = GetLastError();
        CloseThreadWaitChainSession(session);
        if ok == 0 && err != ERROR_MORE_DATA {
            return Err(match err {
                5 => "GetThreadWaitChain: access denied (5)".to_string(),
                87 => "GetThreadWaitChain: thread gone (87)".to_string(),
                e => format!("GetThreadWaitChain failed: error {}", e),
            });
        }
        let n = (count as usize).min(WCT_MAX_NODE_COUNT);
        let mut out = Vec::with_capacity(n);
        let mut names: HashMap<u32, String> = HashMap::new();
        for node in nodes.iter().take(n) {
            let kind = wct_object_type_name(node.ObjectType).to_string();
            let status = wct_status_name(node.ObjectStatus).to_string();
            if node.ObjectType == 8 {
                let t = node.u.ThreadObject;
                let process = if t.ProcessId != 0 {
                    names
                        .entry(t.ProcessId)
                        .or_insert_with(|| process_label(t.ProcessId))
                        .clone()
                } else {
                    String::new()
                };
                out.push(WaitNode {
                    kind,
                    status,
                    pid: t.ProcessId,
                    tid: t.ThreadId,
                    wait_ms: t.WaitTime,
                    name: String::new(),
                    process,
                });
            } else {
                let raw = node.u.LockObject.ObjectName;
                let len = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                let name = foreign_text(&raw[..len]);
                out.push(WaitNode {
                    kind,
                    status,
                    pid: 0,
                    tid: 0,
                    wait_ms: 0,
                    name,
                    process: String::new(),
                });
            }
        }
        Ok((out, cycle != 0))
    }
}

/// `"svchost.exe [camsvc]"`-style label for a PID (empty if the process is gone).
pub fn process_label(pid: u32) -> String {
    let name = winapi::process_image_name(pid).unwrap_or_default();
    if name.eq_ignore_ascii_case("svchost.exe") {
        if let Some(svcs) = winapi::svchost_service_map().get(&pid) {
            return format!("{} [{}]", name, svcs);
        }
    }
    if name.is_empty() {
        format!("PID {}", pid)
    } else {
        name
    }
}

// ── Stack walk ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub addr: u64,
    pub module: String,
    pub rva: u64,
    pub symbol: Option<String>,
    pub os_module: bool,
    pub module_path: String,
}

impl Frame {
    pub fn render(&self) -> String {
        match (&self.module.is_empty(), &self.symbol) {
            (true, _) => format!("0x{:x}", self.addr),
            (false, Some(sym)) => format!("{}!{}", self.module, sym),
            (false, None) => format!("{}+0x{:x}", self.module, self.rva),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "frame": self.render(),
            "module": self.module,
            "rva": format!("0x{:x}", self.rva),
            "os": self.os_module,
        })
    }

    pub fn from_json(v: &Value) -> Self {
        let frame = v.get("frame").and_then(|x| x.as_str()).unwrap_or("");
        let module = v
            .get("module")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let rva = v
            .get("rva")
            .and_then(|x| x.as_str())
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        let symbol = frame
            .strip_prefix(&format!("{}!", module))
            .filter(|_| !module.is_empty())
            .map(|s| s.to_string());
        Self {
            addr: 0,
            module,
            rva,
            symbol,
            os_module: v.get("os").and_then(|x| x.as_bool()).unwrap_or(true),
            module_path: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct StackResult {
    pub frames: Vec<Frame>,
    pub stable: bool,
    pub wow64: bool,
    pub error: Option<String>,
}

fn windows_dir_lower() -> String {
    static WINDIR: OnceLock<String> = OnceLock::new();
    WINDIR
        .get_or_init(|| {
            winapi::system32_dir()
                .and_then(|p| p.parent().map(|d| d.to_string_lossy().to_ascii_lowercase()))
                .unwrap_or_else(|| "c:\\windows".to_string())
        })
        .clone()
}

/// `true` if `path` is part of Windows itself (under `%SystemRoot%`).
pub fn is_os_module_path(path: &str, windir_lower: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let p = p.strip_prefix("\\\\?\\").unwrap_or(&p);
    p.starts_with(&format!("{}\\", windir_lower.trim_end_matches('\\')))
}

/// Walk the user-mode stack of `tid` in `pid` from its saved context (no suspension).
pub fn walk_stack(pid: u32, tid: u32) -> StackResult {
    let mut res = StackResult::default();
    let Some(dbg) = dbghelp() else {
        res.error = Some("dbghelp.dll unavailable".to_string());
        return res;
    };
    let hp = match OwnedHandle::open_process(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) {
        Ok(h) => h,
        Err(e) => {
            res.error = Some(e);
            return res;
        }
    };
    let ht = match OwnedHandle::open_thread(tid, THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION) {
        Ok(h) => h,
        Err(e) => {
            res.error = Some(e);
            return res;
        }
    };
    unsafe {
        let mut wow: BOOL = 0;
        if IsWow64Process(hp.0, &mut wow) != 0 {
            res.wow64 = wow != 0;
        }
    }

    let _guard = DBGHELP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    unsafe {
        (dbg.set_options)(
            SYMOPT_UNDNAME
                | SYMOPT_DEFERRED_LOADS
                | SYMOPT_IGNORE_CVREC
                | SYMOPT_FAIL_CRITICAL_ERRORS
                | SYMOPT_IGNORE_NT_SYMPATH
                | SYMOPT_NO_PROMPTS
                | SYMOPT_DISABLE_SYMSRV_AUTODETECT,
        );
        // Local-only search path: never `_NT_SYMBOL_PATH`, never a symbol server.
        let search = wide(
            &winapi::system32_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "C:\\Windows\\System32".to_string()),
        );
        if (dbg.initialize)(hp.0, search.as_ptr(), 1) == 0 {
            res.error = Some(format!("SymInitialize failed: {}", last_error_text()));
            return res;
        }

        let mut ctx = CONTEXT_AMD64::new_full();
        if GetThreadContext(ht.0, &mut *ctx) == 0 {
            res.error = Some(format!("GetThreadContext failed: {}", last_error_text()));
            (dbg.cleanup)(hp.0);
            return res;
        }
        let (rip0, rsp0) = (ctx.rip(), ctx.rsp());

        let mut frame: STACKFRAME64 = std::mem::zeroed();
        frame.AddrPC = ADDRESS64 {
            Offset: rip0,
            Segment: 0,
            Mode: ADDR_MODE_FLAT,
        };
        frame.AddrFrame = ADDRESS64 {
            Offset: rsp0,
            Segment: 0,
            Mode: ADDR_MODE_FLAT,
        };
        frame.AddrStack = frame.AddrFrame;

        let mut pcs: Vec<u64> = Vec::with_capacity(MAX_FRAMES);
        let mut last = (0u64, 0u64);
        for _ in 0..MAX_FRAMES {
            let ok = (dbg.stack_walk)(
                IMAGE_FILE_MACHINE_AMD64,
                hp.0,
                ht.0,
                &mut frame,
                (&mut *ctx as *mut CONTEXT_AMD64).cast(),
                null(),
                Some(dbg.function_table_access),
                Some(dbg.get_module_base),
                null(),
            );
            if ok == 0 || frame.AddrPC.Offset == 0 {
                break;
            }
            let cur = (frame.AddrPC.Offset, frame.AddrStack.Offset);
            if cur == last {
                break;
            }
            last = cur;
            pcs.push(frame.AddrPC.Offset);
        }

        let mut ctx2 = CONTEXT_AMD64::new_full();
        res.stable =
            GetThreadContext(ht.0, &mut *ctx2) != 0 && ctx2.rip() == rip0 && ctx2.rsp() == rsp0;

        let windir = windows_dir_lower();
        let mut paths: HashMap<u64, (String, String, bool)> = HashMap::new();
        for (i, &pc) in pcs.iter().enumerate() {
            let base = (dbg.get_module_base)(hp.0, pc);
            let (module, path, os) = if base == 0 {
                (String::new(), String::new(), true)
            } else {
                paths
                    .entry(base)
                    .or_insert_with(|| {
                        let mut buf = [0u16; 520];
                        let n = K32GetModuleFileNameExW(
                            hp.0,
                            base as usize as HANDLE,
                            buf.as_mut_ptr(),
                            buf.len() as DWORD,
                        );
                        let path = &buf[..n as usize];
                        let full = OsString::from_wide(path).to_string_lossy().into_owned();
                        let short = foreign_text(path);
                        let short = short
                            .rsplit(['\\', '/'])
                            .next()
                            .unwrap_or(&short)
                            .to_string();
                        let os = full.is_empty() || is_os_module_path(&full, &windir);
                        (short, full, os)
                    })
                    .clone()
            };
            // Return addresses point just past the call; look up the call site itself.
            let lookup = if i == 0 { pc } else { pc.saturating_sub(1) };
            let symbol = symbol_for(dbg, hp.0, lookup, pc);
            res.frames.push(Frame {
                addr: pc,
                rva: if base != 0 { pc - base } else { 0 },
                module,
                symbol,
                os_module: os,
                module_path: path,
            });
        }
        (dbg.cleanup)(hp.0);
    }
    if res.frames.is_empty() && res.error.is_none() {
        res.error = Some("no frames (StackWalk64 found nothing)".to_string());
    }
    res
}

unsafe fn symbol_for(dbg: &DbgHelp, hp: HANDLE, lookup: u64, pc: u64) -> Option<String> {
    let mut sb: Box<SymbolBuf> = Box::new(std::mem::zeroed());
    sb.info.SizeOfStruct = size_of::<SYMBOL_INFO>() as u32;
    sb.info.MaxNameLen = 512;
    let mut disp: u64 = 0;
    if (dbg.from_addr)(hp, lookup, &mut disp, &mut sb.info) == 0 {
        return None;
    }
    let disp = disp + (pc - lookup);
    if disp > MAX_TRUSTED_EXPORT_DISPLACEMENT {
        return None;
    }
    let len = (sb.info.NameLen as usize).min(511);
    let base = (&*sb as *const SymbolBuf as *const u8).add(84);
    let bytes = std::slice::from_raw_parts(base, len);
    let name = String::from_utf8_lossy(bytes).into_owned();
    // `OrdinalNN` is an unnamed export, i.e. no real clue about the function.
    if name.is_empty() || name.starts_with("Ordinal") {
        None
    } else {
        Some(format!("{}+0x{:x}", name, disp))
    }
}

/// `true` if the frame is the thread's message-loop wait (GetMessage / MsgWaitForMultipleObjects).
pub fn is_message_wait_frame(f: &Frame) -> bool {
    f.module.eq_ignore_ascii_case("win32u.dll")
        && f.symbol.as_deref().is_some_and(|s| {
            [
                "NtUserMsgWaitForMultipleObjectsEx",
                "NtUserGetMessage",
                "NtUserWaitMessage",
                "NtUserRealWaitMessageEx",
                "NtUserPeekMessage",
            ]
            .iter()
            .any(|p| s.starts_with(p))
        })
}

/// `true` if the frame is a win32k system call stub (`win32u!NtUser*` / `NtGdi*`).
pub fn is_win32k_call_frame(f: &Frame) -> bool {
    f.module.eq_ignore_ascii_case("win32u.dll")
        && f.symbol
            .as_deref()
            .is_none_or(|s| s.starts_with("NtUser") || s.starts_with("NtGdi"))
}

/// `true` if the thread is queued for a win32k `ERESOURCE` (in practice the window
/// manager's global lock, the USER critical section) rather than idling in its
/// message loop. An idle `GetMessage`/`MsgWaitForMultipleObjects` waits with
/// `WrUserRequest`/`UserRequest`; `WrResource` inside the same call means another thread
/// holds the lock, so every GUI thread that touches windows is stuck at the same moment.
pub fn is_win32k_lock_wait(sched: Option<ThreadSched>, frames: &[Frame]) -> bool {
    sched.is_some_and(|s| s.state == THREAD_STATE_WAITING && s.wait_reason == WAIT_WR_RESOURCE)
        && frames.first().is_some_and(is_win32k_call_frame)
}

// ── Full capture ────────────────────────────────────────────────────────────

/// Frames from the thread's own wait plumbing, skipped when picking "interesting" frames.
fn is_plumbing_module(m: &str) -> bool {
    matches!(
        m.to_ascii_lowercase().as_str(),
        "ntdll.dll" | "win32u.dll" | "kernelbase.dll" | "kernel32.dll"
    )
}

/// One-line answer to "what is it waiting on?" from the wait chain alone.
pub fn describe_chain(chain: &[WaitNode]) -> Option<String> {
    if chain.len() < 2 {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    for n in &chain[1..] {
        if n.kind == "Thread" {
            let who = if n.process.is_empty() {
                format!("PID {}", n.pid)
            } else {
                n.process.clone()
            };
            let mut s = if n.tid != 0 {
                format!("{} (pid {}, tid {})", who, n.pid, n.tid)
            } else if n.pid != 0 {
                format!("{} (pid {})", who, n.pid)
            } else {
                "unknown thread".to_string()
            };
            if n.status != "Blocked" {
                s.push_str(&format!(" [{}]", n.status));
            }
            parts.push(s);
        } else {
            let mut s = n.kind.clone();
            if !n.name.is_empty() {
                s.push_str(&format!(" {:?}", n.name));
            }
            if !matches!(n.status.as_str(), "Owned" | "Blocked") {
                s.push_str(&format!(" [{}]", n.status));
            }
            parts.push(s);
        }
    }
    Some(parts.join(" → "))
}

/// Short headline + longer summary for a capture.
pub fn summarize(
    chain: &[WaitNode],
    sched: Option<ThreadSched>,
    frames: &[Frame],
) -> (String, String) {
    let chain_desc = describe_chain(chain);
    let wait = sched.filter(|s| s.state == 5).map(|s| {
        let hint = wait_reason_hint(s.wait_reason)
            .map(|h| format!(": {}", h))
            .unwrap_or_default();
        format!("{}{}", wait_reason_name(s.wait_reason), hint)
    });
    let running = sched
        .filter(|s| s.state != 5)
        .map(|s| thread_state_name(s.state));

    let top = frames.first().map(|f| f.render());
    let first_caller = frames
        .iter()
        .find(|f| !f.module.is_empty() && !is_plumbing_module(&f.module))
        .map(|f| f.render());
    let mut non_os: Vec<String> = Vec::new();
    for f in frames
        .iter()
        .filter(|f| !f.os_module && !f.module.is_empty())
    {
        if !non_os.contains(&f.module) {
            non_os.push(f.module.clone());
        }
    }

    let message_wait = frames.first().is_some_and(is_message_wait_frame);
    let win32k_lock = is_win32k_lock_wait(sched, frames);
    let headline = if let Some(ref c) = chain_desc {
        format!("waiting on {}", c)
    } else if win32k_lock {
        let call = frames
            .first()
            .and_then(|f| f.symbol.as_deref())
            .map(|s| s.split('+').next().unwrap_or(s).to_string())
            .unwrap_or_else(|| "a win32k call".to_string());
        match &first_caller {
            Some(fc) => format!(
                "queued for the window-manager (win32k) lock in {} (via {})",
                call, fc
            ),
            None => format!("queued for the window-manager (win32k) lock in {}", call),
        }
    } else if message_wait && running.is_none() {
        match &first_caller {
            Some(fc) => format!("in its message-loop wait (via {})", fc),
            None => "in its message-loop wait".to_string(),
        }
    } else if let Some(r) = running {
        format!("thread {} (busy, not waiting)", r)
    } else if let Some(ref w) = wait {
        match &first_caller {
            Some(fc) => format!("{} in {}", w.split(": ").next().unwrap_or(w), fc),
            None => w.clone(),
        }
    } else {
        top.clone().unwrap_or_else(|| "no data".to_string())
    };
    let headline = if non_os.is_empty() {
        headline
    } else {
        format!(
            "{}; non-Windows code on stack: {}",
            headline,
            non_os.join(", ")
        )
    };

    let mut parts: Vec<String> = Vec::new();
    if let Some(c) = chain_desc {
        parts.push(format!("wait chain: {}", c));
    }
    if win32k_lock {
        parts.push(
            "kernel wait: WrResource inside a win32k call, queued for the window manager's \
             global lock, which another thread is holding (every app that touches windows \
             stalls with it)"
                .to_string(),
        );
    } else if let Some(w) = wait {
        parts.push(format!("kernel wait: {}", w));
    } else if let Some(r) = running {
        parts.push(format!("thread state: {}", r));
    }
    if !frames.is_empty() {
        let shown: Vec<String> = frames.iter().take(6).map(|f| f.render()).collect();
        parts.push(format!("stack: {}", shown.join(" ← ")));
    }
    if !non_os.is_empty() {
        parts.push(format!(
            "non-Windows modules on stack: {}",
            non_os.join(", ")
        ));
    }
    (headline, parts.join(" | "))
}

fn stack_json(st: &StackResult) -> Value {
    let mut non_os_paths: Vec<String> = Vec::new();
    for f in st
        .frames
        .iter()
        .filter(|f| !f.os_module && !f.module_path.is_empty())
    {
        if !non_os_paths.contains(&f.module_path) {
            non_os_paths.push(f.module_path.clone());
        }
    }
    json!({
        "frames": st.frames.iter().map(|f| f.to_json()).collect::<Vec<_>>(),
        "stable": st.stable,
        "wow64": st.wow64,
        "error": st.error,
        "non_os_module_paths": non_os_paths,
    })
}

/// Capture everything knowable about why `tid` (in `pid`) is not responding.
pub fn capture_thread(pid: u32, tid: u32) -> Value {
    let t0 = Instant::now();
    let captured_at = unix_now();
    let before = thread_sched_snapshot(&[(pid, tid)]).get(&tid).copied();

    let (chain, cycle, chain_err) = match wait_chain(tid) {
        Ok((c, cyc)) => (c, cyc, None),
        Err(e) => (Vec::new(), false, Some(e)),
    };
    let stack = walk_stack(pid, tid);

    // If the chain ends in a thread of another process, snapshot that one too.
    let owner = chain
        .iter()
        .skip(1)
        .rev()
        .find(|n| n.kind == "Thread" && n.tid != 0 && n.pid != 0 && n.pid != pid)
        .cloned();
    let owner_json = owner.as_ref().map(|o| {
        let o_sched = thread_sched_snapshot(&[(o.pid, o.tid)])
            .get(&o.tid)
            .copied();
        let o_stack = walk_stack(o.pid, o.tid);
        let (o_head, _) = summarize(&[], o_sched, &o_stack.frames);
        json!({
            "pid": o.pid,
            "tid": o.tid,
            "process": o.process,
            "thread": sched_json(o_sched, None),
            "stack": stack_json(&o_stack),
            "headline": o_head,
        })
    });

    let after = thread_sched_snapshot(&[(pid, tid)]).get(&tid).copied();
    let (headline, mut summary) = summarize(&chain, before.or(after), &stack.frames);

    // Stuck on win32k's global lock: the culprit is some other thread, so look at the
    // whole system while the stall is still on.
    let win32k_lock = is_win32k_lock_wait(before.or(after), &stack.frames);
    let census = if win32k_lock {
        lock_census(winapi::current_pid())
    } else {
        Value::Null
    };
    if let Some(d) = census_digest(&census, pid) {
        summary = format!("{} | {}", summary, d);
    }

    json!({
        "captured_at": (captured_at * 1000.0).round() / 1000.0,
        "capture_ms": (t0.elapsed().as_secs_f64() * 10_000.0).round() / 10.0,
        "pid": pid,
        "tid": tid,
        "process": process_label(pid),
        "thread": sched_json(before, after),
        "wait_chain": chain.iter().map(|n| n.to_json()).collect::<Vec<_>>(),
        "wait_chain_cycle": cycle,
        "wait_chain_error": chain_err,
        "stack": stack_json(&stack),
        "owner": owner_json,
        "win32k_lock": win32k_lock,
        "lock_census": census,
        "headline": headline,
        "summary": summary,
    })
}

// ── What a capture proves ───────────────────────────────────────────────────

/// System calls (without `Nt`/`Zw`) that wait for a file system or a device.
const FILE_CALLS: [&str; 14] = [
    "ReadFile",
    "WriteFile",
    "CreateFile",
    "OpenFile",
    "DeleteFile",
    "QueryDirectoryFile",
    "QueryDirectoryFileEx",
    "QueryAttributesFile",
    "QueryFullAttributesFile",
    "QueryInformationFile",
    "SetInformationFile",
    "QueryVolumeInformationFile",
    "FlushBuffersFile",
    "FlushBuffersFileEx",
];
const DEVICE_CALLS: [&str; 2] = ["DeviceIoControlFile", "FsControlFile"];

/// Name for the graphics component a module belongs to, if it is one.
fn graphics_component(module: &str) -> Option<&'static str> {
    const PREFIXES: [(&str, &[&str]); 4] = [
        (
            "the NVIDIA graphics driver",
            &[
                "nvwgf2um",
                "nvoglv",
                "nvldumd",
                "nvd3dum",
                "nvdxgdmal",
                "nvopencl",
                "nvcuda",
                "nvapi",
                "nvgpucomp",
                "nvrtum",
                "nvcuvid",
                "nvencodeapi",
            ],
        ),
        (
            "the Intel graphics driver",
            &[
                "igd", "igc64", "igc32", "igx", "igvk", "ig12", "ig11", "ig9", "ig7",
            ],
        ),
        (
            "the AMD graphics driver",
            &[
                "amdxx", "amdxc", "atidx", "atiumd", "aticfx", "amdvlk", "atio6axx", "amdocl",
            ],
        ),
        (
            "Direct3D",
            &["d3d9", "d3d10", "d3d11", "d3d12", "dxgi", "dxcore", "dcomp"],
        ),
    ];
    let m = module.to_ascii_lowercase();
    PREFIXES
        .iter()
        .find(|(_, prefixes)| prefixes.iter().any(|p| m.starts_with(p)))
        .map(|(name, _)| *name)
}

/// The cause a capture of a frozen thread of process `pid` shows directly, as an identifier and
/// the end of the sentence "its UI thread was ...". `None` if the thread was running, idle, or
/// waiting for something that does not say much, such as an unnamed lock.
pub fn evidence(cap: &Value, pid: u32) -> Option<(&'static str, String)> {
    if cap["win32k_lock"].as_bool() == Some(true) {
        let who = census_digest(&cap["lock_census"], pid)
            .map(|d| format!(" ({})", d))
            .unwrap_or_default();
        return Some(("win32k_lock", who));
    }
    let thread = &cap["thread"];
    if thread["state"].as_str() != Some("Waiting") {
        return None;
    }
    let wait_reason = thread["wait_reason"].as_str().unwrap_or("");
    let woke_up = thread["context_switches_during_capture"]
        .as_u64()
        .is_some_and(|n| n >= 3);

    let frames: Vec<Frame> = cap["stack"]["frames"]
        .as_array()
        .map(|f| f.iter().map(Frame::from_json).collect())
        .unwrap_or_default();
    let call = frames
        .first()
        .filter(|f| f.module.eq_ignore_ascii_case("ntdll.dll"))
        .and_then(|f| f.symbol.as_deref())
        .map(|s| s.split('+').next().unwrap_or(s))
        .and_then(|s| s.strip_prefix("Nt").or_else(|| s.strip_prefix("Zw")));

    // Disk work done piece by piece wakes the thread up all the time and still holds it up.
    if let Some(call) = call.filter(|c| FILE_CALLS.contains(c)) {
        let doing = if woke_up {
            "busy with one file operation after another"
        } else {
            "waiting for a file operation"
        };
        // Security software hooks these calls, so name a foreign DLL between app and system.
        let via = frames
            .iter()
            .find(|f| !is_plumbing_module(&f.module))
            .filter(|f| !f.os_module && f.module.to_ascii_lowercase().ends_with(".dll"))
            .map(|f| format!(" via {}", f.module))
            .unwrap_or_default();
        return Some(("sync_file_io", format!("{} (Nt{}{})", doing, call, via)));
    }
    if matches!(wait_reason, "PageIn" | "WrPageIn" | "WrPhysicalFault") {
        return Some((
            "page_in",
            "waiting for memory to be read back from disk (page fault)".to_string(),
        ));
    }
    if woke_up {
        return None;
    }

    let chain: Vec<WaitNode> = cap["wait_chain"]
        .as_array()
        .map(|c| c.iter().map(WaitNode::from_json).collect())
        .unwrap_or_default();
    if let Some(owner) = chain
        .iter()
        .skip(1)
        .rev()
        .find(|n| n.kind == "Thread" && n.pid != 0)
    {
        return Some(if owner.pid == pid {
            (
                "waiting_on_own_thread",
                "waiting for another thread of the same program".to_string(),
            )
        } else {
            (
                "waiting_on_process",
                format!("waiting for {} (PID {})", owner.process, owner.pid),
            )
        });
    }
    if matches!(wait_reason, "Suspended" | "WrSuspended") {
        return Some(("thread_suspended", "suspended".to_string()));
    }
    if frames.first().is_some_and(is_message_wait_frame) {
        return None;
    }
    if call.is_some_and(|c| DEVICE_CALLS.contains(&c)) {
        return Some((
            "device_call",
            "waiting for a device or driver to answer a request".to_string(),
        ));
    }

    // The code that made the system call: a graphics driver on top of the stack means the GPU
    // or its kernel driver kept the thread waiting.
    let graphics: Vec<(&str, &'static str)> = frames
        .iter()
        .skip_while(|f| is_plumbing_module(&f.module))
        .map_while(|f| graphics_component(&f.module).map(|c| (f.module.as_str(), c)))
        .collect();
    let vendor = graphics.iter().find(|(_, c)| *c != "Direct3D");
    if let Some((module, component)) = vendor.or(graphics.first()) {
        return Some((
            "graphics_driver_wait",
            format!("waiting in {} ({})", component, module),
        ));
    }
    if matches!(wait_reason, "DelayExecution" | "WrDelayExecution") {
        return Some((
            "thread_sleeping",
            "paused by its own code (Sleep)".to_string(),
        ));
    }
    None
}

/// Human-readable multi-line rendering of a capture (for `resmon report -v` / `resmon capture`).
pub fn render_lines(cap: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let s = |v: &Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    out.push(format!(
        "{} pid {} tid {}: {}",
        s(cap, "process"),
        cap.get("pid").and_then(|v| v.as_u64()).unwrap_or(0),
        cap.get("tid").and_then(|v| v.as_u64()).unwrap_or(0),
        s(cap, "headline")
    ));
    let took = cap
        .get("capture_ms")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    match cap.get("blocked_ms_at_capture").and_then(|v| v.as_f64()) {
        Some(blocked) => out.push(format!(
            "  captured {:.0} ms into the stall (capture took {:.0} ms)",
            blocked, took
        )),
        None => out.push(format!("  capture took {:.0} ms", took)),
    }
    if let Some(th) = cap.get("thread").filter(|v| !v.is_null()) {
        let mut line = format!("  thread: {}", s(th, "state"));
        let wr = s(th, "wait_reason");
        if !wr.is_empty() {
            line.push_str(&format!(" / {}", wr));
        }
        let hint = s(th, "wait_hint");
        if !hint.is_empty() {
            line.push_str(&format!(" ({})", hint));
        }
        if let Some(cs) = th
            .get("context_switches_during_capture")
            .and_then(|v| v.as_u64())
        {
            if cs >= 3 {
                line.push_str(&format!(
                    "; woke {} times during the capture, so it was NOT stuck at that moment",
                    cs
                ));
            } else {
                line.push_str(&format!(
                    "; woke {} times during the capture (stayed blocked)",
                    cs
                ));
            }
        }
        out.push(line);
    }
    if let Some(chain) = cap.get("wait_chain").and_then(|v| v.as_array()) {
        if !chain.is_empty() {
            let nodes: Vec<WaitNode> = chain.iter().map(WaitNode::from_json).collect();
            match describe_chain(&nodes) {
                Some(d) => out.push(format!("  wait chain: {}", d)),
                None => out.push("  wait chain: not waiting on anything WCT can trace".to_string()),
            }
        }
    }
    let err = s(cap, "wait_chain_error");
    if !err.is_empty() {
        out.push(format!("  wait chain error: {}", err));
    }
    if let Some(st) = cap.get("stack") {
        push_stack_lines(&mut out, st, "  ");
    }
    if let Some(o) = cap.get("owner").filter(|v| !v.is_null()) {
        out.push(format!(
            "  owner: {} pid {} tid {}: {}",
            s(o, "process"),
            o.get("pid").and_then(|v| v.as_u64()).unwrap_or(0),
            o.get("tid").and_then(|v| v.as_u64()).unwrap_or(0),
            s(o, "headline")
        ));
        if let Some(st) = o.get("stack") {
            push_stack_lines(&mut out, st, "    ");
        }
    }
    if let Some(c) = cap.get("lock_census").filter(|v| v.is_object()) {
        let list = |key: &str, f: &dyn Fn(&Value) -> String| -> String {
            c[key]
                .as_array()
                .map(|a| a.iter().map(f).collect::<Vec<_>>().join(", "))
                .unwrap_or_default()
        };
        out.push(format!(
            "  system-wide over {:.0} ms: {} threads waiting on a kernel resource lock",
            c["interval_ms"].as_f64().unwrap_or(0.0),
            c["lock_waiter_threads"].as_u64().unwrap_or(0)
        ));
        let waiters = list("lock_waiters", &|p| {
            format!(
                "{} ({})",
                p["process"].as_str().unwrap_or("?"),
                p["threads"].as_u64().unwrap_or(0)
            )
        });
        if !waiters.is_empty() {
            out.push(format!("    stuck on it: {}", waiters));
        }
        let busy = list("kernel_busy", &|t| {
            format!(
                "{} tid {} {:.0} ms {}",
                t["process"].as_str().unwrap_or("?"),
                t["tid"].as_u64().unwrap_or(0),
                t["kernel_ms"].as_f64().unwrap_or(0.0),
                t["state"].as_str().unwrap_or("")
            )
        });
        out.push(format!(
            "    busy in kernel mode (possible lock holder): {}",
            if busy.is_empty() { "none" } else { &busy }
        ));
        let other = list("other_lock_waits", &|p| {
            format!(
                "{} ({} {})",
                p["process"].as_str().unwrap_or("?"),
                p["threads"].as_u64().unwrap_or(0),
                p["reasons"].as_str().unwrap_or("")
            )
        });
        if !other.is_empty() {
            out.push(format!("    parked on other kernel locks: {}", other));
        }
    }
    out
}

fn push_stack_lines(out: &mut Vec<String>, st: &Value, indent: &str) {
    if let Some(e) = st.get("error").and_then(|v| v.as_str()) {
        out.push(format!("{}stack: unavailable ({})", indent, e));
    }
    if let Some(frames) = st.get("frames").and_then(|v| v.as_array()) {
        if frames.is_empty() {
            return;
        }
        let stable = st.get("stable").and_then(|v| v.as_bool()).unwrap_or(true);
        out.push(format!(
            "{}stack{}:",
            indent,
            if stable {
                ""
            } else {
                " (thread moved during capture; may be inexact)"
            }
        ));
        for (i, f) in frames.iter().enumerate() {
            let fr = Frame::from_json(f);
            let mark = if fr.os_module {
                ""
            } else {
                "   <-- not part of Windows"
            };
            out.push(format!("{}  {:>2} {}{}", indent, i, fr.render(), mark));
        }
        if let Some(paths) = st.get("non_os_module_paths").and_then(|v| v.as_array()) {
            for p in paths.iter().filter_map(|p| p.as_str()) {
                out.push(format!("{}  non-Windows module: {}", indent, p));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(attrs: *const c_void, initial_owner: BOOL, name: *const u16) -> HANDLE;
        fn ReleaseMutex(h: HANDLE) -> BOOL;
        fn WaitForSingleObject(h: HANDLE, ms: DWORD) -> DWORD;
        fn GetCurrentThreadId() -> DWORD;
        fn GetCurrentProcessId() -> DWORD;
    }

    struct SendHandle(HANDLE);
    unsafe impl Send for SendHandle {}

    #[test]
    fn name_tables_cover_known_values() {
        assert_eq!(wct_object_type_name(4), "ALPC");
        assert_eq!(wct_status_name(3), "Blocked");
        assert_eq!(wait_reason_name(17), "WrLpcReply");
        assert_eq!(wait_reason_name(37), "WrAlertByThreadId");
        assert_eq!(wait_reason_name(999), "?");
        assert_eq!(thread_state_name(5), "Waiting");
    }

    #[test]
    fn os_module_detection() {
        let w = "c:\\windows";
        assert!(is_os_module_path("C:\\Windows\\System32\\ntdll.dll", w));
        assert!(is_os_module_path("\\\\?\\C:\\WINDOWS\\explorer.exe", w));
        assert!(!is_os_module_path("C:\\Program Files\\Foo\\ext64.dll", w));
        assert!(!is_os_module_path("C:\\WindowsApps\\x.dll", w));
    }

    #[test]
    fn summary_prefers_wait_chain_and_flags_third_party_modules() {
        let chain = vec![
            WaitNode {
                kind: "Thread".into(),
                status: "Blocked".into(),
                pid: 10,
                tid: 11,
                wait_ms: 1500,
                name: String::new(),
                process: "explorer.exe".into(),
            },
            WaitNode {
                kind: "ALPC".into(),
                status: "Owned".into(),
                pid: 0,
                tid: 0,
                wait_ms: 0,
                name: String::new(),
                process: String::new(),
            },
            WaitNode {
                kind: "Thread".into(),
                status: "Blocked".into(),
                pid: 20,
                tid: 21,
                wait_ms: 1400,
                name: String::new(),
                process: "svchost.exe [camsvc]".into(),
            },
        ];
        let frames = vec![
            Frame {
                addr: 1,
                module: "ntdll.dll".into(),
                rva: 0x10,
                symbol: Some("NtAlpcSendWaitReceivePort+0x14".into()),
                os_module: true,
                module_path: String::new(),
            },
            Frame {
                addr: 2,
                module: "shellext64.dll".into(),
                rva: 0x2000,
                symbol: None,
                os_module: false,
                module_path: "C:\\Program Files\\X\\shellext64.dll".into(),
            },
        ];
        let sched = ThreadSched {
            state: 5,
            wait_reason: 17,
            context_switches: 3,
            cpu_100ns: 0,
            priority: 10,
        };
        let (head, summary) = summarize(&chain, Some(sched), &frames);
        assert_eq!(
            head,
            "waiting on ALPC → svchost.exe [camsvc] (pid 20, tid 21); non-Windows code on stack: shellext64.dll"
        );
        assert!(summary.contains("kernel wait: WrLpcReply"));
        assert!(
            summary.contains("ntdll.dll!NtAlpcSendWaitReceivePort+0x14 ← shellext64.dll+0x2000")
        );

        // JSON round trip used by `report -v`.
        let back: Vec<WaitNode> = chain
            .iter()
            .map(|n| WaitNode::from_json(&n.to_json()))
            .collect();
        assert_eq!(describe_chain(&back), describe_chain(&chain));
        let f2 = Frame::from_json(&frames[0].to_json());
        assert_eq!(f2.render(), frames[0].render());

        // A thread parked in its message loop is labelled as such, not as a lock wait.
        let msg_frames = vec![
            Frame {
                addr: 1,
                module: "win32u.dll".into(),
                rva: 0x14,
                symbol: Some("NtUserMsgWaitForMultipleObjectsEx+0x14".into()),
                os_module: true,
                module_path: String::new(),
            },
            Frame {
                addr: 2,
                module: "Explorer.EXE".into(),
                rva: 0x8c6c8,
                symbol: None,
                os_module: true,
                module_path: String::new(),
            },
        ];
        let sched_user = ThreadSched {
            wait_reason: 6,
            ..sched
        };
        let (head, _) = summarize(&chain[..1], Some(sched_user), &msg_frames);
        assert_eq!(head, "in its message-loop wait (via Explorer.EXE+0x8c6c8)");
        assert!(!is_win32k_lock_wait(Some(sched_user), &msg_frames));

        // The same frames with WrResource: queued for win32k's lock, not idle.
        let sched_lock = ThreadSched {
            wait_reason: WAIT_WR_RESOURCE,
            ..sched
        };
        assert!(is_win32k_lock_wait(Some(sched_lock), &msg_frames));
        let (head, summary) = summarize(&chain[..1], Some(sched_lock), &msg_frames);
        assert_eq!(
            head,
            "queued for the window-manager (win32k) lock in NtUserMsgWaitForMultipleObjectsEx (via Explorer.EXE+0x8c6c8)"
        );
        assert!(summary.contains("global lock"), "{}", summary);
        // WrResource outside win32k (e.g. an NTFS resource) keeps the generic wording.
        assert!(!is_win32k_lock_wait(Some(sched_lock), &frames));
    }

    #[test]
    fn census_finds_fellow_victims_and_kernel_busy_threads() {
        let th = |pid, state, wait_reason, kernel_100ns| SysThread {
            pid,
            state,
            wait_reason,
            kernel_100ns,
        };
        let mut a = SysSnapshot::default();
        let mut b = SysSnapshot::default();
        for s in [&mut a, &mut b] {
            s.names.insert(100, "explorer.exe".into());
            s.names.insert(200, "brave.exe".into());
            s.names.insert(300, "csrss.exe".into());
            s.names.insert(400, "resmonw.exe".into());
            s.names.insert(500, "foo.exe".into());
        }
        // explorer + 2 brave threads stuck on WrResource in both snapshots.
        for (tid, pid) in [(1, 100), (2, 200), (3, 200)] {
            a.threads.insert(tid, th(pid, 5, 27, 0));
            b.threads.insert(tid, th(pid, 5, 27, 0));
        }
        // A brave thread that only got there in the second snapshot is not counted.
        a.threads.insert(4, th(200, 5, 13, 0));
        b.threads.insert(4, th(200, 5, 27, 0));
        // csrss burned 140 of 150 ms in kernel mode; a lazy thread burned 10 ms.
        a.threads.insert(5, th(300, 2, 0, 1_000_000));
        b.threads.insert(5, th(300, 2, 0, 2_400_000));
        a.threads.insert(6, th(300, 5, 6, 0));
        b.threads.insert(6, th(300, 5, 6, 100_000));
        // Our own busy thread is excluded.
        a.threads.insert(7, th(400, 2, 0, 0));
        b.threads.insert(7, th(400, 2, 0, 1_500_000));
        // A thread parked on a push lock throughout.
        a.threads.insert(8, th(500, 5, 28, 0));
        b.threads.insert(8, th(500, 5, 28, 0));

        let c = census_from(&a, &b, 400, 150.0);
        assert_eq!(c["lock_waiter_threads"], 3, "{}", c);
        assert_eq!(c["lock_waiters"][0]["process"], "brave.exe", "{}", c);
        assert_eq!(c["lock_waiters"][0]["threads"], 2, "{}", c);
        let busy = c["kernel_busy"].as_array().unwrap();
        assert_eq!(busy.len(), 1, "{}", c);
        assert_eq!(busy[0]["process"], "csrss.exe");
        assert_eq!(busy[0]["kernel_ms"], 140.0);
        assert_eq!(c["other_lock_waits"][0]["process"], "foo.exe", "{}", c);
        assert_eq!(c["other_lock_waits"][0]["reasons"], "WrPushLock", "{}", c);

        let digest = census_digest(&c, 100).unwrap();
        assert_eq!(
            digest,
            "also stuck on it: brave.exe ×2; busy in kernel: csrss.exe tid 5 (140 ms)"
        );
        let lines = render_lines(&json!({ "lock_census": c }));
        assert!(
            lines
                .iter()
                .any(|l| l.contains("possible lock holder): csrss.exe tid 5 140 ms Running")),
            "{:?}",
            lines
        );
    }

    #[test]
    fn live_system_snapshot_has_names_and_threads() {
        let snap = system_snapshot().expect("snapshot");
        let me = unsafe { GetCurrentProcessId() };
        let mine = snap.names.get(&me).cloned().unwrap_or_default();
        assert!(
            mine.to_ascii_lowercase().ends_with(".exe"),
            "own name {:?}",
            mine
        );
        let my_tid = unsafe { GetCurrentThreadId() };
        assert_eq!(snap.threads.get(&my_tid).map(|t| t.pid), Some(me));
        assert!(snap.threads.len() > 100);
        // And an empty census against itself is well-formed.
        let c = census_from(&snap, &snap, me, 150.0);
        assert!(c["lock_waiters"].is_array());
    }

    /// End-to-end against a real blocked thread: B waits on a kernel mutex owned by A.
    #[test]
    fn captures_mutex_wait_chain_and_stack_of_blocked_thread() {
        let mutex = unsafe { CreateMutexW(null(), 0, null()) };
        assert!(!mutex.is_null());

        let (a_tid_tx, a_tid_rx) = mpsc::channel::<u32>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let m_a = SendHandle(mutex);
        let a = std::thread::spawn(move || {
            let m = m_a;
            unsafe { WaitForSingleObject(m.0, 0xFFFF_FFFF) };
            a_tid_tx.send(unsafe { GetCurrentThreadId() }).unwrap();
            release_rx.recv().unwrap();
            unsafe { ReleaseMutex(m.0) };
        });
        let a_tid = a_tid_rx.recv().unwrap();

        let (b_tid_tx, b_tid_rx) = mpsc::channel::<u32>();
        let m_b = SendHandle(mutex);
        let b = std::thread::spawn(move || {
            let m = m_b;
            b_tid_tx.send(unsafe { GetCurrentThreadId() }).unwrap();
            unsafe { WaitForSingleObject(m.0, 0xFFFF_FFFF) };
            unsafe { ReleaseMutex(m.0) };
        });
        let b_tid = b_tid_rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));

        let pid = unsafe { GetCurrentProcessId() };
        let cap = capture_thread(pid, b_tid);

        release_tx.send(()).unwrap();
        a.join().unwrap();
        b.join().unwrap();
        unsafe { CloseHandle(mutex) };

        let chain: Vec<WaitNode> = cap["wait_chain"]
            .as_array()
            .expect("wait_chain array")
            .iter()
            .map(WaitNode::from_json)
            .collect();
        assert!(chain.len() >= 3, "chain too short: {}", cap);
        assert_eq!(chain[0].kind, "Thread");
        assert_eq!(chain[0].tid, b_tid);
        assert_eq!(chain[1].kind, "Mutex", "{}", cap);
        assert_eq!(chain[2].tid, a_tid, "{}", cap);

        assert_eq!(cap["thread"]["state"], "Waiting", "{}", cap);
        assert_eq!(cap["thread"]["wait_reason"], "UserRequest", "{}", cap);

        let frames: Vec<String> = cap["stack"]["frames"]
            .as_array()
            .expect("frames")
            .iter()
            .map(|f| f["frame"].as_str().unwrap_or("").to_string())
            .collect();
        assert!(
            frames
                .iter()
                .any(|f| f.starts_with("ntdll.dll!NtWaitForSingleObject")),
            "no NtWaitForSingleObject frame: {:?}",
            frames
        );
        assert!(
            frames.iter().any(|f| f
                .to_ascii_lowercase()
                .starts_with("kernelbase.dll!waitforsingleobject")),
            "no WaitForSingleObject frame: {:?}",
            frames
        );
        assert_eq!(cap["stack"]["stable"], true, "{}", cap);
        let head = cap["headline"].as_str().unwrap_or("");
        assert!(head.starts_with("waiting on Mutex"), "{}", head);
        let lines = render_lines(&cap);
        assert!(
            lines.iter().any(|l| l.contains("wait chain: Mutex")),
            "{:?}",
            lines
        );
    }
}
