//! NVIDIA GPU readings (`GpuSampler`): load, temperature, power and the programs using it.
//!
//! A laptop switches this GPU off while nothing needs it. Windows knows its power state without
//! waking it, so that is read first, and the driver is only asked while the GPU is on.
//!
//! Driver calls can block for many seconds while a hung GPU is being reset. They are made on a
//! thread of their own, so that the rest of the monitor keeps recording meanwhile.

#![allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]

use crate::sampler::mono_now;
use crate::winapi;
use std::collections::{HashMap, HashSet};
use std::ptr::null_mut;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

// ── Power state, as Windows knows it ─────────────────────────────────────

const CR_SUCCESS: u32 = 0;
const CR_BUFFER_SMALL: u32 = 0x1A;
const CM_GETIDLIST_FILTER_PRESENT: u32 = 0x100;
const CM_GETIDLIST_FILTER_CLASS: u32 = 0x200;
/// Device setup class of display adapters.
const DISPLAY_CLASS: &str = "{4d36e968-e325-11ce-bfc1-08002be10318}";
const POWER_DEVICE_D0: u32 = 1;
const POWER_DEVICE_D3: u32 = 4;

#[repr(C)]
struct GUID {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct DEVPROPKEY {
    fmtid: GUID,
    pid: u32,
}

/// `DEVPKEY_Device_PowerData`: a `CM_POWER_DATA` with the most recent power state.
const DEVICE_POWER_DATA: DEVPROPKEY = DEVPROPKEY {
    fmtid: GUID {
        data1: 0xa45c_254e,
        data2: 0xdf1c,
        data3: 0x4efd,
        data4: [0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0],
    },
    pid: 32,
};

#[link(name = "cfgmgr32")]
extern "system" {
    fn CM_Get_Device_ID_List_SizeW(pulLen: *mut u32, pszFilter: *const u16, ulFlags: u32) -> u32;
    fn CM_Get_Device_ID_ListW(
        pszFilter: *const u16,
        Buffer: *mut u16,
        BufferLen: u32,
        ulFlags: u32,
    ) -> u32;
    fn CM_Locate_DevNodeW(pdnDevInst: *mut u32, pDeviceID: *const u16, ulFlags: u32) -> u32;
    fn CM_Get_DevNode_PropertyW(
        dnDevInst: u32,
        PropertyKey: *const DEVPROPKEY,
        PropertyType: *mut u32,
        PropertyBuffer: *mut u32,
        PropertyBufferSize: *mut u32,
        ulFlags: u32,
    ) -> u32;
}

/// Watches whether any NVIDIA display adapter is switched on.
#[derive(Default)]
pub struct PowerWatch {
    /// Device instance IDs, zero-terminated.
    devices: Vec<Vec<u16>>,
    listed_at: Option<Instant>,
}

impl PowerWatch {
    /// How often to look for added and removed adapters.
    const LIST_AGAIN: Duration = Duration::from_secs(60);

    /// `None` if Windows lists no NVIDIA adapter or does not tell its state.
    pub fn is_on(&mut self) -> Option<bool> {
        if self
            .listed_at
            .is_none_or(|t| t.elapsed() >= Self::LIST_AGAIN)
        {
            self.devices = nvidia_adapters();
            self.listed_at = Some(Instant::now());
        }
        let states: Vec<Option<u32>> = self.devices.iter().map(|id| power_state(id)).collect();
        if states.iter().any(Option::is_none) {
            self.listed_at = None;
        }
        any_on(&states)
    }
}

/// The GPU counts as off only if every adapter is known to be off.
pub fn any_on(states: &[Option<u32>]) -> Option<bool> {
    if states.contains(&Some(POWER_DEVICE_D0)) {
        return Some(true);
    }
    if states.is_empty() || states.iter().any(|s| s.is_none_or(|d| d == 0)) {
        return None;
    }
    Some(states.iter().any(|s| *s != Some(POWER_DEVICE_D3)))
}

fn nvidia_adapters() -> Vec<Vec<u16>> {
    let filter: Vec<u16> = DISPLAY_CLASS.encode_utf16().chain([0]).collect();
    let flags = CM_GETIDLIST_FILTER_CLASS | CM_GETIDLIST_FILTER_PRESENT;
    // The list can grow between the two calls.
    for _ in 0..3 {
        let mut len = 0u32;
        let mut buf;
        let status = unsafe {
            if CM_Get_Device_ID_List_SizeW(&mut len, filter.as_ptr(), flags) != CR_SUCCESS {
                return Vec::new();
            }
            buf = vec![0u16; len as usize + 2];
            CM_Get_Device_ID_ListW(filter.as_ptr(), buf.as_mut_ptr(), buf.len() as u32, flags)
        };
        if status == CR_BUFFER_SMALL {
            continue;
        }
        if status != CR_SUCCESS {
            return Vec::new();
        }
        return buf
            .split(|&c| c == 0)
            .filter(|id| {
                String::from_utf16_lossy(id)
                    .to_ascii_uppercase()
                    .contains("VEN_10DE")
            })
            .map(|id| id.iter().copied().chain([0]).collect())
            .collect();
    }
    Vec::new()
}

/// `DEVICE_POWER_STATE` of a device: 1 is D0 (on), 4 is D3 (off).
fn power_state(device_id: &[u16]) -> Option<u32> {
    // `CM_POWER_DATA`: its size, the most recent state, then what the device supports.
    let mut data = [0u32; 32];
    let mut size = size_of_val(&data) as u32;
    let mut kind = 0u32;
    let mut node = 0u32;
    let status = unsafe {
        if CM_Locate_DevNodeW(&mut node, device_id.as_ptr(), 0) != CR_SUCCESS {
            return None;
        }
        CM_Get_DevNode_PropertyW(
            node,
            &DEVICE_POWER_DATA,
            &mut kind,
            data.as_mut_ptr(),
            &mut size,
            0,
        )
    };
    (status == CR_SUCCESS && size >= 8).then_some(data[1])
}

// ── NVIDIA Management Library, loaded at run time ────────────────────────

#[repr(C)]
struct NvmlUtilization {
    gpu: u32,
    memory: u32,
}

#[repr(C)]
struct NvmlMemory {
    total: u64,
    free: u64,
    used: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct NvmlProcessInfo {
    pid: u32,
    usedGpuMemory: u64,
    gpuInstanceId: u32,
    computeInstanceId: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct NvmlProcessUtilization {
    pid: u32,
    timeStamp: u64,
    smUtil: u32,
    memUtil: u32,
    encUtil: u32,
    decUtil: u32,
}

type NvmlDevice = *mut core::ffi::c_void;
type GetProcesses = unsafe extern "C" fn(NvmlDevice, *mut u32, *mut NvmlProcessInfo) -> i32;
type GetProcessUtilization =
    unsafe extern "C" fn(NvmlDevice, *mut NvmlProcessUtilization, *mut u32, u64) -> i32;

const NVML_SUCCESS: i32 = 0;
const NVML_ERROR_NOT_FOUND: i32 = 6;

/// NVIDIA Management Library (`nvml.dll`). There is no link dependency: computers without
/// it report no GPU.
pub struct NvmlClient {
    _lib: libloading::Library,
    device: NvmlDevice,
    max_power_w: f64,
    fn_shutdown: unsafe extern "C" fn() -> i32,
    fn_get_util: unsafe extern "C" fn(NvmlDevice, *mut NvmlUtilization) -> i32,
    fn_get_power: unsafe extern "C" fn(NvmlDevice, *mut u32) -> i32,
    fn_get_temp: unsafe extern "C" fn(NvmlDevice, u32, *mut u32) -> i32,
    fn_get_mem: unsafe extern "C" fn(NvmlDevice, *mut NvmlMemory) -> i32,
    fn_get_clock: unsafe extern "C" fn(NvmlDevice, u32, *mut u32) -> i32,
    fn_get_throttle: Option<unsafe extern "C" fn(NvmlDevice, *mut u64) -> i32>,
    fn_get_procs: Vec<GetProcesses>,
    fn_get_proc_util: Option<GetProcessUtilization>,
}

#[derive(Debug, Clone, Copy)]
pub struct NvmlTelemetry {
    pub gpu_awake: f64,
    pub gpu_util_pct: f64,
    pub gpu_power_w: f64,
    pub gpu_temp_c: f64,
    pub gpu_vram_pct: f64,
    pub gpu_clock_mhz: f64,
    pub gpu_throttle: u64,
}

impl NvmlTelemetry {
    /// No NVIDIA GPU, or no reading from it.
    pub fn absent() -> Self {
        Self {
            gpu_awake: f64::NAN,
            gpu_util_pct: f64::NAN,
            gpu_power_w: f64::NAN,
            gpu_temp_c: f64::NAN,
            gpu_vram_pct: f64::NAN,
            gpu_clock_mhz: f64::NAN,
            gpu_throttle: 0,
        }
    }

    pub fn asleep() -> Self {
        Self {
            gpu_awake: 0.0,
            gpu_util_pct: 0.0,
            gpu_power_w: 0.0,
            gpu_temp_c: f64::NAN,
            gpu_vram_pct: 0.0,
            gpu_clock_mhz: 0.0,
            gpu_throttle: 0,
        }
    }

    /// The GPU is on, but its driver does not answer.
    pub fn no_answer() -> Self {
        Self {
            gpu_awake: 1.0,
            ..Self::absent()
        }
    }
}

/// A program using the GPU, and its recent share of the load if the driver tells it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GpuClient {
    pub pid: u32,
    pub load_pct: Option<f64>,
}

impl NvmlClient {
    pub fn try_new() -> Option<Self> {
        let sys32_nvml = winapi::system32_dir()?.join("nvml.dll");
        unsafe {
            let lib = libloading::Library::new(&sys32_nvml).ok()?;

            let fn_init: unsafe extern "C" fn() -> i32 = *lib
                .get(b"nvmlInit_v2\0")
                .or_else(|_| lib.get(b"nvmlInit\0"))
                .ok()?;
            if fn_init() != NVML_SUCCESS {
                return None;
            }

            let fn_shutdown: unsafe extern "C" fn() -> i32 = *lib.get(b"nvmlShutdown\0").ok()?;
            let fn_get_handle: unsafe extern "C" fn(u32, *mut NvmlDevice) -> i32 = *lib
                .get(b"nvmlDeviceGetHandleByIndex_v2\0")
                .or_else(|_| lib.get(b"nvmlDeviceGetHandleByIndex\0"))
                .ok()?;

            let mut device: NvmlDevice = null_mut();
            if fn_get_handle(0, &mut device) != NVML_SUCCESS || device.is_null() {
                let _ = fn_shutdown();
                return None;
            }

            let max_power_w = lib
                .get::<unsafe extern "C" fn(NvmlDevice, *mut u32) -> i32>(
                    b"nvmlDeviceGetEnforcedPowerLimit\0",
                )
                .ok()
                .and_then(|f| {
                    let mut mw: u32 = 0;
                    if f(device, &mut mw) == NVML_SUCCESS && mw > 0 {
                        Some((mw as f64) / 1000.0 * 1.5)
                    } else {
                        None
                    }
                })
                .unwrap_or(375.0);

            let fn_get_util = *lib.get(b"nvmlDeviceGetUtilizationRates\0").ok()?;
            let fn_get_power = *lib.get(b"nvmlDeviceGetPowerUsage\0").ok()?;
            let fn_get_temp = *lib.get(b"nvmlDeviceGetTemperature\0").ok()?;
            let fn_get_mem = *lib.get(b"nvmlDeviceGetMemoryInfo\0").ok()?;
            let fn_get_clock = *lib.get(b"nvmlDeviceGetClockInfo\0").ok()?;
            let fn_get_throttle = lib
                .get(b"nvmlDeviceGetCurrentClocksEventReasons\0")
                .or_else(|_| lib.get(b"nvmlDeviceGetCurrentClocksThrottleReasons\0"))
                .ok()
                .map(|s| *s);

            // Only `_v2` and `_v3` fill `NvmlProcessInfo`; the unversioned exports use an older,
            // smaller struct.
            let fn_get_procs = [
                [
                    &b"nvmlDeviceGetComputeRunningProcesses_v3\0"[..],
                    &b"nvmlDeviceGetComputeRunningProcesses_v2\0"[..],
                ],
                [
                    &b"nvmlDeviceGetGraphicsRunningProcesses_v3\0"[..],
                    &b"nvmlDeviceGetGraphicsRunningProcesses_v2\0"[..],
                ],
            ]
            .iter()
            .filter_map(|names| {
                names
                    .iter()
                    .find_map(|name| lib.get::<GetProcesses>(name).ok().map(|s| *s))
            })
            .collect();
            let fn_get_proc_util = lib
                .get::<GetProcessUtilization>(b"nvmlDeviceGetProcessUtilization\0")
                .ok()
                .map(|s| *s);

            Some(Self {
                _lib: lib,
                device,
                max_power_w,
                fn_shutdown,
                fn_get_util,
                fn_get_power,
                fn_get_temp,
                fn_get_mem,
                fn_get_clock,
                fn_get_throttle,
                fn_get_procs,
                fn_get_proc_util,
            })
        }
    }

    /// PIDs of the programs that have something open on the GPU.
    pub fn client_pids(&self) -> HashSet<u32> {
        let mut pids = HashSet::new();
        for func in &self.fn_get_procs {
            let mut buf = vec![NvmlProcessInfo::default(); 256];
            let mut count = buf.len() as u32;
            let rc = unsafe { func(self.device, &mut count, buf.as_mut_ptr()) };
            if rc == NVML_SUCCESS {
                let n = (count as usize).min(buf.len());
                pids.extend(buf[..n].iter().map(|p| p.pid).filter(|&pid| pid != 0));
            }
        }
        pids
    }

    /// GPU load per program since `since` (a time stamp of the driver, updated by the call).
    /// `None` if this GPU or driver does not measure it.
    fn load_by_pid(&self, since: &mut u64) -> Option<HashMap<u32, f64>> {
        let func = self.fn_get_proc_util?;
        let mut buf = vec![NvmlProcessUtilization::default(); 256];
        let mut count = buf.len() as u32;
        match unsafe { func(self.device, buf.as_mut_ptr(), &mut count, *since) } {
            NVML_SUCCESS => {}
            // Nothing ran since the last call.
            NVML_ERROR_NOT_FOUND => return Some(HashMap::new()),
            _ => return None,
        }
        let mut loads: HashMap<u32, f64> = HashMap::new();
        for s in &buf[..(count as usize).min(buf.len())] {
            *since = (*since).max(s.timeStamp);
            // Video work runs beside the shader cores.
            let busy = s.smUtil.max(s.encUtil).max(s.decUtil);
            if s.pid != 0 && busy <= 100 {
                let load = loads.entry(s.pid).or_default();
                *load = load.max(f64::from(busy));
            }
        }
        Some(loads)
    }

    /// `None` if the driver returns an error, which it does while the GPU is off.
    pub fn query_telemetry(&self) -> Option<NvmlTelemetry> {
        unsafe {
            let mut util = NvmlUtilization { gpu: 0, memory: 0 };
            if (self.fn_get_util)(self.device, &mut util) != NVML_SUCCESS {
                return None;
            }
            let mut mw: u32 = 0;
            let raw_power_w = if (self.fn_get_power)(self.device, &mut mw) == NVML_SUCCESS {
                (mw as f64) / 1000.0
            } else {
                f64::NAN
            };
            let power_w = if (0.0..=self.max_power_w).contains(&raw_power_w) {
                raw_power_w
            } else {
                f64::NAN
            };
            let mut temp: u32 = 0;
            let raw_temp_c = if (self.fn_get_temp)(self.device, 0, &mut temp) == NVML_SUCCESS {
                temp as f64
            } else {
                f64::NAN
            };
            let temp_c = if (1.0..=125.0).contains(&raw_temp_c) {
                raw_temp_c
            } else {
                f64::NAN
            };
            let mut mem = NvmlMemory {
                total: 0,
                free: 0,
                used: 0,
            };
            let vram_pct =
                if (self.fn_get_mem)(self.device, &mut mem) == NVML_SUCCESS && mem.total > 0 {
                    (mem.used as f64) / (mem.total as f64) * 100.0
                } else {
                    f64::NAN
                };
            let mut clk: u32 = 0;
            let clock_mhz = if (self.fn_get_clock)(self.device, 0, &mut clk) == NVML_SUCCESS {
                clk as f64
            } else {
                f64::NAN
            };
            let mut throttle: u64 = 0;
            if let Some(f_thr) = self.fn_get_throttle {
                let _ = f_thr(self.device, &mut throttle);
            }
            Some(NvmlTelemetry {
                gpu_awake: 1.0,
                gpu_util_pct: (util.gpu.min(100)) as f64,
                gpu_power_w: power_w,
                gpu_temp_c: temp_c,
                gpu_vram_pct: vram_pct,
                gpu_clock_mhz: clock_mhz,
                gpu_throttle: throttle,
            })
        }
    }
}

impl Drop for NvmlClient {
    fn drop(&mut self) {
        unsafe {
            let _ = (self.fn_shutdown)();
        }
    }
}

// ── Sampler thread ───────────────────────────────────────────────────────

struct State {
    telemetry: NvmlTelemetry,
    clients: Vec<GpuClient>,
    /// When the next reading should be there (`mono_now`).
    due: f64,
    ready: bool,
    stop: bool,
}

struct Shared {
    state: Mutex<State>,
    /// A first reading is there, or the thread should stop.
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Keeps the latest GPU readings. They are taken on a thread of its own.
pub struct GpuSampler {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl GpuSampler {
    /// A reading this late means that the driver does not answer.
    const LATE_SEC: f64 = 5.0;
    /// How long to wait for the first reading.
    const FIRST_READING: Duration = Duration::from_millis(500);
    /// How long to wait for the thread to end. It is left behind if the driver blocks it.
    const STOP_WAIT: Duration = Duration::from_millis(500);

    pub fn new(poll_when_awake_sec: f64, poll_when_asleep_sec: f64) -> Self {
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                telemetry: NvmlTelemetry::absent(),
                clients: Vec::new(),
                due: f64::INFINITY,
                ready: false,
                stop: false,
            }),
            changed: Condvar::new(),
        });
        let for_thread = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("gpu".to_string())
            .spawn(move || {
                let _ = winapi::set_sampler_priority();
                Poller::new(poll_when_awake_sec, poll_when_asleep_sec).run(&for_thread);
            })
            .ok();
        if thread.is_some() {
            let _ = shared
                .changed
                .wait_timeout_while(shared.lock(), Self::FIRST_READING, |s| !s.ready);
        }
        Self { shared, thread }
    }

    /// The latest readings. If the driver has not answered for a while, only that the GPU is on.
    pub fn sample(&self, now: f64) -> NvmlTelemetry {
        let s = self.shared.lock();
        if now <= s.due + Self::LATE_SEC {
            s.telemetry
        } else if s.telemetry.gpu_awake >= 0.5 {
            NvmlTelemetry::no_answer()
        } else {
            NvmlTelemetry::absent()
        }
    }

    /// Programs using the GPU, the busiest first. Empty while it is off.
    pub fn clients(&self) -> Vec<GpuClient> {
        self.shared.lock().clients.clone()
    }
}

impl Drop for GpuSampler {
    fn drop(&mut self) {
        self.shared.lock().stop = true;
        self.shared.changed.notify_all();
        if let Some(thread) = self.thread.take() {
            let asked = Instant::now();
            while !thread.is_finished() && asked.elapsed() < Self::STOP_WAIT {
                std::thread::sleep(Duration::from_millis(5));
            }
            if thread.is_finished() {
                let _ = thread.join();
            }
        }
    }
}

struct Poller {
    awake_interval: f64,
    asleep_interval: f64,
    power: PowerWatch,
    nvml: Option<NvmlClient>,
    next_init: f64,
    failures: u32,
    next_client_list: f64,
    pids: HashSet<u32>,
    loads: Option<HashMap<u32, f64>>,
    loads_since: u64,
}

impl Poller {
    /// How often to read the power state while the GPU is off. This does not involve the driver.
    const POWER_CHECK_SEC: f64 = 2.0;
    const RETRY_INIT_SEC: f64 = 300.0;
    /// The library stops working when the driver is updated or restarted. Load it again.
    const FAILURES_BEFORE_RELOAD: u32 = 5;
    const CLIENT_LIST_SEC: f64 = 10.0;
    /// Weight of a new reading in the load of a program: an average over about 10 s.
    const LOAD_WEIGHT: f64 = 0.2;

    fn new(awake_interval: f64, asleep_interval: f64) -> Self {
        Self {
            awake_interval,
            asleep_interval,
            power: PowerWatch::default(),
            nvml: None,
            next_init: 0.0,
            failures: 0,
            next_client_list: 0.0,
            pids: HashSet::new(),
            loads: None,
            loads_since: 0,
        }
    }

    fn run(&mut self, shared: &Shared) {
        while !shared.lock().stop {
            let (telemetry, interval) = self.poll(mono_now());
            let clients = rank_clients(&self.pids, self.loads.as_ref());
            let mut state = shared.lock();
            state.telemetry = telemetry;
            state.clients = clients;
            state.due = mono_now() + interval;
            state.ready = true;
            shared.changed.notify_all();
            let _ =
                shared
                    .changed
                    .wait_timeout_while(state, Duration::from_secs_f64(interval), |s| !s.stop);
        }
    }

    /// One reading, and the seconds until the next one.
    fn poll(&mut self, now: f64) -> (NvmlTelemetry, f64) {
        let on = self.power.is_on();
        if on == Some(false) {
            self.forget_clients();
            return (NvmlTelemetry::asleep(), Self::POWER_CHECK_SEC);
        }
        if self.nvml.is_none() && now >= self.next_init {
            self.nvml = NvmlClient::try_new();
            self.next_init = now + Self::RETRY_INIT_SEC;
            self.failures = 0;
        }
        let Some(ref nvml) = self.nvml else {
            self.forget_clients();
            // Without an NVIDIA adapter there is nothing to wait for.
            let interval = match on {
                Some(_) => Self::POWER_CHECK_SEC,
                None => self.asleep_interval,
            };
            return (NvmlTelemetry::absent(), interval);
        };
        match nvml.query_telemetry() {
            Some(t) => {
                self.failures = 0;
                self.update_clients(now);
                (t, self.awake_interval)
            }
            None if on.is_none() => {
                self.forget_clients();
                (NvmlTelemetry::asleep(), self.asleep_interval)
            }
            None => {
                self.forget_clients();
                self.failures += 1;
                if self.failures >= Self::FAILURES_BEFORE_RELOAD {
                    self.nvml = None;
                }
                (NvmlTelemetry::no_answer(), self.awake_interval)
            }
        }
    }

    fn update_clients(&mut self, now: f64) {
        let Some(ref nvml) = self.nvml else {
            return;
        };
        if now >= self.next_client_list {
            self.next_client_list = now + Self::CLIENT_LIST_SEC;
            self.pids = nvml.client_pids();
        }
        let fresh = nvml.load_by_pid(&mut self.loads_since);
        self.loads = fresh.map(|new| {
            let mut loads = self.loads.take().unwrap_or_else(|| new.clone());
            for (&pid, &load) in &new {
                // It may be younger than the client list.
                self.pids.insert(pid);
                loads.entry(pid).or_insert(load);
            }
            loads.retain(|pid, _| self.pids.contains(pid));
            for (pid, load) in &mut loads {
                let latest = new.get(pid).copied().unwrap_or(0.0);
                *load += (latest - *load) * Self::LOAD_WEIGHT;
            }
            loads
        });
    }

    fn forget_clients(&mut self) {
        self.pids.clear();
        self.loads = None;
        self.next_client_list = 0.0;
    }
}

/// Busiest first, then by PID so that the order does not jump around.
pub fn rank_clients(pids: &HashSet<u32>, loads: Option<&HashMap<u32, f64>>) -> Vec<GpuClient> {
    let mut clients: Vec<GpuClient> = pids
        .iter()
        .map(|&pid| GpuClient {
            pid,
            load_pct: loads.map(|l| l.get(&pid).copied().unwrap_or(0.0)),
        })
        .collect();
    clients.sort_by(|a, b| {
        b.load_pct
            .unwrap_or(0.0)
            .total_cmp(&a.load_pct.unwrap_or(0.0))
            .then(a.pid.cmp(&b.pid))
    });
    clients
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gpu_is_only_off_if_every_adapter_is_known_to_be_off() {
        let (on, off, half) = (Some(1), Some(4), Some(2));
        assert_eq!(any_on(&[on]), Some(true));
        assert_eq!(any_on(&[off]), Some(false));
        assert_eq!(any_on(&[off, on]), Some(true));
        assert_eq!(any_on(&[half]), Some(true));
        assert_eq!(any_on(&[None, on]), Some(true));
        for unknown in [&[][..], &[None], &[off, None], &[Some(0)]] {
            assert_eq!(any_on(unknown), None, "{unknown:?}");
        }
    }

    #[test]
    fn the_busiest_program_comes_first() {
        let pids = HashSet::from([7, 8, 9]);
        let order = |loads: Option<&HashMap<u32, f64>>| -> Vec<(u32, Option<f64>)> {
            let clients = rank_clients(&pids, loads).into_iter();
            clients.map(|c| (c.pid, c.load_pct)).collect()
        };
        let loads = HashMap::from([(9, 60.0), (8, 5.0)]);
        assert_eq!(
            order(Some(&loads)),
            [(9, Some(60.0)), (8, Some(5.0)), (7, Some(0.0))]
        );
        assert_eq!(order(None), [(7, None), (8, None), (9, None)]);
    }

    /// Whatever this machine has, readings must come without waiting for the driver.
    #[test]
    fn a_sampler_starts_answers_and_stops_quickly() {
        let started = Instant::now();
        let sampler = GpuSampler::new(1.0, 60.0);
        let t = sampler.sample(mono_now());
        assert!(t.gpu_awake.is_nan() || t.gpu_awake == 0.0 || t.gpu_awake == 1.0);
        // Nothing is known once readings stay away.
        let late = sampler.sample(mono_now() + 3600.0);
        assert!(late.gpu_temp_c.is_nan() && late.gpu_util_pct.is_nan());
        drop(sampler);
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
