//! 1 Hz system-wide telemetry sampler (`SystemSampler`).

use crate::config::MonitorConfig;
use crate::disk::{DiskRates, DiskSampler};
use crate::features::MetricMap;
use crate::gpu::GpuSampler;
use crate::network::NetworkSampler;
use crate::winapi::{self, ClockTicks, CoreTickTimes};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const DISK_FREE_TTL_SEC: f64 = 60.0;

/// Current Unix timestamp in seconds (`f64`).
#[inline]
pub fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Monotonic clock in seconds since an arbitrary origin.
#[inline]
pub fn mono_now() -> f64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs_f64()
}

/// Counters move in steps, so that a rate over a shorter time says nothing.
pub(crate) const MIN_ELAPSED_SEC: f64 = 0.25;

/// The last reading of a counter and when it was taken.
struct Baseline<T>(Option<(f64, T)>);

impl<T> Baseline<T> {
    /// Compare a new reading with the last one: `rate(before, now, seconds)`. `None` without a
    /// reading to compare with, or if that is too recent. It is then kept for the next call.
    fn advance<R>(
        &mut self,
        read: impl FnOnce() -> Option<T>,
        rate: impl FnOnce(&T, &T, f64) -> R,
    ) -> Option<R> {
        let current = read();
        let now = mono_now();
        let Some(current) = current else {
            self.0 = None;
            return None;
        };
        let result = match self.0 {
            Some((at, _)) if now - at < MIN_ELAPSED_SEC => return None,
            Some((at, ref before)) => Some(rate(before, &current, now - at)),
            None => None,
        };
        self.0 = Some((now, current));
        result
    }
}

/// Processor load between two readings, in percent.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CpuLoad {
    pub total: f64,
    pub busiest_core: f64,
    pub dpc: f64,
    pub isr: f64,
    /// DPC and interrupt time on the core that spent most on them.
    pub dpc_busiest_core: f64,
}

impl CpuLoad {
    const UNKNOWN: Self = Self {
        total: f64::NAN,
        busiest_core: f64::NAN,
        dpc: f64::NAN,
        isr: f64::NAN,
        dpc_busiest_core: f64::NAN,
    };

    /// Windows only updates the counters of a core when something happens on it. After a quiet
    /// second they may have moved by a single tick, so the time that really passed is what
    /// counts, unless the counters are catching up and moved by more.
    pub fn between(before: &[CoreTickTimes], now: &[CoreTickTimes], elapsed_sec: f64) -> Self {
        if before.len() != now.len() || now.is_empty() {
            return Self::UNKNOWN;
        }
        let elapsed = elapsed_sec * 1e7;
        let (mut busy, mut dpc, mut isr, mut time) = (0.0, 0.0, 0.0, 0.0);
        let (mut busiest_core, mut dpc_busiest_core) = (0.0f64, 0.0f64);
        for (b, n) in before.iter().zip(now) {
            let ticks = |b: i64, n: i64| (n - b).max(0) as f64;
            // Kernel time includes idle time, and DPC and interrupt time.
            let counted = ticks(b.kernel, n.kernel) + ticks(b.user, n.user);
            let core_time = counted.max(elapsed);
            let core_busy = (counted - ticks(b.idle, n.idle)).max(0.0);
            let core_dpc = ticks(b.dpc, n.dpc);
            let core_isr = ticks(b.interrupt, n.interrupt);
            busiest_core = busiest_core.max(core_busy / core_time);
            dpc_busiest_core = dpc_busiest_core.max((core_dpc + core_isr) / core_time);
            busy += core_busy;
            dpc += core_dpc;
            isr += core_isr;
            time += core_time;
        }
        let pct = |share: f64| (share * 100.0).clamp(0.0, 100.0);
        Self {
            total: pct(busy / time),
            busiest_core: pct(busiest_core),
            dpc: pct(dpc / time),
            isr: pct(isr / time),
            dpc_busiest_core: pct(dpc_busiest_core),
        }
    }
}

/// Speed of the processors between two readings, in percent of the base clock: an average over
/// the time they worked. NaN if they did not.
pub fn clock_pct(before: &ClockTicks, now: &ClockTicks) -> f64 {
    let busy = now.busy.saturating_sub(before.busy) as f64;
    let busy_x_pct = now.busy_x_pct.saturating_sub(before.busy_x_pct) as f64;
    busy_x_pct / busy
}

/// Collects one system-wide telemetry dict per `sample()` call (~1 Hz). What cannot be read
/// is NaN.
pub struct SystemSampler {
    pub user_idle_after_sec: f64,
    pub gpu: GpuSampler,
    disks: DiskSampler,
    cores: Baseline<Vec<CoreTickTimes>>,
    clock: Baseline<ClockTicks>,
    base_clock_mhz: f64,
    hard_faults: Baseline<u32>,
    network: NetworkSampler,
    disk_free_gb: f64,
    disk_free_at: f64,
}

impl SystemSampler {
    pub fn new(cfg: &MonitorConfig) -> Self {
        let mut s = Self {
            user_idle_after_sec: cfg.user_idle_after_sec,
            gpu: GpuSampler::new(cfg.gpu_poll_when_awake_sec, cfg.gpu_poll_when_asleep_sec),
            disks: DiskSampler::default(),
            cores: Baseline(None),
            clock: Baseline(None),
            base_clock_mhz: winapi::base_clock_mhz().unwrap_or(f64::NAN),
            hard_faults: Baseline(None),
            network: NetworkSampler::default(),
            disk_free_gb: f64::NAN,
            disk_free_at: 0.0,
        };
        s.prime();
        s
    }

    /// Re-prime rate baselines (called at startup and after system sleep/resume).
    pub fn prime(&mut self) {
        self.cores = Baseline(None);
        self.clock = Baseline(None);
        self.hard_faults = Baseline(None);
        self.sample_cores();
        self.sample_clock();
        self.sample_hard_faults();
        self.network.prime();
        let _ = self.disks.sample();
    }

    fn sample_cores(&mut self) -> CpuLoad {
        self.cores
            .advance(winapi::per_core_times, |b, n, sec| {
                CpuLoad::between(b, n, sec)
            })
            .unwrap_or(CpuLoad::UNKNOWN)
    }

    fn sample_clock(&mut self) -> f64 {
        self.clock
            .advance(winapi::clock_ticks, |b, n, _| clock_pct(b, n))
            .map_or(f64::NAN, |pct| pct / 100.0 * self.base_clock_mhz)
    }

    fn sample_hard_faults(&mut self) -> f64 {
        self.hard_faults
            .advance(winapi::hard_fault_count, |b, n, sec| {
                f64::from(n.wrapping_sub(*b)) / sec
            })
            .unwrap_or(f64::NAN)
    }

    pub fn sample(&mut self) -> MetricMap {
        let now = mono_now();
        let ts = unix_now();

        let cpu = self.sample_cores();
        let cpu_mhz = self.sample_clock();
        let memory = winapi::memory_status();
        let hard_faults_ps = self.sample_hard_faults();
        let disk = self.disks.sample().unwrap_or(DiskRates {
            read_bps: f64::NAN,
            write_bps: f64::NAN,
            latency_ms: f64::NAN,
        });
        let (net_sent_bps, net_recv_bps) = self.network.sample();

        if now - self.disk_free_at >= DISK_FREE_TTL_SEC || !self.disk_free_gb.is_finite() {
            self.disk_free_gb = winapi::system_drive_free_gb();
            self.disk_free_at = now;
        }

        let on_ac = winapi::on_ac_power();
        let pwr = winapi::power_telemetry();
        let user_active = if winapi::user_idle_seconds() < self.user_idle_after_sec {
            1.0
        } else {
            0.0
        };
        let gpu = self.gpu.sample(mono_now());

        let mut map: MetricMap = [
            ("ts", ts),
            ("cpu_pct", cpu.total),
            ("core_max_pct", cpu.busiest_core),
            ("dpc_pct", cpu.dpc),
            ("isr_pct", cpu.isr),
            ("dpc_max_core_pct", cpu.dpc_busiest_core),
            ("ram_pct", memory.ram_pct),
            ("commit_pct", memory.commit_pct),
            ("disk_read_bps", disk.read_bps),
            ("disk_write_bps", disk.write_bps),
            ("disk_latency_ms", disk.latency_ms),
            ("net_sent_bps", net_sent_bps),
            ("net_recv_bps", net_recv_bps),
            ("hard_faults_ps", hard_faults_ps),
            ("disk_free_gb", self.disk_free_gb),
            ("on_ac", on_ac),
            ("user_active", user_active),
            ("gpu_awake", gpu.gpu_awake),
            ("gpu_util_pct", gpu.gpu_util_pct),
            ("gpu_power_w", gpu.gpu_power_w),
            ("gpu_temp_c", gpu.gpu_temp_c),
            ("gpu_vram_pct", gpu.gpu_vram_pct),
            ("gpu_clock_mhz", gpu.gpu_clock_mhz),
            ("gpu_throttle", gpu.gpu_throttle as f64),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        if pwr.battery_pct.is_finite() {
            map.insert("battery_pct".to_string(), pwr.battery_pct);
        }
        if pwr.battery_rate_w.is_finite() {
            map.insert("battery_rate_w".to_string(), pwr.battery_rate_w);
        }
        if cpu_mhz.is_finite() {
            map.insert("cpu_mhz".to_string(), cpu_mhz);
        }
        if pwr.cpu_max_mhz.is_finite() {
            map.insert("cpu_max_mhz".to_string(), pwr.cpu_max_mhz);
            map.insert("cpu_mhz_limit".to_string(), pwr.cpu_mhz_limit);
        }
        map
    }
}
