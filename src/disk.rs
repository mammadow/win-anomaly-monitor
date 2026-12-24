//! Physical disk throughput and response time (`DiskSampler`), read straight from the disk
//! driver with `IOCTL_DISK_PERFORMANCE`.
//!
//! The usual sources do not work everywhere: the PDH disk counters can be missing or disabled,
//! and the I/O counters of the process list include cached, pipe and network transfers, which
//! are often many times what reaches a disk. The driver's own counters need no administrator
//! rights: the disks are opened without any access to their data.

#![allow(non_snake_case, clippy::upper_case_acronyms)]

use crate::winapi::{BOOL, DWORD, HANDLE};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

const IOCTL_DISK_PERFORMANCE: DWORD = 0x0007_0020;
const IOCTL_STORAGE_QUERY_PROPERTY: DWORD = 0x002D_1400;
const FILE_SHARE_READ_WRITE: DWORD = 0x3;
const OPEN_EXISTING: DWORD = 3;
/// `BusTypeVirtual` and `BusTypeFileBackedVirtual`: a mounted VHD(X), e.g. of WSL.
const VIRTUAL_BUS_TYPES: [u32; 2] = [14, 15];
/// `STORAGE_DEVICE_DESCRIPTOR.BusType`.
const DESCRIPTOR_BUS_TYPE: usize = 28;

const MAX_DISKS: u32 = 32;
const RESCAN_EVERY: Duration = Duration::from_secs(60);

#[repr(C)]
struct DISK_PERFORMANCE {
    BytesRead: i64,
    BytesWritten: i64,
    ReadTime: i64,
    WriteTime: i64,
    IdleTime: i64,
    ReadCount: u32,
    WriteCount: u32,
    QueueDepth: u32,
    SplitCount: u32,
    QueryTime: i64,
    StorageDeviceNumber: u32,
    StorageManagerName: [u16; 8],
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: DWORD,
        dwShareMode: DWORD,
        lpSecurityAttributes: *const c_void,
        dwCreationDisposition: DWORD,
        dwFlagsAndAttributes: DWORD,
        hTemplateFile: HANDLE,
    ) -> HANDLE;
    fn DeviceIoControl(
        hDevice: HANDLE,
        dwIoControlCode: DWORD,
        lpInBuffer: *const c_void,
        nInBufferSize: DWORD,
        lpOutBuffer: *mut c_void,
        nOutBufferSize: DWORD,
        lpBytesReturned: *mut DWORD,
        lpOverlapped: *mut c_void,
    ) -> BOOL;
    fn CloseHandle(hObject: HANDLE) -> BOOL;
}

/// Handle to `\\.\PhysicalDriveN`. Held only while reading the counters: an open handle would
/// keep Windows from safely removing a USB disk.
struct Drive(HANDLE);

impl Drive {
    fn open(number: u32) -> Option<Self> {
        let path: Vec<u16> = format!("\\\\.\\PhysicalDrive{}\0", number)
            .encode_utf16()
            .collect();
        let h = unsafe {
            CreateFileW(
                path.as_ptr(),
                0,
                FILE_SHARE_READ_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                null_mut(),
            )
        };
        (!h.is_null() && h as isize != -1).then_some(Self(h))
    }

    fn counters(&self, number: u32) -> Option<DiskCounters> {
        unsafe {
            let mut perf: DISK_PERFORMANCE = zeroed();
            let mut n: DWORD = 0;
            let ok = DeviceIoControl(
                self.0,
                IOCTL_DISK_PERFORMANCE,
                null(),
                0,
                &mut perf as *mut _ as *mut c_void,
                size_of::<DISK_PERFORMANCE>() as DWORD,
                &mut n,
                null_mut(),
            );
            (ok != 0).then_some(DiskCounters {
                number,
                read_bytes: perf.BytesRead,
                write_bytes: perf.BytesWritten,
                io_time_100ns: perf.ReadTime.wrapping_add(perf.WriteTime),
                reads: perf.ReadCount,
                writes: perf.WriteCount,
                queue_depth: perf.QueueDepth,
            })
        }
    }

    fn is_virtual(&self) -> bool {
        // STORAGE_PROPERTY_QUERY { StorageDeviceProperty, PropertyStandardQuery }
        let query = [0u32; 3];
        let mut buf = [0u32; 256];
        let mut n: DWORD = 0;
        let ok = unsafe {
            DeviceIoControl(
                self.0,
                IOCTL_STORAGE_QUERY_PROPERTY,
                query.as_ptr() as *const c_void,
                size_of_val(&query) as DWORD,
                buf.as_mut_ptr() as *mut c_void,
                size_of_val(&buf) as DWORD,
                &mut n,
                null_mut(),
            )
        };
        ok != 0
            && n as usize >= DESCRIPTOR_BUS_TYPE + 4
            && VIRTUAL_BUS_TYPES.contains(&buf[DESCRIPTOR_BUS_TYPE / 4])
    }
}

impl Drop for Drive {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Running totals of one disk since it was attached.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct DiskCounters {
    pub number: u32,
    pub read_bytes: i64,
    pub write_bytes: i64,
    /// Sum of the response times of all requests.
    pub io_time_100ns: i64,
    pub reads: u32,
    pub writes: u32,
    pub queue_depth: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct DiskRates {
    pub read_bps: f64,
    pub write_bps: f64,
    /// Average response time of the slowest disk, see [`rates_between`].
    pub latency_ms: f64,
}

/// Rates over `dt` seconds. Disks that are missing on either side are left out.
///
/// The response time is averaged over at least [`MIN_REQUESTS`], so that a single request to
/// an otherwise idle disk only shows if it was very slow. A disk that completed nothing although
/// requests are waiting counts as `dt` long.
pub fn rates_between(prev: &[DiskCounters], cur: &[DiskCounters], dt: f64) -> DiskRates {
    const MIN_REQUESTS: f64 = 10.0;
    let mut out = DiskRates::default();
    let dt = dt.max(1e-3);
    for c in cur {
        let Some(p) = prev.iter().find(|p| p.number == c.number) else {
            continue;
        };
        let read = c.read_bytes - p.read_bytes;
        let write = c.write_bytes - p.write_bytes;
        let time_ms = (c.io_time_100ns - p.io_time_100ns) as f64 / 10_000.0;
        if read < 0 || write < 0 || time_ms < 0.0 {
            continue; // another disk took over this number
        }
        out.read_bps += read as f64 / dt;
        out.write_bps += write as f64 / dt;
        let requests =
            f64::from(c.reads.wrapping_sub(p.reads)) + f64::from(c.writes.wrapping_sub(p.writes));
        let latency = if requests == 0.0 && p.queue_depth > 0 && c.queue_depth > 0 {
            dt * 1000.0
        } else {
            time_ms / requests.max(MIN_REQUESTS)
        };
        out.latency_ms = out.latency_ms.max(latency);
    }
    out
}

/// Reads all physical disks once per call to [`DiskSampler::sample`].
#[derive(Default)]
pub struct DiskSampler {
    disks: Vec<u32>,
    prev: Option<(Instant, Vec<DiskCounters>)>,
    scanned_at: Option<Instant>,
}

impl DiskSampler {
    /// Rates since the previous call; `None` on the first one or if no disk can be read.
    pub fn sample(&mut self) -> Option<DiskRates> {
        let now = Instant::now();
        if self
            .scanned_at
            .is_none_or(|t| now.duration_since(t) >= RESCAN_EVERY)
        {
            self.disks = find_disks();
            self.scanned_at = Some(now);
        }
        let cur: Vec<DiskCounters> = self
            .disks
            .iter()
            .filter_map(|&n| Drive::open(n)?.counters(n))
            .collect();
        if cur.is_empty() {
            self.prev = None;
            return None;
        }
        let rates = self
            .prev
            .as_ref()
            .map(|(t, prev)| rates_between(prev, &cur, now.duration_since(*t).as_secs_f64()));
        self.prev = Some((now, cur));
        rates
    }
}

/// Numbers of the disks to watch. Virtual disks are files on another disk, so counting them too
/// would count their traffic twice; they are only used if there is nothing else.
fn find_disks() -> Vec<u32> {
    let (virtual_disks, physical): (Vec<_>, Vec<_>) = (0..MAX_DISKS)
        .filter_map(|n| Drive::open(n).map(|d| (n, d.is_virtual())))
        .partition(|&(_, is_virtual)| is_virtual);
    let chosen = if physical.is_empty() {
        virtual_disks
    } else {
        physical
    };
    chosen.into_iter().map(|(n, _)| n).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUSY: DiskCounters = DiskCounters {
        number: 0,
        read_bytes: 1_000,
        write_bytes: 5_000,
        io_time_100ns: 70_000,
        reads: 10,
        writes: 20,
        queue_depth: 0,
    };

    #[test]
    fn rates_add_up_disks_and_take_the_slowest_response() {
        let other = DiskCounters { number: 1, ..BUSY };
        let cur = [
            DiskCounters {
                read_bytes: 3_000,
                io_time_100ns: 70_000 + 100 * 50_000, // 100 reads of 5 ms
                reads: 110,
                ..BUSY
            },
            DiskCounters {
                write_bytes: 9_000,
                io_time_100ns: 70_000 + 50 * 400_000, // 50 writes of 40 ms
                writes: 70,
                ..other
            },
        ];
        let r = rates_between(&[BUSY, other], &cur, 2.0);
        assert_eq!((r.read_bps, r.write_bps), (1_000.0, 2_000.0));
        assert!((r.latency_ms - 40.0).abs() < 1e-9);
    }

    #[test]
    fn single_slow_requests_and_hung_disks() {
        let one = |ms: i64| DiskCounters {
            io_time_100ns: BUSY.io_time_100ns + ms * 10_000,
            reads: BUSY.reads + 1,
            ..BUSY
        };
        assert!(rates_between(&[BUSY], &[one(40)], 1.0).latency_ms < 5.0);
        assert!(rates_between(&[BUSY], &[one(900)], 1.0).latency_ms > 80.0);

        let waiting = DiskCounters {
            queue_depth: 3,
            ..BUSY
        };
        assert_eq!(
            rates_between(&[waiting], &[waiting], 1.5).latency_ms,
            1500.0
        );
    }

    #[test]
    fn replaced_and_new_disks_are_skipped() {
        let smaller = DiskCounters {
            read_bytes: 10,
            ..BUSY
        };
        let new = DiskCounters { number: 7, ..BUSY };
        assert_eq!(
            rates_between(&[BUSY], &[smaller, new], 1.0),
            DiskRates::default()
        );
    }

    #[test]
    fn reads_the_disks_of_this_machine() {
        let mut sampler = DiskSampler::default();
        assert!(sampler.sample().is_none(), "no rates before a second call");
        std::thread::sleep(Duration::from_millis(50));
        if let Some(r) = sampler.sample() {
            assert!(r.read_bps >= 0.0 && r.write_bps >= 0.0 && r.latency_ms >= 0.0);
        }
    }
}
