//! Physical disk throughput and response time (`DiskSampler`), read straight from the disk
//! driver with `IOCTL_DISK_PERFORMANCE`.
//!
//! The usual sources do not work everywhere: the PDH disk counters can be missing or disabled,
//! and the I/O counters of the process list include cached, pipe and network transfers, which
//! are often many times what reaches a disk. The driver's own counters need no administrator
//! rights: the disks are opened without any access to their data.

#![allow(non_snake_case, clippy::upper_case_acronyms)]

use crate::winapi::{BOOL, DWORD, HANDLE};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const IOCTL_DISK_PERFORMANCE: DWORD = 0x0007_0020;
const IOCTL_STORAGE_QUERY_PROPERTY: DWORD = 0x002D_1400;
const FILE_SHARE_READ_WRITE: DWORD = 0x3;
const OPEN_EXISTING: DWORD = 3;
/// `BusTypeVirtual` and `BusTypeFileBackedVirtual`: a mounted VHD(X), e.g. of WSL.
const VIRTUAL_BUS_TYPES: [u32; 2] = [14, 15];
/// Offsets in `STORAGE_DEVICE_DESCRIPTOR`.
const DESCRIPTOR_VENDOR_OFFSET: usize = 12;
const DESCRIPTOR_PRODUCT_OFFSET: usize = 16;
const DESCRIPTOR_BUS_TYPE: usize = 28;

const MAX_DISKS: u32 = 32;
const RESCAN_EVERY: Duration = Duration::from_secs(60);
/// Rates over a shorter time are mostly noise.
const MIN_ELAPSED: Duration = Duration::from_millis(250);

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

    fn descriptor(&self) -> Option<Descriptor> {
        // STORAGE_PROPERTY_QUERY { StorageDeviceProperty, PropertyStandardQuery }
        let query = [0u32; 3];
        let mut buf = [0u8; 1024];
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
        (ok != 0)
            .then(|| Descriptor::parse(&buf[..(n as usize).min(buf.len())]))
            .flatten()
    }
}

/// What a disk says about itself.
#[derive(Debug, Clone, PartialEq)]
struct Descriptor {
    model: String,
    bus: u32,
}

impl Descriptor {
    fn parse(b: &[u8]) -> Option<Self> {
        let word = |at: usize| Some(u32::from_le_bytes(*b.get(at..)?.first_chunk()?));
        // Offset of a zero-terminated string, 0 if the disk does not have it.
        let text = |at: usize| {
            let start = word(at).filter(|&o| o != 0)? as usize;
            let bytes = b.get(start..)?.split(|&c| c == 0).next()?;
            Some(String::from_utf8_lossy(bytes).trim().to_string())
        };
        let vendor = text(DESCRIPTOR_VENDOR_OFFSET).unwrap_or_default();
        let product = text(DESCRIPTOR_PRODUCT_OFFSET).unwrap_or_default();
        let bus = word(DESCRIPTOR_BUS_TYPE)?;
        // Some disks report the name of their interface as the vendor.
        let model = if vendor.is_empty()
            || product.starts_with(&vendor)
            || matches!(vendor.as_str(), "NVMe" | "ATA" | "USB")
        {
            product
        } else {
            format!("{} {}", vendor, product)
        };
        Some(Self { model, bus })
    }

    fn is_virtual(&self) -> bool {
        VIRTUAL_BUS_TYPES.contains(&self.bus)
    }

    fn label(&self) -> Option<String> {
        let bus = match self.bus {
            3 | 11 => Some("SATA"),
            4 => Some("FireWire"),
            7 => Some("USB"),
            8 => Some("RAID"),
            12 => Some("SD card"),
            17 => Some("NVMe"),
            _ => None,
        };
        match (self.model.as_str(), bus) {
            ("", None) => None,
            ("", Some(bus)) => Some(bus.to_string()),
            (model, None) => Some(model.to_string()),
            (model, Some(bus)) => Some(format!("{}, {}", model, bus)),
        }
    }
}

/// Names of the disks seen so far. A disk that causes trouble may be gone when it is asked for.
static LABELS: Mutex<BTreeMap<u32, String>> = Mutex::new(BTreeMap::new());

fn remember(number: u32, descriptor: Option<&Descriptor>) {
    if let Some(label) = descriptor.and_then(Descriptor::label) {
        LABELS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(number, label);
    }
}

/// Model and connection of `\\.\PhysicalDriveN`, such as `Samsung T7, USB`.
pub fn label(number: u32) -> Option<String> {
    remember(
        number,
        Drive::open(number).and_then(|d| d.descriptor()).as_ref(),
    );
    let labels = LABELS.lock().unwrap_or_else(|e| e.into_inner());
    labels.get(&number).cloned()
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
    /// Rates since the previous call; `None` on the first one, if no disk can be read, or if
    /// the previous call was only a moment ago.
    pub fn sample(&mut self) -> Option<DiskRates> {
        if self
            .prev
            .as_ref()
            .is_some_and(|(t, _)| t.elapsed() < MIN_ELAPSED)
        {
            return None;
        }
        if self.scanned_at.is_none_or(|t| t.elapsed() >= RESCAN_EVERY) {
            self.disks = find_disks();
            self.scanned_at = Some(Instant::now());
        }
        let cur: Vec<DiskCounters> = self
            .disks
            .iter()
            .filter_map(|&n| Drive::open(n)?.counters(n))
            .collect();
        let now = Instant::now();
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
        .filter_map(|n| {
            let descriptor = Drive::open(n)?.descriptor();
            remember(n, descriptor.as_ref());
            Some((n, descriptor.is_some_and(|d| d.is_virtual())))
        })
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
    fn a_descriptor_gives_model_and_bus() {
        let describe = |vendor: &[u8], product: &[u8], bus: u32| {
            let mut b = vec![0u8; 36];
            b[28..32].copy_from_slice(&bus.to_le_bytes());
            for (at, text) in [(12, vendor), (16, product)] {
                if !text.is_empty() {
                    let offset = b.len() as u32;
                    b[at..at + 4].copy_from_slice(&offset.to_le_bytes());
                    b.extend(text);
                    b.push(0);
                }
            }
            Descriptor::parse(&b).unwrap()
        };
        let label = |v: &[u8], p: &[u8], bus| describe(v, p, bus).label();
        assert_eq!(
            label(b"Samsung ", b"Portable SSD T7 ", 7).as_deref(),
            Some("Samsung Portable SSD T7, USB")
        );
        assert_eq!(
            label(b"NVMe", b"CT4000T700SSD5", 17).as_deref(),
            Some("CT4000T700SSD5, NVMe")
        );
        assert_eq!(
            label(b"", b"WDC WD40", 8).as_deref(),
            Some("WDC WD40, RAID")
        );
        assert_eq!(label(b"", b"", 0), None);
        assert!(describe(b"Msft", b"Virtual Disk", 15).is_virtual());
        assert_eq!(Descriptor::parse(&[0; 20]), None);
    }

    #[test]
    fn reads_the_disks_of_this_machine() {
        let mut sampler = DiskSampler::default();
        assert!(sampler.sample().is_none(), "no rates before a second call");
        assert!(sampler.sample().is_none(), "too soon after the first call");
        std::thread::sleep(MIN_ELAPSED + Duration::from_millis(50));
        if let Some(r) = sampler.sample() {
            assert!(r.read_bps >= 0.0 && r.write_bps >= 0.0 && r.latency_ms >= 0.0);
        }
    }
}
