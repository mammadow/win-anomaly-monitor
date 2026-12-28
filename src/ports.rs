//! Use of the dynamic port range, and the `port_exhaustion` rule.
//!
//! Every outgoing connection and most UDP sockets take a port from 49152-65535. When all of
//! them are taken, new connections fail in every program while the network itself is fine.
//! The usual reasons are a program that never closes its sockets, and one that opens very many
//! short connections: each keeps its port for up to two minutes after closing (`TIME_WAIT`).

#![allow(non_snake_case)]

use crate::crashlog::LogEvent;
use crate::events::fmt_duration;
use crate::rules::{MonitorContext, SustainedState};
use crate::winapi::{BOOL, DWORD, HANDLE};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr::null_mut;

/// First port of the dynamic range Windows uses unless it was changed with `netsh`.
pub const DYNAMIC_START: u16 = 49152;
/// Number of dynamic ports, separately for TCP and UDP.
pub const DYNAMIC_PORTS: usize = 65536 - DYNAMIC_START as usize;

/// Tcpip 4227 and 4231 (TCP) and 4266 (UDP): Windows had no free port for a program.
pub const REFUSAL_XPATH: &str =
    "*[System[Provider[@Name='Tcpip'] and (EventID=4227 or EventID=4231 or EventID=4266)]]";
const UDP_REFUSED: u32 = 4266;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const UDP_TABLE_OWNER_PID: u32 = 1;
const NO_ERROR: DWORD = 0;
const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
const STATE_LISTEN: u32 = 2;
const STATE_TIME_WAIT: u32 = 11;
/// Not a TCP state of the documented tables: a socket with a port but no connection.
const STATE_BOUND: u32 = 100;

type GetTable = unsafe extern "system" fn(*mut c_void, *mut DWORD, BOOL, u32, u32, DWORD) -> DWORD;
type GetBoundTable = unsafe extern "system" fn(*mut *mut c_void, HANDLE, DWORD) -> DWORD;

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        pTcpTable: *mut c_void,
        pdwSize: *mut DWORD,
        bOrder: BOOL,
        ulAf: u32,
        TableClass: u32,
        Reserved: DWORD,
    ) -> DWORD;
    fn GetExtendedUdpTable(
        pUdpTable: *mut c_void,
        pdwSize: *mut DWORD,
        bOrder: BOOL,
        ulAf: u32,
        TableClass: u32,
        Reserved: DWORD,
    ) -> DWORD;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> HANDLE;
    fn GetProcAddress(hModule: HANDLE, lpProcName: *const u8) -> *const c_void;
    fn GetProcessHeap() -> HANDLE;
    fn HeapFree(hHeap: HANDLE, dwFlags: DWORD, lpMem: *mut c_void) -> BOOL;
}

// ── Reading the socket tables ─────────────────────────────────────────────

/// One TCP or UDP socket.
#[derive(Debug, Clone, PartialEq)]
pub struct Endpoint {
    pub tcp: bool,
    pub state: u32,
    pub local_port: u16,
    /// Other end of a TCP connection.
    pub remote: Option<SocketAddr>,
    /// 0 once the socket was closed and only `TIME_WAIT` is left.
    pub pid: u32,
}

/// Row layout of one socket table, in 32-bit words.
struct Layout {
    words: usize,
    local_port: usize,
    /// Words of the remote address and port.
    remote: Option<(usize, usize)>,
    state: Option<usize>,
    pid: usize,
    v6: bool,
}

const TCP4: Layout = Layout {
    words: 6,
    state: Some(0),
    local_port: 2,
    remote: Some((3, 4)),
    pid: 5,
    v6: false,
};
const TCP6: Layout = Layout {
    words: 14,
    local_port: 5,
    remote: Some((6, 11)),
    state: Some(12),
    pid: 13,
    v6: true,
};
const UDP4: Layout = Layout {
    words: 3,
    local_port: 1,
    remote: None,
    state: None,
    pid: 2,
    v6: false,
};
const UDP6: Layout = Layout {
    words: 7,
    local_port: 5,
    remote: None,
    state: None,
    pid: 6,
    v6: true,
};
/// `MIB_TCPROW2` and `MIB_TCP6ROW2`, as returned for bound sockets.
const BOUND4: Layout = Layout { words: 7, ..TCP4 };
const BOUND6: Layout = Layout { words: 15, ..TCP6 };

/// Ports are stored in network byte order in the low half of the word.
fn port(word: u32) -> u16 {
    u16::from_be(word as u16)
}

fn parse_row(row: &[u32], l: &Layout, tcp: bool, state: Option<u32>) -> Endpoint {
    let remote = l.remote.map(|(addr, p)| {
        let ip = if l.v6 {
            let mut bytes = [0u8; 16];
            for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(&row[addr..]) {
                *chunk = word.to_ne_bytes();
            }
            IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()
        } else {
            IpAddr::V4(Ipv4Addr::from(row[addr].to_ne_bytes()))
        };
        SocketAddr::new(ip, port(row[p]))
    });
    Endpoint {
        tcp,
        state: state.or(l.state.map(|s| row[s])).unwrap_or(0),
        local_port: port(row[l.local_port]),
        remote: remote.filter(|r| r.port() != 0),
        pid: row[l.pid],
    }
}

fn read_table(
    get: GetTable,
    af: u32,
    class: u32,
    l: &Layout,
    tcp: bool,
    out: &mut Vec<Endpoint>,
) -> bool {
    let mut buf: Vec<u32> = vec![0; 4096];
    // The table can grow between two calls.
    for _ in 0..5 {
        let mut size = (buf.len() * 4) as DWORD;
        let err = unsafe { get(buf.as_mut_ptr().cast(), &mut size, 0, af, class, 0) };
        match err {
            NO_ERROR => {
                let rows = buf[0] as usize;
                out.extend(
                    buf[1..]
                        .chunks_exact(l.words)
                        .take(rows)
                        .map(|row| parse_row(row, l, tcp, None)),
                );
                return true;
            }
            ERROR_INSUFFICIENT_BUFFER => buf.resize(size as usize / 4 + 1024, 0),
            _ => return false,
        }
    }
    false
}

/// TCP sockets that hold a port without being connected. The documented tables leave them out;
/// `netstat -q` gets them from these two functions, which may be missing.
fn read_bound(out: &mut Vec<Endpoint>) {
    let dll: Vec<u16> = "iphlpapi.dll\0".encode_utf16().collect();
    let functions = [
        (c"InternalGetBoundTcpEndpointTable", &BOUND4),
        (c"InternalGetBoundTcp6EndpointTable", &BOUND6),
    ];
    for (name, l) in functions {
        unsafe {
            let address = GetProcAddress(GetModuleHandleW(dll.as_ptr()), name.as_ptr().cast());
            if address.is_null() {
                continue;
            }
            let get: GetBoundTable = std::mem::transmute(address);
            let heap = GetProcessHeap();
            let mut table: *mut c_void = null_mut();
            if get(&mut table, heap, 0) != NO_ERROR || table.is_null() {
                continue;
            }
            let rows = *table.cast::<u32>() as usize;
            if rows <= 2 * DYNAMIC_PORTS {
                let words = std::slice::from_raw_parts(table.cast::<u32>().add(1), rows * l.words);
                out.extend(
                    words
                        .chunks_exact(l.words)
                        .map(|row| parse_row(row, l, true, Some(STATE_BOUND))),
                );
            }
            HeapFree(heap, 0, table);
        }
    }
}

/// All TCP and UDP sockets, or `None` if Windows does not return the tables.
pub fn endpoints() -> Option<Vec<Endpoint>> {
    let mut out = Vec::new();
    let tcp: GetTable = GetExtendedTcpTable;
    let udp: GetTable = GetExtendedUdpTable;
    let tcp4 = read_table(tcp, AF_INET, TCP_TABLE_OWNER_PID_ALL, &TCP4, true, &mut out);
    let udp4 = read_table(udp, AF_INET, UDP_TABLE_OWNER_PID, &UDP4, false, &mut out);
    if !(tcp4 && udp4) {
        return None;
    }
    // IPv6 can be turned off.
    read_table(
        tcp,
        AF_INET6,
        TCP_TABLE_OWNER_PID_ALL,
        &TCP6,
        true,
        &mut out,
    );
    read_table(udp, AF_INET6, UDP_TABLE_OWNER_PID, &UDP6, false, &mut out);
    read_bound(&mut out);
    Some(out)
}

// ── Who uses the dynamic ports ────────────────────────────────────────────

/// Dynamic ports in use and who holds them, largest share first.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PortUsage {
    pub tcp: usize,
    pub udp: usize,
    /// Ports by process, TCP and UDP together.
    pub by_pid: Vec<(u32, usize)>,
    /// TCP ports of connections that are already closed.
    pub time_wait: usize,
    /// Those by the address they were connected to.
    pub by_remote: Vec<RemoteShare>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RemoteShare {
    pub remote: SocketAddr,
    pub ports: usize,
    /// The program listening there, if it runs on this PC.
    pub server_pid: Option<u32>,
}

impl PortUsage {
    pub fn of(endpoints: &[Endpoint]) -> Self {
        // A port can show up several times (IPv4 and IPv6, bound and connected).
        let mut owners: HashMap<(bool, u16), (u32, Option<SocketAddr>)> = HashMap::new();
        for e in endpoints.iter().filter(|e| e.local_port >= DYNAMIC_START) {
            let closed = e.remote.filter(|_| e.state == STATE_TIME_WAIT);
            let owner = owners
                .entry((e.tcp, e.local_port))
                .or_insert((e.pid, closed));
            if owner.0 == 0 && e.pid != 0 {
                *owner = (e.pid, None);
            }
        }

        let mut usage = Self::default();
        let mut by_pid: HashMap<u32, usize> = HashMap::new();
        let mut by_remote: HashMap<SocketAddr, usize> = HashMap::new();
        for ((tcp, _), (pid, closed)) in owners {
            if tcp {
                usage.tcp += 1;
            } else {
                usage.udp += 1;
            }
            if let Some(remote) = closed {
                usage.time_wait += 1;
                *by_remote.entry(remote).or_insert(0) += 1;
            } else if pid != 0 {
                *by_pid.entry(pid).or_insert(0) += 1;
            }
        }

        let listener = |remote: &SocketAddr| {
            endpoints
                .iter()
                .find(|e| {
                    remote.ip().is_loopback()
                        && e.tcp
                        && e.state == STATE_LISTEN
                        && e.local_port == remote.port()
                })
                .map(|e| e.pid)
        };
        usage.by_pid = by_pid.into_iter().collect();
        usage
            .by_pid
            .sort_by_key(|&(pid, n)| (std::cmp::Reverse(n), pid));
        usage.by_remote = by_remote
            .into_iter()
            .map(|(remote, ports)| RemoteShare {
                remote,
                ports,
                server_pid: None,
            })
            .collect();
        usage
            .by_remote
            .sort_by_key(|r| (std::cmp::Reverse(r.ports), r.remote));
        usage.by_remote.truncate(5);
        for r in &mut usage.by_remote {
            r.server_pid = listener(&r.remote);
        }
        usage
    }

    /// Fill level of the fuller one of the two ranges.
    pub fn percent(&self) -> f64 {
        self.tcp.max(self.udp) as f64 * 100.0 / DYNAMIC_PORTS as f64
    }
}

/// Current use of the dynamic ports.
pub fn current_usage() -> Option<PortUsage> {
    endpoints().map(|e| PortUsage::of(&e))
}

// ── Rule ──────────────────────────────────────────────────────────────────

/// Most ports seen during an episode, and how often Windows refused one.
#[derive(Default, Clone)]
struct Peak {
    usage: PortUsage,
    /// Holders by name. Looked up at once, because short-lived programs are gone later.
    holders: Value,
    refused_tcp: usize,
    refused_udp: usize,
}

/// Reports a nearly used up port range, and every time Windows had no port left to give.
#[derive(Default)]
pub struct PortExhaustion {
    state: SustainedState,
    peak: Peak,
    last_closed_peak: Peak,
    last_refusal: Option<f64>,
}

impl PortExhaustion {
    const SUSTAIN_SEC: f64 = 10.0;
    const CRITICAL_PCT: f64 = 95.0;
    /// The range counts as recovered below this share of the threshold.
    const CLEAR_FACTOR: f64 = 0.85;
    /// Keep an episode open this long after a refusal; they tend to come in groups.
    const REFUSAL_HOLD_SEC: f64 = 60.0;

    pub fn reset(&mut self) {
        self.state.reset();
    }

    pub fn close_open(&mut self, ctx: &mut impl MonitorContext, ts: f64) {
        if self.state.open_ev.is_some() {
            self.last_closed_peak = std::mem::take(&mut self.peak);
        }
        self.state.close_open(ctx, ts);
        self.peak = Peak::default();
        self.last_refusal = None;
    }

    /// `refusals` are the [`REFUSAL_XPATH`] records written since the last call.
    pub fn on_usage(
        &mut self,
        ctx: &mut impl MonitorContext,
        usage: &PortUsage,
        refusals: &[LogEvent],
        now: f64,
    ) {
        let threshold = ctx.cfg().ports_high_pct;
        let pct = usage.percent();
        if !refusals.is_empty() {
            self.last_refusal = Some(now);
        }
        let refused_lately = self
            .last_refusal
            .is_some_and(|t| now - t < Self::REFUSAL_HOLD_SEC);

        if pct >= threshold || !refusals.is_empty() {
            let since = *self.state.since.get_or_insert(now);
            let refused_udp = refusals.iter().filter(|e| e.event_id == UDP_REFUSED);
            let refused_udp = refused_udp.count();
            self.raise_peak(Peak {
                holders: holders(ctx, usage),
                usage: usage.clone(),
                refused_tcp: refusals.len() - refused_udp,
                refused_udp,
            });
            if let Some(start) = self.state.open_ev.as_ref().map(|e| e.ts_start) {
                let (sev, title, details) = self.describe(now - start, threshold);
                if let Some(ref mut ev) = self.state.open_ev {
                    ctx.with_events(|es| {
                        es.update(ev, now, Some(&title), Some(sev), Some(details), true)
                    });
                }
            } else if refused_lately || now - since >= Self::SUSTAIN_SEC {
                if self.state.will_reopen(since) {
                    let earlier = std::mem::take(&mut self.last_closed_peak);
                    self.raise_peak(earlier);
                }
                let start = self.state.effective_start(since);
                let (sev, title, details) = self.describe(now - start, threshold);
                self.state
                    .open_or_reopen(ctx, "port_exhaustion", sev, &title, since, now, details);
            }
        } else if pct < threshold * Self::CLEAR_FACTOR && !refused_lately {
            if let Some(start) = self.state.open_ev.as_ref().map(|e| e.ts_start) {
                let (sev, title, details) = self.describe(now - start, threshold);
                self.last_closed_peak = self.peak.clone();
                self.state.close_episode(ctx, now, &title, sev, details);
            }
            self.state.reset();
            self.peak = Peak::default();
        }
    }

    fn raise_peak(&mut self, p: Peak) {
        self.peak.refused_tcp += p.refused_tcp;
        self.peak.refused_udp += p.refused_udp;
        if self.peak.holders.is_null() || p.usage.percent() > self.peak.usage.percent() {
            self.peak.usage = p.usage;
            self.peak.holders = p.holders;
        }
    }

    fn describe(&self, duration: f64, threshold: f64) -> (&'static str, String, Value) {
        let Peak {
            usage,
            holders,
            refused_tcp,
            refused_udp,
        } = &self.peak;
        let refused = refused_tcp + refused_udp;
        // Windows does refuse single requests while nearly all ports are free. Something may
        // have taken them for a moment, but whoever holds ports now has nothing to do with it.
        let shortage = usage.percent() >= threshold;
        let udp_first = match (*refused_tcp > 0, *refused_udp > 0) {
            (true, false) => false,
            (false, true) => true,
            _ => usage.udp > usage.tcp,
        };
        let (protocol, used) = if udp_first {
            ("UDP", usage.udp)
        } else {
            ("TCP", usage.tcp)
        };
        let in_use = format!("{} of {} in use", used, DYNAMIC_PORTS);

        let top = &holders["processes"][0];
        let server = &holders["time_wait"][0];
        let most = if usage.time_wait > top["ports"].as_u64().unwrap_or(0) as usize {
            let name = match server["process"].as_str() {
                Some(name) => format!(" ({})", name),
                None => String::new(),
            };
            format!(
                ", mostly closed connections that have not expired yet, first of all to {}{}",
                server["remote"].as_str().unwrap_or("?"),
                name
            )
        } else if let Some(name) = top["name"].as_str() {
            format!(", most by {} ({})", name, top["ports"])
        } else {
            String::new()
        };
        let title = if refused > 0 && shortage {
            format!(
                "Windows had no free {} port left for a program; {} shortly after{}",
                protocol, in_use, most
            )
        } else if refused > 0 {
            let times = match refused {
                1 => "once".to_string(),
                n => format!("{} times", n),
            };
            format!(
                "Windows refused a program a {} port {}, although only {} shortly after",
                protocol, times, in_use
            )
        } else {
            format!(
                "Network ports running out ({}): {} {} ({:.0}%){}",
                fmt_duration(duration),
                protocol,
                in_use,
                usage.percent(),
                most
            )
        };
        let severity = if (refused > 0 && shortage) || usage.percent() >= Self::CRITICAL_PCT {
            "critical"
        } else {
            "warning"
        };
        let details = json!({
            "tcp_ports": usage.tcp,
            "udp_ports": usage.udp,
            "ports_available": DYNAMIC_PORTS,
            "peak_pct": (usage.percent() * 10.0).round() / 10.0,
            "refused_tcp": refused_tcp,
            "refused_udp": refused_udp,
            "time_wait_ports": usage.time_wait,
            "top_processes": holders["processes"],
            "top_time_wait": holders["time_wait"],
        });
        (severity, title, details)
    }
}

fn holders(ctx: &impl MonitorContext, usage: &PortUsage) -> Value {
    let name = |pid: u32| {
        ctx.name_for_pid(pid)
            .unwrap_or_else(|| format!("PID {}", pid))
    };
    let processes: Vec<Value> = usage
        .by_pid
        .iter()
        .take(5)
        .map(|&(pid, ports)| json!({"name": name(pid), "pid": pid, "ports": ports}))
        .collect();
    let time_wait: Vec<Value> = usage
        .by_remote
        .iter()
        .map(|r| {
            json!({
                "remote": r.remote.to_string(),
                "ports": r.ports,
                "process": r.server_pid.map(name),
            })
        })
        .collect();
    json!({"processes": processes, "time_wait": time_wait})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_are_decoded() {
        let be = |p: u16| u32::from(p.to_be());
        let ip4 = |a: [u8; 4]| u32::from_ne_bytes(a);
        let row = [
            5,
            ip4([10, 0, 0, 2]),
            be(50000),
            ip4([1, 2, 3, 4]),
            be(443),
            77,
        ];
        let e = parse_row(&row, &TCP4, true, None);
        assert_eq!((e.state, e.local_port, e.pid), (5, 50000, 77));
        assert_eq!(e.remote, Some("1.2.3.4:443".parse().unwrap()));

        let mut row = [0u32; 14];
        row[5] = be(50001);
        row[9] = u32::from_ne_bytes([0, 0, 0, 1]);
        row[11] = be(8080);
        row[12] = STATE_TIME_WAIT;
        let e = parse_row(&row, &TCP6, true, None);
        assert_eq!(e.remote, Some("[::1]:8080".parse().unwrap()));
        assert_eq!((e.state, e.local_port), (STATE_TIME_WAIT, 50001));
    }

    #[test]
    fn a_real_socket_is_found() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        let all = endpoints().expect("socket tables");
        let pid = std::process::id();
        let has = |is_tcp: bool, state: u32, port: u16| {
            all.iter().any(|e| {
                e.tcp == is_tcp && e.pid == pid && e.local_port == port && e.state == state
            })
        };
        assert!(has(false, 0, udp.local_addr().unwrap().port()));
        assert!(has(true, STATE_LISTEN, tcp.local_addr().unwrap().port()));
        let local = client.local_addr().unwrap().port();
        let connection = all
            .iter()
            .find(|e| e.tcp && e.pid == pid && e.local_port == local && e.state != STATE_BOUND);
        assert_eq!(connection.unwrap().remote, Some(tcp.local_addr().unwrap()));
    }
}
