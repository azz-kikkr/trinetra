//! Flow-level process attribution shared by all platform collectors.
//!
//! A platform collector (Windows: ETW; Linux: eBPF, outgoing TCP) observes socket activity with the
//! owning process and records it in a [`FlowTable`] keyed by protocol + both socket endpoints.
//! `ProgramLookup` correlates captured flows against this table (confirmed attribution) and
//! falls back to the existing port-based `listeners` lookup (inferred attribution).

#[cfg(target_os = "linux")]
#[cfg_attr(test, allow(dead_code))]
pub mod ebpf;
#[cfg(windows)]
#[cfg_attr(test, allow(dead_code))]
mod etw;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use listeners::Process;
use sniffnet_packet_parser::Protocol;

use crate::networking::types::address_port_pair::AddressPortPair;

/// How a connection's owning process was determined.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Confidence {
    /// Kernel socket event matched on protocol, both endpoints, time and PID.
    Confirmed,
    /// Port-based socket-table lookup (may be stale or ambiguous).
    Inferred,
    /// Owner not determined.
    #[default]
    Unknown,
}

impl Confidence {
    pub fn symbol(self) -> &'static str {
        match self {
            Confidence::Confirmed => "✓",
            Confidence::Inferred => "~",
            Confidence::Unknown => "?",
        }
    }
}

/// Attribution attached to a connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Attribution {
    pub confidence: Confidence,
    pub pid: Option<u32>,
}

impl Attribution {
    pub fn confirmed(pid: u32) -> Self {
        Self {
            confidence: Confidence::Confirmed,
            pid: Some(pid),
        }
    }

    pub fn inferred(pid: u32) -> Self {
        Self {
            confidence: Confidence::Inferred,
            pid: Some(pid),
        }
    }
}

/// Transport protocol + unordered pair of socket endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    tcp: bool,
    a: SocketAddr,
    b: SocketAddr,
}

impl FlowKey {
    pub fn new(tcp: bool, x: SocketAddr, y: SocketAddr) -> Self {
        let x = SocketAddr::new(unmap(x.ip()), x.port());
        let y = SocketAddr::new(unmap(y.ip()), y.port());
        let (a, b) = if x <= y { (x, y) } else { (y, x) };
        Self { tcp, a, b }
    }

    pub fn from_pair(key: &AddressPortPair) -> Option<Self> {
        let tcp = match key.protocol {
            Protocol::Tcp => true,
            Protocol::Udp => false,
            _ => return None,
        };
        Some(Self::new(
            tcp,
            SocketAddr::new(key.src_ip, key.src_port?),
            SocketAddr::new(key.dst_ip, key.dst_port?),
        ))
    }
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

// filled only by platform collectors (ETW on Windows, eBPF on Linux)
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
struct FlowEntry {
    process: Process,
    first_seen: Instant,
    last_seen: Instant,
    closed: bool,
}

/// Max distance between kernel observation and captured activity for a match.
const MATCH_WINDOW: Duration = Duration::from_secs(30);
/// Entries idle for longer are purged.
#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
const RETENTION: Duration = Duration::from_secs(300);

/// Socket activity observed by a platform collector.
#[derive(Default)]
pub struct FlowTable {
    flows: Mutex<HashMap<FlowKey, FlowEntry>>,
}

impl FlowTable {
    #[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
    /// Record socket activity (send/receive/connect/accept) or a disconnect.
    pub fn record(&self, key: FlowKey, process: Process, closed: bool) {
        let now = Instant::now();
        let Ok(mut flows) = self.flows.lock() else {
            return;
        };
        if flows.len() > 50_000 {
            flows.retain(|_, e| now.duration_since(e.last_seen) < RETENTION);
        }
        match flows.get_mut(&key) {
            // same 5-tuple reused by another process after a close: replace
            Some(e) if e.process.pid == process.pid || !e.closed => {
                e.last_seen = now;
                e.closed |= closed;
                if e.process.pid != process.pid {
                    e.process = process;
                }
            }
            _ => {
                flows.insert(
                    key,
                    FlowEntry {
                        process,
                        first_seen: now,
                        last_seen: now,
                        closed,
                    },
                );
            }
        }
    }

    /// Owner of the flow, if kernel activity for these endpoints overlaps `activity` in time.
    pub fn lookup(&self, key: &FlowKey, activity: Instant) -> Option<Process> {
        let flows = self.flows.lock().ok()?;
        let e = flows.get(key)?;
        let overlaps =
            e.last_seen + MATCH_WINDOW >= activity && e.first_seen <= activity + MATCH_WINDOW;
        overlaps.then(|| e.process.clone())
    }
}

/// State of the platform collector.
#[derive(Clone, Debug)]
#[cfg_attr(test, allow(dead_code))]
pub enum CollectorStatus {
    Active(&'static str),
    Unavailable(String),
}

/// Platform collector, started once per process on first use.
#[cfg_attr(test, allow(dead_code))]
pub fn collector() -> &'static (Option<Arc<FlowTable>>, CollectorStatus) {
    static COLLECTOR: OnceLock<(Option<Arc<FlowTable>>, CollectorStatus)> = OnceLock::new();
    COLLECTOR.get_or_init(|| {
        #[cfg(windows)]
        {
            let table = Arc::new(FlowTable::default());
            match etw::start(table.clone()) {
                Ok(()) => (Some(table), CollectorStatus::Active("ETW Kernel-Network")),
                Err(e) => (None, CollectorStatus::Unavailable(e)),
            }
        }
        #[cfg(target_os = "linux")]
        {
            let table = Arc::new(FlowTable::default());
            match ebpf::start(table.clone()) {
                Ok(()) => (Some(table), CollectorStatus::Active("eBPF (outgoing TCP connections)")),
                Err(e) => (None, CollectorStatus::Unavailable(e)),
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            (
                None,
                CollectorStatus::Unavailable("no kernel collector on this platform".into()),
            )
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn proc(pid: u32) -> Process {
        Process {
            pid,
            name: format!("p{pid}"),
            path: String::new(),
        }
    }

    #[test]
    fn flow_key_is_direction_independent() {
        let x: SocketAddr = "10.0.0.1:5000".parse().unwrap();
        let y: SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(FlowKey::new(true, x, y), FlowKey::new(true, y, x));
        assert_ne!(FlowKey::new(true, x, y), FlowKey::new(false, x, y));
    }

    #[test]
    fn lookup_matches_only_overlapping_activity() {
        let t = FlowTable::default();
        let k = FlowKey::new(
            true,
            "10.0.0.1:5000".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        );
        t.record(k, proc(42), false);
        assert_eq!(t.lookup(&k, Instant::now()).map(|p| p.pid), Some(42));
        let stale = Instant::now() + Duration::from_secs(120);
        assert!(t.lookup(&k, stale).is_none());
        let other = FlowKey::new(
            true,
            "10.0.0.1:5001".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
        );
        assert!(t.lookup(&other, Instant::now()).is_none());
    }

    #[test]
    fn closed_flow_reused_by_other_process_is_replaced() {
        let t = FlowTable::default();
        let k = FlowKey::new(
            false,
            "10.0.0.1:5353".parse().unwrap(),
            "224.0.0.251:5353".parse().unwrap(),
        );
        t.record(k, proc(1), true);
        t.record(k, proc(2), false);
        assert_eq!(t.lookup(&k, Instant::now()).map(|p| p.pid), Some(2));
    }
}
