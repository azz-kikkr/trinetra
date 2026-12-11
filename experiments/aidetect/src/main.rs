//! Standalone AI activity detector (experiment).
//!
//! Sensor: live capture (Npcap/libpcap) on the default-route interface and, when present, the
//! loopback adapter (local inference ports only). Packets are decoded with Trinetra's own decoder
//! (`src/backend/packets/decode.rs`, including its QUIC Initial parser) and attributed to a process
//! with the same `listeners` socket-table lookup Trinetra uses when ETW is unavailable (inferred).
//! Host names come from TLS/QUIC ClientHello SNI, observed DNS answers and the OS DNS cache.
//! Payload is read only by the decoder for handshake metadata and then discarded; only per-packet
//! timing, direction, payload length and TCP flags are kept, in memory and in a bounded local file.
//!
//! Detector: per connection, an upload burst (a request) followed by a downstream stream of many
//! separate small bursts is counted as one streamed answer; timing gives time to first response
//! data and response duration. Everything it reports is INFERRED from packet timing.

mod backend {
    #[path = "../../../../src/backend/quic.rs"]
    pub mod quic;
    pub mod packets {
        #[path = "../../../../../src/backend/packets/decode.rs"]
        pub mod decode;
    }
}
mod detect;

use backend::packets::decode::{self, AppProto, Net, Transport};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Most packet events written per run (bounded file: ~30 bytes each, about 30 MB).
const MAX_EVENTS: u64 = 1_000_000;
/// Most connections held in memory; idle ones are moved to flows_closed.jsonl (bounded too).
const MAX_FLOWS: usize = 20_000;
/// A connection idle this long is closed out of memory.
const FLOW_IDLE_US: i64 = 120_000_000;
/// Most closed connections written per run.
const MAX_CLOSED: u64 = 200_000;
/// Most host-name entries remembered (IP -> name).
const MAX_HOSTS: usize = 50_000;
/// Snapshot length: enough for a ClientHello / QUIC Initial; payload is discarded after decoding.
const SNAPLEN: i32 = 2048;

#[derive(Deserialize)]
struct Catalog {
    host: Vec<HostRule>,
    local: Vec<LocalRule>,
}
#[derive(Deserialize)]
struct HostRule {
    service: String,
    kind: String,
    domains: Vec<String>,
}
#[derive(Deserialize)]
struct LocalRule {
    service: String,
    process: Vec<String>,
    ports: Vec<u16>,
}
/// Trinetra's general service catalogue (non-AI names, used only to label negatives).
#[derive(Deserialize)]
struct Services {
    rule: Vec<ServiceRule>,
}
#[derive(Deserialize)]
struct ServiceRule {
    name: String,
    domains: Vec<String>,
}

fn suffix_match<'a>(host: &str, rules: impl Iterator<Item = (&'a str, &'a str)>) -> Option<&'a str> {
    rules
        .filter(|(_, d)| host == *d || host.strip_suffix(*d).is_some_and(|p| p.ends_with('.')))
        .max_by_key(|(_, d)| d.len())
        .map(|(n, _)| n)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Key {
    udp: bool,
    local: SocketAddr,
    remote: SocketAddr,
}

#[derive(Serialize, Clone, Default)]
pub struct Flow {
    pub id: u64,
    pub proto: &'static str,
    pub local: String,
    pub remote: String,
    pub host: Option<String>,
    pub host_source: Option<&'static str>,
    pub ech: bool,
    pub alpn: Vec<String>,
    pub quic: bool,
    pub service: Option<String>,
    pub ai_kind: Option<String>,
    pub ai_basis: Option<String>,
    pub pid: Option<u32>,
    pub process: Option<String>,
    pub process_basis: Option<&'static str>,
    pub first_us: i64,
    pub last_us: i64,
    pub pkts_up: u64,
    pub pkts_down: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub loopback: bool,
}

struct State {
    flows: HashMap<Key, Flow>,
    by_ip_host: HashMap<IpAddr, (String, &'static str)>,
    events: BufWriter<File>,
    events_written: u64,
    events_dropped: u64,
    next_id: u64,
    catalog: Catalog,
    services: Services,
    local_ips: HashSet<IpAddr>,
    all_flows: bool,
    closed: BufWriter<File>,
    closed_written: u64,
    flows_refused: u64,
}

impl State {
    fn ai_for_host(&self, host: &str) -> Option<(String, String)> {
        let rules = self.catalog.host.iter().flat_map(|r| r.domains.iter().map(move |d| (r.service.as_str(), d.as_str())));
        let svc = suffix_match(host, rules)?;
        let kind = self.catalog.host.iter().find(|r| r.service == svc).map(|r| r.kind.clone()).unwrap_or_default();
        Some((svc.to_string(), kind))
    }
    fn service_for_host(&self, host: &str) -> Option<String> {
        let rules = self.services.rule.iter().flat_map(|r| r.domains.iter().map(move |d| (r.name.as_str(), d.as_str())));
        suffix_match(host, rules).map(str::to_string)
    }
    fn set_host(&mut self, key: Key, host: String, source: &'static str) {
        let ai = self.ai_for_host(&host);
        let svc = self.service_for_host(&host);
        if let Some(f) = self.flows.get_mut(&key) {
            f.host = Some(host);
            f.host_source = Some(source);
            if let Some((s, k)) = ai {
                f.service = Some(s);
                f.ai_kind = Some(k);
                f.ai_basis = Some(format!("host name ({source})"));
            } else if f.ai_kind.is_none() {
                f.service = svc;
            }
        }
    }
}

fn payload_len(d: &decode::Decoded) -> u32 {
    let ip_payload = match d.net.as_ref() {
        Some(Net::V4 { total_len, header_len, .. }) => u32::from(*total_len).saturating_sub(u32::from(*header_len)),
        Some(Net::V6 { payload_len, header_len, .. }) => {
            u32::from(*payload_len).saturating_sub(u32::from(header_len.saturating_sub(40)))
        }
        _ => return 0,
    };
    match d.transport.as_ref() {
        Some(Transport::Tcp(t)) => ip_payload.saturating_sub(u32::from(t.header_len)),
        Some(Transport::Udp { length, .. }) => u32::from(length.saturating_sub(8)),
        _ => 0,
    }
}

fn default_local_ip() -> Option<IpAddr> {
    // connect() on UDP sends nothing; it only selects the route and source address.
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    Some(s.local_addr().ok()?.ip())
}

/// OS DNS cache (Windows, no admin): queried name -> addresses. Covers connections opened before capture.
fn os_dns_cache() -> Vec<(IpAddr, String)> {
    #[cfg(windows)]
    {
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "Get-DnsClientCache | ? { $_.Type -in 1,28 } | % { \"$($_.Entry) $($_.Data)\" }"])
            .output();
        if let Ok(o) = out {
            return String::from_utf8_lossy(&o.stdout)
                .lines()
                .filter_map(|l| {
                    let mut it = l.split_whitespace();
                    let name = it.next()?.trim_end_matches('.').to_lowercase();
                    let ip: IpAddr = it.next()?.parse().ok()?;
                    Some((ip, name))
                })
                .collect();
        }
    }
    Vec::new()
}

/// Socket table -> process, refreshed on demand (rate-limited). Same source as Trinetra's fallback.
struct Procs {
    table: HashMap<(bool, u16), (u32, String)>,
    listening: HashMap<u16, (u32, String)>,
    at: Option<Instant>,
}
impl Procs {
    fn refresh(&mut self) {
        if self.at.is_some_and(|t| t.elapsed() < Duration::from_millis(500)) {
            return;
        }
        self.at = Some(Instant::now());
        if let Ok(all) = listeners::get_all() {
            self.table.clear();
            self.listening.clear();
            for l in all {
                let udp = matches!(l.protocol, listeners::Protocol::UDP);
                let v = (l.process.pid, l.process.name.clone());
                if !udp && l.state.to_string() == "LISTEN" {
                    self.listening.insert(l.socket.port(), v.clone());
                }
                self.table.insert((udp, l.socket.port()), v);
            }
        }
    }
}

struct Pkt {
    ts_us: i64,
    data: Vec<u8>,
    wire: u32,
    link: i32,
    loopback: bool,
}

fn capture_thread(dev: pcap::Device, filter: Option<String>, tx: SyncSender<Pkt>, stop: Arc<AtomicBool>, loopback: bool, stats: Arc<Mutex<Vec<String>>>, queue_drops: Arc<AtomicU64>, breaks: Arc<Mutex<Vec<pcap::BreakLoop>>>) {
    let name = dev.name.clone();
    let cap = pcap::Capture::from_device(dev).and_then(|c| c.snaplen(SNAPLEN).promisc(false).immediate_mode(true).timeout(200).open());
    let mut cap = match cap {
        Ok(c) => c,
        Err(e) => {
            stats.lock().unwrap().push(format!("{name}: open failed: {e}"));
            return;
        }
    };
    if let Some(f) = &filter {
        if let Err(e) = cap.filter(f, true) {
            stats.lock().unwrap().push(format!("{name}: filter failed: {e}"));
            return;
        }
    }
    breaks.lock().unwrap().push(cap.breakloop_handle());
    let link = cap.get_datalink().0;
    while !stop.load(Ordering::Relaxed) {
        match cap.next_packet() {
            Ok(p) => {
                let ts = p.header.ts.tv_sec as i64 * 1_000_000 + p.header.ts.tv_usec as i64;
                let pkt = Pkt { ts_us: ts, data: p.data.to_vec(), wire: p.header.len, link, loopback };
                if tx.try_send(pkt).is_err() {
                    queue_drops.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(pcap::Error::TimeoutExpired) => {}
            Err(_) if stop.load(Ordering::Relaxed) => break,
            Err(e) => {
                stats.lock().unwrap().push(format!("{name}: {e}"));
                break;
            }
        }
    }
    if let Ok(s) = cap.stats() {
        stats.lock().unwrap().push(format!("{name}: received {} dropped {} if_dropped {}", s.received, s.dropped, s.if_dropped));
    }
}

fn process_packet(st: &mut State, procs: &mut Procs, p: &Pkt) {
    let d = decode::decode(&p.data, p.wire, p.link);
    let (Some(src), Some(dst), Some((sp, dp))) = (d.src_ip(), d.dst_ip(), d.ports()) else { return };
    let udp = d.is_udp();
    // DNS answers: queried name -> addresses
    if let Some(AppProto::Dns(dns)) = &d.app {
        if dns.response {
            if let Some((q, _)) = dns.questions.first() {
                let q = q.trim_end_matches('.').to_lowercase();
                for a in &dns.answers {
                    if let Ok(ip) = a.data.parse::<IpAddr>() {
                        if st.by_ip_host.len() < MAX_HOSTS || st.by_ip_host.contains_key(&ip) {
                            st.by_ip_host.insert(ip, (q.clone(), "DNS answer"));
                        }
                    }
                }
            }
        }
        return;
    }
    // Direction: on the network interface, "up" = sent by this machine. On loopback both ends are
    // local; "up" = towards the server port (engine port from the catalogue, or a listening socket).
    let server = |port: u16| port == 11500 || st.catalog.local.iter().any(|l| l.ports.contains(&port)) || procs.listening.contains_key(&port);
    let up = if p.loopback { server(dp) && !server(sp) || (server(dp) && server(sp) && dp < sp) } else { st.local_ips.contains(&src) };
    let (local, remote) = if up { (SocketAddr::new(src, sp), SocketAddr::new(dst, dp)) } else { (SocketAddr::new(dst, dp), SocketAddr::new(src, sp)) };
    let key = Key { udp, local, remote };
    let len = payload_len(&d);
    let flags = d.tcp().map_or(0, |t| t.flags);
    let new = !st.flows.contains_key(&key);
    if new {
        if st.flows.len() >= MAX_FLOWS {
            st.flows_refused += 1;
            return;
        }
        st.next_id += 1;
        let mut f = Flow {
            id: st.next_id,
            proto: if udp { "udp" } else { "tcp" },
            local: local.to_string(),
            remote: remote.to_string(),
            first_us: p.ts_us,
            loopback: p.loopback,
            ..Flow::default()
        };
        procs.refresh();
        if let Some((pid, name)) = procs.table.get(&(udp, local.port())) {
            f.pid = Some(*pid);
            f.process = Some(name.clone());
            f.process_basis = Some("socket table by local port (inferred)");
        }
        // local inference engines: by the process listening on the remote port, else by port number
        if p.loopback || is_private(remote.ip()) {
            let listener = if p.loopback { procs.listening.get(&remote.port()).map(|(_, n)| n.to_lowercase()) } else { None };
            for l in &st.catalog.local {
                let by_proc = listener.as_ref().is_some_and(|n| l.process.iter().any(|x| n.trim_end_matches(".exe") == x.as_str()));
                if by_proc || l.ports.contains(&remote.port()) {
                    f.service = Some(format!("{} ({})", l.service, if p.loopback { "this machine" } else { "other host" }));
                    f.ai_kind = Some("local".into());
                    f.ai_basis = Some(if by_proc { format!("listening process {}", listener.clone().unwrap_or_default()) } else { format!("port {} only (inferred)", remote.port()) });
                    break;
                }
            }
        }
        st.flows.insert(key, f);
        if let Some((h, s)) = st.by_ip_host.get(&remote.ip()).cloned() {
            st.set_host(key, h, s);
        }
    }
    // SNI from ClientHello (TCP) or QUIC Initial
    let hello = match &d.app {
        Some(AppProto::Tls(t)) => t.hello.as_ref(),
        Some(AppProto::Quic(q)) => q.hello.as_ref(),
        _ => None,
    };
    if let Some(h) = hello.filter(|h| h.handshake_type == 1) {
        if let Some(f) = st.flows.get_mut(&key) {
            f.ech |= h.ech;
            f.alpn = h.alpn.clone();
            f.quic |= matches!(d.app, Some(AppProto::Quic(_)));
        }
        if let Some(sni) = h.sni.clone() {
            let sni = sni.to_lowercase();
            if st.by_ip_host.len() < MAX_HOSTS || st.by_ip_host.contains_key(&remote.ip()) {
                st.by_ip_host.insert(remote.ip(), (sni.clone(), "SNI (other connection)"));
            }
            st.set_host(key, sni, "SNI");
        }
    }
    if matches!(d.app, Some(AppProto::Quic(_))) {
        if let Some(f) = st.flows.get_mut(&key) {
            f.quic = true;
        }
    }
    let Some(f) = st.flows.get_mut(&key) else { return };
    f.last_us = p.ts_us;
    if up {
        f.pkts_up += 1;
        f.bytes_up += u64::from(len);
    } else {
        f.pkts_down += 1;
        f.bytes_down += u64::from(len);
    }
    let keep = len > 0 || flags & (decode::TCP_SYN | decode::TCP_FIN | decode::TCP_RST) != 0;
    if keep && (st.all_flows || f.ai_kind.is_some()) {
        if st.events_written < MAX_EVENTS {
            let _ = writeln!(st.events, "{},{},{},{},{}", p.ts_us, f.id, if up { 'u' } else { 'd' }, len, flags & 0x7);
            st.events_written += 1;
        } else {
            st.events_dropped += 1;
        }
    }
}

fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_loopback() || (v.octets()[0] == 100 && (64..128).contains(&v.octets()[1])),
        IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// (CPU seconds, peak working set bytes) of this process, read via PowerShell (no unsafe code).
fn self_usage() -> (f64, u64) {
    let pid = std::process::id();
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &format!("$p = Get-Process -Id {pid}; \"$($p.TotalProcessorTime.TotalSeconds) $($p.PeakWorkingSet64)\"")])
        .output();
    out.ok()
        .and_then(|o| {
            let t = String::from_utf8_lossy(&o.stdout).to_string();
            let mut it = t.split_whitespace();
            Some((it.next()?.replace(',', ".").parse().ok()?, it.next()?.parse().ok()?))
        })
        .unwrap_or((f64::NAN, 0))
}

/// Writes the connection list atomically (temp file + rename), so a run that is killed keeps it.
fn write_flows(st: &mut State, out: &Path, all_flows: bool, now_us: i64) -> Result<(), String> {
    st.events.flush().map_err(|e| e.to_string())?;
    // close idle connections out of memory
    let idle: Vec<Key> = st.flows.iter().filter(|(_, f)| now_us - f.last_us > FLOW_IDLE_US).map(|(k, _)| *k).collect();
    for k in idle {
        if let Some(f) = st.flows.remove(&k) {
            if (all_flows || f.ai_kind.is_some()) && st.closed_written < MAX_CLOSED {
                writeln!(st.closed, "{}", serde_json::to_string(&f).unwrap()).map_err(|e| e.to_string())?;
                st.closed_written += 1;
            }
        }
    }
    st.closed.flush().map_err(|e| e.to_string())?;
    let tmp = out.join("flows.jsonl.tmp");
    let mut fw = BufWriter::new(File::create(&tmp).map_err(|e| e.to_string())?);
    for f in st.flows.values() {
        if all_flows || f.ai_kind.is_some() {
            writeln!(fw, "{}", serde_json::to_string(f).unwrap()).map_err(|e| e.to_string())?;
        }
    }
    fw.flush().map_err(|e| e.to_string())?;
    drop(fw);
    std::fs::rename(&tmp, out.join("flows.jsonl")).map_err(|e| e.to_string())
}

fn capture(seconds: u64, out: &Path, all_flows: bool) -> Result<(), String> {
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let local_ip = default_local_ip().ok_or("no default route")?;
    let devs = pcap::Device::list().map_err(|e| format!("pcap: {e} (is Npcap installed?)"))?;
    let main = devs.iter().find(|d| d.addresses.iter().any(|a| a.addr == local_ip)).cloned().ok_or("no capture device has the default-route address")?;
    let lo = devs.iter().find(|d| d.name.to_lowercase().contains("loopback")).cloned();
    let mut local_ips: HashSet<IpAddr> = main.addresses.iter().map(|a| a.addr).collect();
    local_ips.insert("127.0.0.1".parse().unwrap());
    local_ips.insert("::1".parse().unwrap());
    let catalog: Catalog = toml::from_str(include_str!("../ai_catalog.toml")).map_err(|e| e.to_string())?;
    let services: Services = toml::from_str(include_str!("../../../resources/services.toml")).map_err(|e| e.to_string())?;
    let ports: Vec<String> = catalog.local.iter().flat_map(|l| l.ports.iter().map(|p| format!("tcp port {p}"))).chain(std::iter::once("tcp port 11500".into())).collect();
    let mut st = State {
        flows: HashMap::new(),
        by_ip_host: HashMap::new(),
        events: BufWriter::new(File::create(out.join("events.csv")).map_err(|e| e.to_string())?),
        events_written: 0,
        events_dropped: 0,
        next_id: 0,
        catalog,
        services,
        local_ips,
        all_flows,
        closed: BufWriter::new(File::create(out.join("flows_closed.jsonl")).map_err(|e| e.to_string())?),
        closed_written: 0,
        flows_refused: 0,
    };
    let cache = os_dns_cache();
    for (ip, name) in cache {
        st.by_ip_host.entry(ip).or_insert((name, "OS DNS cache"));
    }
    let dns_cache_entries = st.by_ip_host.len();
    let mut procs = Procs { table: HashMap::new(), listening: HashMap::new(), at: None };
    procs.refresh();
    let (tx, rx): (SyncSender<Pkt>, Receiver<Pkt>) = sync_channel(65_536);
    let stop = Arc::new(AtomicBool::new(false));
    let cstats = Arc::new(Mutex::new(Vec::new()));
    let qdrops = Arc::new(AtomicU64::new(0));
    let mut threads = vec![];
    let breaks = Arc::new(Mutex::new(Vec::new()));
    {
        let (tx, stop, cs, qd, dev, br) = (tx.clone(), stop.clone(), cstats.clone(), qdrops.clone(), main.clone(), breaks.clone());
        threads.push(std::thread::Builder::new().stack_size(16 << 20).spawn(move || capture_thread(dev, None, tx, stop, false, cs, qd, br)).expect("spawn"));
    }
    if let Some(dev) = lo.clone() {
        let (tx, stop, cs, qd, br) = (tx.clone(), stop.clone(), cstats.clone(), qdrops.clone(), breaks.clone());
        let f = ports.join(" or ");
        threads.push(std::thread::Builder::new().stack_size(16 << 20).spawn(move || capture_thread(dev, Some(f), tx, stop, true, cs, qd, br)).expect("spawn"));
    }
    drop(tx);
    eprintln!("[aidetect] capturing {}s on {} ({}) + loopback: {}; OS DNS cache entries {dns_cache_entries}; output {}", seconds, main.desc.clone().unwrap_or_default(), local_ip, lo.is_some(), out.display());
    let t0 = Instant::now();
    let (cpu0, _) = self_usage();
    let mut pkts = 0u64;
    let mut last_dns = Instant::now();
    let mut last_beat = Instant::now();
    let mut last_save = Instant::now();
    while t0.elapsed() < Duration::from_secs(seconds) {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(p) => {
                pkts += 1;
                process_packet(&mut st, &mut procs, &p);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if last_save.elapsed() > Duration::from_secs(30) {
            last_save = Instant::now();
            let now_us = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_micros() as i64);
            write_flows(&mut st, out, all_flows, now_us)?;
        }
        if last_beat.elapsed() > Duration::from_secs(5) {
            last_beat = Instant::now();
            eprintln!("[aidetect] {:.0}s packets {pkts} flows {} ai {}", t0.elapsed().as_secs_f64(), st.flows.len(), st.flows.values().filter(|f| f.ai_kind.is_some()).count());
        }
        if last_dns.elapsed() > Duration::from_secs(60) {
            last_dns = Instant::now();
            for (ip, name) in os_dns_cache() {
                st.by_ip_host.entry(ip).or_insert((name, "OS DNS cache"));
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    for b in breaks.lock().unwrap().iter() {
        b.breakloop();
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(p) => {
                pkts += 1;
                process_packet(&mut st, &mut procs, &p);
            }
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
    eprintln!("[aidetect] drained; writing output");
    let stuck = threads.iter().filter(|t| !t.is_finished()).count();
    if stuck > 0 {
        cstats.lock().unwrap().push(format!("{stuck} capture thread(s) did not stop within 3 s; their pcap counters are missing"));
    }
    write_flows(&mut st, out, all_flows, i64::MIN / 2)?;  // final: keep everything in flows.jsonl
    let (cpu1, peak) = self_usage();
    let wall = t0.elapsed().as_secs_f64();
    let stats = serde_json::json!({
        "seconds": wall, "packets": pkts, "flows": st.flows.len(), "ai_flows": st.flows.values().filter(|f| f.ai_kind.is_some()).count(),
        "flows_without_host": st.flows.values().filter(|f| f.host.is_none() && !f.loopback).count(),
        "events_written": st.events_written, "events_dropped_cap": st.events_dropped,
        "flows_closed_to_disk": st.closed_written, "flows_refused_cap": st.flows_refused,
        "limits": {"max_events": MAX_EVENTS, "max_flows_in_memory": MAX_FLOWS, "flow_idle_s": FLOW_IDLE_US / 1_000_000, "max_closed": MAX_CLOSED, "max_hosts": MAX_HOSTS, "queue_packets": 65_536, "snaplen": SNAPLEN}, "queue_drops": qdrops.load(Ordering::Relaxed),
        "capture": *cstats.lock().unwrap(), "cpu_s": cpu1 - cpu0, "cpu_pct_one_core": 100.0 * (cpu1 - cpu0) / wall, "peak_rss_mb": peak as f64 / 1048576.0,
        "loopback": lo.is_some(), "os_dns_cache_entries": dns_cache_entries,
    });
    std::fs::write(out.join("stats.json"), serde_json::to_string_pretty(&stats).unwrap()).map_err(|e| e.to_string())?;
    eprintln!("{stats}");
    Ok(())
}

// pcap 2.5 pulls windows-sys 0.36, whose bundled import library resolves WaitOnAddress and
// WakeByAddressAll to vertdll.dll (the VBS enclave runtime); std's lock waits then crash with an
// access violation on the first contended lock. Declaring them as raw-dylib imports from the API set
// (as newer windows-sys does for Trinetra) makes the linker bind the correct DLL. Never called directly.
#[cfg(windows)]
#[link(name = "api-ms-win-core-synch-l1-2-0", kind = "raw-dylib")]
unsafe extern "system" {
    fn WaitOnAddress(address: *const core::ffi::c_void, compare: *const core::ffi::c_void, size: usize, ms: u32) -> i32;
    fn WakeByAddressAll(address: *const core::ffi::c_void);
}

fn main() {
    #[cfg(windows)]
    std::hint::black_box((WaitOnAddress as usize, WakeByAddressAll as usize));
    // The decoder needs more stack than the 1 MB Windows main thread has (Trinetra runs it on a spawned thread too).
    let h = std::thread::Builder::new().name("aidetect".into()).stack_size(16 << 20).spawn(real_main).expect("spawn");
    if h.join().is_err() {
        std::process::exit(2);
    }
}

fn real_main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let res = match args.get(1).map(String::as_str) {
        Some("capture") => {
            let secs = arg("--seconds").and_then(|s| s.parse().ok()).unwrap_or(60).min(4 * 3600);
            let out = arg("--out").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("aidetect-run"));
            capture(secs, &out, args.iter().any(|a| a == "--all-flows")).and_then(|()| detect::run(&out, &detect::Params::from_args(&args), args.iter().any(|a| a == "--shape-only")))
        }
        Some("detect") => {
            let dir = PathBuf::from(args.get(2).cloned().unwrap_or_default());
            detect::run(&dir, &detect::Params::from_args(&args), args.iter().any(|a| a == "--shape-only"))
        }
        _ => Err("usage: aidetect capture --seconds N --out DIR [--all-flows] | aidetect detect DIR [--shape-only] [--gap S] [--min-bursts N] ...".into()),
    };
    if let Err(e) = res {
        eprintln!("aidetect: {e}");
        std::process::exit(1);
    }
}
