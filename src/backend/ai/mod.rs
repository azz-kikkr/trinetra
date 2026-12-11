//! AI activity engine (experimental, `ai` feature). Standalone: it uses Trinetra's own capture and
//! service identification, with no browser extension, TLS interception or content.
//!
//! * Usage: every second the monitor tick reports each connection's app, host name and bytes;
//!   connections to catalogued AI services (cloud, or inference engines on this or another machine)
//!   are aggregated per app and service. Observed: bytes and the host name or listening process;
//!   inferred: a service identified by a port alone.
//! * Answers: the capture loop copies the headers of each frame (at most [`HEADER_COPY`] bytes)
//!   into a bounded queue; a worker keeps per-connection packet timing for AI connections and
//!   infers answers ([`detect`]). Timing, duration and counts are inferred. Tokens, models and costs
//!   are never derived from the network: they stay unknown unless native telemetry reports them.
//!   Cloud answer detection is not validated and runs only when enabled
//!   ([`set_cloud_answers`], or `TRINETRA_AI_CLOUD_ANSWERS=1`).
//!
//! Bounds: queue [`QUEUE_FRAMES`] frames; [`MAX_CONNS`] connections; [`SEGMENT_CAP`] packets per
//! connection segment; [`PREBUFFER`] packets per not-yet-identified connection; [`MAX_USAGE_KEYS`]
//! usage rows and [`RECENT_ANSWERS`] answers in memory; `ai.sqlite` pruned (see [`store`]).

pub mod catalog;
pub mod detect;
mod loopback;
mod store;
pub mod telemetry;

use catalog::{AiService, Location};
use detect::{Answer, Ev, Params, Segment};
use pcap::PacketHeader;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Bytes copied per frame: enough for link + IPv6 + TCP headers with options. Payload is not kept.
pub const HEADER_COPY: usize = 160;
pub const QUEUE_FRAMES: usize = 16_384;
pub const MAX_CONNS: usize = 2_048;
pub const SEGMENT_CAP: usize = 8_192;
pub const PREBUFFER: usize = 256;
pub const MAX_USAGE_KEYS: usize = 1_024;
pub const RECENT_ANSWERS: usize = 500;
/// A connection idle this long is forgotten (its segment is analysed first).
const IDLE_US: i64 = 120_000_000;
/// A connection the tick has not labelled within this time is treated as not AI.
const LABEL_WAIT_US: i64 = 10_000_000;

const BASIS: &str = "inferred from packet timing";

/// Local socket, remote socket, UDP.
pub type ConnKey = (IpAddr, u16, IpAddr, u16, bool);

struct Frame {
    ts_us: i64,
    link: i32,
    from_local: bool,
    /// From the loopback source: direction is decided by the engine port, not by addresses
    loopback: bool,
    len: u16,
    buf: [u8; HEADER_COPY],
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct UsageKey {
    pub app: String,
    pub service: AiService,
}

/// AI usage of one app with one service since the engine started.
#[derive(Clone, Debug, Serialize)]
pub struct Usage {
    #[serde(flatten)]
    pub key: UsageKey,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub first_unix: u64,
    pub last_unix: u64,
    /// The host name was seen in the connection (else identified by a port alone, inferred)
    pub observed: bool,
}

/// An inferred answer with what is known about who produced it.
#[derive(Clone, Debug, Serialize)]
pub struct AnswerRecord {
    pub app: String,
    pub service: AiService,
    #[serde(flatten)]
    pub answer: Answer,
    pub basis: &'static str,
    /// From a detector that is not validated for this kind of service
    pub experimental: bool,
    /// Never known from the network
    pub tokens: Option<u64>,
    pub model: Option<String>,
    pub cost: Option<f64>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Stats {
    pub frames: u64,
    pub queue_dropped: u64,
    pub conns_tracked: usize,
    pub conns_refused: u64,
    pub segments_cut: u64,
    pub events_buffered: usize,
    pub answers: u64,
    pub store_error: Option<String>,
    /// Loopback source status (engines on this machine)
    pub loopback: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Snapshot {
    pub enabled: bool,
    pub cloud_answers: bool,
    pub usage: Vec<Usage>,
    pub answers: Vec<AnswerRecord>,
    pub stats: Stats,
    pub limits: serde_json::Value,
    /// What this engine cannot see, stated rather than shown as zero
    pub notes: Vec<&'static str>,
}

#[derive(Clone)]
struct Label {
    app: String,
    service: Option<AiService>,
}

#[derive(Default)]
struct Shared {
    labels: HashMap<ConnKey, Label>,
    usage: HashMap<UsageKey, Usage>,
    usage_pending: HashMap<UsageKey, (u64, u64, bool)>,
    answers: VecDeque<AnswerRecord>,
    stats: Stats,
}

struct Engine {
    tx: SyncSender<Frame>,
    shared: Mutex<Shared>,
    frames: AtomicU64,
    dropped: AtomicU64,
    cloud_answers: AtomicBool,
}

static ENGINE: OnceLock<Engine> = OnceLock::new();

fn lock(e: &Engine) -> std::sync::MutexGuard<'_, Shared> {
    e.shared.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A private-network peer (another machine of the LAN), not this machine.
#[must_use]
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() || v.is_link_local() || (v.octets()[0] == 100 && (64..128).contains(&v.octets()[1])),
        IpAddr::V6(v) => (v.segments()[0] & 0xfe00) == 0xfc00 || (v.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn unix_us() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
}

/// Starts the engine once per process. `data_dir`: where `ai.sqlite` is written (None: memory only).
pub fn init(data_dir: Option<PathBuf>) {
    if ENGINE.get().is_some() {
        return;
    }
    let db_path = data_dir.as_ref().map(|d| d.join("ai.sqlite"));
    let (tx, rx) = sync_channel(QUEUE_FRAMES);
    let cloud = std::env::var_os("TRINETRA_AI_CLOUD_ANSWERS").is_some_and(|v| v == "1");
    if ENGINE
        .set(Engine {
            tx,
            shared: Mutex::default(),
            frames: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            cloud_answers: AtomicBool::new(cloud),
        })
        .is_ok()
    {
        let _ = std::thread::Builder::new().name("ai".into()).spawn(move || worker(&rx, data_dir));
        loopback::start();
        telemetry::otlp::start(db_path, otlp_port());
    }
}

/// Port of the in-process OTLP/HTTP receiver: `TRINETRA_OTLP_PORT`, else the OTLP default 4318.
#[must_use]
pub fn otlp_port() -> u16 {
    std::env::var("TRINETRA_OTLP_PORT").ok().and_then(|v| v.parse().ok()).unwrap_or(4318)
}

/// Enables or disables the unvalidated answer detector on cloud AI connections.
pub fn set_cloud_answers(on: bool) {
    if let Some(e) = ENGINE.get() {
        e.cloud_answers.store(on, Ordering::Relaxed);
    }
}

/// Called by the capture loop for each frame. Cheap and never blocks: one bounded copy.
pub fn tap(header: &PacketHeader, data: &[u8], link: i32, from_local: bool) {
    push(header, data, link, from_local, false);
}

fn push(header: &PacketHeader, data: &[u8], link: i32, from_local: bool, loopback: bool) {
    let Some(e) = ENGINE.get() else { return };
    e.frames.fetch_add(1, Ordering::Relaxed);
    let n = data.len().min(HEADER_COPY);
    let mut buf = [0u8; HEADER_COPY];
    buf[..n].copy_from_slice(&data[..n]);
    #[allow(clippy::useless_conversion)]
    let ts_us = i64::from(header.ts.tv_sec) * 1_000_000 + i64::from(header.ts.tv_usec);
    let f = Frame { ts_us, link, from_local, loopback, len: u16::try_from(n).unwrap_or(0), buf };
    if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = e.tx.try_send(f) {
        e.dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// Called by the monitor tick once per connection with traffic in that second.
#[allow(clippy::too_many_arguments)]
pub fn note(
    key: ConnKey,
    app: &str,
    host: Option<&str>,
    remote_private: bool,
    bytes_in: u64,
    bytes_out: u64,
    now_unix: u64,
) {
    let Some(e) = ENGINE.get() else { return };
    let (_, _, remote, rport, _) = key;
    let service = host
        .and_then(catalog::by_host)
        .or_else(|| (remote_private && !remote.is_loopback()).then(|| catalog::engine(None, rport, true)).flatten())
        .or_else(|| remote.is_loopback().then(|| catalog::engine(None, rport, false)).flatten());
    let mut s = lock(e);
    if s.labels.len() < MAX_CONNS * 4 || s.labels.contains_key(&key) {
        s.labels.insert(key, Label { app: app.to_owned(), service: service.clone() });
    }
    let Some(service) = service else { return };
    add_usage(&mut s, app, service, bytes_in, bytes_out, now_unix);
}

fn add_usage(s: &mut Shared, app: &str, service: AiService, bytes_in: u64, bytes_out: u64, now_unix: u64) {
    let observed = service.observed;
    let uk = UsageKey { app: app.to_owned(), service };
    if s.usage.len() < MAX_USAGE_KEYS || s.usage.contains_key(&uk) {
        let u = s.usage.entry(uk.clone()).or_insert_with(|| Usage {
            key: uk.clone(),
            bytes_in: 0,
            bytes_out: 0,
            first_unix: now_unix,
            last_unix: now_unix,
            observed,
        });
        u.bytes_in += bytes_in;
        u.bytes_out += bytes_out;
        u.last_unix = now_unix;
        u.observed |= observed;
        let p = s.usage_pending.entry(uk).or_default();
        p.0 += bytes_in;
        p.1 += bytes_out;
        p.2 |= observed;
    }
}

/// Current state of the engine (None when it was not started).
#[must_use]
pub fn snapshot() -> Option<Snapshot> {
    let e = ENGINE.get()?;
    let s = lock(e);
    let mut usage: Vec<Usage> = s.usage.values().cloned().collect();
    usage.sort_by_key(|u| std::cmp::Reverse(u.bytes_in + u.bytes_out));
    let mut stats = s.stats.clone();
    stats.frames = e.frames.load(Ordering::Relaxed);
    stats.queue_dropped = e.dropped.load(Ordering::Relaxed);
    Some(Snapshot {
        enabled: true,
        cloud_answers: e.cloud_answers.load(Ordering::Relaxed),
        usage,
        answers: s.answers.iter().cloned().collect(),
        stats,
        limits: serde_json::json!({
            "header_copy_bytes": HEADER_COPY, "queue_frames": QUEUE_FRAMES, "max_connections": MAX_CONNS,
            "segment_packets": SEGMENT_CAP, "prebuffer_packets": PREBUFFER, "usage_rows": MAX_USAGE_KEYS,
            "recent_answers": RECENT_ANSWERS, "store_retention_days": store::RETENTION_DAYS,
            "store_answers": store::MAX_ANSWERS, "store_usage_rows": store::MAX_USAGE,
        }),
        notes: vec![
            "answers, time to first response and durations are inferred from packet timing",
            "tokens, models and costs are unknown unless an agent or engine reports them (native telemetry)",
            "engines on this machine are seen through the loopback source (see stats.loopback); if it is unavailable they are unknown, not absent",
            "the app using an engine on this machine is read from the OS socket table (inferred; short connections may be unattributed)",
        ],
    })
}

struct Conn {
    seg: Segment,
    last_us: i64,
    first_us: i64,
    label: State,
}

enum State {
    /// Not labelled by the monitor tick yet: a short pre-buffer is kept
    Pending,
    /// Not AI, or AI that is not analysed (cloud with the unvalidated detector off)
    Ignored,
    /// Analysed; `bool`: inference engine (non-streamed answers are detected too)
    Analyse(Label, bool),
}

/// Addresses, ports and transport payload length from the copied headers. Allocation-free; only
/// link types the capture uses. Never reads payload bytes.
#[allow(clippy::many_single_char_names)]
fn decode_frame(f: &Frame) -> Option<(ConnKey, Ev)> {
    let d = &f.buf[..usize::from(f.len)];
    let be16 = |o: usize| d.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    // link layer -> (offset of the IP header, ethertype or IP version hint)
    let mut off = match f.link {
        1 => {
            let mut o = 12;
            while matches!(be16(o)?, 0x8100 | 0x88a8) {
                o += 4;
            }
            if !matches!(be16(o)?, 0x0800 | 0x86dd) {
                return None;
            }
            o + 2
        }
        0 | 108 => 4,                 // BSD loopback / Npcap loopback
        12 | 14 | 101 | 228 | 229 => 0, // raw IP
        113 => 16,                    // Linux cooked v1
        276 => 20,                    // Linux cooked v2
        _ => return None,
    };
    let (src, dst, proto, ip_payload): (IpAddr, IpAddr, u8, u32) = match d.get(off)? >> 4 {
        4 => {
            let ihl = usize::from(d[off] & 0x0f) * 4;
            let total = u32::from(be16(off + 2)?);
            if be16(off + 6)? & 0x1fff != 0 {
                return None; // non-first fragment
            }
            let a: [u8; 4] = d.get(off + 12..off + 16)?.try_into().ok()?;
            let b: [u8; 4] = d.get(off + 16..off + 20)?.try_into().ok()?;
            let r = (a.into(), b.into(), *d.get(off + 9)?, total.saturating_sub(u32::try_from(ihl).ok()?));
            off += ihl;
            r
        }
        6 => {
            let a: [u8; 16] = d.get(off + 8..off + 24)?.try_into().ok()?;
            let b: [u8; 16] = d.get(off + 24..off + 40)?.try_into().ok()?;
            let r = (a.into(), b.into(), *d.get(off + 6)?, u32::from(be16(off + 4)?));
            off += 40; // extension headers: not followed (rare for TCP/UDP flows)
            r
        }
        _ => return None,
    };
    let (sp, dp) = (be16(off)?, be16(off + 2)?);
    let (len, udp) = match proto {
        6 => (ip_payload.saturating_sub(u32::from(d.get(off + 12)? >> 4) * 4), false),
        17 => (u32::from(be16(off + 4)?).saturating_sub(8), true),
        _ => return None,
    };
    let up = if f.loopback {
        // client -> engine is upstream; the key's remote side is the engine
        let ports = catalog::engine_ports();
        if ports.contains(&dp) {
            true
        } else if ports.contains(&sp) {
            false
        } else {
            return None;
        }
    } else {
        f.from_local
    };
    let key = if up { (src, sp, dst, dp, udp) } else { (dst, dp, src, sp, udp) };
    Some((key, Ev { t_us: f.ts_us, up, len }))
}

fn apply_label(c: &mut Conn, label: Option<&Label>, cloud: bool) {
    let Some(l) = label else { return };
    c.label = match &l.service {
        Some(svc) if svc.location != Location::Cloud || cloud => State::Analyse(l.clone(), svc.location != Location::Cloud),
        _ => {
            c.seg = Segment::new();
            State::Ignored
        }
    };
}

#[allow(clippy::too_many_lines, clippy::many_single_char_names)]
fn worker(rx: &Receiver<Frame>, data_dir: Option<PathBuf>) {
    let Some(e) = ENGINE.get() else { return };
    let p = Params::default();
    let mut store = data_dir.map(|d| store::Store::open(&d.join("ai.sqlite")).map_err(|x| x.to_string()));
    if let Some(Err(err)) = &store {
        lock(e).stats.store_error = Some(err.clone());
    }
    let mut conns: HashMap<ConnKey, Conn> = HashMap::new();
    let mut procs = loopback::Procs::default();
    let mut found: Vec<(ConnKey, Answer)> = vec![];
    let mut refused = 0u64;
    let mut last_maint = Instant::now();
    let mut last_flush = Instant::now();
    let mut batch: Vec<Frame> = Vec::with_capacity(512);
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(f) => batch.push(f),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        while batch.len() < 512 {
            match rx.try_recv() {
                Ok(f) => batch.push(f),
                Err(_) => break,
            }
        }
        let cloud = e.cloud_answers.load(Ordering::Relaxed);
        {
            let mut s = lock(e);
            let now_unix = u64::try_from(unix_us() / 1_000_000).unwrap_or(0);
            for (key, ev) in batch.drain(..).filter_map(|f| decode_frame(&f)) {
                if ev.len == 0 && !conns.contains_key(&key) {
                    continue;
                }
                if !conns.contains_key(&key) && conns.len() >= MAX_CONNS {
                    refused += 1;
                    continue;
                }
                let c = conns.entry(key).or_insert_with(|| Conn { seg: Segment::new(), last_us: ev.t_us, first_us: ev.t_us, label: State::Pending });
                c.last_us = ev.t_us;
                if matches!(c.label, State::Pending) {
                    apply_label(c, s.labels.get(&key), cloud);
                }
                match &c.label {
                    State::Analyse(l, engine) => {
                        if key.2.is_loopback()
                            && let Some(svc) = &l.service
                        {
                            // the tick never sees loopback: payload bytes are counted here
                            let (bi, bo) = if ev.up { (0, u64::from(ev.len)) } else { (u64::from(ev.len), 0) };
                            add_usage(&mut s, &l.app, svc.clone(), bi, bo, now_unix);
                        }
                        for a in c.seg.push(ev, &p, *engine, SEGMENT_CAP) {
                            found.push((key, a));
                        }
                    }
                    State::Ignored => {}
                    State::Pending => {
                        if c.seg.len() < PREBUFFER {
                            c.seg.push(ev, &p, false, usize::MAX);
                        }
                    }
                }
            }
        }
        if last_maint.elapsed() >= Duration::from_secs(1) {
            last_maint = Instant::now();
            let now = unix_us();
            {
                // connections that ended before the monitor labelled them get no further packets
                let mut s = lock(e);
                for (key, c) in conns.iter_mut().filter(|(_, c)| matches!(c.label, State::Pending)) {
                    if key.2.is_loopback() && !s.labels.contains_key(key) {
                        let l = procs.label(key);
                        s.labels.insert(*key, l);
                    }
                    apply_label(c, s.labels.get(key), cloud);
                }
            }
            conns.retain(|key, c| {
                if let State::Analyse(_, engine) = &c.label {
                    for a in c.seg.poll(now, &p, *engine) {
                        found.push((*key, a));
                    }
                } else if matches!(c.label, State::Pending) && now - c.first_us > LABEL_WAIT_US {
                    c.label = State::Ignored;
                    c.seg = Segment::new();
                }
                let keep = now - c.last_us <= IDLE_US;
                if !keep && let State::Analyse(_, engine) = &c.label {
                    for a in c.seg.close(&p, *engine) {
                        found.push((*key, a));
                    }
                }
                keep
            });
            let mut s = lock(e);
            s.labels.retain(|k, _| conns.contains_key(k));
            let records: Vec<AnswerRecord> = found
                .drain(..)
                .filter_map(|(k, a)| {
                    let l = s.labels.get(&k).cloned().or_else(|| match conns.get(&k).map(|c| &c.label) {
                        Some(State::Analyse(l, _)) => Some(l.clone()),
                        _ => None,
                    })?;
                    let svc = l.service?;
                    Some(AnswerRecord {
                        app: l.app,
                        experimental: svc.location == Location::Cloud,
                        service: svc,
                        answer: a,
                        basis: BASIS,
                        tokens: None,
                        model: None,
                        cost: None,
                    })
                })
                .collect();
            s.stats.answers += records.len() as u64;
            s.stats.conns_tracked = conns.len();
            s.stats.conns_refused = refused;
            s.stats.segments_cut = conns.values().map(|c| c.seg.cuts).sum();
            s.stats.events_buffered = conns.values().map(|c| c.seg.len()).sum();
            for r in &records {
                if s.answers.len() >= RECENT_ANSWERS {
                    s.answers.pop_front();
                }
                s.answers.push_back(r.clone());
            }
            let usage: Vec<(UsageKey, u64, u64, bool)> = if last_flush.elapsed() >= Duration::from_secs(60) {
                s.usage_pending.drain().map(|(k, v)| (k, v.0, v.1, v.2)).collect()
            } else {
                vec![]
            };
            drop(s);
            if let Some(Ok(st)) = store.as_mut() {
                let mut res = if records.is_empty() { Ok(()) } else { st.add_answers(&records) };
                if last_flush.elapsed() >= Duration::from_secs(60) {
                    last_flush = Instant::now();
                    let now_unix = now / 1_000_000;
                    res = res.and_then(|()| st.add_usage(now_unix / 3600, &usage)).and_then(|()| st.prune(now_unix));
                }
                if let Err(err) = res {
                    lock(e).stats.store_error = Some(err.to_string());
                }
            } else if last_flush.elapsed() >= Duration::from_secs(60) {
                last_flush = Instant::now();
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unreachable)]
mod tests {
    use super::*;

    #[test]
    fn decodes_direction_and_payload() {
        // Ethernet + IPv4 + TCP (20-byte header) with 100 bytes of payload, from 10.0.0.2:50000 to 10.0.0.9:11434
        let mut f = vec![0u8; 14 + 20 + 20];
        f[12] = 0x08;
        let ip = &mut f[14..34];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&140u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 6;
        ip[12..16].copy_from_slice(&[10, 0, 0, 2]);
        ip[16..20].copy_from_slice(&[10, 0, 0, 9]);
        let tcp = &mut f[34..54];
        tcp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&11434u16.to_be_bytes());
        tcp[12] = 0x50;
        let mut buf = [0u8; HEADER_COPY];
        buf[..f.len()].copy_from_slice(&f);
        let fr = Frame { ts_us: 5, link: 1, from_local: true, loopback: false, len: 54, buf };
        let (k, ev) = decode_frame(&fr).unwrap_or_else(|| unreachable!());
        assert_eq!(k, ("10.0.0.2".parse().unwrap_or_else(|_| unreachable!()), 50000, "10.0.0.9".parse().unwrap_or_else(|_| unreachable!()), 11434, false));
        assert_eq!((ev.up, ev.len), (true, 100));
    }

    #[test]
    fn decodes_ipv6_udp_over_vlan() {
        let mut f = vec![0u8; 14 + 4 + 40 + 8];
        f[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        f[16..18].copy_from_slice(&0x86ddu16.to_be_bytes());
        let ip = &mut f[18..58];
        ip[0] = 0x60;
        ip[4..6].copy_from_slice(&(8u16 + 1200).to_be_bytes());
        ip[6] = 17;
        ip[23] = 1; // src ::1 style address ending in 1
        ip[39] = 2;
        let udp = &mut f[58..66];
        udp[0..2].copy_from_slice(&443u16.to_be_bytes());
        udp[2..4].copy_from_slice(&50001u16.to_be_bytes());
        udp[4..6].copy_from_slice(&(8u16 + 1200).to_be_bytes());
        let mut buf = [0u8; HEADER_COPY];
        buf[..f.len()].copy_from_slice(&f);
        let fr = Frame { ts_us: 1, link: 1, from_local: false, loopback: false, len: u16::try_from(f.len()).unwrap_or(0), buf };
        let (k, ev) = decode_frame(&fr).unwrap_or_else(|| unreachable!());
        assert_eq!((k.1, k.3, k.4, ev.up, ev.len), (50001, 443, true, false, 1200));
    }

    /// Cost per frame on the capture thread (copy + enqueue) and in the worker (decode).
    /// `cargo test --release -p sniffnet --lib --features ai ai_bench -- --ignored --nocapture`
    #[test]
    #[ignore = "micro-benchmark"]
    #[allow(clippy::print_stdout, clippy::cast_precision_loss)]
    fn ai_bench() {
        let mut f = vec![0u8; 1514];
        f[12] = 0x08;
        f[14] = 0x45;
        f[16..18].copy_from_slice(&1500u16.to_be_bytes());
        f[23] = 6;
        f[46] = 0x50;
        let (tx, rx) = sync_channel::<Frame>(QUEUE_FRAMES);
        let n = 2_000_000u32;
        let t = Instant::now();
        let mut buf = [0u8; HEADER_COPY];
        for i in 0..n {
            buf.copy_from_slice(&f[..HEADER_COPY]);
            let _ = tx.try_send(Frame { ts_us: i64::from(i), link: 1, from_local: false, loopback: false, len: 160, buf });
            if i % 8192 == 0 {
                while rx.try_recv().is_ok() {}
            }
        }
        let tap_ns = t.elapsed().as_nanos() as f64 / f64::from(n);
        let fr = Frame { ts_us: 0, link: 1, from_local: false, loopback: false, len: 160, buf };
        let t = Instant::now();
        let mut k = 0usize;
        for _ in 0..n {
            k += usize::from(decode_frame(std::hint::black_box(&fr)).is_some());
        }
        let dec_ns = t.elapsed().as_nanos() as f64 / f64::from(n);
        println!("capture thread {tap_ns:.0} ns/frame; worker decode {dec_ns:.0} ns/frame ({k} decoded); at 50k frames/s: {:.2}% + {:.2}% of one core", tap_ns * 5e4 / 1e7, dec_ns * 5e4 / 1e7);
    }
}

#[cfg(test)]
mod live_tests;
