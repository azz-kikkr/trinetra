//! Packet Laboratory backend: packet tap, header investigation ring, protocol tree, TCP/UDP
//! flow analysis, rolling capture and optional Wireshark tools.
//! OWNER: Packet engineering workstream.
//!
//! Capture modes (explicit; the default is Everyday):
//! - **Everyday**: `tap` returns at once; nothing per packet is kept.
//! - **Headers**: each frame is decoded on a worker thread; only metadata and header bytes are
//!   kept in a bounded ring ([`ring::MAX_PACKETS`], [`ring::MAX_BYTES`]); payload is dropped.
//! - **Full**: Headers plus a bounded ring of pcap files ([`capture`]), only after consent.
//!
//! `tap` runs on the capture thread: it copies the frame into a bounded queue
//! ([`QUEUE_FRAMES`] frames, [`QUEUE_BYTES`] bytes) and counts a drop when it is full.
//! Capture boundary: frames seen on the monitored (default-route) interface only, as handed
//! over by the OS after offloads; loopback isn't captured.

pub mod analysis;
pub mod capture;
pub mod decode;
pub mod filter;
pub mod ring;
pub mod tools;

use pcap::PacketHeader;
use serde::{Deserialize, Serialize};
use sniffnet_packet_parser::LinkType;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::networking::types::data_info::DataInfo;
use crate::networking::types::data_representation::DataRepr;
use crate::Protocol;

use super::Monitor;
use analysis::{Analysis, FlowKey, Note};
use capture::{Limits, Recorder, RecorderStatus, Segment};
use ring::{AppRef, Record, Ring};

/// Frames waiting for the decoder.
pub const QUEUE_FRAMES: usize = 8192;
/// Bytes waiting for the decoder.
pub const QUEUE_BYTES: usize = 32 * 1024 * 1024;
/// Bytes of each frame copied in header mode (enough for headers, DNS, a TLS hello in one
/// segment and a QUIC Initial); full mode copies the whole frame.
pub const HEADER_MODE_COPY: usize = 4096;
const FULL_MODE_COPY: usize = 256 * 1024;
const BATCH: usize = 256;
/// Most rows returned per page query.
pub const MAX_PAGE: usize = 2000;

const BOUNDARY: &str = "Packets seen on the monitored interface (the one carrying the default route) only, \
as the operating system hands them over: checksum and segmentation offload can make sizes and \
checksums differ from the wire, and loopback traffic isn't captured. Packets dropped by the \
adapter, by capture buffers or by the Laboratory queue are missing.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Mode {
    Everyday,
    Headers,
    Full,
}

impl Mode {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Headers,
            2 => Self::Full,
            _ => Self::Everyday,
        }
    }
    fn as_u8(self) -> u8 {
        match self {
            Self::Everyday => 0,
            Self::Headers => 1,
            Self::Full => 2,
        }
    }
}

struct Frame {
    header: PacketHeader,
    data: Vec<u8>,
    link_type: i32,
}

#[derive(Default)]
struct Control {
    data_dir: Option<PathBuf>,
    capture_filter: Option<String>,
    filter_changed: bool,
    recorder: Option<Recorder>,
    /// Last status of a recorder that has stopped (shown until the next start)
    last_recorder: Option<RecorderStatus>,
}

#[derive(Default)]
struct Counters {
    tapped: AtomicU64,
    queue_dropped: AtomicU64,
    filtered_out: AtomicU64,
    decoded: AtomicU64,
    malformed: AtomicU64,
    /// Frames the capture handle itself cut short (its snapshot length)
    snap_truncated: AtomicU64,
    /// Largest captured length among those frames: the effective snapshot length
    snap_len: AtomicU64,
}

struct Lab {
    mode: AtomicU8,
    tx: SyncSender<Frame>,
    queued_bytes: AtomicUsize,
    last_link_type: AtomicI32,
    counters: Counters,
    ring: Mutex<Ring>,
    control: Mutex<Control>,
    analysis: Mutex<Option<CachedAnalysis>>,
}

/// Derived analysis and the ring generation it was computed for.
type CachedAnalysis = ((u64, u64), Arc<Analysis>);

static LAB: OnceLock<Lab> = OnceLock::new();

/// Lab locks are timed like the monitor's: slow waits and long holds go to the diagnostics log.
#[track_caller]
fn lock<T>(m: &Mutex<T>) -> super::diag::Timed<'_, T> {
    super::diag::lock_named("lab", m)
}

fn lab() -> &'static Lab {
    LAB.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel(QUEUE_FRAMES);
        let _ = std::thread::Builder::new().name("lab-decoder".into()).spawn(move || worker(&rx));
        Lab {
            mode: AtomicU8::new(0),
            tx,
            queued_bytes: AtomicUsize::new(0),
            last_link_type: AtomicI32::new(decode::DLT_EN10MB),
            counters: Counters::default(),
            ring: Mutex::default(),
            control: Mutex::default(),
            analysis: Mutex::new(None),
        }
    })
}

/// Called once at start-up with the app's data folder (captures live under it).
pub fn init(data_dir: Option<PathBuf>) {
    lock(&lab().control).data_dir = data_dir;
}

/// Called by the capture loop for every captured frame, on the capture thread. Must be cheap
/// and never block: copy what the active mode needs into bounded buffers and return.
pub fn tap(header: &PacketHeader, data: &[u8], link_type: LinkType) {
    let Some(lab) = LAB.get() else { return };
    let mode = Mode::from_u8(lab.mode.load(Ordering::Relaxed));
    if mode == Mode::Everyday {
        return;
    }
    lab.counters.tapped.fetch_add(1, Ordering::Relaxed);
    if u32::try_from(data.len()).is_ok_and(|l| l < header.len) {
        lab.counters.snap_truncated.fetch_add(1, Ordering::Relaxed);
        lab.counters.snap_len.fetch_max(data.len() as u64, Ordering::Relaxed);
    }
    let copy = data.len().min(if mode == Mode::Full { FULL_MODE_COPY } else { HEADER_MODE_COPY });
    if lab.queued_bytes.load(Ordering::Relaxed) + copy > QUEUE_BYTES {
        lab.counters.queue_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let link_type = link_dlt(link_type);
    let mut h = *header;
    h.caplen = u32::try_from(copy).unwrap_or(u32::MAX);
    lab.queued_bytes.fetch_add(copy, Ordering::Relaxed);
    match lab.tx.try_send(Frame { header: h, data: data[..copy].to_vec(), link_type }) {
        Ok(()) => {}
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
            lab.queued_bytes.fetch_sub(copy, Ordering::Relaxed);
            lab.counters.queue_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub(crate) fn link_dlt(l: LinkType) -> i32 {
    match l {
        LinkType::Null(t)
        | LinkType::Ethernet(t)
        | LinkType::RawIp(t)
        | LinkType::Loop(t)
        | LinkType::IPv4(t)
        | LinkType::IPv6(t)
        | LinkType::LinuxSll(t)
        | LinkType::LinuxSll2(t)
        | LinkType::Unsupported(t) => t.0,
    }
}

fn ts_us(h: &PacketHeader) -> i64 {
    #[allow(clippy::useless_conversion)]
    let (s, u) = (i64::from(h.ts.tv_sec), i64::from(h.ts.tv_usec));
    s * 1_000_000 + u
}

/// Decoder thread: user-space BPF, decode, ring, and the recorder in full mode.
fn worker(rx: &Receiver<Frame>) {
    let mut bpf: Option<filter::Bpf> = None;
    let mut batch: Vec<Frame> = Vec::with_capacity(BATCH);
    loop {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(f) => batch.push(f),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        while batch.len() < BATCH {
            match rx.try_recv() {
                Ok(f) => batch.push(f),
                Err(_) => break,
            }
        }
        let Some(lab) = LAB.get() else { continue };
        let now = Instant::now();
        // pick up capture-filter changes
        let expr = {
            let mut c = lock(&lab.control);
            let changed = std::mem::take(&mut c.filter_changed);
            (changed, c.capture_filter.clone())
        };
        if expr.0 {
            bpf = None;
        }
        let mut records = Vec::with_capacity(batch.len());
        let mut control = lock(&lab.control);
        for f in batch.drain(..) {
            lab.queued_bytes.fetch_sub(f.data.len(), Ordering::Relaxed);
            lab.last_link_type.store(f.link_type, Ordering::Relaxed);
            if let Some(e) = &expr.1 {
                if bpf.as_ref().is_none_or(|b| b.link_type != f.link_type) {
                    bpf = filter::Bpf::compile(e, f.link_type).ok();
                }
                if bpf.as_ref().is_some_and(|b| !b.matches(&f.data)) {
                    lab.counters.filtered_out.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
            if let Some(rec) = control.recorder.as_mut() {
                rec.write(ts_us(&f.header), &f.data, f.header.len, f.link_type, now);
            }
            let d = decode::decode(&f.data, f.header.len, f.link_type);
            if d.issues & decode::ISSUE_MALFORMED != 0 {
                lab.counters.malformed.fetch_add(1, Ordering::Relaxed);
            }
            lab.counters.decoded.fetch_add(1, Ordering::Relaxed);
            records.push(Record::new(ts_us(&f.header), f.header.len, &f.data, f.link_type, d));
            // `f.data` (which held the payload) is dropped here
        }
        if let Some(rec) = control.recorder.as_mut() {
            rec.tick(now);
            if !rec.is_recording() {
                control.last_recorder = Some(rec.status());
                control.recorder = None;
                if lab.mode.load(Ordering::Relaxed) == Mode::Full.as_u8() {
                    lab.mode.store(Mode::Headers.as_u8(), Ordering::Relaxed);
                }
            }
        }
        drop(control);
        if !records.is_empty() {
            let mut ring = lock(&lab.ring);
            for r in records {
                ring.push(r);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Commands

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabStatus {
    pub mode: Mode,
    pub interface: Option<String>,
    pub capture_filter: Option<String>,
    pub retained_packets: usize,
    pub retained_bytes: usize,
    pub max_packets: usize,
    pub max_bytes: usize,
    pub evicted: u64,
    pub oldest_us: Option<i64>,
    pub newest_us: Option<i64>,
    pub tapped: u64,
    pub queue_dropped: u64,
    pub filtered_out: u64,
    pub decoded: u64,
    pub malformed: u64,
    /// Frames cut short by the capture's snapshot length, and that length (`None` if none were)
    pub snap_truncated: u64,
    pub snap_len: Option<u64>,
    /// Packets the capture reported dropped by the adapter/driver (`None` = not reported)
    pub capture_dropped_adapter: Option<u64>,
    /// Packets dropped because capture buffers were full
    pub capture_dropped_buffer: Option<u64>,
    pub recorder: Option<RecorderStatus>,
    pub captures_dir: Option<String>,
    pub boundary: &'static str,
}

fn captures_dir() -> Option<PathBuf> {
    lock(&lab().control).data_dir.as_ref().map(|d| d.join("captures"))
}

fn status_inner(interface: Option<String>, dropped: Option<(u64, u64)>) -> LabStatus {
    let lab = lab();
    let (len, bytes, evicted, oldest, newest) = {
        let r = lock(&lab.ring);
        (r.len(), r.bytes(), r.evicted, r.iter().next().map(|x| x.ts_us), r.iter().next_back().map(|x| x.ts_us))
    };
    let c = lock(&lab.control);
    let recorder = c.recorder.as_ref().map(Recorder::status).or_else(|| c.last_recorder.clone());
    let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
    LabStatus {
        mode: Mode::from_u8(lab.mode.load(Ordering::Relaxed)),
        interface,
        capture_filter: c.capture_filter.clone(),
        retained_packets: len,
        retained_bytes: bytes,
        max_packets: ring::MAX_PACKETS,
        max_bytes: ring::MAX_BYTES,
        evicted,
        oldest_us: oldest,
        newest_us: newest,
        tapped: load(&lab.counters.tapped),
        queue_dropped: load(&lab.counters.queue_dropped),
        filtered_out: load(&lab.counters.filtered_out),
        decoded: load(&lab.counters.decoded),
        malformed: load(&lab.counters.malformed),
        snap_truncated: load(&lab.counters.snap_truncated),
        snap_len: Some(load(&lab.counters.snap_len)).filter(|l| *l > 0),
        capture_dropped_adapter: dropped.map(|d| d.0),
        capture_dropped_buffer: dropped.map(|d| d.1),
        recorder,
        captures_dir: c.data_dir.as_ref().map(|d| d.join("captures").display().to_string()),
        boundary: BOUNDARY,
    }
}

/// Switches mode. Full capture requires `consent` (the UI shows the privacy warning) and
/// starts a recorder with `limits` (defaults when `None`).
///
/// # Errors
/// Missing consent, no data folder, invalid limits or low disk space.
pub fn set_mode(mode: Mode, consent: bool, limits: Option<Limits>) -> Result<(), String> {
    let lab = lab();
    let mut c = lock(&lab.control);
    if mode == Mode::Full {
        if !consent {
            return Err("Full packet capture needs your explicit consent".into());
        }
        if c.recorder.is_none() {
            let dir = c.data_dir.as_ref().ok_or("No data folder to store captures in")?.join("captures");
            let rec = Recorder::start(dir, limits.unwrap_or_default(), Box::new(capture::free_space))?;
            c.recorder = Some(rec);
            c.last_recorder = None;
        }
    } else if let Some(mut rec) = c.recorder.take() {
        rec.stop("Stopped by you");
        c.last_recorder = Some(rec.status());
    }
    lab.mode.store(mode.as_u8(), Ordering::Relaxed);
    Ok(())
}

/// Sets (or clears, with `None`/empty) the BPF capture filter applied to tapped frames.
///
/// # Errors
/// When the expression doesn't compile.
pub fn set_capture_filter(expression: Option<String>) -> Result<(), String> {
    let lab = lab();
    let expression = expression.map(|e| e.trim().to_string()).filter(|e| !e.is_empty());
    if let Some(e) = &expression {
        filter::Bpf::compile(e, lab.last_link_type.load(Ordering::Relaxed))?;
    }
    let mut c = lock(&lab.control);
    c.capture_filter = expression;
    c.filter_changed = true;
    Ok(())
}

/// Discards the retained packet headers.
pub fn clear() {
    let lab = lab();
    lock(&lab.ring).clear();
    *lock(&lab.analysis) = None;
}

/// Capture files on disk.
#[must_use]
pub fn segments() -> Vec<Segment> {
    let Some(dir) = captures_dir() else { return Vec::new() };
    let active = lock(&lab().control).recorder.as_ref().and_then(|r| r.active_path().map(PathBuf::from));
    let mut v = capture::segments(&dir);
    for s in &mut v {
        s.active = active.as_ref().and_then(|a| a.file_name()).and_then(|n| n.to_str()) == Some(s.name.as_str());
    }
    v
}

/// Protects the recent ring segments (the active one is closed first; recording continues).
///
/// # Errors
/// Nothing to save, protected cap reached, or a file operation failed.
pub fn save_recent() -> Result<usize, String> {
    let mut c = lock(&lab().control);
    let dir = c.data_dir.as_ref().ok_or("No data folder")?.join("captures");
    let cap = c
        .recorder
        .as_ref()
        .map(Recorder::limits)
        .or_else(|| c.last_recorder.as_ref().and_then(|s| s.limits))
        .unwrap_or_default()
        .protected_bytes;
    if let Some(r) = c.recorder.as_mut() {
        r.rotate_now();
    }
    capture::protect(&dir, cap, None)
}

/// Deletes all capture files Trinetra made (exports are elsewhere and untouched).
///
/// # Errors
/// While recording, or when a file can't be deleted.
pub fn delete_history() -> Result<usize, String> {
    let c = lock(&lab().control);
    if c.recorder.is_some() {
        return Err("Stop recording before deleting capture history".into());
    }
    let dir = c.data_dir.as_ref().ok_or("No data folder")?.join("captures");
    drop(c);
    capture::delete_all(&dir)
}

/// Resolves a segment name to its path (validated; must exist).
///
/// # Errors
/// Unknown or invalid name.
pub fn segment_file(name: &str) -> Result<PathBuf, String> {
    let dir = captures_dir().ok_or("No data folder")?;
    let p = capture::segment_path(&dir, name).ok_or("Invalid capture name")?;
    if p.is_file() { Ok(p) } else { Err(format!("{name} no longer exists")) }
}

/// Copies segments to `dest` (a file for one segment, a folder for several). Never inside
/// the captures folder, so exports are never deleted by Trinetra.
///
/// # Errors
/// Invalid names, a destination inside the captures folder, or a copy failure.
pub fn export(names: &[String], dest: &std::path::Path) -> Result<usize, String> {
    let dir = captures_dir().ok_or("No data folder")?;
    let canon_dir = std::fs::canonicalize(&dir).unwrap_or(dir);
    let dest_parent = if names.len() == 1 { dest.parent().unwrap_or(dest) } else { dest };
    if std::fs::canonicalize(dest_parent).is_ok_and(|p| p.starts_with(&canon_dir)) {
        return Err("Choose a location outside Trinetra's captures folder".into());
    }
    let mut n = 0;
    for name in names {
        let src = segment_file(name)?;
        let to = if names.len() == 1 { dest.to_path_buf() } else { dest.join(name) };
        std::fs::copy(&src, &to).map_err(|e| format!("Can't copy {name}: {e}"))?;
        n += 1;
    }
    Ok(n)
}

/// Asks the user where to export: a file for one segment, a folder for several. `None` when
/// cancelled.
pub async fn ask_export_destination(names: &[String]) -> Option<PathBuf> {
    let picked = if let [one] = names {
        rfd::AsyncFileDialog::new()
            .set_title("Export capture")
            .set_file_name(one.as_str())
            .add_filter("pcap capture", &["pcap"])
            .save_file()
            .await
    } else {
        rfd::AsyncFileDialog::new().set_title("Export captures to a folder").pick_folder().await
    };
    picked.map(|f| f.path().to_path_buf())
}

// ---------------------------------------------------------------------------------------------
// Queries (need the Monitor for application attribution)

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PacketQuery {
    /// Native display filter
    pub filter: String,
    pub from_us: Option<i64>,
    pub to_us: Option<i64>,
    /// Row offset within the matching packets (oldest first)
    pub offset: usize,
    pub limit: usize,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketRow {
    pub id: u64,
    pub ts_us: i64,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: &'static str,
    pub length: u32,
    pub app: Option<String>,
    pub app_id: Option<String>,
    pub info: String,
    /// Derived analysis labels for this packet
    pub notes: Vec<String>,
    pub issues: u16,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketPage {
    pub total: usize,
    pub offset: usize,
    pub rows: Vec<PacketRow>,
    /// Oldest and newest retained packet (whole ring, not just matches)
    pub retained_from_us: Option<i64>,
    pub retained_to_us: Option<i64>,
    /// Packets evicted from the ring to stay within its caps
    pub evicted: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketDetail {
    pub row: PacketRow,
    pub captured_len: u32,
    pub link_type: i32,
    /// Raw header bytes retained (hex view)
    pub header_bytes: Vec<u8>,
    pub tree: Vec<decode::Node>,
    pub notes: Vec<Note>,
    pub note_texts: Vec<String>,
    pub relative_seq: Option<u32>,
    pub relative_ack: Option<u32>,
    pub flow: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowDetail {
    pub summary: analysis::FlowSummary,
    pub packets: Vec<FlowPacket>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowPacket {
    pub id: u64,
    pub ts_us: i64,
    /// Sent from the flow's `lo` endpoint
    pub from_lo: bool,
    pub flags: Option<String>,
    pub relative_seq: Option<u32>,
    pub relative_ack: Option<u32>,
    pub segment_len: Option<u32>,
    pub window: Option<u16>,
    pub length: u32,
    pub notes: Vec<String>,
}

fn current_analysis(ring: &Ring) -> Arc<Analysis> {
    let lab = lab();
    let generation = ring.generation();
    let mut cache = lock(&lab.analysis);
    if let Some((g, a)) = cache.as_ref()
        && *g == generation
    {
        return Arc::clone(a);
    }
    let a = Arc::new(analysis::analyze(ring.iter()));
    *cache = Some((generation, Arc::clone(&a)));
    a
}

fn row(r: &Record, a: &Analysis) -> PacketRow {
    let d = &r.decoded;
    let ports = d.ports();
    PacketRow {
        id: r.id,
        ts_us: r.ts_us,
        src: d.src_ip().map(|i| i.to_string()),
        dst: d.dst_ip().map(|i| i.to_string()),
        src_port: ports.map(|p| p.0),
        dst_port: ports.map(|p| p.1),
        protocol: d.protocol(),
        length: r.wire_len,
        app: r.app.as_ref().map(|x| x.name.clone()),
        app_id: r.app.as_ref().map(|x| x.id.clone()),
        info: decode::info(d),
        notes: a.notes.get(&r.id).map_or_default(|n| n.iter().map(analysis::note_text).collect()),
        issues: d.issues,
    }
}

type Tuple = (IpAddr, u16, IpAddr, u16, bool);

impl Monitor {
    /// Fills in the application for retained packets whose connection is still known.
    fn lab_attribute(&self, ring: &mut Ring) {
        let s = self.lock();
        let mut apps: HashMap<Tuple, Arc<AppRef>> = HashMap::new();
        for (k, v) in &s.info_traffic.map {
            let (Some(sp), Some(dp)) = (k.src_port, k.dst_port) else { continue };
            let tcp = match k.protocol {
                Protocol::Tcp => true,
                Protocol::Udp => false,
                _ => continue,
            };
            let program = &v.program;
            if matches!(program, crate::networking::types::program::Program::Unknown) {
                continue;
            }
            let app = Arc::new(AppRef { id: super::program_id(program), name: super::display_name(program) });
            apps.insert((k.src_ip, sp, k.dst_ip, dp, tcp), Arc::clone(&app));
            apps.insert((k.dst_ip, dp, k.src_ip, sp, tcp), app);
        }
        drop(s);
        if apps.is_empty() {
            return;
        }
        for r in ring.iter_mut().filter(|r| r.app.is_none()) {
            let d = &r.decoded;
            let (Some(src), Some(dst), Some((sp, dp))) = (d.src_ip(), d.dst_ip(), d.ports()) else { continue };
            if let Some(a) = apps.get(&(src, sp, dst, dp, d.tcp().is_some())) {
                r.app = Some(Arc::clone(a));
            }
        }
    }

    /// Capture-loop drops as reported by pcap: (by adapter, by buffer).
    fn lab_dropped(&self) -> Option<(u64, u64)> {
        let s = self.lock();
        let d = s.info_traffic.dropped_packets?;
        let repr = DataRepr::packets(false);
        let tot = DataInfo::default();
        Some((
            u64::try_from(d.by_adapter(repr, tot)).unwrap_or(u64::MAX),
            u64::try_from(d.by_sniffnet(repr, tot)).unwrap_or(u64::MAX),
        ))
    }

    #[must_use]
    pub fn lab_status(&self) -> LabStatus {
        let interface = self.lock().interface.clone();
        status_inner(interface, self.lab_dropped())
    }

    /// One page of retained packets matching the display filter and time range.
    ///
    /// # Errors
    /// When the display filter is invalid.
    pub fn lab_packets(&self, q: &PacketQuery) -> Result<PacketPage, String> {
        let expr = filter::parse(&q.filter)?;
        let lab = lab();
        let mut ring = lock(&lab.ring);
        self.lab_attribute(&mut ring);
        let a = current_analysis(&ring);
        let limit = q.limit.clamp(1, MAX_PAGE);
        let mut total = 0;
        let mut rows = Vec::new();
        for r in ring.iter() {
            if q.from_us.is_some_and(|f| r.ts_us < f) || q.to_us.is_some_and(|t| r.ts_us >= t) {
                continue;
            }
            if let Some(e) = &expr {
                let notes = a.notes.get(&r.id).map_or(&[][..], Vec::as_slice);
                let ctx = filter::Ctx { app: r.app.as_ref().map(|x| (x.id.as_str(), x.name.as_str())), notes };
                if !filter::eval(e, r, &ctx) {
                    continue;
                }
            }
            if total >= q.offset && rows.len() < limit {
                rows.push(row(r, &a));
            }
            total += 1;
        }
        Ok(PacketPage {
            total,
            offset: q.offset,
            rows,
            retained_from_us: ring.iter().next().map(|r| r.ts_us),
            retained_to_us: ring.iter().next_back().map(|r| r.ts_us),
            evicted: ring.evicted,
        })
    }

    /// Full detail of one retained packet.
    #[must_use]
    pub fn lab_packet(&self, id: u64) -> Option<PacketDetail> {
        let lab = lab();
        let mut ring = lock(&lab.ring);
        self.lab_attribute(&mut ring);
        let a = current_analysis(&ring);
        let r = ring.get(id)?;
        let notes = a.notes.get(&id).cloned().unwrap_or_default();
        let rel = a.relative.get(&id).copied().unwrap_or_default();
        Some(PacketDetail {
            row: row(r, &a),
            captured_len: r.cap_len,
            link_type: r.link_type,
            header_bytes: r.header_bytes.to_vec(),
            tree: decode::tree(&r.decoded),
            note_texts: notes.iter().map(analysis::note_text).collect(),
            notes,
            relative_seq: rel.0,
            relative_ack: rel.1,
            flow: FlowKey::of(r).map(|(k, _)| k.id()),
        })
    }

    /// TCP and UDP flows in the retained packets, most recent first.
    #[must_use]
    pub fn lab_flows(&self) -> Vec<analysis::FlowSummary> {
        let lab = lab();
        let mut ring = lock(&lab.ring);
        self.lab_attribute(&mut ring);
        let a = current_analysis(&ring);
        let mut v: Vec<analysis::FlowSummary> = a.flows.values().cloned().collect();
        v.sort_by_key(|x| std::cmp::Reverse(x.last_us));
        v.truncate(MAX_PAGE);
        v
    }

    /// One flow with its packets and derived analysis.
    #[must_use]
    pub fn lab_flow(&self, id: &str) -> Option<FlowDetail> {
        let key = FlowKey::parse(id)?;
        let lab = lab();
        let ring = lock(&lab.ring);
        let a = current_analysis(&ring);
        let summary = a.flows.get(&key)?.clone();
        let packets = ring
            .iter()
            .filter_map(|r| {
                let (k, from_lo) = FlowKey::of(r)?;
                (k == key).then_some((r, from_lo))
            })
            .take(MAX_PAGE)
            .map(|(r, from_lo)| {
                let t = r.decoded.tcp();
                let rel = a.relative.get(&r.id).copied().unwrap_or_default();
                FlowPacket {
                    id: r.id,
                    ts_us: r.ts_us,
                    from_lo,
                    flags: t.map(|t| decode::tcp_flags_text(t.flags)),
                    relative_seq: rel.0,
                    relative_ack: rel.1,
                    segment_len: t.map(|t| t.segment_len).or_else(|| r.decoded.udp_payload_len().map(u32::from)),
                    window: t.map(|t| t.window),
                    length: r.wire_len,
                    notes: a.notes.get(&r.id).map_or_default(|n| n.iter().map(analysis::note_text).collect()),
                }
            })
            .collect();
        Some(FlowDetail { summary, packets })
    }
}

#[cfg(test)]
mod tests;
