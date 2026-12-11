//! UI-independent monitoring backend: starts the existing capture engine and exposes
//! typed, serialisable summaries (applications, destinations, connections).
//! Used by the Tauri presentation layer; the Iced UI shares [`spawn_engine`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub mod accounting;
#[cfg(feature = "ai")]
pub mod ai;
pub mod activity;
pub mod atlas;
pub mod browser;
pub mod diag;
pub mod evidence;
pub mod history;
pub mod intel;
pub mod names;
pub mod packets;
pub mod quic;
pub mod services;

use async_channel::Receiver;
use serde::Serialize;

use crate::gui::types::filters::Filters;
use crate::mmdb::asn::ASN_MMDB;
use crate::mmdb::country::COUNTRY_MMDB;
use crate::mmdb::types::mmdb_reader::{MmdbReader, MmdbReaders};
use crate::networking::attribution::{CollectorStatus, Confidence};
use crate::networking::capture::{BackendTrafficMessage, spawn_capture_thread};
use crate::networking::types::capture_context::{CaptureContext, CaptureSource};
use crate::networking::types::data_info::DataInfo;
use crate::networking::types::data_representation::DataRepr;
use crate::networking::types::host::{Host, HostMessage};
use crate::networking::types::info_traffic::InfoTraffic;
use crate::networking::types::ip_blacklist::IpBlacklist;
use crate::networking::types::my_device::MyDevice;
use crate::networking::types::program::Program;
use crate::networking::types::program_icon::ProgramIcon;
use crate::networking::types::program_lookup::{ProgramLookup, get_picon, lookup_program};
use crate::networking::types::address_port_pair::AddressPortPair;
use crate::networking::types::traffic_direction::TrafficDirection;

/// Seconds of bandwidth history kept for the timeline.
const TIMELINE_LEN: usize = 120;
/// A connection counts as active if it carried data within this window.
const ACTIVE_SECS: u64 = 10;
/// Connections idle for longer are dropped; their traffic stays in [`history`].
const CONNECTION_RETAIN: Duration = Duration::from_mins(10);
/// Overview lists cover this recent window.
const RECENT_SECS: u64 = 3600;
/// Bytes of connections whose process is still being looked up wait this long before being
/// recorded as unattributed.
const ATTRIBUTION_GRACE: Duration = Duration::from_secs(5);
/// Resolved addresses kept beyond those of live connections (the engine clears its own table at
/// a lower bound, so evicted addresses are resent; missing ones fall back to a local lookup).
const MAX_RESOLVED: usize = 32_768;
/// Browser observations count as evidence for a connection from this long before it started
/// until this long after its last activity.
const BROWSER_EVIDENCE_BEFORE: Duration = Duration::from_mins(5);
const BROWSER_EVIDENCE_AFTER: Duration = Duration::from_mins(1);

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Handles returned by [`spawn_engine`].
pub struct Engine {
    pub rx: Receiver<BackendTrafficMessage>,
    pub freeze_tx: tokio::sync::broadcast::Sender<()>,
    pub program_lookup: Option<ProgramLookup>,
}

/// Spawn the capture thread and, where supported, the process/icon lookup threads.
#[must_use]
pub fn spawn_engine(
    cap_id: usize,
    capture_source: &CaptureSource,
    capture_context: CaptureContext,
    mmdb_readers: MmdbReaders,
    ip_blacklist: IpBlacklist,
    filters: Filters,
    favorite_programs: Vec<Program>,
) -> Engine {
    let (tx, rx) = async_channel::unbounded();
    let (freeze_tx, freeze_rx) = tokio::sync::broadcast::channel(1_048_575);
    let freeze_rx2 = freeze_tx.subscribe();
    spawn_capture_thread(
        cap_id,
        capture_source.clone(),
        capture_context,
        mmdb_readers,
        ip_blacklist,
        filters,
        tx,
        (freeze_rx, freeze_rx2),
    );
    let program_lookup = capture_source.supports_programs().then(|| {
        let (port_tx, port_rx) = std::sync::mpsc::channel();
        let (program_tx, program_rx) = std::sync::mpsc::channel();
        let _ = thread::Builder::new()
            .name("thread_lookup_program".to_string())
            .spawn(move || lookup_program(&port_rx, &program_tx));
        let (icon_key_tx, icon_key_rx) = std::sync::mpsc::channel();
        let (picon_tx, picon_rx) = std::sync::mpsc::channel();
        let _ = thread::Builder::new()
            .name("thread_get_picon".to_string())
            .spawn(move || get_picon(&icon_key_rx, &picon_tx, favorite_programs));
        ProgramLookup::new(port_tx, program_rx, icon_key_tx, picon_rx)
    });
    Engine {
        rx,
        freeze_tx,
        program_lookup,
    }
}

/// Device carrying the default route (no packets are sent), else libpcap's default device.
pub fn default_device() -> Option<MyDevice> {
    let devices = pcap::Device::list().unwrap_or_default();
    route_ip()
        .and_then(|ip| {
            devices
                .iter()
                .find(|d| d.addresses.iter().any(|a| a.addr == ip))
                .cloned()
        })
        .or_else(|| pcap::Device::lookup().ok().flatten())
        .map(MyDevice::from_pcap_device)
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum MonitorState {
    Starting,
    Running,
    /// Capture could not start (e.g. missing driver or permissions); see `message`.
    Failed,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AppKind {
    Process,
    /// TCP/UDP traffic whose owning process could not be determined
    Unattributed,
    /// Traffic without a process owner (ARP, ICMP, IGMP)
    System,
}

/// Bytes per second / bytes.
#[derive(Serialize, Clone, Copy, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Bandwidth {
    pub rate_in: u64,
    pub rate_out: u64,
    pub total_in: u64,
    pub total_out: u64,
}

impl Bandwidth {
    fn from_data(d: &DataInfo) -> Self {
        let n = |v: u128| u64::try_from(v).unwrap_or(u64::MAX);
        Self {
            rate_in: n(d.incoming_data(DataRepr::bytes(true))),
            rate_out: n(d.outgoing_data(DataRepr::bytes(true))),
            total_in: n(d.incoming_data(DataRepr::bytes(false))),
            total_out: n(d.outgoing_data(DataRepr::bytes(false))),
        }
    }
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AppSummary {
    /// Stable identifier: executable path (else name), `unattributed` or `system`
    pub id: String,
    pub name: String,
    pub path: String,
    pub kind: AppKind,
    /// Key for [`Monitor::icon`], if the app has an executable
    pub icon_key: Option<String>,
    pub bandwidth: Bandwidth,
    pub connections: usize,
    pub active_connections: usize,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct NowSnapshot {
    pub state: MonitorState,
    pub message: Option<String>,
    pub interface: Option<String>,
    /// Process attribution source and whether kernel-confirmed attribution is active
    pub attribution: String,
    pub kernel_attribution: bool,
    /// How services are identified, or why they can't be
    pub service_identification: String,
    pub bandwidth: Bandwidth,
    /// Oldest first: [incoming, outgoing] bytes per second
    pub timeline: Vec<[u64; 2]>,
    pub apps: Vec<AppSummary>,
    pub paused: bool,
    /// Display names of every app in the history, including ones not active now
    pub app_names: Vec<(String, String)>,
    /// Set when history can't be saved to disk
    pub history_error: Option<String>,
    /// Services and networks of the last hour
    pub services: Vec<history::ServiceTotal>,
    pub networks: Vec<history::NetworkTotal>,
    /// Periods with nothing recorded since launch (newest last; `to` is None while ongoing)
    pub capture_gaps: Vec<CaptureGap>,
}

/// A period when capture wasn't recording (the interface changed or disappeared). Interface
/// byte counters (bandwidth accounting) keep counting through it.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CaptureGap {
    pub from: u64,
    pub to: Option<u64>,
    pub reason: String,
    pub resumed_on: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DestinationSummary {
    pub address: IpAddr,
    /// Reverse-DNS name if resolved, otherwise the address
    pub host: String,
    pub organisation: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub connections: usize,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSummary {
    /// Stable identifier: protocol, source and destination
    pub id: String,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub outgoing: bool,
    pub bytes: u64,
    pub packets: u64,
    pub pid: Option<u32>,
    /// Server name from this connection's TLS handshake or a preceding DNS answer
    pub hostname: Option<String>,
    /// "tls", "quic" or "dns"
    pub hostname_source: Option<&'static str>,
    /// DNS alias chain (CNAMEs) for the hostname
    pub hostname_aliases: Vec<String>,
    /// Why the handshake revealed no server name, when it was observed but gave none
    pub handshake_note: Option<String>,
    /// Recognised service (such as `YouTube`) or website (registrable domain)
    pub service_name: Option<String>,
    /// "high", "medium" or "unknown" (see [`services::Identification`])
    pub service_confidence: &'static str,
    pub service_evidence: String,
    /// Content delivery network seen in the hostname or its aliases
    pub cdn: Option<&'static str>,
    /// The process belongs to Trinetra itself (e.g. the `WebView2` runtime it hosts)
    pub own_process: bool,
    pub attribution: &'static str,
    /// How the owning process was determined, in plain words
    pub attribution_source: &'static str,
    pub remote_address: IpAddr,
    pub remote_host: String,
    pub remote_organisation: String,
    /// Autonomous system number of the remote address (empty if unknown)
    pub remote_asn: String,
    /// Protocol conventionally served on the port (e.g. "https"); not a service identification
    pub port_protocol: String,
    pub seconds_since_activity: u64,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AppDetail {
    pub app: AppSummary,
    /// Traffic by service within the history window (empty name: unidentified)
    pub services: Vec<history::ServiceTotal>,
    /// Traffic by network (autonomous system) within the history window
    pub networks: Vec<history::NetworkTotal>,
    /// Remote addresses of recent connections
    pub destinations: Vec<DestinationSummary>,
    /// Connections active within the last few minutes
    pub connections: Vec<ConnectionSummary>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ServiceDetail {
    pub service: history::ServiceTotal,
    /// Apps that used the service: (app id, bytes)
    pub apps: Vec<(String, u64)>,
    pub networks: Vec<history::NetworkTotal>,
    /// Browser websites whose pages or requests belong to the service
    pub websites: Vec<browser::WebsiteSummary>,
}

/// Local facts about one remote address: bundled databases and this computer's own connections.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct LocalIntel {
    pub address: IpAddr,
    pub asn: String,
    pub organisation: String,
    /// DB-IP Lite network block (derived from routing data when the database was built)
    pub geolite_network: Option<String>,
    /// Server names seen for connections to this address, with their source ("tls", "quic", "dns")
    pub hostnames: Vec<(String, &'static str)>,
    /// Transport protocol and remote port of connections, e.g. "UDP 443 (https)"
    pub transports: Vec<String>,
    pub interface: Option<String>,
    /// Local addresses this computer used to reach it (chosen by its routing table)
    pub local_addresses: Vec<IpAddr>,
    pub apps: Vec<String>,
}

/// Activity since a point in time, for the Overview.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// Interface totals (all traffic, including what no app or service is known for)
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// [hour start, bytes in, bytes out]
    pub hourly: Vec<[u64; 3]>,
    pub apps: Vec<(String, u64)>,
    /// Display names of apps seen in earlier sessions
    pub app_names: Vec<(String, String)>,
    pub services: Vec<history::ServiceTotal>,
    pub networks: Vec<history::NetworkTotal>,
    /// Traffic from executables in the Windows directory and from the system itself
    pub windows_bytes: u64,
    /// Traffic whose process couldn't be identified
    pub unattributed_app_bytes: u64,
    /// Traffic for which no service could be identified
    pub unidentified_service_bytes: u64,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct HistorySnapshot {
    pub retention_hours: u64,
    pub bucket_seconds: u64,
    pub periods: Vec<history::Period>,
}

struct State {
    phase: MonitorState,
    message: Option<String>,
    interface: Option<String>,
    info_traffic: InfoTraffic,
    program_lookup: Option<ProgramLookup>,
    addresses_resolved: HashMap<IpAddr, (String, Host)>,
    timeline: VecDeque<[u64; 2]>,
    last_interval: DataInfo,
    evidence: Arc<Mutex<evidence::Evidence>>,
    evidence_error: Option<String>,
    history: history::History,
    /// Per-connection bytes held back while the owning process is looked up
    unattributed: HashMap<AddressPortPair, (u64, u64, Instant)>,
    history_error: Option<String>,
    /// Per-second activity for Packet River and Glance (UX workstream)
    activity: activity::Activity,
    /// Toggles the engine's capture on and off (each send flips it)
    freeze_tx: Option<tokio::sync::broadcast::Sender<()>>,
    paused: Arc<AtomicBool>,
    /// Periods when nothing was recorded (network or VPN changes, lost interface), this session
    gaps: VecDeque<CaptureGap>,
    /// Shared with the companion listener: host/address observations from the browser
    browser: Arc<Mutex<browser::BrowserActivity>>,
}

/// Live monitoring session on the default interface.
pub struct Monitor {
    state: Arc<Mutex<State>>,
    browser: Arc<Mutex<browser::BrowserActivity>>,
    browser_error: Option<String>,
}

/// Held for the life of the process by the instance that writes the databases.
static WRITER_LOCK: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();

/// Takes the exclusive writer lock of `dir` (a lock on `writer.lock`, released by the OS when the
/// file is closed or the process ends: never stale after a crash). Retries for up to 5 s: a
/// previous instance may still be exiting, and on Windows another program (antivirus, backup,
/// indexer) can hold the file open for a moment, which must not disable recording for a session.
///
/// # Errors
/// When another process holds it, or the file can't be opened, for the whole retry period.
pub fn acquire_writer_lock(dir: &std::path::Path) -> Result<std::fs::File, String> {
    acquire_writer_lock_within(dir, Duration::from_secs(5))
}

fn acquire_writer_lock_within(dir: &std::path::Path, patience: Duration) -> Result<std::fs::File, String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + patience;
    loop {
        let attempt = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(dir.join("writer.lock"))
            .map_err(|e| e.to_string())
            .and_then(|f| match f.try_lock() {
                Ok(()) => Ok(f),
                Err(std::fs::TryLockError::WouldBlock) => Err("another Trinetra process is already recording".into()),
                Err(std::fs::TryLockError::Error(e)) => Err(e.to_string()),
            });
        match attempt {
            Ok(f) => return Ok(f),
            Err(e) if Instant::now() >= deadline => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Releases what must not outlive the app: on Linux, the privileged capture helpers. Call it
/// when the app is about to exit; capture stops.
pub fn shutdown() {
    accounting::shutdown();
    #[cfg(target_os = "linux")]
    crate::networking::capture_helper::stop_all();
}

impl Monitor {
    /// Start ordinary monitoring on the interface carrying the default route.
    #[must_use]
    pub fn start(data_dir: Option<PathBuf>) -> Self {
        diag::init(data_dir.clone());
        // One writer per data folder: only the process holding the writer lock saves history and
        // bandwidth accounting. The app is single-instance; this also covers a second process
        // that gets past that (another build, a race), which would otherwise count every byte
        // twice. The OS releases the lock when the process ends, even after a crash.
        let (data_dir, writer_error) = match data_dir {
            Some(dir) => match acquire_writer_lock(&dir) {
                Ok(lock) => {
                    let _ = WRITER_LOCK.set(lock);
                    (Some(dir), None)
                }
                Err(e) => {
                    diag::event(&format!("not saving history or bandwidth: {e}"));
                    (None, Some(format!("History and bandwidth aren't saved by this window: {e}")))
                }
            },
            None => (None, None),
        };
        packets::init(data_dir.clone());
        #[cfg(feature = "ai")]
        ai::init(data_dir.clone());
        // interface byte counters: independent of capture, its own thread and database
        accounting::start(data_dir.clone());
        let (history, history_error) = match data_dir.map(|d| d.join("history.sqlite")) {
            Some(path) => match history::History::open(&path, unix_now()) {
                Ok(h) => (h, None),
                Err(e) => (history::History::default(), Some(format!("History isn't saved: {e}"))),
            },
            None => (history::History::default(), writer_error),
        };
        let paused = Arc::new(AtomicBool::new(false));
        let browser: Arc<Mutex<browser::BrowserActivity>> = Arc::default();
        let state = Arc::new(Mutex::new(State {
            phase: MonitorState::Starting,
            message: None,
            interface: None,
            info_traffic: InfoTraffic::default(),
            program_lookup: None,
            addresses_resolved: HashMap::new(),
            timeline: VecDeque::new(),
            last_interval: DataInfo::default(),
            evidence: Arc::default(),
            evidence_error: None,
            history,
            unattributed: HashMap::new(),
            history_error,
            activity: activity::Activity::default(),
            freeze_tx: None,
            paused: Arc::clone(&paused),
            gaps: VecDeque::new(),
            browser: Arc::clone(&browser),
        }));
        let worker_state = state.clone();
        let _ = thread::Builder::new()
            .name("monitor".to_string())
            .spawn(move || run(&worker_state));
        // The browser companion is retired (v0.3): its listener runs only when explicitly enabled
        // for development with TRINETRA_BROWSER_COMPANION=1. Services are identified from network
        // evidence (DNS, TLS, QUIC, addresses and ASNs) alone.
        let browser_error = if std::env::var_os("TRINETRA_BROWSER_COMPANION").is_some_and(|v| v == "1") {
            browser::listen(Arc::clone(&browser), Arc::clone(&paused)).err().map(|e| e.to_string())
        } else {
            None
        };
        Self {
            state,
            browser,
            browser_error,
        }
    }

    /// Website activity reported by the browser companion, with bytes measured from captured
    /// Firefox connections to the addresses each website's tabs used.
    #[must_use]
    pub fn browser(&self) -> browser::BrowserSnapshot {
        let mut snapshot = self
            .browser
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot();
        if self.browser_error.is_some() {
            snapshot.connected = false;
        }
        let mut sites_by_address: HashMap<IpAddr, Vec<usize>> = HashMap::new();
        for (i, w) in snapshot.websites.iter().enumerate() {
            for a in w.first_party.iter().chain(&w.third_party).flat_map(|h| &h.addresses) {
                let sites = sites_by_address.entry(*a).or_default();
                if !sites.contains(&i) {
                    sites.push(i);
                }
            }
        }
        let s = self.lock();
        for (k, v) in &s.info_traffic.map {
            if browser::browser_of_process(names::stem(&v.program.label())).is_none() {
                continue;
            }
            let remote = if v.traffic_direction == TrafficDirection::Outgoing { k.dst_ip } else { k.src_ip };
            let bytes = u64::try_from(v.bytes).unwrap_or(u64::MAX);
            match sites_by_address.get(&remote).map(Vec::as_slice) {
                Some([only]) => snapshot.websites[*only].measured_bytes += bytes,
                Some(several) => {
                    for i in several {
                        snapshot.websites[*i].shared_bytes += bytes;
                    }
                }
                None => {}
            }
        }
        snapshot
    }

    /// AI activity engine state (None when built without the `ai` feature or not started).
    #[cfg(feature = "ai")]
    #[must_use]
    pub fn ai(&self) -> Option<ai::Snapshot> {
        ai::snapshot()
    }

    /// Writes the open history bucket now (call before the app exits; otherwise up to a minute
    /// of detailed history would be lost).
    pub fn flush_history(&self) {
        self.lock().history.flush(unix_now(), true);
    }

    /// The monitor-state lock, timed: slow waits and long holds go to the diagnostics log.
    #[track_caller]
    fn lock(&self) -> diag::Timed<'_, State> {
        diag::lock(&self.state)
    }

    #[must_use]
    pub fn now(&self) -> NowSnapshot {
        let s = self.lock();
        let recent = history::Filter {
            since: unix_now().saturating_sub(RECENT_SECS),
            ..history::Filter::default()
        };
        let (attribution, kernel_attribution) = match s.program_lookup.as_ref() {
            Some(pl) => match &pl.collector_status {
                CollectorStatus::Active(name) => (format!("{name} (confirmed)"), true),
                CollectorStatus::Unavailable(why) => {
                    (format!("Socket table only — {why}"), false)
                }
            },
            None => ("Not available for this capture source".to_string(), false),
        };
        let mut bandwidth = Bandwidth::from_data(&s.info_traffic.tot_data_info);
        let interval = Bandwidth::from_data(&s.last_interval);
        bandwidth.rate_in = interval.total_in;
        bandwidth.rate_out = interval.total_out;
        let mut apps = app_summaries(&s);
        apps.sort_by_key(|a| {
            std::cmp::Reverse((
                a.bandwidth.rate_in + a.bandwidth.rate_out,
                a.bandwidth.total_in + a.bandwidth.total_out,
            ))
        });
        NowSnapshot {
            state: s.phase,
            message: s.message.clone(),
            interface: s.interface.clone(),
            attribution,
            kernel_attribution,
            service_identification: match &s.evidence_error {
                Some(e) => format!("unavailable ({e})"),
                None => "DNS answers and TLS server names seen on this interface".to_string(),
            },
            bandwidth,
            timeline: s.timeline.iter().copied().collect(),
            apps,
            paused: s.paused.load(Ordering::Relaxed),
            app_names: s
                .history
                .app_meta()
                .iter()
                .map(|(id, (name, _, _))| (id.clone(), name.clone()))
                .collect(),
            history_error: s.history_error.clone(),
            services: s.history.services(recent),
            networks: s.history.networks(recent),
            capture_gaps: s.gaps.iter().cloned().collect(),
        }
    }

    /// Stops or resumes capture, service evidence and the browser companion.
    pub fn set_paused(&self, paused: bool) {
        diag::note_paused(paused);
        let mut s = self.lock();
        if s.paused.swap(paused, Ordering::Relaxed) != paused {
            if let Some(tx) = &s.freeze_tx {
                let _ = tx.send(());
            }
            s.history.flush(unix_now(), true);
            s.last_interval = DataInfo::default();
        }
    }

    /// Forgets all recorded history, in memory and on disk.
    pub fn delete_history(&self) {
        self.lock().history.delete_all();
    }

    /// Daily summary since `since` (unix seconds, e.g. local midnight).
    #[must_use]
    pub fn summary(&self, since: u64) -> Summary {
        let s = self.lock();
        let f = history::Filter {
            since,
            ..history::Filter::default()
        };
        let periods = s.history.periods(f);
        let mut hourly: Vec<[u64; 3]> = Vec::new();
        for p in &periods {
            let hour = p.start - p.start % 3600;
            match hourly.last_mut() {
                Some(h) if h[0] == hour => {
                    h[1] += p.bytes_in;
                    h[2] += p.bytes_out;
                }
                _ => hourly.push([hour, p.bytes_in, p.bytes_out]),
            }
        }
        let apps = s.history.apps(f);
        let meta = s.history.app_meta();
        let windows: u64 = apps
            .iter()
            .filter(|(id, _)| id == "system" || meta.get(id).is_some_and(|(_, _, windows)| *windows))
            .map(|(_, b)| b)
            .sum();
        let services = s.history.services(f);
        Summary {
            bytes_in: periods.iter().map(|p| p.bytes_in).sum(),
            bytes_out: periods.iter().map(|p| p.bytes_out).sum(),
            hourly,
            unattributed_app_bytes: apps.iter().filter(|(id, _)| id == "unattributed").map(|(_, b)| b).sum(),
            windows_bytes: windows,
            unidentified_service_bytes: services
                .iter()
                .filter(|x| x.name.is_empty())
                .map(|x| x.bytes_in + x.bytes_out)
                .sum(),
            app_names: apps
                .iter()
                .filter_map(|(id, _)| meta.get(id).map(|(name, _, _)| (id.clone(), name.clone())))
                .collect(),
            apps,
            services,
            networks: s.history.networks(f),
        }
    }

    /// Services within the history window.
    #[must_use]
    pub fn services(&self) -> Vec<history::ServiceTotal> {
        self.lock().history.services(history::Filter::default())
    }

    /// One service: its apps, networks and browser websites. `name` is empty for unidentified traffic.
    #[must_use]
    pub fn service_detail(&self, name: &str) -> Option<ServiceDetail> {
        let s = self.lock();
        let f = history::Filter {
            service: Some(name),
            ..history::Filter::default()
        };
        let service = s.history.services(f).into_iter().next()?;
        let apps = s.history.apps(f);
        let networks = s.history.networks(f);
        drop(s);
        let websites = self
            .browser()
            .websites
            .into_iter()
            .filter(|w| {
                !name.is_empty()
                    && (w.service == Some(name)
                        || w.first_party.iter().chain(&w.third_party).any(|h| h.service == Some(name)))
            })
            .collect();
        Some(ServiceDetail {
            service,
            apps,
            networks,
            websites,
        })
    }

    /// Local intelligence about `address` from recent connections and bundled databases.
    #[must_use]
    pub fn intel(&self, address: IpAddr) -> LocalIntel {
        let s = self.lock();
        let (asn, organisation) = s.addresses_resolved.get(&address).map_or_else(
            || (String::new(), String::new()),
            |(_, h)| (h.asn.code.clone(), h.asn.name.clone()),
        );
        let ev = s.evidence.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut intel = LocalIntel {
            address,
            asn,
            organisation,
            geolite_network: intel::geolite_network(address),
            hostnames: Vec::new(),
            transports: Vec::new(),
            interface: s.interface.clone(),
            local_addresses: Vec::new(),
            apps: Vec::new(),
        };
        for (k, v) in &s.info_traffic.map {
            let outgoing = v.traffic_direction == TrafficDirection::Outgoing;
            let (local, remote) = if outgoing {
                ((k.src_ip, k.src_port), (k.dst_ip, k.dst_port))
            } else {
                ((k.dst_ip, k.dst_port), (k.src_ip, k.src_port))
            };
            if remote.0 != address {
                continue;
            }
            if let Some(h) = ev.hostname(local, remote, started_at(v)) {
                let source = match h.source {
                    evidence::HostnameSource::Tls => "tls",
                    evidence::HostnameSource::Quic => "quic",
                    evidence::HostnameSource::Dns => "dns",
                    evidence::HostnameSource::Browser => "browser",
                };
                if !intel.hostnames.iter().any(|(n, _)| *n == h.name) {
                    intel.hostnames.push((h.name, source));
                }
            }
            let port = remote.1.map_or_else(String::new, |p| format!(" {p} ({})", v.service));
            let transport = format!("{}{port}", k.protocol);
            if !intel.transports.contains(&transport) {
                intel.transports.push(transport);
            }
            if !intel.local_addresses.contains(&local.0) {
                intel.local_addresses.push(local.0);
            }
            let app = program_id(&v.program);
            if !intel.apps.contains(&app) {
                intel.apps.push(app);
            }
        }
        intel
    }

    /// Networks within the history window.
    #[must_use]
    pub fn networks(&self) -> Vec<history::NetworkTotal> {
        self.lock().history.networks(history::Filter::default())
    }

    /// Per-app fingerprints (sigil inputs) over the last `hours` hours of history, 1..=24.
    #[must_use]
    pub fn fingerprints(&self, hours: u64) -> Vec<history::Fingerprint> {
        let count = usize::try_from(hours.clamp(1, 24) * 3600 / history::BUCKET_SECS).unwrap_or(48);
        self.lock().history.fingerprints(unix_now(), count)
    }

    #[must_use]
    pub fn history(&self) -> HistorySnapshot {
        let s = self.lock();
        HistorySnapshot {
            retention_hours: s.history.retention_hours(),
            bucket_seconds: history::BUCKET_SECS,
            periods: s.history.periods(history::Filter::default()),
        }
    }

    pub fn set_history_retention(&self, hours: u64) {
        self.lock().history.set_retention_hours(hours, unix_now());
    }

    #[must_use]
    #[allow(clippy::too_many_lines, clippy::many_single_char_names)]
    pub fn app_detail(&self, id: &str) -> Option<AppDetail> {
        let s = self.lock();
        let app = app_summaries(&s).into_iter().find(|a| a.id == id)?;
        let n = |v: u128| u64::try_from(v).unwrap_or(u64::MAX);
        let mut destinations: HashMap<IpAddr, DestinationSummary> = HashMap::new();
        let mut connections = Vec::new();
        let mut own_tree: Option<HashSet<u32>> = None;
        let ev = s.evidence.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for (k, v) in &s.info_traffic.map {
            if program_id(&v.program) != id {
                continue;
            }
            let outgoing = v.traffic_direction == TrafficDirection::Outgoing;
            let remote = if outgoing { k.dst_ip } else { k.src_ip };
            let (host, organisation, asn) = s.addresses_resolved.get(&remote).map_or_else(
                || {
                    let (asn, org) = intel::local_asn(remote).unwrap_or_default();
                    (remote.to_string(), org, asn)
                },
                |(rdns, h)| (rdns.clone(), h.asn.name.clone(), h.asn.code.clone()),
            );
            let d = destinations
                .entry(remote)
                .or_insert_with(|| DestinationSummary {
                    address: remote,
                    host: host.clone(),
                    organisation: organisation.clone(),
                    bytes_in: 0,
                    bytes_out: 0,
                    connections: 0,
                });
            d.connections += 1;
            if outgoing {
                d.bytes_out += n(v.bytes);
            } else {
                d.bytes_in += n(v.bytes);
            }
            let endpoint = |ip: IpAddr, port: Option<u16>| {
                port.map_or_else(|| ip.to_string(), |p| std::net::SocketAddr::new(ip, p).to_string())
            };
            let (source, destination) = (endpoint(k.src_ip, k.src_port), endpoint(k.dst_ip, k.dst_port));
            let (local, remote_sock) = if outgoing {
                ((k.src_ip, k.src_port), (k.dst_ip, k.dst_port))
            } else {
                ((k.dst_ip, k.dst_port), (k.src_ip, k.src_port))
            };
            let (hostname, id) = identify_connection(&s, &ev, k, v);
            connections.push(ConnectionSummary {
                id: format!("{} {source} {destination}", k.protocol),
                protocol: k.protocol.to_string(),
                source,
                destination,
                outgoing,
                bytes: n(v.bytes),
                packets: n(v.packets),
                pid: v.attribution.pid,
                hostname_source: hostname.as_ref().map(|h| match h.source {
                    evidence::HostnameSource::Tls => "tls",
                    evidence::HostnameSource::Quic => "quic",
                    evidence::HostnameSource::Dns => "dns",
                    evidence::HostnameSource::Browser => "browser",
                }),
                hostname_aliases: hostname.as_ref().map_or_else(Vec::new, |h| h.aliases.clone()),
                hostname: hostname.map(|h| h.name),
                handshake_note: ev.handshake(local, remote_sock).and_then(|h| match h {
                    evidence::Handshake::Name(_, false) => None,
                    evidence::Handshake::Name(_, true) => Some(
                        "The handshake also offered Encrypted Client Hello; if it was used, the name above is the provider's public name"
                            .to_string(),
                    ),
                    evidence::Handshake::Encrypted => {
                        Some("Encrypted Client Hello hid the real server name".to_string())
                    }
                    evidence::Handshake::UnsupportedQuic(v) => {
                        Some(format!("QUIC version {v:#010x} can't be decoded"))
                    }
                    evidence::Handshake::Incomplete => {
                        Some("Handshake incomplete: some packets were not captured".to_string())
                    }
                    evidence::Handshake::NoName => Some("The handshake carried no server name".to_string()),
                }),
                service_name: id.service.map(str::to_string).or_else(|| id.website.clone()),
                service_confidence: id.confidence,
                service_evidence: id.evidence,
                cdn: id.cdn,
                own_process: v
                    .attribution
                    .pid
                    .is_some_and(|pid| own_tree.get_or_insert_with(own_process_tree).contains(&pid)),
                attribution: match v.attribution.confidence {
                    Confidence::Confirmed => "confirmed",
                    Confidence::Inferred => "inferred",
                    Confidence::Unknown => "unknown",
                },
                attribution_source: match v.attribution.confidence {
                    Confidence::Confirmed => "Kernel network events (ETW) matched on both endpoints and time",
                    Confidence::Inferred => "Local port lookup in the system socket table",
                    Confidence::Unknown => "Not determined",
                },
                remote_address: remote,
                remote_host: host,
                remote_organisation: organisation,
                remote_asn: asn,
                port_protocol: v.service.to_string(),
                seconds_since_activity: v.final_instant.elapsed().as_secs(),
            });
        }
        let mut destinations: Vec<_> = destinations.into_values().collect();
        destinations.sort_by_key(|d| std::cmp::Reverse(d.bytes_in + d.bytes_out));
        drop(ev);
        connections.sort_by_key(|c| c.seconds_since_activity);
        let f = history::Filter {
            app: Some(id),
            ..history::Filter::default()
        };
        Some(AppDetail {
            app,
            services: s.history.services(f),
            networks: s.history.networks(f),
            destinations,
            connections,
        })
    }

    #[must_use]
    pub fn icon(&self, icon_key: &str) -> Option<ProgramIcon> {
        self.lock().program_lookup.as_ref()?.icon(icon_key).cloned()
    }
}

fn app_summaries(s: &State) -> Vec<AppSummary> {
    let mut counts: HashMap<&Program, (usize, usize)> = HashMap::new();
    for v in s.info_traffic.map.values() {
        let c = counts.entry(&v.program).or_default();
        c.0 += 1;
        if v.final_instant.elapsed().as_secs() < ACTIVE_SECS {
            c.1 += 1;
        }
    }
    let Some(pl) = s.program_lookup.as_ref() else {
        return Vec::new();
    };
    let mut apps: Vec<AppSummary> = Vec::new();
    for (program, data) in pl.programs() {
        let summary = {
            let (connections, active_connections) =
                counts.get(program).copied().unwrap_or_default();
            let kind = match program {
                Program::NamePath(_) => AppKind::Process,
                Program::Unknown => AppKind::Unattributed,
                Program::NotApplicable => AppKind::System,
            };
            let icon_key = program.icon_key();
            AppSummary {
                id: program_id(program),
                name: display_name(program),
                path: program.path(),
                kind,
                icon_key: (!icon_key.is_empty()).then(|| icon_key.to_string()),
                bandwidth: Bandwidth::from_data(data),
                connections,
                active_connections,
            }
        };
        match apps.iter_mut().find(|a| a.id == summary.id) {
            Some(a) => {
                let b = &mut a.bandwidth;
                b.rate_in += summary.bandwidth.rate_in;
                b.rate_out += summary.bandwidth.rate_out;
                b.total_in += summary.bandwidth.total_in;
                b.total_out += summary.bandwidth.total_out;
                a.connections += summary.connections;
                a.active_connections += summary.active_connections;
                if a.path.is_empty() {
                    a.path = summary.path;
                    a.icon_key = summary.icon_key;
                }
            }
            None => apps.push(summary),
        }
    }
    apps
}

/// Service evidence for one connection: what the network revealed (TLS/QUIC server name, DNS),
/// else, for Firefox's own connections, what the browser companion reported loading from that
/// address around the connection's lifetime.
fn identify_connection(
    s: &State,
    ev: &evidence::Evidence,
    k: &AddressPortPair,
    v: &crate::networking::types::info_address_port_pair::InfoAddressPortPair,
) -> (Option<evidence::Hostname>, services::Identification) {
    let (local, remote) = if v.traffic_direction == TrafficDirection::Outgoing {
        ((k.src_ip, k.src_port), (k.dst_ip, k.dst_port))
    } else {
        ((k.dst_ip, k.dst_port), (k.src_ip, k.src_port))
    };
    let started = started_at(v);
    if let Some(h) = ev.hostname(local, remote, started) {
        let id = services::identify(Some(&h));
        return (Some(h), id);
    }
    if let Program::NamePath(_) = v.program
        && let Some(kind) = browser::browser_of_process(names::stem(&v.program.label()))
    {
        let hosts = s.browser.lock().unwrap_or_else(std::sync::PoisonError::into_inner).hosts_for(
            remote.0,
            started.checked_sub(BROWSER_EVIDENCE_BEFORE).unwrap_or(started),
            v.final_instant + BROWSER_EVIDENCE_AFTER,
            kind,
        );
        if !hosts.is_empty() {
            let id = services::identify_browser(&hosts);
            let hostname = id.shared.is_empty().then(|| evidence::Hostname {
                name: hosts[0].clone(),
                source: evidence::HostnameSource::Browser,
                ech: false,
                aliases: Vec::new(),
            });
            return (hostname, id);
        }
    }
    (None, services::identify(None))
}

/// When the connection was first seen, as an `Instant` (flows carry capture timestamps).
fn started_at(v: &crate::networking::types::info_address_port_pair::InfoAddressPortPair) -> Instant {
    let span = v
        .final_timestamp
        .to_usecs()
        .zip(v.initial_timestamp.to_usecs())
        .and_then(|(f, i)| u64::try_from(f - i).ok())
        .map_or(Duration::ZERO, Duration::from_micros);
    v.final_instant.checked_sub(span).unwrap_or(v.final_instant)
}

/// This process and its descendants, such as the `WebView2` runtime hosting the interface.
#[cfg(windows)]
fn own_process_tree() -> HashSet<u32> {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let mut own = HashSet::from([std::process::id()]);
    let Ok(mut system) = System::new() else {
        return own;
    };
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    loop {
        let before = own.len();
        for (pid, process) in system.processes() {
            if process.parent().is_some_and(|parent| own.contains(&parent.as_u32())) {
                own.insert(pid.as_u32());
            }
        }
        if own.len() == before {
            return own;
        }
    }
}

#[cfg(not(windows))]
fn own_process_tree() -> HashSet<u32> {
    HashSet::from([std::process::id()])
}

/// Stable identifier of an app: lower-case display name, so the same executable seen with
/// and without a resolved path (or from several install locations) is one app.
fn program_id(program: &Program) -> String {
    match program {
        Program::NamePath(_) => display_name(program).to_lowercase(),
        Program::Unknown => "unattributed".to_string(),
        Program::NotApplicable => "system".to_string(),
    }
}

/// Human-readable name: executable name without extension.
fn display_name(program: &Program) -> String {
    let label = program.label();
    match program {
        Program::NamePath(_) => names::app_name(&label, &program.path()).name,
        _ => label,
    }
}

/// Whether Npcap's capture library is installed (checked before any capture call, because the
/// desktop app delay-loads it and a missing DLL would otherwise end the process).
#[cfg(windows)]
fn npcap_installed() -> bool {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let system32 = std::path::Path::new(&root).join("System32");
    system32.join("Npcap").join("wpcap.dll").is_file() || system32.join("wpcap.dll").is_file()
}

/// How often the capture checks whether the default route moved to another interface.
const ROUTE_CHECK: Duration = Duration::from_secs(4);
/// Wait before trying again when no interface can be captured.
const RETRY: Duration = Duration::from_secs(5);
/// Gaps kept for the UI (newest last).
const MAX_GAPS: usize = 64;

/// Local address the OS would use for the default route (no packets are sent; no driver call).
/// IPv4 first; an IPv6-only network uses the IPv6 default route.
fn route_ip() -> Option<IpAddr> {
    let probe = |bind: &str, to: &str| {
        UdpSocket::bind(bind)
            .and_then(|s| s.connect(to).map(|()| s))
            .and_then(|s| s.local_addr())
            .ok()
            .map(|a| a.ip())
    };
    // documentation addresses (RFC 5737, RFC 3849): connect() only picks a route
    probe("0.0.0.0:0", "192.0.2.1:9").or_else(|| probe("[::]:0", "[2001:db8::1]:9"))
}

fn device_label(d: &MyDevice) -> String {
    d.get_desc().unwrap_or(d.get_name()).clone()
}

/// Opens a gap (nothing recorded from now) unless one is already open.
fn open_gap(s: &mut State, reason: String) {
    if s.gaps.back().is_some_and(|g| g.to.is_none()) {
        return;
    }
    diag::event(&format!("recording gap: {reason}"));
    if s.gaps.len() >= MAX_GAPS {
        s.gaps.pop_front();
    }
    s.gaps.push_back(CaptureGap { from: unix_now(), to: None, reason, resumed_on: None });
}

fn close_gap(s: &mut State, interface: &str) {
    if let Some(g) = s.gaps.back_mut().filter(|g| g.to.is_none()) {
        g.to = Some(unix_now());
        g.resumed_on = Some(interface.to_string());
        diag::event(&format!("recording resumed on {interface}"));
    }
}

/// Route watcher: closing the channel ends the engine (its capture thread checks `is_closed`
/// every 150 ms), and `run` starts one on the new interface. Returns why it closed, once it has.
fn watch_route(
    rx: &Receiver<BackendTrafficMessage>,
    device_ips: Vec<IpAddr>,
    device_name: String,
    label: String,
) -> Arc<Mutex<Option<String>>> {
    let moved: Arc<Mutex<Option<String>>> = Arc::default();
    let rx = rx.clone();
    let out = Arc::clone(&moved);
    let _ = thread::Builder::new().name("route_watch".to_string()).spawn(move || {
        while !rx.is_closed() {
            thread::sleep(ROUTE_CHECK);
            if route_ip().is_some_and(|ip| device_ips.contains(&ip)) {
                continue;
            }
            let reason = match default_device() {
                Some(d) if *d.get_name() == device_name => continue,
                Some(d) => format!("Network changed from {label} to {}", device_label(&d)),
                None => format!("{label} disconnected"),
            };
            *out.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reason);
            rx.close();
            return;
        }
    });
    moved
}

/// Records why capture can't run now, then waits before the next attempt. Before the first
/// successful start this is a failure the UI explains; afterwards it is a gap in the recording.
fn retry_later(s: &mut State, started_once: bool, reason: String, failure: Option<String>) {
    if started_once {
        s.message = Some(format!("{reason}; retrying"));
        open_gap(s, reason);
    } else {
        s.phase = MonitorState::Failed;
        s.message = Some(failure.unwrap_or(format!("{reason}; retrying")));
    }
}

/// Captures the interface carrying the default route, following it when the network or a VPN
/// changes it. Every interruption is kept as a gap, so the UI can say what wasn't recorded.
fn run(state: &Mutex<State>) {
    let lock = || diag::lock(state);
    #[cfg(windows)]
    if !npcap_installed() {
        let mut s = lock();
        s.phase = MonitorState::Failed;
        s.message = Some("Npcap is not installed".to_string());
        return;
    }
    let mut started_once = false;
    loop {
        let Some(device) = default_device() else {
            retry_later(&mut lock(), started_once, "No network connection".to_string(), None);
            thread::sleep(RETRY);
            continue;
        };
        let label = device_label(&device);
        let device_name = device.get_name().clone();
        let device_ips: Vec<IpAddr> = device.get_addresses().iter().map(|a| a.addr).collect();
        // hostname evidence for service identification; without it services stay Unknown
        let evidence_stop = Arc::new(AtomicBool::new(false));
        let (evidence, paused) = {
            let s = lock();
            (s.evidence.clone(), Arc::clone(&s.paused))
        };
        let evidence_error =
            evidence::start(device.to_pcap_device(), evidence, paused, Arc::clone(&evidence_stop)).err();
        let source = CaptureSource::Device(device);
        let filters = Filters::default();
        let context = CaptureContext::new(&source, None, &filters);
        if let Some(e) = context.error() {
            evidence_stop.store(true, Ordering::Relaxed);
            retry_later(&mut lock(), started_once, format!("Can't capture on {label}: {e}"), Some(e.to_string()));
            thread::sleep(RETRY);
            continue;
        }
        let mut source = source;
        source.set_link_type(context.link_type());
        source.set_addresses();
        let mmdb_readers = MmdbReaders {
            country: Arc::new(MmdbReader::from(&String::new(), COUNTRY_MMDB)),
            asn: Arc::new(MmdbReader::from(&String::new(), ASN_MMDB)),
        };
        let Engine {
            rx,
            freeze_tx,
            program_lookup,
        } = spawn_engine(
            0,
            &source,
            context,
            mmdb_readers,
            IpBlacklist::default(),
            filters,
            Vec::new(),
        );
        {
            let mut s = lock();
            s.interface = Some(label.clone());
            s.evidence_error = evidence_error;
            s.program_lookup = program_lookup;
            s.phase = MonitorState::Running;
            s.message = None;
            if s.paused.load(Ordering::Relaxed) {
                let _ = freeze_tx.send(());
            }
            s.freeze_tx = Some(freeze_tx);
            close_gap(&mut s, &label);
        }
        started_once = true;
        // Route watcher: closing the channel ends this engine (its capture thread checks
        // `is_closed` every 150 ms), and the loop starts one on the new interface.
        let moved = watch_route(&rx, device_ips, device_name, label.clone());
        while let Ok(msg) = rx.recv_blocking() {
            let mut s = lock();
            match msg {
                BackendTrafficMessage::TickRun(_, msg, hosts, _) => tick(&mut s, msg, hosts),
                BackendTrafficMessage::PendingHosts(_, hosts) => add_hosts(&mut s, hosts),
                BackendTrafficMessage::OfflineGap(..) | BackendTrafficMessage::IpfixUndecodable(_) => {}
            }
        }
        rx.close();
        evidence_stop.store(true, Ordering::Relaxed);
        let moved = moved.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        let stopped_by_itself = moved.is_none();
        {
            let mut s = lock();
            s.freeze_tx = None;
            open_gap(&mut s, moved.unwrap_or_else(|| format!("Capture on {label} stopped")));
        }
        // a route change restarts at once; a capture that ended by itself gets a pause first
        if stopped_by_itself {
            thread::sleep(RETRY);
        }
    }
}

/// Same order of operations as the Iced UI's tick handling.
fn tick(s: &mut State, mut msg: InfoTraffic, hosts: Vec<HostMessage>) {
    diag::note_tick();
    // phase timings, logged only when the whole tick is slow (it runs under the monitor lock)
    let t0 = Instant::now();
    let mut phases: [(&str, u128); 5] = [("hosts", 0), ("process lookup", 0), ("refresh", 0), ("history", 0), ("flush", 0)];
    let mut mark = {
        let mut last = Instant::now();
        move |phases: &mut [(&str, u128); 5], i: usize| {
            phases[i].1 = last.elapsed().as_millis();
            last = Instant::now();
        }
    };
    add_hosts(s, hosts);
    mark(&mut phases, 0);
    let State {
        info_traffic,
        program_lookup,
        ..
    } = s;
    if let Some(pl) = program_lookup.as_mut() {
        pl.handle_pending_icons();
        for res in pl.pending_results() {
            pl.update(res, &mut info_traffic.map);
        }
    }
    mark(&mut phases, 1);
    s.last_interval = msg.tot_data_info;
    let b = Bandwidth::from_data(&msg.tot_data_info);
    s.timeline.push_back([b.total_in, b.total_out]);
    if s.timeline.len() > TIMELINE_LEN {
        s.timeline.pop_front();
    }
    s.info_traffic.refresh(&mut msg, &mut s.program_lookup);
    if let Some(pl) = s.program_lookup.as_mut() {
        pl.reconcile(&mut s.info_traffic.map);
        pl.take_new_processes();
    }
    mark(&mut phases, 2);
    record_history(s, &msg);
    mark(&mut phases, 3);
    s.history.flush(unix_now(), false);
    mark(&mut phases, 4);
    if t0.elapsed() >= diag::SLOW {
        let detail: Vec<String> = phases.iter().map(|(n, ms)| format!("{n} {ms} ms")).collect();
        diag::event(&format!(
            "slow capture tick {} ms ({} connections): {}",
            t0.elapsed().as_millis(),
            s.info_traffic.map.len(),
            detail.join(", ")
        ));
    }
    // bound memory: idle connections live on only as history aggregates
    s.info_traffic
        .map
        .retain(|_, v| v.final_instant.elapsed() < CONNECTION_RETAIN);
    s.info_traffic.hosts.clear(); // per-host totals are only used by the Iced UI
}

/// Adds this tick's per-connection bytes to the history, by app, service and network.
/// Reports one connection's second of traffic to the AI activity engine.
#[cfg(feature = "ai")]
fn ai_note(k: &AddressPortPair, outgoing: bool, app: &str, host: Option<&evidence::Hostname>, bytes: (u64, u64), now: u64) {
    let (local, remote) = if outgoing {
        ((k.src_ip, k.src_port), (k.dst_ip, k.dst_port))
    } else {
        ((k.dst_ip, k.dst_port), (k.src_ip, k.src_port))
    };
    if let (Some(lp), Some(rp)) = (local.1, remote.1) {
        ai::note(
            (local.0, lp, remote.0, rp, k.protocol == crate::Protocol::Udp),
            app,
            host.map(|h| h.name.as_str()),
            ai::is_private(remote.0),
            bytes.0,
            bytes.1,
            now,
        );
    }
}

fn record_history(s: &mut State, msg: &InfoTraffic) {
    let now = unix_now();
    let tick = Bandwidth::from_data(&msg.tot_data_info);
    s.history.record_total(now, tick.total_in, tick.total_out);
    s.activity.tick(now, tick.total_in, tick.total_out);
    let evidence = Arc::clone(&s.evidence);
    let ev = evidence.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut deltas: HashMap<AddressPortPair, (u64, u64)> = HashMap::new();
    for (k, delta) in &msg.map {
        let Some(v) = s.info_traffic.map.get(k) else {
            continue;
        };
        let bytes = u64::try_from(delta.bytes).unwrap_or(u64::MAX);
        let e = deltas.entry(*k).or_default();
        if v.traffic_direction == TrafficDirection::Outgoing {
            e.1 += bytes;
        } else {
            e.0 += bytes;
        }
    }
    // hold back bytes of connections whose process lookup is still pending
    let now_instant = Instant::now();
    for (k, (held_in, held_out, since)) in std::mem::take(&mut s.unattributed) {
        let resolved = s
            .info_traffic
            .map
            .get(&k)
            .is_none_or(|v| v.program != Program::Unknown);
        if resolved || now_instant.duration_since(since) >= ATTRIBUTION_GRACE {
            let e = deltas.entry(k).or_default();
            e.0 += held_in;
            e.1 += held_out;
        } else {
            s.unattributed.insert(k, (held_in, held_out, since));
        }
    }
    for (k, (bytes_in, bytes_out)) in deltas {
        let Some(v) = s.info_traffic.map.get(&k) else {
            continue;
        };
        if v.program == Program::Unknown && now_instant.duration_since(started_at(v)) < ATTRIBUTION_GRACE {
            let held = s.unattributed.entry(k).or_insert((0, 0, now_instant));
            held.0 += bytes_in;
            held.1 += bytes_out;
            continue;
        }
        let outgoing = v.traffic_direction == TrafficDirection::Outgoing;
        let remote = if outgoing { (k.dst_ip, k.dst_port) } else { (k.src_ip, k.src_port) };
        let (hostname, id) = identify_connection(s, &ev, &k, v);
        let network = s
            .addresses_resolved
            .get(&remote.0)
            .map(|(_, h)| history::NetworkKey {
                asn: h.asn.code.clone(),
                organisation: h.asn.name.clone(),
            })
            .or_else(|| {
                intel::local_asn(remote.0).map(|(asn, organisation)| history::NetworkKey { asn, organisation })
            })
            .unwrap_or_default();
        let app = program_id(&v.program);
        if let Program::NamePath(_) = v.program {
            let name = names::app_name(&v.program.label(), &v.program.path());
            s.history.note_app(&app, &name.name, &v.program.path(), name.windows);
        }
        let key = id.key();
        #[cfg(feature = "ai")]
        ai_note(&k, outgoing, &app, hostname.as_ref(), (bytes_in, bytes_out), now);
        #[cfg(not(feature = "ai"))]
        let _ = hostname;
        s.activity.record(activity::Sample {
            unix: now,
            app: app.clone(),
            service: key.clone(),
            asn: network.asn.clone(),
            organisation: network.organisation.clone(),
            protocol: k.protocol.to_string(),
            remote: remote.0,
            remote_port: remote.1,
            bytes_in,
            bytes_out,
            observed: id.confidence == "high",
        });
        s.history.record(
            now,
            &app,
            key.as_deref(),
            network,
            history::Cell {
                bytes_in,
                bytes_out,
                observed: id.confidence == "high",
            },
        );
    }
}

fn add_hosts(s: &mut State, hosts: Vec<HostMessage>) {
    for HostMessage {
        host,
        mut data_info_host,
        address_to_lookup,
        rdns,
    } in hosts
    {
        data_info_host.data_info.start_interval();
        s.info_traffic
            .hosts
            .entry(host.clone())
            .and_modify(|d| d.refresh(&data_info_host))
            .or_insert(data_info_host);
        s.addresses_resolved.insert(address_to_lookup, (rdns, host));
    }
    if s.addresses_resolved.len() > MAX_RESOLVED {
        let live: HashSet<IpAddr> = s.info_traffic.map.keys().flat_map(|k| [k.src_ip, k.dst_ip]).collect();
        s.addresses_resolved.retain(|ip, _| live.contains(ip));
    }
}

/// End-to-end live check on a real machine (`cargo test --release -p sniffnet --lib monitor_live
/// -- --ignored --nocapture`): capture starts, short-lived `curl` processes are attributed, and
/// services are identified. Prints what it saw; with kernel attribution, `curl` must be confirmed.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::print_stdout)]
mod monitor_live {
    use super::*;

    #[test]
    #[ignore = "captures live traffic and starts curl"]
    fn monitor_live() {
        let monitor = Monitor::start(None);
        let started = Instant::now();
        while monitor.now().state == MonitorState::Starting && started.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(250));
        }
        let first = monitor.now();
        println!("state {:?} message {:?} interface {:?}", first.state, first.message, first.interface);
        println!("attribution: {}", first.attribution);
        println!("services: {}", first.service_identification);
        assert_eq!(first.state, MonitorState::Running);
        for url in ["https://example.com", "https://www.wikipedia.org", "http://example.org"] {
            let ok = std::process::Command::new("curl").args(["-s", "-o", if cfg!(windows) { "NUL" } else { "/dev/null" }, "-m", "10", url]).status();
            println!("curl {url}: {ok:?}");
        }
        std::thread::sleep(Duration::from_secs(6));
        let now = monitor.now();
        for app in &now.apps {
            println!(
                "app {:<24} kind {:?} in {} out {} connections {}",
                app.name, app.kind, app.bandwidth.total_in, app.bandwidth.total_out, app.connections
            );
        }
        for s in &now.services {
            println!("service {:<20} {} apps {:?}", s.name, s.confidence, s.apps);
        }
        for n in &now.networks {
            println!("network {:<10} {:<30} apps {:?}", n.asn, n.organisation, n.apps);
        }
        let curl = now.apps.iter().find(|a| a.name.eq_ignore_ascii_case("curl"));
        println!("curl attributed: {}", curl.is_some());
        if now.kernel_attribution {
            assert!(curl.is_some(), "short-lived curl must be attributed with kernel events");
        }
        assert!(now.bandwidth.total_in > 0);
    }

    fn run(cmd: &str, args: &[&str]) -> String {
        match std::process::Command::new(cmd).args(args).output() {
            Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_owned(),
            Err(e) => format!("failed: {e}"),
        }
    }

    /// CPU seconds and resident memory (KiB) of a Linux process, from procfs.
    #[cfg(target_os = "linux")]
    fn usage(pid: &str) -> Option<(f64, u64)> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
        let ticks: f64 = fields.get(11)?.parse::<f64>().ok()? + fields.get(12)?.parse::<f64>().ok()?;
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let rss = status.lines().find(|l| l.starts_with("VmRSS:"))?.split_whitespace().nth(1)?.parse().ok()?;
        Some((ticks / 100.0, rss))
    }

    /// This process and its privileged helpers.
    #[cfg(target_os = "linux")]
    fn overhead() -> Vec<(String, f64, u64)> {
        let mut out = vec![];
        if let Some((cpu, rss)) = usage("self") {
            out.push(("trinetra (this process)".to_owned(), cpu, rss));
        }
        for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let pid = entry.file_name().to_string_lossy().into_owned();
            let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            let comm = comm.trim();
            if comm.starts_with("trinetra-") && let Some((cpu, rss)) = usage(&pid) {
                out.push((comm.to_owned(), cpu, rss));
            }
        }
        out
    }

    #[cfg(not(target_os = "linux"))]
    fn overhead() -> Vec<(String, f64, u64)> {
        vec![]
    }

    /// Field validation on a real machine with controlled traffic (`cargo test --release -p sniffnet
    /// --lib field_validation -- --ignored --nocapture`). Covers capture, TCP and UDP, throughput,
    /// short-lived processes, loopback, services, networks, saved history and resource overhead.
    /// With `TRINETRA_EXPECT_FAILURE=1` it checks instead that capture fails with guidance.
    #[test]
    #[ignore = "captures live traffic and starts curl, dig and a local server"]
    fn field_validation() {
        let dir = std::env::temp_dir().join(format!("trinetra-field-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let monitor = Monitor::start(Some(dir.clone()));
        let started = Instant::now();
        while monitor.now().state == MonitorState::Starting && started.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(250));
        }
        let first = monitor.now();
        println!("state {:?}\nmessage {:?}\ninterface {:?}", first.state, first.message, first.interface);
        println!("attribution: {} (kernel: {})\nservices: {}", first.attribution, first.kernel_attribution, first.service_identification);
        if std::env::var_os("TRINETRA_EXPECT_FAILURE").is_some() {
            assert_eq!(first.state, MonitorState::Failed);
            assert!(first.message.is_some_and(|m| !m.is_empty()), "a failure must explain itself");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert_eq!(first.state, MonitorState::Running);
        let idle = overhead();

        // TCP: short-lived HTTPS and HTTP clients
        for url in ["https://example.com", "https://www.wikipedia.org", "http://example.org"] {
            println!("curl {url}: {}", run("curl", &["-s", "-o", "/dev/null", "-m", "10", "-w", "%{http_code} %{remote_ip}", url]));
        }
        // UDP: DNS queries straight to public resolvers
        for server in ["@1.1.1.1", "@9.9.9.9"] {
            println!("dig {server}: {}", run("dig", &["+short", "+time=3", "+tries=1", server, "example.net", "A"]));
        }
        // loopback: a local server and client
        let server = std::process::Command::new("python3")
            .args(["-m", "http.server", "18431", "--bind", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
        std::thread::sleep(Duration::from_secs(1));
        println!("loopback curl: {}", run("curl", &["-s", "-o", "/dev/null", "-m", "5", "-w", "%{http_code}", "http://127.0.0.1:18431/"]));
        if let Ok(mut s) = server {
            let _ = s.kill();
            let _ = s.wait();
        }
        // throughput: known-size downloads, at a typical rate (checked) and unlimited (reported)
        let mut ratios = vec![];
        for limit in ["10M", "0"] {
            std::thread::sleep(Duration::from_secs(3));
            let before = monitor.now().bandwidth.total_in;
            let download = run(
                "curl",
                &["-s", "-o", "/dev/null", "-m", "60", "--limit-rate", limit, "-w", "%{size_download} %{speed_download}", "https://speed.cloudflare.com/__down?bytes=50000000"],
            );
            std::thread::sleep(Duration::from_secs(4));
            let after = monitor.now().bandwidth.total_in;
            let size: u64 = download.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
            #[allow(clippy::cast_precision_loss)]
            let ratio = (after - before) as f64 / size.max(1) as f64;
            println!("download (limit {limit}) {download} (bytes, bytes/s); captured in {} bytes; ratio {ratio:.3}", after - before);
            ratios.push((size, ratio));
        }

        let now = monitor.now();
        for app in &now.apps {
            println!("app {:<22} kind {:?} in {} out {} connections {}", app.name, app.kind, app.bandwidth.total_in, app.bandwidth.total_out, app.connections);
            if let Some(detail) = monitor.app_detail(&app.id) {
                for c in detail.connections.iter().take(6) {
                    println!("    {} {} -> {} {} bytes pid {:?} host {:?}", c.protocol, c.source, c.destination, c.bytes, c.pid, c.hostname);
                }
            }
        }
        for s in &now.services {
            println!("service {:<20} {} apps {:?}", s.name, s.confidence, s.apps);
        }
        for n in &now.networks {
            println!("network {:<10} {:<30} apps {:?}", n.asn, n.organisation, n.apps);
        }
        let find = |name: &str| now.apps.iter().find(|a| a.name.eq_ignore_ascii_case(name)).map(|a| a.connections);
        println!("attributed: curl {:?} dig {:?} python3 {:?}", find("curl"), find("dig"), find("python3"));
        let loopback = now.apps.iter().filter_map(|a| monitor.app_detail(&a.id)).flat_map(|d| d.connections).any(|c| c.destination.starts_with("127."));
        println!("loopback traffic captured: {loopback}");
        if now.kernel_attribution {
            assert!(find("curl").is_some(), "short-lived curl must be attributed with kernel events");
        }
        let (size, ratio) = ratios[0];
        assert!(size == 0 || ratio > 0.97, "capture must see a 10 MB/s download");

        // overhead over a quiet minute
        std::thread::sleep(Duration::from_secs(60));
        let quiet = overhead();
        for (name, cpu, rss) in &quiet {
            let earlier = idle.iter().find(|(n, ..)| n == name).map_or(0.0, |(_, c, _)| *c);
            println!("overhead {name:<26} cpu {cpu:.2} s total, {:.2} s in the quiet minute, rss {} MiB", cpu - earlier, rss / 1024);
        }

        // history reaches disk
        monitor.set_paused(true);
        let db = rusqlite::Connection::open(dir.join("history.sqlite")).unwrap();
        let totals: i64 = db.query_row("SELECT COALESCE(SUM(bytes_in), 0) FROM totals", [], |r| r.get(0)).unwrap();
        let cells: i64 = db.query_row("SELECT COUNT(*) FROM cells", [], |r| r.get(0)).unwrap();
        let apps: i64 = db.query_row("SELECT COUNT(*) FROM apps", [], |r| r.get(0)).unwrap();
        println!("history on disk: {totals} bytes in, {cells} cells, {apps} apps");
        assert!(totals > 0 && cells > 0);
        let _ = std::fs::remove_dir_all(&dir);

        // nothing privileged outlives the app (and exit() can't block on a helper's stream)
        shutdown();
        #[cfg(target_os = "linux")]
        {
            let me = std::process::id().to_string();
            let helpers: Vec<String> = std::fs::read_dir("/proc")
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|e| std::fs::read_to_string(e.path().join("stat")).ok())
                .filter(|stat| stat.contains("(trinetra-captur)"))
                .filter(|stat| stat.rsplit_once(')').and_then(|(_, rest)| rest.split_whitespace().nth(1)) == Some(me.as_str()))
                .collect();
            println!("capture helpers left after shutdown: {}", helpers.len());
            assert!(helpers.is_empty());
        }
    }
}

#[cfg(test)]
mod writer_lock_tests {
    use std::time::Duration;

    #[test]
    fn only_one_writer_per_data_folder_and_the_lock_is_released_on_close() {
        let dir = std::env::temp_dir().join(format!("trinetra-writer-lock-{}", std::process::id()));
        let first = super::acquire_writer_lock(&dir).expect("first writer");
        let t = std::time::Instant::now();
        assert!(super::acquire_writer_lock_within(&dir, Duration::from_millis(300)).is_err(), "a second writer is refused");
        assert!(t.elapsed() >= Duration::from_millis(300), "after retrying for the whole period");
        drop(first); // process exit or crash closes the file the same way
        assert!(super::acquire_writer_lock_within(&dir, Duration::ZERO).is_ok(), "no stale lock after the holder is gone");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lock_held_for_a_moment_does_not_disable_recording() {
        let dir = std::env::temp_dir().join(format!("trinetra-writer-lock-brief-{}", std::process::id()));
        let brief = super::acquire_writer_lock(&dir).expect("brief holder");
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(brief); // e.g. a previous instance finishing its exit
        });
        assert!(super::acquire_writer_lock_within(&dir, Duration::from_secs(5)).is_ok(), "taken once released");
        releaser.join().expect("releaser");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
