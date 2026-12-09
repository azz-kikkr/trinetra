//! Per-second activity by app, service, network and protocol for Packet River, Network Metro and
//! Glance. OWNER: UX workstream.
//!
//! Fed from `record_history` (one [`Sample`] per connection per monitor tick, about a second).
//! Samples are summed per second and per key (app, service, protocol, remote address and port).
//! Nothing is recorded while monitoring is paused, so a pause shows as a gap: queries report
//! which seconds were covered and never interpolate across the gaps.
//!
//! # Memory bound
//! At most [`RETAIN_SECS`] seconds are kept. A second keeps at most [`MAX_KEYS_PER_SECOND`]
//! keys; when more connections were active, the smallest lose their endpoint (address and port,
//! merged by app, service, network and protocol) and, if still too many, everything but the app
//! (at most [`MAX_FOLDED_APPS`] apps, the rest under [`OTHER_APP`]). Bytes are never dropped,
//! only detail. Worst case: 900 s × (96 + 25) entries × about 130 bytes ≈ 14 MB, plus the
//! interned names (only names referenced by retained entries are kept). The second being
//! filled holds at most [`MAX_OPEN_KEYS`] keys before it folds the same way. Typical use is
//! well under 1 MB.

pub mod metro;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Seconds of per-second activity kept (15 minutes).
pub const RETAIN_SECS: u64 = 900;
/// Keys kept per second before the smallest are folded.
pub const MAX_KEYS_PER_SECOND: usize = 96;
/// Apps that keep their own entry once detail has been folded away.
pub const MAX_FOLDED_APPS: usize = 24;
/// Keys collected for the second being filled before new keys fold immediately.
pub const MAX_OPEN_KEYS: usize = 4096;
/// App id of traffic folded beyond [`MAX_FOLDED_APPS`], and of lanes beyond the lane limit.
pub const OTHER_APP: &str = "*other";
/// Ticks are about a second apart but not aligned with unix seconds, so two recorded seconds
/// this far apart count as one continuous span.
const JITTER_SECS: u64 = 2;
/// Coverage spans kept (one per pause or unobserved stretch); older spans are dropped first.
const MAX_SPANS: usize = 1024;
/// Lanes returned by [`Activity::window`]; the rest are summed into an [`OTHER_APP`] lane.
pub const MAX_LANES: usize = 24;
/// Connections listed by an interval detail; the rest are counted.
pub const MAX_DETAIL_CONNECTIONS: usize = 300;
/// Seconds over which Metro and Glance average current rates.
pub const RATE_SECS: u64 = 3;

/// One connection's bytes during one monitor tick (about one second).
#[derive(Clone, Debug)]
pub struct Sample {
    pub unix: u64,
    pub app: String,
    /// Service key as recorded in history (`None` = not identified)
    pub service: Option<String>,
    pub asn: String,
    pub organisation: String,
    /// "TCP" / "UDP" / other transport label
    pub protocol: String,
    pub remote: IpAddr,
    pub remote_port: Option<u16>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// The service name was seen in the connection itself
    pub observed: bool,
}

/// How much of an entry's key survived folding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Detail {
    /// App, service, network, protocol, remote address and port
    Full,
    /// Remote address and port folded away
    NoEndpoint,
    /// Only the app is known (or [`OTHER_APP`])
    AppOnly,
}

/// Bytes of one key during one second.
#[derive(Clone, Debug)]
pub struct Entry {
    pub app: Arc<str>,
    pub service: Option<Arc<str>>,
    pub asn: Arc<str>,
    pub organisation: Arc<str>,
    pub protocol: Option<Arc<str>>,
    pub remote: Option<IpAddr>,
    pub port: Option<u16>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Bytes whose service was identified from a name seen in the connection itself
    pub observed_bytes: u64,
    pub detail: Detail,
}

impl Entry {
    #[must_use]
    pub fn total(&self) -> u64 {
        self.bytes_in.saturating_add(self.bytes_out)
    }
    fn add(&mut self, o: &Entry) {
        self.bytes_in = self.bytes_in.saturating_add(o.bytes_in);
        self.bytes_out = self.bytes_out.saturating_add(o.bytes_out);
        self.observed_bytes = self.observed_bytes.saturating_add(o.observed_bytes);
    }
    fn app_only(&self, app: Arc<str>, empty: &Arc<str>) -> Entry {
        Entry {
            app,
            service: None,
            asn: Arc::clone(empty),
            organisation: Arc::clone(empty),
            protocol: None,
            remote: None,
            port: None,
            bytes_in: self.bytes_in,
            bytes_out: self.bytes_out,
            observed_bytes: 0,
            detail: Detail::AppOnly,
        }
    }
}

/// What a traffic view is narrowed to (`TrafficFilter` in `nav.ts`). All given fields must match.
#[derive(Deserialize, Serialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct TrafficFilter {
    pub app: Option<String>,
    /// Service key; empty = not identified
    pub service: Option<String>,
    /// Digits only; empty = unknown network
    pub asn: Option<String>,
    pub protocol: Option<String>,
    pub address: Option<String>,
    pub port: Option<u16>,
    /// Unix seconds, inclusive start / exclusive end
    pub from: Option<u64>,
    pub to: Option<u64>,
}

impl TrafficFilter {
    /// Whether `e` matches: `None` when folding removed a field the filter needs.
    #[must_use]
    pub fn matches(&self, e: &Entry) -> Option<bool> {
        if self.app.as_deref().is_some_and(|a| a != &*e.app) {
            return Some(false);
        }
        let needs_service = self.service.is_some() || self.asn.is_some() || self.protocol.is_some();
        let needs_endpoint = self.address.is_some() || self.port.is_some();
        if e.detail == Detail::AppOnly && (needs_service || needs_endpoint) {
            return None;
        }
        if let Some(s) = &self.service
            && e.service.as_deref().unwrap_or("") != s
        {
            return Some(false);
        }
        if self.asn.as_deref().is_some_and(|a| a.trim_start_matches(['A', 'S', 'a', 's']) != &*e.asn) {
            return Some(false);
        }
        if self
            .protocol
            .as_deref()
            .is_some_and(|p| !e.protocol.as_deref().is_some_and(|q| q.eq_ignore_ascii_case(p)))
        {
            return Some(false);
        }
        if e.detail == Detail::NoEndpoint && needs_endpoint {
            return None;
        }
        if let Some(a) = &self.address
            && a.parse::<IpAddr>().ok() != e.remote
        {
            return Some(false);
        }
        Some(self.port.is_none() || self.port == e.port)
    }

    /// Whether the filter narrows by anything other than time.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.app.is_none()
            && self.service.is_none()
            && self.asn.is_none()
            && self.protocol.is_none()
            && self.address.is_none()
            && self.port.is_none()
    }
}

struct Second {
    unix: u64,
    entries: Vec<Entry>,
    /// Interface totals for the tick, when the tick hook reports them
    total: Option<[u64; 2]>,
}

type FullKey = (Arc<str>, Option<Arc<str>>, Arc<str>, IpAddr, Option<u16>);

struct OpenSecond {
    second: Second,
    index: HashMap<FullKey, usize>,
    app_only: HashMap<Arc<str>, usize>,
}

/// Bounded activity store.
#[derive(Default)]
pub struct Activity {
    /// Closed seconds, oldest first
    seconds: VecDeque<Second>,
    open: Option<OpenSecond>,
    names: HashSet<Arc<str>>,
    /// Inclusive [first, last] unix seconds during which monitoring is known to have run
    covered: VecDeque<[u64; 2]>,
}

/// Per-app activity of one lane, one value per step.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Lane {
    /// App id ([`OTHER_APP`] for the lanes beyond the limit)
    pub app: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// [in, out] bytes per step, oldest first
    pub series: Vec<[u64; 2]>,
    /// Whether download and upload are separated (history buckets keep only per-app totals,
    /// reported as download with `split` false)
    pub split: bool,
}

/// Activity in a time window, for Packet River.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ActivityWindow {
    pub from: u64,
    pub to: u64,
    /// Seconds per step: 1 from the activity ring, the history bucket width otherwise
    pub resolution: u64,
    /// "live" (per-second ring) or "history" (coarser stored buckets)
    pub source: &'static str,
    /// Plain-language caveat about what the data can and can't show
    pub note: Option<String>,
    /// Per step: whether monitoring was recording. Uncovered steps are gaps, not zero.
    pub covered: Vec<bool>,
    /// [in, out] bytes per step of everything matching the filter
    pub total: Vec<[u64; 2]>,
    pub lanes: Vec<Lane>,
    /// Bytes in the window whose folded detail can't be matched against the filter
    pub undetermined_bytes: u64,
    /// Oldest second still held per second
    pub ring_start: Option<u64>,
    /// Newest second recorded
    pub latest: Option<u64>,
    pub paused: bool,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct IntervalConnection {
    pub app: String,
    pub service: Option<String>,
    pub asn: String,
    pub organisation: String,
    pub protocol: Option<String>,
    /// `None` when the endpoint was folded (many simultaneous connections)
    pub remote: Option<IpAddr>,
    pub port: Option<u16>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub observed_bytes: u64,
    pub first: u64,
    pub last: u64,
}

/// Bytes of one item of an interval breakdown.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Share {
    pub key: String,
    /// Organisation for networks, empty otherwise
    pub label: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Bytes identified from a name seen in the connections (services only)
    pub observed_bytes: u64,
}

/// What happened during an interval, for the River side panel.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct IntervalDetail {
    pub from: u64,
    pub to: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub connections: Vec<IntervalConnection>,
    /// Connections beyond [`MAX_DETAIL_CONNECTIONS`]
    pub more_connections: usize,
    pub apps: Vec<Share>,
    pub services: Vec<Share>,
    pub networks: Vec<Share>,
    pub protocols: Vec<Share>,
    /// Seconds of the interval during which monitoring was recording
    pub covered_secs: u64,
    pub undetermined_bytes: u64,
    /// Bytes whose address and port were folded away (still counted above)
    pub endpointless_bytes: u64,
    /// Part of the interval is older than the per-second ring: its detail isn't retained
    pub truncated: bool,
    pub ring_start: Option<u64>,
}

fn share_list(map: HashMap<(String, String), [u64; 3]>) -> Vec<Share> {
    let mut v: Vec<Share> = map
        .into_iter()
        .map(|((key, label), [i, o, obs])| Share {
            key,
            label,
            bytes_in: i,
            bytes_out: o,
            observed_bytes: obs,
        })
        .collect();
    v.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)).then_with(|| a.key.cmp(&b.key)));
    v
}

impl Activity {
    fn intern(&mut self, s: &str) -> Arc<str> {
        if let Some(a) = self.names.get(s) {
            return Arc::clone(a);
        }
        let a: Arc<str> = Arc::from(s);
        self.names.insert(Arc::clone(&a));
        a
    }

    /// Notes that monitoring was running at `unix`.
    pub fn mark_covered(&mut self, unix: u64) {
        match self.covered.back_mut() {
            Some(span) if unix <= span[1] + JITTER_SECS && unix + JITTER_SECS >= span[0] => {
                span[0] = span[0].min(unix);
                span[1] = span[1].max(unix);
            }
            _ => {
                self.covered.push_back([unix, unix]);
                if self.covered.len() > MAX_SPANS {
                    self.covered.pop_front();
                }
            }
        }
    }

    /// Whether monitoring is known to have run during second `t`.
    #[must_use]
    pub fn is_covered(&self, t: u64) -> bool {
        let i = self.covered.partition_point(|s| s[1] < t);
        self.covered.get(i).is_some_and(|s| s[0] <= t)
    }

    /// Optional per-tick hook: the interface totals of a tick, which also marks the second as
    /// monitored when nothing was sent or received.
    pub fn tick(&mut self, unix: u64, bytes_in: u64, bytes_out: u64) {
        self.mark_covered(unix);
        let open = self.open_for(unix);
        let t = open.second.total.get_or_insert([0, 0]);
        t[0] = t[0].saturating_add(bytes_in);
        t[1] = t[1].saturating_add(bytes_out);
    }

    fn open_for(&mut self, unix: u64) -> &mut OpenSecond {
        if self.open.as_ref().is_some_and(|o| unix > o.second.unix) {
            self.close();
        }
        self.open.get_or_insert_with(|| OpenSecond {
            second: Second {
                unix,
                entries: Vec::new(),
                total: None,
            },
            index: HashMap::new(),
            app_only: HashMap::new(),
        })
    }

    #[allow(clippy::needless_pass_by_value)] // the hook's signature, shared with mod.rs
    pub fn record(&mut self, sample: Sample) {
        self.mark_covered(sample.unix);
        if sample.bytes_in == 0 && sample.bytes_out == 0 {
            return;
        }
        let app = self.intern(&sample.app);
        let service = sample.service.as_deref().map(|s| self.intern(s));
        let asn = self.intern(&sample.asn);
        let organisation = self.intern(&sample.organisation);
        let protocol = self.intern(&sample.protocol);
        let empty = self.intern("");
        let entry = Entry {
            app,
            service,
            asn,
            organisation,
            protocol: Some(protocol),
            remote: Some(sample.remote),
            port: sample.remote_port,
            bytes_in: sample.bytes_in,
            bytes_out: sample.bytes_out,
            observed_bytes: if sample.observed { sample.bytes_in.saturating_add(sample.bytes_out) } else { 0 },
            detail: Detail::Full,
        };
        let open = self.open_for(sample.unix);
        let key: FullKey = (
            Arc::clone(&entry.app),
            entry.service.clone(),
            entry.protocol.clone().unwrap_or_else(|| Arc::clone(&empty)),
            sample.remote,
            sample.remote_port,
        );
        if let Some(&i) = open.index.get(&key) {
            open.second.entries[i].add(&entry);
        } else if open.index.len() < MAX_OPEN_KEYS {
            open.index.insert(key, open.second.entries.len());
            open.second.entries.push(entry);
        } else if let Some(&i) = open.app_only.get(&entry.app) {
            open.second.entries[i].add(&entry.app_only(Arc::clone(&entry.app), &empty));
        } else {
            let app = if open.app_only.len() < MAX_FOLDED_APPS { Arc::clone(&entry.app) } else { Arc::from(OTHER_APP) };
            if let Some(&i) = open.app_only.get(&app) {
                open.second.entries[i].add(&entry.app_only(Arc::clone(&app), &empty));
            } else {
                open.app_only.insert(Arc::clone(&app), open.second.entries.len());
                open.second.entries.push(entry.app_only(app, &empty));
            }
        }
    }

    /// Moves the second being filled into the ring, folded to the per-second bound.
    fn close(&mut self) {
        let Some(open) = self.open.take() else {
            return;
        };
        let mut second = open.second;
        let empty = self.intern("");
        second.entries = compact(std::mem::take(&mut second.entries), &empty);
        let newest = second.unix;
        // a clock step backwards: merge into the newest second rather than reorder the ring
        match self.seconds.back_mut() {
            Some(last) if last.unix >= newest => {
                for e in second.entries {
                    last.entries.push(e);
                }
                last.entries = compact(std::mem::take(&mut last.entries), &empty);
                if let Some([i, o]) = second.total {
                    let t = last.total.get_or_insert([0, 0]);
                    t[0] = t[0].saturating_add(i);
                    t[1] = t[1].saturating_add(o);
                }
            }
            _ => self.seconds.push_back(second),
        }
        let horizon = (newest + 1).saturating_sub(RETAIN_SECS);
        while self.seconds.front().is_some_and(|s| s.unix < horizon) {
            self.seconds.pop_front();
        }
        while self.covered.front().is_some_and(|s| s[1] < horizon) {
            self.covered.pop_front();
        }
        if self.names.len() > 4 * MAX_KEYS_PER_SECOND {
            // names referenced only by the interner are no longer used by any retained entry
            self.names.retain(|n| Arc::strong_count(n) > 1);
        }
    }

    /// All seconds (closed and open) within [from, to), oldest first.
    fn seconds_in(&self, from: u64, to: u64) -> impl Iterator<Item = &Second> {
        let start = self.seconds.partition_point(|s| s.unix < from);
        self.seconds
            .range(start..)
            .chain(self.open.as_ref().map(|o| &o.second))
            .filter(move |s| s.unix >= from && s.unix < to)
    }

    /// Oldest second held per second.
    #[must_use]
    pub fn ring_start(&self) -> Option<u64> {
        self.seconds.front().or(self.open.as_ref().map(|o| &o.second)).map(|s| s.unix)
    }

    /// Newest second recorded.
    #[must_use]
    pub fn latest(&self) -> Option<u64> {
        self.open.as_ref().map(|o| &o.second).or(self.seconds.back()).map(|s| s.unix)
    }

    /// Per-second lanes for [from, to) (at most [`RETAIN_SECS`] steps, ending at `to`).
    #[must_use]
    pub fn window(&self, from: u64, to: u64, filter: &TrafficFilter) -> ActivityWindow {
        let to = to.max(from);
        let from = from.max(to.saturating_sub(RETAIN_SECS));
        let n = usize::try_from(to - from).unwrap_or(0);
        let mut total = vec![[0u64; 2]; n];
        let mut covered: Vec<bool> = (from..to).map(|t| self.is_covered(t)).collect();
        let mut lanes: HashMap<&str, (Vec<[u64; 2]>, u64, u64)> = HashMap::new();
        let mut undetermined = 0u64;
        for s in self.seconds_in(from, to) {
            let Ok(i) = usize::try_from(s.unix - from) else { continue };
            covered[i] = true;
            for e in &s.entries {
                match filter.matches(e) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => {
                        undetermined = undetermined.saturating_add(e.total());
                        continue;
                    }
                }
                total[i][0] += e.bytes_in;
                total[i][1] += e.bytes_out;
                let lane = lanes.entry(&e.app).or_insert_with(|| (vec![[0, 0]; n], 0, 0));
                lane.0[i][0] += e.bytes_in;
                lane.0[i][1] += e.bytes_out;
                lane.1 += e.bytes_in;
                lane.2 += e.bytes_out;
            }
        }
        let mut lanes: Vec<Lane> = lanes
            .into_iter()
            .map(|(app, (series, bytes_in, bytes_out))| Lane {
                app: app.to_string(),
                bytes_in,
                bytes_out,
                series,
                split: true,
            })
            .collect();
        lanes.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)).then_with(|| a.app.cmp(&b.app)));
        fold_lanes(&mut lanes, n);
        ActivityWindow {
            from,
            to,
            resolution: 1,
            source: "live",
            note: None,
            covered,
            total,
            lanes,
            undetermined_bytes: undetermined,
            ring_start: self.ring_start(),
            latest: self.latest(),
            paused: false,
        }
    }

    /// Connections, services, networks and protocols of [from, to).
    #[must_use]
    pub fn interval(&self, from: u64, to: u64, filter: &TrafficFilter) -> IntervalDetail {
        type ConnKey<'a> = (&'a str, Option<&'a str>, &'a str, Option<&'a str>, Option<IpAddr>, Option<u16>);
        let to = to.max(from);
        let mut conns: HashMap<ConnKey<'_>, IntervalConnection> = HashMap::new();
        let mut apps: HashMap<(String, String), [u64; 3]> = HashMap::new();
        let mut services: HashMap<(String, String), [u64; 3]> = HashMap::new();
        let mut networks: HashMap<(String, String), [u64; 3]> = HashMap::new();
        let mut protocols: HashMap<(String, String), [u64; 3]> = HashMap::new();
        let (mut bytes_in, mut bytes_out, mut undetermined, mut endpointless) = (0u64, 0u64, 0u64, 0u64);
        let mut seen: HashSet<u64> = HashSet::new();
        for s in self.seconds_in(from, to) {
            seen.insert(s.unix);
            for e in &s.entries {
                match filter.matches(e) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => {
                        undetermined = undetermined.saturating_add(e.total());
                        continue;
                    }
                }
                bytes_in += e.bytes_in;
                bytes_out += e.bytes_out;
                if e.detail != Detail::Full {
                    endpointless += e.total();
                }
                let add = |m: &mut HashMap<(String, String), [u64; 3]>, k: &str, l: &str, obs: u64| {
                    let v = m.entry((k.to_string(), l.to_string())).or_default();
                    v[0] += e.bytes_in;
                    v[1] += e.bytes_out;
                    v[2] += obs;
                };
                add(&mut apps, &e.app, "", 0);
                if e.detail != Detail::AppOnly {
                    add(&mut services, e.service.as_deref().unwrap_or(""), "", e.observed_bytes);
                    add(&mut networks, &e.asn, &e.organisation, 0);
                    add(&mut protocols, e.protocol.as_deref().unwrap_or(""), "", 0);
                }
                let key = (&*e.app, e.service.as_deref(), &*e.asn, e.protocol.as_deref(), e.remote, e.port);
                let c = conns.entry(key).or_insert_with(|| IntervalConnection {
                    app: e.app.to_string(),
                    service: e.service.as_deref().map(str::to_string),
                    asn: e.asn.to_string(),
                    organisation: e.organisation.to_string(),
                    protocol: e.protocol.as_deref().map(str::to_string),
                    remote: e.remote,
                    port: e.port,
                    bytes_in: 0,
                    bytes_out: 0,
                    observed_bytes: 0,
                    first: s.unix,
                    last: s.unix,
                });
                c.bytes_in += e.bytes_in;
                c.bytes_out += e.bytes_out;
                c.observed_bytes += e.observed_bytes;
                c.first = c.first.min(s.unix);
                c.last = c.last.max(s.unix);
            }
        }
        let covered_secs = (from..to).filter(|t| seen.contains(t) || self.is_covered(*t)).count() as u64;
        let mut connections: Vec<IntervalConnection> = conns.into_values().collect();
        connections.sort_by(|a, b| {
            (b.bytes_in + b.bytes_out)
                .cmp(&(a.bytes_in + a.bytes_out))
                .then_with(|| a.remote.cmp(&b.remote))
                .then_with(|| a.port.cmp(&b.port))
                .then_with(|| a.app.cmp(&b.app))
        });
        let more_connections = connections.len().saturating_sub(MAX_DETAIL_CONNECTIONS);
        connections.truncate(MAX_DETAIL_CONNECTIONS);
        let ring_start = self.ring_start();
        IntervalDetail {
            from,
            to,
            bytes_in,
            bytes_out,
            connections,
            more_connections,
            apps: share_list(apps),
            services: share_list(services),
            networks: share_list(networks),
            protocols: share_list(protocols),
            covered_secs,
            undetermined_bytes: undetermined,
            endpointless_bytes: endpointless,
            truncated: self.latest().is_some_and(|l| from < (l + 1).saturating_sub(RETAIN_SECS)),
            ring_start,
        }
    }

    /// Entries of [from, to), for the Metro graph.
    pub fn entries_in(&self, from: u64, to: u64) -> impl Iterator<Item = (u64, &Entry)> {
        self.seconds_in(from, to).flat_map(|s| s.entries.iter().map(move |e| (s.unix, e)))
    }

    /// Distinct keys held (for tests and diagnostics).
    #[must_use]
    pub fn len(&self) -> usize {
        self.seconds.iter().chain(self.open.as_ref().map(|o| &o.second)).map(|s| s.entries.len()).sum()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Lanes beyond [`MAX_LANES`] are summed into one [`OTHER_APP`] lane.
fn fold_lanes(lanes: &mut Vec<Lane>, n: usize) {
    if lanes.len() <= MAX_LANES {
        return;
    }
    let rest = lanes.split_off(MAX_LANES - 1);
    let mut other = Lane {
        app: OTHER_APP.to_string(),
        bytes_in: 0,
        bytes_out: 0,
        series: vec![[0, 0]; n],
        split: true,
    };
    for l in rest {
        other.bytes_in += l.bytes_in;
        other.bytes_out += l.bytes_out;
        for (o, v) in other.series.iter_mut().zip(&l.series) {
            o[0] += v[0];
            o[1] += v[1];
        }
    }
    lanes.push(other);
}

/// Bounds one second's entries: the largest keep full detail, then endpoints are folded, then
/// everything but the app. Bytes are preserved.
fn compact(mut entries: Vec<Entry>, empty: &Arc<str>) -> Vec<Entry> {
    type MidKey = (Arc<str>, Option<Arc<str>>, Arc<str>, Option<Arc<str>>);
    if entries.len() <= MAX_KEYS_PER_SECOND {
        return entries;
    }
    entries.sort_by_key(|e| std::cmp::Reverse(e.total()));
    let keep_full = MAX_KEYS_PER_SECOND / 2;
    let rest = entries.split_off(keep_full);
    // already-folded entries stay as they are
    let (folded, rest): (Vec<Entry>, Vec<Entry>) = rest.into_iter().partition(|e| e.detail == Detail::AppOnly);
    let mut index: HashMap<MidKey, usize> = HashMap::new();
    let mut merged: Vec<Entry> = Vec::new();
    for e in rest {
        let k = (Arc::clone(&e.app), e.service.clone(), Arc::clone(&e.asn), e.protocol.clone());
        if let Some(&i) = index.get(&k) {
            merged[i].add(&e);
        } else {
            index.insert(k, merged.len());
            merged.push(Entry {
                remote: None,
                port: None,
                detail: Detail::NoEndpoint,
                ..e
            });
        }
    }
    let room = MAX_KEYS_PER_SECOND - keep_full;
    let mut app_only: Vec<Entry> = folded;
    if merged.len() > room {
        merged.sort_by_key(|e| std::cmp::Reverse(e.total()));
        for e in merged.split_off(room) {
            let target = if app_only.iter().any(|x| x.app == e.app) || app_only.len() < MAX_FOLDED_APPS {
                Arc::clone(&e.app)
            } else {
                Arc::from(OTHER_APP)
            };
            match app_only.iter_mut().find(|x| x.app == target) {
                Some(x) => x.add(&e.app_only(Arc::clone(&target), empty)),
                None => app_only.push(e.app_only(target, empty)),
            }
        }
    }
    // folded entries from the open second may exceed the app bound when merged with others
    if app_only.len() > MAX_FOLDED_APPS + 1 {
        app_only.sort_by_key(|e| std::cmp::Reverse(e.total()));
        let tail = app_only.split_off(MAX_FOLDED_APPS);
        let mut other = tail[0].app_only(Arc::from(OTHER_APP), empty);
        other.bytes_in = 0;
        other.bytes_out = 0;
        for e in &tail {
            other.add(e);
        }
        app_only.push(other);
    }
    entries.extend(merged);
    entries.extend(app_only);
    entries
}

/// Monitor queries for Packet River, Network Metro and Glance.
pub mod queries {
    use std::sync::atomic::Ordering;

    use serde::Serialize;

    use super::super::{AppKind, Monitor, MonitorState, State, app_summaries, history, unix_now, Bandwidth};
    use super::{ActivityWindow, IntervalDetail, Lane, RATE_SECS, RETAIN_SECS, TrafficFilter, metro};

    /// One app in the Glance flyout.
    #[derive(Serialize, Clone, Debug)]
    #[serde(rename_all = "camelCase")]
    pub struct GlanceApp {
        pub id: String,
        pub name: String,
        pub kind: AppKind,
        pub icon_key: Option<String>,
        pub rate_in: u64,
        pub rate_out: u64,
    }

    /// Everything the Glance flyout, pinned widget and HUD show.
    #[derive(Serialize, Clone, Debug)]
    #[serde(rename_all = "camelCase")]
    pub struct GlanceSummary {
        pub state: MonitorState,
        pub message: Option<String>,
        pub paused: bool,
        pub interface: Option<String>,
        /// Bytes per second during the last tick
        pub rate_in: u64,
        pub rate_out: u64,
        /// Last 60 ticks, oldest first: [in, out] bytes per second
        pub timeline: Vec<[u64; 2]>,
        /// Apps with traffic in the last tick, busiest first (at most 5)
        pub top_apps: Vec<GlanceApp>,
        /// Since `since` (local midnight): interface totals from the history
        pub today_in: u64,
        pub today_out: u64,
    }

    fn running(s: &State) -> bool {
        s.phase == MonitorState::Running && !s.paused.load(Ordering::Relaxed)
    }

    /// Notes the monitor's state so that idle seconds between samples count as monitored (the
    /// optional tick hook makes this exact; without it, coverage comes from samples and polls).
    fn observe(s: &mut State, now: u64) {
        if running(s) {
            s.activity.mark_covered(now);
        }
    }

    /// Display name of an app id from live apps or the history.
    pub(super) fn app_label(s: &State, live: &[super::super::AppSummary], id: &str) -> (String, AppKind, Option<String>) {
        if let Some(a) = live.iter().find(|a| a.id == id) {
            return (a.name.clone(), a.kind, a.icon_key.clone());
        }
        match id {
            "unattributed" => ("Unidentified apps".into(), AppKind::Unattributed, None),
            "system" => ("System network traffic".into(), AppKind::System, None),
            super::OTHER_APP => ("Other apps".into(), AppKind::Process, None),
            _ => (
                s.history.app_meta().get(id).map_or_else(|| id.to_string(), |m| m.0.clone()),
                AppKind::Process,
                None,
            ),
        }
    }

    /// History fallback for windows older than the ring: 5-minute buckets, totals and the three
    /// largest apps per bucket.
    fn history_window(s: &State, from: u64, to: u64, filter: &TrafficFilter) -> ActivityWindow {
        let step = history::BUCKET_SECS;
        let from = from - from % step;
        let to = to.max(from + step);
        let n = usize::try_from((to - from).div_ceil(step)).unwrap_or(0).min(4096);
        let periods = s.history.periods(history::Filter {
            since: from,
            ..history::Filter::default()
        });
        let mut covered = vec![false; n];
        let mut total = vec![[0u64; 2]; n];
        let mut lanes: Vec<Lane> = Vec::new();
        for p in periods.iter().filter(|p| p.start >= from && p.start < to) {
            let Ok(i) = usize::try_from((p.start - from) / step) else { continue };
            if i >= n {
                continue;
            }
            covered[i] = true;
            if filter.app.is_none() {
                total[i] = [p.bytes_in, p.bytes_out];
            }
            for (app, bytes) in &p.top_apps {
                if filter.app.as_deref().is_some_and(|a| a != app) {
                    continue;
                }
                if filter.app.is_some() {
                    total[i][0] += bytes;
                }
                let k = if let Some(k) = lanes.iter().position(|l| &l.app == app) {
                    k
                } else {
                        lanes.push(Lane {
                            app: app.clone(),
                            bytes_in: 0,
                            bytes_out: 0,
                            series: vec![[0, 0]; n],
                            split: false,
                        });
                    lanes.len() - 1
                };
                let lane = &mut lanes[k];
                lane.series[i][0] += bytes;
                lane.bytes_in += bytes;
            }
        }
        lanes.sort_by(|a, b| b.bytes_in.cmp(&a.bytes_in).then_with(|| a.app.cmp(&b.app)));
        super::fold_lanes(&mut lanes, n);
        let ignored = filter.service.is_some()
            || filter.asn.is_some()
            || filter.protocol.is_some()
            || filter.address.is_some()
            || filter.port.is_some();
        let mut note = format!(
            "Older than {} minutes: {}-minute history buckets. Per app, only the three largest apps of each bucket are stored, without download/upload split.",
            RETAIN_SECS / 60,
            step / 60
        );
        if ignored {
            note.push_str(" Service, network, protocol, address and port filters can't be applied to stored history; totals show all traffic.");
        }
        ActivityWindow {
            from,
            to,
            resolution: step,
            source: "history",
            note: Some(note),
            covered,
            total,
            lanes,
            undetermined_bytes: 0,
            ring_start: s.activity.ring_start(),
            latest: s.activity.latest(),
            paused: s.paused.load(Ordering::Relaxed),
        }
    }

    impl Monitor {
        /// Per-app lanes of [from, to): per second from the activity ring, or 5-minute history
        /// buckets when `from` is older than the ring.
        #[must_use]
        pub fn activity_window(&self, from: u64, to: u64, filter: &TrafficFilter) -> ActivityWindow {
            let now = unix_now();
            let mut s = self.lock();
            observe(&mut s, now);
            let to = to.min(now + 1).max(from);
            let ring_from = now.saturating_sub(RETAIN_SECS);
            if from < ring_from && to - from > 60 {
                return history_window(&s, from, to, filter);
            }
            let mut w = s.activity.window(from, to, filter);
            w.paused = s.paused.load(Ordering::Relaxed);
            if from < ring_from {
                w.note = Some(format!("Per-second activity is kept for {} minutes.", RETAIN_SECS / 60));
            }
            w
        }

        /// Connections, services, networks and protocols of [from, to).
        #[must_use]
        pub fn interval_detail(&self, from: u64, to: u64, filter: &TrafficFilter) -> IntervalDetail {
            let now = unix_now();
            let mut s = self.lock();
            observe(&mut s, now);
            let mut d = s.activity.interval(from, to.min(now + 1), filter);
            d.truncated |= from < now.saturating_sub(RETAIN_SECS);
            d
        }

        /// Apps → services → networks over the last `window_secs` seconds (at most the ring).
        #[must_use]
        pub fn metro_graph(&self, window_secs: u64, expand: &[String]) -> metro::MetroGraph {
            let now = unix_now();
            let mut s = self.lock();
            observe(&mut s, now);
            let window = window_secs.clamp(10, RETAIN_SECS);
            let from = now.saturating_sub(window);
            let live = app_summaries(&s);
            let flows = metro::flows(&s.activity, from, now + 1, now.saturating_sub(RATE_SECS - 1));
            let mut g = metro::build(&flows, metro::Limits::default(), expand);
            for n in &mut g.nodes {
                if n.kind == "app" && n.group.is_none() {
                    let (label, kind, icon) = app_label(&s, &live, &n.key);
                    n.label = label;
                    n.app_kind = Some(kind);
                    n.icon_key = icon;
                }
            }
            if let Some(grp) = g.nodes.iter_mut().find(|n| n.kind == "app" && n.group.is_some()) {
                let names: Vec<String> = grp
                    .group
                    .as_ref()
                    .map_or_else(Vec::new, |x| x.members.iter().map(|m| app_label(&s, &live, m).0).collect());
                if let Some(x) = grp.group.as_mut() {
                    x.member_labels = names;
                }
            }
            g.from = from;
            g.to = now + 1;
            g.window_secs = window;
            g.paused = s.paused.load(Ordering::Relaxed);
            g.live = running(&s);
            g.ring_start = s.activity.ring_start();
            g
        }

        /// Rates, the last minute, the busiest apps and today's totals for Glance.
        #[must_use]
        pub fn glance_summary(&self, since: u64) -> GlanceSummary {
            let now = unix_now();
            let mut s = self.lock();
            observe(&mut s, now);
            let rate = Bandwidth::from_data(&s.last_interval);
            let skip = s.timeline.len().saturating_sub(60);
            let timeline = s.timeline.iter().skip(skip).copied().collect();
            let mut apps = app_summaries(&s);
            apps.retain(|a| a.bandwidth.rate_in + a.bandwidth.rate_out > 0);
            apps.sort_by_key(|a| std::cmp::Reverse(a.bandwidth.rate_in + a.bandwidth.rate_out));
            apps.truncate(5);
            let periods = s.history.periods(history::Filter {
                since,
                ..history::Filter::default()
            });
            let paused = s.paused.load(Ordering::Relaxed);
            GlanceSummary {
                state: s.phase,
                message: s.message.clone(),
                paused,
                interface: s.interface.clone(),
                rate_in: if paused { 0 } else { rate.total_in },
                rate_out: if paused { 0 } else { rate.total_out },
                timeline,
                top_apps: apps
                    .into_iter()
                    .map(|a| GlanceApp {
                        id: a.id,
                        name: a.name,
                        kind: a.kind,
                        icon_key: a.icon_key,
                        rate_in: a.bandwidth.rate_in,
                        rate_out: a.bandwidth.rate_out,
                    })
                    .collect(),
                today_in: periods.iter().map(|p| p.bytes_in).sum(),
                today_out: periods.iter().map(|p| p.bytes_out).sum(),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::cast_possible_truncation, clippy::too_many_arguments)]
mod tests {
    use super::*;

    fn sample(unix: u64, app: &str, service: Option<&str>, asn: &str, remote: u8, port: u16, i: u64, o: u64) -> Sample {
        Sample {
            unix,
            app: app.into(),
            service: service.map(str::to_string),
            asn: asn.into(),
            organisation: format!("Org {asn}"),
            protocol: "TCP".into(),
            remote: IpAddr::from([198, 51, 100, remote]),
            remote_port: Some(port),
            bytes_in: i,
            bytes_out: o,
            observed: service.is_some(),
        }
    }

    #[test]
    fn same_key_same_second_is_summed() {
        let mut a = Activity::default();
        a.record(sample(100, "app", Some("Svc"), "1", 1, 443, 10, 1));
        a.record(sample(100, "app", Some("Svc"), "1", 1, 443, 5, 2));
        a.record(sample(100, "app", Some("Svc"), "1", 2, 443, 1, 0));
        assert_eq!(a.len(), 2);
        let w = a.window(100, 101, &TrafficFilter::default());
        assert_eq!(w.total, vec![[16, 3]]);
        assert_eq!(w.lanes.len(), 1);
        assert_eq!(w.lanes[0].bytes_in, 16);
    }

    #[test]
    fn ring_is_bounded_in_time() {
        let mut a = Activity::default();
        for t in 0..(RETAIN_SECS * 2) {
            a.record(sample(1000 + t, "app", None, "", 1, 80, 1, 1));
        }
        let start = a.ring_start().unwrap();
        let latest = a.latest().unwrap();
        assert!(latest - start <= RETAIN_SECS, "{start}..{latest}");
        assert!(a.len() <= RETAIN_SECS as usize + 2);
        assert!(a.covered.len() <= MAX_SPANS);
    }

    #[test]
    fn excess_keys_fold_without_losing_bytes() {
        let mut a = Activity::default();
        let mut expected = 0;
        for k in 0..600u32 {
            let app = format!("app{}", k % 40);
            let s = Sample {
                remote: IpAddr::from([10, 0, (k / 256) as u8, (k % 256) as u8]),
                ..sample(5, &app, Some(&format!("svc{}", k % 70)), &format!("{}", k % 3), 0, (1000 + k) as u16, u64::from(k) + 1, 1)
            };
            expected += u64::from(k) + 2;
            a.record(s);
        }
        a.record(sample(6, "later", None, "", 1, 1, 1, 0)); // closes second 5
        let held: usize = a.seconds.iter().filter(|s| s.unix == 5).map(|s| s.entries.len()).sum();
        assert!(held <= MAX_KEYS_PER_SECOND + MAX_FOLDED_APPS + 1, "{held}");
        let w = a.window(5, 6, &TrafficFilter::default());
        assert_eq!(w.total[0][0] + w.total[0][1], expected);
        // the largest connections keep their endpoint
        let d = a.interval(5, 6, &TrafficFilter::default());
        let top = d.connections.iter().find(|c| c.port == Some(1599)).unwrap();
        assert!(top.remote.is_some());
        assert!(d.endpointless_bytes > 0);
    }

    #[test]
    fn open_second_folds_beyond_its_bound() {
        let mut a = Activity::default();
        for k in 0..(MAX_OPEN_KEYS as u32 + 500) {
            let s = Sample {
                remote: IpAddr::from(std::net::Ipv4Addr::from(k)),
                ..sample(9, &format!("a{}", k % 50), None, "", 0, 1, 1, 0)
            };
            a.record(s);
        }
        let open = a.open.as_ref().unwrap();
        assert!(open.second.entries.len() <= MAX_OPEN_KEYS + MAX_FOLDED_APPS + 1);
        let w = a.window(9, 10, &TrafficFilter::default());
        assert_eq!(w.total[0][0], u64::from(MAX_OPEN_KEYS as u32 + 500));
    }

    #[test]
    fn filters_and_undetermined_detail() {
        let mut a = Activity::default();
        a.record(sample(1, "a", Some("Video"), "15169", 1, 443, 100, 10));
        a.record(sample(1, "b", None, "13335", 2, 53, 7, 7));
        let all = TrafficFilter::default();
        let by = |f: TrafficFilter| a.window(1, 2, &f).total[0];
        assert_eq!(by(all), [107, 17]);
        assert_eq!(by(TrafficFilter { app: Some("a".into()), ..Default::default() }), [100, 10]);
        assert_eq!(by(TrafficFilter { service: Some(String::new()), ..Default::default() }), [7, 7]);
        assert_eq!(by(TrafficFilter { asn: Some("AS13335".into()), ..Default::default() }), [7, 7]);
        assert_eq!(by(TrafficFilter { protocol: Some("tcp".into()), ..Default::default() }), [107, 17]);
        assert_eq!(by(TrafficFilter { address: Some("198.51.100.1".into()), ..Default::default() }), [100, 10]);
        assert_eq!(by(TrafficFilter { port: Some(53), ..Default::default() }), [7, 7]);
        let e = Entry {
            remote: None,
            port: None,
            detail: Detail::NoEndpoint,
            ..a.open.as_ref().unwrap().second.entries[0].clone()
        };
        assert_eq!(TrafficFilter { port: Some(443), ..Default::default() }.matches(&e), None);
        assert_eq!(TrafficFilter { app: Some("a".into()), ..Default::default() }.matches(&e), Some(true));
    }

    #[test]
    fn pause_is_a_gap_not_zero() {
        let mut a = Activity::default();
        for t in 10..15 {
            a.record(sample(t, "a", None, "", 1, 80, 1, 0));
        }
        // paused 15..30: record isn't called
        for t in 30..33 {
            a.tick(t, 0, 0); // idle but monitored
        }
        let w = a.window(10, 33, &TrafficFilter::default());
        assert!(w.covered[..5].iter().all(|c| *c));
        assert!(w.covered[7..20].iter().all(|c| !*c), "{:?}", w.covered);
        assert!(w.covered[20..].iter().all(|c| *c));
        assert!(w.total[20..].iter().all(|v| *v == [0, 0]));
    }

    #[test]
    fn window_limits_and_lane_folding() {
        let mut a = Activity::default();
        for k in 0..(MAX_LANES as u64 + 10) {
            a.record(sample(50, &format!("app{k:02}"), None, "", 1, 1, k + 1, 0));
        }
        let w = a.window(50, 51, &TrafficFilter::default());
        assert_eq!(w.lanes.len(), MAX_LANES);
        assert_eq!(w.lanes.last().unwrap().app, OTHER_APP);
        let sum: u64 = w.lanes.iter().map(|l| l.bytes_in).sum();
        assert_eq!(sum, w.total[0][0]);
        let long = a.window(0, 10_000, &TrafficFilter::default());
        assert_eq!(long.total.len() as u64, RETAIN_SECS);
        assert_eq!(long.to, 10_000);
    }

    #[test]
    fn interval_breakdown() {
        let mut a = Activity::default();
        a.record(sample(1, "a", Some("Video"), "15169", 1, 443, 100, 10));
        a.record(sample(2, "a", Some("Video"), "15169", 1, 443, 50, 5));
        a.record(sample(2, "b", None, "", 2, 53, 1, 1));
        let d = a.interval(0, 3, &TrafficFilter::default());
        assert_eq!(d.connections.len(), 2);
        assert_eq!((d.connections[0].first, d.connections[0].last), (1, 2));
        assert_eq!(d.connections[0].bytes_in, 150);
        assert_eq!(d.services[0].key, "Video");
        assert_eq!(d.services[0].observed_bytes, 165);
        assert_eq!(d.networks.iter().find(|n| n.key.is_empty()).unwrap().bytes_in, 1);
        assert_eq!(d.protocols[0].key, "TCP");
        assert_eq!(d.covered_secs, 2);
        assert!(!d.truncated);
    }
}
