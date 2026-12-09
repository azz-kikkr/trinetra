//! Traffic history: aggregated into fixed time buckets by app × service, app × network and
//! service × network, kept for a configurable retention window and, when a database path is
//! given, persisted locally in SQLite. Individual connections are never stored.

use std::collections::{HashMap, VecDeque};
use std::path::Path;

use rusqlite::{Connection, params};

use serde::Serialize;

/// Bucket width in seconds.
pub const BUCKET_SECS: u64 = 300;
pub const DEFAULT_RETENTION_HOURS: u64 = 24;
pub const MAX_RETENTION_HOURS: u64 = 72;
/// Pairs kept per bucket and table; the smallest are merged into "other" beyond this.
const MAX_PAIRS: usize = 400;

/// Unidentified service / unknown network in keys.
pub const UNKNOWN: &str = "";

#[derive(Default, Clone, Copy, Debug)]
pub struct Cell {
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Some traffic in this cell was identified from an observed server name
    pub observed: bool,
}

impl Cell {
    fn add(&mut self, other: Cell) {
        self.bytes_in += other.bytes_in;
        self.bytes_out += other.bytes_out;
        self.observed |= other.observed;
    }
    fn total(self) -> u64 {
        self.bytes_in + self.bytes_out
    }
}

#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct NetworkKey {
    /// Autonomous system number, empty when unknown
    pub asn: String,
    pub organisation: String,
}

#[derive(Default)]
struct Bucket {
    start: u64,
    total: Cell,
    app_service: HashMap<(String, String), Cell>,
    app_network: HashMap<(String, NetworkKey), Cell>,
    service_network: HashMap<(String, NetworkKey), Cell>,
}

pub struct History {
    buckets: VecDeque<Bucket>,
    retention_hours: u64,
    db: Option<Connection>,
    last_flush: u64,
    /// app id -> (display name, executable path, part of Windows), kept for restarts
    app_meta: HashMap<String, (String, String, bool)>,
}

impl Default for History {
    fn default() -> Self {
        Self {
            buckets: VecDeque::new(),
            retention_hours: DEFAULT_RETENTION_HOURS,
            db: None,
            last_flush: 0,
            app_meta: HashMap::new(),
        }
    }
}

/// Rows read at startup: totals, cells (start, kind, a, b, org, in, out, observed) and apps.
type Stored = (
    Vec<(u64, u64, u64)>,
    Vec<(u64, String, String, String, String, u64, u64, bool)>,
    Vec<(String, String, String, bool)>,
);

/// Writes are batched: the open bucket is saved at most this often (and when it closes).
const FLUSH_SECS: u64 = 60;

const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS totals (start INTEGER PRIMARY KEY, bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS cells (
        start INTEGER NOT NULL, kind TEXT NOT NULL, a TEXT NOT NULL, b TEXT NOT NULL, org TEXT NOT NULL,
        bytes_in INTEGER NOT NULL, bytes_out INTEGER NOT NULL, observed INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS cells_start ON cells (start);
    CREATE TABLE IF NOT EXISTS apps (id TEXT PRIMARY KEY, name TEXT NOT NULL, path TEXT NOT NULL);
";
/// Added after the first release of the schema; failure means it already exists.
const MIGRATIONS: &str = "ALTER TABLE apps ADD COLUMN windows INTEGER NOT NULL DEFAULT 0;";

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}
fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ServiceTotal {
    /// Service name; empty for traffic whose service couldn't be identified
    pub name: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// "high" if any of it came with an observed server name, else "medium"
    pub confidence: &'static str,
    pub apps: Vec<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct NetworkTotal {
    pub asn: String,
    /// Organisation registered for the autonomous system; empty when unknown
    pub organisation: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub apps: Vec<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Period {
    /// Unix seconds at the start of the bucket
    pub start: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Largest apps and identified services in the bucket, with their bytes
    pub top_apps: Vec<(String, u64)>,
    pub top_services: Vec<(String, u64)>,
}

/// One app's recent behaviour, the input of its sigil: bytes per bucket and breadth.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Fingerprint {
    pub app: String,
    /// Downloaded and uploaded bytes per bucket, oldest first, ending with the open bucket
    pub down: Vec<u64>,
    pub up: Vec<u64>,
    /// Distinct identified services and known networks (unidentified / unknown not counted)
    pub services: u32,
    pub networks: u32,
    /// Bytes in cells whose service was seen in the connection itself
    pub observed_bytes: u64,
    pub total: u64,
}

/// Which traffic a query covers.
#[derive(Clone, Copy, Default)]
pub struct Filter<'a> {
    pub app: Option<&'a str>,
    pub service: Option<&'a str>,
    pub network: Option<&'a str>,
    /// Only buckets starting at or after this unix time
    pub since: u64,
}

fn top(map: HashMap<String, u64>, n: usize) -> Vec<(String, u64)> {
    let mut v: Vec<_> = map.into_iter().filter(|(_, b)| *b > 0).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

impl History {
    /// Opens (or creates) the history database at `path` and loads what is within retention.
    ///
    /// # Errors
    /// When the database can't be created or read.
    pub fn open(path: &Path, now: u64) -> Result<Self, String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let db = Connection::open(path).map_err(|e| e.to_string())?;
        db.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        let _ = db.execute_batch(MIGRATIONS);
        let mut h = Self::default();
        if let Ok(v) = db.query_row("SELECT value FROM meta WHERE key = 'retention_hours'", [], |r| r.get::<_, String>(0))
            && let Ok(hours) = v.parse::<u64>()
        {
            h.retention_hours = hours.clamp(1, MAX_RETENTION_HOURS);
        }
        let oldest = to_i64(now.saturating_sub(h.retention_hours * 3600));
        let load = || -> rusqlite::Result<Stored> {
            let totals = db
                .prepare("SELECT start, bytes_in, bytes_out FROM totals WHERE start >= ?1 ORDER BY start")?
                .query_map([oldest], |r| Ok((to_u64(r.get(0)?), to_u64(r.get(1)?), to_u64(r.get(2)?))))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let cells = db
                .prepare("SELECT start, kind, a, b, org, bytes_in, bytes_out, observed FROM cells WHERE start >= ?1")?
                .query_map([oldest], |r| {
                    Ok((
                        to_u64(r.get(0)?),
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        to_u64(r.get(5)?),
                        to_u64(r.get(6)?),
                        r.get::<_, i64>(7)? != 0,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let apps = db
                .prepare("SELECT id, name, path, windows FROM apps")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? != 0)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((totals, cells, apps))
        };
        let (totals, cells, apps) = load().map_err(|e| e.to_string())?;
        let mut by_start: std::collections::BTreeMap<u64, Bucket> = std::collections::BTreeMap::new();
        for (start, bytes_in, bytes_out) in totals {
            by_start.entry(start).or_insert_with(|| Bucket { start, ..Bucket::default() }).total = Cell {
                bytes_in,
                bytes_out,
                observed: false,
            };
        }
        for (start, kind, a, b, org, bytes_in, bytes_out, observed) in cells {
            let bucket = by_start.entry(start).or_insert_with(|| Bucket { start, ..Bucket::default() });
            let cell = Cell {
                bytes_in,
                bytes_out,
                observed,
            };
            let net = |asn: String| NetworkKey { asn, organisation: org.clone() };
            match kind.as_str() {
                "as" => bucket.app_service.entry((a, b)).or_default().add(cell),
                "an" => bucket.app_network.entry((a, net(b))).or_default().add(cell),
                "sn" => bucket.service_network.entry((a, net(b))).or_default().add(cell),
                _ => {}
            }
        }
        h.buckets = by_start.into_values().collect();
        h.app_meta = apps.into_iter().map(|(id, name, path, windows)| (id, (name, path, windows))).collect();
        h.db = Some(db);
        h.last_flush = now;
        Ok(h)
    }

    #[must_use]
    pub fn retention_hours(&self) -> u64 {
        self.retention_hours
    }

    pub fn set_retention_hours(&mut self, hours: u64, now: u64) {
        self.retention_hours = hours.clamp(1, MAX_RETENTION_HOURS);
        if let Some(db) = &self.db {
            let _ = db.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('retention_hours', ?1)",
                [self.retention_hours.to_string()],
            );
        }
        self.expire(now);
    }

    /// Forgets everything, in memory and on disk.
    pub fn delete_all(&mut self) {
        self.buckets.clear();
        self.app_meta.clear();
        if let Some(db) = &self.db {
            let _ = db.execute_batch("DELETE FROM totals; DELETE FROM cells; DELETE FROM apps; VACUUM;");
        }
    }

    /// Remembers an app's name, path and whether it is part of Windows, for display after restarts.
    pub fn note_app(&mut self, id: &str, name: &str, path: &str, windows: bool) {
        if self
            .app_meta
            .get(id)
            .is_some_and(|(n, p, w)| n == name && *w == windows && (p == path || path.is_empty()))
        {
            return;
        }
        let path = if path.is_empty() {
            self.app_meta.get(id).map_or_else(String::new, |(_, p, _)| p.clone())
        } else {
            path.to_string()
        };
        if let Some(db) = &self.db {
            let _ = db.execute(
                "INSERT OR REPLACE INTO apps (id, name, path, windows) VALUES (?1, ?2, ?3, ?4)",
                params![id, name, path, windows],
            );
        }
        self.app_meta.insert(id.to_string(), (name.to_string(), path, windows));
    }

    #[must_use]
    pub fn app_meta(&self) -> &HashMap<String, (String, String, bool)> {
        &self.app_meta
    }

    /// Saves one bucket, replacing what was stored for its start time.
    fn persist(&self, index: usize) {
        let (Some(db), Some(b)) = (&self.db, self.buckets.get(index)) else {
            return;
        };
        let write = || -> rusqlite::Result<()> {
            let tx = db.unchecked_transaction()?;
            let start = to_i64(b.start);
            tx.execute("DELETE FROM cells WHERE start = ?1", [start])?;
            tx.execute(
                "INSERT OR REPLACE INTO totals (start, bytes_in, bytes_out) VALUES (?1, ?2, ?3)",
                params![start, to_i64(b.total.bytes_in), to_i64(b.total.bytes_out)],
            )?;
            {
                let mut insert = tx.prepare(
                    "INSERT INTO cells (start, kind, a, b, org, bytes_in, bytes_out, observed) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )?;
                for ((a, svc), c) in &b.app_service {
                    insert.execute(params![start, "as", a, svc, "", to_i64(c.bytes_in), to_i64(c.bytes_out), c.observed])?;
                }
                for (kind, table) in [("an", &b.app_network), ("sn", &b.service_network)] {
                    for ((a, net), c) in table {
                        insert.execute(params![start, kind, a, net.asn, net.organisation, to_i64(c.bytes_in), to_i64(c.bytes_out), false])?;
                    }
                }
            }
            tx.commit()
        };
        let _ = write();
    }

    /// Saves the open bucket if the last save is older than [`FLUSH_SECS`].
    pub fn flush(&mut self, now: u64, force: bool) {
        if self.db.is_some() && !self.buckets.is_empty() && (force || now.saturating_sub(self.last_flush) >= FLUSH_SECS) {
            self.persist(self.buckets.len() - 1);
            self.last_flush = now;
        }
    }

    fn bucket(&mut self, now: u64) -> &mut Bucket {
        let start = now - now % BUCKET_SECS;
        if self.buckets.back().is_none_or(|b| b.start != start) {
            if let Some(last) = self.buckets.back_mut() {
                compact(last);
                self.persist(self.buckets.len() - 1);
            }
            self.buckets.push_back(Bucket {
                start,
                ..Bucket::default()
            });
            self.expire(now);
        }
        let last = self.buckets.len() - 1;
        &mut self.buckets[last]
    }

    fn expire(&mut self, now: u64) {
        let oldest = now.saturating_sub(self.retention_hours * 3600);
        while self.buckets.front().is_some_and(|b| b.start + BUCKET_SECS <= oldest) {
            self.buckets.pop_front();
        }
        if let Some(db) = &self.db {
            let cutoff = to_i64(oldest.saturating_sub(BUCKET_SECS));
            let _ = db.execute("DELETE FROM totals WHERE start < ?1", [cutoff]);
            let _ = db.execute("DELETE FROM cells WHERE start < ?1", [cutoff]);
        }
    }

    /// Adds the interface totals for one tick.
    pub fn record_total(&mut self, now: u64, bytes_in: u64, bytes_out: u64) {
        self.bucket(now).total.add(Cell {
            bytes_in,
            bytes_out,
            observed: false,
        });
    }

    /// Adds one connection's bytes for one tick.
    pub fn record(&mut self, now: u64, app: &str, service: Option<&str>, network: NetworkKey, cell: Cell) {
        let b = self.bucket(now);
        b.app_service
            .entry((app.to_string(), service.unwrap_or(UNKNOWN).to_string()))
            .or_default()
            .add(cell);
        b.service_network
            .entry((service.unwrap_or(UNKNOWN).to_string(), network.clone()))
            .or_default()
            .add(Cell { observed: false, ..cell });
        b.app_network
            .entry((app.to_string(), network))
            .or_default()
            .add(Cell { observed: false, ..cell });
    }

    fn buckets<'a>(&'a self, f: Filter<'a>) -> impl Iterator<Item = &'a Bucket> {
        self.buckets.iter().filter(move |b| b.start + BUCKET_SECS > f.since)
    }

    /// Services, largest first.
    #[must_use]
    pub fn services(&self, f: Filter<'_>) -> Vec<ServiceTotal> {
        let mut acc: HashMap<&str, (Cell, Vec<String>)> = HashMap::new();
        for b in self.buckets(f) {
            for ((app, service), cell) in &b.app_service {
                if f.app.is_some_and(|a| a != app) || f.service.is_some_and(|s| s != service) {
                    continue;
                }
                let e = acc.entry(service.as_str()).or_default();
                e.0.add(*cell);
                if !e.1.contains(app) {
                    e.1.push(app.clone());
                }
            }
        }
        let mut v: Vec<ServiceTotal> = acc
            .into_iter()
            .filter(|(_, (c, _))| c.total() > 0)
            .map(|(name, (c, mut apps))| {
                apps.sort();
                ServiceTotal {
                    name: name.to_string(),
                    bytes_in: c.bytes_in,
                    bytes_out: c.bytes_out,
                    confidence: if c.observed { "high" } else { "medium" },
                    apps,
                }
            })
            .collect();
        v.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)).then_with(|| a.name.cmp(&b.name)));
        v
    }

    /// Networks (autonomous systems), largest first, filtered by app or by service.
    /// With a service filter, `apps` lists the services' networks without app breakdown.
    #[must_use]
    pub fn networks(&self, f: Filter<'_>) -> Vec<NetworkTotal> {
        let mut acc: HashMap<&NetworkKey, (Cell, Vec<String>)> = HashMap::new();
        for b in self.buckets(f) {
            let table = if f.service.is_some() { &b.service_network } else { &b.app_network };
            for ((owner, net), cell) in table {
                let app = owner;
                let skip = match f.service {
                    Some(s) => s != owner,
                    None => f.app.is_some_and(|a| a != owner),
                };
                if skip || f.network.is_some_and(|n| n != net.asn) {
                    continue;
                }
                let e = acc.entry(net).or_default();
                e.0.add(*cell);
                if f.service.is_none() && !e.1.contains(app) {
                    e.1.push(app.clone());
                }
            }
        }
        let mut v: Vec<NetworkTotal> = acc
            .into_iter()
            .filter(|(_, (c, _))| c.total() > 0)
            .map(|(k, (c, mut apps))| {
                apps.sort();
                NetworkTotal {
                    asn: k.asn.clone(),
                    organisation: k.organisation.clone(),
                    bytes_in: c.bytes_in,
                    bytes_out: c.bytes_out,
                    apps,
                }
            })
            .collect();
        v.sort_by(|a, b| (b.bytes_in + b.bytes_out).cmp(&(a.bytes_in + a.bytes_out)).then_with(|| a.asn.cmp(&b.asn)));
        v
    }

    /// Bytes per app.
    #[must_use]
    pub fn apps(&self, f: Filter<'_>) -> Vec<(String, u64)> {
        let mut acc: HashMap<String, u64> = HashMap::new();
        for b in self.buckets(f) {
            for ((app, service), cell) in &b.app_service {
                if f.service.is_none_or(|s| s == service) {
                    *acc.entry(app.clone()).or_default() += cell.total();
                }
            }
        }
        top(acc, usize::MAX)
    }

    /// Per-app fingerprints over the `count` buckets ending with the one containing `now`.
    /// Apps without traffic in the window are left out.
    #[must_use]
    pub fn fingerprints(&self, now: u64, count: usize) -> Vec<Fingerprint> {
        let count = count.max(1);
        let last = now - now % BUCKET_SECS;
        let first = last.saturating_sub(BUCKET_SECS * (count as u64 - 1));
        let mut acc: HashMap<&str, (Fingerprint, std::collections::HashSet<&str>, std::collections::HashSet<&str>)> = HashMap::new();
        for b in self.buckets.iter().filter(|b| b.start >= first && b.start <= last) {
            let i = usize::try_from((b.start - first) / BUCKET_SECS).unwrap_or(0).min(count - 1);
            for ((app, service), cell) in &b.app_service {
                let e = acc.entry(app.as_str()).or_insert_with(|| {
                    (
                        Fingerprint { app: app.clone(), down: vec![0; count], up: vec![0; count], services: 0, networks: 0, observed_bytes: 0, total: 0 },
                        std::collections::HashSet::new(),
                        std::collections::HashSet::new(),
                    )
                });
                e.0.down[i] += cell.bytes_in;
                e.0.up[i] += cell.bytes_out;
                e.0.total += cell.total();
                if cell.observed {
                    e.0.observed_bytes += cell.total();
                }
                if service != UNKNOWN && cell.total() > 0 {
                    e.1.insert(service.as_str());
                }
            }
            for ((app, net), cell) in &b.app_network {
                if !net.asn.is_empty()
                    && cell.total() > 0
                    && let Some(e) = acc.get_mut(app.as_str())
                {
                    e.2.insert(net.asn.as_str());
                }
            }
        }
        let mut v: Vec<Fingerprint> = acc
            .into_values()
            .filter(|(f, _, _)| f.total > 0)
            .map(|(mut f, s, n)| {
                f.services = u32::try_from(s.len()).unwrap_or(u32::MAX);
                f.networks = u32::try_from(n.len()).unwrap_or(u32::MAX);
                f
            })
            .collect();
        v.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.app.cmp(&b.app)));
        v
    }

    /// One entry per bucket in the window, oldest first.
    #[must_use]
    pub fn periods(&self, f: Filter<'_>) -> Vec<Period> {
        self.buckets(f)
            .map(|b| {
                let mut apps: HashMap<String, u64> = HashMap::new();
                let mut services: HashMap<String, u64> = HashMap::new();
                for ((app, service), cell) in &b.app_service {
                    *apps.entry(app.clone()).or_default() += cell.total();
                    if service != UNKNOWN {
                        *services.entry(service.clone()).or_default() += cell.total();
                    }
                }
                Period {
                    start: b.start,
                    bytes_in: b.total.bytes_in,
                    bytes_out: b.total.bytes_out,
                    top_apps: top(apps, 3),
                    top_services: top(services, 3),
                }
            })
            .collect()
    }
}

/// Bounds a finished bucket: small pairs are merged into the app's "unidentified"/"unknown" rows.
fn compact(b: &mut Bucket) {
    fn shrink<K: Clone + Eq + std::hash::Hash>(map: &mut HashMap<(String, K), Cell>, unknown: &K) {
        if map.len() <= MAX_PAIRS {
            return;
        }
        let mut entries: Vec<_> = map.drain().collect();
        entries.sort_by_key(|(_, c)| std::cmp::Reverse(c.total()));
        let rest = entries.split_off(MAX_PAIRS);
        map.extend(entries);
        for ((app, _), cell) in rest {
            map.entry((app, unknown.clone())).or_default().add(Cell { observed: false, ..cell });
        }
    }
    shrink(&mut b.app_service, &UNKNOWN.to_string());
    shrink(&mut b.app_network, &NetworkKey::default());
    shrink(&mut b.service_network, &NetworkKey::default());
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn cell(bytes_in: u64, bytes_out: u64, observed: bool) -> Cell {
        Cell {
            bytes_in,
            bytes_out,
            observed,
        }
    }

    #[test]
    fn fingerprints_follow_buckets_and_count_each_cell_kind_once() {
        let mut h = History::default();
        let t0 = 1_000_200; // bucket start 1_000_200 (divisible by 300)
        assert_eq!(t0 % BUCKET_SECS, 0);
        h.record(t0, "firefox", Some("Mozilla"), net("15169"), cell(100, 10, true));
        h.record(t0 + 10, "firefox", Some("GitHub"), net("36459"), cell(50, 5, false));
        h.record(t0 + BUCKET_SECS * 2, "firefox", None, NetworkKey::default(), cell(7, 3, false));
        h.record(t0 + BUCKET_SECS * 2, "curl", Some("GitHub"), net("36459"), cell(1, 1, false));
        let now = t0 + BUCKET_SECS * 2 + 30;
        let f = h.fingerprints(now, 4);
        assert_eq!(f.len(), 2);
        let ff = &f[0];
        assert_eq!(ff.app, "firefox");
        // 4 buckets ending with the open one: t0 is index 1
        assert_eq!(ff.down, vec![0, 150, 0, 7]);
        assert_eq!(ff.up, vec![0, 15, 0, 3]);
        assert_eq!(ff.total, 175, "app × service cells only, not app × network as well");
        assert_eq!(ff.observed_bytes, 110);
        assert_eq!((ff.services, ff.networks), (2, 2), "unidentified service and unknown network not counted");
        // a window that ends before the traffic sees none of the later bucket
        let early = h.fingerprints(t0 + 5, 1);
        assert_eq!(early.len(), 1);
        assert_eq!(early[0].down, vec![150]);
        // nothing in range: empty, and count 0 is treated as 1
        assert_eq!(h.fingerprints(t0 + BUCKET_SECS * 40, 0).len(), 0);
    }

    fn net(asn: &str) -> NetworkKey {
        NetworkKey {
            asn: asn.into(),
            organisation: format!("Org {asn}"),
        }
    }

    #[test]
    fn aggregates_and_expires_by_retention() {
        let mut h = History::default();
        h.set_retention_hours(1, 0);
        let t0 = 10 * 3600;
        h.record(t0, "firefox", Some("YouTube"), net("15169"), cell(1000, 10, true));
        h.record(t0 + 1, "firefox", Some("YouTube"), net("852"), cell(500, 5, false));
        h.record(t0 + 2, "firefox", None, net("13335"), cell(200, 0, false));
        h.record(t0 + 3, "steam", Some("Steam"), net("32590"), cell(50, 50, false));
        let s = h.services(Filter::default());
        assert_eq!((s[0].name.as_str(), s[0].bytes_in, s[0].confidence), ("YouTube", 1500, "high"));
        assert_eq!(s.iter().find(|x| x.name == "Steam").unwrap().confidence, "medium");
        assert!(s.iter().any(|x| x.name == UNKNOWN && x.bytes_in == 200));
        let yt_apps = h.apps(Filter { service: Some("YouTube"), ..Filter::default() });
        assert_eq!(yt_apps, vec![("firefox".to_string(), 1515)]);
        let nets = h.networks(Filter { app: Some("firefox"), ..Filter::default() });
        assert_eq!(nets.iter().map(|n| n.asn.as_str()).collect::<Vec<_>>(), ["15169", "852", "13335"]);
        let yt_nets = h.networks(Filter { service: Some("YouTube"), ..Filter::default() });
        assert_eq!(yt_nets.iter().map(|n| n.asn.as_str()).collect::<Vec<_>>(), ["15169", "852"]);
        // two hours later everything from t0 has expired
        h.record(t0 + 7200, "firefox", None, net("1"), cell(1, 1, false));
        assert_eq!(h.periods(Filter::default()).len(), 1);
        assert!(h.services(Filter::default()).iter().all(|s| s.name != "YouTube"));
    }

    #[test]
    fn every_byte_is_counted_once_per_view() {
        let mut h = History::default();
        h.record(0, "firefox", Some("YouTube"), net("15169"), cell(1000, 10, true));
        h.record(1, "firefox", None, net("852"), cell(500, 5, false));
        h.record(2, "steam", Some("Steam"), net("32590"), cell(70, 30, false));
        let f = Filter::default();
        let by_service: u64 = h.services(f).iter().map(|s| s.bytes_in + s.bytes_out).sum();
        let by_network: u64 = h.networks(f).iter().map(|n| n.bytes_in + n.bytes_out).sum();
        let by_app: u64 = h.apps(f).iter().map(|(_, b)| b).sum();
        assert_eq!((by_service, by_network, by_app), (1615, 1615, 1615));
    }

    #[test]
    fn persists_and_deletes() {
        let path = std::env::temp_dir().join(format!("trinetra-history-test-{}.sqlite", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let t0 = 1_000_000;
        {
            let mut h = History::open(&path, t0).unwrap();
            h.set_retention_hours(6, t0);
            h.note_app("firefox", "Firefox", "C:\\Program Files\\Mozilla Firefox\\firefox.exe", false);
            h.record(t0, "firefox", Some("YouTube"), net("15169"), cell(1000, 10, true));
            h.record_total(t0, 1000, 10);
            h.flush(t0, true);
        }
        let mut h = History::open(&path, t0 + 10).unwrap();
        assert_eq!(h.retention_hours(), 6);
        assert_eq!(h.services(Filter::default())[0].name, "YouTube");
        assert_eq!(h.networks(Filter { service: Some("YouTube"), ..Filter::default() })[0].asn, "15169");
        assert!(h.app_meta().contains_key("firefox"));
        h.delete_all();
        drop(h);
        let h = History::open(&path, t0 + 20).unwrap();
        assert!(h.services(Filter::default()).is_empty());
        drop(h);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn finished_buckets_are_bounded() {
        let mut h = History::default();
        for i in 0..(MAX_PAIRS as u64 + 50) {
            h.record(0, "app", Some(&format!("s{i}")), net(&i.to_string()), cell(i + 1, 0, false));
        }
        h.record(BUCKET_SECS, "app", None, net("x"), cell(1, 0, false)); // closes the first bucket
        let first = &h.buckets[0];
        assert!(first.app_service.len() <= MAX_PAIRS + 1);
        let total: u64 = first.app_service.values().map(|c| c.bytes_in).sum();
        assert_eq!(total, (1..=(MAX_PAIRS as u64 + 50)).sum::<u64>());
    }
}
