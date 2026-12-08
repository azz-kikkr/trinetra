//! A small, generic, persistent time-series store for summed quantities (bytes, and later other
//! counters such as CPU time or AI tokens): **series** × **metric** × **tier**.
//!
//! Every value added is written to all tiers at once (5-minute, hour, day, month), inside one
//! transaction together with the caller's state, so coarser totals always exist before finer
//! rows are deleted by retention, and a crash can neither lose nor double-count a delta.
//! Hour, day and month boundaries follow the local time zone (a "day" is a local calendar day).

use jiff::tz::TimeZone;
use jiff::{Timestamp, Zoned};
use rusqlite::{Connection, params};
use std::collections::HashMap;
use std::path::Path;

/// Storage granularities. The 5-minute tier is UTC-aligned (identical in local time except for
/// zones with 45-minute offsets); the others are local-time aligned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tier {
    FiveMin = 0,
    Hour = 1,
    Day = 2,
    Month = 3,
}

impl Tier {
    pub const ALL: [Tier; 4] = [Tier::FiveMin, Tier::Hour, Tier::Day, Tier::Month];

    fn from_i64(v: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|t| *t as i64 == v)
    }
}

/// How long each tier is kept (days; `None` = forever).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Retention {
    pub five_min_days: u64,
    pub hour_days: u64,
    pub day_days: u64,
    /// Monthly totals are kept forever unless set
    pub month_days: Option<u64>,
}

impl Default for Retention {
    fn default() -> Self {
        Self { five_min_days: 7, hour_days: 90, day_days: 730, month_days: None }
    }
}

impl Retention {
    /// Clamped to sane bounds; each tier keeps at least as long as the finer one.
    #[must_use]
    pub fn clamped(self) -> Self {
        let five = self.five_min_days.clamp(1, 31);
        let hour = self.hour_days.clamp(five, 366);
        let day = self.day_days.clamp(hour, 3_660);
        Self { five_min_days: five, hour_days: hour, day_days: day, month_days: self.month_days.map(|m| m.max(day)) }
    }

    fn days(self, t: Tier) -> Option<u64> {
        match t {
            Tier::FiveMin => Some(self.five_min_days),
            Tier::Hour => Some(self.hour_days),
            Tier::Day => Some(self.day_days),
            Tier::Month => self.month_days,
        }
    }
}

/// Start of the bucket containing `t` (unix seconds) in `tier`, in time zone `tz`.
#[must_use]
pub fn bucket_start(tier: Tier, t: i64, tz: &TimeZone) -> i64 {
    if tier == Tier::FiveMin {
        return t - t.rem_euclid(300);
    }
    let Ok(ts) = Timestamp::from_second(t) else { return t };
    let z: Zoned = ts.to_zoned(tz.clone());
    let start = match tier {
        Tier::Hour => z.with().minute(0).second(0).subsec_nanosecond(0).build(),
        Tier::Day => z.start_of_day(),
        Tier::Month => z.first_of_month().and_then(|m| m.start_of_day()),
        Tier::FiveMin => return t - t.rem_euclid(300),
    };
    start.map_or(t, |s| s.timestamp().as_second())
}

/// End (exclusive) of the bucket starting at `start`.
#[must_use]
pub fn bucket_end(tier: Tier, start: i64, tz: &TimeZone) -> i64 {
    let next = match tier {
        Tier::FiveMin => return start + 300,
        // one hour on, then snapped (DST transitions make some local hours shorter or longer)
        Tier::Hour => start + 3_600,
        Tier::Day => start + 26 * 3_600,
        Tier::Month => start + 32 * 86_400,
    };
    bucket_start(tier, next, tz).max(start + 1)
}

/// One row of a query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub start: i64,
    pub series: String,
    pub metric: String,
    pub value: u64,
}

const SCHEMA_VERSION: i64 = 1;
const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS series (
        id TEXT PRIMARY KEY, label TEXT NOT NULL, kind TEXT NOT NULL, detail TEXT NOT NULL,
        first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS rollup (
        tier INTEGER NOT NULL, start INTEGER NOT NULL, series TEXT NOT NULL, metric TEXT NOT NULL,
        value INTEGER NOT NULL, PRIMARY KEY (tier, start, series, metric)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS state (series TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS gaps (
        series TEXT NOT NULL, start INTEGER NOT NULL, end INTEGER NOT NULL, cause TEXT NOT NULL,
        a INTEGER NOT NULL, b INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS gaps_end ON gaps (end);
";

/// A recovered span, kept so reports can say which periods are estimates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gap {
    pub series: String,
    pub start: i64,
    pub end: i64,
    pub cause: String,
    /// The two metrics' totals over the span (for interfaces: bytes in, bytes out)
    pub a: u64,
    pub b: u64,
}

/// Series description shown in reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeriesInfo {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub detail: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

pub struct Store {
    db: Connection,
    tz: TimeZone,
    /// Increments not yet written: (tier, start, series, metric) -> value
    pending: HashMap<(Tier, i64, String, String), u64>,
    pending_gaps: Vec<Gap>,
    pending_series: HashMap<String, SeriesInfo>,
    retention: Retention,
}

impl Store {
    /// Opens (or creates) the store. Newer unknown schema versions are refused rather than
    /// rewritten, so a downgrade never damages data.
    ///
    /// # Errors
    /// When the database can't be opened or has a newer schema.
    pub fn open(path: &Path, tz: TimeZone) -> Result<Self, String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        let db = Connection::open(path).map_err(|e| e.to_string())?;
        Self::init(db, tz)
    }

    /// An in-memory store (tests).
    ///
    /// # Errors
    /// When SQLite fails.
    pub fn in_memory(tz: TimeZone) -> Result<Self, String> {
        Self::init(Connection::open_in_memory().map_err(|e| e.to_string())?, tz)
    }

    fn init(db: Connection, tz: TimeZone) -> Result<Self, String> {
        let _ = db.pragma_update(None, "journal_mode", "WAL");
        let _ = db.pragma_update(None, "synchronous", "NORMAL");
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(|e| e.to_string())?;
        if version > SCHEMA_VERSION {
            return Err(format!("accounting database schema {version} is newer than this version of Trinetra ({SCHEMA_VERSION})"));
        }
        db.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        db.pragma_update(None, "user_version", SCHEMA_VERSION).map_err(|e| e.to_string())?;
        let retention = db
            .query_row("SELECT value FROM meta WHERE key = 'retention'", [], |r| r.get::<_, String>(0))
            .ok()
            .and_then(|v| serde_json::from_str::<Retention>(&v).ok())
            .unwrap_or_default()
            .clamped();
        Ok(Self { db, tz, pending: HashMap::new(), pending_gaps: Vec::new(), pending_series: HashMap::new(), retention })
    }

    #[must_use]
    pub fn time_zone(&self) -> &TimeZone {
        &self.tz
    }

    #[must_use]
    pub fn retention(&self) -> Retention {
        self.retention
    }

    /// # Errors
    /// When SQLite fails.
    pub fn set_retention(&mut self, r: Retention) -> Result<Retention, String> {
        self.retention = r.clamped();
        let v = serde_json::to_string(&self.retention).map_err(|e| e.to_string())?;
        self.db
            .execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('retention', ?1)", [v])
            .map_err(|e| e.to_string())?;
        Ok(self.retention)
    }

    /// A setting (small text value).
    #[must_use]
    pub fn setting(&self, key: &str) -> Option<String> {
        self.db.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).ok()
    }

    /// # Errors
    /// When SQLite fails.
    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        self.db
            .execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)", [key, value])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Records (or refreshes) a series' description; written with the next flush.
    pub fn note_series(&mut self, info: SeriesInfo) {
        self.pending_series.insert(info.id.clone(), info);
    }

    /// Adds `value` of `metric` over `[from, to)` (unix seconds), spread over the 5-minute
    /// buckets in proportion to their overlap, and into every coarser tier. Pending until flush.
    pub fn add(&mut self, series: &str, metric: &str, from: i64, to: i64, value: u64) {
        if value == 0 {
            return;
        }
        let to = to.max(from + 1);
        let span = u128::try_from(to - from).unwrap_or(1).max(1);
        let mut assigned: u64 = 0;
        let mut t = bucket_start(Tier::FiveMin, from, &self.tz);
        while t < to {
            let end = t + 300;
            let overlap = u128::try_from(end.min(to) - t.max(from)).unwrap_or(0);
            // the last bucket takes the remainder, so the parts always sum to `value` exactly
            let part = if end >= to {
                value - assigned
            } else {
                u64::try_from(u128::from(value) * overlap / span).unwrap_or(0).min(value - assigned)
            };
            assigned += part;
            if part > 0 {
                let mid = t.max(from);
                for tier in Tier::ALL {
                    let start = if tier == Tier::FiveMin { t } else { bucket_start(tier, mid, &self.tz) };
                    *self.pending.entry((tier, start, series.to_string(), metric.to_string())).or_default() += part;
                }
            }
            t = end;
        }
    }

    /// Keeps a recovered span for reports (written with the next flush).
    pub fn note_gap(&mut self, gap: Gap) {
        self.pending_gaps.push(gap);
    }

    /// Writes everything pending plus the caller's `state` (series -> serialized state) in one
    /// transaction. Either all of it is stored or none of it.
    ///
    /// # Errors
    /// When SQLite fails (nothing pending is lost: it is retried with the next flush).
    pub fn flush(&mut self, state: &[(String, String)]) -> Result<(), String> {
        let tx = self.db.transaction().map_err(|e| e.to_string())?;
        {
            let mut up = tx
                .prepare_cached(
                    "INSERT INTO rollup (tier, start, series, metric, value) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (tier, start, series, metric) DO UPDATE SET value = value + excluded.value",
                )
                .map_err(|e| e.to_string())?;
            for ((tier, start, series, metric), v) in &self.pending {
                up.execute(params![*tier as i64, start, series, metric, i64::try_from(*v).unwrap_or(i64::MAX)])
                    .map_err(|e| e.to_string())?;
            }
            let mut st = tx
                .prepare_cached("INSERT OR REPLACE INTO state (series, value) VALUES (?1, ?2)")
                .map_err(|e| e.to_string())?;
            for (k, v) in state {
                st.execute([k, v]).map_err(|e| e.to_string())?;
            }
            let mut gp = tx
                .prepare_cached("INSERT INTO gaps (series, start, end, cause, a, b) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")
                .map_err(|e| e.to_string())?;
            for g in &self.pending_gaps {
                gp.execute(params![g.series, g.start, g.end, g.cause, i64::try_from(g.a).unwrap_or(i64::MAX), i64::try_from(g.b).unwrap_or(i64::MAX)])
                    .map_err(|e| e.to_string())?;
            }
            let mut se = tx
                .prepare_cached(
                    "INSERT INTO series (id, label, kind, detail, first_seen, last_seen) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT (id) DO UPDATE SET label = excluded.label, kind = excluded.kind,
                       detail = excluded.detail, last_seen = max(last_seen, excluded.last_seen)",
                )
                .map_err(|e| e.to_string())?;
            for s in self.pending_series.values() {
                se.execute(params![s.id, s.label, s.kind, s.detail, s.first_seen, s.last_seen]).map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;
        self.pending.clear();
        self.pending_gaps.clear();
        self.pending_series.clear();
        Ok(())
    }

    /// Forgets every saved state (baselines).
    ///
    /// # Errors
    /// When SQLite fails.
    pub fn clear_states(&mut self) -> Result<(), String> {
        self.db.execute("DELETE FROM state", []).map(|_| ()).map_err(|e| e.to_string())
    }

    /// Saved state of every series.
    #[must_use]
    pub fn states(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        if let Ok(mut q) = self.db.prepare("SELECT series, value FROM state")
            && let Ok(rows) = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        {
            out.extend(rows.flatten());
        }
        out
    }

    /// Deletes rows older than retention. Coarser tiers already hold the same totals (every value
    /// is written to all tiers at once), so nothing is lost but resolution.
    ///
    /// # Errors
    /// When SQLite fails.
    pub fn apply_retention(&mut self, now: i64) -> Result<usize, String> {
        let mut deleted = 0;
        for tier in Tier::ALL {
            if let Some(days) = self.retention.days(tier) {
                let cutoff = now - i64::try_from(days).unwrap_or(i64::MAX / 86_400) * 86_400;
                deleted += self
                    .db
                    .execute("DELETE FROM rollup WHERE tier = ?1 AND start < ?2", params![tier as i64, cutoff])
                    .map_err(|e| e.to_string())?;
            }
        }
        let gap_cutoff = now - i64::try_from(self.retention.day_days).unwrap_or(730) * 86_400;
        deleted += self.db.execute("DELETE FROM gaps WHERE end < ?1", [gap_cutoff]).map_err(|e| e.to_string())?;
        Ok(deleted)
    }

    /// Rows of `tier` with `from <= start < to`, for the given series (all if empty).
    ///
    /// # Errors
    /// When SQLite fails.
    pub fn query(&self, tier: Tier, from: i64, to: i64, series: &[String]) -> Result<Vec<Row>, String> {
        let mut q = self
            .db
            .prepare_cached("SELECT start, series, metric, value FROM rollup WHERE tier = ?1 AND start >= ?2 AND start < ?3 ORDER BY start")
            .map_err(|e| e.to_string())?;
        let rows = q
            .query_map(params![tier as i64, from, to], |r| {
                Ok(Row { start: r.get(0)?, series: r.get(1)?, metric: r.get(2)?, value: u64::try_from(r.get::<_, i64>(3)?).unwrap_or(0) })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().filter(|r| series.is_empty() || series.contains(&r.series)).collect())
    }

    /// Recovered spans overlapping `[from, to)`.
    ///
    /// # Errors
    /// When SQLite fails.
    pub fn gaps(&self, from: i64, to: i64) -> Result<Vec<Gap>, String> {
        let mut q = self
            .db
            .prepare_cached("SELECT series, start, end, cause, a, b FROM gaps WHERE end > ?1 AND start < ?2 ORDER BY start")
            .map_err(|e| e.to_string())?;
        let rows = q
            .query_map(params![from, to], |r| {
                Ok(Gap {
                    series: r.get(0)?,
                    start: r.get(1)?,
                    end: r.get(2)?,
                    cause: r.get(3)?,
                    a: u64::try_from(r.get::<_, i64>(4)?).unwrap_or(0),
                    b: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    }

    /// Every series ever seen.
    #[must_use]
    pub fn series(&self) -> Vec<SeriesInfo> {
        let Ok(mut q) = self.db.prepare("SELECT id, label, kind, detail, first_seen, last_seen FROM series ORDER BY label") else {
            return Vec::new();
        };
        q.query_map([], |r| {
            Ok(SeriesInfo { id: r.get(0)?, label: r.get(1)?, kind: r.get(2)?, detail: r.get(3)?, first_seen: r.get(4)?, last_seen: r.get(5)? })
        })
        .map_or_else(|_| Vec::new(), |rows| rows.flatten().collect())
    }

    /// Earliest bucket start of `tier` (when recording began at that resolution).
    #[must_use]
    pub fn earliest(&self, tier: Tier) -> Option<i64> {
        self.db.query_row("SELECT min(start) FROM rollup WHERE tier = ?1", [tier as i64], |r| r.get(0)).ok().flatten()
    }

    /// Size of the database file(s) in bytes.
    #[must_use]
    pub fn size_bytes(&self) -> u64 {
        self.db
            .path()
            .map_or(0, |p| ["", "-wal"].iter().filter_map(|s| std::fs::metadata(format!("{p}{s}")).ok()).map(|m| m.len()).sum())
    }

    /// Tiers present in the database (diagnostics).
    #[must_use]
    pub fn tiers_present(&self) -> Vec<Tier> {
        let Ok(mut q) = self.db.prepare("SELECT DISTINCT tier FROM rollup") else { return Vec::new() };
        q.query_map([], |r| r.get::<_, i64>(0)).map_or_else(|_| Vec::new(), |r| r.flatten().filter_map(Tier::from_i64).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tz() -> TimeZone {
        TimeZone::get("America/Vancouver").expect("tz database")
    }
    // 2026-03-07 12:00 PST (UTC-8); DST starts 2026-03-08 02:00
    const T: i64 = 1_772_913_600;

    fn total(s: &Store, tier: Tier, metric: &str) -> u64 {
        s.query(tier, 0, i64::MAX, &[]).unwrap().iter().filter(|r| r.metric == metric).map(|r| r.value).sum()
    }

    #[test]
    fn every_tier_holds_the_same_total() {
        let mut s = Store::in_memory(tz()).unwrap();
        s.add("wifi", "rx", T + 10, T + 40, 1_000);
        s.add("wifi", "rx", T + 290, T + 910, 9_001); // spans three 5-minute buckets
        s.flush(&[]).unwrap();
        for tier in Tier::ALL {
            assert_eq!(total(&s, tier, "rx"), 10_001, "{tier:?}");
        }
        let five = s.query(Tier::FiveMin, 0, i64::MAX, &[]).unwrap();
        assert_eq!(five.len(), 4, "{five:?}");
    }

    #[test]
    fn local_days_follow_the_time_zone_and_dst() {
        let z = tz();
        let day = bucket_start(Tier::Day, T, &z);
        assert_eq!(day, T - 12 * 3_600, "local midnight PST");
        // the DST-change day is 23 hours long
        let dst_day = bucket_start(Tier::Day, T + 86_400, &z);
        assert_eq!(bucket_end(Tier::Day, dst_day, &z) - dst_day, 23 * 3_600);
        let month = bucket_start(Tier::Month, T, &z);
        assert_eq!(bucket_end(Tier::Month, month, &z) - month, 31 * 86_400 - 3_600, "March with the DST hour");
    }

    #[test]
    fn retention_deletes_only_finer_rows_and_keeps_totals() {
        let mut s = Store::in_memory(tz()).unwrap();
        s.add("wifi", "tx", T, T + 60, 500);
        s.flush(&[]).unwrap();
        let later = T + 8 * 86_400; // past 7 days of 5-minute data
        s.apply_retention(later).unwrap();
        assert_eq!(total(&s, Tier::FiveMin, "tx"), 0);
        assert_eq!(total(&s, Tier::Hour, "tx"), 500);
        assert_eq!(total(&s, Tier::Day, "tx"), 500);
        assert_eq!(total(&s, Tier::Month, "tx"), 500);
    }

    #[test]
    fn flush_is_atomic_with_state_and_never_double_counts() {
        let mut s = Store::in_memory(tz()).unwrap();
        s.add("wifi", "rx", T, T + 15, 100);
        s.flush(&[("wifi".into(), "state-1".into())]).unwrap();
        s.flush(&[("wifi".into(), "state-1".into())]).unwrap(); // nothing pending: no double add
        assert_eq!(total(&s, Tier::Day, "rx"), 100);
        assert_eq!(s.states().get("wifi").map(String::as_str), Some("state-1"));
    }

    #[test]
    fn newer_schemas_are_refused() {
        let db = Connection::open_in_memory().unwrap();
        db.pragma_update(None, "user_version", SCHEMA_VERSION + 1).unwrap();
        assert!(Store::init(db, tz()).is_err());
    }

    #[test]
    fn retention_is_clamped_monotonic() {
        let r = Retention { five_min_days: 90, hour_days: 3, day_days: 1, month_days: Some(1) }.clamped();
        assert!(r.five_min_days <= r.hour_days && r.hour_days <= r.day_days && r.month_days.unwrap() >= r.day_days);
    }
}
