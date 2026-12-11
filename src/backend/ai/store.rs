//! `ai.sqlite`: inferred answers and hourly AI usage per app and service. Bounded: rows older than
//! [`RETENTION_DAYS`] and rows beyond the caps are deleted on every flush. Written only by the
//! process holding the data folder's writer lock.

use super::{AnswerRecord, UsageKey};
use rusqlite::{Connection, params};
use std::path::Path;

pub const RETENTION_DAYS: i64 = 90;
pub const MAX_ANSWERS: i64 = 100_000;
pub const MAX_USAGE: i64 = 200_000;

pub struct Store {
    db: Connection,
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute_batch(
            "pragma journal_mode=wal;
             create table if not exists answer(
               start_us integer not null, app text, service text not null, provider text not null, kind text not null,
               location text not null, answer text not null, ttfb_ms real, duration_ms real, request_bytes integer,
               down_bytes integer, bursts integer, basis text not null, experimental integer not null);
             create index if not exists answer_start on answer(start_us);
             create table if not exists usage(
               hour integer not null, app text not null, service text not null, provider text not null, kind text not null,
               location text not null, bytes_in integer not null, bytes_out integer not null, observed integer not null,
               primary key(hour, app, service, location));",
        )?;
        Ok(Self { db })
    }

    pub fn add_answers(&mut self, answers: &[AnswerRecord]) -> rusqlite::Result<()> {
        let tx = self.db.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "insert into answer values(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            )?;
            for a in answers {
                st.execute(params![
                    a.answer.start_us,
                    a.app,
                    a.service.service,
                    a.service.provider,
                    tag(&a.service.kind),
                    tag(&a.service.location),
                    tag(&a.answer.kind),
                    a.answer.ttfb_ms,
                    a.answer.duration_ms,
                    i64::try_from(a.answer.request_bytes).unwrap_or(i64::MAX),
                    i64::try_from(a.answer.down_bytes).unwrap_or(i64::MAX),
                    a.answer.bursts,
                    a.basis,
                    a.experimental,
                ])?;
            }
        }
        tx.commit()
    }

    pub fn add_usage(&mut self, hour: i64, rows: &[(UsageKey, u64, u64, bool)]) -> rusqlite::Result<()> {
        let tx = self.db.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "insert into usage values(?1,?2,?3,?4,?5,?6,?7,?8,?9)
                 on conflict(hour, app, service, location) do update set bytes_in=bytes_in+excluded.bytes_in,
                 bytes_out=bytes_out+excluded.bytes_out, observed=max(observed, excluded.observed)",
            )?;
            for (k, bi, bo, ob) in rows {
                st.execute(params![
                    hour,
                    k.app,
                    k.service.service,
                    k.service.provider,
                    tag(&k.service.kind),
                    tag(&k.service.location),
                    i64::try_from(*bi).unwrap_or(i64::MAX),
                    i64::try_from(*bo).unwrap_or(i64::MAX),
                    ob
                ])?;
            }
        }
        tx.commit()
    }

    /// Applies retention and caps.
    pub fn prune(&mut self, now_unix: i64) -> rusqlite::Result<()> {
        let cutoff = now_unix - RETENTION_DAYS * 86_400;
        self.db.execute("delete from answer where start_us < ?1", [cutoff * 1_000_000])?;
        self.db.execute("delete from usage where hour < ?1", [cutoff / 3600])?;
        self.db.execute(
            "delete from answer where rowid in (select rowid from answer order by start_us desc limit -1 offset ?1)",
            [MAX_ANSWERS],
        )?;
        self.db.execute(
            "delete from usage where rowid in (select rowid from usage order by hour desc limit -1 offset ?1)",
            [MAX_USAGE],
        )?;
        Ok(())
    }
}

fn tag<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}
