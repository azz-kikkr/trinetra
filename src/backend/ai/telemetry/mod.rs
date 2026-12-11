//! Native agent telemetry: an OTLP/HTTP receiver ([`otlp`]) on 127.0.0.1, privacy scrubbing,
//! bounded storage in `ai.sqlite`, model-call and cost attribution ([`attrib`]) and outcome
//! verification of agent tasks ([`tasks`]). Ported from experiments/agentobs (no Python needed).
//!
//! Privacy: prompt, completion, tool input/output, commands, paths, URLs, headers and secrets are
//! replaced by their length unless content capture is enabled; identity attributes (e-mail, account,
//! host name) are replaced by a short hash that links records without revealing them. Log bodies are
//! never stored by default.
//!
//! Bounds: request body [`MAX_BODY`] (decompressed [`MAX_INFLATED`]), [`MAX_RECORDS`] stored records
//! (oldest deleted first), [`RETENTION_DAYS`], at most 16 concurrent connections, 10 s per request.

#![allow(
    clippy::missing_errors_doc,
    clippy::map_unwrap_or,
    clippy::format_collect,
    clippy::type_complexity,
    clippy::doc_markdown,
    clippy::must_use_candidate
)]

pub mod attrib;
pub mod otlp;
pub mod tasks;

use opentelemetry_proto::tonic::collector::{
    logs::v1::ExportLogsServiceRequest, metrics::v1::ExportMetricsServiceRequest, trace::v1::ExportTraceServiceRequest,
};
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
use opentelemetry_proto::tonic::metrics::v1::{metric, number_data_point};
use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub const MAX_BODY: usize = 4 << 20;
pub const MAX_INFLATED: usize = 16 << 20;
pub const MAX_RECORDS: i64 = 200_000;
pub const RETENTION_DAYS: i64 = 30;

/// Content capture (prompts, outputs, tool details): off unless the user turns it on.
static CAPTURE_CONTENT: AtomicBool = AtomicBool::new(false);

pub fn set_capture_content(on: bool) {
    CAPTURE_CONTENT.store(on, Ordering::Relaxed);
}

/// One stored telemetry record (span, event or metric point).
#[derive(Clone, Debug, Serialize)]
pub struct Record {
    pub kind: &'static str,
    pub ts_ns: i64,
    pub end_ns: Option<i64>,
    pub service: String,
    pub name: String,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub parent_id: Option<String>,
    pub session_id: Option<String>,
    pub task_id: Option<String>,
    pub attrs: Map<String, Value>,
    /// OTLP status code (0 unset, 1 ok, 2 error) for spans
    pub status: Option<i32>,
}

// ------------------------------------------------------------------------------------------ scrubbing

const REDACT: &[&str] = &[
    "prompt", "content", "message", "output", "result", "response", "completion", "instruction", "tool_parameters", "tool_input",
    "input.value", "output.value", "arguments", "command", "body", "text", "query", "stdin", "stdout", "stderr", "diff", "file_path",
    "cwd", "url.full", "url.query", "http.url", "db.statement", "db.query", "header", "cookie", "authorization", "secret", "password",
    "api_key",
];
const KEEP_SUB: &[&str] = &["_length", "_count", "_bytes", "input_tokens", "output_tokens", "role", "query_source", "finish_reason", "stop_reason", "status_code"];
const IDENTITY: &[&str] = &["user.email", "user.account_uuid", "user.id", "organization.id", "account", "email", "host.name", "terminal.type"];

fn redact_key(full: &str) -> bool {
    let f = full.to_ascii_lowercase();
    REDACT.iter().any(|r| f.contains(r)) || f.ends_with("token")
}

fn keep_key(leaf: &str) -> bool {
    let k = leaf.to_ascii_lowercase();
    KEEP_SUB.iter().any(|s| k.contains(s))
        || k.ends_with("content_type")
        || k.ends_with("_tokens")
        || (k.len() > 2 && k.ends_with("id"))
        || (k.len() > 4 && k.ends_with("name"))
        || k.rsplit_once('.').is_some_and(|(_, ext)| ext == "model")
}

fn short_hash(v: &Value) -> String {
    let s = match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let d = ring::digest::digest(&ring::digest::SHA256, s.as_bytes());
    format!("h:{}", d.as_ref().iter().take(5).map(|b| format!("{b:02x}")).collect::<String>())
}

/// Privacy filter applied to every attribute map before storage.
#[must_use]
pub fn scrub(m: Map<String, Value>, capture: bool, prefix: &str) -> Map<String, Value> {
    let mut out = Map::new();
    for (k, v) in m {
        let full = format!("{prefix}{k}");
        let lf = full.to_ascii_lowercase();
        let nv = if IDENTITY.iter().any(|i| lf.contains(i)) {
            Value::String(short_hash(&v))
        } else if !capture && redact_key(&full) && !keep_key(&k) && matches!(v, Value::String(_) | Value::Object(_) | Value::Array(_)) {
            Value::String(format!("[redacted {} chars]", v.to_string().len()))
        } else {
            match v {
                Value::Object(o) => Value::Object(scrub(o, capture, &format!("{full}."))),
                Value::Array(a) => Value::Array(
                    a.into_iter()
                        .take(50)
                        .map(|x| match x {
                            Value::Object(o) => Value::Object(scrub(o, capture, &format!("{full}."))),
                            other => other,
                        })
                        .collect(),
                ),
                Value::String(s) if s.chars().count() > 300 => Value::String(format!("{}…", s.chars().take(300).collect::<String>())),
                other => other,
            }
        };
        out.insert(k, nv);
    }
    out
}

fn any(v: Option<&AnyValue>) -> Value {
    match v.and_then(|v| v.value.as_ref()) {
        Some(any_value::Value::StringValue(s)) => Value::String(s.clone()),
        Some(any_value::Value::BoolValue(b)) => Value::Bool(*b),
        Some(any_value::Value::IntValue(i)) => Value::from(*i),
        Some(any_value::Value::DoubleValue(d)) => serde_json::Number::from_f64(*d).map_or(Value::Null, Value::Number),
        Some(any_value::Value::ArrayValue(a)) => Value::Array(a.values.iter().take(50).map(|x| any(Some(x))).collect()),
        Some(any_value::Value::KvlistValue(kv)) => Value::Object(attrs(&kv.values)),
        Some(any_value::Value::BytesValue(b)) => Value::String(format!("[{} bytes]", b.len())),
        _ => Value::Null,
    }
}

fn attrs(kv: &[KeyValue]) -> Map<String, Value> {
    kv.iter().take(256).map(|a| (a.key.clone(), any(a.value.as_ref()))).collect()
}

fn hex(b: &[u8]) -> Option<String> {
    (!b.is_empty() && b.iter().any(|x| *x != 0)).then(|| b.iter().map(|x| format!("{x:02x}")).collect())
}

fn ns(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn str_attr(m: &Map<String, Value>, k: &str) -> Option<String> {
    m.get(k).and_then(|v| v.as_str().map(str::to_owned))
}

/// Task id from resource attributes: `trinetra.task.id`, or `trinetra-task-<12 hex>` in any value
/// (agents that only let the user set an environment name).
fn task_of(res: &Map<String, Value>) -> Option<String> {
    str_attr(res, "trinetra.task.id").or_else(|| {
        res.values().filter_map(Value::as_str).find_map(|s| {
            let i = s.find("trinetra-task-")? + "trinetra-task-".len();
            let id: String = s[i..].chars().take(12).collect();
            (id.len() == 12 && id.chars().all(|c| c.is_ascii_hexdigit())).then_some(id)
        })
    })
}

/// Short INTERNAL spans are rolled up per minute instead of stored one by one.
pub type RollupKey = (String, String, String, i64);

#[derive(Default)]
pub struct Batch {
    pub records: Vec<Record>,
    pub rollup: HashMap<RollupKey, (i64, i64)>,
}

#[must_use]
pub fn from_traces(req: &ExportTraceServiceRequest) -> Batch {
    let capture = CAPTURE_CONTENT.load(Ordering::Relaxed);
    let mut b = Batch::default();
    for rs in &req.resource_spans {
        let res = scrub(rs.resource.as_ref().map(|r| attrs(&r.attributes)).unwrap_or_default(), capture, "");
        let svc = str_attr(&res, "service.name").unwrap_or_else(|| "?".into());
        let task = task_of(&res);
        for ss in &rs.scope_spans {
            for sp in &ss.spans {
                let (t0, t1) = (ns(sp.start_time_unix_nano), ns(sp.end_time_unix_nano));
                let code = sp.status.as_ref().map(|s| s.code);
                // client/server spans (kind 2/3) link traces across processes: always kept
                if t1 - t0 < 2_000_000 && code != Some(2) && !matches!(sp.kind, 2 | 3) {
                    let e = b.rollup.entry((task.clone().unwrap_or_default(), svc.clone(), sp.name.clone(), t0 / 60_000_000_000)).or_default();
                    e.0 += 1;
                    e.1 += t1 - t0;
                    continue;
                }
                let a = scrub(attrs(&sp.attributes), capture, "");
                b.records.push(Record {
                    kind: "span",
                    ts_ns: t0,
                    end_ns: Some(t1),
                    service: svc.clone(),
                    name: sp.name.clone(),
                    trace_id: hex(&sp.trace_id),
                    span_id: hex(&sp.span_id),
                    parent_id: hex(&sp.parent_span_id),
                    session_id: str_attr(&a, "session.id"),
                    task_id: task.clone().or_else(|| str_attr(&a, "trinetra.task.id")),
                    attrs: a,
                    status: code,
                });
            }
        }
    }
    b
}

#[must_use]
pub fn from_logs(req: &ExportLogsServiceRequest) -> Batch {
    let capture = CAPTURE_CONTENT.load(Ordering::Relaxed);
    let mut b = Batch::default();
    for rl in &req.resource_logs {
        let res = scrub(rl.resource.as_ref().map(|r| attrs(&r.attributes)).unwrap_or_default(), capture, "");
        let svc = str_attr(&res, "service.name").unwrap_or_else(|| "?".into());
        let task = task_of(&res);
        for sl in &rl.scope_logs {
            for lr in &sl.log_records {
                let mut a = scrub(attrs(&lr.attributes), capture, "");
                let body = any(lr.body.as_ref());
                let body_s = match &body {
                    Value::Null => String::new(),
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                // the body is never used as a name: a short free-text body would otherwise be stored verbatim
                let name = str_attr(&a, "event.name")
                    .or_else(|| (!lr.event_name.is_empty()).then(|| lr.event_name.clone()))
                    .unwrap_or_else(|| if capture { body_s.chars().take(80).collect() } else { "log".into() });
                if !body_s.is_empty() {
                    let v = if capture { Value::String(body_s.chars().take(2000).collect()) } else { Value::String(format!("[redacted body {} chars]", body_s.chars().count())) };
                    a.insert("body".into(), v);
                }
                let mut ts = ns(if lr.time_unix_nano > 0 { lr.time_unix_nano } else { lr.observed_time_unix_nano });
                if ts == 0
                    && let Some(t) = str_attr(&a, "event.timestamp").and_then(|s| s.parse::<jiff::Timestamp>().ok())
                {
                    ts = i64::try_from(t.as_nanosecond()).unwrap_or(0);
                }
                b.records.push(Record {
                    kind: "event",
                    ts_ns: ts,
                    end_ns: None,
                    service: svc.clone(),
                    name,
                    trace_id: hex(&lr.trace_id),
                    span_id: hex(&lr.span_id),
                    parent_id: None,
                    session_id: str_attr(&a, "session.id").or_else(|| str_attr(&a, "conversation.id")),
                    task_id: task.clone(),
                    attrs: a,
                    status: None,
                });
            }
        }
    }
    b
}

#[must_use]
pub fn from_metrics(req: &ExportMetricsServiceRequest) -> Batch {
    let capture = CAPTURE_CONTENT.load(Ordering::Relaxed);
    let mut b = Batch::default();
    for rm in &req.resource_metrics {
        let res = scrub(rm.resource.as_ref().map(|r| attrs(&r.attributes)).unwrap_or_default(), capture, "");
        let svc = str_attr(&res, "service.name").unwrap_or_else(|| "?".into());
        let task = task_of(&res);
        for sm in &rm.scope_metrics {
            for m in &sm.metrics {
                let points: Vec<(&[KeyValue], u64, u64, Option<f64>, &str)> = match &m.data {
                    Some(metric::Data::Sum(s)) => s.data_points.iter().map(|d| (d.attributes.as_slice(), d.time_unix_nano, d.start_time_unix_nano, num(d.value.as_ref()), "sum")).collect(),
                    Some(metric::Data::Gauge(g)) => g.data_points.iter().map(|d| (d.attributes.as_slice(), d.time_unix_nano, d.start_time_unix_nano, num(d.value.as_ref()), "gauge")).collect(),
                    Some(metric::Data::Histogram(h)) => h.data_points.iter().map(|d| (d.attributes.as_slice(), d.time_unix_nano, d.start_time_unix_nano, d.sum, "histogram")).collect(),
                    _ => vec![],
                };
                for (kv, t, st, v, typ) in points {
                    let mut a = scrub(attrs(kv), capture, "");
                    a.insert("_value".into(), v.and_then(serde_json::Number::from_f64).map_or(Value::Null, Value::Number));
                    a.insert("_unit".into(), Value::String(m.unit.clone()));
                    a.insert("_type".into(), Value::String(typ.into()));
                    b.records.push(Record {
                        kind: "metric",
                        ts_ns: ns(t),
                        end_ns: (st > 0).then(|| ns(st)),
                        service: svc.clone(),
                        name: m.name.clone(),
                        trace_id: None,
                        span_id: None,
                        parent_id: None,
                        session_id: str_attr(&a, "session.id"),
                        task_id: task.clone(),
                        attrs: a,
                        status: None,
                    });
                }
            }
        }
    }
    b
}

#[allow(clippy::cast_precision_loss)]
fn num(v: Option<&number_data_point::Value>) -> Option<f64> {
    match v? {
        number_data_point::Value::AsDouble(d) => Some(*d),
        number_data_point::Value::AsInt(i) => Some(*i as f64),
    }
}

// ------------------------------------------------------------------------------------------ storage

pub struct Store {
    pub db: Connection,
    inserts: i64,
}

impl Store {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_secs(5))?;
        db.execute_batch(
            "pragma journal_mode=wal;
             create table if not exists record(id integer primary key, kind text, ts_ns integer, end_ns integer,
               service text, name text, trace_id text, span_id text, parent_id text, session_id text, task_id text,
               attrs text, status integer);
             create index if not exists record_task on record(task_id, ts_ns);
             create index if not exists record_ts on record(ts_ns);
             create table if not exists span_rollup(task_id text, service text, name text, minute integer, n integer, total_ns integer,
               primary key(task_id, service, name, minute));
             create table if not exists task(id text primary key, name text, project text, agent text, argv0 text, nargs integer,
               start_ns integer, end_ns integer, exit_code integer, verify_cmd text, verify_exit integer, verify_ms integer,
               accepted integer, accept_note text, overhead text, git_diff text, verify_detail text);",
        )?;
        Ok(Self { db, inserts: 0 })
    }

    pub fn add(&mut self, b: &Batch) -> rusqlite::Result<()> {
        let tx = self.db.transaction()?;
        {
            let mut st = tx.prepare_cached(
                "insert into record(kind,ts_ns,end_ns,service,name,trace_id,span_id,parent_id,session_id,task_id,attrs,status)
                 values (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            )?;
            for r in &b.records {
                st.execute(params![
                    r.kind, r.ts_ns, r.end_ns, r.service, r.name, r.trace_id, r.span_id, r.parent_id, r.session_id, r.task_id,
                    Value::Object(r.attrs.clone()).to_string(), r.status
                ])?;
            }
            let mut ru = tx.prepare_cached(
                "insert into span_rollup values (?1,?2,?3,?4,?5,?6) on conflict(task_id,service,name,minute)
                 do update set n=n+excluded.n, total_ns=total_ns+excluded.total_ns",
            )?;
            for ((t, s, n, m), (c, tot)) in &b.rollup {
                ru.execute(params![t, s, n, m, c, tot])?;
            }
        }
        tx.commit()?;
        self.inserts += i64::try_from(b.records.len()).unwrap_or(0);
        if self.inserts > 1000 {
            self.inserts = 0;
            self.prune()?;
        }
        Ok(())
    }

    pub fn prune(&mut self) -> rusqlite::Result<()> {
        self.db.execute("delete from record where id <= (select max(id) from record) - ?1", [MAX_RECORDS])?;
        let cutoff = (jiff::Timestamp::now().as_second() - RETENTION_DAYS * 86_400) * 1_000_000_000;
        self.db.execute("delete from record where ts_ns < ?1", [cutoff])?;
        self.db.execute("delete from span_rollup where minute < ?1", [cutoff / 60_000_000_000])?;
        Ok(())
    }

    /// Records since `since_ns` (optionally of one task), bounded.
    pub fn records(&self, since_ns: i64, task: Option<&str>, limit: i64) -> rusqlite::Result<Vec<Record>> {
        let mut st = self.db.prepare(
            "select kind, ts_ns, end_ns, service, name, trace_id, span_id, parent_id, session_id, task_id, attrs, status from record
             where ts_ns >= ?1 and (?2 is null or task_id = ?2) order by ts_ns limit ?3",
        )?;
        let rows = st.query_map(params![since_ns, task, limit], |r| {
            let kind: String = r.get(0)?;
            Ok(Record {
                kind: match kind.as_str() {
                    "span" => "span",
                    "event" => "event",
                    _ => "metric",
                },
                ts_ns: r.get(1)?,
                end_ns: r.get(2)?,
                service: r.get(3)?,
                name: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                trace_id: r.get(5)?,
                span_id: r.get(6)?,
                parent_id: r.get(7)?,
                session_id: r.get(8)?,
                task_id: r.get(9)?,
                attrs: serde_json::from_str::<Map<String, Value>>(&r.get::<_, String>(10)?).unwrap_or_default(),
                status: r.get(11)?,
            })
        })?;
        rows.collect()
    }
}

#[cfg(test)]
mod tests;
