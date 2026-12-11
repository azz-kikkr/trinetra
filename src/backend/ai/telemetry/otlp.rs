//! OTLP/HTTP receiver (`/v1/traces`, `/v1/logs`, `/v1/metrics`; protobuf or JSON; optional gzip) on
//! 127.0.0.1 only. Runs on its own thread with a single-threaded tokio runtime; storage happens on a
//! second thread behind a bounded queue, so a slow disk never blocks exporters (they get 503 and retry).
//! Requests from web pages (an `Origin` that is not a browser extension) are refused, so a website
//! cannot inject telemetry.

use super::{Batch, MAX_BODY, MAX_INFLATED, Store, from_logs, from_metrics, from_traces};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response, StatusCode};
use serde::Serialize;
use std::io::Read;
use std::path::PathBuf;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_CONNECTIONS: usize = 16;
const QUEUE_BATCHES: usize = 256;
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Default, Serialize)]
pub struct Status {
    /// Address the receiver listens on, or None
    pub listening: Option<String>,
    /// Why it is not listening (port in use, ...)
    pub error: Option<String>,
    pub requests: u64,
    pub records: u64,
    pub rolled_up: u64,
    pub rejected: u64,
    pub busy: u64,
    pub bytes: u64,
    pub json: u64,
    pub protobuf: u64,
    pub handle_us_total: u64,
    pub store_error: Option<String>,
    pub last_error: Option<String>,
}

static STATUS: OnceLock<Mutex<Status>> = OnceLock::new();

fn status() -> std::sync::MutexGuard<'static, Status> {
    STATUS.get_or_init(Mutex::default).lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Receiver state and counters.
#[must_use]
pub fn snapshot() -> Status {
    status().clone()
}

/// Starts the receiver once. `db`: `ai.sqlite` (None: kept in a bounded in-memory database).
pub fn start(db: Option<PathBuf>, port: u16) {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    let (tx, rx) = sync_channel::<Batch>(QUEUE_BATCHES);
    let _ = std::thread::Builder::new().name("ai-otlp-store".into()).spawn(move || {
        let path = db.unwrap_or_else(|| PathBuf::from(":memory:"));
        let mut store = match Store::open(&path) {
            Ok(s) => s,
            Err(e) => {
                status().store_error = Some(e.to_string());
                return;
            }
        };
        while let Ok(b) = rx.recv() {
            if let Err(e) = store.add(&b) {
                status().store_error = Some(e.to_string());
            }
        }
    });
    let _ = std::thread::Builder::new().name("ai-otlp".into()).spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread().enable_io().enable_time().build() {
            Ok(rt) => rt,
            Err(e) => {
                status().error = Some(e.to_string());
                return;
            }
        };
        rt.block_on(serve(port, tx));
    });
}

async fn serve(port: u16, tx: SyncSender<Batch>) {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            status().error = Some(format!("can't listen on {addr}: {e} (another OTLP receiver may be running)"));
            return;
        }
    };
    status().listening = Some(addr.to_string());
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            status().busy += 1;
            continue; // dropped: the exporter retries
        };
        let tx = tx.clone();
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req| {
                let tx = tx.clone();
                async move { Ok::<_, std::convert::Infallible>(handle(req, &tx).await) }
            });
            let conn = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(stream), svc);
            let _ = tokio::time::timeout(CONNECTION_TIMEOUT, conn).await;
            drop(permit);
        });
    }
}

fn reply(code: StatusCode, pb: bool, body: &'static [u8]) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from_static(body)));
    *r.status_mut() = code;
    if let Ok(v) = (if pb { "application/x-protobuf" } else { "application/json" }).parse() {
        r.headers_mut().insert(hyper::header::CONTENT_TYPE, v);
    }
    r
}

fn reject(code: StatusCode, why: &str) -> Response<Full<Bytes>> {
    let mut s = status();
    s.rejected += 1;
    s.last_error = Some(why.chars().take(200).collect());
    reply(code, false, b"")
}

async fn handle(req: Request<Incoming>, tx: &SyncSender<Batch>) -> Response<Full<Bytes>> {
    let t0 = Instant::now();
    let kind = match (req.method().as_str(), req.uri().path()) {
        ("POST", "/v1/traces") => 0,
        ("POST", "/v1/logs") => 1,
        ("POST", "/v1/metrics") => 2,
        _ => return reject(StatusCode::NOT_FOUND, "unknown path or method"),
    };
    let h = req.headers();
    if let Some(o) = h.get(hyper::header::ORIGIN).and_then(|v| v.to_str().ok())
        && !o.starts_with("moz-extension://")
        && !o.starts_with("chrome-extension://")
    {
        return reject(StatusCode::FORBIDDEN, "request from a web page refused");
    }
    let ctype = h.get(hyper::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    let pb = ctype.contains("protobuf");
    if !pb && !ctype.contains("json") {
        return reject(StatusCode::UNSUPPORTED_MEDIA_TYPE, "content type must be protobuf or JSON");
    }
    let gzip = h.get(hyper::header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()) == Some("gzip");
    let Ok(body) = Limited::new(req.into_body(), MAX_BODY).collect().await.map(http_body_util::Collected::to_bytes) else {
        return reject(StatusCode::PAYLOAD_TOO_LARGE, "body larger than the limit or unreadable");
    };
    let n = body.len();
    let raw: Vec<u8> = if gzip {
        let mut out = Vec::new();
        let limit = u64::try_from(MAX_INFLATED).unwrap_or(u64::MAX);
        if flate2::read::GzDecoder::new(&body[..]).take(limit).read_to_end(&mut out).is_err() {
            return reject(StatusCode::BAD_REQUEST, "bad gzip");
        }
        out
    } else {
        body.to_vec()
    };
    let batch = match decode(kind, pb, &raw) {
        Ok(b) => b,
        Err(e) => return reject(StatusCode::BAD_REQUEST, &e),
    };
    let (records, rolled) = (batch.records.len() as u64, batch.rollup.values().map(|v| u64::try_from(v.0).unwrap_or(0)).sum::<u64>());
    match tx.try_send(batch) {
        Ok(()) => {}
        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
            status().busy += 1;
            return reply(StatusCode::SERVICE_UNAVAILABLE, pb, b"");
        }
    }
    let mut s = status();
    s.requests += 1;
    s.records += records;
    s.rolled_up += rolled;
    s.bytes += n as u64;
    if pb {
        s.protobuf += 1;
    } else {
        s.json += 1;
    }
    s.handle_us_total += u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
    drop(s);
    // an empty Export*ServiceResponse
    reply(StatusCode::OK, pb, if pb { b"" } else { b"{}" })
}

fn decode(kind: u8, pb: bool, raw: &[u8]) -> Result<Batch, String> {
    use opentelemetry_proto::tonic::collector::{
        logs::v1::ExportLogsServiceRequest, metrics::v1::ExportMetricsServiceRequest, trace::v1::ExportTraceServiceRequest,
    };
    use prost::Message;
    fn get<T: Message + Default + serde::de::DeserializeOwned>(pb: bool, raw: &[u8]) -> Result<T, String> {
        if pb { T::decode(raw).map_err(|e| e.to_string()) } else { serde_json::from_slice(raw).map_err(|e| e.to_string()) }
    }
    Ok(match kind {
        0 => from_traces(&get::<ExportTraceServiceRequest>(pb, raw)?),
        1 => from_logs(&get::<ExportLogsServiceRequest>(pb, raw)?),
        _ => from_metrics(&get::<ExportMetricsServiceRequest>(pb, raw)?),
    })
}
