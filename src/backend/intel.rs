//! Network intelligence for one remote address.
//!
//! Local facts come from the bundled DB-IP Lite database and this computer's own connections.
//! Routing data (`RIPEstat`, control plane) and active measurements (TCP handshake timing,
//! traceroute, forwarding path) run only when the user asks, and results are cached.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::process::Command;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use maxminddb::Reader;
use serde::Serialize;
use serde_json::Value;

use crate::mmdb::asn::ASN_MMDB;

const ROUTING_TTL: Duration = Duration::from_hours(1);
const TRACE_TTL: Duration = Duration::from_mins(10);
const MAX_PATHS: usize = 12;

static ASN_DB: LazyLock<Option<Reader<&'static [u8]>>> = LazyLock::new(|| Reader::from_source(ASN_MMDB).ok());

/// The DB-IP Lite network block containing `address` (derived from routing data when the database
/// was built; not a live BGP view).
#[must_use]
pub fn geolite_network(address: IpAddr) -> Option<String> {
    let result = ASN_DB.as_ref()?.lookup(address).ok()?;
    Some(result.network().ok()?.to_string())
}

/// Autonomous system number and organisation from the bundled database.
#[must_use]
pub fn local_asn(address: IpAddr) -> Option<(String, String)> {
    let result = ASN_DB.as_ref()?.lookup(address).ok()?;
    let asn: maxminddb::geoip2::Asn<'_> = result.decode().ok()??;
    Some((
        asn.autonomous_system_number?.to_string(),
        asn.autonomous_system_organization.unwrap_or_default().to_string(),
    ))
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Announcement {
    pub prefix: String,
    /// Origin autonomous systems announcing the prefix: (number, holder)
    pub origins: Vec<(u64, String)>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RpkiResult {
    pub prefix: String,
    pub origin: u64,
    /// One of `valid`, `invalid`, `invalid_asn`, `invalid_length` or `unknown` (no covering ROA)
    pub status: String,
    pub roas: usize,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ObservedPath {
    /// RIPE RIS route collector, e.g. "`RRC00` (Amsterdam)"
    pub collector: String,
    pub peer_asn: String,
    pub as_path: Vec<String>,
    /// When the collector last saw this route
    pub last_updated: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Routing {
    pub source: &'static str,
    pub fetched_unix: u64,
    pub announcements: Vec<Announcement>,
    pub rpki: Vec<RpkiResult>,
    pub paths: Vec<ObservedPath>,
    /// Why AS paths are missing, when the looking-glass query failed
    pub paths_error: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Hop {
    pub hop: u32,
    pub address: Option<IpAddr>,
    /// Round-trip times in milliseconds; `None` for probes without a reply
    pub rtts: Vec<Option<f64>>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Measurement {
    pub measured_unix: u64,
    /// TCP handshake times to the connection's port, in milliseconds (`None`: no answer in 3 s)
    pub handshake_port: Option<u16>,
    pub handshake_ms: Vec<Option<f64>>,
    /// Forwarding path measured from this computer with the system traceroute
    pub hops: Vec<Hop>,
    pub trace_error: Option<String>,
}

static ROUTING_CACHE: LazyLock<Mutex<HashMap<IpAddr, (Instant, Routing)>>> = LazyLock::new(Mutex::default);
type TraceCache = HashMap<(IpAddr, Option<u16>), (Instant, Measurement)>;
static TRACE_CACHE: LazyLock<Mutex<TraceCache>> = LazyLock::new(Mutex::default);

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

async fn ripestat(
    client: &reqwest::Client,
    endpoint: &str,
    query: &[(&str, &str)],
    timeout: Duration,
) -> Result<Value, String> {
    let url = reqwest::Url::parse_with_params(&format!("https://stat.ripe.net/data/{endpoint}/data.json"), query)
        .map_err(|e| e.to_string())?;
    let v: Value = client
        .get(url)
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    Ok(v["data"].clone())
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Announced prefix, origin ASNs, RPKI status and AS paths seen by RIPE RIS collectors.
/// Sends `address` (and its prefix) to the RIPE NCC; call only on explicit user request.
///
/// # Errors
/// When `RIPEstat` can't be reached or answers unexpectedly.
pub async fn routing(address: IpAddr) -> Result<Routing, String> {
    if let Some((at, r)) = ROUTING_CACHE.lock().map_err(|e| e.to_string())?.get(&address)
        && at.elapsed() < ROUTING_TTL
    {
        return Ok(r.clone());
    }
    let client = reqwest::Client::builder().build().map_err(|e| e.to_string())?;
    let quick = Duration::from_secs(20);
    let ip = address.to_string();
    let overview = ripestat(&client, "prefix-overview", &[("resource", &ip)], quick).await?;
    let prefix = text(&overview["resource"]);
    let origins: Vec<(u64, String)> = overview["asns"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| Some((a["asn"].as_u64()?, text(&a["holder"]))))
        .collect();
    let mut rpki = Vec::new();
    for (asn, _) in &origins {
        let v = ripestat(
            &client,
            "rpki-validation",
            &[("resource", &asn.to_string()), ("prefix", &prefix)],
            quick,
        )
        .await?;
        rpki.push(RpkiResult {
            prefix: prefix.clone(),
            origin: *asn,
            status: text(&v["status"]),
            roas: v["validating_roas"].as_array().map_or(0, Vec::len),
        });
    }
    // the looking glass is slow for busy prefixes; its failure leaves the rest usable
    let glass = ripestat(&client, "looking-glass", &[("resource", &prefix)], Duration::from_secs(60)).await;
    let (glass, paths_error) = match glass {
        Ok(v) => (v, None),
        Err(e) => (Value::Null, Some(e)),
    };
    let mut paths = Vec::new();
    for rrc in glass["rrcs"].as_array().into_iter().flatten() {
        let collector = format!("{} ({})", text(&rrc["rrc"]), text(&rrc["location"]));
        if let Some(peer) = rrc["peers"].as_array().and_then(|p| p.first()) {
            paths.push(ObservedPath {
                collector,
                peer_asn: text(&peer["asn_origin"]),
                as_path: text(&peer["as_path"]).split_whitespace().map(str::to_string).collect(),
                last_updated: text(&peer["last_updated"]),
            });
        }
        if paths.len() >= MAX_PATHS {
            break;
        }
    }
    for p in &mut paths {
        // the peer's own AS is the first hop of its path
        p.peer_asn = p.as_path.first().cloned().unwrap_or_default();
    }
    let r = Routing {
        source: "RIPEstat (RIPE NCC), from RIPE RIS route collectors",
        fetched_unix: unix_now(),
        announcements: vec![Announcement { prefix, origins }],
        rpki,
        paths,
        paths_error,
    };
    ROUTING_CACHE
        .lock()
        .map_err(|e| e.to_string())?
        .insert(address, (Instant::now(), r.clone()));
    Ok(r)
}

/// TCP handshake timing (when `port` is given) and a traceroute from this computer.
/// Sends probes to `address`; call only on explicit user request.
#[must_use]
pub fn measure(address: IpAddr, port: Option<u16>) -> Measurement {
    if let Ok(cache) = TRACE_CACHE.lock()
        && let Some((at, m)) = cache.get(&(address, port))
        && at.elapsed() < TRACE_TTL
    {
        return m.clone();
    }
    let handshake_ms = port.map_or_else(Vec::new, |p| {
        (0..3)
            .map(|_| {
                let start = Instant::now();
                TcpStream::connect_timeout(&SocketAddr::new(address, p), Duration::from_secs(3))
                    .ok()
                    .map(|_| start.elapsed().as_secs_f64() * 1000.0)
            })
            .collect()
    });
    let (hops, trace_error) = match traceroute(address) {
        Ok(h) => (h, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    let m = Measurement {
        measured_unix: unix_now(),
        handshake_port: port,
        handshake_ms,
        hops,
        trace_error,
    };
    if let Ok(mut cache) = TRACE_CACHE.lock() {
        cache.insert((address, port), (Instant::now(), m.clone()));
    }
    m
}

fn traceroute(address: IpAddr) -> Result<Vec<Hop>, String> {
    let ip = address.to_string();
    #[cfg(windows)]
    let output = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new("tracert")
            .args(["-d", "-w", "1000", "-h", "24", &ip])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
    };
    #[cfg(not(windows))]
    let output = Command::new("traceroute").args(["-n", "-q", "3", "-w", "1", "-m", "24", &ip]).output();
    let output = output.map_err(|e| format!("traceroute unavailable: {e}"))?;
    Ok(parse_traceroute(&String::from_utf8_lossy(&output.stdout)))
}

/// Parses Windows `tracert -d` and Unix `traceroute -n` output (locale-independent: numbers,
/// `ms`, `*` and addresses only).
fn parse_traceroute(out: &str) -> Vec<Hop> {
    out.lines()
        .filter_map(|line| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let hop: u32 = tokens.first()?.parse().ok()?;
            let mut rtts = Vec::new();
            let mut address = None;
            for (i, t) in tokens.iter().enumerate().skip(1) {
                if *t == "*" {
                    rtts.push(None);
                } else if let Ok(ip) = t.trim_matches(|c| c == '[' || c == ']' || c == '(' || c == ')').parse::<IpAddr>() {
                    address.get_or_insert(ip);
                } else if tokens.get(i + 1) == Some(&"ms") || t.ends_with("ms") {
                    let n = t.trim_end_matches("ms").trim_start_matches('<');
                    if let Ok(v) = n.parse::<f64>() {
                        rtts.push(Some(v));
                    }
                }
            }
            (address.is_some() || !rtts.is_empty()).then_some(Hop { hop, address, rtts })
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::float_cmp)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_and_unix_traceroute() {
        let win = "\r\nTracing route to 8.8.8.8 over a maximum of 24 hops\r\n\r\n  1    <1 ms    <1 ms     1 ms  192.168.0.1 \r\n  2     *        *        *     Request timed out.\r\n  3    12 ms    11 ms    13 ms  8.8.8.8 \r\n\r\nTrace complete.";
        let h = parse_traceroute(win);
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].address, Some("192.168.0.1".parse().unwrap()));
        assert_eq!(h[0].rtts, vec![Some(1.0), Some(1.0), Some(1.0)]);
        assert_eq!((h[1].address, h[1].rtts.len()), (None, 3));
        let unix = "traceroute to 8.8.8.8 (8.8.8.8), 24 hops max\n 1  192.168.0.1  0.512 ms  0.433 ms  0.401 ms\n 2  * * *\n";
        let h = parse_traceroute(unix);
        assert_eq!(h[0].rtts[0], Some(0.512));
        assert_eq!(h[1].rtts, vec![None, None, None]);
    }

    #[test]
    fn finds_geolite_network_block() {
        let block = geolite_network("8.8.8.8".parse().unwrap()).unwrap();
        assert!(block.starts_with("8.8.") && block.contains('/'), "{block}");
    }
}

/// Live check against a neutral public address (sends it to `RIPEstat` and probes it):
/// `cargo test --release -p sniffnet --lib intel_live -- --ignored --nocapture`
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::print_stdout)]
mod intel_live {
    use super::*;

    #[test]
    #[ignore = "contacts RIPEstat and sends probes"]
    fn intel_live() {
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let r = rt.block_on(routing(ip)).unwrap();
        println!("{:?}\n{:?}\npaths: {}", r.announcements, r.rpki, r.paths.len());
        for p in r.paths.iter().take(3) {
            println!("  {} {:?} {}", p.collector, p.as_path, p.last_updated);
        }
        assert_eq!(r.announcements.first().unwrap().prefix, "8.8.8.0/24");
        let m = measure(ip, Some(443));
        println!("handshake {:?}; hops {}; last {:?}; err {:?}", m.handshake_ms, m.hops.len(), m.hops.last(), m.trace_error);
    }
}
