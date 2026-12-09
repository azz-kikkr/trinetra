//! Network intelligence for one remote address.
//!
//! Local facts come from the bundled DB-IP Lite database and this computer's own connections.
//! Routing data (`RIPEstat`, control plane) and active measurements (TCP handshake timing,
//! traceroute, forwarding path) run only when the user asks, and results are cached.

use std::net::{IpAddr, SocketAddr, TcpStream};
use std::process::Command;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use maxminddb::Reader;
use serde::Serialize;
use serde_json::Value;

use super::atlas::fetch::{self, Limits, TtlCache};
use super::atlas::guard::clean_line;
use crate::mmdb::asn::ASN_MMDB;

const ROUTING_TTL: Duration = Duration::from_hours(1);
const TRACE_TTL: Duration = Duration::from_mins(10);
const MAX_PATHS: usize = 12;
const CACHE_ENTRIES: usize = 64;
/// `RIPEstat` answers for busy resources (looking glass, routing history) can be large
const MAX_RIPESTAT: usize = 8 * 1024 * 1024;
const RIPESTAT_TIMEOUT: Duration = Duration::from_secs(15);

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
    /// Whether RIPE RIS sees the resource announced at all
    pub announced: Option<bool>,
    /// Registry block covering the resource, e.g. "1.0.0.0/8 APNIC"
    pub block: Option<String>,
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

static ROUTING_CACHE: LazyLock<Mutex<TtlCache<String, Routing>>> =
    LazyLock::new(|| Mutex::new(TtlCache::new(CACHE_ENTRIES, ROUTING_TTL)));
type TraceCache = TtlCache<(IpAddr, Option<u16>), Measurement>;
static TRACE_CACHE: LazyLock<Mutex<TraceCache>> =
    LazyLock::new(|| Mutex::new(TtlCache::new(CACHE_ENTRIES, TRACE_TTL)));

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
    let limits = Limits::new(timeout, MAX_RIPESTAT);
    let body = fetch::get(client, url, "application/json", limits).await?;
    let v: Value = serde_json::from_slice(&body).map_err(|e| format!("RIPEstat {endpoint}: unexpected answer ({e})"))?;
    Ok(v["data"].clone())
}

fn ripestat_client() -> Result<reqwest::Client, String> {
    fetch::client(Limits::new(RIPESTAT_TIMEOUT, MAX_RIPESTAT), Some(String::from("data.json")))
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => clean_line(s, 300),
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
    if !super::atlas::guard::is_public(address) {
        return Err("Private or special-purpose address: nothing was sent".into());
    }
    routing_resource(&address.to_string()).await
}

/// [`routing`] for an address or a prefix (`resource` must already be validated as public).
///
/// # Errors
/// When `RIPEstat` can't be reached or answers unexpectedly.
pub async fn routing_resource(resource: &str) -> Result<Routing, String> {
    if let Some(r) = ROUTING_CACHE.lock().map_err(|e| e.to_string())?.get(&resource.to_string()) {
        return Ok(r);
    }
    let client = ripestat_client()?;
    let quick = RIPESTAT_TIMEOUT;
    let ip = resource.to_string();
    let overview = ripestat(&client, "prefix-overview", &[("resource", &ip)], quick).await?;
    let announced = overview["announced"].as_bool();
    let block = {
        let b = &overview["block"];
        let t = format!("{} {}", text(&b["resource"]), text(&b["desc"]));
        (!t.trim().is_empty()).then(|| t.trim().to_string())
    };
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
    let glass = if prefix.is_empty() {
        Err("not announced".to_string())
    } else {
        ripestat(&client, "looking-glass", &[("resource", &prefix)], RIPESTAT_TIMEOUT).await
    };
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
        announced,
        block,
    };
    ROUTING_CACHE.lock().map_err(|e| e.to_string())?.insert(ip, r.clone());
    Ok(r)
}

const MAX_HISTORY_PREFIXES: usize = 50;
const MAX_TIMELINES: usize = 20;
const MAX_NEIGHBOURS: usize = 200;
const MAX_ANNOUNCED: usize = 500;

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Period {
    pub start: String,
    pub end: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct OriginHistory {
    /// Origin AS number as announced
    pub origin: String,
    /// (prefix, periods during which RIS peers saw it announced by this origin)
    pub prefixes: Vec<(String, Vec<Period>)>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RoutingHistory {
    pub source: &'static str,
    pub fetched_unix: u64,
    pub resource: String,
    pub origins: Vec<OriginHistory>,
    pub truncated: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Neighbour {
    pub asn: u64,
    /// "left" (upstream side in observed paths), "right" (downstream) or "uncertain"
    pub side: String,
    /// Number of RIS peers whose paths show the adjacency
    pub power: u64,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Neighbours {
    pub source: &'static str,
    pub fetched_unix: u64,
    pub asn: u32,
    pub neighbours: Vec<Neighbour>,
    pub truncated: bool,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AsRouting {
    pub source: &'static str,
    pub fetched_unix: u64,
    pub asn: u32,
    pub holder: String,
    pub announced: Option<bool>,
    /// Prefixes RIS currently sees originated by the AS
    pub prefixes: Vec<String>,
    pub truncated: bool,
}

const RIS: &str = "RIPEstat (RIPE NCC), from RIPE RIS route collectors";

fn periods(v: &Value) -> Vec<Period> {
    v.as_array()
        .into_iter()
        .flatten()
        .take(MAX_TIMELINES)
        .map(|t| Period {
            start: text(&t["starttime"]),
            end: text(&t["endtime"]),
        })
        .collect()
}

/// Parses `RIPEstat` `routing-history` data.
#[must_use]
pub fn parse_routing_history(data: &Value, resource: &str) -> RoutingHistory {
    let mut truncated = false;
    let mut count = 0;
    let origins = data["by_origin"]
        .as_array()
        .into_iter()
        .flatten()
        .take(20)
        .map(|o| OriginHistory {
            origin: text(&o["origin"]),
            prefixes: o["prefixes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|p| {
                    count += 1;
                    if count > MAX_HISTORY_PREFIXES {
                        truncated = true;
                        return None;
                    }
                    Some((text(&p["prefix"]), periods(&p["timelines"])))
                })
                .collect(),
        })
        .collect();
    RoutingHistory {
        source: RIS,
        fetched_unix: unix_now(),
        resource: resource.to_string(),
        origins,
        truncated,
    }
}

/// Origin and prefix history for an address, prefix or AS (`AS13335`) from RIS.
/// Sends `resource` to the RIPE NCC; explicit user action only, public resources only.
///
/// # Errors
/// When `RIPEstat` can't be reached or answers unexpectedly.
pub async fn routing_history(resource: &str) -> Result<RoutingHistory, String> {
    static CACHE: LazyLock<Mutex<TtlCache<String, RoutingHistory>>> =
        LazyLock::new(|| Mutex::new(TtlCache::new(CACHE_ENTRIES, ROUTING_TTL)));
    if let Some(r) = CACHE.lock().map_err(|e| e.to_string())?.get(&resource.to_string()) {
        return Ok(r);
    }
    let data = ripestat(&ripestat_client()?, "routing-history", &[("resource", resource)], RIPESTAT_TIMEOUT).await?;
    let r = parse_routing_history(&data, resource);
    CACHE.lock().map_err(|e| e.to_string())?.insert(resource.to_string(), r.clone());
    Ok(r)
}

/// Parses `RIPEstat` `asn-neighbours` data, strongest adjacencies first.
#[must_use]
pub fn parse_neighbours(data: &Value, asn: u32) -> Neighbours {
    let mut neighbours: Vec<Neighbour> = data["neighbours"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|n| {
            Some(Neighbour {
                asn: n["asn"].as_u64()?,
                side: text(&n["type"]),
                power: n["power"].as_u64().unwrap_or(0),
            })
        })
        .collect();
    neighbours.sort_by(|a, b| b.power.cmp(&a.power).then(a.asn.cmp(&b.asn)));
    let truncated = neighbours.len() > MAX_NEIGHBOURS;
    neighbours.truncate(MAX_NEIGHBOURS);
    Neighbours {
        source: RIS,
        fetched_unix: unix_now(),
        asn,
        neighbours,
        truncated,
    }
}

/// AS adjacencies observed in RIS AS paths. Sends the AS number to the RIPE NCC.
///
/// # Errors
/// When `RIPEstat` can't be reached or answers unexpectedly.
pub async fn asn_neighbours(asn: u32) -> Result<Neighbours, String> {
    static CACHE: LazyLock<Mutex<TtlCache<u32, Neighbours>>> =
        LazyLock::new(|| Mutex::new(TtlCache::new(CACHE_ENTRIES, ROUTING_TTL)));
    if let Some(r) = CACHE.lock().map_err(|e| e.to_string())?.get(&asn) {
        return Ok(r);
    }
    let resource = format!("AS{asn}");
    let data = ripestat(&ripestat_client()?, "asn-neighbours", &[("resource", &resource)], RIPESTAT_TIMEOUT).await?;
    let r = parse_neighbours(&data, asn);
    CACHE.lock().map_err(|e| e.to_string())?.insert(asn, r.clone());
    Ok(r)
}

/// Holder and currently announced prefixes of an AS. Sends the AS number to the RIPE NCC.
///
/// # Errors
/// When `RIPEstat` can't be reached or answers unexpectedly.
pub async fn as_routing(asn: u32) -> Result<AsRouting, String> {
    static CACHE: LazyLock<Mutex<TtlCache<u32, AsRouting>>> =
        LazyLock::new(|| Mutex::new(TtlCache::new(CACHE_ENTRIES, ROUTING_TTL)));
    if let Some(r) = CACHE.lock().map_err(|e| e.to_string())?.get(&asn) {
        return Ok(r);
    }
    let client = ripestat_client()?;
    let resource = format!("AS{asn}");
    let overview = ripestat(&client, "as-overview", &[("resource", &resource)], RIPESTAT_TIMEOUT).await?;
    let announced = ripestat(&client, "announced-prefixes", &[("resource", &resource)], RIPESTAT_TIMEOUT).await?;
    let all: Vec<String> = announced["prefixes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| text(&p["prefix"]))
        .filter(|p| !p.is_empty())
        .collect();
    let r = AsRouting {
        source: RIS,
        fetched_unix: unix_now(),
        asn,
        holder: text(&overview["holder"]),
        announced: overview["announced"].as_bool(),
        truncated: all.len() > MAX_ANNOUNCED,
        prefixes: all.into_iter().take(MAX_ANNOUNCED).collect(),
    };
    CACHE.lock().map_err(|e| e.to_string())?.insert(asn, r.clone());
    Ok(r)
}

/// TCP handshake timing (when `port` is given) and a traceroute from this computer.
/// Sends probes to `address`; call only on explicit user request.
#[must_use]
pub fn measure(address: IpAddr, port: Option<u16>) -> Measurement {
    if let Ok(cache) = TRACE_CACHE.lock()
        && let Some(m) = cache.get(&(address, port))
    {
        return m;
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
        cache.insert((address, port), m.clone());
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
    fn parses_ripestat_fixtures() {
        let h: Value = serde_json::from_str(r#"{"by_origin":[{"origin":"13335","prefixes":[
            {"prefix":"1.1.1.0/24","timelines":[{"starttime":"2018-03-28T00:00:00","endtime":"2026-12-01T00:00:00","full_peers_seeing":300}]}]}]}"#).unwrap();
        let r = parse_routing_history(&h, "1.1.1.1");
        assert_eq!(r.origins[0].origin, "13335");
        assert_eq!(r.origins[0].prefixes[0].1[0].start, "2018-03-28T00:00:00");
        let many: Vec<String> = (0..80).map(|i| format!(r#"{{"prefix":"10.{i}.0.0/16","timelines":[]}}"#)).collect();
        let h: Value = serde_json::from_str(&format!(r#"{{"by_origin":[{{"origin":"1","prefixes":[{}]}}]}}"#, many.join(","))).unwrap();
        let r = parse_routing_history(&h, "AS1");
        assert!(r.truncated && r.origins[0].prefixes.len() == MAX_HISTORY_PREFIXES);
        let n: Value = serde_json::from_str(r#"{"neighbours":[{"asn":174,"type":"left","power":10},{"asn":2914,"type":"right","power":40},{"asn":"bad"}]}"#).unwrap();
        let r = parse_neighbours(&n, 13335);
        assert_eq!(r.neighbours.iter().map(|x| x.asn).collect::<Vec<_>>(), [2914, 174]);
        assert_eq!(parse_neighbours(&Value::Null, 1).neighbours, []);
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
