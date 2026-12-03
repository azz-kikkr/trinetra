//! Forward (A, AAAA, CNAME, MX, NS, TXT) and reverse (PTR) DNS through the system's configured
//! resolvers, using `hickory-resolver`. Explicit user action only.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use hickory_resolver::TokioResolver;
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RecordType;
use serde::Serialize;

use super::fetch::{TtlCache, with_deadline};
use super::guard::{Target, clean_line};

const MAX_RECORDS: usize = 50;
const TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecord {
    pub name: String,
    pub record_type: String,
    pub value: String,
    pub ttl: u32,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DnsAnswer {
    pub record_type: String,
    pub records: Vec<DnsRecord>,
    /// "no records", or why the query failed
    pub error: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Dns {
    pub query: String,
    pub fetched_unix: u64,
    /// The system's configured resolvers, which received the queries
    pub resolvers: Vec<IpAddr>,
    pub answers: Vec<DnsAnswer>,
}

/// The system's configured resolvers (from the OS network configuration).
#[must_use]
pub fn system_resolvers() -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    if let Ok((config, _)) = hickory_resolver::system_conf::read_system_conf() {
        for ns in config.name_servers() {
            if !out.contains(&ns.ip) {
                out.push(ns.ip);
            }
        }
    }
    out
}

fn resolver() -> Result<TokioResolver, String> {
    let mut b = TokioResolver::builder(TokioRuntimeProvider::default()).map_err(|e| e.to_string())?;
    b.options_mut().timeout = Duration::from_secs(5);
    b.options_mut().attempts = 2;
    b.build().map_err(|e| e.to_string())
}

/// The reverse-lookup name for an address, e.g. `1.1.1.1` → `1.1.1.1.in-addr.arpa.`
#[must_use]
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(v6) => {
            let mut s = String::with_capacity(73);
            for byte in v6.octets().iter().rev() {
                let _ = write!(s, "{:x}.{:x}.", byte & 0xf, byte >> 4);
            }
            s + "ip6.arpa."
        }
    }
}

async fn query(r: &TokioResolver, name: &str, rt: RecordType) -> DnsAnswer {
    let mut a = DnsAnswer {
        record_type: rt.to_string(),
        records: Vec::new(),
        error: None,
    };
    match r.lookup(name, rt).await {
        Ok(lookup) => {
            for rec in lookup.answers().iter().take(MAX_RECORDS) {
                a.records.push(DnsRecord {
                    name: clean_line(&rec.name.to_string(), 260),
                    record_type: rec.record_type().to_string(),
                    value: clean_line(&rec.data.to_string(), 600),
                    ttl: rec.ttl,
                });
            }
        }
        Err(e) if e.is_no_records_found() => a.error = Some("No records".into()),
        Err(e) => a.error = Some(clean_line(&e.to_string(), 300)),
    }
    a
}

static CACHE: LazyLock<Mutex<TtlCache<Target, Dns>>> =
    LazyLock::new(|| Mutex::new(TtlCache::new(64, Duration::from_mins(5))));

/// DNS for a domain (forward) or an address (PTR). Sends the name to the system's resolvers.
///
/// # Errors
/// When the target must not be sent, is a prefix or ASN, or the resolver can't be set up.
pub async fn lookup(t: &Target) -> Result<Dns, String> {
    t.external_allowed()?;
    if let Some(d) = CACHE.lock().map_err(|e| e.to_string())?.get(t) {
        return Ok(d);
    }
    let (name, types): (String, &[RecordType]) = match t {
        Target::Domain(d) => (
            format!("{d}."),
            &[RecordType::A, RecordType::AAAA, RecordType::CNAME, RecordType::MX, RecordType::NS, RecordType::TXT],
        ),
        Target::Ip(ip) => (reverse_name(*ip), &[RecordType::PTR]),
        _ => return Err("DNS lookups apply to domains and addresses".into()),
    };
    let r = resolver()?;
    let answers = with_deadline(TIMEOUT, async {
        let mut out = Vec::new();
        for rt in types {
            out.push(query(&r, &name, *rt).await);
        }
        Ok(out)
    })
    .await?;
    let d = Dns {
        query: name,
        fetched_unix: super::unix_now(),
        resolvers: system_resolvers(),
        answers,
    };
    CACHE.lock().map_err(|e| e.to_string())?.insert(t.clone(), d.clone());
    Ok(d)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names() {
        assert_eq!(reverse_name("1.2.3.4".parse().unwrap()), "4.3.2.1.in-addr.arpa.");
        let v6 = reverse_name("2001:db8::567:89ab".parse().unwrap());
        assert_eq!(v6, "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.");
    }

    #[test]
    fn refuses_private_and_wrong_kinds() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        assert!(rt.block_on(lookup(&Target::Ip("192.168.0.1".parse().unwrap()))).is_err());
        assert!(rt.block_on(lookup(&Target::Domain("nas.local".into()))).is_err());
        assert!(rt.block_on(lookup(&Target::Asn(13335))).unwrap_err().contains("apply to"));
    }
}
