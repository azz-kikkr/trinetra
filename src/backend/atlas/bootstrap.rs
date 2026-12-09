//! IANA RDAP bootstrap registries (RFC 9224): which RDAP server is authoritative for an IP
//! address, prefix, AS number or domain.
//!
//! Snapshots of `asn.json`, `ipv4.json`, `ipv6.json` and `dns.json` are bundled from
//! <https://data.iana.org/rdap/>; the user can explicitly refresh them into the app data folder.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::Serialize;
use serde_json::Value;

use super::fetch::{self, Limits};

pub const SOURCE: &str = "IANA RDAP bootstrap registries (data.iana.org/rdap)";
const FILES: [&str; 4] = ["asn", "ipv4", "ipv6", "dns"];
const BUNDLED: [&str; 4] = [
    include_str!("../../../resources/atlas/asn.json"),
    include_str!("../../../resources/atlas/ipv4.json"),
    include_str!("../../../resources/atlas/ipv6.json"),
    include_str!("../../../resources/atlas/dns.json"),
];
const MAX_FILE: usize = 2 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct Bootstrap {
    asn: Vec<(u32, u32, Vec<String>)>,
    v4: Vec<(Ipv4Net, Vec<String>)>,
    v6: Vec<(Ipv6Net, Vec<String>)>,
    /// TLD (or multi-label suffix) → servers
    dns: HashMap<String, Vec<String>>,
    pub files: Vec<BootstrapFile>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapFile {
    pub name: String,
    /// The registry's own `publication` timestamp
    pub publication: String,
    /// "bundled" or "refreshed"
    pub origin: &'static str,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BootstrapInfo {
    pub source: &'static str,
    pub files: Vec<BootstrapFile>,
}

/// Only HTTPS base URLs, normalised to end with '/'.
fn https_urls(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|u| u.starts_with("https://") && u.len() < 200)
        .map(|u| if u.ends_with('/') { u.to_string() } else { format!("{u}/") })
        .collect()
}

fn services(doc: &Value) -> impl Iterator<Item = (Vec<&str>, Vec<String>)> {
    doc["services"].as_array().into_iter().flatten().filter_map(|s| {
        let entries: Vec<&str> = s.get(0)?.as_array()?.iter().filter_map(Value::as_str).collect();
        let urls = https_urls(s.get(1)?);
        (!urls.is_empty()).then_some((entries, urls))
    })
}

impl Bootstrap {
    /// Parses the four registries (in the order asn, ipv4, ipv6, dns).
    ///
    /// # Errors
    /// When a document is not a bootstrap registry.
    pub fn parse(docs: [&str; 4], origin: [&'static str; 4]) -> Result<Self, String> {
        let mut b = Self::default();
        for (i, text) in docs.iter().enumerate() {
            let doc: Value = serde_json::from_str(text).map_err(|e| format!("{}.json: {e}", FILES[i]))?;
            if !doc["services"].is_array() {
                return Err(format!("{}.json is not an RDAP bootstrap registry", FILES[i]));
            }
            b.files.push(BootstrapFile {
                name: format!("{}.json", FILES[i]),
                publication: super::guard::clean_line(doc["publication"].as_str().unwrap_or("unknown"), 40),
                origin: origin[i],
            });
            for (entries, urls) in services(&doc) {
                for e in entries {
                    match i {
                        0 => {
                            let (lo, hi) = e.split_once('-').unwrap_or((e, e));
                            if let (Ok(lo), Ok(hi)) = (lo.parse(), hi.parse()) {
                                b.asn.push((lo, hi, urls.clone()));
                            }
                        }
                        1 => {
                            if let Ok(n) = e.parse() {
                                b.v4.push((n, urls.clone()));
                            }
                        }
                        2 => {
                            if let Ok(n) = e.parse() {
                                b.v6.push((n, urls.clone()));
                            }
                        }
                        _ => {
                            b.dns.insert(e.to_ascii_lowercase(), urls.clone());
                        }
                    }
                }
            }
        }
        Ok(b)
    }

    /// Servers for the most specific registered block containing `net`.
    #[must_use]
    pub fn for_prefix(&self, net: IpNet) -> &[String] {
        let best = match net {
            IpNet::V4(n) => self
                .v4
                .iter()
                .filter(|(b, _)| b.contains(&n))
                .max_by_key(|(b, _)| b.prefix_len())
                .map(|(_, u)| u),
            IpNet::V6(n) => self
                .v6
                .iter()
                .filter(|(b, _)| b.contains(&n))
                .max_by_key(|(b, _)| b.prefix_len())
                .map(|(_, u)| u),
        };
        best.map_or(&[], Vec::as_slice)
    }

    #[must_use]
    pub fn for_ip(&self, ip: IpAddr) -> &[String] {
        self.for_prefix(IpNet::from(ip))
    }

    /// Servers for the narrowest registered range containing `asn`.
    #[must_use]
    pub fn for_asn(&self, asn: u32) -> &[String] {
        self.asn
            .iter()
            .filter(|(lo, hi, _)| (*lo..=*hi).contains(&asn))
            .min_by_key(|(lo, hi, _)| hi - lo)
            .map_or(&[], |(_, _, u)| u.as_slice())
    }

    /// Servers for the longest registered suffix of `domain` (labels, not characters).
    #[must_use]
    pub fn for_domain(&self, domain: &str) -> &[String] {
        let d = domain.to_ascii_lowercase();
        let mut rest = d.as_str();
        loop {
            if let Some(u) = self.dns.get(rest) {
                return u;
            }
            match rest.split_once('.') {
                Some((_, tail)) => rest = tail,
                None => return &[],
            }
        }
    }
}

fn dir(data_dir: &Path) -> PathBuf {
    data_dir.join("atlas").join("bootstrap")
}

/// Refreshed registries when all four are present and valid, else the bundled snapshots.
fn load(data_dir: Option<&Path>) -> Bootstrap {
    if let Some(d) = data_dir {
        let texts: Vec<String> = FILES
            .iter()
            .filter_map(|f| std::fs::read_to_string(dir(d).join(format!("{f}.json"))).ok())
            .filter(|t| t.len() <= MAX_FILE)
            .collect();
        if let Ok(texts) = <[String; 4]>::try_from(texts)
            && let Ok(b) = Bootstrap::parse(texts.each_ref().map(String::as_str), ["refreshed"; 4])
        {
            return b;
        }
    }
    Bootstrap::parse(BUNDLED, ["bundled"; 4]).unwrap_or_default()
}

static LOADED: LazyLock<Mutex<Option<Arc<Bootstrap>>>> = LazyLock::new(Mutex::default);

/// The current registries (loaded once).
#[must_use]
pub fn get(data_dir: Option<&Path>) -> Arc<Bootstrap> {
    let mut l = LOADED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    Arc::clone(l.get_or_insert_with(|| Arc::new(load(data_dir))))
}

#[must_use]
pub fn info(data_dir: Option<&Path>) -> BootstrapInfo {
    BootstrapInfo {
        source: SOURCE,
        files: get(data_dir).files.clone(),
    }
}

/// Downloads the four registries from IANA (explicit user action), validates them and replaces
/// the active copy. Sends nothing but four fixed GET requests to data.iana.org.
///
/// # Errors
/// When a download fails or a file is not a valid registry; the previous copy stays in use.
pub async fn refresh(data_dir: &Path) -> Result<BootstrapInfo, String> {
    let limits = Limits::new(Duration::from_secs(15), MAX_FILE);
    let client = fetch::client(limits, None)?;
    let mut texts = Vec::new();
    for f in FILES {
        let url = reqwest::Url::parse(&format!("https://data.iana.org/rdap/{f}.json")).map_err(|e| e.to_string())?;
        let body = fetch::get(&client, url, "application/json", limits).await?;
        texts.push(String::from_utf8(body).map_err(|_| format!("{f}.json is not text"))?);
    }
    let texts = <[String; 4]>::try_from(texts).map_err(|_| "incomplete download".to_string())?;
    let parsed = Bootstrap::parse(texts.each_ref().map(String::as_str), ["refreshed"; 4])?;
    let d = dir(data_dir);
    std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    for (f, t) in FILES.iter().zip(&texts) {
        let tmp = d.join(format!("{f}.json.tmp"));
        std::fs::write(&tmp, t).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, d.join(format!("{f}.json"))).map_err(|e| e.to_string())?;
    }
    let info = BootstrapInfo {
        source: SOURCE,
        files: parsed.files.clone(),
    };
    *LOADED.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(parsed));
    Ok(info)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const ASN: &str = r#"{"publication":"2026-01-01T00:00:00Z","services":[
        [["1-1000"],["https://wide.example/rdap/"]],
        [["500-600"],["http://insecure.example/","https://narrow.example/rdap"]]]}"#;
    const V4: &str = r#"{"publication":"p4","services":[
        [["1.0.0.0/8"],["https://apnic.example/"]],
        [["1.1.0.0/16"],["https://specific.example/"]]]}"#;
    const V6: &str = r#"{"publication":"p6","services":[[["2001:200::/23"],["https://v6.example/"]],[["2c00::/12"],["https://afr.example/"]]]}"#;
    const DNS: &str = r#"{"publication":"pd","services":[[["com","net"],["https://verisign.example/"]],[["co.uk"],["https://couk.example/"]],[["uk"],["https://nominet.example/"]]]}"#;

    fn fixture() -> Bootstrap {
        Bootstrap::parse([ASN, V4, V6, DNS], ["bundled"; 4]).unwrap()
    }

    #[test]
    fn longest_match_for_every_kind() {
        let b = fixture();
        assert_eq!(b.for_ip("1.1.1.1".parse().unwrap()), ["https://specific.example/"]);
        assert_eq!(b.for_ip("1.2.3.4".parse().unwrap()), ["https://apnic.example/"]);
        assert_eq!(b.for_ip("9.9.9.9".parse().unwrap()), [""; 0]);
        assert_eq!(b.for_prefix("1.1.0.0/20".parse().unwrap()), ["https://specific.example/"]);
        assert_eq!(b.for_prefix("1.0.0.0/8".parse().unwrap()), ["https://apnic.example/"]);
        assert_eq!(b.for_prefix("0.0.0.0/0".parse().unwrap()), [""; 0]);
        assert_eq!(b.for_ip("2001:200::1".parse().unwrap()), ["https://v6.example/"]);
        assert_eq!(b.for_ip("2c0f::1".parse().unwrap()), ["https://afr.example/"]);
        // http servers are dropped; trailing slash added
        assert_eq!(b.for_asn(550), ["https://narrow.example/rdap/"]);
        assert_eq!(b.for_asn(1), ["https://wide.example/rdap/"]);
        assert_eq!(b.for_asn(5000), [""; 0]);
        assert_eq!(b.for_domain("www.example.com"), ["https://verisign.example/"]);
        assert_eq!(b.for_domain("bbc.co.uk"), ["https://couk.example/"]);
        assert_eq!(b.for_domain("gov.uk"), ["https://nominet.example/"]);
        assert_eq!(b.for_domain("example.zz"), [""; 0]);
        assert_eq!(b.files[3].publication, "pd");
    }

    #[test]
    fn bundled_snapshots_cover_real_resources() {
        let b = Bootstrap::parse(BUNDLED, ["bundled"; 4]).unwrap();
        assert!(b.for_ip("1.1.1.1".parse().unwrap())[0].contains("apnic"));
        assert!(b.for_ip("8.8.8.8".parse().unwrap())[0].contains("arin"));
        assert!(b.for_ip("2a00:1450::1".parse().unwrap())[0].contains("ripe"));
        assert!(b.for_asn(13335)[0].contains("arin"));
        assert!(b.for_asn(3333)[0].contains("ripe"));
        assert_ne!(b.for_domain("example.com"), [""; 0]);
    }

    #[test]
    fn rejects_malformed_registries() {
        assert!(Bootstrap::parse(["{", V4, V6, DNS], ["bundled"; 4]).is_err());
        assert!(Bootstrap::parse([r#"{"x":1}"#, V4, V6, DNS], ["bundled"; 4]).is_err());
        // hostile shapes are skipped, not fatal
        let odd = r#"{"services":[[1,2],[["a-b"],["https://x/"]],[["5"],[42]],"str"]}"#;
        let b = Bootstrap::parse([odd, V4, V6, DNS], ["bundled"; 4]).unwrap();
        assert_eq!(b.for_asn(5), [""; 0]);
    }
}
