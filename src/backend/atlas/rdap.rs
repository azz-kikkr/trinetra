//! RDAP registration lookups (RFC 9082/9083) with authoritative server discovery from the IANA
//! bootstrap registries. A small bounded client: the established `icann-rdap-client` crate was
//! evaluated, but it reads responses without a size cap and pulls in two `JSONPath` engines, so
//! responses here are fetched by [`super::fetch`] and parsed defensively from JSON.

use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use super::bootstrap;
use super::fetch::{self, Limits, TtlCache};
use super::guard::{Target, clean_line};

const MAX_BODY: usize = 1024 * 1024;
const MAX_CONTACTS: usize = 30;
const MAX_DEPTH: usize = 4;
const MAX_LIST: usize = 20;
const FIELD: usize = 300;

#[derive(Serialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Contact {
    pub roles: Vec<String>,
    pub handle: String,
    pub name: String,
    pub organisation: String,
    /// vCard kind: individual, org, group, …
    pub kind: String,
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    /// Postal address as published (registration data, not a location of any server)
    pub address: String,
    pub country: String,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub action: String,
    pub date: String,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Rdap {
    /// Server that answered (after redirects)
    pub server: String,
    pub query_url: String,
    pub fetched_unix: u64,
    /// ip network, autnum or domain
    pub object_class: String,
    pub handle: String,
    pub name: String,
    /// Allocation type, e.g. "ALLOCATED PA" or "DIRECT ALLOCATION"
    pub kind: String,
    /// Address range, CIDRs or AS number range
    pub range: Vec<String>,
    /// Country of registration as recorded by the registry (not a location)
    pub registration_country: String,
    pub parent_handle: String,
    pub status: Vec<String>,
    pub events: Vec<Event>,
    pub contacts: Vec<Contact>,
    /// Contacts with the `abuse` role (also included in `contacts`)
    pub abuse: Vec<Contact>,
    pub nameservers: Vec<String>,
    /// WHOIS server named by the registry
    pub port43: String,
    pub remarks: Vec<String>,
}

fn s(v: &Value) -> String {
    match v {
        Value::String(x) => clean_line(x, FIELD),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn list(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .map(s)
        .filter(|x| !x.is_empty())
        .take(MAX_LIST)
        .collect()
}

/// Reads a jCard (RFC 7095) `vcardArray`.
fn vcard(entity: &Value, c: &mut Contact) {
    let Some(props) = entity["vcardArray"].get(1).and_then(Value::as_array) else {
        return;
    };
    for p in props.iter().take(100) {
        let Some(name) = p.get(0).and_then(Value::as_str) else {
            continue;
        };
        let params = p.get(1).unwrap_or(&Value::Null);
        let value = p.get(3).unwrap_or(&Value::Null);
        let flat = || match value {
            Value::Array(a) => clean_line(
                &a.iter().map(s).filter(|x| !x.is_empty()).collect::<Vec<_>>().join(", "),
                FIELD,
            ),
            other => s(other),
        };
        match name.to_ascii_lowercase().as_str() {
            "fn" => c.name = flat(),
            "org" => c.organisation = flat(),
            "kind" => c.kind = flat(),
            "email" if c.emails.len() < 5 => c.emails.push(flat()),
            "tel" if c.phones.len() < 5 => c.phones.push(flat().trim_start_matches("tel:").to_string()),
            "adr" => {
                let label = s(&params["label"]);
                c.address = if label.is_empty() { flat() } else { label };
                let cc = s(&params["cc"]);
                c.country = if cc.is_empty() {
                    value.as_array().and_then(|a| a.last()).map_or_else(String::new, s)
                } else {
                    cc
                };
            }
            _ => {}
        }
    }
    c.emails.retain(|e| !e.is_empty());
    c.phones.retain(|e| !e.is_empty());
}

fn entities(v: &Value, depth: usize, out: &mut Vec<Contact>) {
    if depth > MAX_DEPTH {
        return;
    }
    for e in v["entities"].as_array().into_iter().flatten().take(MAX_CONTACTS) {
        if out.len() >= MAX_CONTACTS {
            return;
        }
        let mut c = Contact {
            roles: list(&e["roles"]).into_iter().map(|r| r.to_ascii_lowercase()).collect(),
            handle: s(&e["handle"]),
            ..Contact::default()
        };
        vcard(e, &mut c);
        // registries often repeat one contact under several parents: merge by handle
        if let Some(existing) = out.iter_mut().find(|x| !c.handle.is_empty() && x.handle == c.handle) {
            for r in c.roles {
                if !existing.roles.contains(&r) {
                    existing.roles.push(r);
                }
            }
        } else if !(c.handle.is_empty() && c.name.is_empty() && c.organisation.is_empty() && c.emails.is_empty()) {
            out.push(c);
        }
        entities(e, depth + 1, out);
    }
}

/// Parses an RDAP response. Hostile or malformed fields are ignored, every string is cleaned
/// and length-limited, and lists are capped.
///
/// # Errors
/// When the body is not a JSON object or is an RDAP error response.
pub fn parse(body: &[u8]) -> Result<Rdap, String> {
    let v: Value = serde_json::from_slice(body).map_err(|e| format!("not valid RDAP JSON: {e}"))?;
    if !v.is_object() {
        return Err("not an RDAP object".into());
    }
    if let Some(code) = v["errorCode"].as_u64() {
        return Err(format!("RDAP error {code}: {}", s(&v["title"])));
    }
    let mut r = Rdap {
        object_class: s(&v["objectClassName"]),
        handle: s(&v["handle"]),
        name: {
            let n = s(&v["name"]);
            if n.is_empty() { s(&v["ldhName"]) } else { n }
        },
        kind: s(&v["type"]),
        registration_country: s(&v["country"]),
        parent_handle: s(&v["parentHandle"]),
        status: list(&v["status"]),
        port43: s(&v["port43"]),
        ..Rdap::default()
    };
    let (start, end) = (s(&v["startAddress"]), s(&v["endAddress"]));
    if !start.is_empty() {
        r.range.push(format!("{start} – {end}"));
    }
    for c in v["cidr0_cidrs"].as_array().into_iter().flatten().take(MAX_LIST) {
        let prefix = if c["v4prefix"].is_string() { s(&c["v4prefix"]) } else { s(&c["v6prefix"]) };
        if !prefix.is_empty() {
            r.range.push(format!("{prefix}/{}", s(&c["length"])));
        }
    }
    let (lo, hi) = (s(&v["startAutnum"]), s(&v["endAutnum"]));
    if !lo.is_empty() {
        r.range.push(if lo == hi || hi.is_empty() { format!("AS{lo}") } else { format!("AS{lo} – AS{hi}") });
    }
    r.events = v["events"]
        .as_array()
        .into_iter()
        .flatten()
        .take(MAX_LIST)
        .map(|e| Event {
            action: s(&e["eventAction"]),
            date: s(&e["eventDate"]),
        })
        .filter(|e| !e.action.is_empty())
        .collect();
    r.nameservers = v["nameservers"]
        .as_array()
        .into_iter()
        .flatten()
        .take(MAX_LIST)
        .map(|n| s(&n["ldhName"]).to_ascii_lowercase())
        .filter(|n| !n.is_empty())
        .collect();
    for rem in v["remarks"].as_array().into_iter().flatten().take(5) {
        let text = rem["description"]
            .as_array()
            .into_iter()
            .flatten()
            .map(s)
            .collect::<Vec<_>>()
            .join(" ");
        let title = s(&rem["title"]);
        let line = clean_line(&format!("{title}{}{text}", if title.is_empty() { "" } else { ": " }), 600);
        if !line.is_empty() {
            r.remarks.push(line);
        }
    }
    entities(&v, 0, &mut r.contacts);
    r.abuse = r.contacts.iter().filter(|c| c.roles.iter().any(|x| x == "abuse")).cloned().collect();
    if r.registration_country.is_empty()
        && let Some(reg) = r.contacts.iter().find(|c| c.roles.iter().any(|x| x == "registrant"))
    {
        r.registration_country.clone_from(&reg.country);
    }
    Ok(r)
}

/// The RDAP path for a target, e.g. `ip/1.1.1.1`, `autnum/13335`, `domain/example.com`.
/// Domains are reduced to their registrable domain (the registry only knows those).
#[must_use]
pub fn object_path(t: &Target) -> String {
    match t {
        Target::Ip(ip) => format!("ip/{ip}"),
        Target::Prefix(n) => format!("ip/{}/{}", n.network(), n.prefix_len()),
        Target::Asn(n) => format!("autnum/{n}"),
        Target::Domain(d) => format!("domain/{}", psl::domain_str(d).unwrap_or(d)),
    }
}

fn servers(t: &Target, b: &bootstrap::Bootstrap) -> Vec<String> {
    match t {
        Target::Ip(ip) => b.for_ip(*ip),
        Target::Prefix(n) => b.for_prefix(*n),
        Target::Asn(n) => b.for_asn(*n),
        Target::Domain(d) => b.for_domain(d),
    }
    .to_vec()
}

static CACHE: LazyLock<Mutex<TtlCache<String, Rdap>>> =
    LazyLock::new(|| Mutex::new(TtlCache::new(64, Duration::from_hours(1))));

/// Queries the authoritative RDAP server for `t` (explicit user action only).
/// Sends the object path (e.g. `ip/203.0.113.7`) to that registry's server over HTTPS.
///
/// # Errors
/// When the target must not be sent, no server is known, or every server fails.
pub async fn lookup(t: &Target, data_dir: Option<&Path>) -> Result<Rdap, String> {
    t.external_allowed()?;
    let path = object_path(t);
    if let Some(r) = CACHE.lock().map_err(|e| e.to_string())?.get(&path) {
        return Ok(r);
    }
    let b = bootstrap::get(data_dir);
    let bases = servers(t, &b);
    if bases.is_empty() {
        return Err("No RDAP server is registered for this resource in the IANA bootstrap data".into());
    }
    let limits = Limits::new(Duration::from_secs(15), MAX_BODY);
    let client = fetch::client(limits, Some(path.clone()))?;
    let mut errors = Vec::new();
    for base in bases.iter().take(2) {
        let Ok(url) = reqwest::Url::parse(base).and_then(|u| u.join(&path)) else {
            continue;
        };
        match fetch::get(&client, url.clone(), "application/rdap+json, application/json", limits).await {
            Ok(body) => {
                let mut r = parse(&body)?;
                r.server = url.host_str().unwrap_or_default().to_string();
                r.query_url = url.to_string();
                r.fetched_unix = super::unix_now();
                CACHE.lock().map_err(|e| e.to_string())?.insert(path, r.clone());
                return Ok(r);
            }
            Err(e) => errors.push(e),
        }
    }
    Err(errors.join("; "))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const NETWORK: &str = r#"{
      "objectClassName":"ip network","handle":"NET-1-2-3-0-1","startAddress":"1.2.3.0","endAddress":"1.2.3.255",
      "name":"EXAMPLE-NET","type":"DIRECT ALLOCATION","country":"AU","parentHandle":"NET-1-0-0-0-0",
      "cidr0_cidrs":[{"v4prefix":"1.2.3.0","length":24}],"status":["active"],"port43":"whois.apnic.net",
      "events":[{"eventAction":"registration","eventDate":"2011-08-10T23:12:35Z"},{"eventAction":"last changed","eventDate":"2023-04-26T22:57:58Z"}],
      "remarks":[{"title":"description","description":["Example network","second line"]}],
      "entities":[
        {"handle":"ORG-EX1","roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Pty Ltd"],["kind",{},"text","org"],
          ["adr",{"label":"1 Example St\nSydney"},"text",["","","","","","",""]]]],
          "entities":[{"handle":"IRT-EX","roles":["abuse"],"vcardArray":["vcard",[["fn",{},"text","IRT-EXAMPLE"],["email",{},"text","abuse@example.net"],["tel",{"type":"voice"},"uri","tel:+61-7-0000-0000"]]]}]},
        {"handle":"TECH-1","roles":["technical","administrative"],"vcardArray":["vcard",[["fn",{},"text","Tech Person"],["adr",{"cc":"AU"},"text",["","","","Brisbane","","","Australia"]]]]}
      ]}"#;

    #[test]
    fn parses_network_and_finds_nested_abuse_contact() {
        let r = parse(NETWORK.as_bytes()).unwrap();
        assert_eq!(r.object_class, "ip network");
        assert_eq!(r.registration_country, "AU");
        assert_eq!(r.range, ["1.2.3.0 – 1.2.3.255", "1.2.3.0/24"]);
        assert_eq!(r.events[0], Event { action: "registration".into(), date: "2011-08-10T23:12:35Z".into() });
        assert_eq!(r.abuse.len(), 1);
        assert_eq!(r.abuse[0].emails, ["abuse@example.net"]);
        assert_eq!(r.abuse[0].phones, ["+61-7-0000-0000"]);
        assert_eq!(r.contacts[0].name, "Example Pty Ltd");
        assert_eq!(r.contacts[0].address, "1 Example St Sydney");
        assert_eq!(r.contacts[2].country, "AU");
        assert_eq!(r.remarks, ["description: Example network second line"]);
        assert_eq!(r.port43, "whois.apnic.net");
    }

    #[test]
    fn autnum_and_domain() {
        let a = parse(br#"{"objectClassName":"autnum","handle":"AS13335","startAutnum":13335,"endAutnum":13335,"name":"CLOUDFLARENET"}"#).unwrap();
        assert_eq!(a.range, ["AS13335"]);
        let d = parse(br#"{"objectClassName":"domain","ldhName":"EXAMPLE.COM","nameservers":[{"ldhName":"A.IANA-SERVERS.NET"}],
            "entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Registrant"],["adr",{"cc":"US"},"text",["","","","","","",""]]]]}]}"#).unwrap();
        assert_eq!(d.name, "EXAMPLE.COM");
        assert_eq!(d.nameservers, ["a.iana-servers.net"]);
        assert_eq!(d.registration_country, "US", "falls back to the registrant's country");
    }

    #[test]
    fn malformed_and_hostile_input() {
        assert!(parse(b"not json").is_err());
        assert!(parse(b"[1,2]").is_err());
        assert!(parse(br#"{"errorCode":404,"title":"Not Found"}"#).unwrap_err().contains("404"));
        // wrong types everywhere are ignored
        let r = parse(br#"{"handle":5,"events":"x","entities":[{"roles":"abuse","vcardArray":[1,{"a":2}]},7],"cidr0_cidrs":[null]}"#).unwrap();
        assert_eq!(r.handle, "5");
        assert!(r.abuse.is_empty() && r.events.is_empty() && r.range.is_empty());
        // control characters stripped, length limited
        let long = "A".repeat(5000);
        let r = parse(format!(r#"{{"name":"\u001b[31m{long}"}}"#).as_bytes()).unwrap();
        assert!(!r.name.contains('\u{1b}') && r.name.chars().count() <= FIELD + 1);
        // deeply nested / numerous entities are bounded
        let mut nested = String::from(r#"{"handle":"x","roles":["abuse"]}"#);
        for _ in 0..50 {
            nested = format!(r#"{{"handle":"x","roles":["abuse"],"entities":[{nested}]}}"#);
        }
        let r = parse(format!(r#"{{"entities":[{nested}]}}"#).as_bytes()).unwrap();
        assert!(r.contacts.len() <= MAX_DEPTH + 1);
        let many: Vec<String> = (0..500).map(|i| format!(r#"{{"handle":"h{i}","roles":["abuse"]}}"#)).collect();
        let many = many.join(",");
        let r = parse(format!(r#"{{"entities":[{many}]}}"#).as_bytes()).unwrap();
        assert_eq!(r.contacts.len(), MAX_CONTACTS);
        // the same contact repeated under two parents is listed once, with both roles
        let r = parse(br#"{"entities":[{"handle":"A","roles":["registrant"],"entities":[{"handle":"A","roles":["abuse"]}]}]}"#).unwrap();
        assert_eq!((r.contacts.len(), r.contacts[0].roles.len(), r.abuse.len()), (1, 2, 1));
        // nesting beyond serde_json's recursion limit is rejected, not a crash
        let deep = "[".repeat(10_000);
        assert!(parse(deep.as_bytes()).is_err());
    }

    #[test]
    fn object_paths_and_private_refusal() {
        use super::super::guard::RawTarget;
        let t = |k: &str, v: &str| Target::parse(&RawTarget { kind: k.into(), value: v.into() }).unwrap();
        assert_eq!(object_path(&t("prefix", "1.1.1.0/24")), "ip/1.1.1.0/24");
        assert_eq!(object_path(&t("domain", "www.bbc.co.uk")), "domain/bbc.co.uk");
        assert_eq!(object_path(&t("asn", "13335")), "autnum/13335");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let err = rt.block_on(lookup(&t("ip", "192.168.1.1"), None)).unwrap_err();
        assert!(err.contains("nothing was sent"));
    }
}
