//! Internet Atlas backend: offline geolocation, ASN, prefixes, BGP/RPKI (with `super::intel`),
//! RDAP (IANA bootstrap), WHOIS, DNS and abuse contacts. Every external request happens only on
//! an explicit user action, never for private addresses.
//! OWNER: Internet intelligence workstream.
//!
//! Kept apart on purpose (each result type says which it is): estimated IP geolocation
//! ([`geo`]), network ownership (DB-IP ASN), registration records ([`rdap`], [`whois`]), BGP
//! origin and public AS paths (`intel::routing`), locally observed traffic (this file) and
//! measured traceroute (`intel::measure`).

pub mod bootstrap;
pub mod dns;
pub mod fetch;
pub mod geo;
pub mod guard;
pub mod rdap;
pub mod whois;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

use serde::Serialize;

use super::{Monitor, history, identify_connection, intel, program_id};
use crate::networking::types::traffic_direction::TrafficDirection;
pub use guard::{RawTarget, Target};

pub(crate) fn unix_now() -> u64 {
    super::unix_now()
}

const MAX_GROUP_APPS: usize = 20;
const MAX_PREFIXES: usize = 2000;
const MAX_ADDRESSES: usize = 200;
const LIVE_SCOPE: &str = "Connections this computer made or received that are still in memory (active, or idle for less than 10 minutes)";

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Totals {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub connections: u64,
    pub addresses: u64,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct CountryTotal {
    /// ISO 3166-1 alpha-2, estimated by DB-IP
    pub code: String,
    pub name: String,
    #[serde(flatten)]
    pub totals: Totals,
    pub apps: Vec<String>,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct NetworkLive {
    pub asn: String,
    pub organisation: String,
    #[serde(flatten)]
    pub totals: Totals,
    pub apps: Vec<String>,
    pub countries: Vec<String>,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct ObservedPrefix {
    /// DB-IP network block (from routing data when the database was built; not live BGP)
    pub prefix: String,
    pub asn: String,
    pub organisation: String,
    pub country: String,
    #[serde(flatten)]
    pub totals: Totals,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AtlasOverview {
    pub scope: &'static str,
    pub countries: Vec<CountryTotal>,
    /// Traffic with no estimated country: local/private/special addresses and addresses not in
    /// the database (unknown, not zero)
    pub unlocated: Totals,
    pub networks: Vec<NetworkLive>,
    pub prefixes: Vec<ObservedPrefix>,
    pub prefixes_truncated: bool,
    /// Networks over the whole history window (by ASN; history has no per-country data)
    pub history_networks: Vec<history::NetworkTotal>,
    pub history_hours: u64,
    pub databases: Vec<geo::DatabaseInfo>,
    pub attribution: &'static str,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ObservedAddress {
    pub address: IpAddr,
    #[serde(flatten)]
    pub totals: Totals,
    pub apps: Vec<String>,
    pub services: Vec<String>,
    pub hostnames: Vec<String>,
    /// e.g. "TCP 443 (https)"
    pub ports: Vec<String>,
    pub asn: String,
    pub organisation: String,
    pub country: String,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Observed {
    pub scope: &'static str,
    #[serde(flatten)]
    pub totals: Totals,
    /// Per remote address (largest first, at most 200)
    pub by_address: Vec<ObservedAddress>,
    pub addresses_truncated: bool,
    /// (app id, bytes)
    pub apps: Vec<(String, u64)>,
    pub services: Vec<(String, u64)>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct LocalNetwork {
    pub asn: String,
    pub organisation: String,
    /// DB-IP network block containing the address
    pub block: Option<String>,
    pub source: &'static str,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AtlasLocal {
    pub kind: &'static str,
    pub label: String,
    /// Why external lookups are unavailable for this target (private, special, reserved)
    pub external_refusal: Option<&'static str>,
    /// Estimated IP geolocation (DB-IP), for addresses and the first address of prefixes
    pub geo: Option<geo::Geo>,
    /// Network ownership from the bundled DB-IP ASN database
    pub network: Option<LocalNetwork>,
    pub observed: Observed,
    /// History-window traffic for an ASN target
    pub history: Option<history::NetworkTotal>,
    pub history_hours: u64,
    pub city_database: bool,
    pub databases: Vec<geo::DatabaseInfo>,
}

/// Protocol, local address and port, remote address and port.
type ConnKey = (String, IpAddr, Option<u16>, IpAddr, Option<u16>);
type FlowValue = crate::networking::types::info_address_port_pair::InfoAddressPortPair;

/// One connection, normalised to this computer's point of view.
struct Flow {
    remote: IpAddr,
    conn: ConnKey,
    outgoing: bool,
    bytes: u64,
    app: String,
    port: String,
}

fn push_capped(v: &mut Vec<String>, s: &str, cap: usize) {
    if !s.is_empty() && v.len() < cap && !v.iter().any(|x| x == s) {
        v.push(s.to_string());
    }
}

impl Totals {
    fn add(&mut self, f: &Flow, new_conn: bool) {
        if f.outgoing {
            self.bytes_out += f.bytes;
        } else {
            self.bytes_in += f.bytes;
        }
        if new_conn {
            self.connections += 1;
        }
    }
}

fn asn_of(resolved: &HashMap<IpAddr, (String, crate::networking::types::host::Host)>, ip: IpAddr) -> (String, String) {
    resolved
        .get(&ip)
        .filter(|(_, h)| !h.asn.code.is_empty())
        .map(|(_, h)| (h.asn.code.clone(), h.asn.name.clone()))
        .or_else(|| intel::local_asn(ip))
        .unwrap_or_default()
}

impl Monitor {
    fn flows<F>(&self, mut each: F)
    where
        F: FnMut(&Flow, &super::State, &super::evidence::Evidence, &super::AddressPortPair, &FlowValue),
    {
        let s = self.lock();
        let ev = s.evidence.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for (k, v) in &s.info_traffic.map {
            let outgoing = v.traffic_direction == TrafficDirection::Outgoing;
            let (local, remote) = if outgoing {
                ((k.src_ip, k.src_port), (k.dst_ip, k.dst_port))
            } else {
                ((k.dst_ip, k.dst_port), (k.src_ip, k.src_port))
            };
            let f = Flow {
                remote: guard::canonical(remote.0),
                conn: (k.protocol.to_string(), local.0, local.1, remote.0, remote.1),
                outgoing,
                bytes: u64::try_from(v.bytes).unwrap_or(u64::MAX),
                app: program_id(&v.program),
                port: remote.1.map_or_else(|| k.protocol.to_string(), |p| format!("{} {p} ({})", k.protocol, v.service)),
            };
            each(&f, &s, &ev, k, v);
        }
    }

    /// Local traffic by estimated country, network (ASN) and DB-IP prefix. Offline.
    #[must_use]
    pub fn atlas_overview(&self) -> AtlasOverview {
        let mut seen: HashSet<ConnKey> = HashSet::new();
        let mut addresses: HashSet<IpAddr> = HashSet::new();
        let mut countries: HashMap<String, CountryTotal> = HashMap::new();
        let mut networks: HashMap<String, NetworkLive> = HashMap::new();
        let mut prefixes: HashMap<String, ObservedPrefix> = HashMap::new();
        let mut unlocated = Totals::default();
        self.flows(|f, s, _, _, _| {
            let new_conn = seen.insert(f.conn.clone());
            let new_addr = addresses.insert(f.remote);
            let located = guard::is_public(f.remote).then(|| geo::country(f.remote)).flatten();
            let code = located.as_ref().map_or_else(String::new, |g| g.country_code.clone());
            if let Some(g) = located {
                let c = countries.entry(g.country_code.clone()).or_insert_with(|| CountryTotal {
                    code: g.country_code.clone(),
                    name: g.country_name.clone(),
                    ..CountryTotal::default()
                });
                c.totals.add(f, new_conn);
                c.totals.addresses += u64::from(new_addr);
                push_capped(&mut c.apps, &f.app, MAX_GROUP_APPS);
            } else {
                unlocated.add(f, new_conn);
                unlocated.addresses += u64::from(new_addr);
            }
            if !guard::is_public(f.remote) {
                return;
            }
            let (asn, org) = asn_of(&s.addresses_resolved, f.remote);
            let n = networks.entry(asn.clone()).or_insert_with(|| NetworkLive {
                asn: asn.clone(),
                organisation: org.clone(),
                ..NetworkLive::default()
            });
            n.totals.add(f, new_conn);
            n.totals.addresses += u64::from(new_addr);
            push_capped(&mut n.apps, &f.app, MAX_GROUP_APPS);
            push_capped(&mut n.countries, &code, MAX_GROUP_APPS);
            if let Some(block) = intel::geolite_network(f.remote)
                && (prefixes.len() < MAX_PREFIXES || prefixes.contains_key(&block))
            {
                let p = prefixes.entry(block.clone()).or_insert_with(|| ObservedPrefix {
                    prefix: block,
                    asn,
                    organisation: org,
                    country: code,
                    ..ObservedPrefix::default()
                });
                p.totals.add(f, new_conn);
                p.totals.addresses += u64::from(new_addr);
            }
        });
        let by_bytes = |t: &Totals| std::cmp::Reverse(t.bytes_in + t.bytes_out);
        let mut countries: Vec<_> = countries.into_values().collect();
        countries.sort_by_key(|c| by_bytes(&c.totals));
        let mut networks: Vec<_> = networks.into_values().collect();
        networks.sort_by_key(|c| by_bytes(&c.totals));
        let prefixes_truncated = prefixes.len() >= MAX_PREFIXES;
        let mut prefixes: Vec<_> = prefixes.into_values().collect();
        prefixes.sort_by_key(|c| by_bytes(&c.totals));
        let s = self.lock();
        AtlasOverview {
            scope: LIVE_SCOPE,
            countries,
            unlocated,
            networks,
            prefixes,
            prefixes_truncated,
            history_networks: s.history.networks(history::Filter::default()),
            history_hours: s.history.retention_hours(),
            databases: geo::bundled_info(),
            attribution: geo::ATTRIBUTION,
        }
    }

    /// Everything known locally about a target, without any network request.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn atlas_local(&self, t: &Target, data_dir: Option<&Path>) -> AtlasLocal {
        let first_ip = match t {
            Target::Ip(ip) => Some(*ip),
            Target::Prefix(n) => Some(n.network()),
            _ => None,
        };
        let public_ip = first_ip.filter(|ip| guard::is_public(*ip));
        let mut obs = Observed {
            scope: LIVE_SCOPE,
            ..Observed::default()
        };
        let mut seen = HashSet::new();
        let mut per_addr: HashMap<IpAddr, ObservedAddress> = HashMap::new();
        let mut apps: HashMap<String, u64> = HashMap::new();
        let mut services: HashMap<String, u64> = HashMap::new();
        let mut asn_name = String::new();
        self.flows(|f, s, ev, k, v| {
            let (asn, org) = asn_of(&s.addresses_resolved, f.remote);
            let named = || identify_connection(s, ev, k, v);
            let (hostname, ident) = match t {
                Target::Ip(ip) if f.remote != *ip => return,
                Target::Prefix(n) if !n.contains(&f.remote) => return,
                Target::Asn(n) if asn != n.to_string() => return,
                Target::Domain(d) => {
                    let (h, id) = named();
                    let matches = h.as_ref().is_some_and(|h| {
                        std::iter::once(&h.name)
                            .chain(&h.aliases)
                            .any(|n| n == d || n.ends_with(&format!(".{d}")))
                    });
                    if !matches {
                        return;
                    }
                    (h, id)
                }
                _ => named(),
            };
            if asn_name.is_empty() {
                asn_name.clone_from(&org);
            }
            let new_conn = seen.insert(f.conn.clone());
            obs.totals.add(f, new_conn);
            let new_addr = !per_addr.contains_key(&f.remote);
            if new_addr && per_addr.len() >= MAX_ADDRESSES {
                obs.addresses_truncated = true;
            } else {
                let a = per_addr.entry(f.remote).or_insert_with(|| ObservedAddress {
                    address: f.remote,
                    asn: asn.clone(),
                    organisation: org.clone(),
                    country: geo::country(f.remote).map_or_else(String::new, |g| g.country_code),
                    totals: Totals::default(),
                    apps: Vec::new(),
                    services: Vec::new(),
                    hostnames: Vec::new(),
                    ports: Vec::new(),
                });
                a.totals.add(f, new_conn);
                a.totals.addresses = 1;
                push_capped(&mut a.apps, &f.app, MAX_GROUP_APPS);
                push_capped(&mut a.ports, &f.port, MAX_GROUP_APPS);
                if let Some(h) = &hostname {
                    push_capped(&mut a.hostnames, &h.name, MAX_GROUP_APPS);
                }
                if let Some(svc) = ident.service.map(str::to_string).or(ident.website) {
                    push_capped(&mut a.services, &svc, MAX_GROUP_APPS);
                    *services.entry(svc).or_default() += f.bytes;
                }
            }
            *apps.entry(f.app.clone()).or_default() += f.bytes;
        });
        obs.totals.addresses = per_addr.len() as u64;
        obs.by_address = per_addr.into_values().collect();
        obs.by_address.sort_by_key(|a| std::cmp::Reverse(a.totals.bytes_in + a.totals.bytes_out));
        let top = |m: HashMap<String, u64>| {
            let mut v: Vec<_> = m.into_iter().collect();
            v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            v.truncate(50);
            v
        };
        obs.apps = top(apps);
        obs.services = top(services);
        let network = first_ip.and_then(|ip| {
            let (asn, organisation) = intel::local_asn(ip)?;
            Some(LocalNetwork {
                asn,
                organisation,
                block: intel::geolite_network(ip),
                source: "DB-IP IP to ASN Lite (bundled)",
            })
        });
        let s = self.lock();
        let history = match t {
            Target::Asn(n) => {
                let n = n.to_string();
                let found = s.history.networks(history::Filter {
                    network: Some(&n),
                    ..history::Filter::default()
                });
                found.into_iter().next()
            }
            _ => None,
        };
        let history_hours = s.history.retention_hours();
        drop(s);
        let city_database = data_dir.is_some_and(|d| geo::city_status(d).present);
        AtlasLocal {
            kind: match t {
                Target::Ip(_) => "ip",
                Target::Asn(_) => "asn",
                Target::Prefix(_) => "prefix",
                Target::Domain(_) => "domain",
            },
            label: t.label(),
            external_refusal: t.external_refusal(),
            geo: public_ip.and_then(|ip| geo::locate(ip, data_dir)),
            network: network.or_else(|| {
                matches!(t, Target::Asn(_)).then(|| LocalNetwork {
                    asn: t.label().trim_start_matches("AS").to_string(),
                    organisation: history.as_ref().map_or(asn_name, |h| h.organisation.clone()),
                    block: None,
                    source: "Observed traffic and history (DB-IP IP to ASN Lite)",
                })
            }),
            observed: obs,
            history,
            history_hours,
            city_database,
            databases: geo::bundled_info(),
        }
    }
}

/// Live check against neutral public resources (contacts RDAP servers, WHOIS servers, the system
/// resolver and `RIPEstat`; every call has its own timeout):
/// `cargo test -p sniffnet --lib atlas_live -- --ignored --nocapture`
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::print_stdout, clippy::many_single_char_names)]
mod atlas_live {
    use super::*;

    #[test]
    #[ignore = "contacts public RDAP, WHOIS, DNS and RIPEstat services"]
    fn atlas_live() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let ip = Target::Ip("1.1.1.1".parse().unwrap());
        let asn = Target::Asn(13335);
        let domain = Target::Domain("example.com".into());
        rt.block_on(async {
            let r = rdap::lookup(&ip, None).await.unwrap();
            println!("RDAP 1.1.1.1: {} {} {:?} country={} abuse={:?}", r.server, r.handle, r.range, r.registration_country,
                r.abuse.iter().flat_map(|c| c.emails.clone()).collect::<Vec<_>>());
            assert_ne!(r.handle, "");
            let a = rdap::lookup(&asn, None).await.unwrap();
            println!("RDAP AS13335: {} {} abuse={:?}", a.server, a.name, a.abuse.iter().flat_map(|c| c.emails.clone()).collect::<Vec<_>>());
            let d = rdap::lookup(&domain, None).await.unwrap();
            println!("RDAP example.com: {} ns={:?}", d.server, d.nameservers);
            let w = whois::lookup(&ip).await.unwrap();
            println!("WHOIS 1.1.1.1: {:?} abuse={:?} note={:?}", w.hops.iter().map(|h| &h.server).collect::<Vec<_>>(), w.abuse_emails, w.note);
            let n = dns::lookup(&domain).await.unwrap();
            println!("DNS example.com via {:?}: {:?}", n.resolvers, n.answers.iter().map(|a| (a.record_type.clone(), a.records.len(), a.error.clone())).collect::<Vec<_>>());
            let p = dns::lookup(&ip).await.unwrap();
            println!("PTR 1.1.1.1: {:?}", p.answers[0].records.iter().map(|r| &r.value).collect::<Vec<_>>());
            let h = intel::routing_history("AS13335").await;
            println!("routing history AS13335: {:?}", h.map(|h| (h.origins.len(), h.truncated)));
            let nb = intel::asn_neighbours(13335).await;
            println!("neighbours AS13335: {:?}", nb.map(|n| n.neighbours.len()));
            let ar = intel::as_routing(13335).await;
            println!("AS13335 routing: {:?}", ar.map(|a| (a.holder, a.prefixes.len())));
        });
    }
}
