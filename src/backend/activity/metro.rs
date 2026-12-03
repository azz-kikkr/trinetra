//! Network Metro graph: apps → services → destination networks (autonomous systems).
//! OWNER: UX workstream.
//!
//! Built from the activity ring. Every byte with known detail appears exactly once among the
//! app → service edges and exactly once among the service → network edges, so a service shared
//! by several apps is one node whose traffic is the sum of its incoming edges. Bytes whose
//! detail was folded away (see [`super`]) count towards their app only (`folded_bytes`).
//! The graph shows attribution, not the physical forwarding path.

use std::collections::HashMap;

use serde::Serialize;

use super::{Activity, Detail};
use crate::backend::AppKind;

/// Service key of traffic matched to several services (as in `services::SHARED`).
const SHARED: &str = "*shared";
/// Upper bound per column when the user expands a group.
pub const MAX_EXPANDED: usize = 40;

/// Traffic of one (app, service, network) combination in the window.
#[derive(Clone, Debug, Default)]
pub struct Flow {
    pub app: String,
    /// `None`: not identified
    pub service: Option<String>,
    /// Empty: unknown network
    pub asn: String,
    pub organisation: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Bytes identified from a server name seen in the connection itself
    pub observed_bytes: u64,
    /// Bytes per second, averaged over the last [`super::RATE_SECS`] seconds
    pub rate_in: u64,
    pub rate_out: u64,
    /// Only the app survived folding: no service or network edge can be drawn
    pub folded: bool,
}

/// Nodes kept per column before the smallest are grouped.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub apps: usize,
    pub services: usize,
    pub networks: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            apps: 8,
            services: 10,
            networks: 10,
        }
    }
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub count: usize,
    /// Keys of the grouped nodes
    pub members: Vec<String>,
    /// Display names (apps only; services and networks use their keys)
    pub member_labels: Vec<String>,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    /// "app:<id>", "svc:<key>", "net:<asn>" or "more:app" / "more:svc" / "more:net"
    pub id: String,
    /// "app", "service" or "network"
    pub kind: &'static str,
    /// App id, service key ("" not identified) or ASN digits ("" unknown)
    pub key: String,
    pub label: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub rate_in: u64,
    pub rate_out: u64,
    /// Services: bytes identified from names seen in the connections
    pub observed_bytes: u64,
    /// Apps: bytes whose service and network detail wasn't retained
    pub folded_bytes: u64,
    pub group: Option<Group>,
    pub app_kind: Option<AppKind>,
    pub icon_key: Option<String>,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub rate_in: u64,
    pub rate_out: u64,
    /// Bytes by how the relationship is known: [observed, inferred, unknown]
    pub evidence: [u64; 3],
    /// "observed" if any bytes were observed, else "inferred" if any were inferred, else "unknown"
    pub confidence: &'static str,
}

#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct MetroGraph {
    pub from: u64,
    pub to: u64,
    pub window_secs: u64,
    /// Columns in order: apps, then services, then networks; each largest first, group last
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub folded_bytes: u64,
    /// Monitoring is paused: rates are unknown, not zero
    pub paused: bool,
    /// Capture is running and not paused
    pub live: bool,
    pub ring_start: Option<u64>,
}

/// Aggregates the ring into flows for [from, to); rates from seconds at or after `rate_from`.
#[must_use]
pub fn flows(activity: &Activity, from: u64, to: u64, rate_from: u64) -> Vec<Flow> {
    let rate_secs = to.saturating_sub(rate_from).max(1);
    let mut map: HashMap<(&str, Option<&str>, &str, bool), Flow> = HashMap::new();
    for (unix, e) in activity.entries_in(from, to) {
        let folded = e.detail == Detail::AppOnly;
        let f = map.entry((&e.app, e.service.as_deref(), &e.asn, folded)).or_insert_with(|| Flow {
            app: e.app.to_string(),
            service: e.service.as_deref().map(str::to_string),
            asn: e.asn.to_string(),
            organisation: e.organisation.to_string(),
            folded,
            ..Flow::default()
        });
        f.bytes_in += e.bytes_in;
        f.bytes_out += e.bytes_out;
        f.observed_bytes += e.observed_bytes;
        if unix >= rate_from {
            f.rate_in += e.bytes_in;
            f.rate_out += e.bytes_out;
        }
    }
    let mut v: Vec<Flow> = map.into_values().collect();
    for f in &mut v {
        f.rate_in /= rate_secs;
        f.rate_out /= rate_secs;
    }
    v.sort_by(|a, b| (&a.app, &a.service, &a.asn, a.folded).cmp(&(&b.app, &b.service, &b.asn, b.folded)));
    v
}

#[derive(Default, Clone, Copy)]
struct Acc {
    bytes_in: u64,
    bytes_out: u64,
    rate_in: u64,
    rate_out: u64,
    observed: u64,
    folded: u64,
    evidence: [u64; 3],
}

impl Acc {
    fn add(&mut self, f: &Flow, evidence: usize) {
        self.bytes_in += f.bytes_in;
        self.bytes_out += f.bytes_out;
        self.rate_in += f.rate_in;
        self.rate_out += f.rate_out;
        self.observed += f.observed_bytes;
        let total = f.bytes_in + f.bytes_out;
        if f.folded {
            self.folded += total;
        } else {
            // observed bytes are observed; the rest of an identified service is inferred
            let observed = f.observed_bytes.min(total);
            if evidence == 2 {
                self.evidence[2] += total;
            } else {
                self.evidence[0] += observed;
                self.evidence[evidence.max(1)] += total - observed;
            }
        }
    }
    fn total(&self) -> u64 {
        self.bytes_in + self.bytes_out
    }
}

/// Picks the nodes of a column: the largest `limit` (or [`MAX_EXPANDED`] when expanded),
/// keeping one slot for the group when there are more.
fn column(totals: &HashMap<String, Acc>, limit: usize, expanded: bool) -> (Vec<String>, Vec<String>) {
    let mut keys: Vec<(&String, u64)> = totals.iter().map(|(k, a)| (k, a.total())).collect();
    keys.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let limit = if expanded { MAX_EXPANDED } else { limit.max(1) };
    let keep = if keys.len() > limit { limit - 1 } else { keys.len() };
    let shown = keys[..keep].iter().map(|(k, _)| (*k).clone()).collect();
    let grouped = keys[keep..].iter().map(|(k, _)| (*k).clone()).collect();
    (shown, grouped)
}

fn confidence(evidence: [u64; 3]) -> &'static str {
    if evidence[0] > 0 {
        "observed"
    } else if evidence[1] > 0 {
        "inferred"
    } else {
        "unknown"
    }
}

/// Builds the graph. `expand` lists group ids ("more:app", "more:svc", "more:net") to open.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build(flows: &[Flow], limits: Limits, expand: &[String]) -> MetroGraph {
    let svc_key = |f: &Flow| f.service.clone().unwrap_or_default();
    // relationship evidence: 0 observed, 1 inferred, 2 unknown
    let svc_evidence = |f: &Flow| match f.service.as_deref() {
        None | Some(SHARED) => 2,
        Some(_) => 1,
    };
    let mut apps: HashMap<String, Acc> = HashMap::new();
    let mut services: HashMap<String, Acc> = HashMap::new();
    let mut networks: HashMap<String, (Acc, String)> = HashMap::new();
    for f in flows {
        apps.entry(f.app.clone()).or_default().add(f, svc_evidence(f));
        if f.folded {
            continue;
        }
        services.entry(svc_key(f)).or_default().add(f, svc_evidence(f));
        let n = networks.entry(f.asn.clone()).or_default();
        n.0.add(f, if f.asn.is_empty() { 2 } else { svc_evidence(f) });
        if n.1.is_empty() {
            n.1.clone_from(&f.organisation);
        }
    }
    let net_acc: HashMap<String, Acc> = networks.iter().map(|(k, (a, _))| (k.clone(), *a)).collect();
    let open = |id: &str| expand.iter().any(|e| e == id);
    let (app_keys, app_more) = column(&apps, limits.apps, open("more:app"));
    let (svc_keys, svc_more) = column(&services, limits.services, open("more:svc"));
    let (net_keys, net_more) = column(&net_acc, limits.networks, open("more:net"));

    let mut nodes = Vec::new();
    let mut push_column = |kind: &'static str, prefix: &str, keys: &[String], more: &[String], acc: &HashMap<String, Acc>, label: &dyn Fn(&str) -> String| {
        for k in keys {
            let a = acc.get(k).copied().unwrap_or_default();
            nodes.push(Node {
                id: format!("{prefix}:{k}"),
                kind,
                key: k.clone(),
                label: label(k),
                bytes_in: a.bytes_in,
                bytes_out: a.bytes_out,
                rate_in: a.rate_in,
                rate_out: a.rate_out,
                observed_bytes: if kind == "service" { a.observed } else { 0 },
                folded_bytes: a.folded,
                ..Node::default()
            });
        }
        if !more.is_empty() {
            let mut a = Acc::default();
            for k in more {
                let x = acc.get(k).copied().unwrap_or_default();
                a.bytes_in += x.bytes_in;
                a.bytes_out += x.bytes_out;
                a.rate_in += x.rate_in;
                a.rate_out += x.rate_out;
                a.folded += x.folded;
            }
            nodes.push(Node {
                id: format!("more:{prefix}"),
                kind,
                key: String::new(),
                label: format!("{} more", more.len()),
                bytes_in: a.bytes_in,
                bytes_out: a.bytes_out,
                rate_in: a.rate_in,
                rate_out: a.rate_out,
                folded_bytes: a.folded,
                group: Some(Group {
                    count: more.len(),
                    members: more.to_vec(),
                    member_labels: more.iter().map(|k| label(k)).collect(),
                }),
                ..Node::default()
            });
        }
    };
    push_column("app", "app", &app_keys, &app_more, &apps, &|k| k.to_string());
    push_column("service", "svc", &svc_keys, &svc_more, &services, &|k| match k {
        "" => "Not identified".to_string(),
        SHARED => "Shared infrastructure".to_string(),
        _ => k.to_string(),
    });
    push_column("network", "net", &net_keys, &net_more, &net_acc, &|k| {
        if k.is_empty() {
            "Unknown network".to_string()
        } else {
            match networks.get(k).map(|n| n.1.as_str()) {
                Some(org) if !org.is_empty() => format!("{org} (AS{k})"),
                _ => format!("AS{k}"),
            }
        }
    });

    let node_of = |prefix: &str, key: &str, shown: &[String]| {
        if shown.iter().any(|k| k == key) { format!("{prefix}:{key}") } else { format!("more:{prefix}") }
    };
    let mut first: HashMap<(String, String), Acc> = HashMap::new();
    let mut second: HashMap<(String, String), Acc> = HashMap::new();
    for f in flows.iter().filter(|f| !f.folded) {
        let a = node_of("app", &f.app, &app_keys);
        let s = node_of("svc", &svc_key(f), &svc_keys);
        let n = node_of("net", &f.asn, &net_keys);
        first.entry((a, s.clone())).or_default().add(f, svc_evidence(f));
        second.entry((s, n)).or_default().add(f, if f.asn.is_empty() { 2 } else { svc_evidence(f) });
    }
    let mut edges: Vec<Edge> = first
        .into_iter()
        .chain(second)
        .map(|((from, to), a)| Edge {
            from,
            to,
            bytes_in: a.bytes_in,
            bytes_out: a.bytes_out,
            rate_in: a.rate_in,
            rate_out: a.rate_out,
            evidence: a.evidence,
            confidence: confidence(a.evidence),
        })
        .collect();
    edges.sort_by(|a, b| (&a.from, &a.to).cmp(&(&b.from, &b.to)));
    let bytes_in = flows.iter().map(|f| f.bytes_in).sum();
    let bytes_out = flows.iter().map(|f| f.bytes_out).sum();
    MetroGraph {
        nodes,
        edges,
        bytes_in,
        bytes_out,
        folded_bytes: flows.iter().filter(|f| f.folded).map(|f| f.bytes_in + f.bytes_out).sum(),
        ..MetroGraph::default()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn flow(app: &str, service: Option<&str>, asn: &str, bytes: u64, observed: bool) -> Flow {
        Flow {
            app: app.into(),
            service: service.map(str::to_string),
            asn: asn.into(),
            organisation: if asn.is_empty() { String::new() } else { format!("Org{asn}") },
            bytes_in: bytes,
            bytes_out: bytes / 10,
            observed_bytes: if observed { bytes + bytes / 10 } else { 0 },
            rate_in: bytes / 100,
            ..Flow::default()
        }
    }

    fn edge_sum(g: &MetroGraph, from_prefix: &str, to_prefix: &str) -> u64 {
        g.edges
            .iter()
            .filter(|e| e.from.contains(from_prefix) && e.to.contains(to_prefix))
            .map(|e| e.bytes_in + e.bytes_out)
            .sum()
    }

    #[test]
    fn shared_service_is_one_node_and_counted_once() {
        let flows = vec![
            flow("a", Some("Video"), "15169", 1000, true),
            flow("b", Some("Video"), "15169", 500, false),
            flow("b", None, "", 70, false),
        ];
        let g = build(&flows, Limits::default(), &[]);
        let video: Vec<_> = g.nodes.iter().filter(|n| n.id == "svc:Video").collect();
        assert_eq!(video.len(), 1);
        assert_eq!(video[0].bytes_in, 1500);
        let total = g.bytes_in + g.bytes_out;
        assert_eq!(edge_sum(&g, "app:", "svc:"), total);
        assert_eq!(edge_sum(&g, "svc:", "net:"), total);
        let into_video: u64 = g.edges.iter().filter(|e| e.to == "svc:Video").map(|e| e.bytes_in).sum();
        assert_eq!(into_video, video[0].bytes_in);
        // confidence
        let e = |f: &str, t: &str| g.edges.iter().find(|e| e.from == f && e.to == t).unwrap();
        assert_eq!(e("app:a", "svc:Video").confidence, "observed");
        assert_eq!(e("app:b", "svc:Video").confidence, "inferred");
        assert_eq!(e("app:b", "svc:").confidence, "unknown");
        assert_eq!(e("svc:", "net:").confidence, "unknown");
        assert_eq!(e("svc:Video", "net:15169").confidence, "observed");
        assert_eq!(g.nodes.iter().find(|n| n.id == "net:15169").unwrap().label, "Org15169 (AS15169)");
    }

    #[test]
    fn overflow_groups_and_expansion() {
        let flows: Vec<Flow> = (0..12u64)
            .map(|k| flow(&format!("app{k:02}"), Some(&format!("svc{}", k % 4)), &format!("{}", 100 + k), 1000 - k, false))
            .collect();
        let limits = Limits { apps: 5, services: 3, networks: 4 };
        let g = build(&flows, limits, &[]);
        let apps: Vec<_> = g.nodes.iter().filter(|n| n.kind == "app").collect();
        assert_eq!(apps.len(), 5);
        let more = apps.last().unwrap();
        assert_eq!(more.id, "more:app");
        assert_eq!(more.group.as_ref().unwrap().count, 8);
        assert_eq!(apps[0].key, "app00");
        let app_total: u64 = apps.iter().map(|n| n.bytes_in + n.bytes_out).sum();
        assert_eq!(app_total, g.bytes_in + g.bytes_out);
        assert_eq!(g.nodes.iter().filter(|n| n.kind == "service").count(), 3);
        assert_eq!(g.nodes.iter().filter(|n| n.kind == "network").count(), 4);
        // group edges merge rather than duplicate
        let total = g.bytes_in + g.bytes_out;
        assert_eq!(edge_sum(&g, "", "svc:") + edge_sum(&g, "app", "more:svc"), total);
        let mut pairs: Vec<_> = g.edges.iter().map(|e| (&e.from, &e.to)).collect();
        let n = pairs.len();
        pairs.dedup();
        assert_eq!(pairs.len(), n);
        let open = build(&flows, limits, &["more:app".to_string()]);
        assert_eq!(open.nodes.iter().filter(|n| n.kind == "app").count(), 12);
        assert!(open.nodes.iter().all(|n| n.id != "more:app"));
    }

    #[test]
    fn folded_bytes_count_for_the_app_only() {
        let mut f = flow("a", None, "", 300, false);
        f.folded = true;
        let flows = vec![f, flow("a", Some("Mail"), "1", 100, true)];
        let g = build(&flows, Limits::default(), &[]);
        let a = g.nodes.iter().find(|n| n.id == "app:a").unwrap();
        assert_eq!(a.bytes_in, 400);
        assert_eq!(a.folded_bytes, 330);
        assert_eq!(edge_sum(&g, "app:", "svc:"), 110);
        assert_eq!(g.folded_bytes, 330);
    }

    #[test]
    fn flows_from_the_ring() {
        let mut act = Activity::default();
        for t in 0..10u64 {
            act.record(super::super::Sample {
                unix: 100 + t,
                app: "a".into(),
                service: Some("Video".into()),
                asn: "15169".into(),
                organisation: "Org".into(),
                protocol: "TCP".into(),
                remote: std::net::IpAddr::from([198, 51, 100, 1]),
                remote_port: Some(443),
                bytes_in: 30,
                bytes_out: 3,
                observed: true,
            });
        }
        let f = flows(&act, 100, 110, 107);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].bytes_in, 300);
        assert_eq!(f[0].rate_in, 30);
    }
}
