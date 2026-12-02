//! Service identification from hostname evidence, using the rules in `resources/services.toml`.

use std::sync::LazyLock;

use serde::Deserialize;

use super::evidence::{Hostname, HostnameSource};

#[derive(Deserialize)]
struct Rules {
    rule: Vec<Rule>,
}

#[derive(Deserialize)]
struct Rule {
    name: String,
    kind: Kind,
    domains: Vec<String>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Service,
    Cdn,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    toml::from_str::<Rules>(include_str!("../../resources/services.toml"))
        .map_or_else(|_| Vec::new(), |r| r.rule)
});

/// The rule of `kind` whose domain is the longest suffix of `host`, with that domain.
fn lookup(host: &str, kind: Kind) -> Option<(&'static str, &'static str)> {
    RULES
        .iter()
        .filter(|r| r.kind == kind)
        .flat_map(|r| r.domains.iter().map(move |d| (r.name.as_str(), d.as_str())))
        .filter(|(_, d)| host == *d || host.strip_suffix(*d).is_some_and(|p| p.ends_with('.')))
        .max_by_key(|(_, d)| d.len())
}

/// Service a host name belongs to, if a rule covers it.
#[must_use]
pub fn service_for_host(host: &str) -> Option<&'static str> {
    lookup(host, Kind::Service).map(|(name, _)| name)
}

/// History key for traffic seen with several distinct services or websites on one address.
pub const SHARED: &str = "*shared";

#[derive(Debug, PartialEq, Eq)]
pub struct Identification {
    /// Service from the rules, such as `YouTube`
    pub service: Option<&'static str>,
    /// Registrable domain of the host when no service rule covers it, e.g. "example.org"
    pub website: Option<String>,
    /// Distinct services/websites when the evidence is ambiguous (shared infrastructure)
    pub shared: Vec<String>,
    /// "high": this connection requested a server name belonging to the service (it contacted the
    /// service's servers; what was done there is not known). "medium": a DNS answer for such a name
    /// pointed at this address shortly before (addresses can be shared). "unknown": no evidence.
    pub confidence: &'static str,
    /// Plain-language reason for the result
    pub evidence: String,
    pub cdn: Option<&'static str>,
}

impl Identification {
    /// Key under which the traffic is aggregated: service, else website, else shared/unidentified.
    #[must_use]
    pub fn key(&self) -> Option<String> {
        if !self.shared.is_empty() {
            return Some(SHARED.to_string());
        }
        self.service.map(str::to_string).or_else(|| self.website.clone())
    }
}

/// What a host name stands for: its service, else its registrable domain. Delivery-network
/// names identify no service or website.
fn identity_of(host: &str) -> Option<String> {
    if let Some((service, _)) = lookup(host, Kind::Service) {
        return Some(service.to_string());
    }
    if lookup(host, Kind::Cdn).is_some() || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    Some(super::browser::registrable(host).to_string())
}

/// Identification from the hosts the browser loaded from one address. One identity is a
/// medium-confidence match; several mean the address is shared and nothing is guessed.
#[must_use]
pub fn identify_browser(hosts: &[String]) -> Identification {
    let mut identities: Vec<String> = Vec::new();
    for h in hosts {
        if let Some(i) = identity_of(h)
            && !identities.contains(&i)
        {
            identities.push(i);
        }
    }
    match identities.len() {
        0 => identify(None),
        1 => {
            let host = hosts.iter().find(|h| identity_of(h).is_some()).cloned().unwrap_or_default();
            identify(Some(&Hostname {
                name: host,
                source: HostnameSource::Browser,
                ech: false,
                aliases: Vec::new(),
            }))
        }
        _ => {
            identities.sort();
            Identification {
                service: None,
                website: None,
                confidence: "unknown",
                evidence: format!(
                    "Your browser loaded {} from this address; it is shared infrastructure, so no single one is assumed.",
                    identities.join(", ")
                ),
                shared: identities,
                cdn: None,
            }
        }
    }
}

#[must_use]
pub fn identify(hostname: Option<&Hostname>) -> Identification {
    let Some(h) = hostname else {
        return Identification {
            service: None,
            website: None,
            shared: Vec::new(),
            confidence: "unknown",
            evidence: "No DNS answer or TLS server name was observed for this connection".into(),
            cdn: None,
        };
    };
    let seen = match h.source {
        HostnameSource::Tls => "The TLS handshake of this connection requested",
        HostnameSource::Quic => "The QUIC handshake of this connection requested",
        HostnameSource::Dns => "A DNS answer shortly before this connection pointed this address to",
        HostnameSource::Browser => "Your browser reported loading, from this address,",
    };
    let cdn = std::iter::once(&h.name)
        .chain(&h.aliases)
        .find_map(|n| lookup(n, Kind::Cdn))
        .map(|(name, _)| name);
    if let Some((service, domain)) = lookup(&h.name, Kind::Service) {
        Identification {
            service: Some(service),
            website: None,
            shared: Vec::new(),
            confidence: match h.source {
                // with ECH present the outer name could be the provider's public name
                HostnameSource::Tls | HostnameSource::Quic if !h.ech => "high",
                _ => "medium",
            },
            evidence: format!(
                "{seen} {}, a {service} domain ({domain}). This shows contact with {service} servers, not what was done there.",
                h.name
            ),
            cdn,
        }
    } else {
        {
            let website = identity_of(&h.name);
            Identification {
                confidence: match (&website, h.source) {
                    (None, _) => "unknown",
                    (Some(_), HostnameSource::Tls | HostnameSource::Quic) if !h.ech => "high",
                    (Some(_), _) => "medium",
                },
                evidence: match &website {
                    Some(w) => format!("{seen} {}, a host of the website {w}.", h.name),
                    None => format!("{seen} {}, a delivery network host that doesn't identify a website.", h.name),
                },
                service: None,
                website,
                shared: Vec::new(),
                cdn,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(name: &str, source: HostnameSource, aliases: &[&str]) -> Hostname {
        Hostname {
            name: name.into(),
            source,
            ech: false,
            aliases: aliases.iter().map(|a| (*a).to_string()).collect(),
        }
    }

    #[test]
    fn rules_parse() {
        assert!(RULES.len() > 20);
    }

    #[test]
    fn identifies_by_suffix_on_label_boundaries() {
        let yt = identify(Some(&host("rr3---sn-abc.googlevideo.com", HostnameSource::Tls, &[])));
        assert_eq!((yt.service, yt.confidence), (Some("YouTube"), "high"));
        // not a label boundary
        assert_eq!(identify(Some(&host("notyoutube.com", HostnameSource::Tls, &[]))).service, None);
        // longest suffix wins over the company-wide rule
        let api = identify(Some(&host("youtubei.googleapis.com", HostnameSource::Dns, &[])));
        assert_eq!((api.service, api.confidence), (Some("YouTube"), "medium"));
        assert_eq!(identify(Some(&host("www.googleapis.com", HostnameSource::Dns, &[]))).service, Some("Google"));
    }

    #[test]
    fn aliases_reveal_cdn_but_never_the_service() {
        let id = identify(Some(&host(
            "www.example.org",
            HostnameSource::Dns,
            &["www.example.org.edgekey.net", "e1234.a.akamaiedge.net"],
        )));
        assert_eq!((id.service, id.cdn, id.confidence), (None, Some("Akamai"), "medium"));
        assert_eq!(id.website.as_deref(), Some("example.org"));
        let id = identify(Some(&host("www.youtube.com", HostnameSource::Dns, &["youtube-ui.l.google.com"])));
        assert_eq!(id.service, Some("YouTube"));
    }

    #[test]
    fn browser_evidence_names_one_identity_or_reports_sharing() {
        let one = identify_browser(&["www.reddit.com".into(), "v.redd.it".into()]);
        assert_eq!((one.key(), one.confidence), (Some("Reddit".into()), "medium"));
        let site = identify_browser(&["news.example.org".into()]);
        assert_eq!(site.key(), Some("example.org".into()));
        let shared = identify_browser(&["www.reddit.com".into(), "www.example.org".into()]);
        assert_eq!(shared.key(), Some(SHARED.into()));
        assert_eq!(shared.shared, ["Reddit", "example.org"]);
        // delivery-network names alone identify nothing
        assert_eq!(identify_browser(&["a1.akamaized.net".into()]).key(), None);
    }

    #[test]
    fn no_evidence_is_unknown() {
        assert_eq!(identify(None).confidence, "unknown");
    }
}
