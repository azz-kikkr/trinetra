//! Which connections are AI services: host names by suffix, inference engines by process or port.

use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Deserialize)]
struct File {
    host: Vec<HostRule>,
    local: Vec<LocalRule>,
}

#[derive(Deserialize)]
struct HostRule {
    service: String,
    provider: String,
    kind: String,
    domains: Vec<String>,
}

#[derive(Deserialize)]
struct LocalRule {
    service: String,
    process: Vec<String>,
    ports: Vec<u16>,
    #[serde(default)]
    distinctive: bool,
}

/// Where the inference runs, as far as the network shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    /// An engine on this machine (loopback)
    Local,
    /// An engine on another machine of a private network
    Remote,
    /// A cloud service
    Cloud,
}

/// Kind of AI service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Chat web application (browser or its desktop wrapper)
    Web,
    /// Programmatic API (agents, SDKs, desktop apps)
    Api,
    /// Inference engine (Ollama, LM Studio, ...)
    Engine,
}

/// An AI service a connection belongs to, and how that was decided.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct AiService {
    pub service: String,
    pub provider: String,
    pub kind: Kind,
    pub location: Location,
    /// How the service was identified ("host name", "listening process", "port")
    pub basis: &'static str,
    /// True when the evidence is direct (host name seen in the connection, listening process);
    /// false when it rests on a port number alone
    pub observed: bool,
}

fn catalog() -> &'static File {
    static C: OnceLock<File> = OnceLock::new();
    C.get_or_init(|| {
        toml::from_str(include_str!("../../../resources/ai_catalog.toml")).unwrap_or(File { host: vec![], local: vec![] })
    })
}

/// The AI service of a host name (longest matching suffix).
#[must_use]
pub fn by_host(host: &str) -> Option<AiService> {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let mut best: Option<(&HostRule, usize)> = None;
    for r in &catalog().host {
        for d in &r.domains {
            if (h == *d || h.ends_with(&format!(".{d}"))) && best.is_none_or(|b| d.len() > b.1) {
                best = Some((r, d.len()));
            }
        }
    }
    best.map(|(r, _)| AiService {
        service: r.service.clone(),
        provider: r.provider.clone(),
        kind: if r.kind == "api" { Kind::Api } else { Kind::Web },
        location: Location::Cloud,
        basis: "host name",
        observed: true,
    })
}

/// Ports of the inference engines in the catalogue (the loopback source's filter).
#[must_use]
pub fn engine_ports() -> &'static [u16] {
    static P: OnceLock<Vec<u16>> = OnceLock::new();
    P.get_or_init(|| {
        let mut v: Vec<u16> = catalog().local.iter().flat_map(|r| r.ports.iter().copied()).collect();
        v.sort_unstable();
        v.dedup();
        v
    })
}

/// An inference engine by the process listening on this machine, else by a distinctive port.
/// `remote_private`: the peer is another machine on a private network (else this machine).
#[must_use]
pub fn engine(listening_process: Option<&str>, port: u16, remote_private: bool) -> Option<AiService> {
    let location = if remote_private { Location::Remote } else { Location::Local };
    let make = |r: &LocalRule, basis, observed| AiService {
        service: r.service.clone(),
        provider: r.service.clone(),
        kind: Kind::Engine,
        location,
        basis,
        observed,
    };
    if let Some(p) = listening_process.map(str::to_ascii_lowercase) {
        let stem = p.trim_end_matches(".exe");
        if let Some(r) = catalog().local.iter().find(|r| r.process.iter().any(|x| x == stem)) {
            return Some(make(r, "listening process", true));
        }
    }
    catalog()
        .local
        .iter()
        .find(|r| r.ports.contains(&port) && (r.distinctive || (!remote_private && listening_process.is_none())))
        .map(|r| make(r, "port", false))
}

#[cfg(test)]
#[allow(clippy::unreachable)]
mod tests {
    use super::*;

    #[test]
    fn hosts_and_engines() {
        assert_eq!(by_host("chatgpt.com").map(|s| s.service), Some("ChatGPT".into()));
        assert_eq!(by_host("ab.chatgpt.com.").map(|s| s.provider), Some("OpenAI".into()));
        assert_eq!(by_host("api.anthropic.com").map(|s| s.kind), Some(Kind::Api));
        assert!(by_host("notchatgpt.com").is_none());
        assert!(by_host("example.org").is_none());
        let o = engine(Some("ollama.exe"), 11434, false).unwrap_or_else(|| unreachable!());
        assert_eq!((o.location, o.basis, o.observed), (Location::Local, "listening process", true));
        assert_eq!(engine(None, 11434, true).map(|s| (s.location, s.observed)), Some((Location::Remote, false)));
        // a common port alone does not mean AI on another machine, nor when a known non-AI process listens
        assert!(engine(None, 8080, true).is_none());
        assert!(engine(Some("nginx"), 8080, false).is_none());
    }
}
