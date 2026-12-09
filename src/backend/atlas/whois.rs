//! WHOIS over TCP port 43 (RFC 3912), starting at whois.iana.org and following at most
//! [`MAX_REFERRALS`] referrals. Referral targets are validated: hostnames only, port 43, and
//! every resolved address must be public. Each answer is size- and time-limited.

use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::fetch::TtlCache;
use super::guard::{self, Target, clean, clean_line};

pub const START: &str = "whois.iana.org";
pub const MAX_REFERRALS: usize = 3;
const MAX_ANSWER: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct WhoisHop {
    pub server: String,
    pub query: String,
    /// The answer as text (untrusted, cleaned, at most 64 KB)
    pub text: String,
    pub truncated: bool,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Whois {
    pub fetched_unix: u64,
    pub hops: Vec<WhoisHop>,
    /// Abuse addresses published in the answers
    pub abuse_emails: Vec<String>,
    /// Why referral following stopped early, if it did
    pub note: Option<String>,
}

/// The query text for each kind of target (no flags: the server's defaults apply).
#[must_use]
pub fn query_for(t: &Target) -> String {
    match t {
        Target::Ip(ip) => ip.to_string(),
        Target::Prefix(n) => n.to_string(),
        Target::Asn(n) => format!("AS{n}"),
        Target::Domain(d) => psl::domain_str(d).unwrap_or(d).to_string(),
    }
}

/// The next server named in an answer: IANA's `refer:` / `whois:`, ARIN's `ReferralServer:`,
/// registries' `Registrar WHOIS Server:`. Only plain hostnames on port 43 are returned.
#[must_use]
pub fn referral(text: &str) -> Option<String> {
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        if !matches!(key.as_str(), "refer" | "whois" | "referralserver" | "registrar whois server") {
            continue;
        }
        let v = value.trim();
        let v = v.strip_prefix("whois://").unwrap_or(v);
        if v.contains("://") {
            continue; // rwhois:// and others are different protocols
        }
        let v = v.trim_end_matches('/');
        let host = match v.rsplit_once(':') {
            Some((h, "43")) => h,
            Some(_) => continue,
            None => v,
        };
        if let Some(h) = guard::normalise_domain(host)
            && h.contains('.')
            && h.parse::<IpAddr>().is_err()
        {
            return Some(h);
        }
    }
    None
}

/// Abuse e-mail addresses in common WHOIS formats.
#[must_use]
pub fn abuse_emails(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        if !key.to_ascii_lowercase().contains("abuse") {
            continue;
        }
        for word in value.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
            let w = word.trim_matches(|c: char| c == '<' || c == '>' || c == '\'' || c == '"');
            if w.len() <= 254
                && let Some((user, domain)) = w.split_once('@')
                && !user.is_empty()
                && guard::normalise_domain(domain).is_some_and(|d| d.contains('.'))
            {
                let e = w.to_ascii_lowercase();
                if !out.contains(&e) && out.len() < 10 {
                    out.push(e);
                }
            }
        }
    }
    out
}

/// Sends `query` to `addr` and reads at most `max` bytes before `timeout`.
async fn ask(addr: SocketAddr, query: &str, max: usize, timeout: Duration) -> Result<(String, bool), String> {
    let work = async {
        let mut stream = tokio::net::TcpStream::connect(addr).await.map_err(|e| format!("could not connect: {e}"))?;
        stream
            .write_all(format!("{query}\r\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut truncated = false;
        loop {
            let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let take = n.min(max - buf.len());
            buf.extend_from_slice(&chunk[..take]);
            if buf.len() >= max {
                truncated = true;
                break;
            }
        }
        Ok((clean(&String::from_utf8_lossy(&buf), max), truncated))
    };
    Box::pin(super::fetch::with_deadline(timeout, work)).await
}

/// Resolves a WHOIS server and refuses it unless every address is public.
async fn resolve_public(host: &str) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = super::fetch::with_deadline(TIMEOUT, async {
        tokio::net::lookup_host((host, 43)).await.map(Iterator::collect).map_err(|e| e.to_string())
    })
    .await?;
    if addrs.is_empty() || addrs.iter().any(|a| !guard::is_public(a.ip())) {
        return Err(format!("{host} does not resolve to public addresses only; not contacted"));
    }
    Ok(addrs[0])
}

static CACHE: LazyLock<Mutex<TtlCache<String, Whois>>> =
    LazyLock::new(|| Mutex::new(TtlCache::new(64, Duration::from_hours(1))));

/// WHOIS for `t` (explicit user action only). Sends the query text to whois.iana.org and to the
/// servers it refers to, in clear text over TCP port 43.
///
/// # Errors
/// When the target must not be sent or the first server can't be reached.
pub async fn lookup(t: &Target) -> Result<Whois, String> {
    t.external_allowed()?;
    let query = query_for(t);
    if let Some(w) = CACHE.lock().map_err(|e| e.to_string())?.get(&query) {
        return Ok(w);
    }
    let w = Box::pin(follow(&query, START, |host| async move { resolve_public(&host).await })).await?;
    CACHE.lock().map_err(|e| e.to_string())?.insert(query, w.clone());
    Ok(w)
}

/// Referral chain from `start`; `resolve` maps a host name to the address to contact.
async fn follow<F, Fut>(query: &str, start: &str, resolve: F) -> Result<Whois, String>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<SocketAddr, String>>,
{
    let mut hops: Vec<WhoisHop> = Vec::new();
    let mut server = start.to_string();
    let mut note = None;
    loop {
        let result = match resolve(server.clone()).await {
            Ok(addr) => Box::pin(ask(addr, query, MAX_ANSWER, TIMEOUT)).await,
            Err(e) => Err(e),
        };
        let (text, truncated) = match result {
            Ok(r) => r,
            Err(e) if hops.is_empty() => return Err(format!("{server}: {e}")),
            Err(e) => {
                note = Some(clean_line(&format!("{server}: {e}"), 300));
                break;
            }
        };
        let next = referral(&text);
        hops.push(WhoisHop {
            server: server.clone(),
            query: query.to_string(),
            text,
            truncated,
        });
        match next {
            Some(n) if hops.iter().any(|h| h.server == n) => break,
            Some(n) if hops.len() > MAX_REFERRALS => {
                note = Some(format!("Stopped after {MAX_REFERRALS} referrals (next: {n})"));
                break;
            }
            Some(n) => server = n,
            None => break,
        }
    }
    let mut abuse = Vec::new();
    for h in &hops {
        for e in abuse_emails(&h.text) {
            if !abuse.contains(&e) {
                abuse.push(e);
            }
        }
    }
    Ok(Whois {
        fetched_unix: super::unix_now(),
        hops,
        abuse_emails: abuse,
        note,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn referral_parsing() {
        assert_eq!(referral("% IANA WHOIS server\nrefer:        whois.apnic.net\n\ninetnum: 1.0.0.0 - 1.255.255.255"), Some("whois.apnic.net".into()));
        assert_eq!(referral("ReferralServer:  whois://whois.ripe.net"), Some("whois.ripe.net".into()));
        assert_eq!(referral("ReferralServer: whois://whois.lacnic.net:43/"), Some("whois.lacnic.net".into()));
        assert_eq!(referral("   Registrar WHOIS Server: whois.markmonitor.com"), Some("whois.markmonitor.com".into()));
        assert_eq!(referral("ReferralServer: rwhois://rwhois.example.net:4321"), None);
        assert_eq!(referral("refer: whois.example.net:4343"), None);
        assert_eq!(referral("refer: 10.0.0.1"), None);
        assert_eq!(referral("refer: localhost"), None);
        assert_eq!(referral("refer: evil host.com"), None);
        assert_eq!(referral("no referral here"), None);
    }

    #[test]
    fn abuse_parsing() {
        let t = "OrgAbuseEmail:  abuse@cloudflare.com\nabuse-mailbox: Abuse@Example.NET\nRegistrar Abuse Contact Email: <x@y.org>\nremarks: abuse is bad, not-an-email\nabuse-c: AR123";
        assert_eq!(abuse_emails(t), ["abuse@cloudflare.com", "abuse@example.net", "x@y.org"]);
    }

    /// Serves canned answers on loopback (no external network).
    fn server(answer: Vec<u8>, stall: bool) -> SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut b = [0u8; 256];
                let _ = s.read(&mut b);
                if stall {
                    std::thread::sleep(Duration::from_secs(2));
                }
                let _ = s.write_all(&answer);
            }
        });
        addr
    }

    #[test]
    fn size_and_time_limits() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let big = server(vec![b'a'; 300_000], false);
        let (text, truncated) = rt.block_on(ask(big, "x", 1000, Duration::from_secs(5))).unwrap();
        assert!(truncated && text.len() <= 1000);
        let slow = server(b"late".to_vec(), true);
        let e = rt.block_on(ask(slow, "x", 1000, Duration::from_millis(200))).unwrap_err();
        assert!(e.contains("timed out"));
    }

    #[test]
    fn follows_bounded_referrals() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        // every server refers to the next: the chain stops after MAX_REFERRALS
        let addrs: Vec<SocketAddr> = (0..6)
            .map(|i| server(format!("refer: whois{}.example.net\n", i + 1).into_bytes(), false))
            .collect();
        let w = rt
            .block_on(follow("1.1.1.1", "whois0.example.net", |host: String| {
                let addrs = addrs.clone();
                async move {
                    let i: usize = host.trim_start_matches("whois").split('.').next().unwrap().parse().unwrap();
                    Ok(addrs[i])
                }
            }))
            .unwrap();
        assert_eq!(w.hops.len(), MAX_REFERRALS + 1);
        assert!(w.note.unwrap().contains("Stopped"));
    }

    #[test]
    fn refuses_private_targets() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let t = Target::Ip("10.0.0.1".parse().unwrap());
        assert!(rt.block_on(lookup(&t)).unwrap_err().contains("nothing was sent"));
    }
}
