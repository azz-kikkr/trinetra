//! Bounded HTTPS requests and a small TTL cache for external lookups.
//!
//! Every request: HTTPS only (redirects too), at most [`MAX_REDIRECTS`] redirects that keep the
//! request's purpose (the same object path), a total timeout of at most 15 s and a response size
//! cap. Responses are untrusted; callers parse them defensively.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use super::guard;

pub const MAX_REDIRECTS: usize = 3;
pub const MAX_TIMEOUT: Duration = Duration::from_secs(15);

/// Limits for one request.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub timeout: Duration,
    pub max_bytes: usize,
}

impl Limits {
    #[must_use]
    pub fn new(timeout: Duration, max_bytes: usize) -> Self {
        Self {
            timeout: timeout.min(MAX_TIMEOUT),
            max_bytes,
        }
    }
}

fn user_agent() -> String {
    format!("Trinetra/{}", env!("CARGO_PKG_VERSION"))
}

/// A redirect target is acceptable when it is HTTPS, not a private/special IP literal or
/// `localhost`, and (when given) its path still ends with `keep_suffix`, e.g. `ip/1.1.1.1`.
#[must_use]
pub fn redirect_allowed(url: &reqwest::Url, keep_suffix: Option<&str>) -> bool {
    if url.scheme() != "https" {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let literal = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = literal.parse::<IpAddr>() {
        if !guard::is_public(ip) {
            return false;
        }
    } else if host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost") {
        return false;
    }
    keep_suffix.is_none_or(|s| url.path().trim_end_matches('/').ends_with(s.trim_end_matches('/')))
}

/// A client for one purpose. `keep_suffix` constrains redirects (see [`redirect_allowed`]).
///
/// # Errors
/// When the TLS backend can't be initialised.
pub fn client(limits: Limits, keep_suffix: Option<String>) -> Result<reqwest::Client, String> {
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() > MAX_REDIRECTS {
            attempt.error("too many redirects")
        } else if redirect_allowed(attempt.url(), keep_suffix.as_deref()) {
            attempt.follow()
        } else {
            attempt.error("redirect to an unexpected location refused")
        }
    });
    reqwest::Client::builder()
        .https_only(true)
        .redirect(policy)
        .timeout(limits.timeout)
        .connect_timeout(limits.timeout.min(Duration::from_secs(10)))
        .user_agent(user_agent())
        .build()
        .map_err(|e| e.to_string())
}

/// GET `url` and return the body, enforcing the size cap while streaming.
///
/// # Errors
/// Network failure, timeout, non-success status, or a body larger than the cap.
pub async fn get(client: &reqwest::Client, url: reqwest::Url, accept: &str, limits: Limits) -> Result<Vec<u8>, String> {
    let host = url.host_str().unwrap_or_default().to_string();
    let request = async {
        let resp = client
            .get(url)
            .header(reqwest::header::ACCEPT, accept)
            .send()
            .await
            .map_err(|e| describe(&e))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(match status.as_u16() {
                404 => "Not found (404): the service has no record for this resource".to_string(),
                429 => "Rate limited by the service (429); try again later".to_string(),
                code => format!("The service answered HTTP {code}"),
            });
        }
        read_body(resp, limits.max_bytes).await
    };
    with_deadline(limits.timeout, request)
        .await
        .map_err(|e| format!("{host}: {e}"))
}

fn describe(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        "timed out".into()
    } else if e.is_redirect() {
        format!("redirect refused ({e})")
    } else if e.is_connect() {
        "could not connect".into()
    } else {
        e.to_string()
    }
}

/// Reads a response body chunk by chunk and stops as soon as it exceeds `max_bytes`.
///
/// # Errors
/// When the body is larger than `max_bytes` or the connection fails.
pub async fn read_body(mut resp: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>, String> {
    if resp.content_length().is_some_and(|n| n > max_bytes as u64) {
        return Err(too_large(max_bytes));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| describe(&e))? {
        if body.len() + chunk.len() > max_bytes {
            return Err(too_large(max_bytes));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn too_large(max: usize) -> String {
    format!("response larger than {} KB refused", max / 1024)
}

/// Runs `fut` with a hard deadline.
///
/// # Errors
/// "timed out" when the deadline passes, else the future's own error.
pub async fn with_deadline<T>(
    timeout: Duration,
    fut: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::time::timeout(timeout, fut)
        .await
        .unwrap_or_else(|_| Err(format!("timed out after {} s", timeout.as_secs())))
}

/// A bounded in-memory cache with a time to live. When full, expired entries go first, then
/// the oldest.
pub struct TtlCache<K, V> {
    map: HashMap<K, (Instant, V)>,
    capacity: usize,
    ttl: Duration,
}

impl<K: Eq + Hash + Clone, V: Clone> TtlCache<K, V> {
    #[must_use]
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            map: HashMap::new(),
            capacity: capacity.max(1),
            ttl,
        }
    }

    pub fn get(&self, k: &K) -> Option<V> {
        self.map
            .get(k)
            .filter(|(at, _)| at.elapsed() < self.ttl)
            .map(|(_, v)| v.clone())
    }

    pub fn insert(&mut self, k: K, v: V) {
        self.insert_at(k, v, Instant::now());
    }

    fn insert_at(&mut self, k: K, v: V, at: Instant) {
        if !self.map.contains_key(&k) && self.map.len() >= self.capacity {
            let ttl = self.ttl;
            self.map.retain(|_, (t, _)| t.elapsed() < ttl);
            if self.map.len() >= self.capacity
                && let Some(oldest) = self.map.iter().min_by_key(|(_, (t, _))| *t).map(|(k, _)| k.clone())
            {
                self.map.remove(&oldest);
            }
        }
        self.map.insert(k, (at, v));
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn cache_is_bounded_and_expires() {
        let mut c = TtlCache::new(3, Duration::from_secs(60));
        let base = Instant::now();
        for i in 0..10u32 {
            c.insert_at(i, i * 2, base + Duration::from_millis(u64::from(i)));
        }
        assert_eq!(c.len(), 3);
        assert_eq!(c.get(&9), Some(18));
        assert_eq!(c.get(&0), None, "oldest entries are evicted");
        let mut short = TtlCache::new(2, Duration::ZERO);
        short.insert("a", 1);
        assert_eq!(short.get(&"a"), None, "expired");
    }

    #[test]
    fn redirects_must_stay_https_public_and_on_purpose() {
        let u = |s: &str| reqwest::Url::parse(s).unwrap();
        assert!(redirect_allowed(&u("https://rdap.db.ripe.net/ip/1.1.1.1"), Some("ip/1.1.1.1")));
        assert!(!redirect_allowed(&u("http://rdap.db.ripe.net/ip/1.1.1.1"), Some("ip/1.1.1.1")));
        assert!(!redirect_allowed(&u("https://rdap.db.ripe.net/other"), Some("ip/1.1.1.1")));
        assert!(!redirect_allowed(&u("https://127.0.0.1/ip/1.1.1.1"), None));
        assert!(!redirect_allowed(&u("https://[fd00::1]/x"), None));
        assert!(!redirect_allowed(&u("https://localhost/x"), None));
        assert!(redirect_allowed(&u("https://example.net/x"), None));
    }

    /// A one-shot local HTTP server (loopback only; no external network).
    fn serve_once(response: Vec<u8>) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&response);
            }
        });
        port
    }

    #[test]
    fn body_size_cap_and_deadline() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        // chunked body without content-length: the cap applies while streaming
        let big = "x".repeat(5000);
        let resp = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{big}\r\n0\r\n\r\n", big.len());
        let port = serve_once(resp.into_bytes());
        let plain = reqwest::Client::builder().no_proxy().build().unwrap();
        let r = rt.block_on(async {
            let resp = plain.get(format!("http://127.0.0.1:{port}/")).send().await.unwrap();
            read_body(resp, 1000).await
        });
        assert!(r.unwrap_err().contains("larger than"));
        let port = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec());
        let r = rt.block_on(async {
            let resp = plain.get(format!("http://127.0.0.1:{port}/")).send().await.unwrap();
            read_body(resp, 1000).await
        });
        assert_eq!(r.unwrap(), b"ok");
        // a request that never completes is cut off at the deadline
        let r: Result<(), String> =
            rt.block_on(with_deadline(Duration::from_millis(50), std::future::pending()));
        assert!(r.unwrap_err().contains("timed out"));
        assert_eq!(Limits::new(Duration::from_secs(99), 1).timeout, MAX_TIMEOUT);
    }

    #[test]
    fn plain_http_is_refused() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let limits = Limits::new(Duration::from_secs(2), 1000);
        let c = client(limits, None).unwrap();
        let r = rt.block_on(get(&c, reqwest::Url::parse("http://127.0.0.1:9/").unwrap(), "*/*", limits));
        assert!(r.is_err());
    }
}
