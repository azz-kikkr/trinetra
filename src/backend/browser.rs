//! Website activity reported by the browser companion extension through its native messaging
//! host, received over a local socket (a named pipe on Windows). Only host names, server addresses
//! and request counts arrive here; no URLs, titles or content. Host/address observations are kept
//! briefly as evidence for identifying the browser's connections.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use interprocess::local_socket::traits::ListenerExt as _;
use interprocess::local_socket::ListenerOptions;
#[cfg(windows)]
use interprocess::local_socket::{GenericNamespaced, ToNsName};
use serde::{Deserialize, Serialize};

use super::services;

/// Must match the native host's `SOCKET_NAME` (Windows named pipe).
pub const SOCKET_NAME: &str = "trinetra.browser";

/// Linux and macOS: a socket file in a folder only this user can open (never an abstract or
/// shared-/tmp socket, which other local users could take over or connect to). Must match the
/// native host's `socket_path`.
#[cfg(unix)]
#[must_use]
pub fn socket_path() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
    #[cfg(target_os = "macos")]
    let dir = home.map(|h| h.join("Library/Application Support/Trinetra"));
    #[cfg(not(target_os = "macos"))]
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .map(|d| std::path::PathBuf::from(d).join("trinetra"))
        .or_else(|| home.map(|h| h.join(".local/share/trinetra")));
    dir.map(|d| d.join("browser.sock"))
}
/// Native messaging host name used by the companion extensions.
const HOST_NAME: &str = "trinetra";
pub const FIREFOX_EXTENSION_ID: &str = "companion@trinetra.app";
/// Fixed by the public key in `browser/chromium/manifest.json`.
pub const CHROMIUM_EXTENSION_ID: &str = "hpihkdnccobogdkjdecplgbceiolknjm";

/// The browser a process belongs to, for matching companion reports to that browser's connections.
#[must_use]
pub fn browser_of_process(stem: &str) -> Option<&'static str> {
    // Windows and Linux executable names, then macOS bundle executables (network work runs in
    // the "… Helper" processes of Chromium browsers)
    match stem.to_ascii_lowercase().as_str() {
        "firefox" | "firefox-bin" | "firefox-esr" => Some("firefox"),
        "chrome" | "google chrome" | "google chrome helper" => Some("chrome"),
        "chromium" | "chromium-browser" | "chromium helper" => Some("chromium"),
        "msedge" | "microsoft edge" | "microsoft edge helper" => Some("edge"),
        "brave" | "brave browser" | "brave browser helper" => Some("brave"),
        _ => None,
    }
}

fn browser_kind(name: Option<&str>) -> Option<&'static str> {
    match name.unwrap_or("firefox") {
        "firefox" => Some("firefox"),
        "chrome" => Some("chrome"),
        "edge" => Some("edge"),
        "brave" => Some("brave"),
        "chromium" => Some("chromium"),
        _ => None,
    }
}

/// Which browser sent a message (absent in companion versions before 0.3: Firefox).
#[derive(Deserialize)]
struct Envelope {
    browser: Option<String>,
}
const MAX_LINE: u64 = 1 << 20;
const MAX_SITES: usize = 300;
const MAX_HOSTS_PER_SITE: usize = 200;
const MAX_ADDRESSES_PER_HOST: usize = 4;
/// Websites without activity for this long are forgotten.
const RETAIN: Duration = Duration::from_hours(1);
/// The companion counts as connected if it reported this recently (it resends context every 30 s).
const CONNECTED_WITHIN: Duration = Duration::from_secs(75);
/// Host/address observations older than this are no longer used as evidence.
const OBSERVATION_RETAIN: Duration = Duration::from_mins(30);
const MAX_OBSERVED_ADDRESSES: usize = 20_000;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Message {
    Tabs { tabs: Vec<Tab> },
    Activity { requests: Vec<Request> },
    /// Current tabs and recently contacted hosts, resent periodically and after reconnecting
    Context { tabs: Vec<Tab>, hosts: Vec<RecentHost> },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecentHost {
    host: String,
    ip: IpAddr,
    /// Seconds since the browser last loaded something from this host and address
    age_secs: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tab {
    tab_id: i64,
    site: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Request {
    tab_id: i64,
    site: String,
    host: String,
    ip: Option<IpAddr>,
    requests: u64,
    cached: u64,
}

#[derive(Default)]
struct Counters {
    requests: u64,
    cached: u64,
}

impl Counters {
    fn add(&mut self, r: &Request) {
        self.requests += r.requests;
        self.cached += r.cached;
    }
}

#[derive(Default)]
struct HostStat {
    counters: Counters,
    addresses: Vec<IpAddr>,
}

struct Site {
    counters: Counters,
    hosts: HashMap<String, HostStat>,
    last_seen: Instant,
}

#[derive(Default)]
pub struct BrowserActivity {
    last_message: Option<Instant>,
    /// tab id -> host name of the page shown
    tabs: HashMap<i64, String>,
    /// registrable domain of the page (e.g. youtube.com) -> what its tabs loaded
    sites: HashMap<String, Site>,
    /// server address -> hosts a browser loaded from it, which browser, and when
    seen: HashMap<IpAddr, Vec<(String, &'static str, Instant)>>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct HostSummary {
    pub host: String,
    pub service: Option<&'static str>,
    pub requests: u64,
    pub addresses: Vec<IpAddr>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct WebsiteSummary {
    /// Registrable domain of the page, e.g. `youtube.com`
    pub site: String,
    pub service: Option<&'static str>,
    pub open_tabs: usize,
    pub requests: u64,
    /// Requests answered from the browser cache (no network transfer)
    pub cached: u64,
    /// Hosts under the same registrable domain as the page
    /// Bytes of recent Firefox connections to addresses only this website's tabs used (from capture)
    pub measured_bytes: u64,
    /// Bytes of recent Firefox connections to addresses this and other websites used
    pub shared_bytes: u64,
    pub first_party: Vec<HostSummary>,
    /// Other hosts the page's tabs contacted
    pub third_party: Vec<HostSummary>,
    pub seconds_since_activity: u64,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BrowserSnapshot {
    pub connected: bool,
    pub websites: Vec<WebsiteSummary>,
}

/// Registrable domain ("eTLD+1") of a host, or the host itself (IP literals, unknown suffixes).
#[must_use]
pub fn registrable(host: &str) -> &str {
    psl::domain_str(host).unwrap_or(host)
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

impl BrowserActivity {
    fn observe(&mut self, host: &str, ip: IpAddr, browser: &'static str, at: Instant) {
        if !self.seen.contains_key(&ip) && self.seen.len() >= MAX_OBSERVED_ADDRESSES {
            return;
        }
        let hosts = self.seen.entry(ip).or_default();
        if let Some(i) = hosts.iter().position(|(h, b, _)| h == host && *b == browser) {
            hosts[i].2 = hosts[i].2.max(at);
        } else if hosts.len() < 32 {
            hosts.push((host.to_string(), browser, at));
        }
    }

    /// Hosts `browser` loaded from `ip` between `from` and `to`, most recent first.
    #[must_use]
    pub fn hosts_for(&self, ip: IpAddr, from: Instant, to: Instant, browser: &str) -> Vec<String> {
        let mut v: Vec<&(String, &'static str, Instant)> = self
            .seen
            .get(&ip)
            .into_iter()
            .flatten()
            .filter(|(_, b, at)| *b == browser && *at >= from && *at <= to)
            .collect();
        v.sort_by_key(|(_, _, at)| std::cmp::Reverse(*at));
        v.into_iter().map(|(h, _, _)| h.clone()).collect()
    }

    fn set_tabs(&mut self, tabs: Vec<Tab>) {
        self.tabs = tabs
            .into_iter()
            .filter(|t| valid_host(&t.site))
            .map(|t| (t.tab_id, t.site))
            .collect();
    }

    fn apply(&mut self, message: Message, browser: &'static str, now: Instant) {
        self.last_message = Some(now);
        match message {
            Message::Tabs { tabs } => self.set_tabs(tabs),
            Message::Context { tabs, hosts } => {
                self.set_tabs(tabs);
                for h in hosts {
                    if valid_host(&h.host) {
                        let at = now.checked_sub(Duration::from_secs(h.age_secs)).unwrap_or(now);
                        self.observe(&h.host, h.ip, browser, at);
                    }
                }
            }
            Message::Activity { requests } => {
                for r in requests {
                    if !valid_host(&r.site) || !valid_host(&r.host) {
                        continue;
                    }
                    if let Some(ip) = r.ip {
                        self.observe(&r.host, ip, browser, now);
                    }
                    self.tabs.entry(r.tab_id).or_insert_with(|| r.site.clone());
                    let key = registrable(&r.site).to_string();
                    if !self.sites.contains_key(&key) && self.sites.len() >= MAX_SITES {
                        self.evict_oldest();
                    }
                    let site = self.sites.entry(key).or_insert_with(|| Site {
                        counters: Counters::default(),
                        hosts: HashMap::new(),
                        last_seen: now,
                    });
                    site.last_seen = now;
                    site.counters.add(&r);
                    if !site.hosts.contains_key(&r.host) && site.hosts.len() >= MAX_HOSTS_PER_SITE {
                        continue;
                    }
                    let host = site.hosts.entry(r.host.clone()).or_default();
                    host.counters.add(&r);
                    if let Some(ip) = r.ip
                        && !host.addresses.contains(&ip)
                        && host.addresses.len() < MAX_ADDRESSES_PER_HOST
                    {
                        host.addresses.push(ip);
                    }
                }
            }
        }
        self.sites.retain(|_, s| now.duration_since(s.last_seen) < RETAIN);
        self.seen.retain(|_, hosts| {
            hosts.retain(|(_, _, at)| now.duration_since(*at) < OBSERVATION_RETAIN);
            !hosts.is_empty()
        });
    }

    fn evict_oldest(&mut self) {
        if let Some(oldest) = self
            .sites
            .iter()
            .min_by_key(|(_, s)| s.last_seen)
            .map(|(k, _)| k.clone())
        {
            self.sites.remove(&oldest);
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> BrowserSnapshot {
        let now = Instant::now();
        let mut websites: Vec<WebsiteSummary> = self
            .sites
            .iter()
            .map(|(site, s)| {
                let summary = |host: &String, h: &HostStat| HostSummary {
                    host: host.clone(),
                    service: services::service_for_host(host),
                    requests: h.counters.requests,
                    addresses: h.addresses.clone(),
                };
                let (mut first, mut third): (Vec<_>, Vec<_>) = s
                    .hosts
                    .iter()
                    .partition(|(host, _)| registrable(host) == site.as_str());
                let by_requests = |v: &mut Vec<(&String, &HostStat)>| {
                    v.sort_by_key(|(h, s)| (std::cmp::Reverse(s.counters.requests), (*h).clone()));
                };
                by_requests(&mut first);
                by_requests(&mut third);
                WebsiteSummary {
                    site: site.clone(),
                    service: services::service_for_host(site),
                    open_tabs: self.tabs.values().filter(|t| registrable(t) == site.as_str()).count(),
                    requests: s.counters.requests,
                    cached: s.counters.cached,
                    measured_bytes: 0,
                    shared_bytes: 0,
                    first_party: first.into_iter().map(|(h, s)| summary(h, s)).collect(),
                    third_party: third.into_iter().map(|(h, s)| summary(h, s)).collect(),
                    seconds_since_activity: now.duration_since(s.last_seen).as_secs(),
                }
            })
            .collect();
        websites.sort_by_key(|w| (std::cmp::Reverse(w.requests), w.site.clone()));
        BrowserSnapshot {
            connected: self.last_message.is_some_and(|t| now.duration_since(t) < CONNECTED_WITHIN),
            websites,
        }
    }
}

/// Registers the native messaging host for Firefox, Chrome, Edge and Brave, for the current user
/// only. Manifests are written to `dir`; `host` is the host executable. Done when the user asks.
///
/// # Errors
/// When a manifest can't be written or registered.
pub fn register_hosts(dir: &Path, host: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let manifest = |extra: (&str, serde_json::Value)| {
        let mut m = serde_json::json!({
            "name": HOST_NAME,
            "description": "Trinetra browser companion host",
            "path": host,
            "type": "stdio",
        });
        m[extra.0] = extra.1;
        m.to_string()
    };
    let firefox = dir.join("firefox.json");
    let chromium = dir.join("chromium.json");
    std::fs::write(&firefox, manifest(("allowed_extensions", serde_json::json!([FIREFOX_EXTENSION_ID]))))
        .map_err(|e| e.to_string())?;
    std::fs::write(
        &chromium,
        manifest(("allowed_origins", serde_json::json!([format!("chrome-extension://{CHROMIUM_EXTENSION_ID}/")]))),
    )
    .map_err(|e| e.to_string())?;
    for location in host_locations() {
        let manifest = if location.to_lowercase().contains("mozilla") { &firefox } else { &chromium };
        register(&location, manifest).map_err(|e| format!("{location}: {e}"))?;
    }
    Ok(())
}

/// Removes what [`register_hosts`] added.
pub fn unregister_hosts(dir: &Path) {
    for location in host_locations() {
        unregister(&location);
    }
    let _ = std::fs::remove_file(dir.join("firefox.json"));
    let _ = std::fs::remove_file(dir.join("chromium.json"));
}

#[cfg(windows)]
fn host_locations() -> Vec<String> {
    [
        "Software\\Mozilla\\NativeMessagingHosts",
        "Software\\Google\\Chrome\\NativeMessagingHosts",
        "Software\\Microsoft\\Edge\\NativeMessagingHosts",
        "Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts",
    ]
    .into_iter()
    .map(|k| format!("HKCU\\{k}\\{HOST_NAME}"))
    .collect()
}

#[cfg(windows)]
fn reg(args: &[&str]) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("reg").args(args).creation_flags(CREATE_NO_WINDOW).output()
}

#[cfg(windows)]
fn register(key: &str, manifest: &Path) -> Result<(), String> {
    let path = manifest.to_string_lossy();
    let out = reg(&["add", key, "/ve", "/t", "REG_SZ", "/d", &path, "/f"]).map_err(|e| e.to_string())?;
    out.status
        .success()
        .then_some(())
        .ok_or_else(|| String::from_utf8_lossy(&out.stderr).trim().to_string())
}

#[cfg(windows)]
fn unregister(key: &str) {
    let _ = reg(&["delete", key, "/f"]);
}

/// Native messaging manifests are files in per-browser, per-user folders on Linux and macOS.
#[cfg(not(windows))]
fn host_locations() -> Vec<String> {
    let home = std::env::var("HOME").unwrap_or_default();
    #[cfg(target_os = "macos")]
    let folders = [
        "Library/Application Support/Mozilla/NativeMessagingHosts",
        "Library/Application Support/Google/Chrome/NativeMessagingHosts",
        "Library/Application Support/Microsoft Edge/NativeMessagingHosts",
        "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts",
        "Library/Application Support/Chromium/NativeMessagingHosts",
    ];
    // Firefox from Ubuntu's snap reads the same folder through the WebExtensions portal
    #[cfg(not(target_os = "macos"))]
    let folders = [
        ".mozilla/native-messaging-hosts",
        ".config/google-chrome/NativeMessagingHosts",
        ".config/microsoft-edge/NativeMessagingHosts",
        ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
        ".config/chromium/NativeMessagingHosts",
    ];
    folders
    .into_iter()
    .map(|d| format!("{home}/{d}/{HOST_NAME}.json"))
    .collect()
}

#[cfg(not(windows))]
fn register(target: &str, manifest: &Path) -> Result<(), String> {
    let target = Path::new(target);
    if let Some(dir) = target.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    std::fs::copy(manifest, target).map(|_| ()).map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn unregister(target: &str) {
    let _ = std::fs::remove_file(target);
}

/// Listens for the native messaging host. Returns `Err` when the local socket can't be created.
///
/// # Errors
/// When the socket name is invalid or already in use by another process.
pub fn listen(activity: Arc<Mutex<BrowserActivity>>, paused: Arc<AtomicBool>) -> std::io::Result<()> {
    #[cfg(windows)]
    let listener = ListenerOptions::new().name(SOCKET_NAME.to_ns_name::<GenericNamespaced>()?).create_sync()?;
    #[cfg(unix)]
    let listener = {
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        use std::os::unix::fs::PermissionsExt;
        let path = socket_path().ok_or_else(|| std::io::Error::other("no home folder"))?;
        let dir = path.parent().ok_or_else(|| std::io::Error::other("no socket folder"))?;
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        // a socket file left by a previous run in our private folder
        let _ = std::fs::remove_file(&path);
        ListenerOptions::new().name(path.as_path().to_fs_name::<GenericFilePath>()?).create_sync()?
    };
    thread::Builder::new()
        .name("browser_companion".to_string())
        .spawn(move || {
            for stream in listener.incoming().flatten() {
                let activity = activity.clone();
                let paused = Arc::clone(&paused);
                let _ = thread::Builder::new()
                    .name("browser_companion_conn".to_string())
                    .spawn(move || read_messages(stream, &activity, &paused));
            }
        })?;
    Ok(())
}

fn read_messages(stream: impl Read, activity: &Mutex<BrowserActivity>, paused: &AtomicBool) {
    let mut reader = BufReader::new(stream);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.by_ref().take(MAX_LINE).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) if line.last() != Some(&b'\n') => return, // over-long message
            Ok(_) => {}
        }
        if paused.load(Ordering::Relaxed) {
            continue; // nothing is recorded while monitoring is paused
        }
        let browser = serde_json::from_slice::<Envelope>(&line)
            .ok()
            .and_then(|e| browser_kind(e.browser.as_deref()));
        if let (Ok(message), Some(browser)) = (serde_json::from_slice::<Message>(&line), browser) {
            activity
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .apply(message, browser, Instant::now());
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn browser_processes_are_recognised_on_every_platform_and_kept_apart() {
        for (stem, kind) in [
            ("firefox", "firefox"),
            ("firefox-bin", "firefox"),
            ("chrome", "chrome"),
            ("Google Chrome Helper", "chrome"),
            ("chromium-browser", "chromium"),
            ("msedge", "edge"),
            ("Microsoft Edge Helper", "edge"),
            ("brave", "brave"),
            ("Brave Browser Helper", "brave"),
        ] {
            assert_eq!(browser_of_process(stem), Some(kind), "{stem}");
        }
        assert_eq!(browser_of_process("Safari"), None);
        assert_eq!(browser_of_process("python3"), None);
    }

    fn apply(a: &mut BrowserActivity, json: &str) {
        a.apply(serde_json::from_str(json).unwrap(), "firefox", Instant::now());
    }

    #[test]
    fn groups_hosts_by_page_and_party() {
        let mut a = BrowserActivity::default();
        apply(&mut a, r#"{"v":1,"kind":"tabs","tabs":[{"tabId":3,"site":"www.youtube.com"}]}"#);
        apply(
            &mut a,
            r#"{"v":1,"kind":"activity","requests":[
              {"tabId":3,"site":"www.youtube.com","host":"www.youtube.com","ip":"142.250.69.206","requests":4,"cached":1,"bytesIn":5000,"bytesOut":900},
              {"tabId":3,"site":"www.youtube.com","host":"rr1---sn-x.googlevideo.com","ip":"209.121.170.23","requests":10,"cached":0,"bytesIn":900000,"bytesOut":3000},
              {"tabId":3,"site":"www.youtube.com","host":"m.youtube.com","ip":null,"requests":1,"cached":0,"bytesIn":10,"bytesOut":1},
              {"tabId":3,"site":"www.youtube.com","host":"BAD HOST","ip":null,"requests":1,"cached":0,"bytesIn":1,"bytesOut":1}
            ]}"#,
        );
        let s = a.snapshot();
        assert!(s.connected);
        let w = &s.websites[0];
        assert_eq!((w.site.as_str(), w.service, w.open_tabs), ("youtube.com", Some("YouTube"), 1));
        assert_eq!((w.requests, w.cached), (15, 1));
        assert_eq!(w.first_party.iter().map(|h| h.host.as_str()).collect::<Vec<_>>(), ["www.youtube.com", "m.youtube.com"]);
        // a different registrable domain is third party even when it serves the same service
        assert_eq!(w.third_party[0].host, "rr1---sn-x.googlevideo.com");
        assert_eq!(w.third_party[0].service, Some("YouTube"));
        // observations are kept as evidence for the browser's connections
        let ip: IpAddr = "209.121.170.23".parse().unwrap();
        let now = Instant::now();
        let earlier = now.checked_sub(Duration::from_secs(60)).unwrap();
        assert_eq!(a.hosts_for(ip, earlier, now, "firefox"), ["rr1---sn-x.googlevideo.com"]);
        assert_eq!(a.hosts_for(ip, now + Duration::from_secs(1), now + Duration::from_secs(60), "firefox"), Vec::<String>::new());
        // another browser's connections never use Firefox's reports
        assert_eq!(a.hosts_for(ip, earlier, now, "chrome"), Vec::<String>::new());
    }

    #[test]
    fn context_restores_tabs_and_recent_hosts_after_a_restart() {
        let mut a = BrowserActivity::default();
        apply(
            &mut a,
            r#"{"v":1,"kind":"context","tabs":[{"tabId":7,"site":"www.reddit.com"}],
               "hosts":[{"host":"v.redd.it","ip":"151.101.1.140","ageSecs":120}]}"#,
        );
        assert_eq!(a.tabs.get(&7).map(String::as_str), Some("www.reddit.com"));
        let now = Instant::now();
        let hosts = a.hosts_for("151.101.1.140".parse().unwrap(), now.checked_sub(Duration::from_secs(300)).unwrap(), now, "firefox");
        assert_eq!(hosts, ["v.redd.it"]);
    }

    #[test]
    fn rejects_malformed_and_oversized_input() {
        let a = Mutex::new(BrowserActivity::default());
        let long = format!("{}\n", "x".repeat(usize::try_from(MAX_LINE).unwrap() + 10));
        read_messages(std::io::Cursor::new(format!("not json\n{long}")), &a, &AtomicBool::new(false));
        assert!(a.lock().unwrap().sites.is_empty());
        assert!(a.lock().unwrap().last_message.is_none());
    }
}

/// End-to-end check with the real native host binary (build it first, and close the app):
/// `cargo test --release -p sniffnet --lib browser_host_live -- --ignored`
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod live {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    /// The host keeps running while the app is absent and reaches the app once it starts
    /// (the order after a reboot, or after the app is restarted while the browser stays open).
    #[test]
    #[ignore = "needs target/release/trinetra-browser-host and a free socket name"]
    fn browser_host_live() {
        let host = concat!(env!("CARGO_MANIFEST_DIR"), "/target/release/trinetra-browser-host");
        let mut child = Command::new(host).stdin(Stdio::piped()).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut send = |message: &[u8]| {
            stdin.write_all(&u32::try_from(message.len()).unwrap().to_le_bytes()).unwrap();
            stdin.write_all(message).unwrap();
            stdin.flush().unwrap();
        };
        // the app isn't listening yet: dropped, and the host must stay up
        send(br#"{"v":1,"kind":"activity","requests":[{"tabId":1,"site":"example.org","host":"example.org","ip":"192.0.2.7","requests":1,"cached":0,"bytesIn":10,"bytesOut":10}]}"#);
        thread::sleep(Duration::from_millis(300));
        assert!(child.try_wait().unwrap().is_none(), "host exited while the app was absent");
        let activity = Arc::new(Mutex::new(BrowserActivity::default()));
        listen(activity.clone(), Arc::default()).unwrap();
        send(br#"{"v":1,"kind":"activity","requests":[{"tabId":1,"site":"www.reddit.com","host":"www.redditstatic.com","ip":"151.101.1.140","requests":2,"cached":0,"bytesIn":1200,"bytesOut":300}]}"#);
        drop(send);
        drop(stdin);
        child.wait().unwrap();
        thread::sleep(Duration::from_millis(300));
        let snapshot = activity.lock().unwrap().snapshot();
        assert_eq!(snapshot.websites.len(), 1, "only the message sent after the app started");
        assert_eq!(snapshot.websites[0].site, "reddit.com");
        assert_eq!(snapshot.websites[0].third_party[0].host, "www.redditstatic.com");
    }

    /// Real browser, real companion, real native messaging: registers the host for this user,
    /// runs the command in `TRINETRA_BROWSER_CMD` (a browser with a temporary profile and the
    /// companion loaded, opening https://example.com), and checks that the reports arrive,
    /// carry the expected browser (`TRINETRA_BROWSER_KIND`) and are never attributed to another
    /// browser. Registration is removed afterwards.
    #[test]
    #[ignore = "starts a real browser; set TRINETRA_BROWSER_CMD and TRINETRA_BROWSER_KIND"]
    #[allow(clippy::print_stdout)]
    fn browser_end_to_end_live() {
        let command = std::env::var("TRINETRA_BROWSER_CMD").unwrap();
        let kind = std::env::var("TRINETRA_BROWSER_KIND").unwrap();
        let activity = Arc::new(Mutex::new(BrowserActivity::default()));
        listen(activity.clone(), Arc::default()).unwrap();
        let exe = if cfg!(windows) { "trinetra-browser-host.exe" } else { "trinetra-browser-host" };
        let host = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release").join(exe);
        let dir = std::env::temp_dir().join("trinetra-browser-live");
        register_hosts(&dir, &host).unwrap();
        // Linux/macOS Chromium reads per-user hosts inside its user-data folder; a temporary
        // profile (TRINETRA_BROWSER_PROFILE) gets its own copy
        if let Some(profile) = std::env::var("TRINETRA_BROWSER_PROFILE").ok().filter(|p| !p.is_empty()) {
            let hosts = std::path::Path::new(&profile).join("NativeMessagingHosts");
            std::fs::create_dir_all(&hosts).unwrap();
            std::fs::copy(dir.join("chromium.json"), hosts.join(format!("{HOST_NAME}.json"))).unwrap();
        }
        #[cfg(windows)]
        let cft_key = format!(r"HKCU\Software\Google\Chrome for Testing\NativeMessagingHosts\{HOST_NAME}");
        #[cfg(windows)]
        register(&cft_key, &dir.join("chromium.json")).unwrap();
        #[cfg(windows)]
        let child = Command::new("cmd").args(["/C", &command]).stdout(Stdio::null()).spawn().unwrap();
        #[cfg(unix)]
        let child = {
            use std::os::unix::process::CommandExt;
            Command::new("sh").args(["-c", &command]).stdout(Stdio::null()).process_group(0).spawn().unwrap()
        };
        let started = Instant::now();
        let mut seen = None;
        while started.elapsed() < Duration::from_secs(90) {
            thread::sleep(Duration::from_secs(2));
            let a = activity.lock().unwrap();
            // the page's own request with its server address, not just the tab's site
            let observed: Vec<_> = a
                .seen
                .iter()
                .flat_map(|(ip, v)| v.iter().map(move |(h, b, _)| (*ip, h.clone(), *b)))
                .collect();
            if observed.iter().any(|(_, h, _)| h.ends_with("example.com")) {
                seen = Some(observed);
                break;
            }
        }
        // the whole tree: the launcher, the browser and its helpers
        let pid = child.id().to_string();
        #[cfg(windows)]
        let _ = Command::new("taskkill").args(["/T", "/F", "/PID", &pid]).output();
        #[cfg(unix)]
        let _ = Command::new("kill").args(["-TERM", &format!("-{pid}")]).output();
        unregister_hosts(&dir);
        #[cfg(windows)]
        unregister(&cft_key);
        let seen = seen.expect("the companion's report for example.com never arrived");
        println!("{kind}: {} host/address observations", seen.len());
        for (ip, host, browser) in &seen {
            println!("  {host} {ip} reported by {browser}");
            assert_eq!(*browser, kind.as_str(), "report attributed to the wrong browser");
        }
        let (ip, host, _) = seen.iter().find(|(_, h, _)| h.ends_with("example.com")).unwrap().clone();
        let window = (started, Instant::now() + Duration::from_secs(1));
        assert_eq!(activity.lock().unwrap().hosts_for(ip, window.0, window.1, &kind), vec![host]);
        for other in ["firefox", "chrome", "chromium", "edge", "brave"].into_iter().filter(|b| *b != kind) {
            assert!(activity.lock().unwrap().hosts_for(ip, window.0, window.1, other).is_empty(), "{other}");
        }
    }
}
