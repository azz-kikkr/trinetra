//! Lightweight, persistent bandwidth accounting from the operating system's interface byte
//! counters (vnStat-style). Independent of packet capture: it keeps counting while detailed
//! capture is paused, needs no capture permission, and its totals are never mixed with
//! capture-derived attribution (apps, services, networks), which is a separate history.
//!
//! The collector samples every interface every [`SAMPLE_SECS`] on its own thread, turns counter
//! changes into measured or recovered traffic ([`engine`]), and stores per-interface totals in
//! `accounting.sqlite` ([`store`]) at 5-minute, hour, day and month resolution.

pub mod engine;
pub mod report;
pub mod store;

use engine::{Clock, CounterState, Origin, Reading, Step};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;
use store::{Gap, Retention, SeriesInfo, Store};

/// Seconds between counter samples.
pub const SAMPLE_SECS: u64 = 15;
/// Seconds between writes to disk (and at quit).
pub const FLUSH_SECS: u64 = 60;
/// Seconds between retention passes.
const RETENTION_SECS: u64 = 3_600;

/// Metrics stored per interface.
pub const RX: &str = "rx";
pub const TX: &str = "tx";
pub const REC_RX: &str = "rec_rx";
pub const REC_TX: &str = "rec_tx";
/// Seconds of measured (sampled) time, for coverage
pub const MEASURED_S: &str = "measured_s";

struct Shared {
    store: Mutex<Option<Store>>,
    status: Mutex<Status>,
    /// Flush requests: (requested, completed) sequence numbers. A request is satisfied only by a
    /// flush that started after it, so a request can never be acknowledged without being saved.
    wake: (Mutex<(u64, u64)>, Condvar),
}

/// What the collector is doing, for the UI.
#[derive(Clone, Debug, Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub enabled: bool,
    pub running: bool,
    pub error: Option<String>,
    pub last_sample: Option<u64>,
    pub last_flush: Option<u64>,
    pub interfaces_seen: usize,
    /// Samples discarded as implausible since start
    pub rejected: u64,
    pub database_bytes: u64,
}

static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn i(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn encode(s: &CounterState) -> String {
    format!("{},{},{},{},{}", s.instance, s.rx, s.tx, s.at, s.boot)
}

fn decode(v: &str) -> Option<CounterState> {
    let p: Vec<u64> = v.split(',').map(str::parse).collect::<Result<_, _>>().ok()?;
    let [instance, rx, tx, at, boot] = p.as_slice() else { return None };
    Some(CounterState { instance: *instance, rx: *rx, tx: *tx, at: *at, boot: *boot })
}

/// Starts the collector once (later calls do nothing). Without a data folder nothing is stored.
pub fn start(data_dir: Option<PathBuf>) {
    let Some(dir) = data_dir else { return };
    let shared = SHARED.get_or_init(|| {
        Arc::new(Shared { store: Mutex::new(None), status: Mutex::default(), wake: (Mutex::new((0, 0)), Condvar::new()) })
    });
    let shared = Arc::clone(shared);
    let _ = std::thread::Builder::new().name("accounting".into()).spawn(move || run(&shared, &dir.join("accounting.sqlite")));
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Writes pending totals now (call before the app exits). Waits at most two seconds.
pub fn shutdown() {
    let Some(shared) = SHARED.get() else { return };
    let wanted = request_flush(shared);
    let (m, cv) = &shared.wake;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut g = lock(m);
    while g.1 < wanted {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return;
        }
        g = cv.wait_timeout(g, left).unwrap_or_else(std::sync::PoisonError::into_inner).0;
    }
}

/// Asks the collector to sample and flush now; returns the request's sequence number.
fn request_flush(shared: &Shared) -> u64 {
    let (m, cv) = &shared.wake;
    let mut g = lock(m);
    g.0 += 1;
    cv.notify_all();
    g.0
}

/// Runs `f` with the store, if it is open.
pub fn with_store<R>(f: impl FnOnce(&mut Store) -> R) -> Option<R> {
    let shared = SHARED.get()?;
    let mut s = lock(&shared.store);
    s.as_mut().map(f)
}

#[must_use]
pub fn status() -> Status {
    let mut st = SHARED.get().map_or_else(Status::default, |s| lock(&s.status).clone());
    st.database_bytes = with_store(|s| s.size_bytes()).unwrap_or(0);
    st
}

/// Turns recording on or off. Turning it off forgets the counter baselines, so traffic while it
/// was off is never counted later.
///
/// # Errors
/// When the store isn't open or SQLite fails.
pub fn set_enabled(enabled: bool) -> Result<(), String> {
    with_store(|s| s.set_setting("enabled", if enabled { "1" } else { "0" })).ok_or("Accounting is not running")??;
    if let Some(shared) = SHARED.get() {
        lock(&shared.status).enabled = enabled;
        request_flush(shared);
    }
    Ok(())
}

/// # Errors
/// When the store isn't open or SQLite fails.
pub fn set_retention(r: Retention) -> Result<Retention, String> {
    with_store(|s| s.set_retention(r)).ok_or("Accounting is not running")?
}

fn run(shared: &Shared, path: &std::path::Path) {
    let tz = jiff::tz::TimeZone::system();
    match Store::open(path, tz) {
        Ok(s) => *lock(&shared.store) = Some(s),
        Err(e) => {
            let mut st = lock(&shared.status);
            st.error = Some(format!("Bandwidth history can't be saved: {e}"));
            return;
        }
    }
    let enabled = |shared: &Shared| with_store_in(shared, |s| s.setting("enabled").is_none_or(|v| v != "0")).unwrap_or(false);
    let mut states: HashMap<String, CounterState> = with_store_in(shared, |s| {
        s.states().into_iter().filter_map(|(k, v)| decode(&v).map(|d| (k, d))).collect()
    })
    .unwrap_or_default();
    let mut clock = Clock::default();
    // monotonic time of the last sample per interface (this process only)
    let mut sampled_at: HashMap<String, u64> = HashMap::new();
    let mut last_flush = 0u64;
    let mut last_retention = 0u64;
    let mut was_enabled = enabled(shared);
    {
        let mut st = lock(&shared.status);
        st.running = true;
        st.enabled = was_enabled;
    }
    loop {
        // requests up to here are satisfied by this iteration's flush
        let request = lock(&shared.wake.0).0;
        let on = enabled(shared);
        if was_enabled && !on {
            // forget baselines: nothing from the disabled period may be counted later
            states.clear();
            sampled_at.clear();
            let _ = with_store_in(shared, |s| s.set_setting("baselines_cleared", &unix_now().to_string()));
            let _ = with_store_in(shared, store_clear_states);
        }
        was_enabled = on;
        if on {
            sample_once(shared, &mut states, &mut sampled_at, &mut clock);
        }
        let now = unix_now();
        let requested = request > lock(&shared.wake.0).1;
        if on && (requested || now.saturating_sub(last_flush) >= FLUSH_SECS) {
            let encoded: Vec<(String, String)> = states.iter().map(|(k, v)| (k.clone(), encode(v))).collect();
            match with_store_in(shared, |s| s.flush(&encoded)) {
                Some(Ok(())) => {
                    last_flush = now;
                    lock(&shared.status).last_flush = Some(now);
                }
                Some(Err(e)) => lock(&shared.status).error = Some(format!("Saving bandwidth history failed: {e}")),
                None => {}
            }
        }
        if now.saturating_sub(last_retention) >= RETENTION_SECS {
            let _ = with_store_in(shared, |s| s.apply_retention(i(now)));
            last_retention = now;
        }
        // acknowledge the requests this iteration served (flushed, or nothing to flush when off),
        // then wait for the next sample or a newer request
        let (m, cv) = &shared.wake;
        let mut g = lock(m);
        g.1 = g.1.max(request);
        cv.notify_all();
        if g.0 == request {
            let _ = cv.wait_timeout(g, Duration::from_secs(SAMPLE_SECS)).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

fn store_clear_states(s: &mut Store) {
    let _ = s.clear_states();
}

fn with_store_in<R>(shared: &Shared, f: impl FnOnce(&mut Store) -> R) -> Option<R> {
    let mut s = lock(&shared.store);
    s.as_mut().map(f)
}

fn sample_once(shared: &Shared, states: &mut HashMap<String, CounterState>, sampled_at: &mut HashMap<String, u64>, clock: &mut Clock) {
    let readings = match trinetra_ifstats::sample() {
        Ok(r) => r,
        Err(e) => {
            lock(&shared.status).error = Some(format!("Interface counters unavailable: {e}"));
            return;
        }
    };
    let now = unix_now();
    let boot = trinetra_ifstats::boot_time().unwrap_or(0);
    let mono = clock.now();
    let mut rejected = 0;
    let mut store = lock(&shared.store);
    let Some(store) = store.as_mut() else { return };
    for r in readings.iter().filter(|r| r.kind != trinetra_ifstats::Kind::Loopback) {
        let reading = Reading { instance: r.instance, rx: r.rx_bytes, tx: r.tx_bytes, at: now, boot };
        let mono_elapsed = sampled_at.get(&r.id).map(|t| mono.saturating_sub(*t));
        match engine::step(states.get(&r.id), &reading, SAMPLE_SECS, mono_elapsed) {
            Step::Delta(d) => {
                let (from, to) = (i(d.from), i(d.to));
                match d.origin {
                    Origin::Measured => {
                        store.add(&r.id, RX, from, to, d.rx);
                        store.add(&r.id, TX, from, to, d.tx);
                        // coverage only for interfaces that carry traffic: idle adapters (WAN
                        // miniports, Teredo...) would otherwise add rows every 5 minutes for nothing
                        if r.rx_bytes > 0 || r.tx_bytes > 0 {
                            store.add(&r.id, MEASURED_S, from, to, d.to - d.from);
                        }
                    }
                    Origin::Recovered => {
                        store.add(&r.id, REC_RX, from, to, d.rx);
                        store.add(&r.id, REC_TX, from, to, d.tx);
                        store.note_gap(Gap { series: r.id.clone(), start: from, end: to, cause: d.cause.as_str().into(), a: d.rx, b: d.tx });
                    }
                }
            }
            Step::Rejected(why) => {
                rejected += 1;
                crate::backend::diag::event(&format!("accounting: {} ({}): {why}", r.name, r.id));
            }
            Step::Baseline => {}
        }
        // list interfaces that carry (or carried) traffic; idle virtual adapters stay out
        if r.rx_bytes > 0 || r.tx_bytes > 0 {
            store.note_series(SeriesInfo {
                id: r.id.clone(),
                label: r.name.clone(),
                kind: r.kind.as_str().into(),
                detail: r.description.clone(),
                first_seen: i(now),
                last_seen: i(now),
            });
        }
        states.insert(r.id.clone(), CounterState { instance: r.instance, rx: r.rx_bytes, tx: r.tx_bytes, at: now, boot });
        sampled_at.insert(r.id.clone(), mono);
    }
    let mut st = lock(&shared.status);
    st.last_sample = Some(now);
    st.interfaces_seen = readings.len();
    st.rejected += rejected;
    st.error = None;
}

/// Asks where to save, then writes `request`'s report as CSV. `Ok(None)` when cancelled.
///
/// # Errors
/// When the report or the file can't be written.
pub fn export_csv(request: &report::Request) -> Result<Option<PathBuf>, String> {
    let now = i64::try_from(unix_now()).unwrap_or(i64::MAX);
    let r = with_store(|s| report::build(s, request, now)).ok_or("Bandwidth history isn't available")??;
    let Some(path) = rfd::FileDialog::new()
        .set_title("Export bandwidth history")
        .set_file_name("trinetra-bandwidth.csv")
        .add_filter("CSV", &["csv"])
        .save_file()
    else {
        return Ok(None);
    };
    std::fs::write(&path, report::csv(&r)).map_err(|e| format!("Couldn't write {}: {e}", path.display()))?;
    Ok(Some(path))
}

#[cfg(test)]
mod live {
    //! End to end on this machine: collector thread → engine → store → flush on shutdown →
    //! report, compared with the interface counters read independently before and after.
    //! Run: `cargo test -p sniffnet --lib accounting::live -- --ignored --nocapture`
    use super::*;

    fn physical_totals() -> (u64, u64) {
        trinetra_ifstats::sample()
            .unwrap_or_default()
            .iter()
            .filter(|i| i.kind == trinetra_ifstats::Kind::Physical)
            .fold((0, 0), |(a, b), i| (a + i.rx_bytes, b + i.tx_bytes))
    }

    #[test]
    #[ignore = "samples this machine's interfaces for about 40 s and downloads ~20 MB with curl"]
    fn accounting_live() {
        let dir = std::env::temp_dir().join(format!("trinetra-acct-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let t0 = i64::try_from(unix_now()).unwrap_or(0);
        let (rx0, tx0) = physical_totals();
        start(Some(dir.clone()));
        // first sample = baseline (taken right after the reading above)
        let started = std::time::Instant::now();
        while status().last_sample.is_none() && started.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(status().last_sample.is_some(), "collector sampled");
        let ok = std::process::Command::new("curl")
            .args(["-s", "-o", if cfg!(windows) { "NUL" } else { "/dev/null" }, "-m", "60", "https://speed.cloudflare.com/__down?bytes=20000000"])
            .status()
            .is_ok_and(|s| s.success());
        println!("download ok: {ok}");
        // two more sampling intervals, then the quit path (flush)
        std::thread::sleep(Duration::from_secs(2 * SAMPLE_SECS + 2));
        shutdown();
        let (rx1, tx1) = physical_totals();
        let report = with_store(|s| {
            report::build(s, &report::Request { from: t0 - 600, to: t0 + 3_600, granularity: report::Granularity::FiveMin, interface: None }, t0 + 3_600)
        })
        .expect("store open")
        .expect("report");
        let got_rx = report.total.rx + report.total.rec_rx;
        let got_tx = report.total.tx + report.total.rec_tx;
        // traffic after the last sample isn't in the report yet; before the baseline it never is
        let (outer_rx, outer_tx) = (rx1 - rx0, tx1 - tx0);
        println!("interfaces counted: {:?}", report.included);
        println!("report  rx={got_rx} tx={got_tx} (recovered rx={} tx={})", report.total.rec_rx, report.total.rec_tx);
        println!("counter rx={outer_rx} tx={outer_tx} (independent readings around the run)");
        println!("status: {:?}", status());
        assert!(!report.included.is_empty(), "a physical interface was found");
        assert!(got_rx <= outer_rx && got_tx <= outer_tx, "never more than the counters moved");
        if ok {
            assert!(got_rx >= 20_000_000, "the 20 MB download is counted");
            // what the report misses is only traffic between the last sample and the final reading
            assert!(outer_rx - got_rx < outer_rx / 10 + 1_000_000, "within the sampling boundary: missed {} B", outer_rx - got_rx);
        }
        assert!(status().last_flush.is_some(), "flushed");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
