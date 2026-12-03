//! Responsiveness diagnostics: a small, bounded log of anomalies only (no traffic data).
//!
//! - Monitor-state lock: waits and holds longer than [`SLOW`], with the thread and call site.
//! - Who holds the lock right now ([`holder`]), so a main-thread stall can be attributed.
//! - Arbitrary events reported by the shell (main-thread stalls, frontend stalls, IPC calls
//!   still pending after seconds).
//!
//! Written to `diag.log` in the app's data folder, capped at [`MAX_BYTES`] (rotated once to
//! `diag.old.log`). Nothing leaves the computer.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::panic::Location;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Waits or holds at least this long are logged.
pub const SLOW: Duration = Duration::from_millis(250);
const MAX_BYTES: u64 = 1024 * 1024;

static PATH: OnceLock<Option<PathBuf>> = OnceLock::new();
static WRITE: Mutex<()> = Mutex::new(());
/// Current holders of the timed locks: (lock name, thread name, call site, since)
type Holder = (&'static str, String, &'static Location<'static>, Instant);
static HOLDERS: Mutex<Vec<Holder>> = Mutex::new(Vec::new());

/// Unix milliseconds of the last capture tick (0: none yet), and whether monitoring is paused.
static LAST_TICK: AtomicU64 = AtomicU64::new(0);
static PAUSED: AtomicBool = AtomicBool::new(false);

fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The capture loop delivered an update.
pub fn note_tick() {
    LAST_TICK.store(unix_ms(), Ordering::Relaxed);
}

/// Monitoring was paused or resumed (no updates are expected while paused).
pub fn note_paused(paused: bool) {
    PAUSED.store(paused, Ordering::Relaxed);
}

/// How long capture has delivered no update while monitoring runs (`None`: paused, or no
/// update yet).
#[must_use]
pub fn capture_silence() -> Option<Duration> {
    let last = LAST_TICK.load(Ordering::Relaxed);
    (last != 0 && !PAUSED.load(Ordering::Relaxed)).then(|| Duration::from_millis(unix_ms().saturating_sub(last)))
}

/// Locks held at least `min` right now, each with a stable identity (to report it once).
#[must_use]
pub fn long_holders(min: Duration) -> Vec<(String, String)> {
    let h = HOLDERS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    h.iter()
        .filter(|(.., since)| since.elapsed() >= min)
        .map(|(n, t, at, since)| {
            (
                format!("{n}/{t}/{}:{}/{since:?}", at.file(), at.line()),
                format!("{n} lock held by {t} at {}:{} for {} ms", at.file(), at.line(), since.elapsed().as_millis()),
            )
        })
        .collect()
}

/// Sets the log folder once (the app's data folder); without it, nothing is logged.
pub fn init(dir: Option<PathBuf>) {
    let _ = PATH.set(dir.map(|d| d.join("diag.log")));
}

fn thread_name() -> String {
    std::thread::current().name().unwrap_or("unnamed").to_string()
}

/// Appends one line (bounded file). Never panics, never blocks on anything but the file.
pub fn event(what: &str) {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let line = format!("{}.{:03} [{}] {what}\n", secs / 1000, secs % 1000, thread_name());
    // without a data folder (tests, failed start-up) there is nowhere to keep the log
    let Some(Some(path)) = PATH.get() else { return };
    let _w = WRITE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_BYTES) {
        let _ = std::fs::rename(path, path.with_file_name("diag.old.log"));
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all(line.as_bytes());
    }
}

/// Who holds the timed locks now, and for how long (empty: none held).
#[must_use]
pub fn holders() -> String {
    let h = HOLDERS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    h.iter()
        .map(|(n, t, at, since)| format!("{n} held by {t} at {}:{} for {} ms", at.file(), at.line(), since.elapsed().as_millis()))
        .collect::<Vec<_>>()
        .join("; ")
}

/// A lock guard that reports long holds (after releasing the lock).
pub struct Timed<'a, T> {
    /// `None` only inside `drop`, so the lock is released before anything is logged
    guard: Option<MutexGuard<'a, T>>,
    name: &'static str,
    at: &'static Location<'static>,
    since: Instant,
}

/// Locks the monitor state, recording the call site; logs a slow wait.
#[track_caller]
pub fn lock<T>(m: &Mutex<T>) -> Timed<'_, T> {
    lock_named("monitor", m)
}

/// Locks `m` (named `name` in the log), recording the call site; logs a slow wait.
#[track_caller]
pub fn lock_named<'a, T>(name: &'static str, m: &'a Mutex<T>) -> Timed<'a, T> {
    let at = Location::caller();
    let start = Instant::now();
    let guard = m.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let waited = start.elapsed();
    if waited >= SLOW {
        event(&format!("waited {} ms for the {name} lock at {}:{}", waited.as_millis(), at.file(), at.line()));
    }
    let since = Instant::now();
    HOLDERS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push((name, thread_name(), at, since));
    Timed { guard: Some(guard), name, at, since }
}

impl<T> Drop for Timed<'_, T> {
    fn drop(&mut self) {
        let held = self.since.elapsed();
        drop(self.guard.take());
        HOLDERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(n, _, at, since)| !(*n == self.name && std::ptr::eq(*at, self.at) && *since == self.since));
        if held >= SLOW {
            event(&format!("held the {} lock {} ms at {}:{}", self.name, held.as_millis(), self.at.file(), self.at.line()));
        }
    }
}

impl<T> std::ops::Deref for Timed<'_, T> {
    type Target = T;
    #[allow(clippy::expect_used)] // invariant: `guard` is `Some` until `drop`
    fn deref(&self) -> &T {
        self.guard.as_ref().expect("guard present until drop")
    }
}

impl<T> std::ops::DerefMut for Timed<'_, T> {
    #[allow(clippy::expect_used)] // invariant: `guard` is `Some` until `drop`
    fn deref_mut(&mut self) -> &mut T {
        self.guard.as_mut().expect("guard present until drop")
    }
}
