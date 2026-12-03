//! Full packet capture to a bounded ring of pcap files (classic libpcap format, microsecond
//! timestamps; Wireshark-compatible). Only runs after explicit consent.
//!
//! The format is written directly with Rust's `File` rather than libpcap's savefile: libpcap
//! opens files with C `fopen`, whose handles are inheritable on Windows, so a running `TShark` or
//! Wireshark child would keep the active segment open and block its rotation or deletion. Rust
//! file handles aren't inherited, and write errors are reported instead of being lost.
//!
//! Layout under the app data folder:
//! - `captures/ring-<unix>-<seq>.pcap` — rolling segments; the oldest are deleted to stay under
//!   the ring cap (also across restarts).
//! - `captures/saved/saved-<unix>-<seq>.pcap` — segments protected by "save recent activity";
//!   never deleted automatically, but bounded by their own hard cap (saving more is refused).
//!
//! Exports are copies to a user-chosen path and are never touched by Trinetra.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const PCAP_FILE_HEADER: u64 = 24;
const PCAP_RECORD_HEADER: u64 = 16;
const SPACE_CHECK_EVERY: Duration = Duration::from_secs(2);
const FLUSH_EVERY: Duration = Duration::from_secs(1);
const RING_PREFIX: &str = "ring-";
const SAVED_PREFIX: &str = "saved-";
const SAVED_DIR: &str = "saved";

/// User-adjustable limits; every one is bounded (see [`Limits::validate`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    /// Rotate when a segment reaches this size
    pub segment_bytes: u64,
    /// Rotate when a segment is this old
    pub segment_seconds: u64,
    /// Total size of the rolling segments (oldest deleted beyond it)
    pub ring_bytes: u64,
    /// Total size of saved (protected) segments; saving beyond it is refused
    pub protected_bytes: u64,
    /// Recording stops after this long
    pub duration_seconds: u64,
    /// Recording stops when the disk's free space falls below this
    pub min_free_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            segment_bytes: 64 * MIB,
            segment_seconds: 300,
            ring_bytes: 512 * MIB,
            protected_bytes: 2 * GIB,
            duration_seconds: 3600,
            min_free_bytes: 2 * GIB,
        }
    }
}

impl Limits {
    /// # Errors
    /// When a limit is outside its allowed range.
    pub fn validate(&self) -> Result<(), String> {
        let check = |name: &str, v: u64, lo: u64, hi: u64| {
            if (lo..=hi).contains(&v) { Ok(()) } else { Err(format!("{name} must be between {lo} and {hi}")) }
        };
        check("Segment size", self.segment_bytes, MIB, GIB)?;
        check("Segment time", self.segment_seconds, 10, 3600)?;
        check("Ring size", self.ring_bytes, 2 * MIB, 64 * GIB)?;
        check("Saved captures size", self.protected_bytes, MIB, 64 * GIB)?;
        check("Duration", self.duration_seconds, 10, 7 * 24 * 3600)?;
        check("Minimum free space", self.min_free_bytes, 256 * MIB, 1024 * GIB)?;
        if self.segment_bytes * 2 > self.ring_bytes {
            return Err("The ring must hold at least two segments".into());
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Segment {
    pub name: String,
    pub bytes: u64,
    /// Unix seconds the segment was started (from its name)
    pub started: u64,
    pub protected: bool,
    /// Being written now
    pub active: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecorderStatus {
    pub recording: bool,
    pub started_unix: Option<u64>,
    pub elapsed_seconds: u64,
    pub current_segment: Option<String>,
    pub segments: usize,
    pub ring_bytes: u64,
    pub protected_bytes: u64,
    pub packets_written: u64,
    pub bytes_written: u64,
    pub free_bytes: Option<u64>,
    pub stop_reason: Option<String>,
    pub limits: Option<Limits>,
}

/// Returns free bytes on the volume holding a path (`None` when unknown).
pub type FreeSpace = Box<dyn Fn(&Path) -> Option<u64> + Send>;

struct Open {
    path: PathBuf,
    file: std::io::BufWriter<fs::File>,
    link_type: i32,
    bytes: u64,
    opened: Instant,
}

pub struct Recorder {
    dir: PathBuf,
    limits: Limits,
    free_space: FreeSpace,
    started: Instant,
    started_unix: u64,
    current: Option<Open>,
    seq: u32,
    packets: u64,
    bytes: u64,
    last_space_check: Option<Instant>,
    last_flush: Instant,
    free_bytes: Option<u64>,
    stop_reason: Option<String>,
    recording: bool,
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Creates a directory readable only by the current user on Unix.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)
}

fn private_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Classic pcap global header, little-endian, microsecond timestamps.
fn pcap_file_header(link_type: i32) -> [u8; 24] {
    let mut h = [0u8; 24];
    h[..4].copy_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    h[4..6].copy_from_slice(&2u16.to_le_bytes());
    h[6..8].copy_from_slice(&4u16.to_le_bytes());
    h[16..20].copy_from_slice(&262_144u32.to_le_bytes()); // snaplen
    h[20..].copy_from_slice(&u32::try_from(link_type).unwrap_or(1).to_le_bytes());
    h
}

/// Only names Trinetra itself creates are accepted (no separators, no traversal).
#[must_use]
pub fn valid_name(name: &str) -> bool {
    (name.starts_with(RING_PREFIX) || name.starts_with(SAVED_PREFIX))
        && Path::new(name).extension().is_some_and(|e| e == "pcap")
        && name.len() < 64
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && !name.contains("..")
}

/// Path of a segment by name, if the name is valid.
#[must_use]
pub fn segment_path(captures: &Path, name: &str) -> Option<PathBuf> {
    if !valid_name(name) {
        return None;
    }
    Some(if name.starts_with(SAVED_PREFIX) { captures.join(SAVED_DIR).join(name) } else { captures.join(name) })
}

fn started_of(name: &str) -> u64 {
    name.split('-').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn list(dir: &Path, prefix: &str, protected: bool) -> Vec<Segment> {
    let Ok(rd) = fs::read_dir(dir) else { return Vec::new() };
    let mut v: Vec<Segment> = rd
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            if !name.starts_with(prefix) || !valid_name(&name) {
                return None;
            }
            let meta = e.metadata().ok()?;
            meta.is_file().then(|| Segment { started: started_of(&name), name, bytes: meta.len(), protected, active: false })
        })
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// All segments on disk, oldest first (ring then saved).
#[must_use]
pub fn segments(captures: &Path) -> Vec<Segment> {
    let mut v = list(captures, RING_PREFIX, false);
    v.extend(list(&captures.join(SAVED_DIR), SAVED_PREFIX, true));
    v
}

fn total(v: &[Segment]) -> u64 {
    v.iter().map(|s| s.bytes).sum()
}

/// Moves every closed ring segment into the protected folder, newest first, refusing when the
/// protected cap would be exceeded. Returns how many were saved.
///
/// # Errors
/// When nothing fits under the protected cap, or a move fails.
pub fn protect(captures: &Path, protected_cap: u64, active: Option<&Path>) -> Result<usize, String> {
    let saved_dir = captures.join(SAVED_DIR);
    private_dir(&saved_dir).map_err(|e| format!("Can't create {}: {e}", saved_dir.display()))?;
    let used = total(&list(&saved_dir, SAVED_PREFIX, true));
    let ring: Vec<Segment> = list(captures, RING_PREFIX, false)
        .into_iter()
        .filter(|s| active.is_none_or(|a| a.file_name().and_then(|n| n.to_str()) != Some(s.name.as_str())))
        .collect();
    if ring.is_empty() {
        return Err("There is no recorded activity to save yet".into());
    }
    let need = total(&ring);
    if used + need > protected_cap {
        return Err(format!(
            "Saving {} MiB would exceed the saved-captures limit of {} MiB ({} MiB used). Delete saved captures or raise the limit.",
            need.div_ceil(MIB),
            protected_cap / MIB,
            used.div_ceil(MIB)
        ));
    }
    let mut n = 0;
    for s in ring {
        let to = saved_dir.join(s.name.replacen(RING_PREFIX, SAVED_PREFIX, 1));
        fs::rename(captures.join(&s.name), &to).map_err(|e| format!("Can't save {}: {e}", s.name))?;
        n += 1;
    }
    Ok(n)
}

/// Deletes all ring and saved segments (never exports, never other files).
///
/// # Errors
/// When a file can't be removed.
pub fn delete_all(captures: &Path) -> Result<usize, String> {
    let mut n = 0;
    for s in segments(captures) {
        let Some(p) = segment_path(captures, &s.name) else { continue };
        fs::remove_file(&p).map_err(|e| format!("Can't delete {}: {e}", s.name))?;
        n += 1;
    }
    Ok(n)
}

impl Recorder {
    /// Starts recording into `captures` (created user-only).
    ///
    /// # Errors
    /// When the limits are invalid, the folder can't be created, or free space is already low.
    pub fn start(captures: PathBuf, limits: Limits, free_space: FreeSpace) -> Result<Self, String> {
        limits.validate()?;
        private_dir(&captures).map_err(|e| format!("Can't create {}: {e}", captures.display()))?;
        let free = free_space(&captures);
        if let Some(f) = free
            && f < limits.min_free_bytes
        {
            return Err(format!("Only {} MiB free on the capture disk (minimum {} MiB)", f / MIB, limits.min_free_bytes / MIB));
        }
        let now = Instant::now();
        let mut r = Self {
            dir: captures,
            limits,
            free_space,
            started: now,
            started_unix: unix_now(),
            current: None,
            seq: 0,
            packets: 0,
            bytes: 0,
            last_space_check: Some(now),
            last_flush: now,
            free_bytes: free,
            stop_reason: None,
            recording: true,
        };
        r.enforce_ring(0);
        Ok(r)
    }

    #[must_use]
    pub fn is_recording(&self) -> bool {
        self.recording
    }

    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    #[must_use]
    pub fn limits(&self) -> Limits {
        self.limits
    }

    #[must_use]
    pub fn active_path(&self) -> Option<&Path> {
        self.current.as_ref().map(|c| c.path.as_path())
    }

    fn open(&mut self, link_type: i32, now: Instant) -> Result<(), String> {
        self.seq += 1;
        let name = format!("{RING_PREFIX}{:012}-{:06}.pcap", unix_now(), self.seq);
        let path = self.dir.join(&name);
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| format!("Can't create {name}: {e}"))?;
        private_file(&path);
        let mut file = std::io::BufWriter::with_capacity(256 * 1024, file);
        file.write_all(&pcap_file_header(link_type)).map_err(|e| format!("Can't write {name}: {e}"))?;
        self.current = Some(Open { path, file, link_type, bytes: PCAP_FILE_HEADER, opened: now });
        Ok(())
    }

    fn close(&mut self) {
        if let Some(mut c) = self.current.take() {
            let _ = c.file.flush();
        }
    }

    /// Stops recording, keeping what was written.
    pub fn stop(&mut self, reason: &str) {
        self.close();
        if self.recording {
            self.recording = false;
            self.stop_reason = Some(reason.to_string());
        }
    }

    /// Writes one frame: capture time in microseconds since the epoch, the captured bytes and
    /// the original length on the wire.
    pub fn write(&mut self, ts_us: i64, data: &[u8], wire_len: u32, link_type: i32, now: Instant) {
        if !self.recording {
            return;
        }
        self.tick(now);
        if !self.recording {
            return;
        }
        let record = PCAP_RECORD_HEADER + data.len() as u64;
        let rotate = self.current.as_ref().is_some_and(|c| {
            c.link_type != link_type || c.bytes + record > self.limits.segment_bytes
        });
        if rotate {
            self.close();
        }
        if self.current.is_none() {
            self.enforce_ring(self.limits.segment_bytes);
            if let Err(e) = self.open(link_type, now) {
                self.stop(&format!("Stopped: {e}"));
                return;
            }
        }
        let Some(c) = self.current.as_mut() else { return };
        let caplen = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let secs = u32::try_from(ts_us.div_euclid(1_000_000)).unwrap_or(0);
        let usecs = u32::try_from(ts_us.rem_euclid(1_000_000)).unwrap_or(0);
        let mut rec = [0u8; 16];
        rec[..4].copy_from_slice(&secs.to_le_bytes());
        rec[4..8].copy_from_slice(&usecs.to_le_bytes());
        rec[8..12].copy_from_slice(&caplen.to_le_bytes());
        rec[12..].copy_from_slice(&wire_len.max(caplen).to_le_bytes());
        if let Err(e) = c.file.write_all(&rec).and_then(|()| c.file.write_all(data)) {
            self.stop(&format!("Stopped: writing failed: {e}"));
            return;
        }
        c.bytes += record;
        self.packets += 1;
        self.bytes += record;
    }

    /// Time-based work: duration limit, rotation by age, periodic flush, free-space check.
    pub fn tick(&mut self, now: Instant) {
        if !self.recording {
            return;
        }
        if now.duration_since(self.started) >= Duration::from_secs(self.limits.duration_seconds) {
            self.stop("Stopped: duration limit reached");
            return;
        }
        if self.last_space_check.is_none_or(|t| now.duration_since(t) >= SPACE_CHECK_EVERY) {
            self.last_space_check = Some(now);
            self.free_bytes = (self.free_space)(&self.dir);
            if let Some(f) = self.free_bytes
                && f < self.limits.min_free_bytes
            {
                self.stop(&format!("Stopped: free disk space fell below {} MiB", self.limits.min_free_bytes / MIB));
                return;
            }
        }
        if self.current.as_ref().is_some_and(|c| now.duration_since(c.opened) >= Duration::from_secs(self.limits.segment_seconds)) {
            self.close();
        }
        if now.duration_since(self.last_flush) >= FLUSH_EVERY {
            self.last_flush = now;
            if let Some(c) = self.current.as_mut()
                && let Err(e) = c.file.flush()
            {
                self.stop(&format!("Stopped: writing failed: {e}"));
            }
        }
    }

    /// Deletes the oldest closed ring segments until the ring plus `incoming` fits its cap.
    fn enforce_ring(&mut self, incoming: u64) {
        let active = self.current.as_ref().map(|c| c.path.clone());
        let mut ring = list(&self.dir, RING_PREFIX, false);
        let current_bytes = self.current.as_ref().map_or(0, |c| c.bytes);
        let mut used = total(&ring) + incoming;
        if let Some(a) = &active {
            // the active file's size on disk lags its buffered size
            ring.retain(|s| Some(s.name.as_str()) != a.file_name().and_then(|n| n.to_str()));
            used = total(&ring) + current_bytes + incoming;
        }
        for s in ring {
            if used <= self.limits.ring_bytes {
                break;
            }
            if fs::remove_file(self.dir.join(&s.name)).is_ok() {
                used = used.saturating_sub(s.bytes);
            }
        }
    }

    /// Closes the active segment so it can be protected; recording continues in a new one.
    pub fn rotate_now(&mut self) {
        self.close();
    }

    #[must_use]
    pub fn status(&self) -> RecorderStatus {
        let segs = segments(&self.dir);
        let (ring, saved): (Vec<&Segment>, Vec<&Segment>) = segs.iter().partition(|s| !s.protected);
        RecorderStatus {
            recording: self.recording,
            started_unix: Some(self.started_unix),
            elapsed_seconds: self.started.elapsed().as_secs(),
            current_segment: self.current.as_ref().and_then(|c| c.path.file_name()).map(|n| n.to_string_lossy().into_owned()),
            segments: segs.len(),
            ring_bytes: ring.iter().map(|s| s.bytes).sum::<u64>().max(self.current.as_ref().map_or(0, |c| c.bytes)),
            protected_bytes: saved.iter().map(|s| s.bytes).sum(),
            packets_written: self.packets,
            bytes_written: self.bytes,
            free_bytes: self.free_bytes,
            stop_reason: self.stop_reason.clone(),
            limits: Some(self.limits),
        }
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.close();
    }
}

/// Free space on the volume holding `path`, from the OS disk list.
#[must_use]
pub fn free_space(path: &Path) -> Option<u64> {
    let canonical = fs::canonicalize(path).ok()?;
    let s = canonical.to_string_lossy();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let norm = |p: &str| if cfg!(windows) { p.to_lowercase().replace('/', "\\") } else { p.to_string() };
    let target = norm(s);
    let disks = sysinfo::Disks::new_with_refreshed_list().ok()?;
    disks
        .iter()
        .filter(|d| target.starts_with(&norm(&d.mount_point().to_string_lossy())))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map(sysinfo::Disk::available_space)
}
