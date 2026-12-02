//! Linux privilege boundary for capture: when this process may not open a capture itself, the
//! `trinetra-capture` helper (the only component holding `CAP_NET_RAW`) opens the interface and
//! streams its packets to us in pcap format through a pipe. The app itself never runs as root
//! and is never granted capabilities.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

use pcap::{Capture, Offline};

const HELPER: &str = "trinetra-capture";
/// Where the Linux packages install the helper (DEB: Tauri resource directory).
const INSTALLED: [&str; 2] = ["/usr/lib/Trinetra/trinetra-capture", "/usr/lib/trinetra/trinetra-capture"];
pub const GROUP: &str = "trinetra-capture";

/// Running helpers. Each one's standard input is a pipe only this process holds (close-on-exec):
/// the helper exits when it closes, which includes this process ending for any reason.
static CHILDREN: Mutex<Vec<Child>> = Mutex::new(Vec::new());

/// Stops every running helper. Call before the process exits: libpcap reads each helper's
/// stream through a C `FILE`, and glibc's `exit()` waits for the lock of a `FILE` that a capture
/// thread is blocked reading. Ending the helpers closes their streams, which ends those reads.
pub fn stop_all() {
    if let Ok(mut children) = CHILDREN.lock() {
        for mut child in children.drain(..) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn helper_path() -> Option<PathBuf> {
    let beside = std::env::current_exe().ok().map(|e| e.with_file_name(HELPER));
    beside.into_iter().chain(INSTALLED.iter().map(PathBuf::from)).find(|p| p.is_file())
}

/// Opens `interface` through the helper.
///
/// # Errors
/// With a user-facing explanation when the helper is missing, not permitted, or fails.
pub fn open(interface: &str) -> Result<Capture<Offline>, String> {
    let Some(path) = helper_path() else {
        return Err("Capture needs permission. Install the Trinetra package (it includes the \
                    trinetra-capture helper) or run the capture helper setup."
            .into());
    };
    let mut child = Command::new(&path)
        .arg(interface)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => format!(
                "Capture needs permission: add your account to the '{GROUP}' group \
                 (sudo usermod -aG {GROUP} $USER), then sign out and back in."
            ),
            _ => format!("Can't start the capture helper: {e}"),
        })?;
    let stdout = child.stdout.take().ok_or("capture helper has no output")?;
    #[cfg(unix)]
    let fd_path = {
        use std::os::fd::AsRawFd;
        format!("/dev/fd/{}", stdout.as_raw_fd())
    };
    #[cfg(not(unix))]
    let fd_path = String::new();
    // blocks until the helper has written the pcap header (or exited)
    let opened = Capture::from_file(&fd_path);
    drop(stdout);
    match opened {
        Ok(cap) => {
            if let Ok(mut children) = CHILDREN.lock() {
                children.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
                children.push(child);
            }
            Ok(cap)
        }
        Err(e) => {
            let _ = child.kill();
            let output = child.wait_with_output().ok();
            let reason = output
                .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| e.to_string());
            Err(format!("The capture helper couldn't open {interface}: {reason}"))
        }
    }
}
