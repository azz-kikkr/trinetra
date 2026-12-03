//! Optional Wireshark tools (`tshark`, `dumpcap`, `wireshark`), used only when the user
//! installed them independently. They run as separate programs (GPL code is never linked):
//! fixed argument vectors (no shell), validated filters, a timeout and capped output.
//! Name resolution is disabled (`-n`) so dissection never makes network requests.

use serde::Serialize;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// JSON as produced by `tshark -T json`.
pub type Json = serde_json::Value;

pub const TSHARK_TIMEOUT: Duration = Duration::from_secs(30);
pub const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
/// Most stdout bytes read from a tool; output beyond it is reported as truncated.
pub const MAX_STDOUT: usize = 8 * 1024 * 1024;
const MAX_STDERR: usize = 64 * 1024;
pub const MAX_DISSECT_PACKETS: u32 = 500;
const MAX_FILTER_LEN: usize = 512;

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Tools {
    pub tshark: Option<String>,
    pub tshark_version: Option<String>,
    pub dumpcap: Option<String>,
    pub wireshark: Option<String>,
}

fn exe(name: &str) -> String {
    if cfg!(windows) { format!("{name}.exe") } else { name.to_string() }
}

/// Where each tool may be: `PATH` first, then the standard install locations.
fn candidates(name: &str) -> Vec<PathBuf> {
    let file = exe(name);
    let mut v: Vec<PathBuf> = std::env::var_os("PATH")
        .map_or_default(|p| std::env::split_paths(&p).map(|d| d.join(&file)).collect());
    if cfg!(windows) {
        for var in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"] {
            if let Some(pf) = std::env::var_os(var) {
                v.push(PathBuf::from(pf).join("Wireshark").join(&file));
            }
        }
    } else if cfg!(target_os = "macos") {
        let app = if name == "wireshark" { "Wireshark" } else { name };
        v.push(PathBuf::from("/Applications/Wireshark.app/Contents/MacOS").join(app));
        v.push(PathBuf::from("/opt/homebrew/bin").join(name));
        v.push(PathBuf::from("/usr/local/bin").join(name));
    } else {
        v.push(PathBuf::from("/usr/bin").join(name));
        v.push(PathBuf::from("/usr/local/bin").join(name));
        v.push(PathBuf::from("/usr/sbin").join(name));
    }
    v
}

fn find(name: &str) -> Option<PathBuf> {
    candidates(name).into_iter().find(|p| p.is_file())
}

/// Detects the tools (filesystem checks plus `tshark --version` with a 5 s timeout).
#[must_use]
pub fn detect() -> Tools {
    let tshark = find("tshark");
    let tshark_version = tshark.as_ref().and_then(|t| {
        let out = run_bounded(t, &[OsString::from("--version")], VERSION_TIMEOUT, 4096).ok()?;
        out.stdout_text().lines().next().map(str::to_string)
    });
    Tools {
        tshark: tshark.map(|p| p.display().to_string()),
        tshark_version,
        dumpcap: find("dumpcap").map(|p| p.display().to_string()),
        wireshark: find("wireshark").map(|p| p.display().to_string()),
    }
}

#[derive(Debug, Default)]
pub struct Bounded {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub truncated: bool,
    pub timed_out: bool,
    pub success: bool,
}

impl Bounded {
    #[must_use]
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    #[must_use]
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).trim().to_string()
    }
}

fn reader(mut r: impl Read + Send + 'static, cap: usize) -> mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = mpsc::sync_channel(1);
    let _ = std::thread::Builder::new().name("lab-tool-output".into()).spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        let mut truncated = false;
        loop {
            match r.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(buf.len());
                    buf.extend_from_slice(&chunk[..n.min(room)]);
                    if n > room {
                        truncated = true;
                        break;
                    }
                }
            }
        }
        let _ = tx.send((buf, truncated));
    });
    rx
}

fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Runs `program args` without a shell, with no stdin, a timeout and capped output. The
/// child is killed on timeout or when its output exceeds the cap.
///
/// # Errors
/// When the program can't be started.
pub fn run_bounded(program: &Path, args: &[OsString], timeout: Duration, cap: usize) -> Result<Bounded, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Can't start {}: {e}", program.display()))?;
    let out_rx = child.stdout.take().map(|s| reader(s, cap));
    let err_rx = child.stderr.take().map(|s| reader(s, MAX_STDERR));
    let deadline = Instant::now() + timeout;
    let mut result = Bounded::default();
    let mut stdout_done = None;
    loop {
        if stdout_done.is_none()
            && let Some(rx) = &out_rx
            && let Ok(v) = rx.try_recv()
        {
            if v.1 {
                // over the cap: stop the tool rather than keep draining it
                kill(&mut child);
            }
            stdout_done = Some(v);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                result.success = status.success();
                break;
            }
            Ok(None) if Instant::now() >= deadline => {
                kill(&mut child);
                result.timed_out = true;
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                kill(&mut child);
                return Err(e.to_string());
            }
        }
    }
    // the pipes close when the child exits; the readers finish promptly
    let (stdout, truncated) = stdout_done
        .or_else(|| out_rx.and_then(|rx| rx.recv_timeout(Duration::from_secs(2)).ok()))
        .unwrap_or_default();
    result.stdout = stdout;
    result.truncated = truncated;
    result.stderr = err_rx.and_then(|rx| rx.recv_timeout(Duration::from_secs(2)).ok()).map_or_default(|v| v.0);
    Ok(result)
}

/// Accepts a `TShark` display filter for use as one argument: bounded length, printable, and
/// not starting with `-` (so it can never be read as an option).
///
/// # Errors
/// A readable message for rejected filters.
pub fn validate_display_filter(f: &str) -> Result<(), String> {
    if f.len() > MAX_FILTER_LEN {
        return Err(format!("Filters are limited to {MAX_FILTER_LEN} characters"));
    }
    if f.chars().any(char::is_control) {
        return Err("Filters can't contain control characters".into());
    }
    if f.trim_start().starts_with('-') {
        return Err("Filters can't start with '-'".into());
    }
    Ok(())
}

/// `tshark -n -r <file> [-Y <filter>] -c <count> -T json`
///
/// # Errors
/// When the filter is rejected.
pub fn dissect_args(file: &Path, filter: Option<&str>, count: u32) -> Result<Vec<OsString>, String> {
    let mut a: Vec<OsString> = vec!["-n".into(), "-r".into(), file.as_os_str().to_owned()];
    if let Some(f) = filter.map(str::trim).filter(|f| !f.is_empty()) {
        validate_display_filter(f)?;
        a.push("-Y".into());
        a.push(f.into());
    }
    a.push("-c".into());
    a.push(count.clamp(1, MAX_DISSECT_PACKETS).to_string().into());
    a.push("-T".into());
    a.push("json".into());
    Ok(a)
}

/// `tshark -n -r <file> -q -z conv,<kind>`
///
/// # Errors
/// When `kind` isn't one of tcp, udp, ip, ipv6, eth.
pub fn conversation_args(file: &Path, kind: &str) -> Result<Vec<OsString>, String> {
    if !["tcp", "udp", "ip", "ipv6", "eth"].contains(&kind) {
        return Err(format!("Unknown conversation type {kind}"));
    }
    Ok(vec!["-n".into(), "-r".into(), file.as_os_str().to_owned(), "-q".into(), "-z".into(), format!("conv,{kind}").into()])
}

fn tshark_path() -> Result<PathBuf, String> {
    find("tshark").ok_or_else(|| "TShark isn't installed (install Wireshark to enable advanced dissection)".to_string())
}

fn check(out: &Bounded) -> Result<(), String> {
    if out.timed_out {
        return Err(format!("TShark took longer than {} s and was stopped", TSHARK_TIMEOUT.as_secs()));
    }
    if out.truncated {
        return Err(format!("TShark output exceeded {} MiB; narrow the filter or lower the count", MAX_STDOUT / (1024 * 1024)));
    }
    if !out.success {
        let e = out.stderr_text();
        return Err(if e.is_empty() { "TShark failed".into() } else { e });
    }
    Ok(())
}

/// Advanced dissection of a retained capture file (JSON as produced by `TShark`).
///
/// # Errors
/// When `TShark` is missing, fails, times out or its output is too large.
pub fn dissect(file: &Path, filter: Option<&str>, count: u32) -> Result<serde_json::Value, String> {
    let out = run_bounded(&tshark_path()?, &dissect_args(file, filter, count)?, TSHARK_TIMEOUT, MAX_STDOUT)?;
    check(&out)?;
    if out.stdout.iter().all(u8::is_ascii_whitespace) {
        return Ok(serde_json::Value::Array(Vec::new()));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("Unreadable TShark output: {e}"))
}

/// Conversation statistics (`-z conv,<kind>`) as `TShark`'s text table.
///
/// # Errors
/// When `TShark` is missing, fails, times out or its output is too large.
pub fn conversations(file: &Path, kind: &str) -> Result<String, String> {
    let out = run_bounded(&tshark_path()?, &conversation_args(file, kind)?, TSHARK_TIMEOUT, MAX_STDOUT)?;
    check(&out)?;
    Ok(out.stdout_text())
}

/// Opens a capture file in the user's Wireshark (detached; Trinetra doesn't wait for it).
///
/// # Errors
/// When Wireshark isn't installed or can't start.
pub fn open_in_wireshark(file: &Path) -> Result<(), String> {
    let ws = find("wireshark").ok_or("Wireshark isn't installed")?;
    let mut child = Command::new(&ws)
        .arg("-r")
        .arg(file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Can't start Wireshark: {e}"))?;
    // reap it when the user closes Wireshark, so no zombie remains on Unix
    let _ = std::thread::Builder::new().name("lab-wireshark".into()).spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}
