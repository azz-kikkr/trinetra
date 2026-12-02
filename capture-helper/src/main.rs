//! `trinetra-capture <interface>`: streams packets from one network interface to standard output
//! in pcap format, for the unprivileged Trinetra app (Linux).
//!
//! Privilege boundary. This is the only Trinetra executable that is granted a capability, and
//! only `CAP_NET_RAW` (the package installs it as `root:trinetra-capture 0750` with
//! `cap_net_raw=ep`, like Wireshark's `dumpcap`). It:
//! - accepts exactly one argument, an interface name that must exist on this system;
//! - never enables promiscuous mode, takes no filters, paths or other options;
//! - drops every capability once the capture handle is open;
//! - writes only to standard output and exits when the reader goes away.

use std::io::Write;
use std::time::{Duration, Instant};

use pcap::{Capture, Device};

const SNAPLEN: i32 = 65_535;
const FLUSH_EVERY: Duration = Duration::from_millis(50);

fn main() {
    if let Err(e) = run() {
        let _ = writeln!(std::io::stderr(), "trinetra-capture: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let (Some(interface), None) = (args.next(), args.next()) else {
        return Err("usage: trinetra-capture <interface>".into());
    };
    let device = Device::list()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|d| d.name == interface)
        .ok_or_else(|| format!("no interface named {interface:?}"))?;
    let mut cap = Capture::from_device(device)
        .and_then(|c| c.promisc(false).snaplen(SNAPLEN).buffer_size(4 << 20).timeout(100).immediate_mode(true).open())
        .map_err(|e| e.to_string())?;
    drop_capabilities()?;
    // "-" is standard output for pcap_dump_open
    let mut out = cap.savefile("-").map_err(|e| e.to_string())?;
    out.flush().map_err(|e| e.to_string())?;
    let mut last_flush = Instant::now();
    let mut pending = false;
    loop {
        match cap.next_packet() {
            Ok(packet) => {
                out.write(&packet);
                pending = true;
            }
            Err(pcap::Error::TimeoutExpired) => {}
            Err(e) => return Err(e.to_string()),
        }
        if pending && last_flush.elapsed() >= FLUSH_EVERY {
            // fails once the app has closed the pipe: time to exit
            out.flush().map_err(|e| e.to_string())?;
            last_flush = Instant::now();
            pending = false;
        }
    }
}

#[cfg(target_os = "linux")]
fn drop_capabilities() -> Result<(), String> {
    use caps::CapSet;
    for set in [CapSet::Effective, CapSet::Permitted, CapSet::Inheritable, CapSet::Ambient] {
        caps::clear(None, set).map_err(|e| format!("can't drop capabilities: {e}"))?;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::unnecessary_wraps)]
fn drop_capabilities() -> Result<(), String> {
    Ok(())
}
