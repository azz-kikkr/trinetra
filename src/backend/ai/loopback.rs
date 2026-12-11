//! Loopback source for inference engines on this machine. Trinetra's capture follows the default
//! route and never sees loopback; this opens the loopback interface with the same pcap stack, a BPF
//! filter restricted to the catalogue's engine ports, header-only snap length, and feeds only the AI
//! engine (loopback bytes never enter Trinetra's traffic, history or bandwidth figures).
//! If the OS does not allow it (no Npcap loopback adapter, no capture permission), the status says
//! so and engines on this machine stay unknown. Retries are spaced by [`RETRY`].

use super::{ConnKey, ENGINE, HEADER_COPY, Label, catalog, lock};
use std::collections::HashMap;
use std::time::{Duration, Instant};

const RETRY: Duration = Duration::from_secs(60);
/// The OS socket table is read at most this often (only when a new loopback connection appears).
const PROCS_REFRESH: Duration = Duration::from_secs(2);

fn status(msg: String) {
    if let Some(e) = ENGINE.get() {
        lock(e).stats.loopback = Some(msg);
    }
}

pub(super) fn start() {
    let _ = std::thread::Builder::new().name("ai-loopback".into()).spawn(|| {
        loop {
            if let Err(err) = capture() {
                status(format!("unavailable: {err} (engines on this machine are unknown; retry in {} s)", RETRY.as_secs()));
            }
            std::thread::sleep(RETRY);
        }
    });
}

fn capture() -> Result<(), String> {
    let dev = pcap::Device::list()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|d| d.flags.is_loopback() || d.name.ends_with("NPF_Loopback"))
        .ok_or("no loopback capture interface (on Windows, Npcap must be installed with loopback support)")?;
    let name = dev.name.clone();
    let mut cap = pcap::Capture::from_device(dev)
        .map_err(|e| e.to_string())?
        .snaplen(i32::try_from(HEADER_COPY).unwrap_or(160))
        .timeout(250)
        .immediate_mode(true)
        .buffer_size(1 << 20)
        .open()
        .map_err(|e| e.to_string())?;
    let filter = catalog::engine_ports().iter().map(|p| format!("tcp port {p}")).collect::<Vec<_>>().join(" or ");
    cap.filter(&filter, true).map_err(|e| e.to_string())?;
    let link = cap.get_datalink().0;
    status(format!("capturing on {name} ({filter})"));
    loop {
        match cap.next_packet() {
            Ok(p) => super::push(p.header, p.data, link, false, true),
            Err(pcap::Error::TimeoutExpired) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Process names of sockets on this machine from the OS socket table (inferred attribution).
#[derive(Default)]
pub(super) struct Procs {
    by_port: HashMap<u16, String>,
    listening: HashMap<u16, String>,
    at: Option<Instant>,
}

impl Procs {
    fn refresh(&mut self) {
        if self.at.is_some_and(|t| t.elapsed() < PROCS_REFRESH) {
            return;
        }
        self.at = Some(Instant::now());
        let Ok(all) = listeners::get_all() else { return };
        self.by_port.clear();
        self.listening.clear();
        for l in all {
            if matches!(l.protocol, listeners::Protocol::UDP) {
                continue;
            }
            let name = l.process.name.to_ascii_lowercase().trim_end_matches(".exe").to_owned();
            if l.state.to_string() == "LISTEN" {
                self.listening.insert(l.socket.port(), name.clone());
            }
            self.by_port.entry(l.socket.port()).or_insert(name);
        }
    }

    /// Label of a loopback connection (client port `key.1`, engine port `key.3`).
    pub(super) fn label(&mut self, key: &ConnKey) -> Label {
        self.refresh();
        let server = self.listening.get(&key.3).map(String::as_str);
        Label {
            app: self.by_port.get(&key.1).cloned().unwrap_or_else(|| "unattributed".into()),
            service: catalog::engine(server, key.3, false),
        }
    }
}
