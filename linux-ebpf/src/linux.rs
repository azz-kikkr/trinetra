use std::io::Write;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use libbpf_rs::RingBufferBuilder;
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};

#[allow(unsafe_code, clippy::all, clippy::pedantic, clippy::nursery, unreachable_pub, dead_code)]
mod skel {
    include!(concat!(env!("OUT_DIR"), "/connect.skel.rs"));
}

const EVENT_SIZE: usize = 60;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const HEALTH_EVERY: Duration = Duration::from_secs(10);

pub fn run() -> Result<(), String> {
    let mut storage = MaybeUninit::uninit();
    let open = skel::ConnectSkelBuilder::default().open(&mut storage).map_err(|e| format!("open: {e}"))?;
    let mut loaded = open.load().map_err(|e| format!("load (needs CAP_BPF, CAP_PERFMON and kernel BTF): {e}"))?;
    loaded.attach().map_err(|e| format!("attach: {e}"))?;

    let out = std::io::stdout();
    let mut builder = RingBufferBuilder::new();
    builder
        .add(&loaded.maps.events, move |data: &[u8]| {
            if let Some(line) = format_event(data) {
                let _ = writeln!(std::io::stdout().lock(), "{line}");
            }
            0
        })
        .map_err(|e| e.to_string())?;
    let ring = builder.build().map_err(|e| e.to_string())?;
    drop_capabilities()?;
    writeln!(out.lock(), "ready").map_err(|e| e.to_string())?;

    let mut last_health = Instant::now();
    loop {
        ring.poll(Duration::from_millis(200)).map_err(|e| e.to_string())?;
        if last_health.elapsed() >= HEALTH_EVERY {
            let lost = loaded.maps.bss_data.as_deref().map_or(0, |b| b.lost);
            // fails once the app has gone: time to exit
            writeln!(out.lock(), "L {lost}").map_err(|e| e.to_string())?;
            last_health = Instant::now();
        }
        out.lock().flush().map_err(|e| e.to_string())?;
    }
}

fn format_event(d: &[u8]) -> Option<String> {
    if d.len() < EVENT_SIZE {
        return None;
    }
    let u16_at = |i: usize| u16::from_le_bytes([d[i], d[i + 1]]);
    let pid = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
    let family = u16_at(4);
    let sport = u16_at(6);
    let dport = u16::from_be_bytes([d[8], d[9]]);
    let closed = d[10];
    let addr = |at: usize| -> Option<IpAddr> {
        match family {
            AF_INET => Some(IpAddr::V4(Ipv4Addr::new(d[at], d[at + 1], d[at + 2], d[at + 3]))),
            AF_INET6 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&d[at..at + 16]);
                Some(IpAddr::V6(Ipv6Addr::from(b)))
            }
            _ => None,
        }
    };
    let (source, destination) = (addr(12)?, addr(28)?);
    let comm = &d[44..60];
    let comm = String::from_utf8_lossy(&comm[..comm.iter().position(|&c| c == 0).unwrap_or(16)])
        .replace(char::is_whitespace, "_");
    Some(format!("C {pid} {closed} {source} {sport} {destination} {dport} {comm}"))
}

fn drop_capabilities() -> Result<(), String> {
    use caps::CapSet;
    for set in [CapSet::Effective, CapSet::Permitted, CapSet::Inheritable, CapSet::Ambient] {
        caps::clear(None, set).map_err(|e| format!("can't drop capabilities: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_decoded_without_trusting_length() {
        assert_eq!(format_event(&[0; 10]), None);
        let mut e = [0u8; EVENT_SIZE];
        e[0..4].copy_from_slice(&4242u32.to_le_bytes());
        e[4..6].copy_from_slice(&AF_INET.to_le_bytes());
        e[6..8].copy_from_slice(&50000u16.to_le_bytes());
        e[8..10].copy_from_slice(&443u16.to_be_bytes());
        e[12..16].copy_from_slice(&[192, 0, 2, 10]);
        e[28..32].copy_from_slice(&[198, 51, 100, 7]);
        e[44..48].copy_from_slice(b"curl");
        assert_eq!(format_event(&e).as_deref(), Some("C 4242 0 192.0.2.10 50000 198.51.100.7 443 curl"));
    }
}
