//! Hostname evidence for flows, from a second, filtered capture on the monitored interface:
//! DNS answers seen on the wire and the server name (SNI) of TLS `ClientHello`s, over TCP and in
//! QUIC Initial packets.
//! Passive and local: nothing is sent and the main capture is untouched.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use etherparse::{LaxNetSlice, LaxSlicedPacket, TransportSlice};
use pcap::{Capture, Device, Linktype};
use simple_dns::Packet;
use simple_dns::rdata::RData;
use super::quic::{self, Initial};
use tls_parser::{
    TlsExtension, TlsMessage, TlsMessageHandshake, parse_tls_extensions, parse_tls_plaintext,
};

/// Evidence older than this is dropped.
const RETAIN: Duration = Duration::from_hours(1);
/// A DNS answer must precede the connection by no more than this to be used.
const DNS_WINDOW: Duration = Duration::from_mins(30);
/// Largest `ClientHello` reassembled (post-quantum key shares make them ~2 KB).
const MAX_HELLO: usize = 16 * 1024;
/// Encrypted Client Hello extension. Browsers also send it as GREASE (outer name is the real one),
/// so its presence alone doesn't mean the name is hidden.
const ECH_EXTENSION: u16 = 0xfe0d;
/// Public names of ECH providers: when seen as the outer name, the real server name is hidden.
const ECH_COVER_NAMES: [&str; 1] = ["cloudflare-ech.com"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostnameSource {
    /// Server name sent by the client in this connection's TLS handshake over TCP
    Tls,
    /// Server name sent by the client in this connection's QUIC Initial packets
    Quic,
    /// A DNS answer for the remote address observed shortly before
    Dns,
    /// The browser companion reported loading this host from the remote address
    Browser,
}

#[derive(Clone, Debug)]
pub struct Hostname {
    pub name: String,
    pub source: HostnameSource,
    /// The handshake also carried an ECH extension: the name may be a provider's public name
    pub ech: bool,
    /// CNAME chain of the DNS answer (empty for TLS)
    pub aliases: Vec<String>,
}

/// Client socket + server socket of a TCP connection or QUIC flow.
type FlowKey = (IpAddr, u16, IpAddr, u16);

/// What the client's handshake revealed for one connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Handshake {
    /// Server name, and whether an ECH extension accompanied it
    Name(String, bool),
    /// Encrypted Client Hello with a known provider cover name: the real name is hidden
    Encrypted,
    /// QUIC version whose Initial packets we can't decode
    UnsupportedQuic(u32),
    /// Handshake packets were missed or never completed
    Incomplete,
    /// The `ClientHello` carried no server name
    NoName,
}

/// CRYPTO stream bytes of a QUIC handshake being reassembled.
struct QuicStream {
    data: Vec<u8>,
    have: Vec<bool>,
}

#[derive(Default)]
pub struct Evidence {
    dns: HashMap<IpAddr, Vec<(Vec<String>, Instant)>>,
    /// Outcome, whether it came over QUIC, and when
    handshakes: HashMap<FlowKey, (Handshake, bool, Instant)>,
    /// Partial TCP `ClientHello`s being reassembled
    pending: HashMap<FlowKey, (Vec<u8>, Instant)>,
    /// Partial QUIC handshakes being reassembled
    pending_quic: HashMap<FlowKey, (QuicStream, Instant)>,
    last_prune: Option<Instant>,
}

/// Pending reassemblies are abandoned (and reported incomplete) after this long.
const PENDING_TIMEOUT: Duration = Duration::from_secs(10);
/// At most this many handshakes are reassembled at once.
const MAX_PENDING: usize = 512;
/// Upper bounds for the evidence tables; beyond them, entries older than [`TRIM_AGE`] are dropped.
const MAX_ADDRESSES: usize = 20_000;
const MAX_HANDSHAKES: usize = 20_000;
const TRIM_AGE: Duration = Duration::from_mins(10);

impl Evidence {
    /// Best hostname evidence for a connection between `local` and `remote`.
    /// `started` is when the connection was first seen.
    #[must_use]
    pub fn hostname(
        &self,
        local: (IpAddr, Option<u16>),
        remote: (IpAddr, Option<u16>),
        started: Instant,
    ) -> Option<Hostname> {
        if let (Some(lp), Some(rp)) = (local.1, remote.1)
            && let Some((Handshake::Name(name, ech), is_quic, _)) =
                self.handshakes.get(&(local.0, lp, remote.0, rp))
        {
            return Some(Hostname {
                name: name.clone(),
                source: if *is_quic { HostnameSource::Quic } else { HostnameSource::Tls },
                ech: *ech,
                aliases: Vec::new(),
            });
        }
        // the most recent answer for this address that came before the connection
        let deadline = started + Duration::from_secs(2);
        self.dns
            .get(&remote.0)?
            .iter()
            .filter(|(_, at)| *at <= deadline && deadline.duration_since(*at) <= DNS_WINDOW)
            .max_by_key(|(_, at)| *at)
            .map(|(names, _)| Hostname {
                name: names[0].clone(),
                source: HostnameSource::Dns,
                ech: false,
                aliases: names[1..].to_vec(),
            })
    }

    /// What the connection's handshake revealed, if it was observed.
    #[must_use]
    pub fn handshake(&self, local: (IpAddr, Option<u16>), remote: (IpAddr, Option<u16>)) -> Option<&Handshake> {
        let (Some(lp), Some(rp)) = (local.1, remote.1) else {
            return None;
        };
        self.handshakes.get(&(local.0, lp, remote.0, rp)).map(|(h, _, _)| h)
    }

    fn prune(&mut self, now: Instant) {
        if self.last_prune.is_some_and(|t| now.duration_since(t) < Duration::from_secs(60)) {
            return;
        }
        self.last_prune = Some(now);
        self.dns.retain(|_, v| {
            v.retain(|(_, at)| now.duration_since(*at) < RETAIN);
            !v.is_empty()
        });
        self.handshakes.retain(|_, (_, _, at)| now.duration_since(*at) < RETAIN);
        if self.dns.len() > MAX_ADDRESSES {
            self.dns.retain(|_, v| v.iter().any(|(_, at)| now.duration_since(*at) < TRIM_AGE));
        }
        if self.handshakes.len() > MAX_HANDSHAKES {
            self.handshakes.retain(|_, (_, _, at)| now.duration_since(*at) < TRIM_AGE);
        }
        let expired = |at: &Instant| now.duration_since(*at) >= PENDING_TIMEOUT;
        let mut incomplete: Vec<(FlowKey, bool)> = Vec::new();
        self.pending.retain(|k, (_, at)| {
            let keep = !expired(at);
            if !keep {
                incomplete.push((*k, false));
            }
            keep
        });
        self.pending_quic.retain(|k, (_, at)| {
            let keep = !expired(at);
            if !keep {
                incomplete.push((*k, true));
            }
            keep
        });
        for (k, is_quic) in incomplete {
            self.handshakes.insert(k, (Handshake::Incomplete, is_quic, now));
        }
    }

    fn finish(&mut self, key: FlowKey, hello: Hello, is_quic: bool, now: Instant) {
        let outcome = match hello {
            Hello::Name(n, true) if ECH_COVER_NAMES.contains(&n.as_str()) => Handshake::Encrypted,
            Hello::Name(n, ech) => Handshake::Name(n, ech),
            Hello::None => Handshake::NoName,
            Hello::Incomplete => Handshake::Incomplete,
        };
        self.handshakes.insert(key, (outcome, is_quic, now));
    }

    fn add_quic(&mut self, key: FlowKey, datagram: &[u8], now: Instant) {
        if self.handshakes.contains_key(&key) {
            return;
        }
        let frames = match quic::decode(datagram) {
            Initial::Crypto(frames) => frames,
            Initial::UnsupportedVersion(v) => {
                self.handshakes.insert(key, (Handshake::UnsupportedQuic(v), true, now));
                return;
            }
            // later packets of a known flow (other packet types, server-chosen IDs) carry nothing we need
            Initial::NotInitial | Initial::Malformed => return,
        };
        if !self.pending_quic.contains_key(&key) && self.pending_quic.len() >= MAX_PENDING {
            return;
        }
        let (stream, at) = self.pending_quic.entry(key).or_insert_with(|| {
            (
                QuicStream {
                    data: Vec::new(),
                    have: Vec::new(),
                },
                now,
            )
        });
        *at = now;
        for (offset, bytes) in frames {
            let Some(end) = usize::try_from(offset).ok().and_then(|o| o.checked_add(bytes.len())) else {
                continue;
            };
            if end > MAX_HELLO {
                continue;
            }
            let start = end - bytes.len();
            if stream.data.len() < end {
                stream.data.resize(end, 0);
                stream.have.resize(end, false);
            }
            stream.data[start..end].copy_from_slice(&bytes);
            stream.have[start..end].fill(true);
        }
        // a handshake message is a 4-byte header (type, 24-bit length) followed by the body
        let contiguous = stream.have.iter().take_while(|h| **h).count();
        if contiguous < 4 {
            return;
        }
        let total = 4
            + (usize::from(stream.data[1]) << 16
                | usize::from(stream.data[2]) << 8
                | usize::from(stream.data[3]));
        if total > MAX_HELLO || stream.data[0] != 1 {
            self.pending_quic.remove(&key);
            self.finish(key, Hello::None, true, now);
            return;
        }
        if contiguous < total {
            return;
        }
        // wrap the handshake message in a TLS record so the same parser reads it
        let Ok(len) = u16::try_from(total) else { return };
        let mut record = vec![0x16, 3, 1];
        record.extend_from_slice(&len.to_be_bytes());
        record.extend_from_slice(&stream.data[..total]);
        self.pending_quic.remove(&key);
        let hello = server_name(&record);
        self.finish(key, hello, true, now);
    }

    fn add_dns(&mut self, payload: &[u8], now: Instant) {
        let Ok(packet) = Packet::parse(payload) else {
            return;
        };
        let Some(question) = packet.questions.first() else {
            return;
        };
        let mut names = vec![question.qname.to_string().to_lowercase()];
        let mut addresses = Vec::new();
        for answer in &packet.answers {
            match &answer.rdata {
                RData::CNAME(cname) => names.push(cname.0.to_string().to_lowercase()),
                RData::A(a) => addresses.push(IpAddr::V4(Ipv4Addr::from(a.address))),
                RData::AAAA(a) => addresses.push(IpAddr::V6(Ipv6Addr::from(a.address))),
                _ => {}
            }
        }
        for address in addresses {
            let entries = self.dns.entry(address).or_default();
            entries.retain(|(n, _)| n[0] != names[0]);
            entries.push((names.clone(), now));
            if entries.len() > 8 {
                entries.remove(0);
            }
        }
    }

    fn add_tls(&mut self, key: FlowKey, payload: &[u8], now: Instant) {
        if payload.is_empty() || self.handshakes.contains_key(&key) {
            return;
        }
        let buf = match self.pending.remove(&key) {
            Some((mut buf, _)) => {
                buf.extend_from_slice(payload);
                buf
            }
            // only a handshake record can start a ClientHello
            None if payload[0] == 0x16 && self.pending.len() < MAX_PENDING => payload.to_vec(),
            None => return,
        };
        match server_name(&buf) {
            Hello::Incomplete if buf.len() < MAX_HELLO => {
                self.pending.insert(key, (buf, now));
            }
            hello => self.finish(key, hello, false, now),
        }
    }
}

enum Hello {
    /// Server name and whether an ECH extension was present
    Name(String, bool),
    Incomplete,
    None,
}

fn server_name(record: &[u8]) -> Hello {
    let msg = match parse_tls_plaintext(record) {
        Ok((_, plaintext)) => plaintext.msg,
        Err(tls_parser::nom::Err::Incomplete(_)) => return Hello::Incomplete,
        Err(_) => return Hello::None,
    };
    let Some(TlsMessage::Handshake(TlsMessageHandshake::ClientHello(hello))) = msg.first() else {
        return Hello::None;
    };
    let Some(Ok((_, extensions))) = hello.ext.map(parse_tls_extensions) else {
        return Hello::None;
    };
    let mut name = None;
    let mut ech = false;
    for ext in &extensions {
        match ext {
            TlsExtension::Unknown(t, _) if t.0 == ECH_EXTENSION => ech = true,
            TlsExtension::SNI(names) => {
                name = names
                    .first()
                    .and_then(|(_, n)| std::str::from_utf8(n).ok())
                    .map(str::to_lowercase);
            }
            _ => {}
        }
    }
    name.map_or(Hello::None, |n| Hello::Name(n, ech))
}

/// Evidence capture opened directly or, on Linux without capture rights, via the helper.
enum EvidenceCapture {
    Live(Capture<pcap::Active>),
    #[cfg(target_os = "linux")]
    Helper(Capture<pcap::Offline>),
}

impl EvidenceCapture {
    fn filter(&mut self, program: &str, optimize: bool) -> Result<(), pcap::Error> {
        match self {
            Self::Live(c) => c.filter(program, optimize),
            #[cfg(target_os = "linux")]
            Self::Helper(c) => c.filter(program, optimize),
        }
    }

    fn get_datalink(&self) -> Linktype {
        match self {
            Self::Live(c) => c.get_datalink(),
            #[cfg(target_os = "linux")]
            Self::Helper(c) => c.get_datalink(),
        }
    }

    fn next_packet(&mut self) -> Result<pcap::Packet<'_>, pcap::Error> {
        match self {
            Self::Live(c) => c.next_packet(),
            #[cfg(target_os = "linux")]
            Self::Helper(c) => c.next_packet(),
        }
    }
}

/// DNS answers, client data to TLS servers (`ClientHello` is the first record) and QUIC
/// long-header packets from clients (header-form bit set; IPv6 without extension headers).
const EVIDENCE_FILTER: &str = concat!(
    "(udp src port 53) or (tcp dst port 443) or (udp dst port 443 and ",
    "((ip and udp[8] & 0x80 != 0) or (ip6 and ip6[6] = 17 and ip6[48] & 0x80 != 0)))",
);

/// Starts the evidence capture on `device`. Returns `Err` with a reason when it can't run;
/// service identification then falls back to Unknown.
///
/// # Errors
/// When the interface can't be opened, filtered or has an unsupported link type.
/// Runs until `stop` is set (checked at least every 500 ms on a live capture) or capture fails.
pub fn start(
    device: Device,
    evidence: Arc<Mutex<Evidence>>,
    paused: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    let name = device.name.clone();
    let opened = Capture::from_device(device).and_then(|c| {
        c.promisc(false)
            .buffer_size(1 << 20) // 1 MB kernel buffer; only DNS answers and handshakes pass the filter
            .snaplen(4096)
            .timeout(500)
            .immediate_mode(true)
            .open()
    });
    let mut cap = match opened {
        Ok(cap) => EvidenceCapture::Live(cap),
        // without capture rights, the restricted helper streams the interface to us
        #[cfg(target_os = "linux")]
        Err(_) => EvidenceCapture::Helper(crate::networking::capture_helper::open(&name)?),
        #[cfg(not(target_os = "linux"))]
        Err(e) => return Err(e.to_string()),
    };
    cap.filter(EVIDENCE_FILTER, true)
        .map_err(|e| e.to_string())?;
    let ethernet = match cap.get_datalink() {
        Linktype::ETHERNET => true,
        Linktype(12 | 101) => false, // raw IP
        other => return Err(format!("unsupported link type {other:?}")),
    };
    thread::Builder::new()
        .name("evidence_capture".to_string())
        .spawn(move || {
            loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let packet = match cap.next_packet() {
                    Ok(p) => p,
                    Err(pcap::Error::TimeoutExpired) => continue,
                    Err(_) => return,
                };
                if paused.load(Ordering::Relaxed) {
                    continue;
                }
                let sliced = if ethernet {
                    LaxSlicedPacket::from_ethernet(packet.data).ok()
                } else {
                    LaxSlicedPacket::from_ip(packet.data).ok()
                };
                let Some(sliced) = sliced else { continue };
                let (src, dst) = match &sliced.net {
                    Some(LaxNetSlice::Ipv4(ip)) => (
                        IpAddr::V4(ip.header().source_addr()),
                        IpAddr::V4(ip.header().destination_addr()),
                    ),
                    Some(LaxNetSlice::Ipv6(ip)) => (
                        IpAddr::V6(ip.header().source_addr()),
                        IpAddr::V6(ip.header().destination_addr()),
                    ),
                    _ => continue,
                };
                let now = Instant::now();
                let mut ev = evidence.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                ev.prune(now);
                match &sliced.transport {
                    Some(TransportSlice::Udp(udp)) if udp.source_port() == 53 => {
                        ev.add_dns(udp.payload(), now);
                    }
                    Some(TransportSlice::Udp(udp)) => ev.add_quic(
                        (src, udp.source_port(), dst, udp.destination_port()),
                        udp.payload(),
                        now,
                    ),
                    Some(TransportSlice::Tcp(tcp)) => ev.add_tls(
                        (src, tcp.source_port(), dst, tcp.destination_port()),
                        tcp.payload(),
                        now,
                    ),
                    _ => {}
                }
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// DNS response for www.youtube.com: CNAME youtube-ui.l.google.com, A 142.250.69.206
    const DNS_RESPONSE: &[u8] = &[
        0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0, // header
        3, b'w', b'w', b'w', 7, b'y', b'o', b'u', b't', b'u', b'b', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 22, // CNAME
        10, b'y', b'o', b'u', b't', b'u', b'b', b'e', b'-', b'u', b'i', 1, b'l', 6, b'g', b'o', b'o', b'g', b'l',
        b'e', 0xc0, 0x18, //
        0xc0, 0x2d, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 142, 250, 69, 206, // A
    ];

    #[test]
    fn dns_answer_names_the_address_for_later_connections() {
        let mut ev = Evidence::default();
        let t = Instant::now();
        ev.add_dns(DNS_RESPONSE, t);
        let remote: IpAddr = "142.250.69.206".parse().unwrap();
        let local = ("192.168.0.2".parse().unwrap(), Some(50000));
        let h = ev.hostname(local, (remote, Some(443)), t + Duration::from_secs(1)).unwrap();
        assert_eq!(h.name, "www.youtube.com");
        assert_eq!(h.source, HostnameSource::Dns);
        assert_eq!(h.aliases, vec!["youtube-ui.l.google.com".to_string()]);
        // an answer seen long after the connection started is not evidence for it
        let mut late = Evidence::default();
        late.add_dns(DNS_RESPONSE, t + Duration::from_secs(60));
        assert!(late.hostname(local, (remote, Some(443)), t).is_none());
    }

    fn client_hello(name: &str, ech: bool) -> Vec<u8> {
        let mut ext = Vec::new();
        let n = name.as_bytes();
        let list_len = n.len() + 3;
        ext.extend_from_slice(&[0, 0]);
        ext.extend_from_slice(&u16::try_from(list_len + 2).unwrap().to_be_bytes());
        ext.extend_from_slice(&u16::try_from(list_len).unwrap().to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&u16::try_from(n.len()).unwrap().to_be_bytes());
        ext.extend_from_slice(n);
        if ech {
            ext.extend_from_slice(&[0xfe, 0x0d, 0, 1, 0]);
        }
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0; 32]); // random
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]); // session id, 1 suite, null compression
        body.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&ext);
        let mut hs = vec![1, 0];
        hs.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 3, 1];
        rec.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn sni_is_reassembled_across_segments_and_ech_is_not_trusted() {
        let local: IpAddr = "192.168.0.2".parse().unwrap();
        let remote: IpAddr = "151.101.1.140".parse().unwrap();
        let key = (local, 50001, remote, 443);
        let hello = client_hello("www.reddit.com", false);
        let mut ev = Evidence::default();
        let t = Instant::now();
        ev.add_tls(key, &hello[..20], t);
        ev.add_tls(key, &hello[20..], t);
        let h = ev.hostname((local, Some(50001)), (remote, Some(443)), t).unwrap();
        assert_eq!((h.name.as_str(), h.source), ("www.reddit.com", HostnameSource::Tls));

        let key2 = (local, 50002, remote, 443);
        ev.add_tls(key2, &client_hello("cloudflare-ech.com", true), t);
        assert!(ev.hostname((local, Some(50002)), (remote, Some(443)), t).is_none());
        assert_eq!(ev.handshake((local, Some(50002)), (remote, Some(443))), Some(&Handshake::Encrypted));
    }

    #[test]
    fn quic_client_hello_is_reassembled_from_two_initials() {
        let hello = client_hello("rr1---sn-abc.googlevideo.com", false);
        let msg = &hello[5..]; // handshake message without the TLS record header
        let two = |v: usize| [0x40 | u8::try_from(v >> 8).unwrap(), u8::try_from(v & 0xff).unwrap()];
        let crypto = |offset: usize, data: &[u8]| [&[0x06][..], &two(offset), &two(data.len()), data].concat();
        let split = msg.len() / 2;
        let dcid = [9, 8, 7, 6, 5, 4, 3, 2];
        // second half first: reordering happens in practice
        let p2 = crate::backend::quic::tests::protect(&dcid, 1, &crypto(split, &msg[split..]));
        let p1 = crate::backend::quic::tests::protect(&dcid, 0, &crypto(0, &msg[..split]));
        let local: IpAddr = "192.168.0.2".parse().unwrap();
        let remote: IpAddr = "142.250.69.206".parse().unwrap();
        let mut ev = Evidence::default();
        let t = Instant::now();
        ev.add_quic((local, 50003, remote, 443), &p2, t);
        assert!(ev.handshake((local, Some(50003)), (remote, Some(443))).is_none());
        ev.add_quic((local, 50003, remote, 443), &p1, t);
        let h = ev.hostname((local, Some(50003)), (remote, Some(443)), t).unwrap();
        assert_eq!((h.name.as_str(), h.source), ("rr1---sn-abc.googlevideo.com", HostnameSource::Quic));

        // a lone first half never completes and is reported as incomplete after the timeout
        ev.add_quic((local, 50004, remote, 443), &p1, t);
        ev.prune(t + PENDING_TIMEOUT + Duration::from_secs(61));
        assert_eq!(ev.handshake((local, Some(50004)), (remote, Some(443))), Some(&Handshake::Incomplete));
        // unknown versions are reported, not guessed
        ev.add_quic((local, 50005, remote, 443), &[0xc0, 0xfa, 0xce, 0xb0, 0x0c, 0, 0, 0], t);
        assert_eq!(
            ev.handshake((local, Some(50005)), (remote, Some(443))),
            Some(&Handshake::UnsupportedQuic(0xface_b00c))
        );
    }

    /// Ethernet + IPv6 (no extension headers) + UDP or TCP frame.
    fn v6_frame(src: Ipv6Addr, dst: Ipv6Addr, udp: bool, ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
        let mut l4 = Vec::new();
        l4.extend_from_slice(&ports.0.to_be_bytes());
        l4.extend_from_slice(&ports.1.to_be_bytes());
        if udp {
            l4.extend_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
            l4.extend_from_slice(&[0, 0]);
        } else {
            l4.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
        }
        l4.extend_from_slice(payload);
        let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x86, 0xdd, 0x60, 0, 0, 0];
        f.extend_from_slice(&u16::try_from(l4.len()).unwrap().to_be_bytes());
        f.extend_from_slice(&[if udp { 17 } else { 6 }, 64]);
        f.extend_from_slice(&src.octets());
        f.extend_from_slice(&dst.octets());
        f.extend_from_slice(&l4);
        f
    }

    #[test]
    fn ipv6_dns_tls_and_quic_evidence_names_connections() {
        let local: Ipv6Addr = "2001:db8:aa::2".parse().unwrap();
        let resolver: Ipv6Addr = "2001:db8:53::53".parse().unwrap();
        let server: Ipv6Addr = "2a00:1450:4001:80b::200e".parse().unwrap();
        let other: Ipv6Addr = "2606:4700::6810:84e5".parse().unwrap();
        let (l, srv, oth) = (IpAddr::V6(local), IpAddr::V6(server), IpAddr::V6(other));
        let t = Instant::now();
        let mut ev = Evidence::default();

        // AAAA answer for v6.example.com
        let mut dns = vec![0x12, 0x35, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        dns.extend_from_slice(b"\x02v6\x07example\x03com\x00\x00\x1c\x00\x01");
        dns.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        dns.extend_from_slice(&server.octets());
        ev.add_dns(&dns, t);
        let h = ev.hostname((l, Some(50010)), (srv, Some(443)), t).unwrap();
        assert_eq!((h.name.as_str(), h.source), ("v6.example.com", HostnameSource::Dns));

        // TLS ClientHello over IPv6, to a server DNS said nothing about
        ev.add_tls((l, 50011, oth, 443), &client_hello("tls6.example.org", false), t);
        let h = ev.hostname((l, Some(50011)), (oth, Some(443)), t).unwrap();
        assert_eq!((h.name.as_str(), h.source), ("tls6.example.org", HostnameSource::Tls));

        // QUIC Initial over IPv6
        let hello = client_hello("quic6.example.net", false);
        let msg = &hello[5..];
        let two = |v: usize| [0x40 | u8::try_from(v >> 8).unwrap(), u8::try_from(v & 0xff).unwrap()];
        let crypto = [&[0x06][..], &two(0), &two(msg.len()), msg].concat();
        let quic = crate::backend::quic::tests::protect(&[1, 2, 3, 4, 5, 6, 7, 8], 0, &crypto);
        ev.add_quic((l, 50012, oth, 443), &quic, t);
        let h = ev.hostname((l, Some(50012)), (oth, Some(443)), t).unwrap();
        assert_eq!((h.name.as_str(), h.source), ("quic6.example.net", HostnameSource::Quic));

        // the capture filter passes the IPv6 forms of all three and drops other traffic
        let cap = pcap::Capture::dead(Linktype::ETHERNET).unwrap();
        let bpf = cap.compile(EVIDENCE_FILTER, true).unwrap();
        assert!(bpf.filter(&v6_frame(resolver, local, true, (53, 50013), &dns)));
        assert!(bpf.filter(&v6_frame(local, other, false, (50011, 443), &client_hello("a.b", false))));
        assert!(bpf.filter(&v6_frame(local, other, true, (50012, 443), &quic)));
        assert!(!bpf.filter(&v6_frame(local, other, true, (50012, 443), &[0x40, 1, 2, 3])));
        assert!(!bpf.filter(&v6_frame(local, other, true, (50014, 123), &[0; 48])));
        // and the capture thread's slicer reads the same frames as IPv6
        let f = v6_frame(local, other, true, (50012, 443), &quic);
        let sliced = LaxSlicedPacket::from_ethernet(&f).unwrap();
        assert!(matches!(sliced.net, Some(LaxNetSlice::Ipv6(_))));
        assert!(matches!(sliced.transport, Some(TransportSlice::Udp(_))));
    }
}

/// Live check: `cargo test --release -p sniffnet --lib evidence_live -- --ignored --nocapture`
/// captures for 45 s on the default interface and prints what each handshake revealed.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::print_stdout)]
mod evidence_live {
    use super::*;

    #[test]
    #[ignore = "captures live traffic"]
    fn evidence_live() {
        let device = crate::backend::default_device().unwrap();
        let ev = Arc::new(Mutex::new(Evidence::default()));
        start(device.to_pcap_device(), ev.clone(), Arc::default(), Arc::default()).unwrap();
        thread::sleep(Duration::from_secs(45));
        let mut ev = ev.lock().unwrap();
        ev.prune(Instant::now() + Duration::from_secs(61));
        let mut counts: HashMap<String, usize> = HashMap::new();
        for ((_, _, server, _), (h, is_quic, _)) in &ev.handshakes {
            let transport = if *is_quic { "quic" } else { "tls" };
            let label = match h {
                Handshake::Name(n, ech) => format!("{transport} name {n} ech={ech}"),
                other => format!("{transport} {other:?}"),
            };
            println!("{server} {label}");
            *counts.entry(format!("{transport} {}", label.split(' ').nth(1).unwrap())).or_default() += 1;
        }
        println!("dns addresses: {}; outcomes: {counts:?}", ev.dns.len());
    }
}
