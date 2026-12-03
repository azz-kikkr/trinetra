//! Header decoding: one captured frame becomes protocol metadata plus the raw bytes of its
//! headers. Everything after the last decoded header (the payload) is read only to extract
//! DNS, TLS and QUIC handshake metadata and is never kept.
//!
//! Parsing reuses `etherparse` (link, IP, transport), `simple-dns`, `tls-parser` and the
//! QUIC Initial decoder in `backend::quic`. Malformed or truncated input never panics; it is
//! flagged in [`Decoded::issues`].

use etherparse::{
    EtherType, LaxPacketHeaders, LaxPayloadSlice, LinkExtHeader, LinkHeader, NetHeaders, TcpOptionElement,
    TransportHeader,
};
use simple_dns::rdata::RData;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tls_parser::{
    TlsExtension, TlsMessage, TlsMessageHandshake, parse_tls_extensions, parse_tls_plaintext,
};

use crate::backend::quic::{self, Initial};

/// Most header bytes kept per packet for the hex view; longer header chains are clipped.
pub const MAX_HEADER_BYTES: usize = 256;
const MAX_DNS_RECORDS: usize = 16;
const MAX_NAME_LEN: usize = 255;
const MAX_ALPN: usize = 8;

// Issue flags
pub const ISSUE_TRUNCATED: u16 = 1; // captured length < wire length
pub const ISSUE_MALFORMED: u16 = 1 << 1; // a header failed to parse
pub const ISSUE_FRAGMENT: u16 = 1 << 2; // IP fragment: transport not decodable from this frame
pub const ISSUE_IP_INCOMPLETE: u16 = 1 << 3; // IP length says more bytes than captured
pub const ISSUE_HEADERS_CLIPPED: u16 = 1 << 4; // header bytes longer than MAX_HEADER_BYTES
pub const ISSUE_UNKNOWN_LINK: u16 = 1 << 5; // link type not decodable

// TCP flag bits as on the wire (low 9 bits of the offset/flags word)
pub const TCP_FIN: u16 = 0x001;
pub const TCP_SYN: u16 = 0x002;
pub const TCP_RST: u16 = 0x004;
pub const TCP_PSH: u16 = 0x008;
pub const TCP_ACK: u16 = 0x010;
pub const TCP_URG: u16 = 0x020;
pub const TCP_ECE: u16 = 0x040;
pub const TCP_CWR: u16 = 0x080;
pub const TCP_NS: u16 = 0x100;

/// Link types the decoder understands (pcap `DLT_*` values).
pub const DLT_NULL: i32 = 0;
pub const DLT_EN10MB: i32 = 1;
pub const DLT_RAW: i32 = 12;
pub const DLT_LOOP: i32 = 108;
pub const DLT_LINUX_SLL: i32 = 113;
pub const DLT_IPV4: i32 = 228;
pub const DLT_IPV6: i32 = 229;
pub const DLT_LINUX_SLL2: i32 = 276;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Link {
    Ethernet { src: [u8; 6], dst: [u8; 6], ether_type: u16 },
    LinuxSll { protocol: u16, header_len: usize },
    Null { family: u32 },
    Raw,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vlan {
    pub id: u16,
    pub pcp: u8,
    pub dei: bool,
    pub ether_type: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv6Fragment {
    pub offset: u16,
    pub more: bool,
    pub id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Net {
    V4 {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        header_len: u16,
        dscp: u8,
        ecn: u8,
        total_len: u16,
        id: u16,
        dont_fragment: bool,
        more_fragments: bool,
        fragment_offset: u16,
        ttl: u8,
        protocol: u8,
        checksum: u16,
        options_len: u16,
    },
    V6 {
        src: Ipv6Addr,
        dst: Ipv6Addr,
        header_len: u16,
        traffic_class: u8,
        flow_label: u32,
        payload_len: u16,
        next_header: u8,
        hop_limit: u8,
        /// Extension headers present, in order
        extensions: Vec<&'static str>,
        fragment: Option<Ipv6Fragment>,
        /// Upper-layer protocol after the extension headers
        protocol: u8,
    },
    Arp {
        operation: u16,
        sender: Option<Ipv4Addr>,
        target: Option<Ipv4Addr>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpOpt {
    Nop,
    Mss(u16),
    WindowScale(u8),
    SackPermitted,
    Sack(Vec<(u32, u32)>),
    Timestamp(u32, u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tcp {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub header_len: u16,
    pub flags: u16,
    pub window: u16,
    pub checksum: u16,
    pub urgent: u16,
    pub options: Vec<TcpOpt>,
    /// Options area present but not fully decodable
    pub options_error: bool,
    /// Segment payload length from the IP length fields (`None` when they are unusable, e.g.
    /// zero because of segmentation offload); falls back to the captured length.
    pub segment_len: u32,
}

impl Tcp {
    #[must_use]
    pub fn has(&self, flag: u16) -> bool {
        self.flags & flag != 0
    }

    #[must_use]
    pub fn window_scale(&self) -> Option<u8> {
        self.options.iter().find_map(|o| match o {
            TcpOpt::WindowScale(s) => Some(*s),
            _ => None,
        })
    }

    #[must_use]
    pub fn mss(&self) -> Option<u16> {
        self.options.iter().find_map(|o| match o {
            TcpOpt::Mss(s) => Some(*s),
            _ => None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transport {
    Tcp(Tcp),
    Udp { src_port: u16, dst_port: u16, length: u16, checksum: u16 },
    Icmp { v6: bool, kind: u8, code: u8, checksum: u16 },
    Igmp { kind: u8 },
    /// IP payload of a protocol without a decoder here (or a fragment)
    Other { protocol: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub kind: String,
    pub ttl: u32,
    pub data: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dns {
    pub id: u16,
    pub response: bool,
    pub opcode: String,
    pub rcode: String,
    pub questions: Vec<(String, String)>,
    pub answers: Vec<DnsRecord>,
    pub answer_count: usize,
    pub authority_count: usize,
    pub additional_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Hello {
    /// 1 = `ClientHello`, 2 = `ServerHello`, other handshake types by number
    pub handshake_type: u8,
    pub legacy_version: u16,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub supported_versions: Vec<u16>,
    pub cipher_suites: usize,
    /// `ServerHello` only
    pub cipher: Option<u16>,
    pub ech: bool,
    /// The message continues in later segments; fields above may be missing
    pub partial: bool,
    /// The message was cut by the capture's snapshot length (not by segmentation)
    pub cut: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tls {
    pub record_type: u8,
    pub record_version: u16,
    pub record_len: u16,
    pub hello: Option<Hello>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quic {
    pub long_header: bool,
    pub version: Option<u32>,
    pub packet_type: &'static str,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    pub hello: Option<Hello>,
    /// Why the Initial's `ClientHello` could not be read, when it couldn't
    pub note: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppProto {
    Dns(Dns),
    Tls(Tls),
    Quic(Quic),
}

/// Byte range of one decoded layer within the retained header bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub layer: &'static str,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Decoded {
    pub link: Option<Link>,
    pub vlans: Vec<Vlan>,
    pub net: Option<Net>,
    pub transport: Option<Transport>,
    pub app: Option<AppProto>,
    /// Offset where the payload starts (end of the last decoded header), within the capture
    pub headers_end: usize,
    /// Captured payload bytes that were read for metadata and then discarded
    pub payload_captured: usize,
    pub issues: u16,
    /// Reason a header failed to parse
    pub error: Option<String>,
    pub ranges: Vec<Range>,
}

impl Decoded {
    #[must_use]
    pub fn src_ip(&self) -> Option<IpAddr> {
        match self.net.as_ref()? {
            Net::V4 { src, .. } => Some(IpAddr::V4(*src)),
            Net::V6 { src, .. } => Some(IpAddr::V6(*src)),
            Net::Arp { sender, .. } => sender.map(IpAddr::V4),
        }
    }

    #[must_use]
    pub fn dst_ip(&self) -> Option<IpAddr> {
        match self.net.as_ref()? {
            Net::V4 { dst, .. } => Some(IpAddr::V4(*dst)),
            Net::V6 { dst, .. } => Some(IpAddr::V6(*dst)),
            Net::Arp { target, .. } => target.map(IpAddr::V4),
        }
    }

    #[must_use]
    pub fn ports(&self) -> Option<(u16, u16)> {
        match self.transport.as_ref()? {
            Transport::Tcp(t) => Some((t.src_port, t.dst_port)),
            Transport::Udp { src_port, dst_port, .. } => Some((*src_port, *dst_port)),
            _ => None,
        }
    }

    #[must_use]
    pub fn tcp(&self) -> Option<&Tcp> {
        match self.transport.as_ref()? {
            Transport::Tcp(t) => Some(t),
            _ => None,
        }
    }

    #[must_use]
    pub fn is_udp(&self) -> bool {
        matches!(self.transport, Some(Transport::Udp { .. }))
    }

    /// UDP payload length from the UDP length field.
    #[must_use]
    pub fn udp_payload_len(&self) -> Option<u16> {
        match self.transport.as_ref()? {
            Transport::Udp { length, .. } => Some(length.saturating_sub(8)),
            _ => None,
        }
    }

    /// Highest decoded protocol, as shown in the packet table.
    #[must_use]
    pub fn protocol(&self) -> &'static str {
        match (&self.app, &self.transport, &self.net) {
            (Some(AppProto::Dns(_)), ..) => "DNS",
            (Some(AppProto::Tls(_)), ..) => "TLS",
            (Some(AppProto::Quic(_)), ..) => "QUIC",
            (_, Some(Transport::Tcp(_)), _) => "TCP",
            (_, Some(Transport::Udp { .. }), _) => "UDP",
            (_, Some(Transport::Icmp { v6: false, .. }), _) => "ICMP",
            (_, Some(Transport::Icmp { v6: true, .. }), _) => "ICMPv6",
            (_, Some(Transport::Igmp { .. }), _) => "IGMP",
            (_, _, Some(Net::V4 { .. })) => "IPv4",
            (_, _, Some(Net::V6 { .. })) => "IPv6",
            (_, _, Some(Net::Arp { .. })) => "ARP",
            _ if self.link.is_some() => "Ethernet",
            _ => "Unknown",
        }
    }

    /// Approximate heap usage, for the ring's byte cap.
    #[must_use]
    pub fn heap_size(&self) -> usize {
        let mut n = self.vlans.len() * std::mem::size_of::<Vlan>() + self.ranges.len() * std::mem::size_of::<Range>();
        n += self.error.as_ref().map_or(0, String::len);
        if let Some(Transport::Tcp(t)) = &self.transport {
            n += t.options.len() * std::mem::size_of::<TcpOpt>() + 32;
        }
        if let Some(Net::V6 { extensions, .. }) = &self.net {
            n += extensions.len() * 16;
        }
        n += match &self.app {
            Some(AppProto::Dns(d)) => {
                d.questions.iter().map(|(a, b)| a.len() + b.len() + 48).sum::<usize>()
                    + d.answers.iter().map(|r| r.name.len() + r.kind.len() + r.data.len() + 80).sum::<usize>()
                    + 64
            }
            Some(AppProto::Tls(t)) => t.hello.as_ref().map_or(0, hello_size),
            Some(AppProto::Quic(q)) => q.dcid.len() + q.scid.len() + q.hello.as_ref().map_or(0, hello_size) + 48,
            None => 0,
        };
        n
    }
}

fn hello_size(h: &Hello) -> usize {
    std::mem::size_of::<Hello>()
        + h.sni.as_ref().map_or(0, String::len)
        + h.alpn.iter().map(|a| a.len() + 24).sum::<usize>()
        + h.supported_versions.len() * 2
}

/// Decodes a frame. `wire_len` is the original length on the wire (may exceed `data.len()`).
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn decode(data: &[u8], wire_len: u32, link_type: i32) -> Decoded {
    let mut d = Decoded::default();
    if u32::try_from(data.len()).map_or(true, |l| l < wire_len) {
        d.issues |= ISSUE_TRUNCATED;
    }
    let (headers, link_len) = match link_type {
        DLT_EN10MB => (LaxPacketHeaders::from_ethernet(data).map_err(|e| e.to_string()), 0),
        DLT_RAW | DLT_IPV4 | DLT_IPV6 => {
            d.link = Some(Link::Raw);
            (LaxPacketHeaders::from_ip(data).map_err(|e| e.to_string()), 0)
        }
        DLT_NULL | DLT_LOOP => {
            if data.len() <= 4 {
                d.issues |= ISSUE_MALFORMED;
                d.error = Some("Loopback header shorter than 4 bytes".into());
                return d;
            }
            let le = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            let family = if le < 256 { le } else { u32::from_be_bytes([data[0], data[1], data[2], data[3]]) };
            d.link = Some(Link::Null { family });
            (LaxPacketHeaders::from_ip(&data[4..]).map_err(|e| e.to_string()), 4)
        }
        DLT_LINUX_SLL | DLT_LINUX_SLL2 => {
            let v1 = link_type == DLT_LINUX_SLL;
            let hl = if v1 { 16 } else { 20 };
            if data.len() <= hl {
                d.issues |= ISSUE_MALFORMED;
                d.error = Some("Linux cooked header truncated".into());
                return d;
            }
            let protocol = if v1 {
                u16::from_be_bytes([data[14], data[15]])
            } else {
                u16::from_be_bytes([data[0], data[1]])
            };
            d.link = Some(Link::LinuxSll { protocol, header_len: hl });
            (Ok(LaxPacketHeaders::from_ether_type(EtherType(protocol), &data[hl..])), hl)
        }
        _ => {
            d.issues |= ISSUE_UNKNOWN_LINK;
            d.error = Some(format!("Link type {link_type} isn't decoded"));
            return d;
        }
    };
    let h = match headers {
        Ok(h) => h,
        Err(e) => {
            d.issues |= ISSUE_MALFORMED;
            d.error = Some(e);
            return d;
        }
    };
    if let Some((err, layer)) = &h.stop_err {
        d.issues |= ISSUE_MALFORMED;
        d.error = Some(format!("{layer:?}: {err}"));
    }
    let mut off = link_len;
    if let Some(LinkHeader::Ethernet2(e)) = &h.link {
        d.link = Some(Link::Ethernet { src: e.source, dst: e.destination, ether_type: e.ether_type.0 });
        off += e.header_len();
    }
    if off > 0 {
        d.ranges.push(Range { layer: "link", start: 0, end: off });
    }
    for ext in &h.link_exts {
        if let LinkExtHeader::Vlan(v) = ext {
            d.vlans.push(Vlan {
                id: v.vlan_id.value(),
                pcp: v.pcp.value(),
                dei: v.drop_eligible_indicator,
                ether_type: v.ether_type.0,
            });
        }
        d.ranges.push(Range { layer: "vlan", start: off, end: off + ext.header_len() });
        off += ext.header_len();
    }
    let ip_payload = match &h.payload {
        LaxPayloadSlice::Ip(p) => Some(p),
        _ => None,
    };
    if let Some(net) = &h.net {
        let start = off;
        off += net.header_len();
        d.ranges.push(Range { layer: if matches!(net, NetHeaders::Arp(_)) { "arp" } else { "ip" }, start, end: off });
        d.net = Some(net_of(net, &mut d.issues));
    }
    if let Some(p) = ip_payload {
        if let Some(Net::V6 { protocol, .. }) = d.net.as_mut() {
            *protocol = p.ip_number.0;
        }
        if p.incomplete {
            d.issues |= ISSUE_IP_INCOMPLETE;
        }
        if p.fragmented {
            d.issues |= ISSUE_FRAGMENT;
            d.transport = Some(Transport::Other { protocol: p.ip_number.0 });
        } else if h.transport.is_none() && h.stop_err.is_none() {
            d.transport = Some(Transport::Other { protocol: p.ip_number.0 });
        }
    }
    let payload = h.payload.slice();
    if let Some(t) = &h.transport {
        let start = off;
        off += t.header_len();
        d.ranges.push(Range { layer: "transport", start, end: off });
        d.transport = Some(transport_of(t, data, start, d.net.as_ref(), payload.len()));
    }
    if let (Some(Net::V6 { protocol, .. }), Some(t)) = (d.net.as_mut(), &h.transport) {
        *protocol = match t {
            TransportHeader::Tcp(_) => 6,
            TransportHeader::Udp(_) => 17,
            TransportHeader::Icmpv6(_) => 58,
            TransportHeader::Icmpv4(_) => 1,
            TransportHeader::Igmp(_) => 2,
        };
    }
    d.headers_end = off.min(data.len());
    d.payload_captured = data.len() - d.headers_end;
    if d.headers_end > MAX_HEADER_BYTES {
        d.issues |= ISSUE_HEADERS_CLIPPED;
    }
    d.app = app_of(&d, &h.payload);
    if d.issues & ISSUE_TRUNCATED != 0 {
        match d.app.as_mut() {
            Some(AppProto::Tls(Tls { hello: Some(hello), .. })) if hello.partial => hello.cut = true,
            Some(AppProto::Quic(q)) if q.hello.is_none() && q.note.is_some() => {
                q.note = Some("Initial cut by the capture's snapshot length; it can't be decrypted");
            }
            _ => {}
        }
    }
    d
}

fn net_of(net: &NetHeaders, issues: &mut u16) -> Net {
    match net {
        NetHeaders::Ipv4(ip, exts) => {
            let frag = ip.fragment_offset.value();
            if ip.more_fragments || frag != 0 {
                *issues |= ISSUE_FRAGMENT;
            }
            Net::V4 {
                src: Ipv4Addr::from(ip.source),
                dst: Ipv4Addr::from(ip.destination),
                header_len: u16::try_from(ip.header_len() + exts.header_len()).unwrap_or(u16::MAX),
                dscp: ip.dscp.value(),
                ecn: ip.ecn.value(),
                total_len: ip.total_len,
                id: ip.identification,
                dont_fragment: ip.dont_fragment,
                more_fragments: ip.more_fragments,
                fragment_offset: frag,
                ttl: ip.time_to_live,
                protocol: ip.protocol.0,
                checksum: ip.header_checksum,
                options_len: u16::try_from(ip.options.len()).unwrap_or(u16::MAX),
            }
        }
        NetHeaders::Ipv6(ip, exts) => {
            let mut extensions = Vec::new();
            if exts.hop_by_hop_options.is_some() {
                extensions.push("Hop-by-hop options");
            }
            if exts.destination_options.is_some() {
                extensions.push("Destination options");
            }
            if exts.routing.is_some() {
                extensions.push("Routing");
            }
            if exts.fragment.is_some() {
                extensions.push("Fragment");
            }
            if exts.auth.is_some() {
                extensions.push("Authentication");
            }
            let fragment = exts.fragment.as_ref().map(|f| Ipv6Fragment {
                offset: f.fragment_offset.value(),
                more: f.more_fragments,
                id: f.identification,
            });
            if fragment.as_ref().is_some_and(|f| f.more || f.offset != 0) {
                *issues |= ISSUE_FRAGMENT;
            }
            let protocol = ip.next_header.0;
            Net::V6 {
                src: Ipv6Addr::from(ip.source),
                dst: Ipv6Addr::from(ip.destination),
                header_len: u16::try_from(40 + exts.header_len()).unwrap_or(u16::MAX),
                traffic_class: ip.traffic_class,
                flow_label: ip.flow_label.value(),
                payload_len: ip.payload_length,
                next_header: ip.next_header.0,
                hop_limit: ip.hop_limit,
                extensions,
                fragment,
                protocol,
            }
        }
        NetHeaders::Arp(arp) => {
            let (sender, target) = arp
                .try_eth_ipv4()
                .map_or((None, None), |a| (Some(Ipv4Addr::from(a.sender_ipv4)), Some(Ipv4Addr::from(a.target_ipv4))));
            Net::Arp { operation: arp.operation.0, sender, target }
        }
    }
}

fn transport_of(t: &TransportHeader, data: &[u8], start: usize, net: Option<&Net>, captured_payload: usize) -> Transport {
    match t {
        TransportHeader::Tcp(tcp) => {
            let mut options = Vec::new();
            let mut options_error = false;
            for o in tcp.options.elements_iter() {
                match o {
                    Ok(TcpOptionElement::Noop) => options.push(TcpOpt::Nop),
                    Ok(TcpOptionElement::MaximumSegmentSize(m)) => options.push(TcpOpt::Mss(m)),
                    Ok(TcpOptionElement::WindowScale(s)) => options.push(TcpOpt::WindowScale(s)),
                    Ok(TcpOptionElement::SelectiveAcknowledgementPermitted) => options.push(TcpOpt::SackPermitted),
                    Ok(TcpOptionElement::SelectiveAcknowledgement(first, rest)) => {
                        let mut blocks = vec![first];
                        blocks.extend(rest.iter().flatten());
                        options.push(TcpOpt::Sack(blocks));
                    }
                    Ok(TcpOptionElement::Timestamp(a, b)) => options.push(TcpOpt::Timestamp(a, b)),
                    Err(_) => {
                        options_error = true;
                        break;
                    }
                }
            }
            let header_len = u16::try_from(tcp.header_len()).unwrap_or(u16::MAX);
            let from_ip = match net {
                Some(Net::V4 { total_len, header_len: ihl, .. }) if *total_len > 0 => {
                    total_len.checked_sub(*ihl).and_then(|l| l.checked_sub(header_len)).map(u32::from)
                }
                Some(Net::V6 { payload_len, header_len: hl, .. }) if *payload_len > 0 => (payload_len + 40)
                    .checked_sub(*hl)
                    .and_then(|l| l.checked_sub(header_len))
                    .map(u32::from),
                _ => None,
            };
            let mut flags = 0;
            for (set, bit) in [
                (tcp.fin, TCP_FIN),
                (tcp.syn, TCP_SYN),
                (tcp.rst, TCP_RST),
                (tcp.psh, TCP_PSH),
                (tcp.ack, TCP_ACK),
                (tcp.urg, TCP_URG),
                (tcp.ece, TCP_ECE),
                (tcp.cwr, TCP_CWR),
                (tcp.ns, TCP_NS),
            ] {
                if set {
                    flags |= bit;
                }
            }
            Transport::Tcp(Tcp {
                src_port: tcp.source_port,
                dst_port: tcp.destination_port,
                seq: tcp.sequence_number,
                ack: tcp.acknowledgment_number,
                header_len,
                flags,
                window: tcp.window_size,
                checksum: tcp.checksum,
                urgent: tcp.urgent_pointer,
                options,
                options_error,
                segment_len: from_ip.unwrap_or_else(|| u32::try_from(captured_payload).unwrap_or(u32::MAX)),
            })
        }
        TransportHeader::Udp(u) => Transport::Udp {
            src_port: u.source_port,
            dst_port: u.destination_port,
            length: u.length,
            checksum: u.checksum,
        },
        TransportHeader::Icmpv4(_) | TransportHeader::Icmpv6(_) => {
            let kind = data.get(start).copied().unwrap_or_default();
            let code = data.get(start + 1).copied().unwrap_or_default();
            let checksum = match t {
                TransportHeader::Icmpv4(i) => i.checksum,
                TransportHeader::Icmpv6(i) => i.checksum,
                _ => 0,
            };
            Transport::Icmp { v6: matches!(t, TransportHeader::Icmpv6(_)), kind, code, checksum }
        }
        TransportHeader::Igmp(_) => Transport::Igmp { kind: data.get(start).copied().unwrap_or_default() },
    }
}

fn app_of(d: &Decoded, payload: &LaxPayloadSlice<'_>) -> Option<AppProto> {
    let (sp, dp) = d.ports()?;
    match payload {
        LaxPayloadSlice::Udp { payload, .. } => {
            if is_dns_port(sp) || is_dns_port(dp) {
                return dns(payload).map(AppProto::Dns);
            }
            if sp == 443 || dp == 443 {
                return quic_of(payload).map(AppProto::Quic);
            }
            None
        }
        LaxPayloadSlice::Tcp { payload, .. } => {
            if (sp == 53 || dp == 53) && payload.len() > 2 {
                return dns(&payload[2..]).map(AppProto::Dns);
            }
            tls(payload).map(AppProto::Tls)
        }
        _ => None,
    }
}

fn is_dns_port(p: u16) -> bool {
    matches!(p, 53 | 5353 | 5355)
}

fn clip(mut s: String) -> String {
    if s.len() > MAX_NAME_LEN {
        let mut cut = MAX_NAME_LEN;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
    s
}

fn type_name<T: std::fmt::Debug>(t: &T) -> String {
    let s = format!("{t:?}");
    s.strip_prefix("TYPE(").and_then(|r| r.strip_suffix(')')).map_or(s.clone(), str::to_string)
}

fn dns(payload: &[u8]) -> Option<Dns> {
    let p = simple_dns::Packet::parse(payload).ok()?;
    let record = |rr: &simple_dns::ResourceRecord<'_>| {
        let data = match &rr.rdata {
            RData::A(a) => Ipv4Addr::from(a.address).to_string(),
            RData::AAAA(a) => Ipv6Addr::from(a.address).to_string(),
            RData::CNAME(c) => c.0.to_string(),
            RData::PTR(c) => c.0.to_string(),
            RData::NS(c) => c.0.to_string(),
            _ => String::new(),
        };
        DnsRecord {
            name: clip(rr.name.to_string()),
            kind: type_name(&rr.rdata.type_code()),
            ttl: rr.ttl,
            data: clip(data),
        }
    };
    Some(Dns {
        id: p.id(),
        response: p.has_flags(simple_dns::PacketFlag::RESPONSE),
        opcode: format!("{:?}", p.opcode()),
        rcode: format!("{:?}", p.rcode()),
        questions: p
            .questions
            .iter()
            .take(MAX_DNS_RECORDS)
            .map(|q| (clip(q.qname.to_string()), type_name(&q.qtype)))
            .collect(),
        answers: p.answers.iter().take(MAX_DNS_RECORDS).map(record).collect(),
        answer_count: p.answers.len(),
        authority_count: p.name_servers.len(),
        additional_count: p.additional_records.len(),
    })
}

/// TLS record header, plus hello metadata when the record starts a handshake.
fn tls(p: &[u8]) -> Option<Tls> {
    if p.len() < 5 || !(0x14..=0x18).contains(&p[0]) || p[1] != 3 || p[2] > 4 {
        return None;
    }
    let mut t = Tls {
        record_type: p[0],
        record_version: u16::from_be_bytes([p[1], p[2]]),
        record_len: u16::from_be_bytes([p[3], p[4]]),
        hello: None,
    };
    if p[0] == 0x16 && p.len() > 5 {
        t.hello = Some(hello_from_record(p).unwrap_or(Hello {
            handshake_type: p[5],
            partial: true,
            ..Hello::default()
        }));
    }
    Some(t)
}

fn hello_from_record(record: &[u8]) -> Option<Hello> {
    let (_, plain) = parse_tls_plaintext(record).ok()?;
    for msg in &plain.msg {
        let TlsMessage::Handshake(hs) = msg else { continue };
        match hs {
            TlsMessageHandshake::ClientHello(c) => {
                let mut h = Hello {
                    handshake_type: 1,
                    legacy_version: c.version.0,
                    cipher_suites: c.ciphers.len(),
                    ..Hello::default()
                };
                read_extensions(c.ext, &mut h);
                return Some(h);
            }
            TlsMessageHandshake::ServerHello(s) => {
                let mut h = Hello {
                    handshake_type: 2,
                    legacy_version: s.version.0,
                    cipher: Some(s.cipher.0),
                    ..Hello::default()
                };
                read_extensions(s.ext, &mut h);
                return Some(h);
            }
            _ => {}
        }
    }
    None
}

fn read_extensions(ext: Option<&[u8]>, h: &mut Hello) {
    let Some(Ok((_, exts))) = ext.map(parse_tls_extensions) else {
        return;
    };
    for e in &exts {
        match e {
            TlsExtension::SNI(names) => {
                h.sni = names.first().and_then(|(_, n)| std::str::from_utf8(n).ok()).map(|n| clip(n.to_lowercase()));
            }
            TlsExtension::ALPN(protos) => {
                h.alpn = protos.iter().take(MAX_ALPN).map(|p| clip(String::from_utf8_lossy(p).into_owned())).collect();
            }
            TlsExtension::SupportedVersions(v) => h.supported_versions = v.iter().take(16).map(|v| v.0).collect(),
            TlsExtension::Unknown(t, _) if t.0 == 0xfe0d => h.ech = true,
            _ => {}
        }
    }
}

fn quic_of(p: &[u8]) -> Option<Quic> {
    let b0 = *p.first()?;
    if b0 & 0x40 == 0 && b0 & 0x80 == 0 {
        return None; // fixed bit clear and short header: not QUIC-shaped
    }
    if b0 & 0x80 == 0 {
        return Some(Quic {
            long_header: false,
            version: None,
            packet_type: "1-RTT (short header)",
            dcid: Vec::new(),
            scid: Vec::new(),
            hello: None,
            note: None,
        });
    }
    if p.len() < 7 {
        return None;
    }
    let version = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    let dcid_len = usize::from(p[5]);
    let dcid = p.get(6..6 + dcid_len)?.to_vec();
    let scid_len = usize::from(*p.get(6 + dcid_len)?);
    let scid = p.get(7 + dcid_len..7 + dcid_len + scid_len)?.to_vec();
    let ty = (b0 >> 4) & 0x03;
    let v2 = version == 0x6b33_43cf;
    let packet_type = match (version == 0, v2, ty) {
        (true, ..) => "Version negotiation",
        (false, true, 1) | (false, false, 0) => "Initial",
        (false, true, 2) | (false, false, 1) => "0-RTT",
        (false, true, 3) | (false, false, 2) => "Handshake",
        _ => "Retry",
    };
    let mut q = Quic { long_header: true, version: Some(version), packet_type, dcid, scid, hello: None, note: None };
    if packet_type == "Initial" {
        match quic::decode(p) {
            Initial::Crypto(frames) => match hello_from_crypto(&frames) {
                Some(h) => q.hello = Some(h),
                None => q.note = Some("No complete ClientHello in this datagram (it may span several Initial packets)"),
            },
            Initial::UnsupportedVersion(_) => q.note = Some("QUIC version without a known Initial salt"),
            Initial::NotInitial => q.note = Some("Server Initial (its keys aren't derivable from public data)"),
            Initial::Malformed => q.note = Some("Initial could not be decrypted (server side, truncated or not QUIC)"),
        }
    }
    Some(q)
}

/// Reads a `ClientHello` from the contiguous start of the CRYPTO stream, if complete.
fn hello_from_crypto(frames: &[(u64, Vec<u8>)]) -> Option<Hello> {
    let mut sorted: Vec<&(u64, Vec<u8>)> = frames.iter().collect();
    sorted.sort_by_key(|f| f.0);
    let mut stream: Vec<u8> = Vec::new();
    for (off, bytes) in sorted {
        let off = usize::try_from(*off).ok()?;
        if off > stream.len() {
            break;
        }
        let end = off + bytes.len();
        if end > stream.len() {
            stream.extend_from_slice(&bytes[stream.len() - off..]);
        }
        if stream.len() > 16 * 1024 {
            return None;
        }
    }
    if stream.len() < 4 || stream[0] != 1 {
        return None;
    }
    let total = 4 + (usize::from(stream[1]) << 16 | usize::from(stream[2]) << 8 | usize::from(stream[3]));
    if stream.len() < total {
        return None;
    }
    let len = u16::try_from(total).ok()?;
    let mut record = vec![0x16, 3, 1];
    record.extend_from_slice(&len.to_be_bytes());
    record.extend_from_slice(&stream[..total]);
    hello_from_record(&record)
}

// ---------------------------------------------------------------------------------------------
// Presentation

#[must_use]
pub fn tcp_flags_text(flags: u16) -> String {
    let names = [
        (TCP_SYN, "SYN"),
        (TCP_FIN, "FIN"),
        (TCP_RST, "RST"),
        (TCP_PSH, "PSH"),
        (TCP_ACK, "ACK"),
        (TCP_URG, "URG"),
        (TCP_ECE, "ECE"),
        (TCP_CWR, "CWR"),
        (TCP_NS, "NS"),
    ];
    let set: Vec<&str> = names.iter().filter(|(b, _)| flags & b != 0).map(|(_, n)| *n).collect();
    if set.is_empty() { "none".into() } else { set.join(", ") }
}

#[must_use]
pub fn icmp_text(v6: bool, kind: u8, code: u8) -> String {
    let name = if v6 {
        match kind {
            1 => "Destination unreachable",
            2 => "Packet too big",
            3 => "Time exceeded",
            4 => "Parameter problem",
            128 => "Echo request",
            129 => "Echo reply",
            133 => "Router solicitation",
            134 => "Router advertisement",
            135 => "Neighbor solicitation",
            136 => "Neighbor advertisement",
            137 => "Redirect",
            143 => "Multicast listener report v2",
            _ => "",
        }
    } else {
        match kind {
            0 => "Echo reply",
            3 => "Destination unreachable",
            5 => "Redirect",
            8 => "Echo request",
            11 => "Time exceeded",
            12 => "Parameter problem",
            13 => "Timestamp",
            14 => "Timestamp reply",
            _ => "",
        }
    };
    if name.is_empty() { format!("Type {kind} code {code}") } else { format!("{name} (type {kind}, code {code})") }
}

fn tls_version_text(v: u16) -> String {
    match v {
        0x0300 => "SSL 3.0".into(),
        0x0301 => "TLS 1.0".into(),
        0x0302 => "TLS 1.1".into(),
        0x0303 => "TLS 1.2".into(),
        0x0304 => "TLS 1.3".into(),
        v if v & 0x0f0f == 0x0a0a => format!("GREASE 0x{v:04x}"),
        v => format!("0x{v:04x}"),
    }
}

fn hello_name(t: u8) -> String {
    match t {
        1 => "Client Hello".into(),
        2 => "Server Hello".into(),
        4 => "New Session Ticket".into(),
        8 => "Encrypted Extensions".into(),
        11 => "Certificate".into(),
        12 => "Server Key Exchange".into(),
        14 => "Server Hello Done".into(),
        16 => "Client Key Exchange".into(),
        20 => "Finished".into(),
        t => format!("Handshake type {t}"),
    }
}

fn record_name(t: u8) -> &'static str {
    match t {
        0x14 => "Change Cipher Spec",
        0x15 => "Alert",
        0x16 => "Handshake",
        0x17 => "Application Data",
        _ => "Heartbeat",
    }
}

fn hex_id(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// One-line summary for the packet table's Info column (raw fields only).
#[must_use]
pub fn info(d: &Decoded) -> String {
    let mut s = match (&d.app, &d.transport) {
        (Some(AppProto::Dns(dns)), _) => {
            let q = dns.questions.first().map_or_default(|(n, t)| format!(" {t} {n}"));
            let a: Vec<String> = dns.answers.iter().filter(|r| !r.data.is_empty()).take(3).map(|r| format!("{} {}", r.kind, r.data)).collect();
            format!(
                "{} 0x{:04x}{q}{}{}",
                if dns.response { "Response" } else { "Query" },
                dns.id,
                if a.is_empty() { String::new() } else { format!(" → {}", a.join(", ")) },
                if dns.rcode == "NoError" || !dns.response { String::new() } else { format!(" [{}]", dns.rcode) },
            )
        }
        (Some(AppProto::Tls(t)), _) => match &t.hello {
            Some(h) => {
                let mut s = hello_name(h.handshake_type);
                if let Some(n) = &h.sni {
                    let _ = write!(s, " SNI={n}");
                }
                if !h.alpn.is_empty() {
                    let _ = write!(s, " ALPN={}", h.alpn.join(","));
                }
                if h.cut {
                    s.push_str(" (cut by capture length)");
                } else if h.partial {
                    s.push_str(" (continues in later segments)");
                }
                s
            }
            None => format!("{} ({})", record_name(t.record_type), tls_version_text(t.record_version)),
        },
        (Some(AppProto::Quic(q)), _) => {
            let mut s = q.packet_type.to_string();
            if let Some(v) = q.version {
                let _ = write!(s, " v0x{v:08x}");
            }
            if !q.dcid.is_empty() {
                let _ = write!(s, " DCID={}", hex_id(&q.dcid));
            }
            if let Some(n) = q.hello.as_ref().and_then(|h| h.sni.as_ref()) {
                let _ = write!(s, " SNI={n}");
            }
            s
        }
        (None, Some(Transport::Tcp(t))) => format!(
            "{} → {} [{}] Seq={} Ack={} Win={} Len={}",
            t.src_port,
            t.dst_port,
            tcp_flags_text(t.flags),
            t.seq,
            t.ack,
            t.window,
            t.segment_len
        ),
        (None, Some(Transport::Udp { src_port, dst_port, length, .. })) => {
            format!("{src_port} → {dst_port} Len={}", length.saturating_sub(8))
        }
        (None, Some(Transport::Icmp { v6, kind, code, .. })) => icmp_text(*v6, *kind, *code),
        (None, Some(Transport::Igmp { kind })) => format!("IGMP type 0x{kind:02x}"),
        (None, Some(Transport::Other { protocol })) => format!("IP protocol {protocol}"),
        (None, None) => match &d.net {
            Some(Net::Arp { operation, sender, target }) => match (operation, sender, target) {
                (1, Some(s), Some(t)) => format!("Who has {t}? Tell {s}"),
                (2, Some(s), _) => format!("{s} is at (reply)"),
                (op, ..) => format!("ARP operation {op}"),
            },
            _ => String::new(),
        },
    };
    if d.issues & ISSUE_FRAGMENT != 0 {
        s.push_str(" [IP fragment]");
    }
    if d.issues & ISSUE_MALFORMED != 0 {
        s.push_str(" [Malformed]");
    }
    if d.issues & ISSUE_TRUNCATED != 0 {
        s.push_str(" [Truncated capture]");
    }
    s.trim().to_string()
}

/// One node of the protocol tree. Every node here is a raw field read from the packet.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Node {
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<Node>,
    /// Byte range within the retained header bytes, for the hex view
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range: Option<[usize; 2]>,
}

#[allow(clippy::needless_pass_by_value)]
fn n(name: &str, value: impl ToString) -> Node {
    Node { name: name.into(), value: value.to_string(), children: Vec::new(), range: None }
}

#[allow(clippy::needless_pass_by_value)]
fn group(name: &str, value: impl ToString, children: Vec<Node>, range: Option<Range>) -> Node {
    Node { name: name.into(), value: value.to_string(), children, range: range.map(|r| [r.start, r.end]) }
}

fn mac(m: [u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Protocol tree for the detail view.
#[must_use]
pub fn tree(d: &Decoded) -> Vec<Node> {
    let range = |layer: &str| d.ranges.iter().find(|r| r.layer == layer).copied();
    let mut out = Vec::new();
    match &d.link {
        Some(Link::Ethernet { src, dst, ether_type }) => out.push(group(
            "Ethernet II",
            format!("{} → {}", mac(*src), mac(*dst)),
            vec![n("Destination", mac(*dst)), n("Source", mac(*src)), n("EtherType", format!("0x{ether_type:04x}"))],
            range("link"),
        )),
        Some(Link::LinuxSll { protocol, header_len }) => out.push(group(
            "Linux cooked capture",
            format!("protocol 0x{protocol:04x}"),
            vec![n("Protocol", format!("0x{protocol:04x}")), n("Header length", header_len)],
            range("link"),
        )),
        Some(Link::Null { family }) => {
            out.push(group("Loopback", format!("family {family}"), vec![n("Address family", family)], range("link")));
        }
        Some(Link::Raw) => out.push(n("Raw IP", "no link-layer header")),
        None => {}
    }
    let vlan_ranges: Vec<Range> = d.ranges.iter().filter(|r| r.layer == "vlan").copied().collect();
    for (i, v) in d.vlans.iter().enumerate() {
        out.push(group(
            "802.1Q VLAN",
            format!("ID {}", v.id),
            vec![
                n("VLAN ID", v.id),
                n("Priority (PCP)", v.pcp),
                n("Drop eligible (DEI)", v.dei),
                n("EtherType", format!("0x{:04x}", v.ether_type)),
            ],
            vlan_ranges.get(i).copied(),
        ));
    }
    if let Some(net) = &d.net {
        out.push(net_node(net, range("ip").or(range("arp"))));
    }
    if let Some(t) = &d.transport {
        out.push(transport_node(t, range("transport")));
    }
    if let Some(a) = &d.app {
        out.push(app_node(a));
    }
    if d.payload_captured > 0 {
        out.push(n("Payload", format!("{} captured bytes read for metadata and discarded", d.payload_captured)));
    }
    let mut issues = Vec::new();
    for (bit, text) in [
        (ISSUE_TRUNCATED, "Frame captured partially (snapshot length)"),
        (ISSUE_MALFORMED, "A header could not be parsed"),
        (ISSUE_FRAGMENT, "IP fragment: upper layers are only in the first fragment"),
        (ISSUE_IP_INCOMPLETE, "IP length field exceeds the captured bytes"),
        (ISSUE_HEADERS_CLIPPED, "Header bytes longer than the retained 256 bytes"),
        (ISSUE_UNKNOWN_LINK, "Link type not decoded"),
    ] {
        if d.issues & bit != 0 {
            issues.push(n("Issue", text));
        }
    }
    if let Some(e) = &d.error {
        issues.push(n("Parser error", e));
    }
    if !issues.is_empty() {
        out.push(group("Problems", issues.len(), issues, None));
    }
    out
}

fn net_node(net: &Net, r: Option<Range>) -> Node {
    match net {
        Net::V4 {
            src,
            dst,
            header_len,
            dscp,
            ecn,
            total_len,
            id,
            dont_fragment,
            more_fragments,
            fragment_offset,
            ttl,
            protocol,
            checksum,
            options_len,
        } => group(
            "Internet Protocol version 4",
            format!("{src} → {dst}"),
            vec![
                n("Source", src),
                n("Destination", dst),
                n("Header length", format!("{header_len} bytes")),
                n("DSCP", dscp),
                n("ECN", ecn),
                n("Total length", total_len),
                n("Identification", format!("0x{id:04x} ({id})")),
                n("Don't fragment", dont_fragment),
                n("More fragments", more_fragments),
                n("Fragment offset", format!("{} bytes", u32::from(*fragment_offset) * 8)),
                n("Time to live", ttl),
                n("Protocol", protocol),
                n("Header checksum", format!("0x{checksum:04x} (not verified; offload may alter it)")),
                n("Options", format!("{options_len} bytes")),
            ],
            r,
        ),
        Net::V6 {
            src,
            dst,
            header_len,
            traffic_class,
            flow_label,
            payload_len,
            next_header,
            hop_limit,
            extensions,
            fragment,
            protocol,
        } => {
            let mut c = vec![
                n("Source", src),
                n("Destination", dst),
                n("Traffic class", format!("0x{traffic_class:02x}")),
                n("Flow label", format!("0x{flow_label:05x}")),
                n("Payload length", payload_len),
                n("Next header", next_header),
                n("Hop limit", hop_limit),
                n("Header length (with extensions)", format!("{header_len} bytes")),
            ];
            if !extensions.is_empty() {
                c.push(n("Extension headers", extensions.join(", ")));
            }
            if let Some(f) = fragment {
                c.push(group(
                    "Fragment",
                    format!("offset {}", u32::from(f.offset) * 8),
                    vec![n("Offset", format!("{} bytes", u32::from(f.offset) * 8)), n("More fragments", f.more), n("Identification", format!("0x{:08x}", f.id))],
                    None,
                ));
            }
            c.push(n("Upper-layer protocol", protocol));
            group("Internet Protocol version 6", format!("{src} → {dst}"), c, r)
        }
        Net::Arp { operation, sender, target } => group(
            "Address Resolution Protocol",
            match operation {
                1 => "request",
                2 => "reply",
                _ => "other",
            },
            vec![
                n("Operation", operation),
                n("Sender IP", sender.map_or("—".into(), |a| a.to_string())),
                n("Target IP", target.map_or("—".into(), |a| a.to_string())),
            ],
            r,
        ),
    }
}

fn transport_node(t: &Transport, r: Option<Range>) -> Node {
    match t {
        Transport::Tcp(t) => {
            let opts: Vec<Node> = t
                .options
                .iter()
                .map(|o| match o {
                    TcpOpt::Nop => n("No-operation", ""),
                    TcpOpt::Mss(m) => n("Maximum segment size", m),
                    TcpOpt::WindowScale(s) => n("Window scale", format!("{s} (multiply by {})", 1u32 << (*s).min(14))),
                    TcpOpt::SackPermitted => n("SACK permitted", ""),
                    TcpOpt::Sack(b) => n("SACK", b.iter().map(|(l, r)| format!("{l}-{r}")).collect::<Vec<_>>().join(", ")),
                    TcpOpt::Timestamp(a, b) => n("Timestamps", format!("TSval {a}, TSecr {b}")),
                })
                .collect();
            let mut c = vec![
                n("Source port", t.src_port),
                n("Destination port", t.dst_port),
                n("Sequence number (raw)", t.seq),
                n("Acknowledgment number (raw)", t.ack),
                n("Header length", format!("{} bytes", t.header_len)),
                n("Flags", format!("0x{:03x} ({})", t.flags, tcp_flags_text(t.flags))),
                n("Window (unscaled)", t.window),
                n("Checksum", format!("0x{:04x} (not verified; offload may alter it)", t.checksum)),
                n("Urgent pointer", t.urgent),
                n("Segment length", t.segment_len),
            ];
            if !opts.is_empty() || t.options_error {
                let count = opts.len();
                let mut g = group("Options", count, opts, None);
                if t.options_error {
                    g.children.push(n("Problem", "Options could not be fully decoded"));
                }
                c.push(g);
            }
            group("Transmission Control Protocol", format!("{} → {} [{}]", t.src_port, t.dst_port, tcp_flags_text(t.flags)), c, r)
        }
        Transport::Udp { src_port, dst_port, length, checksum } => group(
            "User Datagram Protocol",
            format!("{src_port} → {dst_port}"),
            vec![
                n("Source port", src_port),
                n("Destination port", dst_port),
                n("Length", length),
                n("Checksum", format!("0x{checksum:04x}")),
            ],
            r,
        ),
        Transport::Icmp { v6, kind, code, checksum } => group(
            if *v6 { "ICMPv6" } else { "ICMP" },
            icmp_text(*v6, *kind, *code),
            vec![n("Type", kind), n("Code", code), n("Checksum", format!("0x{checksum:04x}"))],
            r,
        ),
        Transport::Igmp { kind } => group("IGMP", format!("type 0x{kind:02x}"), vec![n("Type", format!("0x{kind:02x}"))], r),
        Transport::Other { protocol } => n("IP payload", format!("protocol {protocol}, not decoded")),
    }
}

fn hello_nodes(h: &Hello) -> Vec<Node> {
    let mut c = vec![n("Handshake type", hello_name(h.handshake_type))];
    if h.legacy_version != 0 {
        c.push(n("Legacy version", tls_version_text(h.legacy_version)));
    }
    if let Some(s) = &h.sni {
        c.push(n("Server name (SNI)", s));
    }
    if !h.alpn.is_empty() {
        c.push(n("ALPN", h.alpn.join(", ")));
    }
    if !h.supported_versions.is_empty() {
        c.push(n("Supported versions", h.supported_versions.iter().map(|v| tls_version_text(*v)).collect::<Vec<_>>().join(", ")));
    }
    if h.cipher_suites > 0 {
        c.push(n("Cipher suites offered", h.cipher_suites));
    }
    if let Some(cs) = h.cipher {
        c.push(n("Cipher suite selected", format!("0x{cs:04x}")));
    }
    if h.ech {
        c.push(n("Encrypted Client Hello", "present (the SNI shown is the outer name)"));
    }
    if h.cut {
        c.push(n("Note", "Message cut by the capture's snapshot length; later fields aren't available"));
    } else if h.partial {
        c.push(n("Note", "Message continues in later segments; not reassembled"));
    }
    c
}

fn app_node(a: &AppProto) -> Node {
    match a {
        AppProto::Dns(d) => {
            let mut c = vec![
                n("Transaction ID", format!("0x{:04x}", d.id)),
                n("Kind", if d.response { "response" } else { "query" }),
                n("Opcode", &d.opcode),
                n("Response code", &d.rcode),
            ];
            for (name, kind) in &d.questions {
                c.push(n("Question", format!("{kind} {name}")));
            }
            for r in &d.answers {
                c.push(n("Answer", format!("{} {} TTL {} {}", r.name, r.kind, r.ttl, r.data)));
            }
            if d.answer_count > d.answers.len() {
                c.push(n("Answers not listed", d.answer_count - d.answers.len()));
            }
            c.push(n("Authority records", d.authority_count));
            c.push(n("Additional records", d.additional_count));
            group("Domain Name System", if d.response { "response" } else { "query" }, c, None)
        }
        AppProto::Tls(t) => {
            let mut c = vec![
                n("Record type", record_name(t.record_type)),
                n("Record version", tls_version_text(t.record_version)),
                n("Record length", t.record_len),
            ];
            if let Some(h) = &t.hello {
                c.push(group("Handshake", hello_name(h.handshake_type), hello_nodes(h), None));
            }
            group("Transport Layer Security (metadata)", record_name(t.record_type), c, None)
        }
        AppProto::Quic(q) => {
            let mut c = vec![n("Header form", if q.long_header { "long" } else { "short" }), n("Packet type", q.packet_type)];
            if let Some(v) = q.version {
                c.push(n("Version", format!("0x{v:08x}")));
            }
            if q.long_header {
                c.push(n("Destination connection ID", hex_id(&q.dcid)));
                c.push(n("Source connection ID", hex_id(&q.scid)));
            }
            if let Some(h) = &q.hello {
                c.push(group("TLS handshake (from the Initial, decrypted with public keys)", hello_name(h.handshake_type), hello_nodes(h), None));
            }
            if let Some(note) = q.note {
                c.push(n("Note", note));
            }
            group("QUIC (metadata)", q.packet_type, c, None)
        }
    }
}
