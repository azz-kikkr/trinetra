//! Synthetic frames for deterministic tests (no captured traffic). Addresses are from the
//! documentation ranges (192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32).

use etherparse::PacketBuilder;

pub const MAC_A: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
pub const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0b];
pub const IP_A: [u8; 4] = [192, 0, 2, 10];
pub const IP_B: [u8; 4] = [198, 51, 100, 20];
pub const IP6_A: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a];
pub const IP6_B: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b];
/// Marker placed in payloads; it must never survive header-mode storage.
pub const SECRET: &[u8] = b"SECRET-PAYLOAD-MARKER";

fn build(b: etherparse::PacketBuilderStep<etherparse::TcpHeader>, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(b.size(payload.len()));
    b.write(&mut v, payload).unwrap_or_default();
    v
}

/// Ethernet/IPv4/TCP from A:port_a to B:port_b with the given flags, seq, ack, window.
#[must_use]
pub fn tcp4(a_to_b: bool, seq: u32, ack: Option<u32>, flags: &str, window: u16, payload: &[u8]) -> Vec<u8> {
    let (src, dst, sp, dp) = if a_to_b { (IP_A, IP_B, 50_000, 443) } else { (IP_B, IP_A, 443, 50_000) };
    let mut b = PacketBuilder::ethernet2(MAC_A, MAC_B).ipv4(src, dst, 64).tcp(sp, dp, seq, window);
    if flags.contains('S') {
        b = b.syn();
    }
    if flags.contains('F') {
        b = b.fin();
    }
    if flags.contains('R') {
        b = b.rst();
    }
    if flags.contains('P') {
        b = b.psh();
    }
    if let Some(a) = ack {
        b = b.ack(a);
    }
    build(b, payload)
}

/// SYN with MSS, SACK-permitted, timestamps and window scale options.
#[must_use]
pub fn tcp4_syn_with_options() -> Vec<u8> {
    use etherparse::TcpOptionElement::{MaximumSegmentSize, Noop, SelectiveAcknowledgementPermitted, Timestamp, WindowScale};
    let b = PacketBuilder::ethernet2(MAC_A, MAC_B)
        .ipv4(IP_A, IP_B, 64)
        .tcp(50_000, 443, 1000, 64240)
        .syn()
        .options(&[MaximumSegmentSize(1460), SelectiveAcknowledgementPermitted, Timestamp(11, 0), Noop, WindowScale(7)])
        .unwrap_or_else(|_| PacketBuilder::ethernet2(MAC_A, MAC_B).ipv4(IP_A, IP_B, 64).tcp(50_000, 443, 1000, 64240));
    build(b, &[])
}

/// Ethernet + 802.1Q VLAN 42 + IPv4 + UDP, hand-built.
#[must_use]
pub fn vlan_udp4(payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&MAC_B);
    v.extend_from_slice(&MAC_A);
    v.extend_from_slice(&[0x81, 0x00, 0x60, 0x2a, 0x08, 0x00]); // TPID, PCP 3 VID 42, IPv4
    let total = u16::try_from(20 + 8 + payload.len()).unwrap_or(u16::MAX);
    v.extend_from_slice(&[0x45, 0, (total >> 8) as u8, (total & 0xff) as u8, 0x12, 0x34, 0x40, 0, 64, 17, 0, 0]);
    v.extend_from_slice(&IP_A);
    v.extend_from_slice(&IP_B);
    let ulen = u16::try_from(8 + payload.len()).unwrap_or(u16::MAX);
    v.extend_from_slice(&[0xc3, 0x50, 0x00, 0x35, (ulen >> 8) as u8, (ulen & 0xff) as u8, 0, 0]);
    v.extend_from_slice(payload);
    v
}

#[must_use]
pub fn udp6(sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let b = PacketBuilder::ethernet2(MAC_A, MAC_B).ipv6(IP6_A, IP6_B, 64).udp(sp, dp);
    let mut v = Vec::new();
    b.write(&mut v, payload).unwrap_or_default();
    v
}

#[must_use]
pub fn udp4(sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let b = PacketBuilder::ethernet2(MAC_A, MAC_B).ipv4(IP_A, IP_B, 64).udp(sp, dp);
    let mut v = Vec::new();
    b.write(&mut v, payload).unwrap_or_default();
    v
}

#[must_use]
pub fn icmp4_echo() -> Vec<u8> {
    let b = PacketBuilder::ethernet2(MAC_A, MAC_B).ipv4(IP_A, IP_B, 64).icmpv4_echo_request(7, 1);
    let mut v = Vec::new();
    b.write(&mut v, SECRET).unwrap_or_default();
    v
}

#[must_use]
pub fn icmp6_echo() -> Vec<u8> {
    let b = PacketBuilder::ethernet2(MAC_A, MAC_B).ipv6(IP6_A, IP6_B, 64).icmpv6_echo_request(7, 1);
    let mut v = Vec::new();
    b.write(&mut v, SECRET).unwrap_or_default();
    v
}

/// DNS query for `example.com` A, id 0x1234 (hand-built wire format).
#[must_use]
pub fn dns_query() -> Vec<u8> {
    let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    p.extend_from_slice(b"\x07example\x03com\x00");
    p.extend_from_slice(&[0, 1, 0, 1]);
    p
}

/// DNS response with one A record 192.0.2.1 (name compressed).
#[must_use]
pub fn dns_response() -> Vec<u8> {
    let mut p = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    p.extend_from_slice(b"\x07example\x03com\x00");
    p.extend_from_slice(&[0, 1, 0, 1]);
    p.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 192, 0, 2, 1]);
    p
}

fn ext(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut v = kind.to_be_bytes().to_vec();
    v.extend_from_slice(&u16::try_from(body.len()).unwrap_or(0).to_be_bytes());
    v.extend_from_slice(body);
    v
}

/// A `ClientHello` handshake message (type + 24-bit length + body) with SNI `example.com`,
/// ALPN h2/http1.1 and supported versions TLS 1.3/1.2. The random field carries [`SECRET`].
#[must_use]
pub fn client_hello_message() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    let mut random = [0u8; 32];
    random[..SECRET.len()].copy_from_slice(SECRET);
    body.extend_from_slice(&random);
    body.push(0); // session id
    body.extend_from_slice(&[0, 4, 0x13, 0x01, 0x13, 0x02]); // cipher suites
    body.extend_from_slice(&[1, 0]); // compression
    let name = b"example.com";
    let mut sni = Vec::new();
    sni.extend_from_slice(&u16::try_from(name.len() + 3).unwrap_or(0).to_be_bytes());
    sni.push(0);
    sni.extend_from_slice(&u16::try_from(name.len()).unwrap_or(0).to_be_bytes());
    sni.extend_from_slice(name);
    let alpn_list = b"\x02h2\x08http/1.1";
    let mut alpn = u16::try_from(alpn_list.len()).unwrap_or(0).to_be_bytes().to_vec();
    alpn.extend_from_slice(alpn_list);
    let exts = [ext(0, &sni), ext(16, &alpn), ext(43, &[4, 0x03, 0x04, 0x03, 0x03])].concat();
    body.extend_from_slice(&u16::try_from(exts.len()).unwrap_or(0).to_be_bytes());
    body.extend_from_slice(&exts);
    let len = body.len();
    let mut msg = vec![1, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    msg.extend_from_slice(&body);
    msg
}

/// The `ClientHello` wrapped in a TLS handshake record.
#[must_use]
pub fn client_hello_record() -> Vec<u8> {
    let msg = client_hello_message();
    let mut r = vec![0x16, 0x03, 0x01];
    r.extend_from_slice(&u16::try_from(msg.len()).unwrap_or(0).to_be_bytes());
    r.extend_from_slice(&msg);
    r
}

/// CRYPTO frame (type 0x06, offset 0) carrying the `ClientHello`, for a QUIC Initial.
#[must_use]
pub fn crypto_frame() -> Vec<u8> {
    let msg = client_hello_message();
    let len = u16::try_from(msg.len()).unwrap_or(0) | 0x4000;
    let mut f = vec![0x06, 0x00];
    f.extend_from_slice(&len.to_be_bytes());
    f.extend_from_slice(&msg);
    f
}

/// Classic pcap file bytes (microsecond timestamps) holding `frames` with Ethernet link type.
#[must_use]
pub fn pcap_file(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    v.extend_from_slice(&2u16.to_le_bytes());
    v.extend_from_slice(&4u16.to_le_bytes());
    v.extend_from_slice(&[0; 8]);
    v.extend_from_slice(&65535u32.to_le_bytes());
    v.extend_from_slice(&1u32.to_le_bytes());
    for (i, f) in frames.iter().enumerate() {
        let n = u32::try_from(f.len()).unwrap_or(0);
        v.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        v.extend_from_slice(&u32::try_from(i).unwrap_or(0).to_le_bytes());
        v.extend_from_slice(&n.to_le_bytes());
        v.extend_from_slice(&n.to_le_bytes());
        v.extend_from_slice(f);
    }
    v
}
