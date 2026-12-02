//! Passive decoding of QUIC client Initial packets to read the TLS `ClientHello` they carry.
//!
//! Initial packets are protected with keys derived from the client's public Destination
//! Connection ID (RFC 9001 §5.2, RFC 9369 §3.3), so any observer can read them. Nothing is
//! intercepted or modified; decrypted bytes are parsed and dropped.

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};

const V1: u32 = 1;
const V2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb,
    0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd,
    0x2e, 0xd9,
];

#[derive(Debug, PartialEq, Eq)]
pub enum Initial {
    /// CRYPTO frame fragments `(offset, data)` of the client's handshake stream
    Crypto(Vec<(u64, Vec<u8>)>),
    /// Long-header packet of a QUIC version we can't decode
    UnsupportedVersion(u32),
    /// Not a client Initial (short header, other packet type, version negotiation)
    NotInitial,
    /// Truncated or failed authentication
    Malformed,
}

struct Len(usize);
impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// TLS 1.3 HKDF-Expand-Label with an empty context.
fn expand_label(prk: &Prk, label: &str, len: usize) -> Option<Vec<u8>> {
    let full = format!("tls13 {label}");
    let mut info = u16::try_from(len).ok()?.to_be_bytes().to_vec();
    info.push(u8::try_from(full.len()).ok()?);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    let mut out = vec![0; len];
    prk.expand(&[&info], Len(len)).ok()?.fill(&mut out).ok()?;
    Some(out)
}

fn varint(d: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *d.get(*pos)?;
    let len = 1usize << (first >> 6);
    let bytes = d.get(*pos..*pos + len)?;
    *pos += len;
    Some(
        bytes[1..]
            .iter()
            .fold(u64::from(first & 0x3f), |acc, b| (acc << 8) | u64::from(*b)),
    )
}

fn take<'a>(d: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let s = d.get(*pos..pos.checked_add(len)?)?;
    *pos += len;
    Some(s)
}

/// Decodes the first packet of a UDP datagram if it is a client Initial.
#[must_use]
pub fn decode(datagram: &[u8]) -> Initial {
    let Some(&b0) = datagram.first() else {
        return Initial::NotInitial;
    };
    if b0 & 0x80 == 0 || datagram.len() < 7 {
        return Initial::NotInitial;
    }
    let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
    let (salt, prefix, initial_type) = match version {
        0 => return Initial::NotInitial, // version negotiation
        V1 => (&SALT_V1, "quic", 0),
        V2 => (&SALT_V2, "quicv2", 1),
        v => return Initial::UnsupportedVersion(v),
    };
    if (b0 >> 4) & 0x03 != initial_type {
        return Initial::NotInitial;
    }
    decrypt(datagram, salt, prefix).unwrap_or(Initial::Malformed)
}

fn decrypt(d: &[u8], salt: &[u8; 20], prefix: &str) -> Option<Initial> {
    let mut pos = 5;
    let dcid_len = usize::from(*d.get(pos)?);
    pos += 1;
    let dcid = take(d, &mut pos, dcid_len)?;
    let scid_len = usize::from(*d.get(pos)?);
    pos += 1 + scid_len;
    let token_len = usize::try_from(varint(d, &mut pos)?).ok()?;
    pos += token_len;
    let length = usize::try_from(varint(d, &mut pos)?).ok()?;
    let pn_offset = pos;
    let end = pn_offset.checked_add(length)?;
    if end > d.len() {
        return None;
    }

    let initial = Salt::new(HKDF_SHA256, salt).extract(dcid);
    let client = Prk::new_less_safe(HKDF_SHA256, &expand_label(&initial, "client in", 32)?);
    let key = expand_label(&client, &format!("{prefix} key"), 16)?;
    let iv = expand_label(&client, &format!("{prefix} iv"), 12)?;
    let hp = expand_label(&client, &format!("{prefix} hp"), 16)?;

    // remove header protection
    let sample = d.get(pn_offset + 4..pn_offset + 20)?;
    let mask = HeaderProtectionKey::new(&AES_128, &hp).ok()?.new_mask(sample).ok()?;
    let first = d[0] ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first & 0x03) + 1;
    let mut header = d.get(..pn_offset + pn_len)?.to_vec();
    header[0] = first;
    let mut pn = 0u64;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(header[pn_offset + i]);
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&iv);
    for (n, p) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
        *n ^= p;
    }

    let mut payload = d.get(pn_offset + pn_len..end)?.to_vec();
    let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).ok()?);
    let plain = aead
        .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(&header), &mut payload)
        .ok()?;
    Some(Initial::Crypto(crypto_frames(plain)?))
}

/// CRYPTO frames of a decrypted Initial payload; other frames allowed in Initials are skipped.
fn crypto_frames(p: &[u8]) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut frames = Vec::new();
    let mut pos = 0;
    while pos < p.len() {
        match varint(p, &mut pos)? {
            0x00 | 0x01 => {} // PADDING, PING
            t @ (0x02 | 0x03) => {
                // ACK: largest, delay, range count, first range, ranges, [ECN counts]
                varint(p, &mut pos)?;
                varint(p, &mut pos)?;
                let ranges = varint(p, &mut pos)?;
                varint(p, &mut pos)?;
                for _ in 0..ranges.min(1024) * 2 {
                    varint(p, &mut pos)?;
                }
                if t == 0x03 {
                    for _ in 0..3 {
                        varint(p, &mut pos)?;
                    }
                }
            }
            0x06 => {
                let offset = varint(p, &mut pos)?;
                let len = usize::try_from(varint(p, &mut pos)?).ok()?;
                frames.push((offset, take(p, &mut pos, len)?.to_vec()));
            }
            _ => break, // CONNECTION_CLOSE or anything else ends what we need
        }
    }
    Some(frames)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 9001 Appendix A: client keys for DCID 0x8394c8f03e515708.
    #[test]
    fn derives_rfc9001_client_keys() {
        let initial = Salt::new(HKDF_SHA256, &SALT_V1).extract(&hex("8394c8f03e515708"));
        let client = Prk::new_less_safe(HKDF_SHA256, &expand_label(&initial, "client in", 32).unwrap());
        assert_eq!(expand_label(&client, "quic key", 16).unwrap(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(expand_label(&client, "quic iv", 12).unwrap(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(expand_label(&client, "quic hp", 16).unwrap(), hex("9f50449e04a0e810283a1e9933adedd2"));
    }

    #[test]
    fn classifies_non_initial_and_unknown_versions() {
        assert_eq!(decode(&[0x40, 1, 2, 3, 4, 5, 6, 7]), Initial::NotInitial);
        assert_eq!(decode(&[0xc0, 0xfa, 0xce, 0xb0, 0x0c, 0, 0, 0]), Initial::UnsupportedVersion(0xface_b00c));
        assert_eq!(decode(&[0xc0, 0, 0, 0, 1, 8, 1, 2]), Initial::Malformed);
    }

    /// Builds a protected v1 client Initial around `frames` (inverse of `decrypt`).
    pub(crate) fn protect(dcid: &[u8], pn: u8, frames: &[u8]) -> Vec<u8> {
        let initial = Salt::new(HKDF_SHA256, &SALT_V1).extract(dcid);
        let client = Prk::new_less_safe(HKDF_SHA256, &expand_label(&initial, "client in", 32).unwrap());
        let key = expand_label(&client, "quic key", 16).unwrap();
        let iv = expand_label(&client, "quic iv", 12).unwrap();
        let hp = expand_label(&client, "quic hp", 16).unwrap();
        let mut payload = frames.to_vec();
        payload.resize(payload.len().max(1162), 0); // padding, as clients do
        let length = payload.len() + 1 + 16; // pn + tag
        let mut header = vec![0xc0, 0, 0, 0, 1, u8::try_from(dcid.len()).unwrap()];
        header.extend_from_slice(dcid);
        header.extend_from_slice(&[0, 0]); // SCID len, token len
        header.extend_from_slice(&(0x4000u16 | u16::try_from(length).unwrap()).to_be_bytes());
        let pn_offset = header.len();
        header.push(pn);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&iv);
        nonce[11] ^= pn;
        let aead = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap());
        aead.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(&header), &mut payload)
            .unwrap();
        let mut packet = [header, payload].concat();
        let mask = HeaderProtectionKey::new(&AES_128, &hp)
            .unwrap()
            .new_mask(&packet[pn_offset + 4..pn_offset + 20])
            .unwrap();
        packet[0] ^= mask[0] & 0x0f;
        packet[pn_offset] ^= mask[1];
        packet
    }

    #[test]
    fn round_trips_crypto_frames() {
        let frames = [&[0x06, 0x00, 0x03][..], b"abc", &[0x01, 0x06, 0x40, 0x10, 0x02], b"de"].concat();
        let packet = protect(&[1, 2, 3, 4, 5, 6, 7, 8], 2, &frames);
        assert_eq!(decode(&packet), Initial::Crypto(vec![(0, b"abc".to_vec()), (16, b"de".to_vec())]));
        let mut tampered = packet.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(decode(&tampered), Initial::Malformed);
    }
}
