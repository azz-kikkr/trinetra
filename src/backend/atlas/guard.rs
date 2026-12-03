//! Input validation and the privacy boundary for external lookups.
//!
//! Every external request (`RIPEstat`, RDAP, WHOIS, DNS, traceroute) goes through [`Target::parse`]
//! and [`Target::external_allowed`] in the backend, so a private or special-purpose address is
//! refused here even if the interface offered the action by mistake. The rules mirror
//! `desktop/src/ui/target.ts::isPrivateOrSpecial` and are stricter where the backend can be.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// What the interface sends: `{kind: "ip"|"asn"|"prefix"|"domain", value}`.
#[derive(Deserialize, Serialize, Clone, Debug)]
pub struct RawTarget {
    pub kind: String,
    pub value: String,
}

/// A validated investigation target.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Target {
    Ip(IpAddr),
    Asn(u32),
    Prefix(IpNet),
    Domain(String),
}

const MAX_INPUT: usize = 260;

impl Target {
    /// Validates what the interface sent. Prefixes are normalised to their network address.
    ///
    /// # Errors
    /// When the value is not a valid target of that kind.
    pub fn parse(raw: &RawTarget) -> Result<Self, String> {
        let v = raw.value.trim();
        if v.is_empty() || v.len() > MAX_INPUT {
            return Err("Invalid target".into());
        }
        match raw.kind.as_str() {
            "ip" => v
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .map(|ip| Self::Ip(canonical(ip)))
                .map_err(|_| "Not an IP address".into()),
            "asn" => {
                let digits = v.strip_prefix("AS").or_else(|| v.strip_prefix("as")).unwrap_or(v);
                match digits.parse::<u32>() {
                    Ok(n) if n > 0 && digits.chars().all(|c| c.is_ascii_digit()) => Ok(Self::Asn(n)),
                    _ => Err("Not an AS number".into()),
                }
            }
            "prefix" => v
                .parse::<IpNet>()
                .map(|n| Self::Prefix(n.trunc()))
                .map_err(|_| "Not a network prefix".into()),
            "domain" => normalise_domain(v).map(Self::Domain).ok_or_else(|| "Not a domain name".into()),
            _ => Err("Unknown target kind".into()),
        }
    }

    /// Why external lookups are refused for this target, or `None` when they are allowed.
    #[must_use]
    pub fn external_refusal(&self) -> Option<&'static str> {
        match self {
            Self::Ip(ip) => special_reason(*ip),
            Self::Prefix(net) => special_reason(net.network())
                .or_else(|| special_reason(net.broadcast()))
                .map(|_| "This prefix covers private or special-purpose addresses"),
            Self::Asn(n) => special_asn(*n),
            Self::Domain(d) => special_domain(d),
        }
    }

    /// # Errors
    /// When external lookups must not be made for this target.
    pub fn external_allowed(&self) -> Result<(), String> {
        self.external_refusal().map_or(Ok(()), |r| {
            Err(format!("{r}: nothing was sent. External lookups are only made for public resources."))
        })
    }

    /// The value as shown and as sent to services: `203.0.113.7`, `AS13335`, `104.16.0.0/13`, `example.com`.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Asn(n) => format!("AS{n}"),
            Self::Prefix(net) => net.to_string(),
            Self::Domain(d) => d.clone(),
        }
    }
}

/// IPv4-mapped IPv6 addresses are treated as the IPv4 address they carry.
#[must_use]
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// `true` for globally routable unicast addresses that may be sent to public services.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    special_reason(ip).is_none()
}

/// Why `ip` must not be sent to public services (private, loopback, documentation, …).
#[must_use]
pub fn special_reason(ip: IpAddr) -> Option<&'static str> {
    match canonical(ip) {
        IpAddr::V4(v4) => special_v4(v4),
        IpAddr::V6(v6) => special_v6(v6),
    }
}

fn special_v4(ip: Ipv4Addr) -> Option<&'static str> {
    let [a, b, c, _] = ip.octets();
    Some(match (a, b, c) {
        (0, _, _) => "\"This network\" address",
        (10, _, _) | (192, 168, _) | (172, 16..=31, _) => "Private address",
        (100, 64..=127, _) => "Carrier-grade NAT address",
        (127, _, _) => "Loopback address",
        (169, 254, _) => "Link-local address",
        (192, 0, 0) => "IETF protocol assignment",
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => "Documentation address",
        (198, 18 | 19, _) => "Benchmarking address",
        (224..=239, _, _) => "Multicast address",
        (240..=255, _, _) => "Reserved or broadcast address",
        _ => return None,
    })
}

fn special_v6(ip: Ipv6Addr) -> Option<&'static str> {
    let s = ip.segments();
    if ip.is_unspecified() {
        return Some("Unspecified address");
    }
    if ip.is_loopback() {
        return Some("Loopback address");
    }
    Some(match s[0] {
        0xfc00..=0xfdff => "Unique local (private) address",
        0xfe80..=0xfebf => "Link-local address",
        0xff00..=0xffff => "Multicast address",
        0x2001 if s[1] == 0x0db8 => "Documentation address",
        0x2001 if s[1] < 0x0200 => "IETF protocol assignment (Teredo, benchmarking, ORCHID)",
        0x2002 => "6to4 address (carries an IPv4 address)",
        0x3fff if s[1] < 0x1000 => "Documentation address",
        // only 2000::/3 is global unicast
        0x2000..=0x3fff => return None,
        0x0064 if s[1] == 0xff9b => "NAT64 address (carries an IPv4 address)",
        _ => "Reserved or special-purpose address",
    })
}

fn special_asn(n: u32) -> Option<&'static str> {
    match n {
        0 | 23456 | 65535 | 4_294_967_295 => Some("Reserved AS number"),
        64496..=64511 | 65536..=65551 => Some("Documentation AS number"),
        64512..=65534 | 4_200_000_000..=4_294_967_294 => Some("Private AS number"),
        _ => None,
    }
}

const LOCAL_SUFFIXES: [&str; 10] = [
    "local", "localhost", "internal", "lan", "home", "home.arpa", "corp", "test", "invalid", "localdomain",
];

fn special_domain(d: &str) -> Option<&'static str> {
    if !d.contains('.') {
        return Some("Single-label (local) name");
    }
    if LOCAL_SUFFIXES.iter().any(|s| d == *s || d.ends_with(&format!(".{s}"))) {
        return Some("Local or reserved name");
    }
    if d.rsplit('.').next() == Some("arpa") {
        return Some("Reverse-lookup zone name");
    }
    None
}

/// Lower-case, no trailing dot, LDH labels (underscore allowed), at most 253 characters.
/// Internationalised names must be given in their ASCII (`xn--`) form.
#[must_use]
pub fn normalise_domain(input: &str) -> Option<String> {
    let d = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 {
        return None;
    }
    let ok = d.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    let tld_ok = d.rsplit('.').next().is_some_and(|t| t.bytes().any(|b| b.is_ascii_alphabetic()));
    (ok && tld_ok).then_some(d)
}

/// Untrusted remote text: control characters removed, length limited (on a character boundary).
#[must_use]
pub fn clean(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
        .take(max)
        .collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

/// One line of untrusted text (newlines become spaces).
#[must_use]
pub fn clean_line(s: &str, max: usize) -> String {
    clean(&s.replace(['\n', '\r', '\t'], " "), max).trim().to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn t(kind: &str, value: &str) -> Result<Target, String> {
        Target::parse(&RawTarget { kind: kind.into(), value: value.into() })
    }

    #[test]
    fn refuses_private_and_special_addresses() {
        for ip in [
            "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "127.0.0.1", "169.254.1.1",
            "100.64.0.1", "0.0.0.0", "224.0.0.251", "255.255.255.255", "192.0.2.1", "198.51.100.7",
            "203.0.113.9", "198.18.0.1", "::", "::1", "fe80::1", "fd00::1", "ff02::1", "2001:db8::1",
            "::ffff:192.168.0.1", "2001::1", "2002:c000:0201::1", "64:ff9b::1.2.3.4", "::1.2.3.4",
        ] {
            let target = t("ip", ip).unwrap();
            assert!(target.external_allowed().is_err(), "{ip} must be refused");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:1.1.1.1"] {
            assert!(t("ip", ip).unwrap().external_allowed().is_ok(), "{ip} is public");
        }
        // mapped addresses are judged by the IPv4 address they carry
        assert_eq!(t("ip", "::ffff:8.8.8.8").unwrap(), Target::Ip("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn prefixes_asns_and_domains() {
        assert_eq!(t("prefix", "1.1.1.77/24").unwrap(), Target::Prefix("1.1.1.0/24".parse().unwrap()));
        assert!(t("prefix", "10.0.0.0/8").unwrap().external_allowed().is_err());
        assert!(t("prefix", "0.0.0.0/0").unwrap().external_allowed().is_err());
        assert!(t("prefix", "8.0.0.0/7").unwrap().external_allowed().is_ok());
        assert!(t("prefix", "1.2.3.4/33").is_err());
        assert_eq!(t("asn", "AS13335").unwrap(), Target::Asn(13335));
        assert!(t("asn", "0").is_err() && t("asn", "-5").is_err() && t("asn", "4294967296").is_err());
        assert!(t("asn", "64512").unwrap().external_allowed().is_err());
        assert!(t("asn", "4200000001").unwrap().external_allowed().is_err());
        assert_eq!(t("domain", "WWW.Example.COM.").unwrap(), Target::Domain("www.example.com".into()));
        assert!(t("domain", "printer.local").unwrap().external_allowed().is_err());
        assert!(t("domain", "router").unwrap().external_allowed().is_err());
        assert!(t("domain", "1.168.192.in-addr.arpa").unwrap().external_allowed().is_err());
        for bad in ["exa mple.com", "-a.com", "a..com", "a.com/x", "évil.com", "a.123", ""] {
            assert!(t("domain", bad).is_err(), "{bad:?}");
        }
        assert!(t("bogus", "1.1.1.1").is_err());
        assert!(t("ip", &"1".repeat(400)).is_err());
    }

    #[test]
    fn cleans_untrusted_text() {
        assert_eq!(clean("a\u{1b}[31mb\u{0}c", 10), "a[31mbc");
        assert_eq!(clean("abcdef", 3), "abc…");
        assert_eq!(clean_line(" x\ny ", 10), "x y");
    }
}
