//! Display filters (a small native language over decoded fields) and capture filters (BPF,
//! applied in user space to the tapped stream).
//!
//! Display filter grammar:
//! ```text
//! expr    := and ( ("or" | "||") and )*
//! and     := unary ( ("and" | "&&") unary )*
//! unary   := ("not" | "!") unary | "(" expr ")" | test
//! test    := protocol                      tcp udp icmp icmpv6 dns tls quic arp ipv4 ipv6
//!                                          frag malformed truncated
//!          | flag                          tcp.syn tcp.ack tcp.fin tcp.rst tcp.psh
//!          | field [op value]              op: == != < <= > >= ~ (contains, case-insensitive)
//! fields  := ip ip.src ip.dst (address or CIDR; `ip` matches either end)
//!            port src.port dst.port (`port` matches either end)
//!            len (wire length) app sni dns.name proto info
//!            note (derived analysis: retransmission, dupack, ooo, zerowindow, reset, ...)
//! ```
//! `field value` with no operator means `==`. Values may be quoted with `"`.

use ipnet::IpNet;
use std::net::IpAddr;

use super::decode::{self, AppProto, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN};
use super::ring::Record;
use super::analysis::Note;

const MAX_FILTER_LEN: usize = 512;
const MAX_DEPTH: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Contains,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    Ip,
    IpSrc,
    IpDst,
    Port,
    SrcPort,
    DstPort,
    Len,
    App,
    Sni,
    DnsName,
    Proto,
    Info,
    Note,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Proto(String),
    Flag(u16),
    Test(Field, Op, String),
}

#[derive(Debug, PartialEq, Eq, Clone)]
enum Tok {
    Word(String),
    Quoted(String),
    Op(Op),
    LParen,
    RParen,
    And,
    Or,
    Not,
}

#[allow(clippy::many_single_char_names)]
fn lex(s: &str) -> Result<Vec<Tok>, String> {
    let mut out = Vec::new();
    let cs: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        let two: String = cs[i..(i + 2).min(cs.len())].iter().collect();
        let (tok, adv) = match (c, two.as_str()) {
            (_, "==") => (Tok::Op(Op::Eq), 2),
            (_, "!=") => (Tok::Op(Op::Ne), 2),
            (_, "<=") => (Tok::Op(Op::Le), 2),
            (_, ">=") => (Tok::Op(Op::Ge), 2),
            (_, "&&") => (Tok::And, 2),
            (_, "||") => (Tok::Or, 2),
            ('<', _) => (Tok::Op(Op::Lt), 1),
            ('>', _) => (Tok::Op(Op::Gt), 1),
            ('~', _) => (Tok::Op(Op::Contains), 1),
            ('!', _) => (Tok::Not, 1),
            ('(', _) => (Tok::LParen, 1),
            (')', _) => (Tok::RParen, 1),
            ('=', _) => (Tok::Op(Op::Eq), 1),
            ('"', _) => {
                let end = cs[i + 1..].iter().position(|&x| x == '"').ok_or("Unterminated quote")?;
                (Tok::Quoted(cs[i + 1..i + 1 + end].iter().collect()), end + 2)
            }
            _ => {
                let len = cs[i..]
                    .iter()
                    .position(|&x| x.is_whitespace() || "()=!<>~\"&|".contains(x))
                    .unwrap_or(cs.len() - i);
                let w: String = cs[i..i + len].iter().collect();
                let t = match w.to_ascii_lowercase().as_str() {
                    "and" => Tok::And,
                    "or" => Tok::Or,
                    "not" => Tok::Not,
                    _ => Tok::Word(w),
                };
                (t, len.max(1))
            }
        };
        out.push(tok);
        i += adv;
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        self.pos += 1;
        t
    }
    fn or(&mut self, depth: usize) -> Result<Expr, String> {
        let mut l = self.and(depth)?;
        while self.peek() == Some(&Tok::Or) {
            self.pos += 1;
            l = Expr::Or(Box::new(l), Box::new(self.and(depth)?));
        }
        Ok(l)
    }
    fn and(&mut self, depth: usize) -> Result<Expr, String> {
        let mut l = self.unary(depth)?;
        while self.peek() == Some(&Tok::And) {
            self.pos += 1;
            l = Expr::And(Box::new(l), Box::new(self.unary(depth)?));
        }
        Ok(l)
    }
    fn unary(&mut self, depth: usize) -> Result<Expr, String> {
        if depth > MAX_DEPTH {
            return Err("Filter nests too deeply".into());
        }
        match self.next() {
            Some(Tok::Not) => Ok(Expr::Not(Box::new(self.unary(depth + 1)?))),
            Some(Tok::LParen) => {
                let e = self.or(depth + 1)?;
                if self.next() != Some(Tok::RParen) {
                    return Err("Missing )".into());
                }
                Ok(e)
            }
            Some(Tok::Word(w)) => self.test(&w),
            Some(t) => Err(format!("Unexpected {t:?}")),
            None => Err("Filter ends unexpectedly".into()),
        }
    }
    fn test(&mut self, w: &str) -> Result<Expr, String> {
        let lw = w.to_ascii_lowercase();
        let proto = ["tcp", "udp", "icmp", "icmpv6", "dns", "tls", "quic", "arp", "ipv4", "ipv6", "frag", "malformed", "truncated"];
        if proto.contains(&lw.as_str()) {
            return Ok(Expr::Proto(lw));
        }
        let flag = match lw.as_str() {
            "tcp.syn" | "syn" => Some(TCP_SYN),
            "tcp.ack" => Some(TCP_ACK),
            "tcp.fin" | "fin" => Some(TCP_FIN),
            "tcp.rst" | "rst" => Some(TCP_RST),
            "tcp.psh" => Some(TCP_PSH),
            _ => None,
        };
        if let Some(f) = flag {
            return Ok(Expr::Flag(f));
        }
        let field = match lw.as_str() {
            "ip" | "ip.addr" | "host" | "addr" => Field::Ip,
            "ip.src" | "src" => Field::IpSrc,
            "ip.dst" | "dst" => Field::IpDst,
            "port" | "tcp.port" | "udp.port" => Field::Port,
            "src.port" | "srcport" => Field::SrcPort,
            "dst.port" | "dstport" => Field::DstPort,
            "len" | "frame.len" => Field::Len,
            "app" => Field::App,
            "sni" | "tls.sni" => Field::Sni,
            "dns.name" | "dns" => Field::DnsName,
            "proto" | "protocol" => Field::Proto,
            "info" => Field::Info,
            "note" | "analysis" => Field::Note,
            _ => return Err(format!("Unknown field or protocol \"{w}\"")),
        };
        let op = match self.peek() {
            Some(Tok::Op(_)) => match self.next() {
                Some(Tok::Op(o)) => o,
                _ => Op::Eq,
            },
            _ => Op::Eq,
        };
        let Some(Tok::Word(value) | Tok::Quoted(value)) = self.next() else {
            return Err(format!("\"{w}\" needs a value"));
        };
        validate(&field, &op, &value)?;
        Ok(Expr::Test(field, op, value))
    }
}

fn validate(field: &Field, op: &Op, v: &str) -> Result<(), String> {
    match field {
        Field::Ip | Field::IpSrc | Field::IpDst => {
            if v.parse::<IpAddr>().is_err() && v.parse::<IpNet>().is_err() {
                return Err(format!("\"{v}\" isn't an IP address or CIDR prefix"));
            }
            if !matches!(op, Op::Eq | Op::Ne) {
                return Err("Addresses support == and != only".into());
            }
        }
        Field::Port | Field::SrcPort | Field::DstPort | Field::Len => {
            v.parse::<u32>().map_err(|_| format!("\"{v}\" isn't a number"))?;
            if *op == Op::Contains {
                return Err("Numbers don't support ~".into());
            }
        }
        _ => {}
    }
    Ok(())
}

/// Parses a display filter. Empty means "match everything".
///
/// # Errors
/// A readable message when the filter is invalid or too long.
pub fn parse(s: &str) -> Result<Option<Expr>, String> {
    if s.len() > MAX_FILTER_LEN {
        return Err(format!("Filters are limited to {MAX_FILTER_LEN} characters"));
    }
    let toks = lex(s)?;
    if toks.is_empty() {
        return Ok(None);
    }
    let mut p = Parser { toks, pos: 0 };
    let e = p.or(0)?;
    if p.pos < p.toks.len() {
        return Err(format!("Unexpected {:?}", p.toks[p.pos]));
    }
    Ok(Some(e))
}

/// What a filter can see besides the packet itself.
pub struct Ctx<'a> {
    pub app: Option<(&'a str, &'a str)>,
    pub notes: &'a [Note],
}

fn cmp_num(a: u64, op: &Op, v: &str) -> bool {
    let Ok(b) = v.parse::<u64>() else { return false };
    match op {
        Op::Eq => a == b,
        Op::Ne => a != b,
        Op::Lt => a < b,
        Op::Le => a <= b,
        Op::Gt => a > b,
        Op::Ge => a >= b,
        Op::Contains => false,
    }
}

fn ip_match(ip: Option<IpAddr>, v: &str) -> bool {
    let Some(ip) = ip else { return false };
    if let Ok(a) = v.parse::<IpAddr>() {
        return a == ip;
    }
    v.parse::<IpNet>().is_ok_and(|n| n.contains(&ip))
}

fn str_match(s: Option<&str>, op: &Op, v: &str) -> bool {
    let Some(s) = s else { return *op == Op::Ne };
    match op {
        Op::Eq => s.eq_ignore_ascii_case(v),
        Op::Ne => !s.eq_ignore_ascii_case(v),
        Op::Contains => s.to_lowercase().contains(&v.to_lowercase()),
        _ => false,
    }
}

fn note_key(n: &Note) -> &'static str {
    match n {
        Note::Retransmission => "retransmission",
        Note::OutOfOrder => "ooo",
        Note::PreviousSegmentNotCaptured => "lost",
        Note::DuplicateAck { .. } => "dupack",
        Note::ZeroWindow => "zerowindow",
        Note::WindowUpdate => "windowupdate",
        Note::KeepAlive => "keepalive",
        Note::Reset => "reset",
        Note::HandshakeSynAck { .. } | Note::HandshakeAck { .. } => "handshake",
    }
}

/// Evaluates `e` against one packet.
#[must_use]
#[allow(clippy::many_single_char_names)]
pub fn eval(e: &Expr, r: &Record, ctx: &Ctx<'_>) -> bool {
    let d = &r.decoded;
    match e {
        Expr::And(a, b) => eval(a, r, ctx) && eval(b, r, ctx),
        Expr::Or(a, b) => eval(a, r, ctx) || eval(b, r, ctx),
        Expr::Not(a) => !eval(a, r, ctx),
        Expr::Flag(f) => d.tcp().is_some_and(|t| t.flags & f != 0),
        Expr::Proto(p) => match p.as_str() {
            "tcp" => d.tcp().is_some(),
            "udp" => d.is_udp(),
            "icmp" => matches!(d.transport, Some(decode::Transport::Icmp { v6: false, .. })),
            "icmpv6" => matches!(d.transport, Some(decode::Transport::Icmp { v6: true, .. })),
            "dns" => matches!(d.app, Some(AppProto::Dns(_))),
            "tls" => matches!(d.app, Some(AppProto::Tls(_))),
            "quic" => matches!(d.app, Some(AppProto::Quic(_))),
            "arp" => matches!(d.net, Some(decode::Net::Arp { .. })),
            "ipv4" => matches!(d.net, Some(decode::Net::V4 { .. })),
            "ipv6" => matches!(d.net, Some(decode::Net::V6 { .. })),
            "frag" => d.issues & decode::ISSUE_FRAGMENT != 0,
            "malformed" => d.issues & decode::ISSUE_MALFORMED != 0,
            "truncated" => d.issues & decode::ISSUE_TRUNCATED != 0,
            _ => false,
        },
        Expr::Test(field, op, v) => {
            let neg = *op == Op::Ne;
            match field {
                Field::Ip => (ip_match(d.src_ip(), v) || ip_match(d.dst_ip(), v)) != neg,
                Field::IpSrc => ip_match(d.src_ip(), v) != neg,
                Field::IpDst => ip_match(d.dst_ip(), v) != neg,
                Field::Port => d.ports().is_some_and(|(s, t)| {
                    if neg { cmp_num(s.into(), op, v) && cmp_num(t.into(), op, v) } else { cmp_num(s.into(), op, v) || cmp_num(t.into(), op, v) }
                }),
                Field::SrcPort => d.ports().is_some_and(|(s, _)| cmp_num(s.into(), op, v)),
                Field::DstPort => d.ports().is_some_and(|(_, t)| cmp_num(t.into(), op, v)),
                Field::Len => cmp_num(r.wire_len.into(), op, v),
                Field::App => {
                    if neg {
                        !ctx.app.is_some_and(|(id, name)| id.eq_ignore_ascii_case(v) || name.eq_ignore_ascii_case(v))
                    } else {
                        ctx.app.is_some_and(|(id, name)| str_match(Some(id), op, v) || str_match(Some(name), op, v))
                    }
                }
                Field::Sni => str_match(sni(d), op, v),
                Field::DnsName => match &d.app {
                    Some(AppProto::Dns(dns)) => {
                        let any = dns.questions.iter().any(|(n, _)| str_match(Some(n), if neg { &Op::Eq } else { op }, v));
                        any != neg
                    }
                    _ => neg,
                },
                Field::Proto => str_match(Some(d.protocol()), op, v),
                Field::Info => str_match(Some(&decode::info(d)), op, v),
                Field::Note => ctx.notes.iter().any(|n| str_match(Some(note_key(n)), if neg { &Op::Eq } else { op }, v)) != neg,
            }
        }
    }
}

fn sni(d: &decode::Decoded) -> Option<&str> {
    match &d.app {
        Some(AppProto::Tls(t)) => t.hello.as_ref()?.sni.as_deref(),
        Some(AppProto::Quic(q)) => q.hello.as_ref()?.sni.as_deref(),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Capture filters

/// A compiled BPF capture filter, run in user space on tapped frames.
pub struct Bpf {
    pub expression: String,
    pub link_type: i32,
    program: pcap::BpfProgram,
}

impl Bpf {
    /// Compiles `expression` for frames of `link_type` (no capture handle or privileges needed).
    ///
    /// # Errors
    /// The pcap compiler's message when the expression is invalid.
    pub fn compile(expression: &str, link_type: i32) -> Result<Self, String> {
        if expression.len() > MAX_FILTER_LEN || expression.chars().any(char::is_control) {
            return Err(format!("Capture filters are limited to {MAX_FILTER_LEN} printable characters"));
        }
        let dead = pcap::Capture::dead(pcap::Linktype(link_type)).map_err(|e| e.to_string())?;
        let program = dead.compile(expression, true).map_err(|e| e.to_string())?;
        Ok(Self { expression: expression.to_string(), link_type, program })
    }

    #[must_use]
    pub fn matches(&self, frame: &[u8]) -> bool {
        self.program.filter(frame)
    }
}
