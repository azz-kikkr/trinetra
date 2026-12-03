//! Derived flow analysis over the retained packets. Everything here is inferred from the
//! headers that were captured and retained; a packet missing from the ring (not captured,
//! dropped or evicted) can change the result. UDP loss is never inferred.

use serde::Serialize;
use std::collections::HashMap;
use std::net::IpAddr;

use super::decode::{TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN, Tcp};
use super::ring::Record;

/// Segments arriving within this time of the one that advanced the sequence space are called
/// out of order rather than retransmitted (Wireshark uses a similar fixed threshold).
const OOO_THRESHOLD_US: i64 = 3_000;
/// Per-flow UDP activity buckets (one per second), newest kept.
const MAX_ACTIVITY_BUCKETS: usize = 600;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub ip: IpAddr,
    pub port: u16,
}

/// Direction-independent flow identity: protocol plus the two endpoints in sorted order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub tcp: bool,
    pub lo: Endpoint,
    pub hi: Endpoint,
}

impl FlowKey {
    /// Key and whether the packet travels lo → hi.
    #[must_use]
    pub fn of(r: &Record) -> Option<(Self, bool)> {
        let d = &r.decoded;
        if d.issues & super::decode::ISSUE_FRAGMENT != 0 {
            return None;
        }
        let (sp, dp) = d.ports()?;
        let tcp = d.tcp().is_some();
        let a = Endpoint { ip: d.src_ip()?, port: sp };
        let b = Endpoint { ip: d.dst_ip()?, port: dp };
        Some(if a <= b { (Self { tcp, lo: a, hi: b }, true) } else { (Self { tcp, lo: b, hi: a }, false) })
    }

    #[must_use]
    pub fn id(&self) -> String {
        format!("{} {} {} {} {}", if self.tcp { "tcp" } else { "udp" }, self.lo.ip, self.lo.port, self.hi.ip, self.hi.port)
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s.split(' ');
        let tcp = match it.next()? {
            "tcp" => true,
            "udp" => false,
            _ => return None,
        };
        let lo = Endpoint { ip: it.next()?.parse().ok()?, port: it.next()?.parse().ok()? };
        let hi = Endpoint { ip: it.next()?.parse().ok()?, port: it.next()?.parse().ok()? };
        it.next().is_none().then_some(Self { tcp, lo, hi })
    }
}

/// Derived per-packet observation. Serialized as `{kind, ...}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Note {
    /// Covers sequence space already seen in this direction, too late to be reordering
    Retransmission,
    /// Covers already-seen sequence space shortly after a later segment
    OutOfOrder,
    /// Starts beyond the next expected sequence number: a segment was not captured or retained
    PreviousSegmentNotCaptured,
    #[serde(rename_all = "camelCase")]
    DuplicateAck { count: u32 },
    ZeroWindow,
    WindowUpdate,
    KeepAlive,
    Reset,
    /// SYN/ACK; RTT measured from the SYN as seen at the capture point
    #[serde(rename_all = "camelCase")]
    HandshakeSynAck { rtt_us: i64 },
    /// Final ACK of the handshake; time from the SYN/ACK
    #[serde(rename_all = "camelCase")]
    HandshakeAck { delta_us: i64 },
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpFlow {
    /// Endpoint that sent the first SYN without ACK ("lo" or "hi"); `None` if no SYN retained
    pub client: Option<&'static str>,
    pub syn_us: Option<i64>,
    pub syn_ack_us: Option<i64>,
    pub ack_us: Option<i64>,
    /// SYN → SYN/ACK as seen at the capture point
    pub handshake_rtt_us: Option<i64>,
    /// SYN/ACK → ACK
    pub ack_delay_us: Option<i64>,
    pub state: &'static str,
    pub fin_lo: bool,
    pub fin_hi: bool,
    pub resets: u32,
    pub retransmissions: u32,
    pub out_of_order: u32,
    pub not_captured: u32,
    pub duplicate_acks: u32,
    pub zero_windows: u32,
    pub window_updates: u32,
    pub keep_alives: u32,
    pub mss_lo: Option<u16>,
    pub mss_hi: Option<u16>,
    pub wscale_lo: Option<u8>,
    pub wscale_hi: Option<u8>,
    pub min_window_lo: Option<u32>,
    pub min_window_hi: Option<u32>,
    pub max_window_lo: Option<u32>,
    pub max_window_hi: Option<u32>,
    pub payload_lo_to_hi: u64,
    pub payload_hi_to_lo: u64,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UdpFlow {
    pub min_len: Option<u16>,
    pub max_len: Option<u16>,
    pub total_payload: u64,
    /// `[unix second, datagrams]`, oldest first
    pub activity: Vec<[i64; 2]>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowSummary {
    pub id: String,
    pub protocol: &'static str,
    pub lo_ip: String,
    pub lo_port: u16,
    pub hi_ip: String,
    pub hi_port: u16,
    pub first_us: i64,
    pub last_us: i64,
    pub packets_lo_to_hi: u64,
    pub packets_hi_to_lo: u64,
    pub bytes_lo_to_hi: u64,
    pub bytes_hi_to_lo: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp: Option<TcpFlow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub udp: Option<UdpFlow>,
    /// Application, when any retained packet of the flow was attributed
    pub app: Option<String>,
}

#[derive(Default)]
struct Dir {
    /// Highest sequence number + length seen (next expected)
    next_seq: Option<u32>,
    last_advance_us: i64,
    last_ack: Option<u32>,
    last_win: Option<u16>,
    dup_count: u32,
    isn: Option<u32>,
}

struct State {
    summary: FlowSummary,
    lo: Dir,
    hi: Dir,
}

#[derive(Default)]
pub struct Analysis {
    pub flows: HashMap<FlowKey, FlowSummary>,
    pub notes: HashMap<u64, Vec<Note>>,
    /// Relative sequence/ack numbers per packet (when the flow's SYNs were retained)
    pub relative: HashMap<u64, (Option<u32>, Option<u32>)>,
}

/// Sequence-space comparison modulo 2^32: positive when `a` is after `b`.
fn seq_diff(a: u32, b: u32) -> i32 {
    i32::from_ne_bytes(a.wrapping_sub(b).to_ne_bytes())
}

/// Analyses packets in capture order.
pub fn analyze<'a>(records: impl Iterator<Item = &'a Record>) -> Analysis {
    let mut states: HashMap<FlowKey, State> = HashMap::new();
    let mut out = Analysis::default();
    for r in records {
        let Some((key, lo_to_hi)) = FlowKey::of(r) else { continue };
        let st = states.entry(key).or_insert_with(|| State {
            summary: FlowSummary {
                id: key.id(),
                protocol: if key.tcp { "TCP" } else { "UDP" },
                lo_ip: key.lo.ip.to_string(),
                lo_port: key.lo.port,
                hi_ip: key.hi.ip.to_string(),
                hi_port: key.hi.port,
                first_us: r.ts_us,
                last_us: r.ts_us,
                packets_lo_to_hi: 0,
                packets_hi_to_lo: 0,
                bytes_lo_to_hi: 0,
                bytes_hi_to_lo: 0,
                tcp: key.tcp.then(|| TcpFlow { state: "no handshake retained", ..TcpFlow::default() }),
                udp: (!key.tcp).then(UdpFlow::default),
                app: None,
            },
            lo: Dir::default(),
            hi: Dir::default(),
        });
        let s = &mut st.summary;
        s.last_us = r.ts_us;
        if lo_to_hi {
            s.packets_lo_to_hi += 1;
            s.bytes_lo_to_hi += u64::from(r.wire_len);
        } else {
            s.packets_hi_to_lo += 1;
            s.bytes_hi_to_lo += u64::from(r.wire_len);
        }
        if s.app.is_none() {
            s.app = r.app.as_ref().map(|a| a.name.clone());
        }
        if let Some(t) = r.decoded.tcp() {
            let notes = tcp_packet(st, t, r.ts_us, lo_to_hi);
            let (me, _) = if lo_to_hi { (&st.lo, &st.hi) } else { (&st.hi, &st.lo) };
            let other = if lo_to_hi { &st.hi } else { &st.lo };
            let rel_seq = me.isn.map(|i| t.seq.wrapping_sub(i));
            let rel_ack = (t.flags & TCP_ACK != 0).then_some(()).and(other.isn).map(|i| t.ack.wrapping_sub(i));
            out.relative.insert(r.id, (rel_seq, rel_ack));
            if !notes.is_empty() {
                out.notes.insert(r.id, notes);
            }
        } else if let (Some(u), Some(len)) = (st.summary.udp.as_mut(), r.decoded.udp_payload_len()) {
            u.min_len = Some(u.min_len.map_or(len, |m| m.min(len)));
            u.max_len = Some(u.max_len.map_or(len, |m| m.max(len)));
            u.total_payload += u64::from(len);
            let sec = r.ts_us.div_euclid(1_000_000);
            match u.activity.last_mut() {
                Some(b) if b[0] == sec => b[1] += 1,
                _ => {
                    u.activity.push([sec, 1]);
                    if u.activity.len() > MAX_ACTIVITY_BUCKETS {
                        u.activity.remove(0);
                    }
                }
            }
        }
    }
    out.flows = states.into_iter().map(|(k, s)| (k, s.summary)).collect();
    out
}

#[allow(clippy::too_many_lines)]
fn tcp_packet(st: &mut State, t: &Tcp, ts: i64, lo_to_hi: bool) -> Vec<Note> {
    let mut notes = Vec::new();
    let flow = st.summary.tcp.get_or_insert_with(TcpFlow::default);
    let syn = t.has(TCP_SYN);
    let ack = t.has(TCP_ACK);
    let fin = t.has(TCP_FIN);
    let rst = t.has(TCP_RST);
    let len = t.segment_len;
    let space = len + u32::from(syn) + u32::from(fin);

    // handshake and options
    if syn {
        let (mss, ws) = if lo_to_hi { (&mut flow.mss_lo, &mut flow.wscale_lo) } else { (&mut flow.mss_hi, &mut flow.wscale_hi) };
        *mss = t.mss().or(*mss);
        *ws = t.window_scale().or(*ws);
        let me = if lo_to_hi { &mut st.lo } else { &mut st.hi };
        if me.isn.is_none() {
            me.isn = Some(t.seq);
        }
        if !ack && flow.syn_us.is_none() {
            flow.syn_us = Some(ts);
            flow.client = Some(if lo_to_hi { "lo" } else { "hi" });
            flow.state = "handshake started";
        } else if ack && flow.syn_ack_us.is_none() {
            flow.syn_ack_us = Some(ts);
            if let Some(s) = flow.syn_us {
                let rtt = ts - s;
                flow.handshake_rtt_us = Some(rtt);
                notes.push(Note::HandshakeSynAck { rtt_us: rtt });
            }
        }
    } else if ack && flow.ack_us.is_none() && flow.syn_ack_us.is_some() {
        let from_client = flow.client == Some(if lo_to_hi { "lo" } else { "hi" });
        if from_client {
            flow.ack_us = Some(ts);
            let d = ts - flow.syn_ack_us.unwrap_or(ts);
            flow.ack_delay_us = Some(d);
            notes.push(Note::HandshakeAck { delta_us: d });
            flow.state = "established";
        }
    }
    if fin {
        if lo_to_hi {
            flow.fin_lo = true;
        } else {
            flow.fin_hi = true;
        }
        flow.state = if flow.fin_lo && flow.fin_hi { "closed (FIN both ways)" } else { "closing (FIN one way)" };
    }
    if rst {
        flow.resets += 1;
        flow.state = "reset";
        notes.push(Note::Reset);
    }
    if !syn && !fin && !rst && flow.state == "no handshake retained" {
        flow.state = "active (handshake not retained)";
    }
    if lo_to_hi {
        flow.payload_lo_to_hi += u64::from(len);
    } else {
        flow.payload_hi_to_lo += u64::from(len);
    }
    let scale = match (flow.wscale_lo, flow.wscale_hi) {
        (Some(l), Some(h)) => Some(if lo_to_hi { l } else { h }),
        _ => None,
    };
    let win = u32::from(t.window) << scale.unwrap_or(0).min(14);
    if !syn {
        let (minw, maxw) = if lo_to_hi { (&mut flow.min_window_lo, &mut flow.max_window_lo) } else { (&mut flow.min_window_hi, &mut flow.max_window_hi) };
        *minw = Some(minw.map_or(win, |m| m.min(win)));
        *maxw = Some(maxw.map_or(win, |m| m.max(win)));
    }

    let (me, other) = if lo_to_hi { (&mut st.lo, &st.hi) } else { (&mut st.hi, &st.lo) };
    if rst {
        return notes;
    }
    // sequence analysis
    if space > 0 || len == 0 {
        match me.next_seq {
            Some(next) if len <= 1 && !syn && !fin && seq_diff(t.seq, next.wrapping_sub(1)) == 0 && ack => {
                notes.push(Note::KeepAlive);
                flow.keep_alives += 1;
            }
            Some(next) if space > 0 && seq_diff(t.seq, next) > 0 => {
                notes.push(Note::PreviousSegmentNotCaptured);
                flow.not_captured += 1;
            }
            Some(next) if space > 0 && seq_diff(t.seq, next) < 0 => {
                let acked = other.last_ack.is_some_and(|a| seq_diff(a, t.seq.wrapping_add(space)) >= 0);
                if !acked && ts - me.last_advance_us < OOO_THRESHOLD_US {
                    notes.push(Note::OutOfOrder);
                    flow.out_of_order += 1;
                } else {
                    notes.push(Note::Retransmission);
                    flow.retransmissions += 1;
                }
            }
            _ => {}
        }
        let end = t.seq.wrapping_add(space);
        if space > 0 && me.next_seq.is_none_or(|n| seq_diff(end, n) > 0) {
            me.next_seq = Some(end);
            me.last_advance_us = ts;
        }
    }
    // acknowledgments and windows
    if ack {
        let same_ack = me.last_ack == Some(t.ack);
        let same_win = me.last_win == Some(t.window);
        if space == 0 && same_ack && same_win && !notes.contains(&Note::KeepAlive) {
            me.dup_count += 1;
            flow.duplicate_acks += 1;
            notes.push(Note::DuplicateAck { count: me.dup_count });
        } else if !same_ack {
            me.dup_count = 0;
        }
        if space == 0 && same_ack && !same_win && me.last_win.is_some() && t.window != 0 {
            notes.push(Note::WindowUpdate);
            flow.window_updates += 1;
        }
        me.last_ack = Some(t.ack);
    }
    if t.window == 0 && !syn {
        notes.push(Note::ZeroWindow);
        flow.zero_windows += 1;
    }
    me.last_win = Some(t.window);
    notes
}

#[must_use]
pub fn note_text(n: &Note) -> String {
    match n {
        Note::Retransmission => "Retransmission (sequence space already seen)".into(),
        Note::OutOfOrder => "Out of order (arrived within 3 ms of a later segment)".into(),
        Note::PreviousSegmentNotCaptured => "Previous segment not captured or not retained".into(),
        Note::DuplicateAck { count } => format!("Duplicate ACK #{count}"),
        Note::ZeroWindow => "Zero window".into(),
        Note::WindowUpdate => "Window update".into(),
        Note::KeepAlive => "Keep-alive".into(),
        Note::Reset => "Connection reset".into(),
        Note::HandshakeSynAck { rtt_us } => format!("SYN → SYN/ACK {:.3} ms", ms(*rtt_us)),
        Note::HandshakeAck { delta_us } => format!("SYN/ACK → ACK {:.3} ms", ms(*delta_us)),
    }
}

#[allow(clippy::cast_precision_loss)]
fn ms(us: i64) -> f64 {
    us as f64 / 1000.0
}
