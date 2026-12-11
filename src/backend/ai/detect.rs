//! Answer detection from one connection's packet timing (sizes and directions only, never content).
//! Everything it outputs is inferred.
//!
//! 1. Request groups: upload bursts of at least `req_min` payload bytes; bursts closer than
//!    `group_gap` form one group (an answer request often comes with pre-flight calls).
//! 2. Downstream bursts: downstream data packets closer than `burst_gap`. Bursts larger than
//!    `big_burst` are bulk transfers and do not define streaming.
//! 3. Episodes: runs of downstream bursts with silences shorter than `gap`, split where a new request
//!    arrives during a pause of at least `split` on engine connections (several answers on one kept-alive connection).
//! 4. An episode is a streamed answer when it is dense somewhere (`onset_n` small bursts within
//!    `onset_win`) and lasts `min_stream` with `min_bursts` small bursts. It starts at the latest
//!    request group before the dense onset.
//! 5. On inference-engine connections, a request answered by one delayed block is a non-streamed answer.
//!
//! Validated (experiments/aidetect): local and LAN Ollama, streamed and not, agent calls. Cloud web
//! apps are NOT validated (one real `ChatGPT` sample, wrong): the engine runs this on cloud
//! connections only when explicitly enabled.

#![allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]

use serde::Serialize;

#[derive(Clone, Debug)]
pub struct Params {
    pub req_min: u32,
    pub req_gap_us: i64,
    pub group_gap_us: i64,
    pub small_down: u32,
    pub big_burst: u64,
    pub gap_us: i64,
    pub burst_gap_us: i64,
    pub onset_n: usize,
    pub onset_win_us: i64,
    pub min_stream_us: i64,
    /// On inference-engine connections (only generation endpoints stream there)
    pub min_stream_engine_us: i64,
    pub min_bursts: usize,
    pub max_ttfb_us: i64,
    pub split_us: i64,
    /// Least wait before a non-streamed engine answer (metadata calls answer in ~30 ms)
    pub min_wait_us: i64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            req_min: 120,
            req_gap_us: 300_000,
            group_gap_us: 500_000,
            small_down: 80,
            big_burst: 4096,
            gap_us: 5_000_000,
            burst_gap_us: 10_000,
            onset_n: 4,
            onset_win_us: 2_000_000,
            min_stream_us: 800_000,
            min_stream_engine_us: 200_000,
            min_bursts: 5,
            max_ttfb_us: 60_000_000,
            split_us: 1_000_000,
            min_wait_us: 150_000,
        }
    }
}

/// One payload-carrying packet of a connection.
#[derive(Clone, Copy, Debug)]
pub struct Ev {
    pub t_us: i64,
    pub up: bool,
    pub len: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerKind {
    Streamed,
    /// Streamed, but no request was seen before it (connection reused from before capture, or cut)
    StreamedRequestNotSeen,
    NonStreamed,
}

/// An answer inferred from packet timing.
#[derive(Clone, Debug, Serialize)]
pub struct Answer {
    pub kind: AnswerKind,
    pub start_us: i64,
    pub ttfb_ms: f64,
    pub duration_ms: f64,
    pub request_bytes: u64,
    pub down_bytes: u64,
    pub bursts: u32,
}

type Span = (i64, i64, u64);

/// Answers in a time-ordered slice of one connection's packets.
#[must_use]
pub fn detect(ev: &[Ev], p: &Params, engine: bool) -> Vec<Answer> {
    // 1. request bursts -> groups
    let mut reqs: Vec<Span> = vec![];
    let mut cur: Option<Span> = None;
    for e in ev.iter().filter(|e| e.up) {
        match cur {
            Some((s0, last, b)) if e.t_us - last <= p.req_gap_us => cur = Some((s0, e.t_us, b + u64::from(e.len))),
            _ => {
                reqs.extend(cur.take().filter(|c| c.2 >= u64::from(p.req_min)));
                cur = Some((e.t_us, e.t_us, u64::from(e.len)));
            }
        }
    }
    reqs.extend(cur.filter(|c| c.2 >= u64::from(p.req_min)));
    let mut groups: Vec<Span> = vec![];
    for r in reqs {
        match groups.last_mut() {
            Some(g) if r.0 - g.1 <= p.group_gap_us => {
                g.1 = r.1;
                g.2 += r.2;
            }
            _ => groups.push(r),
        }
    }
    // 2. downstream bursts (start, end, bytes)
    let mut bursts: Vec<Span> = vec![];
    for e in ev.iter().filter(|e| !e.up && e.len > p.small_down) {
        match bursts.last_mut() {
            Some(b) if e.t_us - b.1 <= p.burst_gap_us => {
                b.1 = e.t_us;
                b.2 += u64::from(e.len);
            }
            _ => bursts.push((e.t_us, e.t_us, u64::from(e.len))),
        }
    }
    let group_before = |t: i64| groups.iter().rev().find(|g| g.0 <= t && t - g.0 <= p.max_ttfb_us).copied();
    let mut out = vec![];
    let mut covered_until = i64::MIN;
    // 3. episodes
    let mut i = 0;
    while i < bursts.len() {
        let mut j = i;
        // on engine connections, a new request during a pause of at least `split_us` starts a new answer
        // (kept-alive connections); not on web apps, which upload telemetry during thinking pauses
        let new_request = |a: i64, b: i64| engine && b - a >= p.split_us && groups.iter().any(|g| g.0 > a && g.0 < b);
        while j + 1 < bursts.len() && bursts[j + 1].0 - bursts[j].1 <= p.gap_us && !new_request(bursts[j].1, bursts[j + 1].0) {
            j += 1;
        }
        let small: Vec<usize> = (i..=j).filter(|&x| bursts[x].2 <= p.big_burst).collect();
        // 4. dense onset
        let onset = (0..small.len())
            .find(|&k| k + p.onset_n <= small.len() && bursts[small[k + p.onset_n - 1]].1 - bursts[small[k]].0 <= p.onset_win_us);
        if let Some(k) = onset {
            let t_on = bursts[small[k]].0;
            let end = bursts[j].1;
            let min_stream = if engine { p.min_stream_engine_us } else { p.min_stream_us };
            if end - t_on >= min_stream && small.len() - k >= p.min_bursts && t_on > covered_until {
                let g = group_before(t_on);
                let anchor = g.map_or(t_on, |g| g.0);
                let first = bursts.iter().find(|b| b.0 >= g.map_or(t_on, |g| g.1)).map_or(t_on, |b| b.0);
                out.push(Answer {
                    kind: if g.is_some() { AnswerKind::Streamed } else { AnswerKind::StreamedRequestNotSeen },
                    start_us: anchor,
                    ttfb_ms: (first - anchor) as f64 / 1e3,
                    duration_ms: (end - anchor) as f64 / 1e3,
                    request_bytes: g.map_or(0, |g| g.2),
                    down_bytes: bursts.iter().filter(|b| b.0 >= first && b.1 <= end).map(|b| b.2).sum(),
                    bursts: (small.len() - k) as u32,
                });
                covered_until = end;
            }
        }
        i = j + 1;
    }
    // 5. non-streamed answers on inference engines
    if engine {
        for g in &groups {
            if out.iter().any(|d| d.start_us == g.0) {
                continue;
            }
            let resp: Vec<&Span> = bursts.iter().filter(|b| b.0 > g.1 && b.0 - g.1 <= p.max_ttfb_us).take(3).collect();
            let Some(b) = resp.first() else { continue };
            let single = resp.len() < 3 || resp[2].0 - b.1 > p.gap_us;
            if b.0 - g.1 >= p.min_wait_us && single && b.0 > covered_until {
                let end = resp.iter().take_while(|x| x.0 - b.1 <= 1_000_000).map(|x| x.1).max().unwrap_or(b.1);
                out.push(Answer {
                    kind: AnswerKind::NonStreamed,
                    start_us: g.0,
                    ttfb_ms: (b.0 - g.0) as f64 / 1e3,
                    duration_ms: (end - g.0) as f64 / 1e3,
                    request_bytes: g.2,
                    down_bytes: b.2,
                    bursts: resp.len() as u32,
                });
            }
        }
    }
    out.sort_by_key(|d| d.start_us);
    out
}

/// Bounded per-connection buffer that runs [`detect`] on closed segments, so memory does not grow
/// with connection lifetime. A segment closes after a silence (longer while a request awaits its
/// answer), or when it reaches `cap` packets (then an answer crossing the cut may be split: counted).
pub struct Segment {
    ev: Vec<Ev>,
    last_up_req: i64,
    last_down_data: i64,
    pub cuts: u64,
}

impl Segment {
    #[must_use]
    pub fn new() -> Self {
        Self { ev: vec![], last_up_req: i64::MIN, last_down_data: i64::MIN, cuts: 0 }
    }

    /// Adds a packet; returns answers if the segment had to be cut at `cap`.
    pub fn push(&mut self, e: Ev, p: &Params, engine: bool, cap: usize) -> Vec<Answer> {
        if e.len == 0 {
            return vec![];
        }
        if e.up {
            self.last_up_req = e.t_us;
        } else if e.len > p.small_down {
            self.last_down_data = e.t_us;
        }
        self.ev.push(e);
        if self.ev.len() >= cap {
            self.cuts += 1;
            return self.close(p, engine);
        }
        vec![]
    }

    /// Closes the segment if it has been silent long enough at `now_us`.
    pub fn poll(&mut self, now_us: i64, p: &Params, engine: bool) -> Vec<Answer> {
        let Some(last) = self.ev.last().map(|e| e.t_us) else { return vec![] };
        let awaiting = self.last_up_req > self.last_down_data;
        let quiet = if awaiting { p.max_ttfb_us + p.gap_us } else { p.gap_us + 1_000_000 };
        if now_us - last > quiet { self.close(p, engine) } else { vec![] }
    }

    pub fn close(&mut self, p: &Params, engine: bool) -> Vec<Answer> {
        let out = detect(&self.ev, p, engine);
        self.ev.clear();
        self.ev.shrink_to(256);
        out
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.ev.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ev.is_empty()
    }
}

impl Default for Segment {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests;
