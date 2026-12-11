//! Synthetic replay: labelled packet-timing traces modelled on traffic recorded by the experiment
//! (local/LAN Ollama, a web app over TLS and QUIC) plus non-AI controls, fed through the bounded
//! streaming segmenter exactly as the engine does. Deterministic (fixed seeds).

#![allow(clippy::many_single_char_names, clippy::too_many_arguments)]
use super::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
    fn f(&mut self, a: f64, b: f64) -> f64 {
        a + (b - a) * self.next()
    }
    fn n(&mut self, a: u32, b: u32) -> u32 {
        a + (self.next() * f64::from(b - a + 1)) as u32
    }
}

#[derive(Default)]
struct Trace {
    ev: Vec<Ev>,
    truth: Vec<(f64, f64, f64)>, // start, ttfb, end (seconds)
}
impl Trace {
    fn up(&mut self, t: f64, n: u32) {
        self.ev.push(Ev { t_us: (t * 1e6) as i64, up: true, len: n });
    }
    fn down(&mut self, t: f64, n: u32) {
        self.ev.push(Ev { t_us: (t * 1e6) as i64, up: false, len: n });
    }
    fn request(&mut self, mut t: f64, mut size: u32) -> f64 {
        while size > 0 {
            self.up(t, size.min(1400));
            size = size.saturating_sub(1400);
            t += 0.0002;
        }
        t
    }
    fn bulk(&mut self, mut t: f64, mut size: u32, rate: f64) -> f64 {
        while size > 0 {
            self.down(t, size.min(1400));
            size = size.saturating_sub(1400);
            t += 1400.0 / rate;
        }
        t
    }
}

fn stream(tr: &mut Trace, r: &mut Rng, mut t: f64, dur: f64, gap: (f64, f64), size: (u32, u32), pauses: u32, quic: bool) -> f64 {
    let end = t + dur;
    let mut at: Vec<f64> = (0..pauses).map(|_| r.f(t + 0.5, end - 0.5)).collect();
    at.sort_by(f64::total_cmp);
    while t < end {
        tr.down(t, r.n(size.0, size.1));
        if quic && r.next() < 0.3 {
            tr.up(t + 0.002, r.n(30, 60));
        }
        t += r.f(gap.0, gap.1);
        if at.first().is_some_and(|&a| t > a) {
            t += r.f(1.0, 4.0);
            at.remove(0);
        }
    }
    t
}

fn local(r: &mut Rng, streamed: bool) -> Trace {
    let mut tr = Trace::default();
    let mut t = 10.0;
    for _ in 0..12 {
        let t0 = t;
        tr.request(t0, r.n(150, 400));
        let first = t0 + if streamed { r.f(0.1, 0.6) } else { r.f(0.5, 6.0) };
        let end = if streamed {
            let g = if r.next() < 0.5 { (0.012, 0.025) } else { (0.02, 0.06) };
            let dur = r.f(1.0, 12.0);
            stream(&mut tr, r, first, dur, g, (130, 160), 0, false)
        } else {
            tr.bulk(first, r.n(300, 3000), 3e6)
        };
        tr.truth.push((t0, first - t0, end));
        t = end + r.f(3.0, 8.0);
    }
    tr
}

fn web(r: &mut Rng, quic: bool) -> Trace {
    let mut tr = Trace::default();
    let mut t = tr.request(10.0, 9000);
    t = tr.bulk(t + 0.15, 180_000, 3e6) + 2.0;
    for _ in 0..8 {
        let t0 = t;
        for _ in 0..r.n(1, 3) {
            let tt = tr.request(t, r.n(8000, 10000));
            tr.bulk(tt + 0.1, r.n(300, 2000), 3e6);
            t = tt + r.f(0.15, 0.3);
        }
        t = tr.request(t, r.n(12000, 16000));
        let first = t + r.f(0.4, 1.5);
        tr.bulk(first, r.n(6000, 60000), 3e6);
        let (dur, pauses) = (r.f(3.0, 25.0), r.n(0, 3));
        let end = stream(&mut tr, r, first + 0.2, dur, (0.03, 0.25), (90, 900), pauses, quic);
        for _ in 0..r.n(0, 2) {
            let at = r.f(first + 0.5, end - 0.2);
            tr.request(at, r.n(8000, 10000));
        }
        tr.truth.push((t0, first - t0, end));
        t = end + r.f(8.0, 30.0);
        if r.next() < 0.5 {
            let tt = tr.request(t, 9000);
            tr.bulk(tt + 0.1, 400, 3e6);
            t += r.f(6.0, 12.0);
        }
        if r.next() < 0.3 {
            let tt = tr.request(t, 300_000);
            tr.bulk(tt + 0.3, 2500, 3e6);
            t = tt + r.f(6.0, 12.0);
        }
    }
    tr
}

/// Feeds the trace through the streaming segmenter with a small cap to exercise cuts.
fn run(tr: &mut Trace, engine: bool, cap: usize) -> (Vec<Answer>, u64) {
    tr.ev.sort_by_key(|e| e.t_us);
    let p = Params::default();
    let mut s = Segment::new();
    let mut out = vec![];
    let mut next_poll = 0;
    for e in &tr.ev {
        if e.t_us >= next_poll {
            out.extend(s.poll(e.t_us, &p, engine));
            next_poll = e.t_us + 1_000_000;
        }
        out.extend(s.push(*e, &p, engine, cap));
    }
    out.extend(s.close(&p, engine));
    (out, s.cuts)
}

fn score(tr: &Trace, found: &[Answer]) -> (usize, usize, f64) {
    let mut used = vec![false; found.len()];
    let mut tp = 0;
    let mut ttfb_err: f64 = 0.0;
    for &(s, ttfb, _) in &tr.truth {
        if let Some(i) = (0..found.len()).find(|&i| !used[i] && (found[i].start_us as f64 / 1e6 - s).abs() <= 1.5) {
            used[i] = true;
            tp += 1;
            ttfb_err = ttfb_err.max((found[i].ttfb_ms / 1e3 - ttfb).abs());
        }
    }
    (tp, used.iter().filter(|u| !**u).count(), ttfb_err)
}

#[test]
fn engines_streamed_and_not() {
    for seed in [7, 8, 9] {
        let mut r = Rng(seed * 2_654_435_761);
        for streamed in [true, false] {
            let mut tr = local(&mut r, streamed);
            let (found, _) = run(&mut tr, true, 8192);
            let (tp, fp, ttfb) = score(&tr, &found);
            assert_eq!((tp, fp), (12, 0), "seed {seed} streamed {streamed}");
            assert!(ttfb < 0.05, "ttfb error {ttfb}");
        }
    }
}

#[test]
fn web_pattern_tls_and_quic() {
    for seed in [7, 8, 9] {
        let mut r = Rng(seed * 40_503);
        for quic in [false, true] {
            let mut tr = web(&mut r, quic);
            let (found, _) = run(&mut tr, false, 8192);
            let (tp, fp, _) = score(&tr, &found);
            assert_eq!((tp, fp), (8, 0), "seed {seed} quic {quic}");
        }
    }
}

#[test]
fn bounded_segments_are_cut_and_counted() {
    let mut r = Rng(11);
    let mut tr = local(&mut r, true);
    let (found, cuts) = run(&mut tr, true, 300);
    assert!(cuts > 0);
    // cutting may split answers but must not invent many
    assert!(found.len() <= 12 + cuts as usize);
}

#[test]
fn non_ai_controls_are_quiet_or_bulk() {
    let mut r = Rng(5);
    // video segments: big bulk bursts every 2-6 s
    let mut v = Trace::default();
    let mut t = 0.0;
    for _ in 0..60 {
        v.request(t, 1200);
        v.bulk(t + 0.05, r.n(500_000, 2_000_000), 6e6);
        t += r.f(2.0, 6.0);
    }
    assert!(run(&mut v, false, 8192).0.is_empty());
    // chat trickle: one message every 2-8 s
    let mut c = Trace::default();
    let mut t = 0.0;
    for _ in 0..120 {
        c.down(t, r.n(80, 600));
        t += r.f(2.0, 8.0);
    }
    assert!(run(&mut c, false, 8192).0.is_empty());
    // software download
    let mut d = Trace::default();
    d.bulk(0.0, 80_000_000, 8e6);
    assert!(run(&mut d, false, 8192).0.is_empty());
}

