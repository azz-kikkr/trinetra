//! Answer detection from per-connection packet timing. All outputs are inferred.
//!
//! Per connection (HTTP/1.1, HTTP/2 over TLS, or QUIC):
//! 1. Request groups: upload bursts of at least `req_min` payload bytes; bursts closer than `group_gap`
//!    form one group (an answer POST is often accompanied by pre-flight and telemetry requests).
//! 2. Downstream bursts: downstream data packets closer than `burst_gap`. Bursts larger than
//!    `big_burst` bytes are bulk transfers (page assets, files) and do not define streaming.
//! 3. Episodes: runs of small downstream bursts with silences shorter than `gap` (reasoning models
//!    pause between streamed events).
//! 4. An episode is a streamed answer when streaming is dense somewhere in it (`onset_n` small bursts
//!    within `onset_win` seconds) and it lasts `min_stream` seconds with at least `min_bursts` small
//!    bursts. Its start is the latest request group that began before the dense onset; time to first
//!    response data and duration are measured from there.
//! 5. On local-engine connections, a request answered by one delayed block is a non-streamed answer.

use serde::Serialize;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;

#[derive(Clone, Debug, Serialize)]
pub struct Params {
    pub req_min: u32,
    pub req_gap: f64,
    pub group_gap: f64,
    pub small_down: u32,
    pub big_burst: u64,
    pub gap: f64,
    pub burst_gap: f64,
    pub onset_n: usize,
    pub onset_win: f64,
    pub min_stream: f64,
    pub min_bursts: u32,
    pub max_ttfb: f64,
}

impl Params {
    pub fn from_args(args: &[String]) -> Self {
        let f = |k: &str, d: f64| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).and_then(|v| v.parse().ok()).unwrap_or(d);
        Self {
            req_min: f("--req-min", 120.0) as u32,
            req_gap: f("--req-gap", 0.3),
            group_gap: f("--group-gap", 0.5),
            small_down: f("--small-down", 80.0) as u32,
            big_burst: f("--big-burst", 4096.0) as u64,
            gap: f("--gap", 5.0),
            burst_gap: f("--burst-gap", 0.01),
            onset_n: f("--onset-n", 4.0) as usize,
            onset_win: f("--onset-win", 2.0),
            min_stream: f("--min-stream", 0.8),
            min_bursts: f("--min-bursts", 5.0) as u32,
            max_ttfb: f("--max-ttfb", 60.0),
        }
    }
}

#[derive(Serialize)]
struct Detection {
    flow: u64,
    service: Option<String>,
    ai_kind: Option<String>,
    host: Option<String>,
    process: Option<String>,
    quic: bool,
    kind: &'static str,
    start_us: i64,
    ttfb_ms: f64,
    duration_ms: f64,
    request_bytes: u64,
    requests_absorbed: u32,
    down_bytes: u64,
    down_pkts: u32,
    bursts: u32,
    basis: &'static str,
}

struct Ev {
    t: i64,
    up: bool,
    len: u32,
}

pub fn run(dir: &Path, p: &Params, shape_only: bool) -> Result<(), String> {
    let closed = File::open(dir.join("flows_closed.jsonl")).ok().map(BufReader::new);
    let flows: HashMap<u64, serde_json::Value> = BufReader::new(File::open(dir.join("flows.jsonl")).map_err(|e| e.to_string())?)
        .lines()
        .chain(closed.into_iter().flat_map(BufRead::lines))
        .map_while(Result::ok)
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(&l).ok())
        .filter_map(|v| Some((v["id"].as_u64()?, v)))
        .collect();
    let mut evs: HashMap<u64, Vec<Ev>> = HashMap::new();
    for l in BufReader::new(File::open(dir.join("events.csv")).map_err(|e| e.to_string())?).lines().map_while(Result::ok) {
        let mut it = l.split(',');
        let (Some(t), Some(id), Some(d), Some(len)) = (it.next(), it.next(), it.next(), it.next()) else { continue };
        let (Ok(t), Ok(id), Ok(len)) = (t.parse::<i64>(), id.parse::<u64>(), len.parse::<u32>()) else { continue };
        if len > 0 {
            evs.entry(id).or_default().push(Ev { t, up: d == "u", len });
        }
    }
    let name = if shape_only { "detections_shape_only.jsonl" } else { "detections.jsonl" };
    let mut out = BufWriter::new(File::create(dir.join(name)).map_err(|e| e.to_string())?);
    let mut n = 0;
    for (id, ev) in &mut evs {
        let Some(flow) = flows.get(id) else { continue };
        let ai = flow["ai_kind"].as_str().map(str::to_string);
        if ai.is_none() && !shape_only {
            continue;
        }
        ev.sort_by_key(|e| e.t);
        let local = ai.as_deref() == Some("local");
        for mut d in detect_flow(ev, p, local) {
            d.flow = *id;
            d.service = flow["service"].as_str().map(str::to_string);
            d.ai_kind = ai.clone();
            d.host = flow["host"].as_str().map(str::to_string);
            d.process = flow["process"].as_str().map(str::to_string);
            d.quic = flow["quic"].as_bool().unwrap_or(false);
            writeln!(out, "{}", serde_json::to_string(&d).unwrap()).map_err(|e| e.to_string())?;
            n += 1;
        }
    }
    out.flush().map_err(|e| e.to_string())?;
    eprintln!("[aidetect] {n} detections -> {}", dir.join(name).display());
    Ok(())
}

fn detect_flow(ev: &[Ev], p: &Params, local: bool) -> Vec<Detection> {
    let us = |s: f64| (s * 1e6) as i64;
    // 1. request bursts -> groups (start, end, bytes)
    let mut reqs: Vec<(i64, i64, u64)> = vec![];
    let mut cur: Option<(i64, i64, u64)> = None;
    for e in ev.iter().filter(|e| e.up) {
        match cur {
            Some((s0, last, b)) if e.t - last <= us(p.req_gap) => cur = Some((s0, e.t, b + u64::from(e.len))),
            _ => {
                if let Some(c) = cur.take().filter(|c| c.2 >= u64::from(p.req_min)) {
                    reqs.push(c);
                }
                cur = Some((e.t, e.t, u64::from(e.len)));
            }
        }
    }
    if let Some(c) = cur.filter(|c| c.2 >= u64::from(p.req_min)) {
        reqs.push(c);
    }
    let mut groups: Vec<(i64, i64, u64)> = vec![];
    for r in reqs {
        match groups.last_mut() {
            Some(g) if r.0 - g.1 <= us(p.group_gap) => {
                g.1 = r.1;
                g.2 += r.2;
            }
            _ => groups.push(r),
        }
    }
    // 2. downstream bursts (start, end, bytes, packets)
    let mut bursts: Vec<(i64, i64, u64, u32)> = vec![];
    for e in ev.iter().filter(|e| !e.up && e.len > p.small_down) {
        match bursts.last_mut() {
            Some(b) if e.t - b.1 <= us(p.burst_gap) => {
                b.1 = e.t;
                b.2 += u64::from(e.len);
                b.3 += 1;
            }
            _ => bursts.push((e.t, e.t, u64::from(e.len), 1)),
        }
    }
    let mut out = vec![];
    let group_before = |t: i64| groups.iter().rev().find(|g| g.0 <= t && t - g.0 <= us(p.max_ttfb)).copied();
    // 3. episodes: runs of downstream bursts (any size keeps it alive) with silences shorter than `gap`;
    //    only small bursts count as streaming
    let mut i = 0;
    let mut covered_until = i64::MIN;
    while i < bursts.len() {
        let mut j = i;
        while j + 1 < bursts.len() && bursts[j + 1].0 - bursts[j].1 <= us(p.gap) {
            j += 1;
        }
        let ep: Vec<usize> = (i..=j).filter(|&x| bursts[x].2 <= p.big_burst).collect();
        let ep = &ep[..];
        if ep.is_empty() {
            i = j + 1;
            continue;
        }
        // 4. dense onset
        let onset = (0..ep.len()).find(|&k| k + p.onset_n <= ep.len() && bursts[ep[k + p.onset_n - 1]].1 - bursts[ep[k]].0 <= us(p.onset_win));
        if let Some(k) = onset {
            let t_on = bursts[ep[k]].0;
            let end = bursts[j].1;
            let n_small = ep.len() - k;
            if (end - t_on) as f64 / 1e6 >= p.min_stream && n_small as u32 >= p.min_bursts && t_on > covered_until {
                let g = group_before(t_on);
                let anchor = g.map_or(t_on, |g| g.0);
                let first = bursts.iter().find(|b| b.0 >= g.map_or(t_on, |g| g.1)).map_or(t_on, |b| b.0);
                let (dbytes, dpk) = bursts.iter().filter(|b| b.0 >= first && b.1 <= end).fold((0, 0), |a, b| (a.0 + b.2, a.1 + b.3));
                out.push(Detection {
                    flow: 0, service: None, ai_kind: None, host: None, process: None, quic: false,
                    kind: if g.is_some() { "streamed answer" } else { "streamed answer (request not seen)" },
                    start_us: anchor,
                    ttfb_ms: (first - anchor) as f64 / 1e3,
                    duration_ms: (end - anchor) as f64 / 1e3,
                    request_bytes: g.map_or(0, |g| g.2),
                    requests_absorbed: groups.iter().filter(|x| x.0 > anchor && x.0 < end).count() as u32,
                    down_bytes: dbytes,
                    down_pkts: dpk,
                    bursts: n_small as u32,
                    basis: "inferred from packet timing",
                });
                covered_until = end;
            }
        }
        i = j + 1;
    }
    // 5. non-streamed answers on local engines: a request answered by 1-2 bursts after a delay
    if local {
        for g in &groups {
            if out.iter().any(|d| d.start_us == g.0) {
                continue;
            }
            let resp: Vec<_> = bursts.iter().filter(|b| b.0 > g.1 && b.0 - g.1 <= us(p.max_ttfb)).take(3).collect();
            if let Some(b) = resp.first() {
                let wait = (b.0 - g.1) as f64 / 1e6;
                let single = resp.len() < 3 || resp[2].0 - b.1 > us(p.gap);
                if wait >= 0.3 && single && b.0 > covered_until {
                    let end = resp.iter().take_while(|x| x.0 - b.1 <= us(1.0)).map(|x| x.1).max().unwrap_or(b.1);
                    out.push(Detection {
                        flow: 0, service: None, ai_kind: None, host: None, process: None, quic: false,
                        kind: "non-streamed answer",
                        start_us: g.0,
                        ttfb_ms: (b.0 - g.0) as f64 / 1e3,
                        duration_ms: (end - g.0) as f64 / 1e3,
                        request_bytes: g.2,
                        requests_absorbed: 0,
                        down_bytes: b.2,
                        down_pkts: b.3,
                        bursts: resp.len() as u32,
                        basis: "inferred from packet timing",
                    });
                }
            }
        }
    }
    out.sort_by_key(|d| d.start_us);
    out
}
