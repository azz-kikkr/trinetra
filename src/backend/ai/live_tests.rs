//! Live validation with a synthetic workload (no browser, no Python): starts the Monitor, sends
//! streamed and non-streamed requests to an Ollama engine on another machine of the network, and
//! compares the engine's inferred answers with the workload's own timing.
//!
//! `TRINETRA_AI_TEST_OLLAMA=<host>:11434 [TRINETRA_AI_TEST_MODEL=<model>] cargo test --release -p sniffnet
//! --lib --features ai ai_live -- --ignored --nocapture`

#![allow(clippy::doc_markdown, clippy::print_stdout, clippy::unwrap_used, clippy::expect_used, clippy::cast_precision_loss)]

use crate::backend::Monitor;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Truth {
    start_us: i64,
    ttfb_ms: f64,
    duration_ms: f64,
    streamed: bool,
}

fn now_us() -> i64 {
    i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros()).unwrap()
}

/// One request, on `conn` (opened if None, so callers choose fresh or kept-alive). Returns the ground truth.
fn ask(conn: &mut Option<TcpStream>, addr: &str, path: &str, body: &str, streamed: bool) -> Option<Truth> {
    if conn.is_none() {
        let s = TcpStream::connect(addr).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(120))).ok()?;
        *conn = Some(s);
    }
    let s = conn.as_mut()?;
    let start = now_us();
    let t0 = Instant::now();
    write!(s, "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).ok()?;
    let mut r = BufReader::new(s.try_clone().ok()?);
    let mut line = String::new();
    r.read_line(&mut line).ok()?;
    let ttfb = t0.elapsed();
    let mut chunked = false;
    let mut length = 0usize;
    loop {
        line.clear();
        r.read_line(&mut line).ok()?;
        let l = line.to_ascii_lowercase();
        chunked |= l.starts_with("transfer-encoding: chunked");
        if let Some(v) = l.strip_prefix("content-length:") {
            length = v.trim().parse().unwrap_or(0);
        }
        if line == "\r\n" {
            break;
        }
    }
    if chunked {
        loop {
            line.clear();
            r.read_line(&mut line).ok()?;
            let n = usize::from_str_radix(line.trim(), 16).ok()?;
            let mut chunk = vec![0; n + 2];
            r.read_exact(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
        }
    } else {
        let mut b = vec![0; length];
        r.read_exact(&mut b).ok()?;
    }
    Some(Truth { start_us: start, ttfb_ms: ttfb.as_secs_f64() * 1e3, duration_ms: t0.elapsed().as_secs_f64() * 1e3, streamed })
}

#[test]
#[ignore = "needs TRINETRA_AI_TEST_OLLAMA and live capture"]
fn ai_live() {
    let Ok(addr) = std::env::var("TRINETRA_AI_TEST_OLLAMA") else {
        println!("TRINETRA_AI_TEST_OLLAMA not set; skipped");
        return;
    };
    let model = std::env::var("TRINETRA_AI_TEST_MODEL").unwrap_or_else(|_| "qwen2.5-coder:1.5b".into());
    let dir = std::env::temp_dir().join(format!("trinetra-ai-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let monitor = Monitor::start(Some(dir.clone()));
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(20) && monitor.now().state != crate::backend::MonitorState::Running {
        std::thread::sleep(Duration::from_millis(250));
    }
    let warmup = std::env::var("TRINETRA_AI_TEST_WARMUP").ok().and_then(|v| v.parse().ok()).unwrap_or(2);
    std::thread::sleep(Duration::from_secs(warmup));
    let cpu0 = cpu_seconds();
    let prompts = ["Write a haiku about rivers.", "Explain TCP slow start in two sentences.", "List three prime numbers and why.", "Describe a cat in 40 words."];
    let mut truth = vec![];
    let mut kept: Option<TcpStream> = None;
    for (i, p) in prompts.iter().cycle().take(8).enumerate() {
        let streamed = i % 4 != 3;
        let opts = r#""options":{"num_predict":120}"#;
        let (path, body) = if streamed {
            ("/api/chat", format!(r#"{{"model":"{model}","messages":[{{"role":"user","content":"{p}"}}],"stream":true,{opts}}}"#))
        } else {
            ("/api/generate", format!(r#"{{"model":"{model}","prompt":"{p}","stream":false,{opts}}}"#))
        };
        // half the requests on a fresh connection, half on one kept-alive connection (agents do that)
        let mut fresh = None;
        let conn = if i % 2 == 0 { &mut fresh } else { &mut kept };
        if let Some(t) = ask(conn, &addr, path, &body, streamed) {
            println!("workload {} {:>7.0} ms ttfb {:>6.0} ms ({})", if streamed { "streamed    " } else { "non-streamed" }, t.duration_ms, t.ttfb_ms, if i % 2 == 0 { "new connection" } else { "kept-alive" });
            truth.push(t);
        }
        // negatives: metadata calls are not answers
        let mut neg = None;
        let _ = ask(&mut neg, &addr, "/api/show", &format!(r#"{{"model":"{model}"}}"#), false);
        std::thread::sleep(Duration::from_secs(3));
    }
    drop(kept);
    // segments close after a silence; connections close after idling
    std::thread::sleep(Duration::from_secs(10));
    let snap = monitor.ai().expect("engine running");
    let cpu = cpu_seconds().zip(cpu0).map(|(a, b)| a - b);
    let found: Vec<_> = snap.answers.iter().filter(|a| a.service.service == "Ollama").collect();
    let mut used = vec![false; found.len()];
    let (mut tp, mut ttfb_err, mut dur_err) = (0, vec![], vec![]);
    for t in &truth {
        if let Some(i) = (0..found.len()).find(|&i| !used[i] && (found[i].answer.start_us - t.start_us).abs() <= 1_500_000) {
            used[i] = true;
            tp += 1;
            ttfb_err.push((found[i].answer.ttfb_ms - t.ttfb_ms).abs());
            dur_err.push((found[i].answer.duration_ms - t.duration_ms).abs());
        } else {
            println!("missed {} answer at +{:.1}s", if t.streamed { "streamed" } else { "non-streamed" }, (t.start_us - truth[0].start_us) as f64 / 1e6);
        }
    }
    for (i, a) in found.iter().enumerate().filter(|(i, _)| !used[*i]) {
        println!("extra #{i}: {:?} at +{:.1}s {:.0} ms", a.answer.kind, (a.answer.start_us - truth[0].start_us) as f64 / 1e6, a.answer.duration_ms);
    }
    ttfb_err.sort_by(f64::total_cmp);
    dur_err.sort_by(f64::total_cmp);
    let med = |v: &[f64]| v.get(v.len() / 2).copied().unwrap_or(f64::NAN);
    println!("answers {} found {tp} extra {} | TTFB err median {:.0} ms, duration err median {:.0} ms", truth.len(), found.len() - tp, med(&ttfb_err), med(&dur_err));
    for u in &snap.usage {
        println!("usage {:<20} -> {:<14} {:?}/{:?} via {} in {} out {}", u.key.app, u.key.service.service, u.key.service.location, u.key.service.kind, u.key.service.basis, u.bytes_in, u.bytes_out);
    }
    println!("stats {:?}", snap.stats);
    println!("loopback {:?}", snap.stats.loopback);
    println!("process CPU during workload: {cpu:?} s (whole Monitor, not only the AI engine)");
    let stored: i64 = rusqlite::Connection::open(dir.join("ai.sqlite"))
        .and_then(|c| c.query_row("select count(*) from answer", [], |r| r.get(0)))
        .unwrap_or(-1);
    println!("ai.sqlite answers stored: {stored}");
    crate::backend::shutdown();
    assert!(!truth.is_empty(), "workload failed (is the engine reachable?)");
    assert!(tp * 10 >= truth.len() * 8, "recall below 0.8");
}

#[cfg(windows)]
fn cpu_seconds() -> Option<f64> {
    let pid = std::process::id();
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &format!("(Get-Process -Id {pid}).TotalProcessorTime.TotalSeconds")])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().replace(',', ".").parse().ok()
}

#[cfg(not(windows))]
fn cpu_seconds() -> Option<f64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let f: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    Some((f.get(11)?.parse::<f64>().ok()? + f.get(12)?.parse::<f64>().ok()?) / 100.0)
}

/// Fake inference engine on loopback port 1234 (LM Studio's port; no model loaded): streamed answers
/// as chunked tokens every 15-40 ms after a delay, or one delayed block. Checks the loopback source,
/// direction by engine port, labelling and detection on this machine.
#[test]
#[ignore = "opens the loopback capture and a local server on port 1234"]
fn ai_live_loopback() {
    use std::net::TcpListener;
    let Ok(listener) = TcpListener::bind("127.0.0.1:1234") else {
        println!("port 1234 busy; skipped");
        return;
    };
    std::thread::spawn(move || {
        for (n, conn) in listener.incoming().enumerate() {
            let Ok(mut c) = conn else { continue };
            std::thread::spawn(move || {
                let mut r = BufReader::new(c.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    let mut len = 0usize;
                    loop {
                        line.clear();
                        if r.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            len = v.trim().parse().unwrap_or(0);
                        }
                        if line == "\r\n" {
                            break;
                        }
                    }
                    let mut body = vec![0; len];
                    if r.read_exact(&mut body).is_err() {
                        return;
                    }
                    let streamed = !String::from_utf8_lossy(&body).contains("\"stream\":false");
                    std::thread::sleep(Duration::from_millis(150 + 97 * (n as u64 % 7)));
                    if streamed {
                        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n");
                        for i in 0..(40 + 13 * (n % 5)) {
                            let tok = format!("{{\"message\":{{\"content\":\"token{i}\"}},\"done\":false,\"pad\":\"................................................................................\"}}\n");
                            let _ = write!(c, "{:x}\r\n{tok}\r\n", tok.len());
                            std::thread::sleep(Duration::from_millis(15 + (i as u64 * 7) % 25));
                        }
                        let _ = c.write_all(b"0\r\n\r\n");
                    } else {
                        let block = "x".repeat(900);
                        let _ = write!(c, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{block}", block.len());
                    }
                }
            });
        }
    });
    let monitor = Monitor::start(None);
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(20) && monitor.now().state != crate::backend::MonitorState::Running {
        std::thread::sleep(Duration::from_millis(250));
    }
    std::thread::sleep(Duration::from_secs(3));
    let mut truth = vec![];
    let mut kept: Option<TcpStream> = None;
    for i in 0..10 {
        let streamed = i % 5 != 4;
        let body = format!(r#"{{"model":"fake","stream":{streamed}}}"#);
        let mut fresh = None;
        let conn = if i % 2 == 0 { &mut fresh } else { &mut kept };
        if let Some(t) = ask(conn, "127.0.0.1:1234", "/api/chat", &body, streamed) {
            truth.push(t);
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    drop(kept);
    std::thread::sleep(Duration::from_secs(10));
    let snap = monitor.ai().expect("engine running");
    println!("loopback {:?}", snap.stats.loopback);
    let found: Vec<_> = snap.answers.iter().filter(|a| a.service.service == "LM Studio").collect();
    let tp = truth.iter().filter(|t| found.iter().any(|a| (a.answer.start_us - t.start_us).abs() <= 1_500_000)).count();
    for a in &found {
        println!("found {:?} {:?} app {} via {} ttfb {:.0} ms dur {:.0} ms", a.answer.kind, a.service.location, a.app, a.service.basis, a.answer.ttfb_ms, a.answer.duration_ms);
    }
    for u in snap.usage.iter().filter(|u| u.key.service.service == "LM Studio") {
        println!("usage {} -> {} {:?} in {} out {} (payload bytes)", u.key.app, u.key.service.service, u.key.service.location, u.bytes_in, u.bytes_out);
    }
    println!("answers {} found {tp} extra {}", truth.len(), found.len().saturating_sub(tp));
    crate::backend::shutdown();
    assert!(snap.stats.loopback.as_deref().is_some_and(|s| s.starts_with("capturing")), "loopback source not running");
    assert_eq!(tp, truth.len());
    assert_eq!(found.len(), truth.len());
}

/// Agent task end to end in Rust: Claude Code on a LAN Ollama model exports OpenTelemetry (protobuf) to
/// the in-process receiver; the task is verified (baseline fails, after passes, clean copy, twice) and
/// attributed. Needs `claude` on PATH and TRINETRA_AI_TEST_OLLAMA. Uses no cloud model.
#[test]
#[ignore = "runs Claude Code against a LAN Ollama"]
fn ai_agent_task_live() {
    use crate::backend::ai::telemetry::{Store, attrib, otlp, tasks};
    let Ok(addr) = std::env::var("TRINETRA_AI_TEST_OLLAMA") else {
        println!("TRINETRA_AI_TEST_OLLAMA not set; skipped");
        return;
    };
    let model = std::env::var("TRINETRA_AI_TEST_MODEL").unwrap_or_else(|_| "qwen2.5-coder:1.5b".into());
    let dir = std::env::temp_dir().join(format!("trinetra-ai-task-{}", std::process::id()));
    let proj = dir.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("calc.py"), "def add(a, b):\n    return a + b\n").unwrap();
    std::fs::write(
        proj.join("test_calc.py"),
        "import unittest\nfrom calc import add, mul\n\nclass T(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n    def test_mul(self):\n        self.assertEqual(mul(2, 3), 6)\n\nif __name__ == '__main__':\n    unittest.main()\n",
    )
    .unwrap();
    let db = dir.join("ai.sqlite");
    drop(Store::open(&db).unwrap());
    let port = 14_332;
    otlp::start(Some(db.clone()), port);
    std::thread::sleep(Duration::from_millis(300));
    let claude = if cfg!(windows) { "claude.exe" } else { "claude" };
    let env = vec![
        ("ANTHROPIC_BASE_URL".into(), format!("http://{addr}")),
        ("ANTHROPIC_AUTH_TOKEN".into(), "ollama".into()),
        ("ANTHROPIC_API_KEY".into(), String::new()),
        ("ANTHROPIC_MODEL".into(), model.clone()),
        ("ANTHROPIC_DEFAULT_HAIKU_MODEL".into(), model.clone()),
        ("ANTHROPIC_DEFAULT_SONNET_MODEL".into(), model.clone()),
        ("ANTHROPIC_DEFAULT_OPUS_MODEL".into(), model.clone()),
        ("CLAUDE_CODE_SUBAGENT_MODEL".into(), model.clone()),
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".into(), "1".into()),
    ];
    let spec = tasks::TaskSpec {
        name: "add mul() to calc.py (Rust engine live test)".into(),
        project: "ai-live".into(),
        argv: vec![
            claude.into(),
            "-p".into(),
            "Add a function mul(a, b) to calc.py that returns a * b. Edit calc.py only.".into(),
            "--allowedTools".into(),
            "Read,Edit,Write".into(),
        ],
        cwd: Some(proj.clone()),
        verify: Some("python -m unittest -q".into()),
        protect: vec![],
        timeout: Duration::from_secs(300),
        env,
        flush: Duration::from_secs(4),
    };
    let t0 = Instant::now();
    let r = tasks::run_task(&spec, port, Some(&db)).expect("task ran");
    println!("task {} exit {} in {:.0} s", r.id, r.exit_code, t0.elapsed().as_secs_f64());
    if let Some(v) = &r.verification {
        println!("baseline {:?} {:?} -> after {:?} {:?}, protected {} changed {:?}", v.baseline_exits, v.baseline_tests, v.clean_exits, v.clean_tests, v.protected_n, v.protected_changed);
        println!("verdict: {}", v.verdict);
    }
    let st = otlp::snapshot();
    println!("receiver: {} requests ({} protobuf, {} json), {} records, {} rolled up, {} rejected", st.requests, st.protobuf, st.json, st.records, st.rolled_up, st.rejected);
    let store = Store::open(&db).unwrap();
    let recs = store.records(r.start_ns - 1_000_000_000, Some(&r.id), 100_000).unwrap();
    let at = attrib::attribute(&recs);
    println!("records tagged with the task: {}", recs.len());
    for c in &at.calls {
        println!(
            "call {:<22} in {:>6} out {:>5} cost {:?} ({}) billing {:?}/{} agent {} {}",
            c.model.as_deref().unwrap_or("?"), c.inp, c.out, c.cost, c.how, c.billing, c.billing_detail, c.agent, c.answer
        );
    }
    for k in &at.cost_by_kind {
        println!("cost kind {:?}: {} calls usd {:?} unknown {} {:?}", k.billing, k.calls, k.usd, k.unknown, k.details);
    }
    println!("tools: {:?}", at.tools.iter().map(|t| (&t.name, t.ok)).collect::<Vec<_>>());
    println!("ignored agent-reported cost for local model: {:?}", at.ignored_local_cost);
    let raw: String = store.db.query_row("select coalesce(group_concat(attrs), '') from record", [], |r| r.get(0)).unwrap();
    println!("prompt text stored: {}", raw.contains("returns a * b"));
    assert!(!raw.contains("returns a * b"), "prompt content leaked into storage");
    assert!(!at.calls.is_empty(), "no model calls attributed");
    assert!(at.calls.iter().all(|c| c.billing == attrib::Billing::Local));
    let _ = std::fs::remove_dir_all(&dir);
}
