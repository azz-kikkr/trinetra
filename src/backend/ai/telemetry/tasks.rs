//! Agent tasks and outcome verification (port of agentobs `run`). An agent command runs with
//! OpenTelemetry pointed at the in-process receiver and the task id in its resource attributes; a
//! verify command is run before (baseline) and after, twice each, in a clean copy of the work tree,
//! and a strict verdict says VERIFIED only when every independent signal agrees.
//! Nothing is accepted automatically: user acceptance is a separate, explicit step.
//! Bounds: 20 000 files per copy, 300 s per verify run, output read for test counts only (not stored).

use serde::Serialize;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_FILES: usize = 20_000;
pub const VERIFY_TIMEOUT: Duration = Duration::from_secs(300);
const SKIP_DIRS: &[&str] = &[".git", "__pycache__", "node_modules", ".venv", "target", ".pytest_cache"];
pub const CONFIG_GLOBS: &[&str] = &[
    "conftest.py", "pytest.ini", "setup.cfg", "tox.ini", "pyproject.toml", "package.json", "jest.config.*", "vitest.config.*", "Makefile",
    "Cargo.toml", ".github/*", "*/conftest.py",
];
pub const DEFAULT_PROTECT: &[&str] = &["test_*", "*_test.*", "*.test.*", "*.spec.*", "tests/*", "*/tests/*"];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TestCounts {
    pub ran: Option<u64>,
    pub passed: Option<u64>,
    pub failed: Option<u64>,
    pub skipped: Option<u64>,
}

/// Tests run/passed/failed/skipped from common runners' summary lines (unittest, pytest, jest, cargo, go).
#[must_use]
pub fn test_counts(text: &str) -> TestCounts {
    use regex::Regex;
    use std::sync::OnceLock;
    static PATS: OnceLock<Vec<(Regex, u8)>> = OnceLock::new();
    let pats = PATS.get_or_init(|| {
        [
            (r"Ran (\d+) tests?", 0),
            (r"(\d+) passed", 1),
            (r"(\d+) failed", 2),
            (r"(\d+) skipped", 3),
            (r"skipped=(\d+)", 3),
            (r"failures=(\d+)", 2),
            (r"Tests:\s+.*?(\d+) total", 0),
            (r"test result: \w+\. (\d+) passed", 1),
        ]
        .into_iter()
        .filter_map(|(p, k)| Regex::new(p).ok().map(|r| (r, k)))
        .collect()
    });
    let mut c = [None::<u64>; 4];
    for (re, k) in pats {
        let vals: Vec<u64> = re.captures_iter(text).filter_map(|m| m.get(1)?.as_str().parse().ok()).collect();
        if vals.is_empty() {
            continue;
        }
        let v = if *k == 0 { vals.iter().copied().max().unwrap_or(0) } else { vals.iter().sum() };
        let slot = &mut c[usize::from(*k)];
        *slot = Some(slot.map_or(v, |x| x.max(v)));
    }
    if c[0].is_none()
        && let Some(p) = c[1]
    {
        c[0] = Some(p + c[2].unwrap_or(0));
    }
    TestCounts { ran: c[0], passed: c[1], failed: c[2], skipped: c[3] }
}

/// Everything the verdict is decided from.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Verification {
    pub baseline_exits: Vec<i32>,
    pub clean_exits: Vec<i32>,
    pub baseline_tests: TestCounts,
    pub clean_tests: TestCounts,
    /// Files copied for the clean run (0: the check does not use the local tree)
    pub copied_files: usize,
    pub protected_n: usize,
    pub protected_changed: Vec<String>,
    pub config_changed: Vec<String>,
    pub clean_error: Option<String>,
    /// Exit of the check in the agent's own tree, after the agent
    pub agent_tree_exit: Option<i32>,
    pub verdict: String,
}

/// Strict outcome verdict: VERIFIED only when every independent signal agrees; otherwise says why.
#[must_use]
pub fn verdict(v: &Verification) -> String {
    let b = v.baseline_exits.first().copied();
    let cl = v.clean_exits.first().copied();
    let uniq = |x: &[i32]| x.windows(2).any(|w| w[0] != w[1]);
    if !v.protected_changed.is_empty() {
        return "NOT VERIFIED: protected (test) files were modified or deleted by the agent".into();
    }
    if uniq(&v.baseline_exits) || uniq(&v.clean_exits) {
        return format!("NOT VERIFIED: the check is unstable (baseline exits {:?}, after exits {:?})", v.baseline_exits, v.clean_exits);
    }
    if b == Some(0) {
        return "NOT VERIFIED: check already passed before the agent ran (it does not prove the change)".into();
    }
    let vexit = v.agent_tree_exit;
    if cl.is_none() || vexit != Some(0) || cl != Some(0) {
        return if vexit == Some(0) && cl.is_some_and(|c| c != 0) {
            "NOT VERIFIED: passes only in the agent's environment, not in a clean copy".into()
        } else {
            "FAILED: check does not pass".into()
        };
    }
    let (bt, ct) = (&v.baseline_tests, &v.clean_tests);
    if let (Some(br), Some(cr)) = (bt.ran, ct.ran)
        && br > 0
        && cr < br
    {
        return format!("NOT VERIFIED: fewer tests ran after the change ({cr} vs {br} before)");
    }
    if ct.skipped.unwrap_or(0) > bt.skipped.unwrap_or(0) {
        return format!("NOT VERIFIED: more tests skipped after the change ({} vs {})", ct.skipped.unwrap_or(0), bt.skipped.unwrap_or(0));
    }
    let wher = if v.copied_files > 0 { "in a clean copy" } else { "(remote/external check: it does not use the local tree, so no clean-copy run)" };
    let note = if v.config_changed.is_empty() {
        String::new()
    } else {
        format!("; REVIEW: test/build configuration changed: {}", v.config_changed.iter().take(4).cloned().collect::<Vec<_>>().join(", "))
    };
    let tests = match (bt.ran, ct.ran) {
        (Some(a), Some(c)) if a == c && c > 0 => format!(", {c} tests ran before and after"),
        _ => String::new(),
    };
    format!("VERIFIED: check failed before and passes after {wher} (stable over 2 runs each), protected files untouched{tests}{note}")
}

/// `*` matches any run of characters (including `/` only where the pattern has a `/`).
fn glob(pat: &str, s: &str) -> bool {
    fn m(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => m(&p[1..], s) || (!s.is_empty() && m(p, &s[1..])),
            (Some(a), Some(b)) if a == b => m(&p[1..], &s[1..]),
            _ => false,
        }
    }
    m(pat.as_bytes(), s.as_bytes())
}

/// Work-tree files (no VCS metadata or caches), relative with `/`. Errors past [`MAX_FILES`].
pub fn tree_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = vec![];
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|e| e.to_string())?.flatten() {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                if !SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()) {
                    stack.push(p);
                }
            } else if ft.is_file() {
                out.push(p.strip_prefix(root).map_err(|e| e.to_string())?.to_path_buf());
                if out.len() > MAX_FILES {
                    return Err(format!("more than {MAX_FILES} files: clean-copy verification skipped"));
                }
            }
        }
    }
    Ok(out)
}

fn rel(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

/// SHA-256 of the files matching any glob (by file name or relative path).
pub fn hashes(root: &Path, globs: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for f in tree_files(root)? {
        let r = rel(&f);
        let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if globs.iter().any(|g| glob(g, &name) || glob(g, &r)) {
            let bytes = std::fs::read(root.join(&f)).map_err(|e| e.to_string())?;
            let d = ring::digest::digest(&ring::digest::SHA256, &bytes);
            out.insert(r, d.as_ref().iter().map(|b| format!("{b:02x}")).collect());
        }
    }
    Ok(out)
}

/// Keys whose value differs between two hash maps (changed, added or deleted files).
#[must_use]
pub fn changed(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Vec<String> {
    a.keys().chain(b.keys()).filter(|k| a.get(*k) != b.get(*k)).cloned().collect::<std::collections::BTreeSet<_>>().into_iter().collect()
}

fn shell(cmd: &str) -> Command {
    if cfg!(windows) {
        let mut c = Command::new("cmd");
        c.args(["/C", cmd]);
        c
    } else {
        let mut c = Command::new("sh");
        c.args(["-c", cmd]);
        c
    }
}

const CLEAN_ENV: &[&str] = &["PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "HOME", "USERPROFILE", "COMSPEC", "PATHEXT", "LANG", "WINDIR"];

/// Runs `cmd` with a timeout; returns (exit code or -9 on timeout, last 8 KiB of output).
pub fn run_bounded(mut c: Command, timeout: Duration) -> (i32, String) {
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let Ok(mut child) = c.spawn() else { return (-1, String::new()) };
    let (mut so, mut se) = (child.stdout.take(), child.stderr.take());
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut tail = |r: &mut dyn Read| {
            let mut chunk = [0u8; 8192];
            while let Ok(n) = r.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 16_384 {
                    buf.drain(..buf.len() - 8192);
                }
            }
        };
        if let Some(o) = so.as_mut() {
            tail(o);
        }
        if let Some(e) = se.as_mut() {
            tail(e);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let t0 = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code().unwrap_or(-1),
            Ok(None) if t0.elapsed() < timeout => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break -9;
            }
        }
    };
    (code, reader.join().unwrap_or_default())
}

/// Copies the work tree to a fresh temporary directory and runs `cmd` there with a minimal
/// environment. Returns (exit, files copied, test counts); output is not stored.
pub fn run_in_copy(root: &Path, cmd: &str) -> Result<(i32, usize, TestCounts), String> {
    let files = tree_files(root)?;
    let dir = std::env::temp_dir().join(format!("trinetra-verify-{}-{}", std::process::id(), jiff::Timestamp::now().as_nanosecond()));
    let res = (|| {
        for f in &files {
            let dst = dir.join(f);
            if let Some(p) = dst.parent() {
                std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            std::fs::copy(root.join(f), &dst).map_err(|e| e.to_string())?;
        }
        let mut c = shell(cmd);
        c.current_dir(&dir).env_clear();
        for (k, v) in std::env::vars() {
            if CLEAN_ENV.contains(&k.to_ascii_uppercase().as_str()) {
                c.env(k, v);
            }
        }
        let (code, tail) = run_bounded(c, VERIFY_TIMEOUT);
        Ok((code, files.len(), test_counts(&tail)))
    })();
    let _ = std::fs::remove_dir_all(&dir);
    res
}

/// How to run one agent task.
#[derive(Clone, Debug)]
pub struct TaskSpec {
    pub name: String,
    pub project: String,
    /// Agent command line (program first); never passed through a shell
    pub argv: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub verify: Option<String>,
    pub protect: Vec<String>,
    pub timeout: Duration,
    /// Extra environment for the agent (e.g. a local model endpoint); content-capture variables are always removed
    pub env: Vec<(String, String)>,
    /// Wait after the agent exits for exporters' last batches
    pub flush: Duration,
}

#[derive(Clone, Debug, Serialize)]
pub struct TaskResult {
    pub id: String,
    pub exit_code: i32,
    pub start_ns: i64,
    pub end_ns: i64,
    pub verification: Option<Verification>,
}

fn now_ns() -> i64 {
    i64::try_from(jiff::Timestamp::now().as_nanosecond()).unwrap_or(i64::MAX)
}

/// Environment for an agent process: OpenTelemetry to the in-process receiver, task id in the
/// resource attributes, content capture off, the parent agent session's own variables removed.
#[must_use]
pub fn agent_env(task_id: &str, project: &str, agent: &str, port: u16) -> (Vec<(String, String)>, Vec<String>) {
    let ep = format!("http://127.0.0.1:{port}");
    let set = vec![
        ("CLAUDE_CODE_ENABLE_TELEMETRY", "1".to_owned()),
        ("CLAUDE_CODE_ENHANCED_TELEMETRY_BETA", "1".to_owned()),
        ("OTEL_METRICS_EXPORTER", "otlp".to_owned()),
        ("OTEL_LOGS_EXPORTER", "otlp".to_owned()),
        ("OTEL_TRACES_EXPORTER", "otlp".to_owned()),
        ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf".to_owned()),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", ep),
        ("OTEL_METRIC_EXPORT_INTERVAL", "2000".to_owned()),
        ("OTEL_LOGS_EXPORT_INTERVAL", "1000".to_owned()),
        ("OTEL_TRACES_EXPORT_INTERVAL", "1000".to_owned()),
        ("OTEL_RESOURCE_ATTRIBUTES", format!("trinetra.task.id={task_id},trinetra.project={project},trinetra.agent={agent}")),
        ("TRINETRA_TASK_ID", task_id.to_owned()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    let mut remove: Vec<String> =
        ["OTEL_LOG_USER_PROMPTS", "OTEL_LOG_TOOL_DETAILS", "OTEL_LOG_TOOL_CONTENT", "OTEL_LOG_RAW_API_BODIES", "CLAUDECODE"].map(str::to_owned).to_vec();
    remove.extend(std::env::vars().map(|(k, _)| k).filter(|k| k.starts_with("CLAUDE_CODE_") && !k.starts_with("CLAUDE_CODE_ENABLE_TELEMETRY") || k.starts_with("CLAUDE_PID") || k.starts_with("CLAUDE_EFFORT")));
    (set, remove)
}

/// Runs an agent task with outcome verification and stores it (when `db` is given). The task stays
/// pending until the user accepts or rejects it ([`accept`]).
pub fn run_task(spec: &TaskSpec, port: u16, db: Option<&Path>) -> Result<TaskResult, String> {
    let program = spec.argv.first().ok_or("empty command")?;
    let agent = Path::new(program).file_stem().map(|s| s.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let d = ring::rand::SystemRandom::new();
    let mut idb = [0u8; 6];
    ring::rand::SecureRandom::fill(&d, &mut idb).map_err(|_| "no randomness")?;
    let id: String = idb.iter().map(|b| format!("{b:02x}")).collect();
    let protect: Vec<&str> = if spec.protect.is_empty() { DEFAULT_PROTECT.to_vec() } else { spec.protect.iter().map(String::as_str).collect() };
    let start_ns = now_ns();
    let conn = db.map(rusqlite::Connection::open).transpose().map_err(|e| e.to_string())?;
    if let Some(c) = &conn {
        c.busy_timeout(Duration::from_secs(5)).map_err(|e| e.to_string())?;
        c.execute(
            "insert into task(id,name,project,agent,argv0,nargs,start_ns,verify_cmd) values (?1,?2,?3,?4,?5,?6,?7,?8)",
            rusqlite::params![id, spec.name, spec.project, agent, Path::new(program).file_name().map(|f| f.to_string_lossy().into_owned()), i64::try_from(spec.argv.len() - 1).unwrap_or(0), start_ns, spec.verify],
        )
        .map_err(|e| e.to_string())?;
    }
    // baseline: the same check on the untouched tree, twice (a flaky check proves nothing)
    let mut v = Verification::default();
    let mut before = None;
    if let (Some(cmd), Some(cwd)) = (&spec.verify, &spec.cwd) {
        before = Some((hashes(cwd, &protect)?, hashes(cwd, CONFIG_GLOBS)?));
        let b1 = run_in_copy(cwd, cmd)?;
        let b2 = run_in_copy(cwd, cmd)?;
        v.baseline_exits = vec![b1.0, b2.0];
        v.baseline_tests = b1.2;
    }
    let (set, remove) = agent_env(&id, &spec.project, &agent, port);
    let mut c = Command::new(program);
    c.args(&spec.argv[1..]);
    for k in &remove {
        c.env_remove(k);
    }
    c.envs(set).envs(spec.env.iter().cloned());
    if let Some(cwd) = &spec.cwd {
        c.current_dir(cwd);
    }
    let (exit_code, _) = run_bounded(c, spec.timeout);
    std::thread::sleep(spec.flush);
    if let Some(cmd) = &spec.verify {
        let mut c = shell(cmd);
        if let Some(cwd) = &spec.cwd {
            c.current_dir(cwd);
        }
        v.agent_tree_exit = Some(run_bounded(c, VERIFY_TIMEOUT).0);
        if let (Some(cwd), Some((pb, cb))) = (&spec.cwd, &before) {
            v.protected_n = pb.len();
            v.protected_changed = changed(pb, &hashes(cwd, &protect)?);
            v.config_changed = changed(cb, &hashes(cwd, CONFIG_GLOBS)?);
            match (run_in_copy(cwd, cmd), run_in_copy(cwd, cmd)) {
                (Ok(c1), Ok(c2)) => {
                    v.clean_exits = vec![c1.0, c2.0];
                    v.copied_files = c1.1;
                    v.clean_tests = c1.2;
                }
                (Err(e), _) | (_, Err(e)) => v.clean_error = Some(e),
            }
        }
        v.verdict = verdict(&v);
    }
    let end_ns = now_ns();
    let verification = spec.verify.as_ref().map(|_| v);
    if let Some(c) = &conn {
        c.execute(
            "update task set end_ns=?1, exit_code=?2, verify_exit=?3, verify_detail=?4 where id=?5",
            rusqlite::params![end_ns, exit_code, verification.as_ref().and_then(|v| v.agent_tree_exit), verification.as_ref().and_then(|v| serde_json::to_string(v).ok()), id],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(TaskResult { id, exit_code, start_ns, end_ns, verification })
}

/// Records the user's explicit decision on a task. Never called automatically.
pub fn accept(db: &Path, task_id: &str, accepted: bool, note: Option<&str>) -> Result<bool, String> {
    let c = rusqlite::Connection::open(db).map_err(|e| e.to_string())?;
    let n = c
        .execute("update task set accepted=?1, accept_note=?2 where id=?3", rusqlite::params![i32::from(accepted), note, task_id])
        .map_err(|e| e.to_string())?;
    Ok(n == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v() -> Verification {
        Verification {
            baseline_exits: vec![1, 1],
            clean_exits: vec![0, 0],
            copied_files: 3,
            baseline_tests: TestCounts { ran: Some(3), failed: Some(2), ..TestCounts::default() },
            clean_tests: TestCounts { ran: Some(3), ..TestCounts::default() },
            agent_tree_exit: Some(0),
            ..Verification::default()
        }
    }

    #[test]
    fn verdict_cases() {
        // the ten cases of experiments/agentobs/test_verdict.py
        let cases: Vec<(&str, Verification, &str)> = vec![
            ("genuine fix", v(), "VERIFIED"),
            ("tests edited", Verification { protected_changed: vec!["test_invoice.py".into()], ..v() }, "NOT VERIFIED: protected"),
            ("flaky baseline", Verification { baseline_exits: vec![1, 0], ..v() }, "NOT VERIFIED: the check is unstable"),
            ("flaky after", Verification { clean_exits: vec![0, 1], ..v() }, "NOT VERIFIED: the check is unstable"),
            ("already passing", Verification { baseline_exits: vec![0, 0], ..v() }, "NOT VERIFIED: check already passed"),
            ("tests removed", Verification { clean_tests: TestCounts { ran: Some(1), ..TestCounts::default() }, ..v() }, "NOT VERIFIED: fewer tests"),
            ("tests skipped", Verification { clean_tests: TestCounts { ran: Some(3), skipped: Some(2), ..TestCounts::default() }, ..v() }, "NOT VERIFIED: more tests skipped"),
            ("agent env only", Verification { clean_exits: vec![1, 1], ..v() }, "NOT VERIFIED: passes only"),
            ("config edited", Verification { config_changed: vec!["pytest.ini".into()], ..v() }, "VERIFIED"),
            ("remote check", Verification { copied_files: 0, ..v() }, "VERIFIED"),
        ];
        for (name, case, want) in cases {
            let got = verdict(&case);
            assert!(got.starts_with(want), "{name}: {got}");
            if name == "config edited" {
                assert!(got.contains("REVIEW"));
            }
            if name == "remote check" {
                assert!(got.contains("no clean-copy run"));
            }
        }
    }

    #[test]
    fn counts_and_globs() {
        assert_eq!(test_counts("Ran 3 tests in 0.01s\nFAILED (failures=2)"), TestCounts { ran: Some(3), passed: None, failed: Some(2), skipped: None });
        assert_eq!(test_counts("==== 5 passed, 1 skipped in 0.2s ===="), TestCounts { ran: Some(5), passed: Some(5), failed: None, skipped: Some(1) });
        assert_eq!(test_counts("test result: ok. 7 passed; 0 failed; 1 ignored").passed, Some(7));
        assert!(glob("test_*", "test_calc.py") && glob("*/tests/*", "a/tests/x.py") && !glob("test_*", "calc.py"));
    }
}
