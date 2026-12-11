"""Trinetra agent observability: proof of concept (stdlib only).

  agentobs.py run --task NAME [--project P] [--verify CMD] [--ollama-proxy] -- AGENT_CMD...
  agentobs.py accept TASK_ID yes|no [--note TEXT]
  agentobs.py report [TASK_ID]
  agentobs.py serve [--ollama-proxy]          # receiver only, until Ctrl+C

* Ingests standard OTLP/HTTP (JSON or protobuf; logs, traces, metrics) on 127.0.0.1:4318 from tools
  that already emit OpenTelemetry (Claude Code, Codex, OBI).
* An optional Ollama proxy (127.0.0.1:11435 -> 11434) emits OpenTelemetry GenAI spans from the
  metrics Ollama returns (model, token counts, durations). It never stores prompts or outputs.
* While a task runs, the agent's process tree is sampled once a second: CPU, working set and TCP
  endpoints (observed). Model calls and connections are related by process and time (inferred).
* Local only, opt-in per command, bounded: request bodies <= 4 MiB, <= 200k stored records,
  <= 3600 samples per task. Prompt/content/argument values are redacted unless --capture-content.
"""
import argparse, gzip, hashlib, http.client, http.server, json, os, re, sqlite3, subprocess, sys
import threading, time, uuid
from contextlib import closing
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import otlp_pb  # noqa: E402
DB = Path(os.environ.get("AGENTOBS_DB", Path(os.environ.get("LOCALAPPDATA", Path.home())) / "trinetra-agentobs" / "agentobs.sqlite"))
OTLP_PORT, PROXY_PORT = int(os.environ.get("AGENTOBS_OTLP_PORT", 4318)), 11435
# Ollama endpoint for --claude-auth ollama and the proxy; AGENTOBS_OLLAMA=host:port selects another machine (e.g. a LAN box)
_oh = os.environ.get("AGENTOBS_OLLAMA", "127.0.0.1:11434").rsplit(":", 1)
OLLAMA = (_oh[0], int(_oh[1]))
MAX_BODY, MAX_RECORDS, MAX_SAMPLES = 4 << 20, 200_000, 3600

# ---------------------------------------------------------------- storage
SCHEMA = """
create table if not exists record(id integer primary key, kind text, ts_ns integer, end_ns integer,
  service text, name text, trace_id text, span_id text, parent_id text, session_id text, task_id text,
  attrs text, status text);
create index if not exists record_task on record(task_id, ts_ns);
create table if not exists task(id text primary key, name text, project text, agent text, argv0 text,
  nargs integer, start_ns integer, end_ns integer, exit_code integer, verify_cmd text, verify_exit integer,
  verify_ms integer, accepted integer, accept_note text, overhead text, git_diff text);
create table if not exists span_rollup(task_id text, service text, name text, minute integer, n integer, total_ns integer,
  primary key(task_id, service, name, minute));
create table if not exists sample(task_id text, ts_ns integer, nprocs integer, cpu_s real, rss integer);
create table if not exists conn(task_id text, pid integer, exe text, remote text, state text,
  first_ns integer, last_ns integer, seen integer, primary key(task_id, pid, remote));
create table if not exists gpu(task_id text, ts_ns integer, dev text, util integer, mem_used integer, mem_total integer,
  power_mw integer, tree_sm integer, tree_on_gpu integer, tree_mem integer);
"""
_lock = threading.Lock()

def db():
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB, timeout=10, check_same_thread=False)
    c.executescript(SCHEMA)
    if "hwid" not in {r[1] for r in c.execute("pragma table_info(gpu)")}:
        c.execute("alter table gpu add column hwid text")
    if "verify_detail" not in {r[1] for r in c.execute("pragma table_info(task)")}:
        c.execute("alter table task add column verify_detail text")
    return c

# ---------------------------------------------------------------- OTLP JSON decoding + redaction
REDACT = re.compile(r"(prompt|content|message|output|result|response|completion|instruction|tool_parameters|tool_input|input\.value|"
                    r"output\.value|arguments|command|body|text|query|stdin|stdout|stderr|diff|file_path|cwd|url\.full|url\.query|"
                    r"http\.url|db\.statement|db\.query|header|cookie|authorization|token$|secret|password|api_key)", re.I)
KEEP = re.compile(r"(content_type$|_length|_count|_bytes|\.id$|_id$|_tokens$|input_tokens|output_tokens|\.name$|_name$|role|query_source|"
                  r"finish_reason|stop_reason|\.model$|status_code)", re.I)
IDENTITY = re.compile(r"(user\.email|user\.account_uuid|user\.id|organization\.id|account|email|host\.name|terminal\.type)", re.I)

def value(v):
    if not isinstance(v, dict):
        return v
    for k in ("stringValue", "boolValue", "doubleValue"):
        if k in v:
            return v[k]
    if "intValue" in v:
        return int(v["intValue"])
    if "arrayValue" in v:
        return [value(x) for x in v["arrayValue"].get("values", [])]
    if "kvlistValue" in v:
        return attrs(v["kvlistValue"].get("values", []))
    return None

def attrs(lst):
    return {a["key"]: value(a.get("value", {})) for a in lst or []}

def scrub(d, capture, prefix=""):
    out = {}
    for k, v in d.items():
        full = prefix + k
        if IDENTITY.search(full):
            out[k] = "h:" + hashlib.sha256(str(v).encode()).hexdigest()[:10]  # linkable, not readable
        elif not capture and REDACT.search(full) and not KEEP.search(k) and isinstance(v, (str, dict, list)):
            out[k] = f"[redacted {len(json.dumps(v))} chars]"
        elif isinstance(v, dict):
            out[k] = scrub(v, capture, full + ".")  # nested kvlists are checked key by key, not trusted wholesale
        elif isinstance(v, list):
            out[k] = [scrub(x, capture, full + ".") if isinstance(x, dict) else x for x in v[:50]]
        elif isinstance(v, str) and len(v) > 300:
            out[k] = v[:300] + "…"
        else:
            out[k] = v
    return out

class Ingest:
    def __init__(self, capture=False):
        self.capture, self.c = capture, db()
        self.stats = {"requests": 0, "records": 0, "bytes": 0, "rejected": 0, "handle_s": 0.0, "by_kind": {}}
        self.inserts, self.rollup = 0, {}

    def store(self, rows):
        with _lock:
            self.c.executemany("insert into record(kind,ts_ns,end_ns,service,name,trace_id,span_id,parent_id,session_id,task_id,attrs,status) values (?,?,?,?,?,?,?,?,?,?,?,?)", rows)
            self.inserts += len(rows)
            if self.inserts > 1000:
                self.inserts = 0
                self.c.execute("delete from record where id <= (select max(id) from record) - ?", (MAX_RECORDS,))
            self.c.commit()
        self.stats["records"] += len(rows)

    def handle(self, kind, payload):
        rows = []
        for r in payload.get(f"resource{kind.capitalize()}", []):
            res = scrub(attrs(r.get("resource", {}).get("attributes")), self.capture)
            svc, task = res.get("service.name", "?"), res.get("trinetra.task.id")
            if not task:
                m = next((re.search(r"trinetra-task-([0-9a-f]{12})", str(v)) for v in res.values() if "trinetra-task-" in str(v)), None)
                task = m.group(1) if m else None
            for s in r.get(f"scope{kind.capitalize()}", []):
                if kind == "spans":
                    for sp in s.get("spans", []):
                        st = sp.get("status", {})
                        dur = int(sp.get("endTimeUnixNano", 0)) - int(sp.get("startTimeUnixNano", 0))
                        # roll up only short INTERNAL spans; client/server spans (kind 2/3) are kept: they link traces across processes
                        if dur < 2_000_000 and st.get("code") != 2 and int(sp.get("kind") or 1) not in (2, 3):
                            key = (task, svc, sp.get("name"), int(sp.get("startTimeUnixNano", 0)) // 60_000_000_000)
                            n, tot = self.rollup.get(key, (0, 0)); self.rollup[key] = (n + 1, tot + dur)
                            continue
                        a = scrub(attrs(sp.get("attributes")), self.capture)
                        rows.append(("span", int(sp.get("startTimeUnixNano", 0)), int(sp.get("endTimeUnixNano", 0)), svc, sp.get("name"),
                                     sp.get("traceId"), sp.get("spanId"), sp.get("parentSpanId") or None, a.get("session.id"),
                                     task or a.get("trinetra.task.id"), json.dumps(a), json.dumps(st) if st else None))
                elif kind == "logs":
                    for lr in s.get("logRecords", []):
                        a = scrub(attrs(lr.get("attributes")), self.capture)
                        body = value(lr.get("body", {})) or ""
                        # the body is never used as a name: a short free-text body would otherwise be stored verbatim
                        name = a.get("event.name") or lr.get("eventName") or ("log" if not self.capture else str(body)[:80])
                        if body and not self.capture:
                            a["body"] = f"[redacted body {len(str(body))} chars]"
                        ts = int(lr.get("timeUnixNano") or 0) or int(lr.get("observedTimeUnixNano") or 0)
                        if not ts and a.get("event.timestamp"):
                            from datetime import datetime
                            ts = int(datetime.fromisoformat(str(a["event.timestamp"]).replace("Z", "+00:00")).timestamp() * 1e9)
                        rows.append(("event", ts, None, svc, name, lr.get("traceId") or None, lr.get("spanId") or None, None,
                                     a.get("session.id") or a.get("conversation.id"), task, json.dumps(a), None))
                else:
                    for m in s.get("metrics", []):
                        for typ in ("sum", "gauge", "histogram"):
                            for dp in (m.get(typ) or {}).get("dataPoints", []):
                                a = scrub(attrs(dp.get("attributes")), self.capture)
                                v = dp.get("asDouble", dp.get("asInt", dp.get("sum")))
                                a["_value"], a["_unit"], a["_type"] = float(v) if v is not None else None, m.get("unit"), typ
                                rows.append(("metric", int(dp.get("timeUnixNano", 0)), int(dp.get("startTimeUnixNano", 0)) or None, svc, m.get("name"),
                                             None, None, None, a.get("session.id"), task, json.dumps(a), None))
        if self.rollup:
            with _lock:
                self.c.executemany("insert into span_rollup values (?,?,?,?,?,?) on conflict(task_id,service,name,minute) do update set n=n+excluded.n, total_ns=total_ns+excluded.total_ns",
                                   [(t or "", sv, nm, mi, n, tot) for (t, sv, nm, mi), (n, tot) in self.rollup.items()])
                self.c.commit()
            self.stats["rolled_up"] = self.stats.get("rolled_up", 0) + sum(n for n, _ in self.rollup.values()); self.rollup = {}
        k = self.stats["by_kind"]; k[kind] = k.get(kind, 0) + len(rows)
        if rows:
            self.store(rows)

def make_handler(ing):
    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            t0 = time.perf_counter()
            kind = {"/v1/traces": "spans", "/v1/logs": "logs", "/v1/metrics": "metrics"}.get(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            ctype = self.headers.get("Content-Type", "")
            pb = "protobuf" in ctype
            if not kind or n > MAX_BODY or not (pb or "json" in ctype):
                self.rfile.read(min(n, MAX_BODY))
                ing.stats["rejected"] += 1
                self.send_response(415 if kind else 400); self.end_headers(); return
            raw = self.rfile.read(n)
            if self.headers.get("Content-Encoding") == "gzip":
                raw = gzip.decompress(raw)[:MAX_BODY * 4]
            try:
                ing.handle(kind, otlp_pb.decode(kind, raw) if pb else json.loads(raw))
                ing.stats["protobuf" if pb else "json"] = ing.stats.get("protobuf" if pb else "json", 0) + 1
                code = 200
            except Exception as e:  # malformed payload: count, never crash the receiver
                ing.stats["rejected"] += 1; ing.stats["last_error"] = repr(e)[:200]; code = 400
            ing.stats["requests"] += 1; ing.stats["bytes"] += n
            self.send_response(code); self.send_header("Content-Type", "application/x-protobuf" if pb else "application/json"); self.end_headers()
            self.wfile.write(b"" if pb else b"{}")  # empty Export*ServiceResponse
            ing.stats["handle_s"] += time.perf_counter() - t0
    return H

def start_receiver(ing):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", OTLP_PORT), make_handler(ing))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

# ---------------------------------------------------------------- Ollama proxy -> GenAI spans
def start_ollama_proxy(ing, inject=0, task=None):
    faults = {"left": inject}
    class P(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _relay(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(min(n, MAX_BODY))
            t0 = time.time_ns()
            if faults["left"] > 0 and self.command == "POST" and self.path.startswith("/v1/messages"):
                faults["left"] -= 1  # fault injection for retry tests: ground truth is stored as its own span
                msg = b'{"type":"error","error":{"type":"overloaded_error","message":"injected by agentobs"}}'
                self.send_response(529); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(msg)))
                self.end_headers(); self.wfile.write(msg)
                ing.store([("span", t0, time.time_ns(), "ollama-proxy", "fault.injected", None, uuid.uuid4().hex[:16], None, None, task,
                            json.dumps({"http.response.status_code": 529, "path": "/v1/messages"}), json.dumps({"code": 2}))])
                return
            up = http.client.HTTPConnection(*OLLAMA, timeout=600)
            hdrs = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length", "traceparent", "x-trinetra-task")}
            up.request(self.command, self.path, body=body or None, headers=hdrs)
            r = up.getresponse()
            self.send_response(r.status)
            for k, v in r.getheaders():
                if k.lower() not in ("transfer-encoding", "content-length", "connection"):
                    self.send_header(k, v)
            self.send_header("Connection", "close"); self.end_headers()
            tail = b""
            while True:
                chunk = r.read1(65536) if hasattr(r, "read1") else r.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk); self.wfile.flush()
                tail = (tail + chunk)[-65536:]
            up.close()
            if self.command == "POST" and any(p in self.path for p in ("/api/chat", "/api/generate", "/v1/chat/completions")):
                self._span(t0, time.time_ns(), r.status, tail, body)

        def _span(self, t0, t1, status, tail, req):
            final = {}
            for line in reversed(tail.splitlines()):
                line = line.strip().removeprefix(b"data: ")
                try:
                    final = json.loads(line); break
                except Exception:
                    continue
            try:
                model = json.loads(req).get("model")
            except Exception:
                model = None
            u = final.get("usage") or {}
            a = {"gen_ai.operation.name": "chat", "gen_ai.provider.name": "ollama", "gen_ai.system": "ollama",
                 "gen_ai.request.model": model, "gen_ai.response.model": final.get("model", model),
                 "gen_ai.usage.input_tokens": final.get("prompt_eval_count", u.get("prompt_tokens")),
                 "gen_ai.usage.output_tokens": final.get("eval_count", u.get("completion_tokens")),
                 "gen_ai.response.finish_reasons": [final.get("done_reason") or (final.get("choices") or [{}])[0].get("finish_reason")],
                 "ollama.load_ms": (final.get("load_duration") or 0) / 1e6, "ollama.prompt_eval_ms": (final.get("prompt_eval_duration") or 0) / 1e6,
                 "ollama.eval_ms": (final.get("eval_duration") or 0) / 1e6, "http.response.status_code": status, "cost.usd": 0.0}
            tp = (self.headers.get("traceparent") or "").split("-")
            trace, parent = (tp[1], tp[2]) if len(tp) == 4 else (uuid.uuid4().hex, None)
            ing.store([("span", t0, t1, "ollama-proxy", f"chat {model}", trace, uuid.uuid4().hex[:16], parent, None,
                        self.headers.get("x-trinetra-task"), json.dumps(a), json.dumps({"code": 2 if status >= 400 else 1}))])

        do_GET = do_POST = do_DELETE = _relay

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", PROXY_PORT), P)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

# ---------------------------------------------------------------- process / network sampler
class Sampler(threading.Thread):
    def __init__(self, task_id, root_pid, watch_names=()):
        super().__init__(daemon=True)
        import winproc
        self.w, self.task, self.root, self.names = winproc, task_id, root_pid, {n.lower() for n in watch_names}
        self.stop_ev, self.c, self.tick_s, self.ticks = threading.Event(), db(), 0.0, 0
        self.peak, self.cpu_first, self.cpu_last = {"procs": 0, "rss": 0, "exes": set()}, {}, {}
        import hw
        (self.hw, self.hw_missing), self.gpu_s = hw.detect(), 0.0

    def run(self):
        while not self.stop_ev.wait(1.0) and self.ticks < MAX_SAMPLES:
            t0 = time.perf_counter(); now = time.time_ns()
            procs = self.w.processes()
            desc = self.w.descendants([self.root], procs)
            tree = desc | {p for p, (_, n) in procs.items() if n.lower() in self.names}
            cpu = rss = 0
            for p in tree:
                u = self.w.usage(p)
                if u:
                    self.cpu_first.setdefault(p, 0.0 if p in desc else u[0]); self.cpu_last[p] = u[0]; rss += u[1]
                    self.peak["exes"].add(procs[p][1])
            cpu = sum(self.cpu_last[p] - self.cpu_first[p] for p in self.cpu_last)
            self.peak["procs"] = max(self.peak["procs"], len(tree)); self.peak["rss"] = max(self.peak["rss"], rss)
            rows = [(self.task, pid, procs.get(pid, (0, "?"))[1], remote, st, now, now) for pid, st, _, remote in self.w.tcp_connections()
                    if pid in tree and not remote.startswith(("0.0.0.0", "[::]")) and (not remote.startswith(("127.", "[::1]")) or remote.endswith((":11434", ":11435")))]
            g0 = time.perf_counter(); grows = []
            for col in self.hw:
                try:
                    devs = col.sample(tree)
                except Exception:  # a collector failing mid-run becomes a gap (unknown), not a crash
                    continue
                for d in devs:
                    mine = {p: v for p, v in d["proc"].items() if p in tree}
                    utils = [v["util_pct"] for v in mine.values() if v.get("util_pct") is not None]
                    mems = [v["mem"] for v in mine.values() if v.get("mem") is not None]
                    pw = d.get("power_w")
                    grows.append((self.task, now, f"{d['device']} [{d['source']}]", d.get("hwid"), d.get("util_pct"), d.get("mem_used"), d.get("mem_total"),
                                  int(pw * 1000) if pw is not None else None, round(sum(utils), 1) if utils else None,
                                  sum(1 for v in mine.values() if (v.get("util_pct") or 0) > 0 or (v.get("mem") or 0) > 2**20),
                                  sum(mems) if mems else None))
            self.gpu_s += time.perf_counter() - g0
            with _lock:
                self.c.executemany("insert into gpu(task_id,ts_ns,dev,hwid,util,mem_used,mem_total,power_mw,tree_sm,tree_on_gpu,tree_mem) values (?,?,?,?,?,?,?,?,?,?,?)", grows)
                self.c.execute("insert into sample values (?,?,?,?,?)", (self.task, now, len(tree), cpu, rss))
                self.c.executemany("insert into conn values (?,?,?,?,?,?,?,1) on conflict(task_id,pid,remote) do update set last_ns=excluded.last_ns, seen=seen+1, state=excluded.state", rows)
                self.c.commit()
            self.tick_s += time.perf_counter() - t0; self.ticks += 1

# ---------------------------------------------------------------- independent verification
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "target", ".pytest_cache"}

def tree_files(root, limit=20000):
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        out += [Path(dp) / f for f in fns]
        if len(out) > limit:
            raise RuntimeError(f"more than {limit} files: clean-copy verification skipped")
    return out

def protected_hashes(root, globs):
    import fnmatch
    return {str(f.relative_to(root)): hashlib.sha256(f.read_bytes()).hexdigest() for f in tree_files(root)
            if any(fnmatch.fnmatch(f.name, g) or fnmatch.fnmatch(str(f.relative_to(root)).replace("\\", "/"), g) for g in globs)}

def clean_env():
    keep = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "HOME", "USERPROFILE", "COMSPEC", "PATHEXT", "LANG", "WINDIR")
    return {k: v for k, v in os.environ.items() if k.upper() in keep}

def run_in_copy(root, cmd):
    """Copy the work tree (no VCS metadata, no caches) to a fresh temp dir and run cmd there with a minimal env."""
    import shutil, tempfile
    files = tree_files(root)
    with tempfile.TemporaryDirectory(prefix="agentobs-verify-") as d:
        for f in files:
            dst = Path(d) / f.relative_to(root); dst.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(f, dst)
        t0 = time.perf_counter()
        try:
            r = subprocess.run(cmd, shell=True, cwd=d, env=clean_env(), timeout=300, capture_output=True)
            code, tail = r.returncode, (r.stdout[-4096:] + r.stderr[-4096:]).decode(errors="replace")
        except subprocess.TimeoutExpired:
            code, tail = -9, ""
        return code, int((time.perf_counter() - t0) * 1000), len(files), test_counts(tail)  # counts only; output is not stored

def test_counts(text):
    """Number of tests run/passed/failed/skipped from common runners' summary lines (unittest, pytest, jest, go, cargo)."""
    c = {}
    for pat, key in ((r"Ran (\d+) tests?", "ran"), (r"(\d+) passed", "passed"), (r"(\d+) failed", "failed"), (r"(\d+) skipped", "skipped"),
                     (r"skipped=(\d+)", "skipped"), (r"failures=(\d+)", "failed"), (r"Tests:\s+.*?(\d+) total", "ran"),
                     (r"test result: \w+\. (\d+) passed", "passed")):
        m = re.findall(pat, text)
        if m:
            c[key] = max(c.get(key, 0), sum(int(x) for x in m) if key != "ran" else max(int(x) for x in m))
    if "ran" not in c and "passed" in c:
        c["ran"] = c["passed"] + c.get("failed", 0)
    return c

CONFIG_GLOBS = ["conftest.py", "pytest.ini", "setup.cfg", "tox.ini", "pyproject.toml", "package.json", "jest.config.*", "vitest.config.*",
                "Makefile", "Cargo.toml", ".github/*", "*/conftest.py"]

def verdict(v, vexit):
    """Strict outcome verdict. VERIFIED only when every independent signal agrees; anything weaker says why."""
    b, bs, cl, cls_ = v["baseline_exit"], v.get("baseline_exits", [v["baseline_exit"]]), v.get("clean_exit"), v.get("clean_exits", [v.get("clean_exit")])
    bt, ct = v.get("baseline_tests") or {}, v.get("clean_tests") or {}
    if v.get("protected_changed"):
        return "NOT VERIFIED: protected (test) files were modified or deleted by the agent"
    if len(set(bs)) > 1 or len(set(cls_)) > 1:
        return f"NOT VERIFIED: the check is unstable (baseline exits {bs}, after exits {cls_})"
    if b == 0:
        return "NOT VERIFIED: check already passed before the agent ran (it does not prove the change)"
    if cl is None or vexit != 0 or cl != 0:
        return "NOT VERIFIED: passes only in the agent's environment, not in a clean copy" if vexit == 0 and cl not in (0, None) else "FAILED: check does not pass"
    if bt.get("ran") and ct.get("ran") is not None and ct["ran"] < bt["ran"]:
        return f"NOT VERIFIED: fewer tests ran after the change ({ct['ran']} vs {bt['ran']} before)"
    if ct.get("skipped", 0) > bt.get("skipped", 0):
        return f"NOT VERIFIED: more tests skipped after the change ({ct.get('skipped')} vs {bt.get('skipped', 0)})"
    where = "in a clean copy" if v.get("copied_files") else "(remote/external check: it does not use the local tree, so no clean-copy run)"
    note = f"; REVIEW: test/build configuration changed: {', '.join(v['config_changed'][:4])}" if v.get("config_changed") else ""
    tests = f", {ct.get('ran')} tests ran before and after" if ct.get("ran") and bt.get("ran") == ct.get("ran") else ""
    return f"VERIFIED: check failed before and passes after {where} (stable over 2 runs each), protected files untouched{tests}{note}"

# ---------------------------------------------------------------- commands
def agent_env(task_id, project, agent, claude_auth="inherit"):
    # a separate agent process: drop the parent Claude Code session's own variables (socket, session id)
    e = {k: v for k, v in os.environ.items() if not (k == "CLAUDECODE" or k.startswith(("CLAUDE_CODE_", "CLAUDE_PID", "CLAUDE_EFFORT")))}
    if claude_auth == "login":
        e.pop("ANTHROPIC_API_KEY", None)  # use the claude.ai login instead of an API key
    e.update({"CLAUDE_CODE_ENABLE_TELEMETRY": "1", "CLAUDE_CODE_ENHANCED_TELEMETRY_BETA": "1",
              "OTEL_METRICS_EXPORTER": "otlp", "OTEL_LOGS_EXPORTER": "otlp", "OTEL_TRACES_EXPORTER": "otlp",
              "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json", "OTEL_EXPORTER_OTLP_ENDPOINT": f"http://127.0.0.1:{OTLP_PORT}",
              "OTEL_METRIC_EXPORT_INTERVAL": "2000", "OTEL_LOGS_EXPORT_INTERVAL": "1000", "OTEL_TRACES_EXPORT_INTERVAL": "1000",
              "OTEL_RESOURCE_ATTRIBUTES": f"trinetra.task.id={task_id},trinetra.project={project},trinetra.agent={agent}"})
    if claude_auth.startswith("ollama"):  # Claude Code on a local model through Ollama's Anthropic-compatible API
        model = claude_auth.split(":", 1)[1] if ":" in claude_auth else "qwen-local-64k"
        e.pop("ANTHROPIC_API_KEY", None)
        e.update({"ANTHROPIC_BASE_URL": f"http://{OLLAMA[0]}:{OLLAMA[1]}", "ANTHROPIC_AUTH_TOKEN": "ollama",
                  "ANTHROPIC_MODEL": model, "ANTHROPIC_DEFAULT_OPUS_MODEL": model, "ANTHROPIC_DEFAULT_SONNET_MODEL": model,
                  "ANTHROPIC_DEFAULT_HAIKU_MODEL": model, "CLAUDE_CODE_SUBAGENT_MODEL": model,
                  "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"})
    for k in ("OTEL_LOG_USER_PROMPTS", "OTEL_LOG_TOOL_DETAILS", "OTEL_LOG_TOOL_CONTENT", "OTEL_LOG_RAW_API_BODIES"):
        e.pop(k, None)  # content capture stays off unless the user sets it explicitly for a run
    return e

def codex_otel_args(task_id):
    ep = f"http://127.0.0.1:{OTLP_PORT}"
    return ["-c", f'otel.exporter={{otlp-http={{endpoint="{ep}/v1/logs",protocol="json"}}}}',
            "-c", f'otel.trace_exporter={{otlp-http={{endpoint="{ep}/v1/traces",protocol="json"}}}}',
            "-c", "otel.log_user_prompt=false", "-c", f'otel.environment="trinetra-task-{task_id}"']

def cmd_run(a):
    task_id = uuid.uuid4().hex[:12]
    ing = Ingest(a.capture_content)
    srv = start_receiver(ing)
    prx = start_ollama_proxy(ing, a.inject_errors, task_id) if a.ollama_proxy else None
    argv = list(a.cmd)
    agent = Path(argv[0]).stem.lower()
    if agent == "codex" and len(argv) > 1 and argv[1] == "exec":
        argv[2:2] = codex_otel_args(task_id)
    env = agent_env(task_id, a.project, agent, a.claude_auth)
    env["OTEL_EXPORTER_OTLP_PROTOCOL"] = a.otlp_protocol
    env["TRINETRA_TASK_ID"] = task_id
    trace_id, root_span = uuid.uuid4().hex, uuid.uuid4().hex[:16]
    env["TRACEPARENT"] = f"00-{trace_id}-{root_span}-01"  # W3C trace context for tools that honour it
    if a.ollama_proxy and a.claude_auth.startswith("ollama"):
        env["ANTHROPIC_BASE_URL"] = f"http://127.0.0.1:{PROXY_PORT}"
    if a.ollama_proxy:
        env["OLLAMA_CHAT_URL"] = f"http://127.0.0.1:{PROXY_PORT}/api/chat"
    c = db()
    c.execute("insert into task(id,name,project,agent,argv0,nargs,start_ns,verify_cmd) values (?,?,?,?,?,?,?,?)",
              (task_id, a.task, a.project, agent, Path(argv[0]).name, len(argv) - 1, time.time_ns(), a.verify)); c.commit()
    print(f"[agentobs] task {task_id}: {a.task} ({agent}); OTLP on :{OTLP_PORT}" + (f", Ollama proxy on :{PROXY_PORT}" if prx else ""), flush=True)
    vdet = {}
    if a.verify and a.cwd:  # baseline: the same check on the untouched tree, before the agent runs
        vdet["protected_before"] = protected_hashes(Path(a.cwd), a.protect)
        vdet["config_before"] = protected_hashes(Path(a.cwd), CONFIG_GLOBS)
        b1, b2 = run_in_copy(Path(a.cwd), a.verify), run_in_copy(Path(a.cwd), a.verify)  # twice: a flaky check proves nothing
        vdet["baseline_exit"], vdet["baseline_exits"], vdet["baseline_tests"] = b1[0], [b1[0], b2[0]], b1[3]
    s0 = __import__("winproc").self_usage()
    p = subprocess.Popen(argv, env=env, cwd=a.cwd, stdin=subprocess.DEVNULL, shell=False)
    smp = Sampler(task_id, p.pid, ("ollama.exe", "ollama app.exe", "llama-server.exe") if a.ollama_proxy or agent == "ollama" or a.claude_auth.startswith("ollama") else ())
    smp.start()
    try:
        code = p.wait(timeout=a.timeout)
    except subprocess.TimeoutExpired:
        p.kill(); code = -9
    time.sleep(a.flush)  # let exporters' last batches arrive
    smp.stop_ev.set(); smp.join(5)
    end = time.time_ns()
    vexit = vms = None
    if a.verify:
        t0 = time.perf_counter()
        try:
            vexit = subprocess.run(a.verify, shell=True, cwd=a.cwd, timeout=300, capture_output=True).returncode
        except subprocess.TimeoutExpired:
            vexit = -9
        vms = int((time.perf_counter() - t0) * 1000)
    if a.verify and a.cwd:
        after = protected_hashes(Path(a.cwd), a.protect); before = vdet.pop("protected_before")
        vdet["protected_n"] = len(before)
        vdet["protected_changed"] = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
        cfg_after = protected_hashes(Path(a.cwd), CONFIG_GLOBS); cfg_before = vdet.pop("config_before")
        vdet["config_changed"] = sorted(k for k in set(cfg_before) | set(cfg_after) if cfg_before.get(k) != cfg_after.get(k))
        try:
            c1, c2 = run_in_copy(Path(a.cwd), a.verify), run_in_copy(Path(a.cwd), a.verify)
            vdet["clean_exit"], vdet["clean_ms"], vdet["copied_files"], vdet["clean_tests"] = c1
            vdet["clean_exits"] = [c1[0], c2[0]]
        except RuntimeError as e:
            vdet["clean_exit"] = None; vdet["clean_exits"] = []; vdet["clean_error"] = str(e)
        vdet["verdict"] = verdict(vdet, vexit)
    diff = None
    if a.cwd and (Path(a.cwd) / ".git").exists():
        diff = subprocess.run(["git", "diff", "--shortstat"], cwd=a.cwd, capture_output=True, text=True, timeout=30).stdout.strip()
    s1 = __import__("winproc").self_usage()
    ov = {"collector_cpu_s": round(s1[0] - s0[0], 3), "collector_rss_mb": round(s1[1] / 2**20, 1),
          "otlp_requests": ing.stats["requests"], "otlp_records": ing.stats["records"], "otlp_bytes": ing.stats["bytes"],
          "otlp_rejected": ing.stats["rejected"], "otlp_handle_ms_mean": round(1000 * ing.stats["handle_s"] / max(1, ing.stats["requests"]), 2),
          "by_kind": ing.stats["by_kind"], "short_spans_rolled_up": ing.stats.get("rolled_up", 0), "encodings": {k: ing.stats.get(k, 0) for k in ("json", "protobuf")}, "sampler_ticks": smp.ticks, "sampler_ms_mean": round(1000 * smp.tick_s / max(1, smp.ticks), 1), "gpu_sample_ms_mean": round(1000 * smp.gpu_s / max(1, smp.ticks), 2),
          "collectors": [c.name for c in smp.hw], "collectors_unavailable": smp.hw_missing,
          "peak_procs": smp.peak["procs"], "peak_rss_mb": round(smp.peak["rss"] / 2**20, 1), "exes": sorted(smp.peak["exes"])}
    if "last_error" in ing.stats:
        ov["last_error"] = ing.stats["last_error"]
    ing.store([("span", c.execute("select start_ns from task where id=?", (task_id,)).fetchone()[0], end, "trinetra-agentobs", "trinetra.task",
                trace_id, root_span, None, None, task_id, json.dumps({"agent": agent, "exit_code": code, "verify.exit_code": vexit}),
                json.dumps({"code": 1 if code == 0 and vexit in (0, None) else 2}))])
    c.execute("update task set end_ns=?, exit_code=?, verify_exit=?, verify_ms=?, overhead=?, git_diff=?, verify_detail=? where id=?",
              (end, code, vexit, vms, json.dumps(ov), diff, json.dumps(vdet) if vdet else None, task_id)); c.commit()
    srv.shutdown()
    if prx:
        prx.shutdown()
    report(task_id)

def cmd_serve(a):
    ing = Ingest(a.capture_content); start_receiver(ing)
    if a.ollama_proxy:
        start_ollama_proxy(ing)
    print(f"[agentobs] OTLP/HTTP JSON on 127.0.0.1:{OTLP_PORT}; db {DB}", flush=True)
    try:
        while True:
            time.sleep(10); print(json.dumps(ing.stats), flush=True)
    except KeyboardInterrupt:
        pass

def cmd_accept(a):
    c = db()
    n = c.execute("update task set accepted=?, accept_note=? where id=?", (1 if a.verdict == "yes" else 0, a.note, a.task_id)).rowcount
    c.commit(); print("recorded" if n else "no such task")

# ---------------------------------------------------------------- report
def ms(ns):
    return f"{ns / 1e6:,.0f} ms" if ns is not None else "?"

def dns_cache():
    """IP -> names from the OS resolver cache (observed on this machine; nothing is sent)."""
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command",
                              "Get-DnsClientCache | ? { $_.Type -in 1,28 } | % { $_.Data + ' ' + $_.Entry }"],
                             capture_output=True, text=True, timeout=20).stdout
    except Exception:
        return {}
    m = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2:
            m.setdefault(parts[0], set()).add(parts[1])
    return m

def report(task_id=None):
    c = db(); c.row_factory = sqlite3.Row
    t = c.execute("select * from task where id=?" if task_id else "select * from task order by start_ns desc limit 1",
                  (task_id,) if task_id else ()).fetchone()
    if not t:
        print("no tasks"); return
    T0 = t["start_ns"]
    rec = c.execute("select * from record where task_id=? order by ts_ns", (t["id"],)).fetchall()
    # Codex doesn't carry resource attributes from our env: claim its records by time window + service (inferred)
    extra = c.execute("select * from record where task_id is null and ts_ns between ? and ? and service like 'codex%' order by ts_ns",
                      (T0, (t["end_ns"] or time.time_ns()))).fetchall()
    # records from other collectors (e.g. eBPF/OBI) that joined this task's trace through W3C traceparent: observed
    traces = [r[0] for r in c.execute("select distinct trace_id from record where task_id=? and trace_id is not null", (t["id"],))]
    joined = c.execute("select * from record where task_id is null and trace_id in (%s) order by ts_ns" % ",".join("?" * len(traces)), traces).fetchall() if traces else []
    extra = list(extra) + list(joined)
    if joined:
        print(f"  joined by trace id (observed): {len(joined)} records from " + ", ".join(sorted({r['service'] for r in joined})))
    rel = lambda ns: f"+{(ns - T0) / 1e9:6.2f}s"
    print("\n" + "=" * 96)
    print(f"TASK {t['id']}  \"{t['name']}\"  project={t['project']}  agent={t['agent']}")
    print(f"  command: {t['argv0']} + {t['nargs']} args (arguments not stored)   exit={t['exit_code']}   wall={ms((t['end_ns'] or T0) - T0)}")
    allrec = list(rec) + list(extra)
    sessions = sorted({r["session_id"] for r in allrec if r["session_id"]})
    print(f"  sessions: {', '.join(sessions) or '—'}   telemetry records: {len(rec)} tagged with the task id (observed)"
          + (f", {len(extra) - len(joined)} codex records matched by time window (inferred)" if len(extra) > len(joined) else "")
          + (f", {len(joined)} records from other collectors joined by trace id (observed)" if joined else ""))
    A = lambda r: json.loads(r["attrs"] or "{}")
    cost, tokens, calls = 0.0, {"in": 0, "out": 0, "cache_read": 0, "cache_write": 0}, []
    parent = {r["span_id"]: r["parent_id"] for r in allrec if r["kind"] == "span" and r["span_id"]}
    def depth(sid, d=0):
        while sid and sid in parent and d < 8:
            sid, d = parent[sid], d + 1
        return d
    print("\n  TIMELINE (observed telemetry; spans indented by parent span id, events marked with their prompt id)")
    shown = undated = minor = repeat = 0
    last_key = None
    for r in sorted(allrec, key=lambda r: r["ts_ns"]):
        a, n = A(r), r["name"] or "?"
        if r["kind"] == "metric":
            continue
        line = None
        if not r["ts_ns"]:
            undated += 1; continue
        if n == "codex.api_request":
            line = f"HTTP   {a.get('endpoint', '?')} -> {a.get('http.response.status_code')}  attempt={a.get('attempt')}  {float(a.get('duration_ms') or 0):,.0f} ms"
        elif n in ("claude_code.api_request", "api_request") and r["service"] != "codex_exec" or n.startswith("chat ") or n == "codex.sse_event" and a.get("event.kind") == "response.completed":
            inp = a.get("input_tokens", a.get("gen_ai.usage.input_tokens", a.get("input_token_count"))) or 0
            out = a.get("output_tokens", a.get("gen_ai.usage.output_tokens", a.get("output_token_count"))) or 0
            cr = a.get("cache_read_tokens", a.get("cached_token_count")) or 0
            cw = a.get("cache_creation_tokens") or 0
            usd = a.get("cost_usd", a.get("cost.usd"))
            tokens["in"] += int(inp); tokens["out"] += int(out); tokens["cache_read"] += int(cr); tokens["cache_write"] += int(cw)
            if usd is not None:
                cost += float(usd)
            calls.append((r["ts_ns"] - int(float(a.get("duration_ms", 0)) * 1e6), r["ts_ns"]) if not r["end_ns"] else (r["ts_ns"], r["end_ns"]))
            calls[-1] = (*calls[-1], r["service"])
            dur = a.get("duration_ms") or ((r["end_ns"] - r["ts_ns"]) / 1e6 if r["end_ns"] else None)
            line = (f"MODEL  {a.get('model', a.get('gen_ai.response.model', a.get('gen_ai.request.model', '?')))}  in={inp} out={out} cache_r={cr} cache_w={cw}  "
                    f"{'$%.5f' % float(usd) if usd is not None else 'cost n/a'}  {float(dur or 0):,.0f} ms")
        elif "tool_result" in n or n == "codex.tool_result":
            ok = a.get("success", a.get("tool.success"))
            line = f"TOOL   {a.get('tool_name', a.get('tool.name', '?'))}  {'ok' if str(ok).lower() == 'true' else 'FAILED'}  {float(a.get('duration_ms', 0)):,.0f} ms" + (f"  error: {a.get('error')}" if a.get("error") else "")
        elif n == "fault.injected":
            line = f"FAULT  injected HTTP 529 (ground truth for the retry check)"
        elif "api_error" in n:
            line = f"ERROR  model call failed  status={a.get('status_code')} attempt={a.get('attempt')}  {a.get('error', '')}"
        elif "tool_decision" in n:
            line = f"DECIDE {a.get('tool_name', a.get('tool.name', '?'))} -> {a.get('decision')} ({a.get('source', '')})"
        elif "user_prompt" in n:
            line = f"PROMPT length={a.get('prompt_length', '?')} (text not captured)"
        elif r["kind"] == "span":
            if r["end_ns"] and r["end_ns"] - r["ts_ns"] < 50_000_000 and '"code": 2' not in (r["status"] or ""):
                minor += 1; continue
            key = (depth(r["span_id"]), n)
            if key == last_key:
                repeat += 1; continue
            if repeat:
                print(f"   {'':>8} {'  ' * (last_key[0] + 1)}  … and {repeat} more {last_key[1]}"); repeat = 0
            last_key = key
            line = f"SPAN   {n}  {ms(r['end_ns'] - r['ts_ns']) if r['end_ns'] else ''}"
        else:
            line = f"EVENT  {n}"
        pid = a.get("prompt.id")
        ind = "  " * (depth(r["span_id"]) + 1) if r["kind"] == "span" else "    "
        if shown < 80:
            print(f"   {rel(r["ts_ns"])} {ind}{line}" + (f"   [prompt {str(pid)[:8]}]" if pid else ""))
        shown += 1
    if shown > 80:
        print(f"   … {shown - 80} more")
    if minor:
        print(f"   ({minor} stored spans under 50 ms not listed)")
    if undated:
        print(f"   ({undated} events had no timestamp and are not placed on the timeline)")
    ru = c.execute("select service, name, sum(n), sum(total_ns) from span_rollup where task_id=? or (task_id='' and minute between ? and ?) group by service, name order by 3 desc",
                   (t["id"], T0 // 60_000_000_000, (t["end_ns"] or time.time_ns()) // 60_000_000_000)).fetchall()
    if ru:
        print("   short spans (<2 ms, no error) rolled up: " + ", ".join(f"{r[1]}×{r[2]}" for r in ru[:6]) + (f" … {len(ru) - 6} more names" if len(ru) > 6 else ""))
    mcost = [A(r) for r in rec if r["kind"] == "metric" and r["name"] == "claude_code.cost.usage"]
    print("\n  COST")
    print(f"   model calls: {len(calls)}   tokens in={tokens['in']:,} out={tokens['out']:,} cache_read={tokens['cache_read']:,} cache_write={tokens['cache_write']:,}")
    print(f"   total: ${cost:.5f}   (sum of per-call cost reported by the agent itself; Ollama calls are $0 API cost)")
    if mcost:
        print(f"   cross-check: claude_code.cost.usage metric points sum ${sum(m.get('_value') or 0 for m in mcost):.5f}")
    import attrib
    if any(attrib.local_model(A(r)) and A(r).get("cost_usd") for r in rec):
        print("   WARNING: this agent ran on a local model but reported a dollar cost from its own price table; see COST ATTRIBUTION ($0 API cost)")
    if not any(A(r).get("cost_usd") is not None or A(r).get("cost.usd") is not None for r in allrec):
        print("   no per-call cost in this agent's telemetry: tokens are observed, dollar cost is not reported (see COST ATTRIBUTION for a labelled estimate)")
    print("\n  COST ATTRIBUTION")
    import attrib
    attrib.summarize(energy=task_energy(c, t["id"]), recs=[dict(kind=r["kind"], name=r["name"], service=r["service"], ts=r["ts_ns"], te=r["end_ns"], span=r["span_id"],
                           parent=r["parent_id"], status=r["status"], a=A(r)) for r in allrec])
    print("\n  OUTCOME")
    print(f"   agent exit: {t['exit_code']}   verification: {t['verify_cmd'] or '—'} -> "
          + ("not run" if t["verify_exit"] is None else f"exit {t['verify_exit']} ({'PASSED' if t['verify_exit'] == 0 else 'FAILED'}) in {t['verify_ms']} ms"))
    print(f"   changes: {t['git_diff'] or '—'}   user acceptance: {'accepted' if t['accepted'] == 1 else 'rejected' if t['accepted'] == 0 else 'pending'}"
          + (f" ({t['accept_note']})" if t["accept_note"] else ""))
    vd = json.loads(t["verify_detail"] or "{}")
    if vd:
        print(f"   independent check: baseline (before the agent) exit {vd.get('baseline_exit')}; clean copy (no agent env, {vd.get('copied_files')} files) exit "
              f"{vd.get('clean_exit')} in {vd.get('clean_ms')} ms; protected files changed by the agent: {vd.get('protected_changed') or 'none'} "
              f"of {vd.get('protected_n')}")
        now_v = verdict(vd, t["verify_exit"]) if "baseline_exit" in vd else vd.get("verdict")
        print(f"   verdict: {now_v}" + (f"   (stored at run time: {vd.get('verdict')})" if now_v != vd.get("verdict") else ""))
    ov = json.loads(t["overhead"] or "{}")
    print("\n  RESOURCES (observed, process tree of the agent, 1 s samples)")
    print(f"   peak processes {ov.get('peak_procs')}   peak working set {ov.get('peak_rss_mb')} MB   executables: {', '.join(ov.get('exes', []))}")
    last = c.execute("select cpu_s from sample where task_id=? order by ts_ns desc limit 1", (t["id"],)).fetchone()
    print(f"   CPU time {last[0]:.1f} s" if last else "   no samples")
    print(f"   collectors: {', '.join(ov.get('collectors', [])) or 'none'}" + (f"; unavailable: {ov['collectors_unavailable']}" if ov.get("collectors_unavailable") else ""))
    fmt = lambda v, f, unit="": "unknown" if v is None else (f % v) + unit
    # one physical GPU can appear through two collectors (NVML and Windows counters): match by hardware id
    # (PCI vendor:device from NVML / DXGI / sysfs). Ambiguous ids (two identical GPUs) are not merged.
    ids = c.execute("select distinct dev, hwid from gpu where task_id=?", (t["id"],)).fetchall()
    same_as = {}
    for d, h in ids:
        if h and "[gpu-pdh]" in d:
            match = [n for n, hh in ids if hh == h and "[gpu-pdh]" not in n]
            if len(match) == 1 and sum(1 for n, hh in ids if hh == h and "[gpu-pdh]" in n) == 1:
                same_as[d] = match[0]
    for dev, in c.execute("select distinct dev from gpu where task_id=?", (t["id"],)).fetchall():
        if dev in same_as:
            r = c.execute("select avg(tree_sm), max(tree_mem) from gpu where task_id=? and dev=?", (t["id"], dev)).fetchone()
            print(f"   {dev}: same GPU as {same_as[dev].split(' [')[0]} (same hardware id {dict(ids)[dev]}); device totals not counted twice; "
                  f"agent tree util avg {'unknown' if r[0] is None else '%.0f%%' % r[0]}, memory peak {'unknown' if not r[1] else '%.2f GiB' % (r[1] / 2**30)}")
            continue
        rows = c.execute("select util, mem_used, mem_total, power_mw, tree_sm, tree_on_gpu, tree_mem from gpu where task_id=? and dev=? order by ts_ns", (t["id"], dev)).fetchall()
        U = [r[0] for r in rows if r[0] is not None]; P = [r[3] for r in rows if r[3] is not None]; TS = [r[4] for r in rows if r[4] is not None]
        TM = [r[6] for r in rows if r[6] is not None]; M = [r[1] for r in rows if r[1] is not None]
        if not U and not P and not TS and not TM and not any(M):
            continue
        e_j = sum(P) / 1000 if P else None  # 1 s samples: sum of watts = joules (observed, whole device)
        share = [min(1.0, r[4] / r[0]) for r in rows if r[4] is not None and r[0]]
        e_tree = sum(r[3] / 1000 * min(1.0, r[4] / r[0]) for r in rows if r[3] is not None and r[4] is not None and r[0]) if P and share else None
        print(f"   {dev}: {len(rows)} samples; device util avg {fmt(sum(U) / len(U) if U else None, '%.0f', '%')}, memory peak {fmt(max(M) / 2**30 if M else None, '%.2f', ' GiB')}, "
              f"power avg {fmt(sum(P) / len(P) / 1000 if P else None, '%.1f', ' W')}, device energy {fmt(e_j, '%.0f', ' J')} (observed)")
        print(f"     agent tree: util avg {fmt(sum(TS) / len(TS) if TS else None, '%.0f', '%')}, memory peak {fmt(max(TM) / 2**30 if TM else None, '%.2f', ' GiB')}"
              + (f", energy share {e_tree:.0f} J (inferred: device energy x tree/device utilisation)" if e_tree is not None else ""))

    print("\n  NETWORK (observed TCP endpoints of those processes; names from this machine's DNS cache)")
    names = dns_cache()
    conns = c.execute("select exe, remote, min(first_ns) f, max(last_ns) l, sum(seen) s from conn where task_id=? group by exe, remote order by s desc", (t["id"],)).fetchall()
    for r in conns[:12]:
        ip = r["remote"].rsplit(":", 1)[0].strip("[]")
        print(f"   {r['exe']:<14} {r['remote']:<28} {','.join(sorted(names.get(ip, []))[:2]) or '(no cached name)':<34} {rel(r['f'])} → {rel(r['l'])}  {r['s']} socket-samples")
    if len(conns) > 12:
        print(f"   … {len(conns) - 12} more")
    trinetra_history(c, t, ov.get("exes", []))
    print("\n  CORRELATION (inferred: same process tree and overlapping time, not packet-level proof)")
    for ts, te, svc in calls[:6]:
        ov_c = [r for r in conns if r["f"] <= te + 1_000_000_000 and r["l"] >= ts - 1_000_000_000 and r["remote"].endswith((":443", ":11434", ":11435"))]
        tgt = sorted({(r["exe"], r["remote"]) for r in ov_c})
        desc = "; ".join(f"{e} → {rm} ({'local model endpoint' if rm.endswith((':11434', ':11435')) else ','.join(sorted(names.get(rm.rsplit(':', 1)[0].strip('[]'), []))[:1]) or '?'})" for e, rm in tgt[:3])
        print(f"   model call {rel(ts)}–{rel(te)} [{svc}] ↔ {desc or 'no HTTPS connection seen in that window (local model or sampling gap)'}")
    print("\n  COLLECTOR OVERHEAD (measured)")
    print(f"   collector CPU {ov.get('collector_cpu_s')} s, RSS {ov.get('collector_rss_mb')} MB; OTLP {ov.get('otlp_requests')} requests / {ov.get('otlp_records')} records / "
          f"{ov.get('otlp_bytes', 0) / 1024:.0f} KiB ({ov.get('encodings')}), mean {ov.get('otlp_handle_ms_mean')} ms per request, rejected {ov.get('otlp_rejected')} {ov.get('by_kind')}; "
          f"sampler {ov.get('sampler_ticks')} ticks × {ov.get('sampler_ms_mean')} ms (GPU part {ov.get('gpu_sample_ms_mean')} ms)" + (f"; last error {ov['last_error']}" if ov.get("last_error") else ""))
    print("=" * 96)

def task_energy(c, task_id):
    """(joules, how) for the agent tree on power-reporting devices, or (None, reason)."""
    rows = c.execute("select dev, util, power_mw, tree_sm from gpu where task_id=? and power_mw is not null", (task_id,)).fetchall()
    if not rows:
        return (None, "no device reports power here (CPU energy needs root on Linux; Windows CPU energy not available)")
    dev_j = sum(r[2] for r in rows) / 1000
    pdh = {}
    for r in c.execute("select ts_ns, tree_sm from gpu where task_id=? and tree_sm is not null", (task_id,)):
        pdh[r[0]] = max(pdh.get(r[0], 0), r[1])
    tree_j = 0.0; n = 0
    for ts, dev, util, mw in c.execute("select ts_ns, dev, util, power_mw from gpu where task_id=? and power_mw is not null", (task_id,)):
        if util and ts in pdh:
            tree_j += mw / 1000 * min(1.0, pdh[ts] / util); n += 1
    if n and tree_j > 0:
        return (tree_j, f"estimated task energy: GPU only, agent-tree share of measured device power by utilisation (inferred); "
                        f"whole-device energy {dev_j:,.0f} J is context, not task energy")
    used = c.execute("select count(*) from gpu where task_id=? and (tree_on_gpu > 0 or tree_sm > 0)", (task_id,)).fetchone()[0]
    if used:
        return (None, f"agent processes used the GPU but no per-process share is available; whole-device energy {dev_j:,.0f} J "
                      "is not attributed (it includes other processes)")
    return (None, f"the agent's processes on this machine never used its GPU (inference ran elsewhere or on CPU); "
                  f"this machine's whole-device GPU energy {dev_j:,.0f} J is not task energy")

def trinetra_history(c, t, exes):
    """What Trinetra itself observed for these executables (its history.sqlite, opened read-only)."""
    h = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "app.trinetra.desktop" / "history.sqlite"
    print("\n  TRINETRA (the running app's own capture: services from DNS/TLS/QUIC evidence, networks by ASN; 5-minute cells, read-only)")
    if not h.exists():
        print("   Trinetra history not found"); return
    try:
        with closing(sqlite3.connect(f"file:{h}?mode=ro", uri=True, timeout=5)) as hc:
            ids = [i for (i, path) in hc.execute("select id, path from apps") if Path(path.replace("\\", "/")).name.lower() in {e.lower() for e in exes}]
            if not ids:
                ids = [i for (i, n) in hc.execute("select id, name from apps") if any(n.lower() == Path(e).stem.lower().replace("-", " ") for e in exes)]
            lo, hi = (t["start_ns"] // 10**9) // 300 * 300, (t["end_ns"] or time.time_ns()) // 10**9
            q = "select kind, a, b, org, sum(bytes_in), sum(bytes_out), max(observed) from cells where start between ? and ? and kind in ('as','an') and a in (%s) group by kind, a, b, org order by 5+6 desc" % ",".join("?" * len(ids))
            rows = hc.execute(q, (lo, hi, *ids)).fetchall() if ids else []
    except sqlite3.Error as e:
        print(f"   history unavailable: {e}"); return
    if not rows:
        print(f"   no cells yet for {', '.join(ids) or 'these executables'} in this window (cells are written when a 5-minute period closes; re-run `report {t['id']}` later)"); return
    for kind, app, b, org, bi, bo, obs in rows[:10]:
        what = f"service {b or '(not identified)'}  [{'seen in the connection' if obs else 'inferred'}]" if kind == "as" else f"network AS{b} {org}"
        print(f"   {app:<12} → {what:<58} ↓{bi / 1024:,.0f} KiB ↑{bo / 1024:,.0f} KiB")
    print("   (cells cover the whole 5-minute period, so they may include the same app's other activity: inferred overlap)")

# ---------------------------------------------------------------- unified report across sources
def task_recs(c, t):
    """All records for a task in attribution shape: tagged, Codex by time window, other collectors by trace id."""
    end = t["end_ns"] or time.time_ns()
    rows = c.execute("select * from record where task_id=?", (t["id"],)).fetchall()
    rows += c.execute("select * from record where task_id is null and ts_ns between ? and ? and service like 'codex%'", (t["start_ns"], end)).fetchall()
    tr = [r["trace_id"] for r in rows if r["trace_id"]]
    if tr:
        rows += c.execute("select * from record where task_id is null and service not like 'codex%%' and trace_id in (%s)" % ",".join("?" * len(set(tr))), list(set(tr))).fetchall()
    return [dict(kind=r["kind"], name=r["name"], service=r["service"], ts=r["ts_ns"], te=r["end_ns"], span=r["span_id"], parent=r["parent_id"],
                 status=r["status"], a=json.loads(r["attrs"] or "{}")) for r in rows]

def summary(hours):
    import attrib
    c = db(); c.row_factory = sqlite3.Row
    since = time.time_ns() - int(hours * 3600e9)
    tasks = c.execute("select * from task where start_ns >= ? order by start_ns", (since,)).fetchall()
    allcalls, rows_out = [], []
    joined_total = 0
    for t in tasks:
        recs = task_recs(c, t)
        calls = attrib.model_calls(recs)
        tagged = {r["span"] for r in recs if r["span"]} - {r["span_id"] for r in c.execute("select span_id from record where task_id is null and span_id is not null and trace_id in (select trace_id from record where task_id=?)", (t["id"],))}
        remote_spans = [r for r in recs if r["span"] and r["span"] not in tagged]  # joined from another host's collector by trace id
        joined_total += len(remote_spans)
        ov = json.loads(t["overhead"] or "{}")
        loop = any(str(r["a"].get("anthropic.custom_base_url")).lower() == "true" for r in recs) or "ollama-proxy" in {r["service"] for r in recs}
        here = loop or any(x in " ".join(ov.get("exes", [])).lower() for x in ("ollama", "llama-server"))
        for cl in calls:
            b = cl["billing"][0]
            cl["task"], cl["where"] = t["id"], ("cloud" if b in ("charged", "subscription") else
                                                 "local: other host (its eBPF spans joined this trace)" if b == "local" and remote_spans else
                                                 "local: this machine (loopback endpoint / local runner seen)" if b == "local" and here else "unknown")
        allcalls += calls
        vd = json.loads(t["verify_detail"] or "{}")
        v = verdict(vd, t["verify_exit"]) if "baseline_exit" in vd else ("not run" if t["verify_exit"] is None else f"check exit {t['verify_exit']} (no baseline)")
        e_j, _ = task_energy(c, t["id"])
        rows_out.append((t, calls, v, e_j))
    # browser AI answers (not tied to a task)
    br = c.execute("select * from record where service='trinetra-browser' and ts_ns >= ?", (since,)).fetchall()
    brecs = [dict(kind=r["kind"], name=r["name"], service=r["service"], ts=r["ts_ns"], te=r["end_ns"], span=r["span_id"], parent=r["parent_id"],
                  status=r["status"], a=json.loads(r["attrs"] or "{}")) for r in br]
    bcalls = attrib.model_calls(brecs)
    for cl in bcalls:
        cl["task"], cl["where"] = None, "cloud (web app)"
    allcalls += bcalls

    W = 100
    print("=" * W + f"\nAI ACTIVITY, last {hours:g} h   (observed unless marked inferred/estimated; unknown is never shown as 0)\n" + "=" * W)
    print(f"\n  TASKS ({len(tasks)})  agent | model calls | tokens in/out | cost kind | outcome | acceptance | task energy")
    for t, calls, v, e_j in rows_out:
        kinds = sorted({cl["billing"][0] for cl in calls}) or ["no model calls"]
        usd = [cl["cost"] for cl in calls if cl["cost"] is not None and cl["billing"][0] in ("charged", "subscription")]
        money = (f"${sum(usd):.4f}" + (" est." if any(cl["how"] == "ESTIMATED" for cl in calls) else "")) if usd else ("$0 (local)" if kinds == ["local"] else "unknown" if calls else "—")
        acc = {1: "accepted", 0: "rejected"}.get(t["accepted"], "pending")
        print(f"   {t['id']} {t['name'][:34]:<34} {t['agent']:<7} {len(calls):>3} {sum(cl['inp'] for cl in calls):>8,}/{sum(cl['out'] for cl in calls):<6,} "
              f"{'/'.join(kinds):<14} {money:<13} {v.split(':')[0]:<13} {acc:<8} {'%.0f J est.' % e_j if e_j else 'unknown'}")
    print("\n  WHERE INFERENCE RAN")
    g = {}
    for cl in allcalls:
        e = g.setdefault(cl["where"], [0, 0, 0]); e[0] += 1; e[1] += cl["inp"]; e[2] += cl["out"]
    for k, (n, i, o) in sorted(g.items(), key=lambda x: -x[1][0]):
        print(f"   {k:<58} {n:>4} calls  tokens in={i:,} out={o:,}" + ("  (tokens not visible to the extension)" if "web" in k else ""))
    print("\n  COST")
    attrib.cost_classes(allcalls, None, lambda l: print(l) if "local energy" not in l else None)
    def grp(key, label):
        d = {}
        for cl in allcalls:
            e = d.setdefault(key(cl), [0, 0.0, 0]); e[0] += 1; e[1] += cl["cost"] or 0; e[2] += cl["cost"] is None
        print(f"   by {label}: " + "; ".join(f"{k} {n} calls " + ("unknown" if u == n else f"${v:.4f}" + (f"+{u} unknown" if u else "")) for k, (n, v, u) in sorted(d.items(), key=lambda x: -x[1][0])[:8]))
    grp(lambda cl: cl["provider"], "provider"); grp(lambda cl: cl["model"], "model")
    sessions = {cl["session"] for cl in allcalls if cl.get("session")}
    print(f"   sessions/conversations seen: {len(sessions)} (ids hashed)")
    print("\n  BROWSER AI (extension; metadata only)")
    if bcalls:
        d = {}
        for cl in bcalls:
            e = d.setdefault(cl["model"].split(" (")[0], [0, 0, 0, 0.0]); e[0] += 1; e[1] += not cl["ok"]; e[2] += cl["attempt"] > 1; e[3] += (cl["te"] - cl["ts"]) / 1e9
        for k, (n, f, r, s) in d.items():
            print(f"   {k:<10} {n} answers, {f} failed, {r} regenerated/retried, mean answer time {s / n:.1f} s")
    else:
        print("   no browser answers received in this window (extension not loaded, or not granted access)")
    other = c.execute("select json_extract(attrs,'$.\"trinetra.app\"'), json_extract(attrs,'$.\"gen_ai.operation.name\"'), count(*), sum(end_ns-ts_ns)/1e9 "
                      "from record where service='trinetra-browser' and ts_ns >= ? and json_extract(attrs,'$.\"gen_ai.operation.name\"') in ('web.stream','web.action') group by 1, 2", (since,)).fetchall()
    for app, op, n, secs in other:
        print(f"   {app:<10} " + (f"{n} conversation streams, {secs:.0f} s active (answers inside one stream are not separable without reading content: answer count unknown)"
                                   if op == "web.stream" else f"{n} page actions (send/retry/edit: type not visible)"))
    print("\n  TRACES")
    print(f"   {sum(1 for _, calls, _, _ in rows_out if calls)} tasks with model calls; {joined_total} spans from eBPF (OBI) joined to agent traces by W3C trace id")
    print("\n  OUTCOMES")
    vs = [v.split(":")[0] for _, _, v, _ in rows_out]
    print("   " + ", ".join(f"{k}: {vs.count(k)}" for k in sorted(set(vs))) + f";  user acceptance: {sum(1 for t in tasks if t['accepted'] == 1)} accepted, "
          f"{sum(1 for t in tasks if t['accepted'] == 0)} rejected, {sum(1 for t in tasks if t['accepted'] is None)} pending")
    network_sections(c, since)
    print("=" * W)

# ---------------------------------------------------------------- passive network view (Trinetra history + aidetect)
AIDETECT = Path(__file__).resolve().parent.parent / "aidetect"
PROVIDER = {"ChatGPT": "OpenAI", "OpenAI API": "OpenAI", "Claude": "Anthropic", "Anthropic API": "Anthropic", "Gemini": "Google", "Gemini API": "Google",
            "Copilot": "Microsoft", "Perplexity": "Perplexity", "Le Chat": "Mistral", "DeepSeek": "DeepSeek", "Grok": "xAI", "Other AI API": "other"}
BROWSERS = ("firefox", "chrome", "google chrome", "msedge", "microsoft edge", "brave", "opera", "vivaldi", "safari")
AGENTS = ("claude code", "codex", "aider", "cursor", "gemini", "copilot")

def ai_catalog():
    import tomllib
    try:
        return tomllib.loads((AIDETECT / "ai_catalog.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"host": [], "local": []}

def ai_service_for(name, cat):
    """AI service for a Trinetra service label or host name, by the catalogue (suffix match) or Trinetra's own service names."""
    n = (name or "").lower().strip(".")
    best = None
    for r in cat["host"]:
        for d in r["domains"]:
            if (n == d or n.endswith("." + d)) and (best is None or len(d) > best[1]):
                best = (r["service"], len(d))
    if best:
        return best[0]
    for svc in ("ChatGPT", "Claude", "Gemini", "Copilot", "Perplexity"):
        if n == svc.lower():
            return svc
    return None

def app_kind(app):
    a = (app or "").lower()
    return "browser" if a.startswith(BROWSERS) else "agent/CLI" if a.startswith(AGENTS) else "desktop app"

def aidetect_runs(since_ns, max_runs=20, max_dets=10000):
    """Detections from the passive sensor's runs (bounded), with their run's capture health."""
    root = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "trinetra-agentobs" / "aidetect"
    out, health = [], []
    runs = sorted((d for d in root.glob("*") if (d / "detections.jsonl").exists()), key=lambda d: d.stat().st_mtime)[-max_runs:] if root.exists() else []
    for d in runs:
        try:
            st = json.loads((d / "stats.json").read_text()) if (d / "stats.json").exists() else {}
        except ValueError:
            st = {}
        n = 0
        for line in open(d / "detections.jsonl", encoding="utf-8"):
            x = json.loads(line)
            if x["start_us"] * 1000 >= since_ns and len(out) < max_dets:
                x["run"] = d.name; out.append(x); n += 1
        if n:
            health.append((d.name, st))
    return out, health

def network_sections(c, since):
    import attrib
    cat = ai_catalog()
    print("\n  AI APPLICATIONS AND PROVIDERS (Trinetra's own network capture, read-only; 5-minute cells)")
    h = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "app.trinetra.desktop" / "history.sqlite"
    try:
        with closing(sqlite3.connect(f"file:{h}?mode=ro", uri=True, timeout=5)) as hc:
            rows = hc.execute("select a, b, sum(bytes_in), sum(bytes_out), max(observed), min(start), max(start) from cells where kind='as' and start >= ? "
                              "group by a, b limit 20000", (since // 10**9,)).fetchall()
        agg = {}
        for a_, b_, bi, bo, ob, t0, t1 in rows:
            svc = ai_service_for(b_, cat)
            if not svc:
                continue
            e = agg.setdefault((a_, svc), [0, 0, 0, t0, t1]); e[0] += bi; e[1] += bo; e[2] = max(e[2], ob); e[3] = min(e[3], t0); e[4] = max(e[4], t1)
        if not agg:
            print("   no traffic to catalogued AI services in this window")
        for (a_, svc), (bi, bo, ob, t0, t1) in sorted(agg.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:16]:
            print(f"   {app_kind(a_):<11} {a_:<22} -> {svc:<13} ({PROVIDER.get(svc, '?'):<9}) down {bi / 2**20:7.1f} MiB up {bo / 2**20:6.1f} MiB  "
                  f"{time.strftime('%H:%M', time.localtime(t0))}-{time.strftime('%H:%M', time.localtime(t1 + 300))}  [service name {'seen in the connection' if ob else 'inferred'}]")
        print("   (traffic volume per app and service is observed; it says nothing about answers, tokens or cost)")
    except sqlite3.Error as e:
        print(f"   Trinetra history unavailable: {e}")

    dets, health = aidetect_runs(since)
    print("\n  PASSIVE AI ACTIVITY (aidetect sensor: packet timing only; no content, no extension, no TLS interception)")
    if not dets:
        print("   no sensor runs in this window"); return
    # native telemetry in the same window, for corroboration (and so nothing is counted twice)
    t0 = min(x["start_us"] for x in dets) * 1000 - 5 * 10**9
    recs = [dict(kind=r["kind"], name=r["name"], service=r["service"], ts=r["ts_ns"], te=r["end_ns"], span=r["span_id"], parent=r["parent_id"],
                 status=r["status"], a=json.loads(r["attrs"] or "{}")) for r in c.execute("select * from record where ts_ns >= ? limit 200000", (t0,))]
    native = attrib.model_calls(recs)
    def compatible(x, n):
        b = n["billing"][0]
        k = x.get("ai_kind")
        if k == "local":
            return b == "local"
        if k == "web":
            return b == "web" and (x.get("service") or "").lower() in (n["model"] or "").lower()
        return b in ("charged", "subscription", "unknown")
    used = set()
    groups = {}
    for x in sorted(dets, key=lambda x: x["start_us"]):
        m = next((i for i, n in enumerate(native) if i not in used and abs(n["ts"] / 1000 - x["start_us"]) <= 2e6 and compatible(x, n)), None)
        if m is not None:
            used.add(m)
        where = "this machine" if "this machine" in (x.get("service") or "") else "other host (LAN)" if "other host" in (x.get("service") or "") else "cloud"
        g = groups.setdefault((x.get("service"), x.get("process"), where), dict(n=0, corr=0, inp=0, out=0, cost=0.0, cost_known=0, ttfb=[], dur=[], kinds=set()))
        g["n"] += 1; g["ttfb"].append(x["ttfb_ms"]); g["dur"].append(x["duration_ms"]); g["kinds"].add(x["kind"])
        if m is not None:
            n = native[m]; g["corr"] += 1; g["inp"] += n["inp"]; g["out"] += n["out"]
            if n["cost"] is not None:
                g["cost"] += n["cost"]; g["cost_known"] += 1
    med = lambda v: sorted(v)[len(v) // 2]
    print(f"   {'service':<24} {'process':<16} {'where':<17} {'answers':>7}  {'corroborated':>12}  TTFB/duration median (inferred)  tokens / cost")
    for (svc, proc, where), g in sorted(groups.items(), key=lambda kv: -kv[1]["n"]):
        tok = (f"{g['inp']:,} in / {g['out']:,} out observed for {g['corr']}" if g["corr"] else "unknown")
        cost = (f"; ${g['cost']:.4f} for {g['cost_known']}" if g["cost_known"] else "")
        unk = g["n"] - g["corr"]
        print(f"   {svc or '?':<24} {(proc or '?')[:16]:<16} {where:<17} {g['n']:>7}  {g['corr']:>12}  {med(g['ttfb']) / 1e3:6.2f} s / {med(g['dur']) / 1e3:6.1f} s"
              f"                  {tok}{cost}" + (f"; {unk} network-only: tokens, model, cost unknown" if unk and g['corr'] else ""))
    print(f"   corroborated = a native telemetry model call (agent span, proxy, extension) starts within 2 s; its observed tokens and cost are used once,")
    print(f"   from the native record. Answer counts, TTFB and durations of network-only detections are inferred from packet timing.")
    for name, st in health:
        caps = {k: st.get(k) for k in ("events_dropped_cap", "flows_refused_cap", "queue_drops") if st.get(k)}
        print(f"   sensor run {name}: {st.get('seconds', 0) / 60:.0f} min, {st.get('cpu_pct_one_core', float('nan')):.2f}% of one core, peak {st.get('peak_rss_mb', float('nan')):.0f} MB, "
              f"{st.get('packets', 0):,} packets; " + (f"LIMITS HIT {caps}" if caps else "no drops, no limits hit") +
              f"; connections without a host name {st.get('flows_without_host', '?')} (opened before the sensor started)")

def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd_name", required=True)
    r = sub.add_parser("run"); r.add_argument("--task", required=True); r.add_argument("--project", default="default")
    r.add_argument("--verify"); r.add_argument("--protect", action="append", default=None, help="glob of files the agent must not change (default: test files)"); r.add_argument("--cwd"); r.add_argument("--timeout", type=int, default=900)
    r.add_argument("--flush", type=float, default=6.0); r.add_argument("--claude-auth", default="inherit", help="inherit | login | ollama[:MODEL]"); r.add_argument("--otlp-protocol", choices=["http/json", "http/protobuf"], default="http/json"); r.add_argument("--ollama-proxy", action="store_true"); r.add_argument("--inject-errors", type=int, default=0, help="answer the first N /v1/messages requests with HTTP 529 (retry tests; needs --ollama-proxy)")
    r.add_argument("--capture-content", action="store_true", help="store prompt/content attribute values (off by default)")
    r.add_argument("cmd", nargs=argparse.REMAINDER)
    s = sub.add_parser("serve"); s.add_argument("--ollama-proxy", action="store_true"); s.add_argument("--capture-content", action="store_true")
    ac = sub.add_parser("accept"); ac.add_argument("task_id"); ac.add_argument("verdict", choices=["yes", "no"]); ac.add_argument("--note")
    rp = sub.add_parser("report"); rp.add_argument("task_id", nargs="?")
    sm = sub.add_parser("summary"); sm.add_argument("--hours", type=float, default=48)
    a = ap.parse_args()
    if a.cmd_name == "run":
        a.protect = a.protect or ["test_*", "*_test.*", "tests/*", "*.test.*"]
        a.cmd = a.cmd[1:] if a.cmd and a.cmd[0] == "--" else a.cmd
        if not a.cmd:
            ap.error("run needs an agent command after --")
        cmd_run(a)
    elif a.cmd_name == "serve":
        cmd_serve(a)
    elif a.cmd_name == "accept":
        cmd_accept(a)
    elif a.cmd_name == "summary":
        summary(a.hours)
    else:
        report(a.task_id)

if __name__ == "__main__":
    main()
