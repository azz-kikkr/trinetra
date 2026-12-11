"""Overhead measurements (synthetic, local only, throwaway database).

1. Receiver: a separate `agentobs.py serve` process on a spare port; N OTLP batches (JSON and protobuf)
   of Claude-Code-shaped spans; client-side latency, receiver CPU/RSS, bytes per stored record.
2. Sampler: a fixed workload (CPU + local HTTP + subprocesses) timed with and without the sampler.
"""
import http.client, json, os, statistics, subprocess, sys, tempfile, threading, time, http.server
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
import winproc  # noqa: E402

PORT = 14318
tmp = Path(tempfile.mkdtemp(prefix="agentobs-bench-"))
env = dict(os.environ, AGENTOBS_DB=str(tmp / "b.sqlite"), AGENTOBS_OTLP_PORT=str(PORT))

def span(i):
    a = lambda k, v: {"key": k, "value": {"stringValue": v} if isinstance(v, str) else {"intValue": str(v)}}
    return {"traceId": f"{i:032x}", "spanId": f"{i:016x}", "parentSpanId": f"{i + 1:016x}", "name": "claude_code.llm_request",
            "startTimeUnixNano": str(10**18 + i * 10**8), "endTimeUnixNano": str(10**18 + i * 10**8 + 50_000_000),
            "attributes": [a("model", "claude-haiku-5-5"), a("input_tokens", 1200), a("output_tokens", 80), a("cost_usd", "0.0012"),
                           a("session.id", "s1"), a("user.email", "x@example.invalid"), a("llm_request.context", "x" * 400),
                           a("query_source", "repl_main_thread"), a("attempt", 1), a("duration_ms", 50)]}

def batch(n0, k=50):
    return {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "bench"}}]},
                               "scopeSpans": [{"spans": [span(n0 + j) for j in range(k)]}]}]}

def pb_encode(payload):  # reuse the privacy test's tiny encoder shape: protobuf of the same spans
    def vint(n):
        out = b""
        while True:
            b = n & 0x7F; n >>= 7; out += bytes([b | (0x80 if n else 0)])
            if not n:
                return out
    fld = lambda no, d: vint(no << 3 | 2) + vint(len(d)) + d
    def anyv(v):
        return fld(1, v["stringValue"].encode()) if "stringValue" in v else vint(3 << 3) + vint(int(v["intValue"]))
    def sp(s):
        b = fld(1, bytes.fromhex(s["traceId"])) + fld(2, bytes.fromhex(s["spanId"])) + fld(4, bytes.fromhex(s["parentSpanId"])) + fld(5, s["name"].encode())
        b += bytes([0x39]) + int(s["startTimeUnixNano"]).to_bytes(8, "little") + bytes([0x41]) + int(s["endTimeUnixNano"]).to_bytes(8, "little")
        return b + b"".join(fld(9, fld(1, kv["key"].encode()) + fld(2, anyv(kv["value"]))) for kv in s["attributes"])
    rs = payload["resourceSpans"][0]
    res = fld(1, b"".join(fld(1, fld(1, kv["key"].encode()) + fld(2, anyv(kv["value"]))) for kv in rs["resource"]["attributes"]))
    return fld(1, res + fld(2, b"".join(fld(2, sp(s)) for s in rs["scopeSpans"][0]["spans"])))

def bench_receiver(n=200, k=50):
    srv = subprocess.Popen([sys.executable, "-I", str(HERE / "agentobs.py"), "serve"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for _ in range(50):
        try:
            http.client.HTTPConnection("127.0.0.1", PORT, timeout=1).connect(); break
        except OSError:
            time.sleep(0.1)
    out = {}
    try:
        for enc in ("json", "protobuf"):
            c0, _ = winproc.usage(srv.pid)
            lat, sent = [], 0
            for i in range(n):
                p = batch(i * k + (0 if enc == "json" else 10**7), k)
                body = json.dumps(p).encode() if enc == "json" else pb_encode(p)
                sent += len(body)
                conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
                t = time.perf_counter()
                conn.request("POST", "/v1/traces", body, {"Content-Type": "application/json" if enc == "json" else "application/x-protobuf"})
                r = conn.getresponse(); r.read(); conn.close()
                assert r.status == 200, r.status
                lat.append((time.perf_counter() - t) * 1000)
            c1, rss = winproc.usage(srv.pid)
            lat.sort()
            out[enc] = dict(batches=n, spans=n * k, kib_sent=round(sent / 1024), p50_ms=round(lat[len(lat) // 2], 2), p95_ms=round(lat[int(len(lat) * .95)], 2),
                            receiver_cpu_ms_per_1k_spans=round((c1 - c0) * 1000 / (n * k / 1000), 1), receiver_rss_mb=round(rss / 2**20, 1))
    finally:
        srv.terminate(); srv.wait(10)
    import sqlite3
    c = sqlite3.connect(env["AGENTOBS_DB"]); rows = c.execute("select count(*) from record").fetchone()[0]; c.close()
    out["db_bytes_per_record"] = round((tmp / "b.sqlite").stat().st_size / max(1, rows))
    return out

WORK = r'''
import hashlib, http.server, threading, http.client, subprocess, sys
s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), type("H", (http.server.BaseHTTPRequestHandler,), {
    "do_GET": lambda self: (self.send_response(200), self.end_headers(), self.wfile.write(b"x" * 4096)), "log_message": lambda *a: None}))
threading.Thread(target=s.serve_forever, daemon=True).start()
for i in range(300):
    c = http.client.HTTPConnection("127.0.0.1", s.server_port, timeout=5); c.request("GET", "/"); c.getresponse().read(); c.close()
h = b"x"
for i in range(400000): h = hashlib.sha256(h).digest()
for i in range(4): subprocess.run([sys.executable, "-c", "sum(range(2_000_000))"], timeout=60)
'''

def bench_sampler(reps=5):
    import agentobs
    os.environ["AGENTOBS_DB"] = env["AGENTOBS_DB"]; agentobs.DB = Path(env["AGENTOBS_DB"])
    res = {"off": [], "on": []}
    ticks = []
    for i in range(reps * 2):
        mode = "on" if i % 2 else "off"
        t = time.perf_counter()
        p = subprocess.Popen([sys.executable, "-c", WORK])
        smp = agentobs.Sampler(f"bench{i}", p.pid) if mode == "on" else None
        if smp:
            smp.start()
        p.wait(120)
        res[mode].append(time.perf_counter() - t)
        if smp:
            smp.stop_ev.set(); smp.join(5); ticks.append((smp.ticks, smp.tick_s, smp.gpu_s))
    off, on = statistics.median(res["off"]), statistics.median(res["on"])
    n = sum(t[0] for t in ticks)
    return dict(reps=reps, workload_s_median_off=round(off, 3), workload_s_median_on=round(on, 3), slowdown_pct=round(100 * (on - off) / off, 2),
                runs_off=[round(x, 2) for x in res["off"]], runs_on=[round(x, 2) for x in res["on"]],
                sampler_tick_ms=round(1000 * sum(t[1] for t in ticks) / n, 1), of_which_gpu_ms=round(1000 * sum(t[2] for t in ticks) / n, 2))

if __name__ == "__main__":
    print(json.dumps({"receiver": bench_receiver(), "sampler": bench_sampler()}, indent=1))
