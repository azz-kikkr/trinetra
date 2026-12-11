"""OBI overhead on this Linux host: the same workload in alternating blocks without and with OBI attached.

  python3 bench_obi.py OBI_BINARY OTLP_ENDPOINT [rounds]

Workload: N HTTP requests to the uninstrumented tool server and M small chat calls to a private Ollama
instance, both started from ~/trinetra-obi-exp/bin. Measures client latency (p50/p95), CPU time of the
instrumented processes per request, and OBI's own CPU and RSS. GPU (amdgpu sysfs) is sampled each block.
"""
import http.client, json, os, statistics, subprocess, sys, time
from pathlib import Path

EXP = Path.home() / "trinetra-obi-exp"
OBI, OTLP = sys.argv[1], sys.argv[2]
ROUNDS = int(sys.argv[3]) if len(sys.argv) > 3 else 2
HTTP_N, CHAT_N = 400, 8
TCK = os.sysconf("SC_CLK_TCK")

def cpu_rss(pid):
    try:
        f = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / TCK, int(f[21]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, IndexError):
        return 0.0, 0

def tree(pid):
    out, todo = set(), [pid]
    while todo:
        p = todo.pop(); out.add(p)
        try:
            todo += [int(c) for t in os.listdir(f"/proc/{p}/task") for c in Path(f"/proc/{p}/task/{t}/children").read_text().split()]
        except OSError:
            pass
    return out

def tree_cpu(pid):
    return sum(cpu_rss(p)[0] for p in tree(pid))

def gpu():
    d = next(Path("/sys/class/drm").glob("card*/device/gpu_busy_percent"), None)
    if not d:
        return None
    dev = d.parent
    hw = next(dev.glob("hwmon/hwmon*/power1_average"), None)
    rd = lambda p: int(p.read_text()) if p and p.exists() else None
    return {"busy_pct": rd(d), "vram_used_mb": (rd(dev / "mem_info_vram_used") or 0) // 2**20, "power_w": (rd(hw) or 0) / 1e6}

def req(port, method, path, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=300)
    t = time.perf_counter()
    c.request(method, path, body=json.dumps(body) if body else None, headers={"Content-Type": "application/json"})
    c.getresponse().read(); c.close()
    return (time.perf_counter() - t) * 1000

def sink_count():
    import sqlite3
    db = os.environ.get("BENCH_SINK_DB")
    if not db:
        return 0
    with sqlite3.connect(db, timeout=5) as c:
        return c.execute("select count(*) from record where kind='span'").fetchone()[0] + (c.execute("select coalesce(sum(n),0) from span_rollup").fetchone()[0])

def block(tool_pid, oll_pid):
    c0t, c0o = tree_cpu(tool_pid), tree_cpu(oll_pid)
    h = [req(18765, "GET", "/tool/lookup?ticket=1") for _ in range(HTTP_N)]
    ch = [req(11500, "POST", "/api/chat", {"model": "qwen2.5-coder:1.5b", "stream": False, "keep_alive": "5m",
                                           "options": {"num_predict": 16, "temperature": 0, "seed": 1},
                                           "messages": [{"role": "user", "content": "Say hi."}]}) for _ in range(CHAT_N)]
    q = lambda xs, p: sorted(xs)[min(len(xs) - 1, int(len(xs) * p))]
    return {"http_p50_ms": round(q(h, .5), 3), "http_p95_ms": round(q(h, .95), 3), "chat_p50_ms": round(q(ch, .5), 1),
            "tool_cpu_ms_per_req": round((tree_cpu(tool_pid) - c0t) * 1000 / HTTP_N, 3),
            "ollama_cpu_s_per_chat": round((tree_cpu(oll_pid) - c0o) / CHAT_N, 3), "gpu": gpu()}

def main():
    env = dict(os.environ, OLLAMA_HOST="127.0.0.1:11500", OLLAMA_MODELS="/var/lib/ollama/models")
    tool = subprocess.Popen([str(EXP / "bin/agentpy"), str(EXP / "tool_server.py"), "18765"])
    oll = subprocess.Popen([str(EXP / "bin/ollama-exp"), "serve"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(4)
    req(11500, "POST", "/api/chat", {"model": "qwen2.5-coder:1.5b", "stream": False, "options": {"num_predict": 1}, "messages": [{"role": "user", "content": "hi"}]})  # load
    res = {"off": [], "on": []}; obi_stats = []
    try:
        for r in range(ROUNDS):
            res["off"].append(block(tool.pid, oll.pid))
            obi_env = dict(os.environ, OTEL_EBPF_AUTO_TARGET_EXE=f"{EXP}/bin/*", OTEL_EXPORTER_OTLP_ENDPOINT=OTLP,
                           OTEL_EXPORTER_OTLP_PROTOCOL="http/protobuf", OTEL_EBPF_LOG_LEVEL="warn", OTEL_EBPF_METRICS_INTERVAL="10s",
                           OTEL_EBPF_BPF_FS_PATH="/opt/trinetra-obi/bpffs", OTEL_EBPF_OTLP_TRACES_BATCH_TIMEOUT="1s")
            obi = subprocess.Popen(["timeout", "600", OBI], env=obi_env, stdout=open(EXP / f"obi-bench-{r}.log", "w"), stderr=subprocess.STDOUT)
            time.sleep(15)  # discovery + attach
            opid = next((p for p in tree(obi.pid) if p != obi.pid), obi.pid)
            c0 = cpu_rss(opid)[0]; t0 = time.time()
            res["on"].append(block(tool.pid, oll.pid))
            c1, rss = cpu_rss(opid)
            n0 = sink_count(); time.sleep(8)  # let OBI export the block's spans before stopping it (not in the timed block)
            c2, _ = cpu_rss(opid)
            obi_stats.append({"spans_received_after_block": sink_count() - n0, "obi_cpu_s_incl_export": round(c2 - c0, 2),"obi_cpu_s": round(c1 - c0, 2), "block_s": round(time.time() - t0, 1), "obi_rss_mb": round(rss / 2**20, 1),
                              "obi_cpu_pct_of_one_core": round(100 * (c1 - c0) / (time.time() - t0), 2)})
            obi.terminate(); obi.wait(30)
            time.sleep(3)
    finally:
        tool.terminate(); oll.terminate(); tool.wait(10); oll.wait(30)
    med = lambda m, k: statistics.median(b[k] for b in res[m])
    summary = {k: {"off": med("off", k), "on": med("on", k), "delta_pct": round(100 * (med("on", k) - med("off", k)) / med("off", k), 1)}
               for k in ("http_p50_ms", "http_p95_ms", "chat_p50_ms", "tool_cpu_ms_per_req", "ollama_cpu_s_per_chat")}
    print(json.dumps({"summary": summary, "obi": obi_stats, "blocks": res}, indent=1))

if __name__ == "__main__":
    main()
