"""Ground-truth workload for the AI activity detector: local and remote Ollama requests with exact client-side timing.

Answers: streamed /api/chat and non-streamed /api/generate. Negatives on the same endpoint: model list, status,
version and model-info calls (AI service traffic that is not an answer). Prompts are synthetic.
Writes one JSON line per request to --out: {target, kind, label, start_us, first_us, end_us, bytes}.
"""
import argparse, ctypes, http.client, json, random, sys, time

def free_gb():
    """Free physical memory in GB (Windows: GlobalMemoryStatusEx; elsewhere /proc/meminfo); None if unknown."""
    try:
        if sys.platform == "win32":
            class M(ctypes.Structure):
                _fields_ = [("len", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in ("tp", "ap", "tf", "af", "tv", "av", "ae")]
            m = M(); m.len = ctypes.sizeof(M)
            return m.ap / 2**30 if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m)) else None
        return int(next(l for l in open("/proc/meminfo") if l.startswith("MemAvailable")).split()[1]) / 2**20
    except (OSError, StopIteration, AttributeError):
        return None

PROMPTS = ["Count from 1 to {n} separated by spaces.", "List {n} fruits, one per line.", "Write {n} short words that rhyme with cat.",
           "Give {n} prime numbers.", "Name {n} colours."]

def req(host, port, method, path, body, out, label, kind, timeout=180):
    c = http.client.HTTPConnection(host, port, timeout=timeout)
    t0 = time.time()
    out.write(json.dumps(dict(target=f"{host}:{port}", kind=kind, label=label, start_us=int(t0 * 1e6), pending=True)) + "\n"); out.flush()
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers={"Content-Type": "application/json"} if body is not None else {})
    r = c.getresponse()
    first, n = None, 0
    while True:
        chunk = r.read1(65536) if hasattr(r, "read1") else r.read(65536)
        if not chunk:
            break
        if first is None:
            first = time.time()
        n += len(chunk)
    end = time.time()
    c.close()
    rec = dict(target=f"{host}:{port}", kind=kind, label=label, start_us=int(t0 * 1e6), first_us=int((first or end) * 1e6), end_us=int(end * 1e6), bytes=n, status=r.status)
    out.write(json.dumps(rec) + "\n"); out.flush()
    return rec

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1"); ap.add_argument("--port", type=int, default=11434)
    ap.add_argument("--model", required=True); ap.add_argument("--answers", type=int, default=8); ap.add_argument("--negatives", type=int, default=8)
    ap.add_argument("--out", required=True); ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--min-free-gb", type=float, default=3.0, help="refuse to start below this much free physical memory")
    a = ap.parse_args()
    free = free_gb()
    if free is not None and free < a.min_free_gb:
        sys.exit(f"workload: only {free:.1f} GB free physical memory (< {a.min_free_gb} GB); not starting")
    random.seed(a.seed)
    jobs = [("answer", "streamed")] * (a.answers - a.answers // 3) + [("answer", "non-streamed")] * (a.answers // 3) + [("non-answer", "api")] * a.negatives
    random.shuffle(jobs)
    with open(a.out, "a", encoding="utf-8") as out:
        for kind, label in jobs:
            p = random.choice(PROMPTS).format(n=random.randint(5, 40))
            if label == "streamed":
                r = req(a.host, a.port, "POST", "/api/chat", {"model": a.model, "messages": [{"role": "user", "content": p}], "stream": True, "think": False, "keep_alive": "60s", "options": {"num_predict": 200}}, out, label, kind)
            elif label == "non-streamed":
                r = req(a.host, a.port, "POST", "/api/generate", {"model": a.model, "prompt": p, "stream": False, "think": False, "keep_alive": "60s", "options": {"num_predict": 200}}, out, label, kind)
            else:
                path, body = random.choice([("/api/tags", None), ("/api/ps", None), ("/api/version", None), ("/api/show", {"model": a.model})])
                r = req(a.host, a.port, "POST" if body else "GET", path, body, out, path, kind)
            print(kind, label, f"{(r['end_us'] - r['start_us']) / 1e6:.2f}s", r["bytes"], "B", flush=True)
            time.sleep(random.uniform(2.5, 5.0))  # each request uses its own connection
        # unload the model
        req(a.host, a.port, "POST", "/api/generate", {"model": a.model, "keep_alive": 0}, out, "unload", "non-answer")

if __name__ == "__main__":
    main()
