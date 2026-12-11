"""Latency added by the agentobs Ollama proxy: alternating direct vs proxied tiny requests."""
import json, statistics, sys, time, urllib.request
def call(port):
    body = json.dumps({"model": "qwen-local:latest", "messages": [{"role": "user", "content": "Reply with: ok"}],
                       "stream": False, "think": False, "keep_alive": "2m", "options": {"num_predict": 4, "temperature": 0}}).encode()
    t = time.perf_counter()
    with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/api/chat", body, {"Content-Type": "application/json"}), timeout=120) as r:
        r.read()
    return (time.perf_counter() - t) * 1000
call(11434)  # load the model once
d, p = [], []
for _ in range(int(sys.argv[1]) if len(sys.argv) > 1 else 8):
    d.append(call(11434)); p.append(call(11435))
print(f"direct  median {statistics.median(d):.1f} ms  (n={len(d)})")
print(f"proxied median {statistics.median(p):.1f} ms  -> added {statistics.median(p) - statistics.median(d):+.1f} ms per call")
