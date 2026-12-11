"""Synthetic replay validation for the aidetect detector (offline: no network, no cloud, no browser).

Generates labelled packet-timing traces (events.csv + flows.jsonl, the sensor's own format) for AI answer
patterns and non-AI controls, runs `aidetect detect` on them, and scores answers found per scenario.
Patterns are modelled on what the sensor recorded for real traffic (local/remote Ollama, ChatGPT in Firefox):
  - local plain-HTTP streaming (token every 15-60 ms, ~140 B), non-streamed local answers
  - web app over TLS/HTTP/2: 8-16 KB request groups (cookies), pre-flight calls, 'thinking' pauses up to 4 s,
    telemetry uploads interleaved with the stream, large first event
  - QUIC variant of the web pattern (ACK-like small packets both ways)
Negative controls on the same connections or on non-AI connections:
  - page loads (large fast bursts), file upload + response, telemetry POSTs, idle keep-alives
  - video streaming (2-6 s segments of 0.5-2 MB), live chat/WebSocket trickle (one message every 2-8 s),
    background sync (periodic small polls), software download
Usage: python replay_test.py [--seed N] [--aidetect PATH] [--show]
"""
import argparse, json, os, random, subprocess, sys, tempfile
from pathlib import Path

US = 1_000_000

class Trace:
    def __init__(self):
        self.ev, self.flows, self.truth, self.fid = [], [], [], 0
    def flow(self, service, ai_kind, quic=False):
        self.fid += 1
        self.flows.append(dict(id=self.fid, proto="udp" if quic else "tcp", local="10.0.0.2:5%04d" % self.fid, remote="203.0.113.9:443",
                               host=None, service=service, ai_kind=ai_kind, quic=quic, process="synthetic", loopback=False))
        return self.fid
    def up(self, f, t, n):
        self.ev.append((int(t * US), f, "u", n))
    def down(self, f, t, n):
        self.ev.append((int(t * US), f, "d", n))
    def answer(self, scenario, f, start, ttfb, end):
        self.truth.append(dict(scenario=scenario, flow=f, start=start, ttfb=ttfb, end=end))

def request(tr, f, t, size, mtu=1400):
    while size > 0:
        tr.up(f, t, min(mtu, size)); size -= mtu; t += 0.0002
    return t

def bulk(tr, f, t, size, rate=3e6, mtu=1400):
    while size > 0:
        tr.down(f, t, min(mtu, size)); size -= mtu; t += mtu / rate
    return t

def stream(tr, f, t, dur, gap=(0.015, 0.06), size=(100, 400), pauses=0, pause_len=(1.0, 4.0), quic=False):
    end = t + dur
    pause_at = sorted(random.uniform(t + 0.5, end - 0.5) for _ in range(pauses))
    while t < end:
        tr.down(f, t, random.randint(*size))
        if quic and random.random() < 0.3:
            tr.up(f, t + 0.002, random.randint(30, 60))  # ACK-like
        t += random.uniform(*gap)
        if pause_at and t > pause_at[0]:
            t += random.uniform(*pause_len); pause_at.pop(0)
    return t

def scenarios(tr):
    T = 10.0
    # --- AI answers
    for k in range(12):  # local streamed
        f = tr.flow("Ollama (this machine)", "local"); t0 = T
        request(tr, f, t0, random.randint(150, 400)); first = t0 + random.uniform(0.1, 0.6)
        end = stream(tr, f, first, random.uniform(1.0, 12.0), gap=random.choice([(0.012, 0.025), (0.02, 0.06)]), size=(130, 160))
        tr.answer("local streamed", f, t0, first - t0, end); T = end + random.uniform(3, 8)
    for k in range(6):  # local non-streamed
        f = tr.flow("Ollama (this machine)", "local"); t0 = T
        request(tr, f, t0, random.randint(150, 400)); first = t0 + random.uniform(0.5, 6.0)
        end = bulk(tr, f, first, random.randint(300, 3000))
        tr.answer("local non-streamed", f, t0, first - t0, end); T = end + random.uniform(3, 8)
    for quic in (False, True):  # web app: one long-lived connection, several answers + page activity
        f = tr.flow("ChatGPT", "web", quic=quic); t = T
        t = request(tr, f, t, 9000); t = bulk(tr, f, t + 0.15, 180_000) + 2  # page load
        for k in range(8):
            t0 = t
            for _ in range(random.randint(1, 3)):  # pre-flight calls
                tt = request(tr, f, t, random.randint(8000, 10000)); bulk(tr, f, tt + 0.1, random.randint(300, 2000)); t = tt + random.uniform(0.15, 0.3)
            ta = t; t = request(tr, f, t, random.randint(12000, 16000))
            first = t + random.uniform(0.4, 1.5)
            bulk(tr, f, first, random.randint(6000, 60000))  # large first event (metadata)
            end = stream(tr, f, first + 0.2, random.uniform(3, 25), gap=(0.03, 0.25), size=(90, 900), pauses=random.randint(0, 3), quic=quic)
            for _ in range(random.randint(0, 2)):  # telemetry during the stream
                request(tr, f, random.uniform(first + 0.5, end - 0.2), random.randint(8000, 10000))
            tr.answer("web streamed (QUIC)" if quic else "web streamed (TLS)", f, t0, first - t0, end)
            t = end + random.uniform(8, 30)
            if random.random() < 0.5:  # telemetry POST between answers (negative)
                tt = request(tr, f, t, 9000); bulk(tr, f, tt + 0.1, 400); t += random.uniform(6, 12)
            if random.random() < 0.3:  # file upload (negative)
                tt = request(tr, f, t, 300_000); bulk(tr, f, tt + 0.3, 2500); t = tt + random.uniform(6, 12)
        T = t + 10
    # --- non-AI controls (on non-AI connections; scored only by the shape-only run)
    f = tr.flow("YouTube", None); t = T  # video segments
    for _ in range(60):
        request(tr, f, t, 1200); bulk(tr, f, t + 0.05, random.randint(500_000, 2_000_000), rate=6e6); t += random.uniform(2, 6)
    f = tr.flow("Slack", None); t = T  # chat / websocket trickle
    for _ in range(120):
        tr.down(f, t, random.randint(80, 600)); t += random.uniform(2, 8)
    f = tr.flow("Steam", None); t = T  # background sync polls
    for _ in range(60):
        request(tr, f, t, 600); bulk(tr, f, t + 0.08, random.randint(300, 3000)); t += random.uniform(4, 10)
    f = tr.flow("Windows Update", None); t = T  # software download
    bulk(tr, f, t, 80_000_000, rate=8e6)
    f = tr.flow("Twitch", None); t = T  # live video: steady 2 s HLS segments
    for _ in range(150):
        request(tr, f, t, 900); bulk(tr, f, t + 0.04, random.randint(300_000, 700_000), rate=5e6); t += 2.0
    f = tr.flow("Discord", None); t = T  # voice-like UDP: tiny packets every 20 ms for minutes (worst case for shape-only)
    end = t + 120
    while t < end:
        tr.down(f, t, random.randint(90, 160)); tr.up(f, t + 0.001, random.randint(90, 160)); t += 0.02

def run(aidetect, d, shape):
    args = [aidetect, "detect", str(d)] + (["--shape-only"] if shape else [])
    subprocess.run(args, check=True, capture_output=True, timeout=120)
    return [json.loads(l) for l in open(d / ("detections_shape_only.jsonl" if shape else "detections.jsonl"))]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=7); ap.add_argument("--aidetect", default=str(Path(__file__).parent / "target/release/aidetect.exe"))
    ap.add_argument("--tol", type=float, default=1.5); ap.add_argument("--show", action="store_true")
    a = ap.parse_args()
    random.seed(a.seed)
    tr = Trace(); scenarios(tr)
    with tempfile.TemporaryDirectory(prefix="aidetect-replay-") as d:
        d = Path(d)
        with open(d / "events.csv", "w") as f:
            for t, fid, dr, n in sorted(tr.ev):
                f.write(f"{t},{fid},{dr},{n},0\n")
        with open(d / "flows.jsonl", "w") as f:
            for fl in tr.flows:
                f.write(json.dumps(fl) + "\n")
        dets = run(a.aidetect, d, False)
        shape = run(a.aidetect, d, True)
    by_flow = {}
    for x in dets:
        by_flow.setdefault(x["flow"], []).append(x)
    rows, all_tp, all_fp, all_fn = {}, 0, 0, 0
    used = set()
    for g in tr.truth:
        cand = [x for x in by_flow.get(g["flow"], []) if id(x) not in used and abs(x["start_us"] / US - g["start"]) <= a.tol]
        r = rows.setdefault(g["scenario"], dict(gt=0, tp=0, ttfb=[], dur=[]))
        r["gt"] += 1
        if cand:
            x = min(cand, key=lambda x: abs(x["start_us"] / US - g["start"])); used.add(id(x)); r["tp"] += 1
            r["ttfb"].append(abs(x["ttfb_ms"] / 1e3 - g["ttfb"])); r["dur"].append(abs(x["duration_ms"] / 1e3 - (g["end"] - g["start"])))
    fp = [x for x in dets if id(x) not in used]
    med = lambda v: sorted(v)[len(v) // 2] if v else float("nan")
    print(f"synthetic replay (seed {a.seed}); detections are inferred from packet timing; tolerance ±{a.tol}s\n")
    print(f"{'scenario':<22} {'answers':>7} {'found':>6} {'recall':>7}  TTFB err s (median)  duration err s (median)")
    for k, r in rows.items():
        print(f"{k:<22} {r['gt']:>7} {r['tp']:>6} {r['tp'] / r['gt']:>7.2f}  {med(r['ttfb']):>19.2f}  {med(r['dur']):>23.2f}")
        all_tp += r["tp"]; all_fn += r["gt"] - r["tp"]
    all_fp = len(fp)
    print(f"{'ALL (AI connections)':<22} {all_tp + all_fn:>7} {all_tp:>6} {all_tp / (all_tp + all_fn):>7.2f}   false positives {all_fp}, precision {all_tp / max(1, all_tp + all_fp):.2f}")
    neg = {}
    flows = {fl["id"]: fl for fl in tr.flows}
    for x in shape:
        fl = flows[x["flow"]]
        if not fl["ai_kind"]:
            neg[fl["service"]] = neg.get(fl["service"], 0) + 1
    print("\nshape-only run on non-AI controls (false detections if the service catalogue were not used):")
    for fl in tr.flows:
        if not fl["ai_kind"]:
            print(f"  {fl['service']:<16} {neg.get(fl['service'], 0)}")
    print("with the catalogue (normal mode) non-AI connections are not analysed: 0 false detections by construction")
    if a.show:
        for x in fp:
            print("FP", flows[x["flow"]]["service"], round(x["start_us"] / US, 2), x["kind"], round(x["duration_ms"]), x["bursts"])
    sys.exit(0)

if __name__ == "__main__":
    main()
