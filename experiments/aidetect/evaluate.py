"""Evaluate aidetect detections against ground truth.

Ground truth (all local):
  - gt_workload.jsonl in the run directory (workload.py: local/remote Ollama answers and non-answers),
  - browser extension answer spans (ChatGPT) and agent model-call spans (Claude Code llm_request) from the
    agentobs database, restricted to the capture window.
A detection matches a ground-truth answer of the same service class when its start is within --tol seconds of
the answer's start. Each ground-truth answer matches at most one detection. Unmatched detections on AI
connections are false positives; detections on non-AI connections (shape-only run) are reported separately.
"""
import argparse, json, os, sqlite3, statistics, sys
from pathlib import Path

def load_jsonl(p):
    return [json.loads(l) for l in open(p, encoding="utf-8")] if Path(p).exists() else []

def svc_class(service, process=None):
    s = (service or "").lower()
    if "ollama" in s and (process or "").lower().startswith(("claude", "node")):
        return "agent -> local model"  # the agent's own model calls (local or LAN engine)
    return "ollama-local" if "ollama (this machine)" in s else "ollama-remote" if "ollama (other host)" in s else s

def ground_truth(run, t0, t1):
    gt = []
    rows = load_jsonl(run / "gt_workload.jsonl")
    done = {(r["target"], r["start_us"]) for r in rows if not r.get("pending")}
    for r in rows:
        if r["kind"] != "answer" or (r.get("pending") and (r["target"], r["start_us"]) in done):
            continue
        if r.get("pending"):  # started but never finished (client killed): start is known, end is not
            r = dict(r, first_us=None, end_us=None)
        cls = "ollama-local" if r["target"].startswith("127.") else "ollama-remote"
        gt.append(dict(src="workload", cls=cls, label=r["label"] + (" (unfinished)" if r.get("pending") else ""), start=r["start_us"], first=r["first_us"], end=r["end_us"]))
    db = Path(os.environ.get("LOCALAPPDATA", "")) / "trinetra-agentobs" / "agentobs.sqlite"
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    for ts, te, attrs in c.execute("select ts_ns, end_ns, attrs from record where service='trinetra-browser' and ts_ns between ? and ?", (t0 * 1000, t1 * 1000)):
        a = json.loads(attrs or "{}")
        if a.get("gen_ai.operation.name") == "chat" and a.get("trinetra.match") == "path pattern":  # answer endpoints only (not uploads)
            ttfb = a.get("ttfb_ms") or -1
            gt.append(dict(src="extension", cls=a.get("trinetra.app", "").lower(), label="web answer", start=ts // 1000,
                           first=ts // 1000 + int(ttfb * 1000) if ttfb >= 0 else None, end=te // 1000))
    for ts, te, name, attrs in c.execute("select ts_ns, end_ns, name, attrs from record where service='claude-code' and ts_ns between ? and ? and kind='span'", (t0 * 1000, t1 * 1000)):
        if "llm_request" in name:
            a = json.loads(attrs or "{}")
            ttft = a.get("ttft_ms")
            gt.append(dict(src="claude-code span", cls="agent -> local model", label="agent model call", start=ts // 1000,
                           first=ts // 1000 + int(float(ttft) * 1000) if ttft else None, end=te // 1000))
    return gt

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run"); ap.add_argument("--tol", type=float, default=1.5); ap.add_argument("--classes", default="")
    a = ap.parse_args()
    run = Path(a.run)
    flows = {f["id"]: f for f in load_jsonl(run / "flows.jsonl")}
    ev_t = [int(l.split(",", 1)[0]) for l in open(run / "events.csv")] or [0]
    t0, t1 = min(ev_t), max(ev_t)
    dets = load_jsonl(run / "detections.jsonl")
    gt = ground_truth(run, t0, t1)
    classes = sorted({g["cls"] for g in gt} | {svc_class(d["service"], d.get("process")) for d in dets})
    if a.classes:
        classes = a.classes.split(",")
    total = dict(tp=0, fp=0, fn=0)
    print(f"capture window {t1 - t0:,} us; tolerance ±{a.tol}s; all detections are inferred from packet timing\n")
    print(f"{'service class':<16} {'GT':>4} {'det':>4} {'TP':>4} {'FP':>4} {'FN':>4} {'precision':>9} {'recall':>7}   TTFB err (ms) median/max   duration err (ms) median/max")
    unmatched = []
    for cls in classes:
        g = sorted([x for x in gt if x["cls"] == cls], key=lambda x: x["start"])
        d = sorted([x for x in dets if svc_class(x["service"], x.get("process")) == cls], key=lambda x: x["start_us"])
        used, pairs = set(), []
        for x in d:
            best = min((abs(x["start_us"] - y["start"]), i) for i, y in enumerate(g) if i not in used) if len(used) < len(g) else None
            if best and best[0] <= a.tol * 1e6:
                used.add(best[1]); pairs.append((x, g[best[1]]))
            else:
                unmatched.append(("FP", cls, x))
        for i, y in enumerate(g):
            if i not in used:
                unmatched.append(("FN", cls, y))
        tp, fp, fn = len(pairs), len(d) - len(pairs), len(g) - len(pairs)
        total["tp"] += tp; total["fp"] += fp; total["fn"] += fn
        te = [abs(x["ttfb_ms"] - (y["first"] - y["start"]) / 1e3) for x, y in pairs if y["first"]]
        de = [abs(x["duration_ms"] - (y["end"] - y["start"]) / 1e3) for x, y in pairs if y["end"]]
        f = lambda v: f"{statistics.median(v):7.0f} / {max(v):7.0f}" if v else "      — /       —"
        print(f"{cls:<16} {len(g):>4} {len(d):>4} {tp:>4} {fp:>4} {fn:>4} {tp / len(d) if d else float('nan'):>9.2f} {tp / len(g) if g else float('nan'):>7.2f}   {f(te)}        {f(de)}")
    tp, fp, fn = total["tp"], total["fp"], total["fn"]
    print(f"{'ALL':<16} {tp + fn:>4} {tp + fp:>4} {tp:>4} {fp:>4} {fn:>4} {tp / (tp + fp) if tp + fp else float('nan'):>9.2f} {tp / (tp + fn) if tp + fn else float('nan'):>7.2f}")
    if unmatched:
        print("\nunmatched:")
        for k, cls, x in unmatched:
            st = x.get("start_us") or x.get("start")
            print(f"  {k} {cls:<14} at +{(st - t0) / 1e6:7.1f}s", {kk: x[kk] for kk in ("kind", "label", "src", "process", "ttfb_ms", "duration_ms", "bursts", "request_bytes") if kk in x})
    so = load_jsonl(run / "detections_shape_only.jsonl")
    if so:
        neg = [x for x in so if not x.get("ai_kind")]
        hours = (t1 - t0) / 3.6e9
        by = {}
        for x in neg:
            k = f"{x.get('process')} -> {x.get('host') or 'unknown host'}"
            by[k] = by.get(k, 0) + 1
        print(f"\nshape-only detector on NON-AI connections (negative control): {len(neg)} false detections in {hours * 60:.1f} min ({len(neg) / hours:.0f}/h)")
        for k, n in sorted(by.items(), key=lambda kv: -kv[1])[:10]:
            print(f"  {n:>4}  {k}")
    st = json.load(open(run / "stats.json"))
    print(f"\noverhead: {st['cpu_pct_one_core']:.2f}% of one core, peak {st['peak_rss_mb']:.0f} MB, {st['packets']:,} packets, "
          f"capture drops {st['capture']}, queue drops {st['queue_drops']}; flows {st['flows']} (AI {st['ai_flows']}, no host name {st['flows_without_host']})")

if __name__ == "__main__":
    main()
