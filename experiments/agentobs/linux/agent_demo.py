"""Synthetic agent for the OBI experiment. It emits its own OpenTelemetry spans (like an instrumented agent)
and propagates W3C traceparent on every HTTP call, so eBPF-observed server/client spans can join its trace.

Env: TRACEPARENT (from agentobs), TRINETRA_TASK_ID, OLLAMA (base URL), TOOLS (base URL), OTLP (base URL), CANARY.
Every request carries the canary in a query secret, an Authorization header, the body and the prompt.
"""
import http.client, json, os, secrets, time, urllib.parse

tp = os.environ.get("TRACEPARENT", "").split("-")
TRACE, ROOT = (tp[1], tp[2]) if len(tp) == 4 else (secrets.token_hex(16), None)
CAN = os.environ.get("CANARY", "CANARY-unset")
OLL, TOOLS, OTLP = (urllib.parse.urlsplit(os.environ[k]) for k in ("OLLAMA", "TOOLS", "OTLP"))
MODEL = os.environ.get("MODEL", "qwen2.5-coder:1.5b")
spans = []

def call(base, method, path, body=None, name=None, attrs=None):
    sid = secrets.token_hex(8)
    hdr = {"traceparent": f"00-{TRACE}-{sid}-01", "Authorization": f"Bearer {CAN}", "Content-Type": "application/json"}
    t0 = time.time_ns()
    c = http.client.HTTPConnection(base.hostname, base.port, timeout=300)
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=hdr)
    r = c.getresponse(); data = r.read(); c.close()
    a = {"http.request.method": method, "http.route": path.split("?")[0], "http.response.status_code": r.status, **(attrs or {})}
    spans.append(dict(traceId=TRACE, spanId=sid, parentSpanId=ROOT or "", name=name or f"{method} {path.split('?')[0]}",
                      kind=3, startTimeUnixNano=str(t0), endTimeUnixNano=str(time.time_ns()),
                      attributes=[{"key": k, "value": {"intValue": str(v)} if isinstance(v, int) else {"stringValue": str(v)}} for k, v in a.items()],
                      status={"code": 2 if r.status >= 400 else 1}))
    return r.status, data

def chat(q):
    st, data = call(OLL, "POST", "/api/chat", {"model": MODEL, "stream": False, "options": {"num_predict": 24, "temperature": 0, "seed": 1},
                                               "messages": [{"role": "user", "content": f"{q} (ticket {CAN})"}]})
    d = json.loads(data)
    spans[-1]["name"] = f"chat {MODEL}"
    spans[-1]["attributes"] += [{"key": k, "value": v} for k, v in (
        ("gen_ai.operation.name", {"stringValue": "chat"}), ("gen_ai.provider.name", {"stringValue": "ollama"}),
        ("gen_ai.request.model", {"stringValue": MODEL}), ("gen_ai.usage.input_tokens", {"intValue": str(d.get("prompt_eval_count", 0))}),
        ("gen_ai.usage.output_tokens", {"intValue": str(d.get("eval_count", 0))}))]
    return d

answers = {}
call(TOOLS, "GET", f"/tool/lookup?ticket=42&token={CAN}", name="tool lookup")
answers["prime"] = chat("Name one prime number. Reply with the number only.").get("message", {}).get("content", "")
call(TOOLS, "POST", "/tool/run", {"cmd": f"echo {CAN}"}, name="tool run")
for attempt in (1, 2):  # flaky tool: first attempt 503, retry succeeds
    st, _ = call(TOOLS, "GET", "/tool/flaky", name="tool flaky", attrs={"attempt": attempt})
    if st == 200:
        break
answers["even"] = chat("Name one even number. Reply with the number only.").get("message", {}).get("content", "")
out = os.path.expanduser("~/trinetra-obi-exp/out"); os.makedirs(out, exist_ok=True)
open(os.path.join(out, "answers.json"), "w").write(json.dumps(answers))  # task output stays on this host, never in telemetry

payload = {"resourceSpans": [{"resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "agent-demo"}},
           {"key": "trinetra.task.id", "value": {"stringValue": os.environ.get("TRINETRA_TASK_ID", "")}}]},
           "scopeSpans": [{"spans": spans}]}]}
c = http.client.HTTPConnection(OTLP.hostname, OTLP.port, timeout=10)
c.request("POST", "/v1/traces", json.dumps(payload), {"Content-Type": "application/json"}); c.getresponse().read()
print(f"agent-demo: {len(spans)} spans, trace {TRACE}")
