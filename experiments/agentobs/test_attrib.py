"""Deduplication cases: nested model spans are merged only when they are the same invocation."""
import attrib
def span(sid, parent, svc, model, i, o, ts, te):
    a = {"gen_ai.operation.name": "chat", "gen_ai.provider.name": "ollama", "gen_ai.request.model": model,
         "gen_ai.usage.input_tokens": i, "gen_ai.usage.output_tokens": o}
    return dict(kind="span", name=f"chat {model}", service=svc, ts=ts, te=te, span=sid, parent=parent, status=None, a=a)
S = 10**9
cases = {
    "agent span + proxy view of the same request (merge)": ([span("a", None, "agent", "qwen", 59, 2, 0, 2*S), span("b", "a", "proxy", "qwen:latest", 59, 2, S//10, 2*S - S//10)], 1),
    "proxy view without tokens (merge)":                   ([span("a", None, "agent", "qwen", 59, 2, 0, 2*S), span("b", "a", "ebpf", None, 0, 0, S//10, S)], 1),
    "fallback to another model inside the call (keep both)": ([span("a", None, "agent", "big", 100, 0, 0, 3*S), span("b", "a", "gateway", "small", 100, 20, S, 2*S)], 2),
    "sub-call by the same agent, same model (keep both)":   ([span("a", None, "agent", "qwen", 59, 2, 0, 3*S), span("b", "a", "agent", "qwen", 59, 2, S, 2*S)], 2),
    "different token counts (keep both)":                   ([span("a", None, "agent", "qwen", 59, 2, 0, 3*S), span("b", "a", "proxy", "qwen", 300, 40, S, 2*S)], 2),
    "child outside parent window (keep both)":              ([span("a", None, "agent", "qwen", 59, 2, 0, S), span("b", "a", "proxy", "qwen", 59, 2, 2*S, 3*S)], 2),
}
fail = 0
for name, (recs, want) in cases.items():
    got = len(attrib.model_calls(recs))
    fail += got != want
    print(f"{'ok  ' if got == want else 'FAIL'} {name}: {got} counted (expected {want})")
raise SystemExit(fail)
