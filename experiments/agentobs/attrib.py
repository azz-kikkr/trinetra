"""Cost attribution for one task: per answer, per agent/subagent, retries, and tool calls.

Reported cost (the agent's own cost_usd) is used as is. Where an agent reports tokens but no cost
(Codex), cost is ESTIMATED from prices.json and labelled so. Local models (Ollama) cost $0 in API terms.
Structure comes from span parent ids (observed). Placing parentless events inside a span by time, and
charging a model call to the tool results it consumed, are inferences and are labelled as such.
"""
import json
from pathlib import Path

PRICES = json.loads((Path(__file__).with_name("prices.json")).read_text(encoding="utf-8"))["models"]
SUBAGENT_TOOLS = {"Agent", "Task"}

def estimate(model, inp, cached, out):
    """USD for one call from the price table, or None if the model isn't in it. inp includes cached tokens."""
    p = PRICES.get(model or "")
    if not p:
        return None
    tier = p["long"] if inp > p["long_context_over_input_tokens"] else p["short"]
    return ((inp - cached) * tier["input"] + cached * tier["cached_input"] + out * tier["output"]) / 1e6

def local_model(a):
    """Claude Code pointed at a non-Anthropic endpoint (e.g. Ollama) with a non-Claude model."""
    return str(a.get("anthropic.custom_base_url")).lower() == "true" and not str(a.get("model", "")).startswith("claude")

def provider(a, svc):
    p = a.get("gen_ai.provider.name") or a.get("gen_ai.system")
    if p:
        return p
    if svc.startswith("codex"):
        return "openai"
    if svc == "claude-code" or a.get("anthropic.provider"):
        return "anthropic" if str(a.get("anthropic.custom_base_url")).lower() != "true" else "local (via Anthropic API)"
    return "unknown"

def billing(a, c):
    """How a call is paid for, from the agent's own attributes. Returns (class, detail).
    charged: pay-per-use API key, the cost is (or estimates) a real charge
    subscription: a plan covers it; the dollar figure is only an API-equivalent value
    local: runs on this machine; no API charge, energy is accounted separately
    unknown: cannot tell (e.g. a third-party gateway)"""
    if c["how"].startswith("local"):
        return ("local", "local model")
    if a.get("trinetra.source") == "browser-extension":
        return ("web", f"{a.get('trinetra.app')} web app")
    if a.get("anthropic.plan"):
        return ("subscription", f"Claude plan {a['anthropic.plan']}")
    am = str(a.get("auth_mode") or "").lower()
    if am:
        return ("subscription", "ChatGPT sign-in") if "chatgpt" in am else ("charged", f"auth {a['auth_mode']}") if "key" in am else ("unknown", f"auth {a['auth_mode']}")
    if str(a.get("anthropic.custom_base_url")).lower() == "true":
        return ("unknown", "custom gateway")
    if a.get("anthropic.provider") in ("firstParty", "bedrock", "vertex", "foundry"):
        return ("charged", f"API key ({a['anthropic.provider']})")
    return ("unknown", "billing mode not reported")

def num(v):
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0

def model_calls(recs):
    """[{ts, te, model, in, out, cached, cost, how, attempt, ok, span, parent, svc, qs, prompt}] — one per model call."""
    A = lambda r: r["a"]
    spans_llm = [r for r in recs if r["kind"] == "span" and r["name"] == "claude_code.llm_request"]
    calls = []
    for r in recs:
        a, n = A(r), r["name"] or ""
        c = None
        if n == "claude_code.llm_request" or (n in ("api_request", "claude_code.api_request") and r["service"] != "codex_exec" and not spans_llm):
            dur = float(a.get("duration_ms") or 0) * 1e6
            ts, te = (r["ts"], r["te"]) if r["te"] else (r["ts"] - dur, r["ts"])
            usd = a.get("cost_usd")
            how = "reported" if usd is not None else "unknown"
            if local_model(a):  # the agent prices a local model as if it were a cloud model: not a real cost
                how, usd = f"local ($0 API; agent-reported ${float(usd or 0):.5f} ignored)", 0.0
            c = dict(ts=ts, te=te, model=a.get("model"), inp=num(a.get("input_tokens")), out=num(a.get("output_tokens")),
                     cached=num(a.get("cache_read_tokens")), cost=float(usd) if usd is not None else None,
                     how=how, attempt=num(a.get("attempt")) or 1,
                     ok=str(a.get("success", "true")).lower() != "false", qs=a.get("query_source") or a.get("query_source_safe"))
        elif n == "codex.sse_event" and a.get("event.kind") == "response.completed":
            inp, cached, out = num(a.get("input_token_count")), num(a.get("cached_token_count")), num(a.get("output_token_count"))
            est = estimate(a.get("model"), inp, cached, out)
            c = dict(ts=r["ts"], te=r["ts"], model=a.get("model"), inp=inp, out=out, cached=cached, cost=est,
                     how="ESTIMATED" if est is not None else "unknown (model not in prices.json)", attempt=1, ok=True, qs=None)
        elif r["service"] == "trinetra-browser" and a.get("gen_ai.operation.name") == "chat":
            # web app answer seen by the browser extension: timing and status only; tokens and model are not visible
            c = dict(ts=r["ts"], te=r["te"] or r["ts"], model=a.get("gen_ai.request.model") or f"{a.get('trinetra.app')} (model not visible)",
                     inp=0, out=0, cached=0, cost=None, how="unknown (web app: no token counts without reading content)",
                     attempt=num(a.get("attempt")) or 1, ok='"code": 2' not in (r["status"] or ""), qs=None)
        elif r["kind"] == "span" and a.get("gen_ai.operation.name") in ("chat", "text_completion", "generate_content", "embeddings") \
                and r["service"] not in ("claude-code", "ollama-proxy") and (a.get("gen_ai.usage.input_tokens") is not None or a.get("gen_ai.usage.output_tokens") is not None):
            prov = a.get("gen_ai.provider.name") or a.get("gen_ai.system")
            local = prov in ("ollama", "llama.cpp", "lmstudio", "vllm") or str(a.get("server.address", "")).startswith(("127.", "localhost"))
            c = dict(ts=r["ts"], te=r["te"] or r["ts"], model=a.get("gen_ai.response.model") or a.get("gen_ai.request.model"),
                     inp=num(a.get("gen_ai.usage.input_tokens")), out=num(a.get("gen_ai.usage.output_tokens")),
                     cached=num(a.get("gen_ai.usage.cache_read.input_tokens")), cost=0.0 if local else None,
                     how="local ($0 API)" if local else "unknown (no cost attribute)", attempt=num(a.get("attempt")) or 1,
                     ok='"code": 2' not in (r["status"] or ""), qs=None)
        elif n.startswith("chat ") and r["service"] == "ollama-proxy":
            c = dict(ts=r["ts"], te=r["te"] or r["ts"], model=a.get("gen_ai.response.model"), inp=num(a.get("gen_ai.usage.input_tokens")),
                     out=num(a.get("gen_ai.usage.output_tokens")), cached=0, cost=0.0, how="local ($0 API)", attempt=1,
                     ok='"code": 2' not in (r["status"] or ""), qs=None)
        if c:
            c.update(span=r["span"], parent=r["parent"], svc=r["service"], prompt=a.get("prompt.id") or a.get("gen_ai.conversation.id"),
                     billing=billing(a, c), provider=provider(a, r["service"]), session=a.get("session.id") or a.get("gen_ai.conversation.id") or a.get("conversation.id"))
            calls.append(c)
    # Nesting alone does not make two model spans the same invocation (an agent call can legitimately contain
    # a fallback, a sub-model or a subagent call). Merge a nested call only with evidence it is the same request.
    by_span = {c["span"]: c for c in calls if c["span"]}
    kept, merged, distinct = [], 0, 0
    for c in calls:
        p = by_span.get(c["parent"])
        if p is not None and same_invocation(p, c):
            merged += 1; continue
        distinct += p is not None
        kept.append(c)
    model_calls.duplicates, model_calls.nested_distinct = merged, distinct
    return kept

def same_invocation(p, c):
    """Parent and child model spans describe one request when all hold: different collectors (service), compatible
    model names, child inside the parent's time window, and token counts equal or missing on one side."""
    if p["svc"] == c["svc"]:
        return False
    m1, m2 = (str(x or "").split(":")[0].lower() for x in (p["model"], c["model"]))
    if m1 and m2 and m1 != m2:
        return False
    if not (p["ts"] - 5e7 <= c["ts"] and c["te"] <= p["te"] + 5e7):
        return False
    t1, t2 = (p["inp"], p["out"]), (c["inp"], c["out"])
    return t1 == t2 or t1 == (0, 0) or t2 == (0, 0)

def attribute(recs):
    spans = {r["span"]: r for r in recs if r["kind"] == "span" and r["span"]}
    svc_spans = {}
    for r in spans.values():
        if r["te"]:
            svc_spans.setdefault(r["service"], []).append(r)
    calls = model_calls(recs)
    inferred_parent = 0
    for c in calls:  # parentless (Codex events): innermost span of the same service containing the call end (inferred)
        if not c["parent"] and not c["span"]:
            cont = [s for s in svc_spans.get(c["svc"], []) if s["ts"] <= c["te"] <= s["te"] and s["name"] in ("codex.sampling", "run_sampling_request", "run_turn", "session_task.turn")]
            if cont:
                c["parent"] = min(cont, key=lambda s: s["te"] - s["ts"])["span"]; inferred_parent += 1

    def ancestors(sid):
        out, seen = [], set()
        while sid and sid in spans and sid not in seen and len(out) < 32:
            seen.add(sid); out.append(spans[sid]); sid = spans[sid]["parent"]
        return out

    turns = sorted((s for s in spans.values() if s["name"] in ("claude_code.interaction", "session_task.turn")), key=lambda s: s["ts"])
    turn_no = {s["span"]: i + 1 for i, s in enumerate(turns)}
    for c in calls:
        anc = ancestors(c["parent"])
        sub = [s for s in anc if s["name"] == "claude_code.tool" and s["a"].get("tool_name") in SUBAGENT_TOOLS]
        if sub:
            c["agent"] = "subagent " + str(sub[0]["a"].get("tool_use_id") or sub[0]["span"])[-6:]
        elif c["qs"] and str(c["qs"]).startswith("agent"):
            c["agent"] = f"subagent ({c['qs']})"
        else:
            c["agent"] = "main"
        t = next((s for s in anc if s["span"] in turn_no), None)
        c["answer"] = f"answer {turn_no[t['span']]}" if t else (f"prompt {str(c['prompt'])[:8]}" if c["prompt"] else "task")

    # tool calls whose results a model call consumed: tools that finished between the same agent's previous call and this one
    tools = []
    for r in recs:
        if r["kind"] == "event" and r["name"] and r["name"].endswith("tool_result") and r["ts"]:
            a = r["a"]; d = float(a.get("duration_ms") or 0) * 1e6
            tools.append(dict(ts=r["ts"] - d, te=r["ts"], name=a.get("tool_name") or a.get("tool.name") or "?",
                              ok=str(a.get("success", a.get("tool.success", "true"))).lower() == "true"))
    by_agent = {}
    for c in sorted(calls, key=lambda c: c["ts"]):
        prev = by_agent.get(c["agent"])
        c["after_tools"] = [t["name"] for t in tools if (prev is None or t["te"] >= prev["te"]) and t["te"] <= c["ts"] + 5e8
                            and (prev is not None or t["te"] >= c["ts"] - 3e10)]
        by_agent[c["agent"]] = c
    return calls, tools, inferred_parent, turns

def cost_classes(calls, energy=None, out=print):
    """Separate real charges, API-equivalent values, subscriptions and local energy. Unknown stays unknown."""
    tot = {}
    for c in calls:
        cls, det = c["billing"]
        e = tot.setdefault(cls, {"n": 0, "usd": 0.0, "unknown": 0, "detail": set(), "est": False})
        e["n"] += 1; e["detail"].add(det)
        if c["cost"] is None:
            e["unknown"] += 1
        else:
            e["usd"] += c["cost"]; e["est"] |= c["how"] == "ESTIMATED"
    label = {"charged": "actually charged (pay-per-use)", "subscription": "API-equivalent value (covered by subscription; not a charge)",
             "local": "local inference (no API charge)", "web": "web app answers (free or paid plan not visible; no per-answer price)",
             "unknown": "billing unknown"}
    out("   cost by kind:")
    for cls in ("charged", "subscription", "web", "local", "unknown"):
        if cls in tot:
            e = tot[cls]
            amt = "n/a" if cls in ("local", "web") else (f"${e['usd']:.5f}" + (" ESTIMATED" if e["est"] else "") + (f" + {e['unknown']} calls unknown" if e["unknown"] else "")) if e["n"] > e["unknown"] else "unknown"
            out(f"     {label[cls]:<62} {e['n']:>3} calls  {amt}   [{'; '.join(sorted(e['detail']))}]")
    if "subscription" in tot:
        out("     subscription fee itself: not apportioned (no plan price configured): unknown per task")
    if not any(c["billing"][0] == "charged" for c in calls):
        out("     actually charged: $0 observed for model calls in this task")
    if energy is not None:
        j, how = energy
        price = (json.loads((Path(__file__).with_name("prices.json")).read_text(encoding="utf-8")).get("electricity") or {}).get("usd_per_kwh")
        kwh = j / 3.6e6 if j is not None else None
        out(f"     local energy: {'unknown' if j is None else f'{j:,.0f} J = {kwh * 1000:.3f} Wh'} ({how}); "
            + ("cost unknown (no electricity tariff in prices.json)" if price is None or kwh is None else f"${kwh * price:.6f} at ${price}/kWh"))

def summarize(recs, out=print, energy=None):
    calls, tools, inferred_parent, turns = attribute(recs)
    if not calls:
        out("   no model calls"); return
    known = [c for c in calls if c["cost"] is not None]
    hows = sorted({c["how"].split(";")[0] + (")" if ";" in c["how"] else "") for c in calls})
    ign = sum(float(c["how"].split("$")[-1].split()[0]) for c in calls if "ignored" in c["how"])
    if ign:
        out(f"   note: the agent reported ${ign:.5f} for calls to a local model; that is its own price table applied to a non-Claude model, not a cost (ignored)")
    total = sum(c["cost"] for c in known)
    cost_classes(calls, energy, out)
    out(f"   {len(calls)} model calls, dollar figures total " + (f"${total:.5f}" if known else "unknown") + f" ({', '.join(hows)})" + (f"; {len(calls) - len(known)} calls with unknown cost not included" if len(known) < len(calls) else ""))
    def group(key, label):
        g = {}
        for c in calls:
            k = key(c); e = g.setdefault(k, [0, 0.0, 0, 0, 0, 0])
            e[0] += 1; e[1] += c["cost"] or 0; e[2] += c["inp"]; e[3] += c["out"]; e[4] += c["cached"]; e[5] += c["cost"] is None
        out(f"   by {label}:")
        for k, (n, usd, i, o, ca, unk) in sorted(g.items(), key=lambda x: -x[1][1])[:10]:
            money = "unknown" if unk == n else f"${usd:.5f}" + (f" + {unk} unknown" if unk else "")
            toks = "tokens unknown" if unk == n and not (i or o) else f"in={i:,} (cached {ca:,}) out={o:,}"
            out(f"     {str(k):<34} {n:>3} calls  {money}  {toks}")
    group(lambda c: c["answer"], "answer (turn / interaction)")
    group(lambda c: c["agent"], "agent")
    group(lambda c: c["model"], "model")
    group(lambda c: c["provider"], "provider")
    if len({c["session"] for c in calls}) > 1:
        group(lambda c: c["session"] or "(no session id)", "session / conversation (ids hashed)")
    retry = [c for c in calls if c["attempt"] > 1]
    failed = [c for c in calls if not c["ok"]]
    errs = [r for r in recs if r["name"] in ("api_error", "claude_code.api_error")]
    inj = [r for r in recs if r["name"] == "fault.injected"]
    out(f"   retries: {len(retry)} calls were retries (attempt > 1), ${sum(c['cost'] or 0 for c in retry):.5f}; {len(failed)} calls failed (error status), ${sum(c['cost'] or 0 for c in failed):.5f}; "
        f"{len(errs)} failed attempts reported by the agent (api_error, no tokens billed)" + (f"; {len(inj)} failures injected (ground truth)" if inj else ""))
    tg = {}
    for c in calls:
        names = c["after_tools"] or ["(no tool result: first call or pure reasoning)"]
        for nm in names:
            e = tg.setdefault(nm, [0, 0.0, 0]); e[0] += 1; e[1] += (c["cost"] or 0) / len(names); e[2] += c["cost"] is None
    out("   by tool result consumed (inferred: a call is charged to the tool results that finished since that agent's previous call; split evenly):")
    for k, (n, usd, unk) in sorted(tg.items(), key=lambda x: -x[1][1])[:10]:
        out(f"     {k:<50} {n:>3} calls  " + ("unknown" if unk == n else f"${usd:.5f}"))
    if getattr(model_calls, "duplicates", 0):
        out(f"   ({model_calls.duplicates} duplicate observations merged: nested span from another collector, same model, same window, same or missing tokens)")
    if getattr(model_calls, "nested_distinct", 0):
        out(f"   ({model_calls.nested_distinct} nested model calls counted separately: different model, tokens, window or same collector)")
    if inferred_parent:
        out(f"   ({inferred_parent} parentless model events placed in their enclosing span by time: inferred)")
    for s in turns:  # Codex reports per-turn totals: cross-check the sum of per-call tokens
        a = s["a"]
        if "codex.turn.token_usage.input_tokens" in a:
            ti, tc, to = num(a["codex.turn.token_usage.input_tokens"]), num(a["codex.turn.token_usage.cached_input_tokens"]), num(a["codex.turn.token_usage.output_tokens"])
            mine = [c for c in calls if s["ts"] <= c["te"] <= s["te"] and c["svc"] == s["service"]]
            out(f"   cross-check turn: Codex turn totals in={ti:,} cached={tc:,} out={to:,} -> est ${estimate(a.get('model'), ti, tc, to) or 0:.5f}; "
                f"sum of its calls in={sum(c['inp'] for c in mine):,} out={sum(c['out'] for c in mine):,}")
