//! Model calls, cost attribution and tool/MCP usage from stored telemetry (port of agentobs/attrib.py).
//!
//! A cost the agent reports is used as is. Where an agent reports tokens but no cost (Codex), cost is
//! ESTIMATED from `resources/ai_prices.json` and labelled so. Local models cost no API money; the
//! agent's own price for a local model is ignored and said so. Structure comes from span parent ids
//! (observed); placing parentless events in a span by time and charging a call to the tool results it
//! consumed are inferences and labelled as such. Unknown stays unknown (None), never 0.

#![allow(clippy::cast_precision_loss, clippy::cast_possible_truncation, clippy::cast_sign_loss)]

use super::Record;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

#[derive(Deserialize)]
struct Tier {
    input: f64,
    cached_input: f64,
    output: f64,
}
#[derive(Deserialize)]
struct Price {
    long_context_over_input_tokens: u64,
    short: Tier,
    long: Tier,
}
#[derive(Deserialize)]
struct Prices {
    models: HashMap<String, Price>,
    electricity: Option<Electricity>,
}
#[derive(Deserialize)]
struct Electricity {
    usd_per_kwh: Option<f64>,
}

fn prices() -> &'static Prices {
    static P: OnceLock<Prices> = OnceLock::new();
    P.get_or_init(|| {
        serde_json::from_str(include_str!("../../../../resources/ai_prices.json")).unwrap_or(Prices { models: HashMap::new(), electricity: None })
    })
}

/// Electricity tariff (USD/kWh) if the user configured one.
#[must_use]
pub fn tariff() -> Option<f64> {
    prices().electricity.as_ref().and_then(|e| e.usd_per_kwh)
}

/// USD for one call from the price table, or None if the model isn't in it. `inp` includes cached.
#[must_use]
pub fn estimate(model: Option<&str>, inp: u64, cached: u64, out: u64) -> Option<f64> {
    let p = prices().models.get(model?)?;
    let t = if inp > p.long_context_over_input_tokens { &p.long } else { &p.short };
    Some(((inp.saturating_sub(cached)) as f64 * t.input + cached as f64 * t.cached_input + out as f64 * t.output) / 1e6)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Billing {
    /// Pay-per-use API key: the cost is (or estimates) a real charge
    Charged,
    /// A plan covers it: the dollar figure is only an API-equivalent value
    Subscription,
    /// A web app answer: plan and price not visible
    Web,
    /// Runs on this machine (or LAN): no API charge; energy is accounted separately
    Local,
    Unknown,
}

#[derive(Clone, Debug, Serialize)]
pub struct ModelCall {
    pub ts: i64,
    pub te: i64,
    pub model: Option<String>,
    pub inp: u64,
    pub out: u64,
    pub cached: u64,
    /// None = unknown
    pub cost: Option<f64>,
    /// How the cost was obtained: reported, ESTIMATED, local, unknown (...)
    pub how: String,
    pub attempt: u64,
    pub ok: bool,
    pub query_source: Option<String>,
    pub span: Option<String>,
    pub parent: Option<String>,
    pub service: String,
    pub prompt: Option<String>,
    pub billing: Billing,
    pub billing_detail: String,
    pub provider: String,
    pub session: Option<String>,
    pub task: Option<String>,
    pub agent: String,
    pub answer: String,
    /// Tool results this call consumed (inferred)
    pub after_tools: Vec<String>,
    /// Model the agent priced at a cloud price although it ran locally (ignored)
    pub ignored_cost: Option<f64>,
}

fn s<'a>(a: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str)
}

fn txt(a: &Map<String, Value>, k: &str) -> String {
    match a.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(v) => v.to_string(),
    }
}

fn num(a: &Map<String, Value>, k: &str) -> u64 {
    match a.get(k) {
        Some(Value::Number(n)) => n.as_f64().map_or(0, |f| f.max(0.0) as u64),
        Some(Value::String(s)) => s.parse::<f64>().map_or(0, |f| f.max(0.0) as u64),
        _ => 0,
    }
}

fn float(a: &Map<String, Value>, k: &str) -> Option<f64> {
    match a.get(k) {
        Some(Value::Number(n)) => n.as_f64(),
        Some(Value::String(s)) => s.parse().ok(),
        _ => None,
    }
}

fn truthy(a: &Map<String, Value>, k: &str) -> bool {
    txt(a, k).eq_ignore_ascii_case("true")
}

/// Claude Code pointed at a non-Anthropic endpoint (e.g. Ollama) with a non-Claude model.
fn local_model(a: &Map<String, Value>) -> bool {
    truthy(a, "anthropic.custom_base_url") && !txt(a, "model").starts_with("claude")
}

fn provider(a: &Map<String, Value>, svc: &str) -> String {
    if let Some(p) = s(a, "gen_ai.provider.name").or_else(|| s(a, "gen_ai.system")) {
        return p.to_owned();
    }
    if svc.starts_with("codex") {
        return "openai".into();
    }
    if svc == "claude-code" || a.contains_key("anthropic.provider") {
        return if truthy(a, "anthropic.custom_base_url") { "local (via Anthropic API)".into() } else { "anthropic".into() };
    }
    "unknown".into()
}

fn billing(a: &Map<String, Value>, how: &str) -> (Billing, String) {
    if how.starts_with("local") {
        return (Billing::Local, "local model".into());
    }
    if s(a, "trinetra.source") == Some("browser-extension") {
        return (Billing::Web, format!("{} web app", txt(a, "trinetra.app")));
    }
    if let Some(p) = a.get("anthropic.plan").filter(|v| !v.is_null()) {
        return (Billing::Subscription, format!("Claude plan {}", p.as_str().map_or_else(|| p.to_string(), str::to_owned)));
    }
    let am = txt(a, "auth_mode");
    if !am.is_empty() {
        let l = am.to_ascii_lowercase();
        return if l.contains("chatgpt") {
            (Billing::Subscription, "ChatGPT sign-in".into())
        } else if l.contains("key") {
            (Billing::Charged, format!("auth {am}"))
        } else {
            (Billing::Unknown, format!("auth {am}"))
        };
    }
    if truthy(a, "anthropic.custom_base_url") {
        return (Billing::Unknown, "custom gateway".into());
    }
    if let Some(p) = s(a, "anthropic.provider").filter(|p| ["firstParty", "bedrock", "vertex", "foundry"].contains(p)) {
        return (Billing::Charged, format!("API key ({p})"));
    }
    (Billing::Unknown, "billing mode not reported".into())
}

const LOCAL_PROVIDERS: &[&str] = &["ollama", "llama.cpp", "lmstudio", "vllm"];
const GENAI_OPS: &[&str] = &["chat", "text_completion", "generate_content", "embeddings"];

/// Model calls in time order, with nested duplicates (the same request seen by two collectors) merged.
/// Returns (calls, duplicates merged, nested calls kept separately).
#[must_use]
pub fn model_calls(recs: &[Record]) -> (Vec<ModelCall>, usize, usize) {
    let has_llm_spans = recs.iter().any(|r| r.kind == "span" && r.name == "claude_code.llm_request");
    let mut calls = vec![];
    for r in recs {
        let (a, n) = (&r.attrs, r.name.as_str());
        let failed = r.status == Some(2);
        let te_or = r.end_ns.unwrap_or(r.ts_ns);
        // (ts, te, model, inp, out, cached, cost, how, attempt, ok, qs, ignored)
        let c: Option<(i64, i64, Option<String>, u64, u64, u64, Option<f64>, String, u64, bool, Option<String>, Option<f64>)> =
            if n == "claude_code.llm_request" || (["api_request", "claude_code.api_request"].contains(&n) && r.service != "codex_exec" && !has_llm_spans) {
                let dur = (float(a, "duration_ms").unwrap_or(0.0) * 1e6) as i64;
                let (ts, te) = if r.end_ns.is_some() { (r.ts_ns, te_or) } else { (r.ts_ns - dur, r.ts_ns) };
                let mut usd = float(a, "cost_usd");
                let mut how = if usd.is_some() { "reported".to_owned() } else { "unknown (agent reported no cost)".to_owned() };
                let mut ignored = None;
                if local_model(a) {
                    ignored = usd;
                    how = "local ($0 API)".into();
                    usd = Some(0.0);
                }
                Some((ts, te, s(a, "model").map(str::to_owned), num(a, "input_tokens"), num(a, "output_tokens"), num(a, "cache_read_tokens"), usd, how,
                      num(a, "attempt").max(1), !txt(a, "success").eq_ignore_ascii_case("false"),
                      s(a, "query_source").or_else(|| s(a, "query_source_safe")).map(str::to_owned), ignored))
            } else if n == "codex.sse_event" && s(a, "event.kind") == Some("response.completed") {
                let (inp, cached, out) = (num(a, "input_token_count"), num(a, "cached_token_count"), num(a, "output_token_count"));
                let est = estimate(s(a, "model"), inp, cached, out);
                let how = if est.is_some() { "ESTIMATED".into() } else { "unknown (model not in the price table)".into() };
                Some((r.ts_ns, r.ts_ns, s(a, "model").map(str::to_owned), inp, out, cached, est, how, 1, true, None, None))
            } else if r.service == "trinetra-browser" && s(a, "gen_ai.operation.name") == Some("chat") {
                let model = s(a, "gen_ai.request.model").map_or_else(|| format!("{} (model not visible)", txt(a, "trinetra.app")), str::to_owned);
                Some((r.ts_ns, te_or, Some(model), 0, 0, 0, None, "unknown (web app: no token counts without reading content)".into(),
                      num(a, "attempt").max(1), !failed, None, None))
            } else if r.kind == "span"
                && s(a, "gen_ai.operation.name").is_some_and(|o| GENAI_OPS.contains(&o))
                && !["claude-code", "ollama-proxy"].contains(&r.service.as_str())
                && (a.contains_key("gen_ai.usage.input_tokens") || a.contains_key("gen_ai.usage.output_tokens"))
            {
                let prov = s(a, "gen_ai.provider.name").or_else(|| s(a, "gen_ai.system")).unwrap_or("");
                let addr = txt(a, "server.address");
                let local = LOCAL_PROVIDERS.contains(&prov) || addr.starts_with("127.") || addr.starts_with("localhost");
                Some((r.ts_ns, te_or, s(a, "gen_ai.response.model").or_else(|| s(a, "gen_ai.request.model")).map(str::to_owned),
                      num(a, "gen_ai.usage.input_tokens"), num(a, "gen_ai.usage.output_tokens"), num(a, "gen_ai.usage.cache_read.input_tokens"),
                      if local { Some(0.0) } else { None },
                      if local { "local ($0 API)".into() } else { "unknown (no cost attribute)".into() }, num(a, "attempt").max(1), !failed, None, None))
            } else if n.starts_with("chat ") && r.service == "ollama-proxy" {
                Some((r.ts_ns, te_or, s(a, "gen_ai.response.model").map(str::to_owned), num(a, "gen_ai.usage.input_tokens"),
                      num(a, "gen_ai.usage.output_tokens"), 0, Some(0.0), "local ($0 API)".into(), 1, !failed, None, None))
            } else {
                None
            };
        if let Some((ts, te, model, inp, out, cached, cost, how, attempt, ok, qs, ignored)) = c {
            let (billing, billing_detail) = billing(a, &how);
            calls.push(ModelCall {
                ts, te, model, inp, out, cached, cost, how, attempt, ok, query_source: qs,
                span: r.span_id.clone(), parent: r.parent_id.clone(), service: r.service.clone(),
                prompt: s(a, "prompt.id").or_else(|| s(a, "gen_ai.conversation.id")).map(str::to_owned),
                billing, billing_detail, provider: provider(a, &r.service),
                session: s(a, "session.id").or_else(|| s(a, "gen_ai.conversation.id")).or_else(|| s(a, "conversation.id")).map(str::to_owned),
                task: r.task_id.clone(), agent: "main".into(), answer: "task".into(), after_tools: vec![], ignored_cost: ignored,
            });
        }
    }
    // Nesting alone does not make two model spans the same invocation: merge only with evidence.
    let by_span: HashMap<String, usize> = calls.iter().enumerate().filter_map(|(i, c)| Some((c.span.clone()?, i))).collect();
    let mut keep = vec![true; calls.len()];
    let (mut merged, mut distinct) = (0, 0);
    for i in 0..calls.len() {
        if let Some(&p) = calls[i].parent.as_ref().and_then(|p| by_span.get(p)) {
            if same_invocation(&calls[p], &calls[i]) {
                keep[i] = false;
                merged += 1;
            } else {
                distinct += 1;
            }
        }
    }
    let mut it = keep.iter();
    calls.retain(|_| *it.next().unwrap_or(&true));
    calls.sort_by_key(|c| c.ts);
    (calls, merged, distinct)
}

/// Parent and child model spans describe one request when all hold: different collectors, compatible
/// model names, child inside the parent's window (±50 ms), token counts equal or missing on one side.
#[must_use]
pub fn same_invocation(p: &ModelCall, c: &ModelCall) -> bool {
    if p.service == c.service {
        return false;
    }
    let base = |m: &Option<String>| m.as_deref().unwrap_or("").split(':').next().unwrap_or("").to_ascii_lowercase();
    let (m1, m2) = (base(&p.model), base(&c.model));
    if !m1.is_empty() && !m2.is_empty() && m1 != m2 {
        return false;
    }
    if !(p.ts - 50_000_000 <= c.ts && c.te <= p.te + 50_000_000) {
        return false;
    }
    let (t1, t2) = ((p.inp, p.out), (c.inp, c.out));
    t1 == t2 || t1 == (0, 0) || t2 == (0, 0)
}

#[derive(Clone, Debug, Serialize)]
pub struct Tool {
    pub ts: i64,
    pub te: i64,
    pub name: String,
    pub ok: bool,
    /// MCP server for MCP tools (`mcp__<server>__<tool>`, or OTel `mcp.*` attributes)
    pub mcp_server: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Group {
    pub key: String,
    pub calls: usize,
    /// Sum of known costs; None when every cost in the group is unknown
    pub usd: Option<f64>,
    pub unknown_cost: usize,
    pub inp: u64,
    pub out: u64,
    pub cached: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CostKind {
    pub billing: Billing,
    pub label: &'static str,
    pub calls: usize,
    /// None: not applicable (local, web) or all unknown
    pub usd: Option<f64>,
    pub unknown: usize,
    pub estimated: bool,
    pub details: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct McpServer {
    pub server: String,
    pub calls: usize,
    pub failed: usize,
    pub tools: Vec<String>,
    /// Total time in tool calls (observed durations)
    pub busy_ms: f64,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Attribution {
    pub calls: Vec<ModelCall>,
    pub tools: Vec<Tool>,
    pub mcp: Vec<McpServer>,
    pub cost_by_kind: Vec<CostKind>,
    pub by_answer: Vec<Group>,
    pub by_agent: Vec<Group>,
    pub by_model: Vec<Group>,
    pub by_provider: Vec<Group>,
    pub by_tool_consumed: Vec<Group>,
    pub retries: usize,
    pub failed: usize,
    pub api_errors: usize,
    pub duplicates_merged: usize,
    pub nested_distinct: usize,
    pub parent_inferred: usize,
    /// Dollar amounts the agent attached to local-model calls (its own price table; ignored)
    pub ignored_local_cost: Option<f64>,
    pub notes: Vec<&'static str>,
}

const SUBAGENT_TOOLS: &[&str] = &["Agent", "Task"];
const TURN_SPANS: &[&str] = &["claude_code.interaction", "session_task.turn"];
const CODEX_CONTAINERS: &[&str] = &["codex.sampling", "run_sampling_request", "run_turn", "session_task.turn"];

fn mcp_server(tool: &str, a: &Map<String, Value>) -> Option<String> {
    if let Some(rest) = tool.strip_prefix("mcp__") {
        return rest.split("__").next().filter(|s| !s.is_empty()).map(str::to_owned);
    }
    if a.contains_key("mcp.method.name") || a.contains_key("mcp.session.id") {
        return Some(s(a, "mcp.server.name").or_else(|| s(a, "server.address")).unwrap_or("unnamed MCP server").to_owned());
    }
    None
}

fn ancestors<'a>(spans: &HashMap<&'a str, &'a Record>, first: Option<&str>) -> Vec<&'a Record> {
    let mut out: Vec<&Record> = vec![];
    let mut sid: Option<String> = first.map(str::to_owned);
    let mut seen: HashSet<String> = HashSet::new();
    while let Some(id) = sid.take() {
        let Some(sp) = spans.get(id.as_str()) else { break };
        if out.len() >= 32 || !seen.insert(id) {
            break;
        }
        out.push(sp);
        sid.clone_from(&sp.parent_id);
    }
    out
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn attribute(recs: &[Record]) -> Attribution {
    let spans: HashMap<&str, &Record> = recs.iter().filter(|r| r.kind == "span").filter_map(|r| Some((r.span_id.as_deref()?, r))).collect();
    let (mut calls, duplicates_merged, nested_distinct) = model_calls(recs);
    // parentless events (Codex): innermost span of the same service containing the call end (inferred)
    let mut parent_inferred = 0;
    for c in calls.iter_mut().filter(|c| c.parent.is_none() && c.span.is_none()) {
        let cont = spans
            .values()
            .filter(|s| s.service == c.service && CODEX_CONTAINERS.contains(&s.name.as_str()) && s.ts_ns <= c.te && s.end_ns.is_some_and(|e| c.te <= e))
            .min_by_key(|s| s.end_ns.unwrap_or(s.ts_ns) - s.ts_ns);
        if let Some(sp) = cont {
            c.parent.clone_from(&sp.span_id);
            parent_inferred += 1;
        }
    }
    let mut turns: Vec<&Record> = spans.values().copied().filter(|s| TURN_SPANS.contains(&s.name.as_str())).collect();
    turns.sort_by_key(|s| s.ts_ns);
    let turn_no: HashMap<&str, usize> = turns.iter().enumerate().filter_map(|(i, s)| Some((s.span_id.as_deref()?, i + 1))).collect();
    for c in &mut calls {
        let anc = ancestors(&spans, c.parent.as_deref());
        if let Some(sub) = anc.iter().find(|sp| sp.name == "claude_code.tool" && s(&sp.attrs, "tool_name").is_some_and(|t| SUBAGENT_TOOLS.contains(&t))) {
            let id = s(&sub.attrs, "tool_use_id").map(str::to_owned).or_else(|| sub.span_id.clone()).unwrap_or_default();
            c.agent = format!("subagent {}", &id[id.len().saturating_sub(6)..]);
        } else if let Some(q) = c.query_source.as_deref().filter(|q| q.starts_with("agent")) {
            c.agent = format!("subagent ({q})");
        }
        c.answer = anc
            .iter()
            .find_map(|s| s.span_id.as_deref().and_then(|id| turn_no.get(id)))
            .map(|n| format!("answer {n}"))
            .or_else(|| c.prompt.as_ref().map(|p| format!("prompt {}", p.chars().take(8).collect::<String>())))
            .unwrap_or_else(|| "task".into());
    }
    // tools: tool_result events, and tool spans
    let mut tools: Vec<Tool> = vec![];
    // Claude Code emits both a tool span and a tool_result event: count the events then
    let have_tool_events = recs.iter().any(|r| r.kind == "event" && r.name.ends_with("tool_result"));
    for r in recs {
        let a = &r.attrs;
        let is_event = r.kind == "event" && r.name.ends_with("tool_result") && r.ts_ns > 0;
        let is_span = r.kind == "span" && (r.name == "claude_code.tool" || a.contains_key("mcp.method.name")) && !(r.name == "claude_code.tool" && have_tool_events);
        if !is_event && !is_span {
            continue;
        }
        let name = s(a, "tool_name").or_else(|| s(a, "tool.name")).or_else(|| s(a, "gen_ai.tool.name")).or_else(|| s(a, "mcp.method.name")).unwrap_or("?").to_owned();
        let (ts, te) = if is_event {
            let d = (float(a, "duration_ms").unwrap_or(0.0) * 1e6) as i64;
            (r.ts_ns - d, r.ts_ns)
        } else {
            (r.ts_ns, r.end_ns.unwrap_or(r.ts_ns))
        };
        let ok = if is_event { !txt(a, if a.contains_key("success") { "success" } else { "tool.success" }).eq_ignore_ascii_case("false") } else { r.status != Some(2) };
        tools.push(Tool { ts, te, mcp_server: mcp_server(&name, a), name, ok });
    }
    tools.sort_by_key(|t| t.te);
    // tool results a call consumed: finished between the same agent's previous call and this one (inferred)
    let mut prev_end: HashMap<String, i64> = HashMap::new();
    for c in &mut calls {
        let prev = prev_end.get(&c.agent).copied();
        c.after_tools = tools
            .iter()
            .filter(|t| prev.is_none_or(|p| t.te >= p) && t.te <= c.ts + 500_000_000 && (prev.is_some() || t.te >= c.ts - 30_000_000_000))
            .map(|t| t.name.clone())
            .collect();
        prev_end.insert(c.agent.clone(), c.te);
    }
    let mut mcp: BTreeMap<String, McpServer> = BTreeMap::new();
    for t in &tools {
        if let Some(sv) = &t.mcp_server {
            let e = mcp.entry(sv.clone()).or_insert_with(|| McpServer { server: sv.clone(), calls: 0, failed: 0, tools: vec![], busy_ms: 0.0 });
            e.calls += 1;
            e.failed += usize::from(!t.ok);
            e.busy_ms += (t.te - t.ts) as f64 / 1e6;
            if !e.tools.contains(&t.name) && e.tools.len() < 32 {
                e.tools.push(t.name.clone());
            }
        }
    }
    let group = |key: &dyn Fn(&ModelCall) -> String| {
        let mut g: BTreeMap<String, Group> = BTreeMap::new();
        for c in &calls {
            let k = key(c);
            let e = g.entry(k.clone()).or_insert_with(|| Group { key: k, ..Group::default() });
            e.calls += 1;
            if let Some(x) = c.cost {
                e.usd = Some(e.usd.unwrap_or(0.0) + x);
            } else {
                e.unknown_cost += 1;
            }
            e.inp += c.inp;
            e.out += c.out;
            e.cached += c.cached;
        }
        let mut v: Vec<Group> = g.into_values().collect();
        v.sort_by(|a, b| b.usd.unwrap_or(-1.0).total_cmp(&a.usd.unwrap_or(-1.0)).then(b.calls.cmp(&a.calls)));
        v
    };
    let by_answer = group(&|c| c.answer.clone());
    let by_agent = group(&|c| c.agent.clone());
    let by_model = group(&|c| c.model.clone().unwrap_or_else(|| "(model not reported)".into()));
    let by_provider = group(&|c| c.provider.clone());
    let mut consumed: BTreeMap<String, Group> = BTreeMap::new();
    for c in &calls {
        let names = if c.after_tools.is_empty() { vec!["(no tool result: first call or pure reasoning)".to_owned()] } else { c.after_tools.clone() };
        let share = names.len() as f64;
        for n in names {
            let e = consumed.entry(n.clone()).or_insert_with(|| Group { key: n, ..Group::default() });
            e.calls += 1;
            match c.cost {
                Some(x) => e.usd = Some(e.usd.unwrap_or(0.0) + x / share),
                None => e.unknown_cost += 1,
            }
        }
    }
    let ignored: f64 = calls.iter().filter_map(|c| c.ignored_cost).sum();
    Attribution {
        cost_by_kind: cost_kinds(&calls),
        by_answer,
        by_agent,
        by_model,
        by_provider,
        by_tool_consumed: consumed.into_values().collect(),
        retries: calls.iter().filter(|c| c.attempt > 1).count(),
        failed: calls.iter().filter(|c| !c.ok).count(),
        api_errors: recs.iter().filter(|r| r.name == "api_error" || r.name == "claude_code.api_error").count(),
        duplicates_merged,
        nested_distinct,
        parent_inferred,
        ignored_local_cost: (ignored > 0.0).then_some(ignored),
        mcp: mcp.into_values().collect(),
        tools,
        calls,
        notes: vec![
            "tokens and costs are as reported by the agent or engine (observed); ESTIMATED = price table applied to reported tokens",
            "subagent and answer grouping come from span parents (observed); tool-result consumption is inferred",
            "subscription amounts are API-equivalent values, not charges; the plan fee is not apportioned",
        ],
    }
}

#[must_use]
pub fn cost_kinds(calls: &[ModelCall]) -> Vec<CostKind> {
    let label = |b: Billing| match b {
        Billing::Charged => "actually charged (pay-per-use)",
        Billing::Subscription => "API-equivalent value (covered by a subscription; not a charge)",
        Billing::Web => "web app answers (plan and price not visible)",
        Billing::Local => "local inference (no API charge; energy separate)",
        Billing::Unknown => "billing unknown",
    };
    let mut m: BTreeMap<Billing, CostKind> = BTreeMap::new();
    for c in calls {
        let e = m.entry(c.billing).or_insert_with(|| CostKind {
            billing: c.billing,
            label: label(c.billing),
            calls: 0,
            usd: None,
            unknown: 0,
            estimated: false,
            details: vec![],
        });
        e.calls += 1;
        if !e.details.contains(&c.billing_detail) {
            e.details.push(c.billing_detail.clone());
        }
        if matches!(c.billing, Billing::Local | Billing::Web) {
            continue; // no per-call price applies
        }
        match c.cost {
            Some(x) => {
                e.usd = Some(e.usd.unwrap_or(0.0) + x);
                e.estimated |= c.how == "ESTIMATED";
            }
            None => e.unknown += 1,
        }
    }
    m.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(svc: &str, model: &str, ts: i64, te: i64, inp: u64, out: u64) -> ModelCall {
        ModelCall {
            ts, te, model: Some(model.into()), inp, out, cached: 0, cost: None, how: String::new(), attempt: 1, ok: true,
            query_source: None, span: None, parent: None, service: svc.into(), prompt: None, billing: Billing::Unknown,
            billing_detail: String::new(), provider: String::new(), session: None, task: None, agent: String::new(),
            answer: String::new(), after_tools: vec![], ignored_cost: None,
        }
    }

    #[test]
    fn same_invocation_rules() {
        // the six cases of experiments/agentobs/test_attrib.py
        let p = call("claude-code", "qwen2.5-coder:1.5b", 0, 1_000_000_000, 100, 20);
        assert!(same_invocation(&p, &call("ollama-proxy", "qwen2.5-coder", 10_000_000, 990_000_000, 100, 20)));
        assert!(same_invocation(&p, &call("ollama-proxy", "qwen2.5-coder", 10_000_000, 990_000_000, 0, 0)));
        assert!(!same_invocation(&p, &call("claude-code", "qwen2.5-coder", 10_000_000, 990_000_000, 100, 20)));
        assert!(!same_invocation(&p, &call("ollama-proxy", "llama3", 10_000_000, 990_000_000, 100, 20)));
        assert!(!same_invocation(&p, &call("ollama-proxy", "qwen2.5-coder", 10_000_000, 1_200_000_000, 100, 20)));
        assert!(!same_invocation(&p, &call("ollama-proxy", "qwen2.5-coder", 10_000_000, 990_000_000, 50, 20)));
    }

    #[test]
    fn unknown_cost_is_not_zero() {
        let mut a = call("claude-code", "claude-x", 0, 1, 10, 10);
        a.billing = Billing::Charged;
        let k = cost_kinds(&[a]);
        assert_eq!((k[0].usd, k[0].unknown), (None, 1));
    }

    #[test]
    fn mcp_servers_from_tool_names() {
        assert_eq!(mcp_server("mcp__github__create_issue", &Map::new()).as_deref(), Some("github"));
        assert_eq!(mcp_server("Bash", &Map::new()), None);
    }
}
