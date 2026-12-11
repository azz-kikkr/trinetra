// Trinetra AI web observer (experimental). Metadata only: for each request a web AI app makes, it keeps
// method, path template, status, content type, size header and timing, and exports one OpenTelemetry GenAI
// span per answer to the local agentobs receiver (127.0.0.1:4318). Conversation ids are hashed. No request
// or response bodies, no cookies, no headers other than content-type/content-length are read.
if (typeof importScripts === "function" && typeof classify === "undefined") importScripts("classify.js");
const B = typeof browser !== "undefined" ? browser : chrome;
const OTLP = "http://127.0.0.1:4318/v1/traces";
const HOSTS = ["*://chatgpt.com/*", "*://chat.openai.com/*", "*://claude.ai/*", "*://gemini.google.com/*"];
const MAX_PENDING = 500, MAX_QUEUE = 1000;
const pending = new Map();   // requestId -> metadata (bounded)
let queue = [];              // spans waiting for export (bounded)
const recent = [];  // diagnostics: last 100 AI-site POSTs, templated path only, memory only, never exported
// Google RPC method ids (e.g. "MaZiqc") name the function called, not user content; everything else in the query is dropped
const rpcIds = (url) => { try { const v = new URL(url).searchParams.get("rpcids"); return v && /^[A-Za-z0-9,]{1,64}$/.test(v) ? v : undefined; } catch { return undefined; } };
const stats = { answers: 0, other: 0, exported: 0, export_failures: 0, dropped: 0 };

const hex = (n) => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2, "0")).join("");
async function h(s) {
  if (!s) return null;
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("trinetra:" + s));
  return "h:" + [...new Uint8Array(d)].slice(0, 5).map(b => b.toString(16).padStart(2, "0")).join("");
}
const attr = (k, v) => ({ key: k, value: typeof v === "number" ? (Number.isInteger(v) ? { intValue: String(v) } : { doubleValue: v }) : { stringValue: String(v) } });

B.webRequest.onBeforeRequest.addListener((d) => {
  if (pending.size >= MAX_PENDING) { stats.dropped++; return; }
  pending.set(d.requestId, { t0: d.timeStamp, method: d.method, url: d.url, tab: d.tabId });
}, { urls: HOSTS });

B.webRequest.onHeadersReceived.addListener((d) => {
  const p = pending.get(d.requestId); if (!p) return;
  for (const x of d.responseHeaders || []) {
    const k = x.name.toLowerCase();
    if (k === "content-type") p.ctype = x.value;
    if (k === "content-length") p.clen = parseInt(x.value, 10);
  }
  p.tHead = d.timeStamp; p.status = d.statusCode;
}, { urls: HOSTS }, ["responseHeaders"]);

async function finish(d, error) {
  const p = pending.get(d.requestId); if (!p) return;
  pending.delete(d.requestId); openReported.delete(d.requestId);
  const dur = d.timeStamp - p.t0;
  const c = classify(p.method, p.url, p.ctype, dur);
  if (c && p.method !== "GET") { recent.push({ t0: p.t0, at: new Date(p.t0).toTimeString().slice(0, 8), rpc: rpcIds(p.url), host: c.host, method: p.method, path: c.tmpl, type: (p.ctype || "").split(";")[0], status: d.statusCode || p.status || 0, err: error || undefined, ms: Math.round(dur), kind: c.kind }); if (recent.length > 100) { recent.shift(); diagSent = Math.max(0, diagSent - 1); } }
  if (!c || c.kind === "other") { stats.other++; return; }
  const op = c.kind === "stream" ? "web.stream" : c.kind === "action" ? "web.action" : "chat";
  stats[op === "chat" ? "answers" : op === "web.stream" ? "streams" : "actions"] = (stats[op === "chat" ? "answers" : op === "web.stream" ? "streams" : "actions"] || 0) + 1;
  const status = d.statusCode || p.status || 0;
  const a = [
    attr("gen_ai.operation.name", op), attr("gen_ai.provider.name", c.provider), attr("trinetra.app", c.app),
    attr("trinetra.source", "browser-extension"), attr("trinetra.match", c.kind === "answer?" ? "generic: streamed POST" : "path pattern"),
    attr("server.address", c.host), attr("http.request.method", p.method), attr("url.template", c.tmpl),
    attr("http.response.status_code", status), attr("attempt", c.attempt), attr("trinetra.billing", "web app (plan not visible to the extension)"),
    attr("ttfb_ms", p.tHead ? Math.round(p.tHead - p.t0) : -1), attr("duration_ms", Math.round(dur)),
  ];
  if (Number.isFinite(p.clen)) a.push(attr("http.response.body.size", p.clen));
  if (p.ctype) a.push(attr("http.response.content_type", p.ctype.split(";")[0]));
  const conv = await h(c.conv); if (conv) a.push(attr("gen_ai.conversation.id", conv));
  a.push(attr("trinetra.tab", await h("tab" + p.tab)));
  // A client that closes a stream after the last chunk shows up as an aborted request. With a 2xx response
  // already received that is a completed answer, not a failure; any other error stays a failure.
  const closedByPage = error && /ABORT/i.test(error) && p.status >= 200 && p.status < 300;
  if (closedByPage) { a.push(attr("trinetra.stream_end", "closed by the page after a " + p.status + " response")); error = null; }
  if (error) a.push(attr("error.type", error));
  queue.push({ traceId: hex(16), spanId: hex(8), name: `${op === "chat" ? "chat" : op === "web.stream" ? "conversation stream" : "action"} ${c.app}`, kind: 3,
    startTimeUnixNano: String(BigInt(Math.round(p.t0 * 1e3)) * 1000n), endTimeUnixNano: String(BigInt(Math.round(d.timeStamp * 1e3)) * 1000n),
    attributes: a, status: { code: error || status >= 400 ? 2 : 1 } });
  if (queue.length > MAX_QUEUE) { stats.dropped += queue.length - MAX_QUEUE; queue = queue.slice(-MAX_QUEUE); }
}
B.webRequest.onCompleted.addListener((d) => finish(d, null), { urls: HOSTS });
B.webRequest.onErrorOccurred.addListener((d) => finish(d, d.error || "error"), { urls: HOSTS });

// Diagnostics for the local receiver, so protocol changes can be diagnosed without the devtools console:
// finished AI-site POSTs and requests open longer than 5 s, as templated path + method + type + status + timing.
// Same limits as `recent`: no query string (except Google RPC method ids), no headers, no bodies. Bounded.
let diagSent = 0; const openReported = new Set();
function diagSpans() {
  const out = [], now = Date.now();
  const mk = (r, t0, t1, open) => ({ traceId: hex(16), spanId: hex(8), name: "web request (diagnostic)", kind: 3,
    startTimeUnixNano: String(BigInt(Math.round(t0 * 1e3)) * 1000n), endTimeUnixNano: String(BigInt(Math.round(t1 * 1e3)) * 1000n),
    attributes: [attr("gen_ai.operation.name", "web.diag"), attr("server.address", r.host), attr("http.request.method", r.method),
                 attr("url.template", r.path), attr("http.response.content_type", r.type || ""), attr("http.response.status_code", r.status || 0),
                 attr("trinetra.kind", r.kind || "?"), attr("trinetra.open", open ? 1 : 0), ...(r.rpc ? [attr("trinetra.rpc", r.rpc)] : [])] });
  for (const r of recent.slice(diagSent)) out.push(mk(r, r.t0, r.t0 + r.ms, false));
  diagSent = recent.length;
  for (const [id, p] of pending) {
    if (now - p.t0 < 5000 || openReported.has(id) || openReported.size > 200) continue;
    openReported.add(id);
    const c = classify(p.method, p.url, p.ctype, 0); if (!c) continue;
    out.push(mk({ host: c.host, method: p.method, path: c.tmpl, type: (p.ctype || "").split(";")[0], status: p.status, kind: c.kind, rpc: rpcIds(p.url) }, p.t0, now, true));
  }
  return out.slice(-200);
}

async function flush() {
  const diag = diagSpans(); if (diag.length) queue.push(...diag);
  if (!queue.length) return;
  const spans = queue; queue = [];
  const body = { resourceSpans: [{ resource: { attributes: [attr("service.name", "trinetra-browser"), attr("trinetra.agent", "web-ai")] },
                                   scopeSpans: [{ scope: { name: "trinetra-ai-web-observer", version: "0.1" }, spans }] }] };
  try {
    const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), 5000);
    const r = await fetch(OTLP, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: ctl.signal });
    clearTimeout(t);
    if (!r.ok) throw new Error(String(r.status));
    stats.exported += spans.length;
  } catch {
    stats.export_failures++;
    queue = spans.concat(queue).slice(-MAX_QUEUE);  // keep for the next attempt, bounded; receiver may be off
  }
}
setInterval(flush, 5000);
B.runtime.onMessage.addListener((m, _s, reply) => { if (m === "stats") reply({ ...stats, pending: pending.size, queued: queue.length }); });
