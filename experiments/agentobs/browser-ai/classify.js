// Classify web AI app requests from metadata only (method, URL path, status, content type, timing).
// No request or response bodies are read. Path patterns are best-effort and may change with the sites;
// anything matched only by the generic rule is labelled as such.
const PROVIDERS = [
  { provider: "openai", app: "ChatGPT", hosts: ["chatgpt.com", "chat.openai.com"],
    answer: /^\/backend-api\/(?:f\/)?conversation\/?$/, retry: null },
  { provider: "anthropic", app: "Claude", hosts: ["claude.ai"],
    answer: /^\/api\/organizations\/[^/]+\/chat_conversations\/([0-9a-f-]{36})\/(completion|retry_completion)\/?$/, retry: "retry_completion",
    // RPC protocol seen 2026-12: one long stream carries the whole conversation; send/retry are opaque actions
    stream: /ConversationService\/StreamTimeline$/, action: /ConversationService\/PerformAction$/ },
  { provider: "gcp.gemini", app: "Gemini", hosts: ["gemini.google.com"],
    answer: /BardFrontendService\/StreamGenerate$/, retry: null },
];

function providerFor(host) {
  return PROVIDERS.find(p => p.hosts.some(h => host === h || host.endsWith("." + h))) || null;
}

// Replace ids and long tokens in a path so it can be stored without identifying anything.
function template(path) {
  return path.replace(/\/(organizations|chat_conversations|c|g|project|projects|gem|app)\/[^/]+/gi, "/$1/{id}")  // id slots
             .replace(/\/(?=[^/]*\d)(?=[^/]*[A-Za-z])[A-Za-z0-9_-]{8,}(?=\/|$)/g, "/{id}")  // any mixed letter+digit segment
             .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, "{id}")
             .replace(/\/[A-Za-z0-9_-]{20,}(?=\/|$)/g, "/{token}").replace(/\/\d{3,}(?=\/|$)/g, "/{n}");
}

// Returns null for non-AI traffic, else {provider, app, kind: "answer"|"answer?"|"stream"|"action"|"other", conv, attempt, tmpl}
function classify(method, url, contentType, durationMs) {
  let u;
  try { u = new URL(url); } catch { return null; }
  const p = providerFor(u.hostname);
  if (!p) return null;
  const m = p.answer.exec(u.pathname);
  let kind = "other";
  if (method === "POST" && m) kind = "answer";
  else if (method === "POST" && p.stream && p.stream.test(u.pathname)) kind = "stream";   // not one answer: answers inside are not separable
  else if (method === "POST" && p.action && p.action.test(u.pathname)) kind = "action";   // send, retry, edit...: type is in the body, not read
  else if (method === "POST" && /event-stream/i.test(contentType || "") ) kind = "answer?";  // generic: streamed POST
  const conv = (m && m[1]) || (/\/(?:c|chat|app)\/([0-9a-f-]{16,36})/i.exec(u.pathname) || [])[1] || null;
  const attempt = p.retry && m && m[2] === p.retry ? 2 : 1;
  return { provider: p.provider, app: p.app, host: u.hostname, kind, conv, attempt, tmpl: template(u.pathname) };
}

if (typeof module !== "undefined") module.exports = { classify, template, PROVIDERS };
