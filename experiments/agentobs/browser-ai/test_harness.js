// Runs the real background.js against simulated webRequest events and posts its OTLP to a receiver URL.
//   node test_harness.js http://127.0.0.1:14319/v1/traces CANARY
const fs = require("fs"), vm = require("vm"), path = require("path");
const [, , target, CAN] = process.argv;
const L = {}; const on = (n) => ({ addListener: (f) => { L[n] = f; } });
const chrome = { webRequest: { onBeforeRequest: on("before"), onHeadersReceived: on("head"), onCompleted: on("done"), onErrorOccurred: on("err") },
                 runtime: { onMessage: on("msg") } };
let sent = 0;
const ctx = { chrome, crypto: globalThis.crypto, TextEncoder, BigInt, URL, console, AbortController, clearTimeout,
              setTimeout, setInterval: () => 0,
              fetch: async (url, opt) => { sent++; return fetch(target, opt); } };
vm.createContext(ctx);
for (const f of ["classify.js", "background.js"]) vm.runInContext(fs.readFileSync(path.join(__dirname, f), "utf8"), ctx, { filename: f });

const conv = "0f8e7a1c-1111-4222-8333-944455556666";
const reqs = [  // [method, url, status, content-type, duration ms, error]
  ["POST", `https://claude.ai/api/organizations/org-${CAN}/chat_conversations/${conv}/completion`, 200, "text/event-stream", 6200],
  ["POST", `https://claude.ai/api/organizations/org-${CAN}/chat_conversations/${conv}/retry_completion`, 200, "text/event-stream", 4100],
  ["GET", `https://claude.ai/api/organizations/org-${CAN}/chat_conversations/${conv}?tree=True`, 200, "application/json", 120],
  ["POST", `https://chatgpt.com/backend-api/f/conversation?token=${CAN}`, 429, "application/json", 300],
  ["POST", "https://chatgpt.com/backend-api/f/conversation", 200, "text/event-stream", 8800],
  ["POST", "https://chatgpt.com/backend-api/sentinel/chat-requirements", 200, "application/json", 90],
  ["POST", `https://gemini.google.com/_/BardChatUi/data/assistant.lamda.BardFrontendService/StreamGenerate?bl=x&f.sid=${CAN}`, 200, "application/json", 5300],
  ["POST", "https://chatgpt.com/backend-api/some/new/stream", 200, "text/event-stream", 3000],
  ["POST", `https://claude.ai/api/organizations/x/chat_conversations/${conv}/completion`, 0, null, 900, "net::ERR_CONNECTION_RESET"],
];
(async () => {
  let t = Date.now() - 60000, id = 0;
  for (const [m, url, st, ct, dur, err] of reqs) {
    const rid = String(++id);
    L.before({ requestId: rid, timeStamp: t, method: m, url, tabId: 7 });
    if (!err) L.head({ requestId: rid, timeStamp: t + 150, statusCode: st, responseHeaders: ct ? [{ name: "Content-Type", value: ct }, { name: "Set-Cookie", value: CAN }] : [] });
    await (err ? L.err({ requestId: rid, timeStamp: t + dur, error: err }) : L.done({ requestId: rid, timeStamp: t + dur, statusCode: st }));
    t += dur + 500;
  }
  await vm.runInContext("flush()", ctx);
  const stats = await new Promise((r) => L.msg("stats", null, r));
  console.log(JSON.stringify({ requests: reqs.length, otlp_posts: sent, stats }));
})();
