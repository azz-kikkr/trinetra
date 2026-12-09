// Test helper (WebView2 DevTools must be enabled for the app under test).
// Usage: node cdp-eval.mjs <port> "<js expression>"   — evaluates in the app's page, prints the result.
const [port, expr] = process.argv.slice(2);
const targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
// main window by default (its URL has no "#/" route); CDP_PAGE=hud|flyout picks a Glance page
const want = process.env.CDP_PAGE;
const pages = targets.filter((t) => t.type === 'page');
const page = want ? pages.find((t) => t.url.includes(`#/${want}`)) : pages.find((t) => !t.url.includes('#/')) ?? pages[0];
const ws = new WebSocket(page.webSocketDebuggerUrl);
const timer = setTimeout(() => { console.error('timeout'); process.exit(2); }, 15000);
ws.onopen = () => ws.send(JSON.stringify({ id: 1, method: 'Runtime.evaluate', params: { expression: expr, awaitPromise: true, returnByValue: true } }));
ws.onmessage = (m) => {
  const d = JSON.parse(m.data);
  if (d.id === 1) { clearTimeout(timer); console.log(JSON.stringify(d.result?.result?.value ?? d.result, null, 1)); ws.close(); process.exit(0); }
};
