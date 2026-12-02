// Trinetra companion (Firefox and Chromium-based browsers): reports, per tab, which
// hosts were contacted and from which server address. Only host names and addresses leave this script — never paths, query strings, cookies, titles or
// page content — and only to the local Trinetra app via native messaging.

const api = globalThis.browser ?? globalThis.chrome;
/** Which browser this is, so the app matches reports to that browser's own connections. */
const BROWSER =
  globalThis.browser?.runtime?.getBrowserInfo
    ? "firefox"
    : globalThis.navigator?.brave
      ? "brave"
      : (globalThis.navigator?.userAgentData?.brands ?? []).some((b) => /Edge/.test(b.brand))
        ? "edge"
        : (globalThis.navigator?.userAgentData?.brands ?? []).some((b) => /Google Chrome/.test(b.brand))
          ? "chrome"
          : "chromium";
const HOST = "trinetra";
const FLUSH_MS = 2000;
const CONTEXT_MS = 30000; // resend tabs and recent hosts, so a restarted app recovers its context
const RECENT_MS = 15 * 60 * 1000;
const MAX_ENTRIES = 2000; // bound memory while the app isn't running

/** tabId -> host name of the page shown in the tab */
const tabSites = new Map();
/** "host|ip" -> last time something was loaded from that host and address */
const recent = new Map();
/** "tabId|host|ip" -> aggregated counters since the last flush */
let pending = new Map();
let port = null;

function hostOf(url) {
  try {
    const u = new URL(url);
    return u.protocol === "http:" || u.protocol === "https:" ? u.hostname : null;
  } catch {
    return null;
  }
}

function connect() {
  try {
    port = api.runtime.connectNative(HOST);
    port.onDisconnect.addListener(() => {
      port = null;
      setTimeout(connect, 10000);
    });
    sendContext();
  } catch {
    port = null;
    setTimeout(connect, 10000);
  }
}

function send(message) {
  if (!port) return false;
  try {
    port.postMessage({ ...message, browser: BROWSER });
    return true;
  } catch {
    return false;
  }
}

function sendTabs() {
  send({ v: 1, kind: "tabs", tabs: [...tabSites].map(([tabId, site]) => ({ tabId, site })) });
}

function setTab(tab) {
  if (tab.incognito) return;
  const site = hostOf(tab.url ?? "");
  if (site) tabSites.set(tab.id, site);
  else tabSites.delete(tab.id);
}

api.tabs.query({}).then((tabs) => {
  tabs.forEach(setTab);
  sendTabs();
});
api.tabs.onUpdated.addListener((_id, change, tab) => {
  if (change.url !== undefined) {
    setTab(tab);
    sendTabs();
  }
});
api.tabs.onRemoved.addListener((tabId) => {
  tabSites.delete(tabId);
  sendTabs();
});

api.webRequest.onCompleted.addListener(
  (d) => {
    if (d.incognito || d.tabId < 0) return; // private windows and non-tab requests are not reported
    const host = hostOf(d.url);
    const site = tabSites.get(d.tabId) ?? (d.type === "main_frame" ? host : null);
    if (!host || !site) return;
    const key = `${d.tabId}|${host}|${d.ip ?? ""}`;
    let e = pending.get(key);
    if (!e) {
      if (pending.size >= MAX_ENTRIES) return;
      e = { tabId: d.tabId, site, host, ip: d.ip ?? null, requests: 0, cached: 0 };
      pending.set(key, e);
    }
    e.requests += 1;
    if (d.fromCache) e.cached += 1;
    if (d.ip && !d.fromCache && recent.size < MAX_ENTRIES) recent.set(`${host}|${d.ip}`, Date.now());
  },
  { urls: ["<all_urls>"] },
);

setInterval(() => {
  if (pending.size === 0) return;
  if (send({ v: 1, kind: "activity", requests: [...pending.values()] }) || pending.size >= MAX_ENTRIES) {
    pending = new Map();
  }
}, FLUSH_MS);

function sendContext() {
  const now = Date.now();
  const hosts = [];
  for (const [key, at] of recent) {
    if (now - at > RECENT_MS) {
      recent.delete(key);
      continue;
    }
    const [host, ip] = key.split("|");
    hosts.push({ host, ip, ageSecs: Math.floor((now - at) / 1000) });
  }
  send({ v: 1, kind: "context", tabs: [...tabSites].map(([tabId, site]) => ({ tabId, site })), hosts });
}
setInterval(sendContext, CONTEXT_MS);

connect();
