import { useEffect, useState } from "react";
import type { HistorySnapshot, NetworkTotal, ServiceDetail, ServiceTotal, WebsiteSummary } from "./api";
import {
  fetchBrowser,
  fetchHistory,
  fetchNetworks,
  fetchServiceDetail,
  fetchServices,
  deleteHistory,
  formatBytes,
  networkLabel,
  serviceLabel,
  setHistoryRetention,
} from "./api";

/** Polls `fetch` every `ms` while mounted; `undefined` until the first answer. */
export function usePoll<T>(fetch: () => Promise<T>, deps: unknown[], ms = 2000): T | undefined {
  const [value, setValue] = useState<T>();
  useEffect(() => {
    let alive = true;
    const poll = () => fetch().then((v) => alive && setValue(v), () => {});
    poll();
    const t = setInterval(poll, ms);
    return () => {
      alive = false;
      clearInterval(t);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return value;
}

const total = (x: { bytesIn: number; bytesOut: number }) => x.bytesIn + x.bytesOut;
const CONFIDENCE = { high: "Seen in the connections", medium: "Inferred (DNS or your browser), not confirmed" } as const;

interface Row {
  key: string;
  title: string;
  subtitle: string;
  bytes: number;
  onOpen?: () => void;
}

/** Ranked rows with a proportional bar; clickable when `onOpen` is set. */
export function RankedList({ rows, empty }: { rows: Row[]; empty: string }) {
  if (rows.length === 0) return <p className="subtle">{empty}</p>;
  const max = Math.max(1, ...rows.map((r) => r.bytes));
  return (
    <ul className="plain-list" role="list">
      {rows.map((r) => {
        const body = (
          <>
            <span className="plain-main" aria-hidden={r.onOpen ? true : undefined}>
              <span className="app-name">{r.title}</span>
              <span className="subtle">{r.subtitle}</span>
              <span className="bar">
                <span className="fill" style={{ width: `${Math.max(1.5, (r.bytes / max) * 100)}%` }} />
              </span>
            </span>
            <span className="app-rates" aria-hidden={r.onOpen ? true : undefined}>
              <span className="figure">{formatBytes(r.bytes)}</span>
            </span>
          </>
        );
        return (
          <li key={r.key}>
            {r.onOpen ? (
              <button
                type="button"
                className="plain-row clickable"
                aria-label={`${r.title}, ${formatBytes(r.bytes)}. ${r.subtitle}.`}
                onClick={r.onOpen}
              >
                {body}
                <span className="chevron" aria-hidden="true">
                  ›
                </span>
              </button>
            ) : (
              <div className="plain-row">{body}</div>
            )}
          </li>
        );
      })}
    </ul>
  );
}

export function serviceRows(services: ServiceTotal[], appName: (id: string) => string, onOpen: (name: string) => void): Row[] {
  return services.map((s) => ({
    key: s.name,
    title: serviceLabel(s.name),
    subtitle:
      s.name === "*shared"
        ? `Addresses several services or websites used; not divided between them · ${s.apps.map(appName).join(", ")}`
        : s.name
          ? `${CONFIDENCE[s.confidence]} · ${s.apps.map(appName).join(", ")}`
          : "No server name, DNS answer or browser report identified these connections",
    bytes: total(s),
    onOpen: () => onOpen(s.name),
  }));
}

export function networkRows(networks: NetworkTotal[], appName: (id: string) => string): Row[] {
  return networks.map((n) => ({
    key: n.asn || "unknown",
    title: networkLabel(n),
    subtitle: n.apps.length ? n.apps.map(appName).join(", ") : "Autonomous system carrying or hosting this traffic",
    bytes: total(n),
  }));
}

function Websites({ onOpenService }: { onOpenService: (name: string) => void }) {
  const browser = usePoll(fetchBrowser, []);
  if (!browser) return null;
  if (!browser.connected && browser.websites.length === 0) {
    return (
      <p className="subtle">
        Connect your browser (Firefox, Chrome, Edge or Brave) from the welcome guide in About to see websites and tabs.
        The companion shares only host names and server addresses, and only with this app.
      </p>
    );
  }
  return (
    <ul className="plain-list" role="list">
      {browser.websites.map((w) => (
        <WebsiteRow key={w.site} w={w} onOpenService={onOpenService} />
      ))}
    </ul>
  );
}

function WebsiteRow({ w, onOpenService }: { w: WebsiteSummary; onOpenService: (name: string) => void }) {
  const tabs = w.openTabs ? `${w.openTabs} open ${w.openTabs === 1 ? "tab" : "tabs"}` : "No open tab";
  const third = w.thirdParty.length;
  return (
    <li className="plain-row website">
      <span className="plain-main">
        <span className="app-name">
          {w.service ? `${w.service} · ${w.site}` : w.site}
        </span>
        <span className="subtle">
          {tabs} · {w.requests.toLocaleString()} requests{w.cached ? ` (${w.cached.toLocaleString()} from cache)` : ""} ·{" "}
          {third} other {third === 1 ? "site" : "sites"} contacted
        </span>
        {third > 0 && (
          <span className="subtle hosts">
            {w.thirdParty
              .slice(0, 8)
              .map((h) => (h.service ? `${h.host} (${h.service})` : h.host))
              .join(", ")}
            {third > 8 ? `, and ${third - 8} more` : ""}
          </span>
        )}
      </span>
      <span className="app-rates">
        <span className="figure">{w.measuredBytes ? formatBytes(w.measuredBytes) : "—"}</span>
        <span className="subtle">
          {w.measuredBytes ? "measured, recent connections" : "no traffic of its own measured"}
        </span>
        {w.sharedBytes > 0 && <span className="subtle">+ {formatBytes(w.sharedBytes)} shared with other sites</span>}
        {w.service && (
          <button type="button" className="link" onClick={() => onOpenService(w.service!)}>
            Open {w.service}
          </button>
        )}
      </span>
    </li>
  );
}

export function Services({ appName, onOpenService }: { appName: (id: string) => string; onOpenService: (name: string) => void }) {
  const services = usePoll(fetchServices, []);
  return (
    <>
      <header className="page-header">
        <h1 tabIndex={-1}>Services</h1>
        <p className="subtle">Websites and online services used while Trinetra was open</p>
      </header>
      <div className="columns">
        <section>
          <h2 className="list-title">Identified on the network</h2>
          <RankedList
            rows={serviceRows(services ?? [], appName, onOpenService)}
            empty="No traffic recorded yet."
          />
        </section>
        <section>
          <h2 className="list-title">Websites in your browsers</h2>
          <Websites onOpenService={onOpenService} />
        </section>
      </div>
    </>
  );
}

export function ServicePage({ name, appName, onOpenApp }: { name: string; appName: (id: string) => string; onOpenApp: (id: string) => void }) {
  const d: ServiceDetail | null | undefined = usePoll(() => fetchServiceDetail(name), [name]);
  if (d === undefined) return <p className="subtle">Loading…</p>;
  if (d === null)
    return (
      <>
        <h1 tabIndex={-1}>{serviceLabel(name)}</h1>
        <p className="subtle">No traffic for this service in the history window.</p>
      </>
    );
  return (
    <>
      <header className="page-header">
        <h1 tabIndex={-1}>{serviceLabel(name)}</h1>
        <p className="subtle">
          {name === "*shared"
            ? "Traffic to addresses that several services or websites used at the same time. It isn’t divided between them, because the split can’t be measured."
            : name
              ? `${CONFIDENCE[d.service.confidence]}. This shows contact with ${name} servers, not what was done there.`
              : "Connections for which no server name, DNS answer or browser report was seen, for example because of encrypted DNS or Encrypted Client Hello."}
        </p>
      </header>
      <div className="rates">
        <div className="rate">
          <span className="rate-label">Downloaded</span>
          <span className="rate-value">{formatBytes(d.service.bytesIn)}</span>
        </div>
        <div className="rate">
          <span className="rate-label">Uploaded</span>
          <span className="rate-value">{formatBytes(d.service.bytesOut)}</span>
        </div>
      </div>
      <div className="columns">
        <section>
          <h2 className="list-title">Apps</h2>
          <RankedList
            rows={d.apps.map(([id, bytes]) => ({ key: id, title: appName(id), subtitle: "", bytes, onOpen: () => onOpenApp(id) }))}
            empty="No app recorded."
          />
        </section>
        <section>
          <h2 className="list-title">Networks serving it</h2>
          <RankedList rows={networkRows(d.networks, appName).map((r) => ({ ...r, subtitle: "Autonomous system" }))} empty="No network recorded." />
        </section>
      </div>
      {d.websites.length > 0 && (
        <section>
          <h2 className="list-title">In Firefox</h2>
          <ul className="plain-list" role="list">
            {d.websites.map((w) => (
              <WebsiteRow key={w.site} w={w} onOpenService={() => {}} />
            ))}
          </ul>
        </section>
      )}
    </>
  );
}

export function Networks({ appName }: { appName: (id: string) => string }) {
  const networks = usePoll(fetchNetworks, []);
  return (
    <>
      <header className="page-header">
        <h1 tabIndex={-1}>Networks</h1>
        <p className="subtle">
          Autonomous systems that host or carry your traffic, from the bundled DB-IP Lite database. A network operator is
          not the service you used: a video can be served from your ISP’s network.
        </p>
      </header>
      <RankedList rows={networkRows(networks ?? [], appName)} empty="No traffic recorded yet." />
    </>
  );
}

const time = (unix: number) => new Date(unix * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });

export function History({ appName }: { appName: (id: string) => string }) {
  const [version, setVersion] = useState(0);
  const [confirming, setConfirming] = useState(false);
  const h: HistorySnapshot | undefined = usePoll(fetchHistory, [version], 5000);
  if (!h) return <p className="subtle">Loading…</p>;
  const periods = [...h.periods].reverse().filter((p) => total(p) > 0);
  const max = Math.max(1, ...periods.map(total));
  return (
    <>
      <header className="page-header">
        <h1 tabIndex={-1}>History</h1>
        <p className="subtle">
          What happened while Trinetra was running, in {h.bucketSeconds / 60}-minute periods. Saved only on
          this computer, as totals per app, service and network — never individual connections or addresses.
        </p>
      </header>
      <label className="setting">
        Keep history for{" "}
        <select
          value={h.retentionHours}
          onChange={(e) => setHistoryRetention(Number(e.target.value)).then(() => setVersion((v) => v + 1))}
        >
          {[1, 6, 24, 72].map((n) => (
            <option key={n} value={n}>
              {n === 1 ? "1 hour" : n === 72 ? "3 days" : `${n} hours`}
            </option>
          ))}
        </select>
        {confirming ? (
          <>
            <button
              type="button"
              className="action danger"
              onClick={() => deleteHistory().then(() => (setConfirming(false), setVersion((v) => v + 1)))}
            >
              Delete all history
            </button>
            <button type="button" className="link" onClick={() => setConfirming(false)}>
              Cancel
            </button>
          </>
        ) : (
          <button type="button" className="link" onClick={() => setConfirming(true)}>
            Delete all history…
          </button>
        )}
      </label>
      {periods.length === 0 ? (
        <p className="subtle">Nothing recorded yet.</p>
      ) : (
        <ul className="plain-list" role="list">
          {periods.map((p) => (
            <li key={p.start} className="plain-row period">
              <span className="plain-main">
                <span className="app-name">
                  {time(p.start)} – {time(p.start + h.bucketSeconds)}
                </span>
                <span className="subtle">
                  {p.topApps.map(([a, b]) => `${appName(a)} ${formatBytes(b)}`).join(" · ") || "No app traffic"}
                </span>
                {p.topServices.length > 0 && (
                  <span className="subtle">{p.topServices.map(([s, b]) => `${s} ${formatBytes(b)}`).join(" · ")}</span>
                )}
                <span className="bar">
                  <span className="fill" style={{ width: `${Math.max(1.5, (total(p) / max) * 100)}%` }} />
                </span>
              </span>
              <span className="app-rates">
                <span className="figure">{formatBytes(total(p))}</span>
                <span className="subtle">
                  ↓ {formatBytes(p.bytesIn)} · ↑ {formatBytes(p.bytesOut)}
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
