// Bandwidth history from the operating system's interface counters (vnStat-style). Kept apart
// from the packet-capture history below it: the two are measured differently and never added.
import { useEffect, useMemo, useState } from "react";
import { formatBytes } from "../api";
import {
  acctExportCsv,
  acctReport,
  acctSetAutostart,
  acctSetEnabled,
  acctSetRetention,
  acctSettings,
  periodTotal,
  type AcctPeriod,
  type AcctReport,
  type AcctSettings,
  type Granularity,
} from "./acctApi";

type Preset = "today" | "yesterday" | "7d" | "30d" | "12m" | "5y" | "custom";
const PRESETS: { id: Preset; label: string; view: Granularity }[] = [
  { id: "today", label: "Today", view: "hour" },
  { id: "yesterday", label: "Yesterday", view: "hour" },
  { id: "7d", label: "7 days", view: "day" },
  { id: "30d", label: "30 days", view: "day" },
  { id: "12m", label: "12 months", view: "month" },
  { id: "5y", label: "5 years", view: "year" },
  { id: "custom", label: "Custom", view: "day" },
];
const VIEWS: { id: Granularity; label: string }[] = [
  { id: "fivemin", label: "5 min" },
  { id: "hour", label: "Hour" },
  { id: "day", label: "Day" },
  { id: "week", label: "Week" },
  { id: "month", label: "Month" },
  { id: "year", label: "Year" },
];

const sec = (d: Date) => Math.floor(d.getTime() / 1000);
function midnight(daysAgo = 0): Date {
  const d = new Date();
  d.setHours(0, 0, 0, 0);
  d.setDate(d.getDate() - daysAgo);
  return d;
}
const isoDay = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
function parseDay(s: string): Date | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  return m ? new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])) : null;
}

function range(p: Preset, customFrom: string, customTo: string): [number, number] {
  const now = Math.floor(Date.now() / 1000) + 1;
  switch (p) {
    case "today":
      return [sec(midnight()), now];
    case "yesterday":
      return [sec(midnight(1)), sec(midnight())];
    case "7d":
      return [sec(midnight(6)), now];
    case "30d":
      return [sec(midnight(29)), now];
    case "12m": {
      const d = midnight();
      d.setDate(1);
      d.setMonth(d.getMonth() - 11);
      return [sec(d), now];
    }
    case "5y": {
      const d = midnight();
      d.setMonth(0, 1);
      d.setFullYear(d.getFullYear() - 4);
      return [sec(d), now];
    }
    case "custom": {
      const f = parseDay(customFrom) ?? midnight(6);
      const t = parseDay(customTo) ?? midnight();
      t.setDate(t.getDate() + 1); // the end day is included
      return [sec(f), Math.max(sec(f) + 1, Math.min(now, sec(t)))];
    }
  }
}

function label(p: AcctPeriod, view: Granularity): string {
  const d = new Date(p.start * 1000);
  switch (view) {
    case "fivemin":
    case "hour":
      return d.toLocaleString(undefined, { weekday: "short", hour: "numeric", minute: "2-digit" });
    case "day":
      return d.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" });
    case "week":
      return `Week of ${d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" })}`;
    case "month":
      return d.toLocaleDateString(undefined, { month: "long", year: "numeric" });
    case "year":
      return String(d.getFullYear());
  }
}

const STATE_TEXT: Record<string, string> = {
  measured: "measured",
  partial: "partly measured",
  recovered: "recovered from system counters (timing estimated)",
  unavailable: "not recorded",
};

/** Bars: measured traffic solid, recovered traffic hatched, unrecorded periods as a faint stub. */
function Chart({ r, view }: { r: AcctReport; view: Granularity }) {
  const W = 720;
  const H = 120;
  const n = Math.max(1, r.periods.length);
  const max = Math.max(1, ...r.periods.map(periodTotal));
  const bw = W / n;
  return (
    <figure className="acct-chart">
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" role="img" aria-label={`Traffic per ${view}, peak ${formatBytes(max)}`}>
        <defs>
          <pattern id="acct-hatch" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <rect width="2" height="4" className="acct-hatch" />
          </pattern>
        </defs>
        {r.periods.map((p, i) => {
          const x = i * bw + Math.min(1, bw * 0.1);
          const w = Math.max(0.5, bw - Math.min(2, bw * 0.2));
          const meas = ((p.rx + p.tx) / max) * (H - 2);
          const rec = ((p.recRx + p.recTx) / max) * (H - 2);
          return (
            <g key={p.start}>
              <title>
                {`${label(p, view)}: ↓ ${formatBytes(p.rx + p.recRx)} · ↑ ${formatBytes(p.tx + p.recTx)} — ${STATE_TEXT[p.state]}`}
              </title>
              {p.state === "unavailable" ? (
                <rect x={x} y={H - 2} width={w} height={2} className="acct-none" />
              ) : (
                <>
                  <rect x={x} y={H - meas} width={w} height={meas} className="acct-measured" />
                  {rec > 0 && <rect x={x} y={H - meas - rec} width={w} height={rec} fill="url(#acct-hatch)" className="acct-recovered" />}
                </>
              )}
            </g>
          );
        })}
      </svg>
      <figcaption className="subtle">
        <span className="acct-key measured" /> measured <span className="acct-key recovered" /> recovered while Trinetra
        wasn’t sampling <span className="acct-key none" /> not recorded · peak bar {formatBytes(max)}
      </figcaption>
    </figure>
  );
}

function Settings({ s, onChange }: { s: AcctSettings; onChange: () => void }) {
  const [err, setErr] = useState<string | null>(null);
  const run = (p: Promise<unknown>) => p.then(onChange, (e) => setErr(String(e)));
  const r = s.retention;
  return (
    <details className="acct-settings">
      <summary>Recording settings</summary>
      <label className="setting">
        <input type="checkbox" checked={s.status.enabled} onChange={(e) => run(acctSetEnabled(e.target.checked))} /> Record
        bandwidth from the interface counters (light: one reading every 15 s; keeps working when detailed capture is
        paused)
      </label>
      <label className="setting">
        <input type="checkbox" checked={s.autostart} onChange={(e) => run(acctSetAutostart(e.target.checked))} /> Start
        Trinetra at login, in the tray (for your account only; no administrator rights)
      </label>
      {s.autostartError && <p className="notice">Start at login: {s.autostartError}</p>}
      {r && (
        <label className="setting">
          Keep 5-minute detail for{" "}
          <select value={r.fiveMinDays} onChange={(e) => run(acctSetRetention({ ...r, fiveMinDays: Number(e.target.value) }))}>
            {[1, 7, 14, 31].map((d) => (
              <option key={d} value={d}>{`${d} ${d === 1 ? "day" : "days"}`}</option>
            ))}
          </select>
          , hourly for{" "}
          <select value={r.hourDays} onChange={(e) => run(acctSetRetention({ ...r, hourDays: Number(e.target.value) }))}>
            {[31, 90, 180, 366].map((d) => (
              <option key={d} value={d}>{`${d} days`}</option>
            ))}
          </select>
          , daily for{" "}
          <select value={r.dayDays} onChange={(e) => run(acctSetRetention({ ...r, dayDays: Number(e.target.value) }))}>
            {[366, 730, 1826, 3660].map((d) => (
              <option key={d} value={d}>{`${Math.round(d / 365)} ${d < 500 ? "year" : "years"}`}</option>
            ))}
          </select>
          ; monthly totals are kept indefinitely.
        </label>
      )}
      <p className="subtle">
        {s.status.lastSample ? `Last reading ${new Date(s.status.lastSample * 1000).toLocaleTimeString()}. ` : ""}
        Database {formatBytes(s.status.databaseBytes)}.{s.status.rejected > 0 ? ` ${s.status.rejected} implausible readings discarded.` : ""}
      </p>
      {(err || s.status.error) && <p className="notice">{err ?? s.status.error}</p>}
    </details>
  );
}

export default function Bandwidth() {
  const [preset, setPreset] = useState<Preset>("today");
  const [view, setView] = useState<Granularity>("hour");
  const [iface, setIface] = useState<string | null>(null);
  const [customFrom, setCustomFrom] = useState(isoDay(midnight(6)));
  const [customTo, setCustomTo] = useState(isoDay(midnight()));
  const [report, setReport] = useState<AcctReport | null>(null);
  const [settings, setSettings] = useState<AcctSettings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [exported, setExported] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [from, to] = useMemo(() => range(preset, customFrom, customTo), [preset, customFrom, customTo, tick]);
  const request = { from, to, granularity: view, interface: iface };

  useEffect(() => {
    let live = true;
    acctReport(request).then(
      (r) => live && (setReport(r), setError(null)),
      (e) => live && setError(String(e)),
    );
    acctSettings().then((s) => live && setSettings(s), () => {});
    return () => {
      live = false;
    };
  }, [from, to, view, iface]);

  // refresh while visible (readings arrive every 15 s)
  useEffect(() => {
    const t = setInterval(() => document.visibilityState === "visible" && setTick((n) => n + 1), 30_000);
    return () => clearInterval(t);
  }, []);

  const choose = (p: Preset) => {
    setPreset(p);
    setView(PRESETS.find((x) => x.id === p)!.view);
  };
  const t = report?.total;
  const recovered = t ? t.recRx + t.recTx : 0;
  return (
    <section className="acct" aria-labelledby="acct-title">
      <h2 id="acct-title" className="acct-title">Bandwidth</h2>
      <p className="subtle">
        From your system’s interface counters — every byte each interface sent or received, whatever the app. It
        doesn’t depend on packet capture and isn’t added to the detailed history below.
      </p>
      <div className="acct-controls">
        <div className="segmented" role="radiogroup" aria-label="Period">
          {PRESETS.map((p) => (
            <button key={p.id} type="button" role="radio" aria-checked={preset === p.id} onClick={() => choose(p.id)}>
              {p.label}
            </button>
          ))}
        </div>
        <div className="segmented" role="radiogroup" aria-label="View by">
          {VIEWS.map((v) => (
            <button key={v.id} type="button" role="radio" aria-checked={view === v.id} onClick={() => setView(v.id)}>
              {v.label}
            </button>
          ))}
        </div>
        <label className="acct-iface">
          <span className="subtle">Interface</span>{" "}
          <select value={iface ?? ""} onChange={(e) => setIface(e.target.value || null)}>
            <option value="">Internet (estimate: physical interfaces)</option>
            {report?.interfaces.map((i) => (
              <option key={i.id} value={i.id}>
                {i.name} — {i.kind === "physical" ? "physical" : i.kind === "tunnel" ? "VPN / tunnel" : "virtual"}
              </option>
            ))}
          </select>
        </label>
        {preset === "custom" && (
          <span className="acct-dates">
            <input type="date" value={customFrom} max={customTo} onChange={(e) => setCustomFrom(e.target.value)} aria-label="From" />
            {" – "}
            <input type="date" value={customTo} min={customFrom} onChange={(e) => setCustomTo(e.target.value)} aria-label="To" />
          </span>
        )}
      </div>
      {error && <p className="notice">{error}</p>}
      {report && t && (
        <>
          <div className="acct-figures">
            <div>
              <span className="rate-label">
                <span className="dot in" aria-hidden="true" /> Download
              </span>
              <span className="acct-figure">{formatBytes(t.rx + t.recRx)}</span>
            </div>
            <div>
              <span className="rate-label">
                <span className="dot out" aria-hidden="true" /> Upload
              </span>
              <span className="acct-figure">{formatBytes(t.tx + t.recTx)}</span>
            </div>
            <div>
              <span className="rate-label">Total</span>
              <span className="acct-figure">{formatBytes(periodTotal(t))}</span>
            </div>
            {report.peak && (
              <div>
                <span className="rate-label">Busiest {report.granularity === "fivemin" ? "5 minutes" : report.granularity}</span>
                <span className="acct-figure small">{formatBytes(periodTotal(report.peak))}</span>
                <span className="subtle">{label(report.peak, report.granularity)}</span>
              </div>
            )}
          </div>
          {recovered > 0 && (
            <p className="subtle">
              {formatBytes(recovered)} of this was recovered from the system counters while Trinetra wasn’t sampling.
            </p>
          )}
          {report.periods.every((p) => p.state === "unavailable") ? (
            <p className="subtle">
              Nothing recorded in this period
              {report.recordingSince ? ` (recording began ${new Date(report.recordingSince * 1000).toLocaleDateString()})` : ""}.
            </p>
          ) : (
            <Chart r={report} view={report.granularity} />
          )}
          {report.notes.map((n) => (
            <p key={n} className="subtle">
              {n}
            </p>
          ))}
          <div className="acct-actions">
            <button
              type="button"
              className="link"
              onClick={() =>
                acctExportCsv(request).then(
                  (p) => setExported(p ? `Saved to ${p}` : null),
                  (e) => setExported(String(e)),
                )
              }
            >
              Export CSV…
            </button>
            {exported && <span className="subtle">{exported}</span>}
          </div>
        </>
      )}
      {settings && <Settings s={settings} onChange={() => acctSettings().then(setSettings, () => {})} />}
    </section>
  );
}
