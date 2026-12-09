import type { NowSnapshot, Summary } from "./api";
import { fetchSummary, formatBytes, formatRate, friendlyInterface, startOfToday } from "./api";
import { AppRow, displayName, rateOf, totalOf, useStableRanking } from "./apps";
import { networkRows, RankedList, serviceRows, usePoll } from "./Sections";
import { text } from "./platform";

interface Props {
  snapshot: NowSnapshot;
  icons: Record<string, string>;
  appName: (id: string) => string;
  onOpenApp: (id: string) => void;
  onOpenService: (name: string) => void;
}

function summary(s: NowSnapshot, ranked: NowSnapshot["apps"]): string {
  if (s.paused) return "Monitoring is paused. Nothing is being recorded.";
  if (s.state === "starting") return "Starting to monitor your network connection…";
  if (s.state === "failed") return "Network activity can’t be shown right now.";
  const active = ranked.filter((a) => rateOf(a) > 0);
  if (active.length === 0) return "Nothing is using the network right now.";
  const top = active.find((a) => a.kind === "process");
  const count = `${active.length} ${active.length === 1 ? "app is" : "apps are"} using the network`;
  return top ? `${count}. ${displayName(top)} is using the most.` : `${count}.`;
}

const SPAN = 120; // seconds shown

function Timeline({ points }: { points: [number, number][] }) {
  const W = 600;
  const H = 120;
  const offset = SPAN - points.length;
  const max = Math.max(1, ...points.map(([i, o]) => Math.max(i, o)));
  const x = (k: number) => (((offset + k) / (SPAN - 1)) * W).toFixed(1);
  const y = (v: number) => (H - (v / max) * (H - 8)).toFixed(1);
  const line = (idx: 0 | 1) =>
    points.map((p, k) => `${k === 0 ? "M" : "L"}${x(k)},${y(p[idx])}`).join(" ");
  const area = (idx: 0 | 1) =>
    points.length > 1 ? `${line(idx)} L${x(points.length - 1)},${H} L${x(0)},${H} Z` : "";
  return (
    <figure className="timeline">
      <svg
        viewBox={`0 0 ${W} ${H}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={`Download and upload over the last two minutes, peaking at ${formatRate(max)}.`}
      >
        <path className="area in" d={area(0)} />
        <path className="area out" d={area(1)} />
        <path className="line in" d={line(0)} vectorEffect="non-scaling-stroke" />
        <path className="line out" d={line(1)} vectorEffect="non-scaling-stroke" />
      </svg>
      <figcaption aria-hidden="true">
        <span>2 min ago</span>
        <span>Peak {formatRate(max)}</span>
        <span>Now</span>
      </figcaption>
    </figure>
  );
}

export function Rate({ label, dir, rate, total }: { label: string; dir: "in" | "out"; rate: number; total: number }) {
  return (
    <div className="rate">
      <span className="rate-label">
        <span className={`dot ${dir}`} aria-hidden="true" />
        {label}
      </span>
      <span className="rate-value">{formatRate(rate)}</span>
      <span className="subtle">{formatBytes(total)} since opening</span>
    </div>
  );
}

export function CaptureNotice({ s }: { s: NowSnapshot }) {
  if (s.state !== "failed") return null;
  return (
    <div className="notice" role="alert">
      <p>{s.message}</p>
      <p className="subtle">{text.captureNotice}</p>
    </div>
  );
}

const clock = (t: number) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

/**
 * Recording gaps: shown while one is open and for 30 minutes after it closes, so a network or VPN
 * change never silently drops traffic. Interface totals (accounting) keep counting through them.
 */
export function GapNotice({ s }: { s: NowSnapshot }) {
  const gaps = s.captureGaps ?? [];
  const now = Date.now() / 1000;
  const open = gaps.find((g) => g.to === null);
  const recent = gaps.filter((g) => g.to !== null && now - g.to < 1800);
  if (!open && recent.length === 0) return null;
  const last = recent[recent.length - 1];
  return (
    <div className={open ? "gap-notice open" : "gap-notice"} role="status">
      {open ? (
        <>
          <strong>Not recording since {clock(open.from)}</strong>
          <span>{open.reason}. Trinetra resumes on its own.</span>
        </>
      ) : (
        <>
          <strong>
            {recent.length === 1 ? "Gap" : `${recent.length} gaps`}: {clock(last.from)}–{clock(last.to!)}
          </strong>
          <span>
            {last.reason}
            {last.resumedOn ? `; recording on ${last.resumedOn}` : ""}. Apps and services weren’t recorded in{" "}
            {recent.length === 1 ? "that period" : "those periods"}; interface totals were.
          </span>
        </>
      )}
    </div>
  );
}

/** Hourly bars for today: download above the axis, upload below, so both read at a glance. */
function HourlyBars({ hourly }: { hourly: Summary["hourly"] }) {
  const start = startOfToday();
  const hours = Array.from({ length: 24 }, (_, h) => hourly.find(([t]) => t === start + h * 3600) ?? [0, 0, 0]);
  const max = Math.max(1, ...hours.map(([, i, o]) => Math.max(i, o)));
  const now = new Date().getHours();
  const W = 24 * 20;
  const H = 70;
  return (
    <figure className="hourly">
      <svg
        viewBox={`0 0 ${W} ${H * 2 + 4}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={`Traffic per hour today. Busiest hour: ${formatBytes(Math.max(...hours.map(([, i, o]) => i + o)))}.`}
      >
        {hours.map(([, i, o], h) => (
          <g key={h} opacity={h > now ? 0.25 : 1}>
            <rect className="in" x={h * 20 + 3} width={14} y={H - (i / max) * H} height={(i / max) * H} />
            <rect className="out" x={h * 20 + 3} width={14} y={H + 4} height={(o / max) * H} />
          </g>
        ))}
      </svg>
      <figcaption aria-hidden="true">
        <span>Midnight</span>
        <span>Noon</span>
        <span>Midnight</span>
      </figcaption>
    </figure>
  );
}

function Figure({ label, value, note }: { label: string; value: string; note: string }) {
  return (
    <div className="rate">
      <span className="rate-label">{label}</span>
      <span className="rate-value small">{value}</span>
      <span className="subtle">{note}</span>
    </div>
  );
}

const share = (part: number, whole: number) => (whole > 0 ? `${Math.round((part / whole) * 100)}% of today’s traffic` : "No traffic yet");

export default function Now({ snapshot: s, icons, appName, onOpenApp, onOpenService }: Props) {
  const today = usePoll(() => fetchSummary(startOfToday()), [], 5000);
  const live = useStableRanking(
    s.apps.filter((a) => rateOf(a) > 0 || totalOf(a) > 0),
    rateOf,
    totalOf,
  );
  const maxRate = Math.max(1, ...live.map(rateOf));
  const total = today ? today.bytesIn + today.bytesOut : 0;
  const knownApps = new Map(today?.appNames ?? []);
  const nameOf = (id: string) => (s.apps.some((a) => a.id === id) ? appName(id) : (knownApps.get(id) ?? appName(id)));
  const topService = today?.services.find((x) => x.name);

  return (
    <>
      <header className="page-header">
        <h1 tabIndex={-1}>Overview</h1>
        <p className="subtle">
          {new Date().toLocaleDateString([], { weekday: "long", month: "long", day: "numeric" })}
          {s.interface && !s.paused ? ` · Monitoring ${friendlyInterface(s.interface)}` : ""}
        </p>
      </header>

      <p className="summary">
        {summary(s, live)}
        {today &&
          total > 0 &&
          ` Today: ${formatBytes(total)}.${
            topService
              ? ` Largest identified service: ${topService.name} (${formatBytes(topService.bytesIn + topService.bytesOut)}).`
              : ""
          }`}
      </p>
      <CaptureNotice s={s} />
      {s.historyError && <p className="notice">{s.historyError}</p>}

      <div className="figures">
        <div className="rate">
          <span className="rate-label">Right now</span>
          <span className="rate-value small">
            ↓ {formatRate(s.bandwidth.rateIn)} · ↑ {formatRate(s.bandwidth.rateOut)}
          </span>
          <span className="subtle">Download · upload</span>
        </div>
        <Figure label="Today" value={formatBytes(total)} note={today ? `↓ ${formatBytes(today.bytesIn)} · ↑ ${formatBytes(today.bytesOut)}` : ""} />
        <Figure
          label={text.system}
          value={formatBytes(today?.windowsBytes ?? 0)}
          note={share(today?.windowsBytes ?? 0, total)}
        />
        <Figure
          label="App not identified"
          value={formatBytes(today?.unattributedAppBytes ?? 0)}
          note={share(today?.unattributedAppBytes ?? 0, total)}
        />
        <Figure
          label="Service not identified"
          value={formatBytes(today?.unidentifiedServiceBytes ?? 0)}
          note={share(today?.unidentifiedServiceBytes ?? 0, total)}
        />
      </div>

      {today && <HourlyBars hourly={today.hourly} />}

      <div className="columns three">
        <section className="stack">
          <h2 className="list-title">Services today</h2>
          <RankedList
            rows={serviceRows((today?.services ?? []).slice(0, 8), nameOf, onOpenService)}
            empty="Nothing recorded today."
          />
        </section>
        <section className="stack">
          <h2 className="list-title">Apps right now</h2>
          {live.length === 0 ? (
            <p className="subtle">No app has used the network since monitoring started.</p>
          ) : (
            <ul className="app-list" role="list">
              {live.slice(0, 8).map((a) => (
                <AppRow
                  key={a.id}
                  app={a}
                  icon={a.iconKey ? icons[a.iconKey] : undefined}
                  share={rateOf(a) > 0 ? rateOf(a) / maxRate : 0}
                  onOpen={onOpenApp}
                />
              ))}
            </ul>
          )}
        </section>
        <section className="stack">
          <h2 className="list-title">Networks today</h2>
          <RankedList rows={networkRows((today?.networks ?? []).slice(0, 8), nameOf)} empty="Nothing recorded today." />
        </section>
      </div>

      <footer className="footnote">
        Each view counts every byte once: services, apps and networks are different ways of dividing the same traffic.
        App identification: {s.attribution}. Service identification: {s.serviceIdentification}.
      </footer>
    </>
  );
}
