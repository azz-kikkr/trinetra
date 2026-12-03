// Glance flyout page (rendered in the "flyout" window, index.html#/flyout). OWNER: UX workstream.
// With `pinned=1` in the hash it is the pinned floating widget: compact, no Quit or Pin.
import { useEffect, useRef, useState } from "react";
import { fetchIcon, formatBytes, formatRate, friendlyInterface, setPaused } from "../api";
import { fetchGlance, type GlanceApp, type GlanceSummary } from "./api";
import { sparkPath, startOfTodayUnix, useLivePoll } from "./live";
import { openMain, quitApp, setHud, setWidget } from "./platform";

const pinned = /[?&]pinned=1/.test(window.location.hash);

function appLabel(a: GlanceApp): string {
  if (a.kind === "unattributed") return "Unidentified apps";
  if (a.kind === "system") return "System traffic";
  return a.name.replace(/\.exe(\.old\.\d+)?$/i, "");
}

/** Rolling 60 s graph: download filled above, upload as a line. */
export function MinuteGraph({ points, height = 56 }: { points: [number, number][]; height?: number }) {
  const W = 240;
  const max = Math.max(1, ...points.map(([i, o]) => Math.max(i, o)));
  const down = sparkPath(points, 0, W, height, max, 60);
  const up = sparkPath(points, 1, W, height, max, 60);
  const off = 60 - points.length;
  const x0 = ((off / 59) * W).toFixed(1);
  return (
    <figure className="glance-graph">
      <svg
        viewBox={`0 0 ${W} ${height}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={`Last minute: download and upload, peak ${formatRate(max)}`}
      >
        {down && <path className="area in" d={`${down} L${W},${height} L${x0},${height} Z`} />}
        <path className="line in" d={down} vectorEffect="non-scaling-stroke" />
        <path className="line out" d={up} vectorEffect="non-scaling-stroke" />
      </svg>
      <figcaption aria-hidden="true">
        <span>1 min</span>
        <span>peak {formatRate(max)}</span>
        <span>now</span>
      </figcaption>
    </figure>
  );
}

function useIcons(apps: GlanceApp[]) {
  const [icons, setIcons] = useState<Record<string, string>>({});
  const asked = useRef(new Set<string>());
  useEffect(() => {
    for (const a of apps) {
      const k = a.iconKey;
      if (!k || asked.current.has(k) || asked.current.size > 64) continue;
      asked.current.add(k);
      fetchIcon(k)
        .then((url) => url && setIcons((m) => ({ ...m, [k]: url })))
        .catch(() => {});
    }
  }, [apps]);
  return icons;
}

function status(g: GlanceSummary): string {
  if (g.state === "failed") return g.message ?? "Capture isn’t running";
  if (g.state === "starting") return "Starting…";
  if (g.paused) return "Monitoring paused — nothing is recorded";
  return g.interface ? `Monitoring ${friendlyInterface(g.interface)}` : "Monitoring";
}

export default function Flyout() {
  const live = useLivePoll(() => fetchGlance(startOfTodayUnix()), [], 1000);
  const g = live.value;
  const icons = useIcons(g?.topApps ?? []);
  const [note, setNote] = useState<string | null>(null);
  const tell = (ok: boolean, what: string) => setNote(ok ? null : `${what} isn’t available in this build.`);

  useEffect(() => {
    document.title = pinned ? "Trinetra widget" : "Trinetra Glance";
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && !pinned && window.blur();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const paused = g?.paused ?? false;
  const unknown = !g || g.state !== "running" || paused;
  return (
    <main className={pinned ? "glance glance-pinned" : "glance"} aria-label="Trinetra Glance">
      <header className="glance-head" data-tauri-drag-region={pinned || undefined}>
        <span className={paused || g?.state !== "running" ? "pulse paused" : "pulse"} aria-hidden="true" />
        <span className="glance-status" role="status">
          {g ? status(g) : live.error ? "The monitoring service isn’t responding" : "Loading…"}
        </span>
      </header>

      <section className="glance-rates" aria-label="Current rates">
        <div>
          <span className="rate-label">
            <span className="dot in" aria-hidden="true" />
            Download
          </span>
          <span className="glance-rate">{unknown ? "—" : formatRate(g!.rateIn)}</span>
        </div>
        <div>
          <span className="rate-label">
            <span className="dot out" aria-hidden="true" />
            Upload
          </span>
          <span className="glance-rate">{unknown ? "—" : formatRate(g!.rateOut)}</span>
        </div>
      </section>

      {g && <MinuteGraph points={g.timeline} height={pinned ? 40 : 56} />}

      {!pinned && (
        <section aria-label="Most active apps">
          <h2 className="glance-title">Active now</h2>
          {g && g.topApps.length > 0 ? (
            <ul className="glance-apps" role="list">
              {g.topApps.map((a) => (
                <li key={a.id}>
                  {a.iconKey && icons[a.iconKey] ? (
                    <img src={icons[a.iconKey]} alt="" width={18} height={18} />
                  ) : (
                    <span className="glance-icon" aria-hidden="true" />
                  )}
                  <span className="glance-app">{appLabel(a)}</span>
                  <span className="glance-app-rate">
                    ↓ {formatRate(a.rateIn)} · ↑ {formatRate(a.rateOut)}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="subtle">{paused ? "Paused." : "No app is using the network."}</p>
          )}
        </section>
      )}

      {g && (
        <p className="glance-today">
          Today <strong>{formatBytes(g.todayIn + g.todayOut)}</strong>
          <span className="subtle">
            {" "}
            ↓ {formatBytes(g.todayIn)} · ↑ {formatBytes(g.todayOut)}
          </span>
        </p>
      )}

      <nav className="glance-actions" aria-label="Glance actions">
        <button type="button" onClick={() => openMain("metro").then((ok) => tell(ok, "Opening Trinetra"))}>
          Open Metro
        </button>
        <button type="button" onClick={() => openMain("river").then((ok) => tell(ok, "Opening Trinetra"))}>
          Open River
        </button>
        {g && g.state === "running" && (
          <button
            type="button"
            aria-pressed={paused}
            onClick={() =>
              setPaused(!paused)
                .then(live.refresh)
                .catch(() => setNote("Couldn’t change monitoring."))
            }
          >
            {paused ? "Resume monitoring" : "Pause monitoring"}
          </button>
        )}
        {!pinned && (
          <>
            <button type="button" onClick={() => setWidget(true).then((ok) => tell(ok, "The pinned widget"))}>
              Pin widget
            </button>
            <button type="button" onClick={() => setHud(true).then((ok) => tell(ok, "The HUD"))}>
              Show HUD
            </button>
            <button type="button" className="glance-quit" onClick={() => quitApp().then((ok) => tell(ok, "Quit"))}>
              Quit
            </button>
          </>
        )}
        {pinned && (
          <button type="button" onClick={() => setWidget(false).then((ok) => tell(ok, "Unpinning"))}>
            Unpin
          </button>
        )}
      </nav>
      {note && (
        <p className="subtle" role="alert">
          {note}
        </p>
      )}
    </main>
  );
}
