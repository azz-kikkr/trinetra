// Glance flyout page (rendered in the "flyout" window, index.html#/flyout). OWNER: UX workstream.
// With `pinned=1` in the hash it is the pinned floating widget: compact, no Quit or Pin.
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { invoke } from "@tauri-apps/api/core";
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
export function MinuteGraph({ points, height = 44 }: { points: [number, number][]; height?: number }) {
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
      // the backend extracts icons in the background: ask again later if it hasn't yet
      const retry = () => setTimeout(() => asked.current.delete(k), 3000);
      fetchIcon(k)
        .then((url) => (url ? setIcons((m) => ({ ...m, [k]: url })) : retry()))
        .catch(retry);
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

/** Small icon button with a tooltip; the label is also its accessible name. */
function Act({ label, onClick, pressed, children }: { label: string; onClick: () => void; pressed?: boolean; children: ReactNode }) {
  return (
    <button type="button" className="glance-act" title={label} aria-label={label} aria-pressed={pressed} onClick={onClick}>
      <svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true">
        {children}
      </svg>
    </button>
  );
}

/** The window follows the content's height (the backend keeps it on screen). */
function useFitWindow(ref: RefObject<HTMLElement | null>) {
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    let last = 0;
    const fit = () => {
      const h = Math.ceil(el.getBoundingClientRect().height);
      if (Math.abs(h - last) > 1) {
        last = h;
        invoke("glance_fit", { height: h }).catch(() => {});
      }
    };
    const ro = new ResizeObserver(fit);
    ro.observe(el);
    fit();
    return () => ro.disconnect();
  }, [ref]);
}

export default function Flyout() {
  const root = useRef<HTMLElement>(null);
  useFitWindow(root);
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
    <main ref={root} className={pinned ? "glance glance-pinned" : "glance"} aria-label="Trinetra Glance">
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

      {g && <MinuteGraph points={g.timeline} height={pinned ? 32 : 44} />}

      <section aria-label="Most active apps">
          <h2 className="glance-title">Active now</h2>
          {g && g.topApps.length > 0 ? (
            <ul className="glance-apps" role="list">
              {g.topApps.slice(0, pinned ? 3 : 4).map((a) => (
                <li key={a.id}>
                  {a.iconKey && icons[a.iconKey] ? (
                    <img src={icons[a.iconKey]} alt="" width={16} height={16} />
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
        <Act label="Open Network Metro" onClick={() => openMain("metro").then((ok) => tell(ok, "Opening Trinetra"))}>
          <path d="M5 6a2 2 0 1 0 0 .1M19 18a2 2 0 1 0 0 .1M5 6h7l4 12h3M12 6v12" />
        </Act>
        <Act label="Open Packet River" onClick={() => openMain("river").then((ok) => tell(ok, "Opening Trinetra"))}>
          <path d="M3 8c3-3 6 3 9 0s6 3 9 0M3 16c3-3 6 3 9 0s6 3 9 0" />
        </Act>
        {g && g.state === "running" && (
          <Act
            label={paused ? "Resume monitoring" : "Pause monitoring"}
            pressed={paused}
            onClick={() =>
              setPaused(!paused)
                .then(live.refresh)
                .catch(() => setNote("Couldn’t change monitoring."))
            }
          >
            {paused ? <path d="M8 5l11 7-11 7z" /> : <path d="M8 5v14M16 5v14" />}
          </Act>
        )}
        <span className="glance-act-gap" />
        {pinned ? (
          <Act label="Unpin widget" onClick={() => setWidget(false).then((ok) => tell(ok, "Unpinning"))}>
            <path d="M6 6l12 12M18 6L6 18" />
          </Act>
        ) : (
          <>
            <Act label="Pin as a floating widget" onClick={() => setWidget(true).then((ok) => tell(ok, "The pinned widget"))}>
              <path d="M9 4h6l-1 6 3 3H7l3-3zM12 13v7" />
            </Act>
            <Act label="Show the always-on-top HUD" onClick={() => setHud(true).then((ok) => tell(ok, "The HUD"))}>
              <path d="M3 9h18v6H3zM6 12h4M14 12h4" />
            </Act>
            <Act label="Quit Trinetra" onClick={() => quitApp().then((ok) => tell(ok, "Quit"))}>
              <path d="M12 3v8M6.5 6.5a8 8 0 1 0 11 0" />
            </Act>
          </>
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
