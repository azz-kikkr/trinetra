// Always-on-top network HUD (rendered in the "hud" window, index.html#/hud). OWNER: UX workstream.
// A tiny strip: download and upload rates and a one-minute sparkline, legible on any background.
import { useEffect } from "react";
import { formatRate } from "../api";
import { fetchGlance } from "./api";
import { sparkPath, startOfTodayUnix, useLivePoll } from "./live";
import { setHud } from "./platform";

export default function Hud() {
  const { value: g } = useLivePoll(() => fetchGlance(startOfTodayUnix()), [], 1000);
  useEffect(() => {
    document.title = "Trinetra HUD";
    document.documentElement.classList.add("hud-root");
  }, []);
  const unknown = !g || g.state !== "running" || g.paused;
  const pts = g?.timeline ?? [];
  const max = Math.max(1, ...pts.map(([i, o]) => Math.max(i, o)));
  const label = unknown
    ? g?.paused
      ? "Monitoring paused"
      : "Not monitoring"
    : `Download ${formatRate(g.rateIn)}, upload ${formatRate(g.rateOut)}`;
  return (
    <div className="hud" data-tauri-drag-region onDoubleClick={() => setHud(false)}>
      <div className="hud-rates" role="status" aria-label={label} data-tauri-drag-region>
        <span className="hud-rate" aria-hidden="true" data-tauri-drag-region>
          <span className="hud-in">↓</span> {unknown ? (g?.paused ? "Paused" : "—") : formatRate(g.rateIn)}
        </span>
        <span className="hud-rate" aria-hidden="true" data-tauri-drag-region>
          <span className="hud-out">↑</span> {unknown ? "—" : formatRate(g.rateOut)}
        </span>
      </div>
      <svg className="hud-spark" viewBox="0 0 60 22" preserveAspectRatio="none" aria-hidden="true" data-tauri-drag-region>
        <path className="in" d={sparkPath(pts, 0, 60, 22, max, 60)} vectorEffect="non-scaling-stroke" />
        <path className="out" d={sparkPath(pts, 1, 60, 22, max, 60)} vectorEffect="non-scaling-stroke" />
      </svg>
      <button type="button" className="hud-close" title="Hide HUD" aria-label="Hide HUD" onClick={() => setHud(false)}>
        <svg viewBox="0 0 24 24" width="10" height="10" aria-hidden="true">
          <path d="M6 6l12 12M18 6L6 18" />
        </svg>
      </button>
    </div>
  );
}
