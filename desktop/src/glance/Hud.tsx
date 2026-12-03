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
    <div className="hud" data-tauri-drag-region role="status" aria-label={label} onDoubleClick={() => setHud(false)}>
      <span className="hud-rate" aria-hidden="true">
        <span className="hud-in">↓</span> {unknown ? "—" : formatRate(g.rateIn)}
      </span>
      <span className="hud-rate" aria-hidden="true">
        <span className="hud-out">↑</span> {unknown ? "—" : formatRate(g.rateOut)}
      </span>
      <svg className="hud-spark" viewBox="0 0 60 18" preserveAspectRatio="none" aria-hidden="true">
        <path className="in" d={sparkPath(pts, 0, 60, 18, max, 60)} vectorEffect="non-scaling-stroke" />
        <path className="out" d={sparkPath(pts, 1, 60, 18, max, 60)} vectorEffect="non-scaling-stroke" />
      </svg>
      {g?.paused && <span className="hud-paused">Paused</span>}
    </div>
  );
}
