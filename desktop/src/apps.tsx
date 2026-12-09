import { useEffect, useMemo, useRef } from "react";
import type { AppSummary } from "./api";
import { formatBytes, formatRate } from "./api";
import { Sigil, sigilReading } from "./cosmos/sigils";
import type { Bins } from "./cosmos/flame";

export const rateOf = (a: AppSummary) => a.bandwidth.rateIn + a.bandwidth.rateOut;
export const totalOf = (a: AppSummary) => a.bandwidth.totalIn + a.bandwidth.totalOut;

interface Ranking {
  order: string[];
  smooth: Map<string, number>;
}

/** Below this smoothed rate (bytes/s) an app counts as idle. */
const IDLE = 64;

/**
 * Pure ranking step: smooths each app's score and lets a row overtake its neighbour only when it
 * is clearly ahead, or when the neighbour has gone idle, so one-second fluctuations don't reshuffle
 * the list. Ties fall back to `tiebreak`, then the id, so the order is deterministic.
 */
function rank(prev: Ranking, apps: AppSummary[], score: (a: AppSummary) => number, tiebreak: (a: AppSummary) => number): Ranking {
  const byId = new Map(apps.map((a) => [a.id, a]));
  const smooth = new Map<string, number>(); // only current apps, so departed entries are dropped
  for (const a of apps) {
    const old = prev.smooth.get(a.id);
    smooth.set(a.id, old === undefined ? score(a) : old * 0.7 + score(a) * 0.3);
  }
  const s = (id: string) => smooth.get(id) ?? 0;
  const before = (x: string, y: string) =>
    s(x) - s(y) || tiebreak(byId.get(x)!) - tiebreak(byId.get(y)!) || (x < y ? 1 : x > y ? -1 : 0);
  const order = prev.order.filter((id) => byId.has(id));
  const fresh = apps.map((a) => a.id).filter((id) => !order.includes(id));
  fresh.sort((x, y) => before(y, x));
  for (const id of fresh) {
    const at = order.findIndex((o) => before(id, o) > 0);
    order.splice(at < 0 ? order.length : at, 0, id);
  }
  const overtakes = (lower: string, upper: string) =>
    s(upper) < IDLE ? s(lower) >= 16 * IDLE : s(lower) > s(upper) * 1.5 + 2048;
  for (let moved = true; moved; ) {
    moved = false;
    for (let i = 1; i < order.length; i++) {
      if (overtakes(order[i], order[i - 1])) {
        [order[i - 1], order[i]] = [order[i], order[i - 1]];
        moved = true;
      }
    }
  }
  return { order, smooth };
}

/** Stable ranking for a live list; state is committed after render, never mutated during it. */
export function useStableRanking(
  apps: AppSummary[],
  score: (a: AppSummary) => number,
  tiebreak: (a: AppSummary) => number = () => 0,
): AppSummary[] {
  const committed = useRef<Ranking>({ order: [], smooth: new Map() });
  const next = useMemo(
    () => rank(committed.current, apps, score, tiebreak),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [apps],
  );
  useEffect(() => {
    committed.current = next;
  }, [next]);
  const byId = new Map(apps.map((a) => [a.id, a]));
  return next.order.map((id) => byId.get(id)!);
}

export function displayName(a: AppSummary): string {
  if (a.kind === "unattributed") return "Unidentified apps";
  if (a.kind === "system") return "System network traffic";
  // executables renamed by an updater while running, e.g. "claude.exe.old.1796086139580"
  return a.name.replace(/\.exe(\.old\.\d+)?$/i, "");
}

export function describe(a: AppSummary): string {
  if (a.kind === "unattributed") return "The app responsible couldn’t be identified";
  if (a.kind === "system") return "Network housekeeping not owned by an app";
  if (a.activeConnections > 0)
    return `${a.activeConnections} active ${a.activeConnections === 1 ? "connection" : "connections"}`;
  return "Not active right now";
}

export function AppIcon({ app, icon, size = 32 }: { app: AppSummary; icon?: string; size?: number }) {
  if (icon) return <img className="app-icon" src={icon} alt="" width={size} height={size} />;
  return (
    <svg viewBox="0 0 32 32" className="app-icon generic" width={size} height={size} aria-hidden="true">
      <rect x="2" y="2" width="28" height="28" rx="7" />
      {app.kind === "unattributed" ? (
        <text x="16" y="21.5" textAnchor="middle">
          ?
        </text>
      ) : (
        <circle cx="16" cy="16" r="4.5" />
      )}
    </svg>
  );
}

interface RowProps {
  app: AppSummary;
  icon?: string;
  /** 0..1 bar length */
  share: number;
  /** show session total instead of current rates */
  totals?: boolean;
  onOpen: (id: string) => void;
  /** The app's sigil (Apps view); the icon then becomes a badge on it */
  sigil?: Bins;
}

/** How lit a sigil is now: 0 idle (ember) … 1 very busy; log scale of the current rate. */
/** 0..1: how lit an app's sigil is. A quiet second between bursts keeps a low glow; only an app
 * with no connection active in the last 10 s fades to an ember (0). */
export const glowOf = (a: AppSummary) =>
  rateOf(a) > 0 ? Math.min(1, 0.3 + Math.log10(rateOf(a) + 1) / 8) : a.activeConnections > 0 ? 0.2 : 0;

/** Download (glacier) then upload (alpenglow), together `share` of the bar. */
export function SplitBar({ down, up, share, idle }: { down: number; up: number; share: number; idle?: boolean }) {
  const t = down + up || 1;
  const w = Math.max(1.5, share * 100);
  return (
    <span className="bar split">
      {/* widths rounded to 0.5%: sub-pixel drift between polls would otherwise re-lay out every row each second */}
      <span className={idle ? "fill idle" : "fill"} style={{ width: `${Math.round((w * down) / t * 2) / 2}%` }} />
      <span className={idle ? "fill up idle" : "fill up"} style={{ width: `${Math.round((w * up) / t * 2) / 2}%` }} />
    </span>
  );
}

export function AppRow({ app: a, icon, share, totals, onOpen, sigil }: RowProps) {
  const label = totals
    ? `${displayName(a)}. ${formatBytes(totalOf(a))} since opening: ${formatBytes(a.bandwidth.totalIn)} downloaded, ${formatBytes(a.bandwidth.totalOut)} uploaded.`
    : `${displayName(a)}. ${formatRate(a.bandwidth.rateIn)} download, ${formatRate(a.bandwidth.rateOut)} upload, ${formatBytes(totalOf(a))} since opening. ${describe(a)}.`;
  return (
    <li>
      <button type="button" className={sigil ? "app-row with-sigil" : "app-row"} aria-label={sigil ? `${label} Pattern: ${sigilReading(sigil)}.` : label} onClick={() => onOpen(a.id)}>
        {sigil ? (
          <span className="sigil-slot">
            <Sigil name={a.id} bins={sigil} size={52} level={glowOf(a)} />
            <span className="sigil-badge">
              <AppIcon app={a} icon={icon} size={20} />
            </span>
          </span>
        ) : (
          <AppIcon app={a} icon={icon} />
        )}
        <span className="app-main" aria-hidden="true">
          <span className="app-name" title={a.path || undefined}>
            {displayName(a)}
          </span>
          <span className="subtle">
            {sigil ? `${sigilReading(sigil)} · ${describe(a).toLowerCase()}` : describe(a)}
          </span>
          {sigil ? (
            <SplitBar down={a.bandwidth.totalIn} up={a.bandwidth.totalOut} share={share} />
          ) : (
            <span className="bar">
              <span
                className={rateOf(a) > 0 || totals ? "fill" : "fill idle"}
                style={{ width: `${Math.max(1.5, share * 100)}%` }}
              />
            </span>
          )}
        </span>
        <span className="app-rates" aria-hidden="true">
          {totals ? (
            <>
              <span className="figure">{formatBytes(totalOf(a))}</span>
              <span className="subtle">
                ↓ {formatBytes(a.bandwidth.totalIn)} · ↑ {formatBytes(a.bandwidth.totalOut)}
              </span>
            </>
          ) : (
            <>
              <span className={rateOf(a) > 0 ? "figure" : "figure idle"}>{formatRate(rateOf(a))}</span>
              <span className="subtle">{formatBytes(totalOf(a))} total</span>
            </>
          )}
        </span>
        <span className="chevron" aria-hidden="true">
          ›
        </span>
      </button>
    </li>
  );
}
