// Services in the shared language: a constellation (sunflower order, largest at the heart, orb
// area = bytes) above rows that show evidence as the orb's texture and the apps as their sigils.
// Crisp ring = seen in the connections; smoky ring = inferred (DNS or browser); dotted = no name.
import { useMemo, useState } from "react";
import { fetchServices, formatBytes, serviceLabel, type ServiceTotal } from "../api";
import { usePoll } from "../Sections";
import { useLivePoll } from "../glance/live";
import { SplitBar } from "../apps";
import { Sigil, fetchFingerprints, sigilBins } from "./sigils";

const total = (s: ServiceTotal) => s.bytesIn + s.bytesOut;
const ROWS = 40;
// star radius, quantised so the layout only changes when a size visibly does
const radius = (t: number, max: number) => Math.round((3 + 22 * Math.sqrt(t / max)) * 2) / 2;
const short = (t: string) => (t.length > 22 ? `${t.slice(0, 21)}…` : t);
type Evidence = "seen" | "inferred" | "unnamed" | "shared";
const evidenceOf = (s: ServiceTotal): Evidence =>
  s.name === "" ? "unnamed" : s.name === "*shared" ? "shared" : s.confidence === "high" ? "seen" : "inferred";
const EVIDENCE_WORD: Record<Evidence, string> = {
  seen: "seen in the connections",
  inferred: "inferred from DNS or the browser",
  unnamed: "no name was seen",
  shared: "addresses several services share",
};

function Orb({ e, r }: { e: Evidence; r: number }) {
  return (
    <svg className={`svc-orb ${e}`} width={r * 2 + 8} height={r * 2 + 8} viewBox={`${-r - 4} ${-r - 4} ${r * 2 + 8} ${r * 2 + 8}`} aria-hidden="true">
      <circle r={r} className="glow" />
      <circle r={Math.max(2, r * 0.32)} className="core" />
      <circle r={r} className="ring" />
    </svg>
  );
}

export default function ServicesView({ appName, onOpenService }: { appName: (id: string) => string; onOpenService: (name: string) => void }) {
  const services = usePoll(fetchServices, []);
  const prints = useLivePoll(() => fetchFingerprints(4), [], 60_000).value;
  const byApp = useMemo(() => new Map((prints ?? []).map((f) => [f.app, f])), [prints]);
  const [hover, setHover] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const list = (services ?? []).filter((s) => total(s) > 0);
  const max = Math.max(1, ...list.map(total));
  const sum = list.reduce((t, s) => t + total(s), 0) || 1;
  const named = list.filter((s) => evidenceOf(s) === "seen").reduce((t, s) => t + total(s), 0);

  // constellation: sunflower (golden-angle) layout, area ∝ bytes
  const W = 1000, H = 280, GOLD = Math.PI * (3 - Math.sqrt(5));
  const stars = useMemo(() => {
    const placed: { s: ServiceTotal; x: number; y: number; r: number; label: boolean }[] = [];
    const boxes: [number, number, number, number][] = [];
    const hits = (b: [number, number, number, number]) => boxes.some((o) => b[0] < o[2] && b[2] > o[0] && b[1] < o[3] && b[3] > o[1]);
    list.slice(0, 70).forEach((sv, i) => {
      const r = radius(total(sv), max);
      const a = i * GOLD;
      for (let d = 0; d < 900; d += 2) {
        const x = W / 2 + Math.cos(a + d * 0.004) * d * 2.4, y = H / 2 + Math.sin(a + d * 0.004) * d * 0.72;
        if (x < r + 4 || x > W - r - 4 || y < r + 4 || y > H - r - 4) continue;
        if (placed.some((p) => Math.hypot(p.x - x, p.y - y) < p.r + r + 7)) continue;
        if (hits([x - r - 3, y - r - 3, x + r + 3, y + r + 3])) continue;
        const name = short(serviceLabel(sv.name)), tw = name.length * 6.4 + 6;
        const lb: [number, number, number, number] = [x - tw / 2, y + r + 3, x + tw / 2, y + r + 17];
        const label = i < 16 && !hits(lb) && !placed.some((p) => p.x + p.r > lb[0] && p.x - p.r < lb[2] && p.y + p.r > lb[1] && p.y - p.r < lb[3]);
        boxes.push([x - r, y - r, x + r, y + r]);
        if (label) boxes.push(lb);
        placed.push({ s: sv, x, y, r, label });
        return;
      }
    });
    return placed;
  }, [list.slice(0, 70).map((x) => x.name + "@" + radius(total(x), max)).join("|")]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <>
      <header className="page-header">
        <h1 tabIndex={-1}>Services</h1>
        <p className="subtle">
          What your apps reached while Trinetra was open. {Math.round((100 * named) / sum)}% of it was named in the
          connections themselves.
        </p>
      </header>
      {list.length === 0 ? (
        <p className="subtle">{services ? "No traffic recorded yet." : "Loading…"}</p>
      ) : (
        <>
          <figure className="svc-sky" aria-hidden="true">
            <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="xMidYMid meet">
              {stars.map(({ s, x, y, r, label }) => (
                <g
                  key={s.name}
                  transform={`translate(${x} ${y})`}
                  className={`svc-star ${evidenceOf(s)}${hover === s.name ? " on" : ""}`}
                  onMouseEnter={() => setHover(s.name)}
                  onMouseLeave={() => setHover(null)}
                  onClick={() => onOpenService(s.name)}
                >
                  <title>{`${serviceLabel(s.name)}: ${formatBytes(total(s))}`}</title>
                  <circle r={r * 1.9} className="glow" />
                  <circle r={r} className="ring" />
                  <circle r={Math.max(1.5, r * 0.3)} className="core" />
                  {label && (
                    <text y={r + 14} textAnchor="middle">
                      {short(serviceLabel(s.name))}
                    </text>
                  )}
                </g>
              ))}
            </svg>
            <figcaption className="svc-key">
              <span><Orb e="seen" r={5} /> seen</span>
              <span><Orb e="inferred" r={5} /> inferred</span>
              <span><Orb e="unnamed" r={5} /> no name</span>
            </figcaption>
          </figure>
          <ul className="svc-list" role="list">
            {(all ? list : list.slice(0, ROWS)).map((s) => {
              const e = evidenceOf(s);
              return (
                <li key={s.name}>
                  <button
                    type="button"
                    className={hover === s.name ? "svc-row on" : "svc-row"}
                    onMouseEnter={() => setHover(s.name)}
                    onMouseLeave={() => setHover(null)}
                    onClick={() => onOpenService(s.name)}
                    aria-label={`${serviceLabel(s.name)}, ${formatBytes(total(s))}, ${EVIDENCE_WORD[e]}. Apps: ${s.apps.map(appName).join(", ")}.`}
                  >
                    <span className="svc-orb-slot" aria-hidden="true">
                      <Orb e={e} r={Math.round((6 + 10 * Math.sqrt(total(s) / max)) * 2) / 2} />
                    </span>
                    <span className="svc-main" aria-hidden="true">
                      <span className="app-name">{serviceLabel(s.name)}</span>
                      <span className="svc-evidence">{EVIDENCE_WORD[e]}</span>
                      <SplitBar down={s.bytesIn} up={s.bytesOut} share={total(s) / max} />
                    </span>
                    <span className="svc-apps" aria-hidden="true">
                      {s.apps.slice(0, 5).map((a) => (
                        <span key={a} className="svc-app" title={appName(a)}>
                          <Sigil name={a} bins={sigilBins(a, byApp.get(a))} size={24} />
                        </span>
                      ))}
                      {s.apps.length > 5 && <span className="svc-more">+{s.apps.length - 5}</span>}
                    </span>
                    <span className="app-rates" aria-hidden="true">
                      <span className="figure">{formatBytes(total(s))}</span>
                      <span className="subtle">
                        ↓ {formatBytes(s.bytesIn)} · ↑ {formatBytes(s.bytesOut)}
                      </span>
                    </span>
                    <span className="chevron" aria-hidden="true">
                      ›
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
          {list.length > ROWS && (
            <button type="button" className="link svc-all" onClick={() => setAll(!all)}>
              {all ? `Show the top ${ROWS}` : `Show all ${list.length} services`}
            </button>
          )}
        </>
      )}
    </>
  );
}
