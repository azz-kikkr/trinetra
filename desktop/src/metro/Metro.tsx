// Network Metro: the home screen. OWNER: UX workstream.
// Apps → services → networks, drawn as a transit map. Positions are stable between updates;
// line width is traffic in the chosen window; moving markers appear only on lines with traffic
// in the last few seconds. It is a map of attribution, not of the route packets take.
import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { formatBytes, formatRate, type NowSnapshot } from "../api";
import { AppRow, displayName, rateOf, totalOf, useStableRanking } from "../apps";
import { CaptureNotice } from "../Now";
import { networkRows, RankedList, serviceRows } from "../Sections";
import { useNav, type TrafficFilter } from "../nav";
import { useLivePoll, useReducedMotion, useVisible } from "../glance/live";
import { fetchMetroGraph, type MetroEdge, type MetroGraph, type MetroNode, type NodeKind } from "./api";

const W = 1000;
const ROW = 58;
const PAD = 40;
const X: Record<NodeKind, number> = { app: 250, service: 560, network: 790 };
const WINDOWS = [
  { secs: 60, label: "1 min" },
  { secs: 300, label: "5 min" },
  { secs: 900, label: "15 min" },
];
const VIEW_KEY = "trinetra.metro.view";

function readPref<T extends string>(key: string, fallback: T, allowed: readonly T[]): T {
  try {
    const v = localStorage.getItem(key) as T | null;
    return v && allowed.includes(v) ? v : fallback;
  } catch {
    return fallback;
  }
}
function writePref(key: string, v: string) {
  try {
    localStorage.setItem(key, v);
  } catch {
    /* storage unavailable: the choice lasts for this session */
  }
}

const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const total = (x: { bytesIn: number; bytesOut: number }) => x.bytesIn + x.bytesOut;
const rate = (x: { rateIn: number; rateOut: number }) => x.rateIn + x.rateOut;

function nodeLabel(n: MetroNode): string {
  if (n.group) return `${n.group.count} more ${n.kind === "app" ? "apps" : n.kind === "service" ? "services" : "networks"}`;
  if (n.kind === "app") {
    if (n.appKind === "unattributed") return "Unidentified apps";
    if (n.appKind === "system") return "System traffic";
    return n.label.replace(/\.exe(\.old\.\d+)?$/i, "");
  }
  return n.label;
}

/** Keeps each column's order between updates: known nodes stay put, new ones slot in by rank. */
function useStableColumns(graph: MetroGraph | undefined): Record<NodeKind, MetroNode[]> {
  const order = useRef<Record<NodeKind, string[]>>({ app: [], service: [], network: [] });
  return useMemo(() => {
    const out: Record<NodeKind, MetroNode[]> = { app: [], service: [], network: [] };
    if (!graph) return out;
    for (const kind of ["app", "service", "network"] as NodeKind[]) {
      const nodes = graph.nodes.filter((n) => n.kind === kind);
      const byId = new Map(nodes.map((n) => [n.id, n]));
      const prev = order.current[kind].filter((id) => byId.has(id) && !id.startsWith("more:"));
      for (const [rank, n] of nodes.entries()) {
        if (n.group || prev.includes(n.id)) continue;
        // insert before the first known node that ranks below it
        const at = prev.findIndex((id) => nodes.findIndex((m) => m.id === id) > rank);
        prev.splice(at < 0 ? prev.length : at, 0, n.id);
      }
      const group = nodes.find((n) => n.group);
      const ids = group ? [...prev, group.id] : prev;
      order.current[kind] = ids;
      out[kind] = ids.map((id) => byId.get(id)!);
    }
    return out;
  }, [graph]);
}

/** Octilinear route (horizontal, 45°, vertical) between two stations, as on a transit map. */
function route(x1: number, y1: number, x2: number, y2: number): string {
  const dx = x2 - x1;
  const dy = y2 - y1;
  if (Math.abs(dy) < 0.5) return `M${x1},${y1} H${x2}`;
  const s = Math.sign(dy);
  const diag = Math.min(Math.abs(dy), dx * 0.5);
  const vert = Math.abs(dy) - diag;
  const xs = x1 + (dx - diag) / 2;
  if (vert <= 0) return `M${x1},${y1} H${xs} L${xs + diag},${y2} H${x2}`;
  return `M${x1},${y1} H${xs} L${xs + diag / 2},${y1 + (s * diag) / 2} V${y2 - (s * diag) / 2} L${xs + diag},${y2} H${x2}`;
}

/** Markers per direction: 1 below 100 KB/s, 2 below 10 MB/s, 3 below 1 GB/s, else 4. */
const markerCount = (r: number) => (r <= 0 ? 0 : Math.max(1, Math.min(4, Math.floor(Math.log10(Math.max(1, r / 1000)) / 2) + 1)));
/** Seconds for a marker to travel a line: faster for higher rates. */
const travelSecs = (r: number) => 6 / (1 + Math.log10(1 + r / 10_000));

interface Placed {
  node: MetroNode;
  x: number;
  y: number;
}

function filterFor(e: MetroEdge, byId: Map<string, MetroNode>): TrafficFilter | null {
  const a = byId.get(e.from);
  const b = byId.get(e.to);
  if (!a || !b) return null;
  const f: TrafficFilter = {};
  for (const n of [a, b]) {
    if (n.group) continue;
    if (n.kind === "app") f.app = n.key;
    if (n.kind === "service") f.service = n.key;
    if (n.kind === "network" && n.key) f.asn = n.key;
  }
  return f;
}

const CONF_TEXT = {
  observed: "Observed: a server name seen in these connections names the service",
  inferred: "Inferred: matched from a DNS answer, not confirmed in the connection",
  unknown: "Unknown: no evidence identified the service or network",
} as const;

function describeEdge(e: MetroEdge, byId: Map<string, MetroNode>): string {
  const a = byId.get(e.from);
  const b = byId.get(e.to);
  const [obs, inf, unk] = e.evidence;
  const parts = [
    `${a ? nodeLabel(a) : "?"} → ${b ? nodeLabel(b) : "?"}`,
    `${formatBytes(total(e))} (↓ ${formatBytes(e.bytesIn)} · ↑ ${formatBytes(e.bytesOut)})`,
    rate(e) > 0 ? `now ${formatRate(rate(e))}` : "idle now",
    CONF_TEXT[e.confidence],
  ];
  if (obs && (inf || unk)) parts.push(`${Math.round((obs / Math.max(1, obs + inf + unk)) * 100)}% observed`);
  return parts.join(" · ");
}

function describeNode(n: MetroNode): string {
  const parts = [
    nodeLabel(n),
    `${formatBytes(total(n))} (↓ ${formatBytes(n.bytesIn)} · ↑ ${formatBytes(n.bytesOut)})`,
    rate(n) > 0 ? `now ↓ ${formatRate(n.rateIn)} · ↑ ${formatRate(n.rateOut)}` : "idle now",
  ];
  if (n.kind === "service" && n.key && n.key !== "*shared" && !n.group)
    parts.push(n.observedBytes > 0 ? `${Math.round((n.observedBytes / Math.max(1, total(n))) * 100)}% observed` : "inferred only");
  if (n.foldedBytes > 0) parts.push(`${formatBytes(n.foldedBytes)} without service/network detail (busy seconds)`);
  if (n.group) parts.push(`Includes ${n.group.memberLabels.slice(0, 8).join(", ")}${n.group.count > 8 ? "…" : ""}`);
  return parts.join(" · ");
}

function Diagram({ graph, icons, onToggleGroup }: { graph: MetroGraph; icons: Record<string, string>; onToggleGroup: (id: string) => void }) {
  const nav = useNav();
  const visible = useVisible();
  const reduced = useReducedMotion();
  const columns = useStableColumns(graph);
  const [focus, setFocus] = useState<string | null>(null);
  const [hoverEdge, setHoverEdge] = useState<string | null>(null);
  const paths = useRef(new Map<string, SVGPathElement>());
  const markers = useRef(new Map<string, SVGCircleElement>());

  const rows = Math.max(1, columns.app.length, columns.service.length, columns.network.length);
  const H = PAD * 2 + (rows - 1) * ROW + 20;
  const placed = new Map<string, Placed>();
  for (const kind of ["app", "service", "network"] as NodeKind[]) {
    const col = columns[kind];
    const y0 = (H - (col.length - 1) * ROW) / 2;
    col.forEach((node, i) => placed.set(node.id, { node, x: X[kind], y: y0 + i * ROW }));
  }
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  const maxEdge = Math.max(1, ...graph.edges.map(total));
  const width = (e: MetroEdge) => 1.5 + 11 * Math.sqrt(total(e) / maxEdge);
  const edgeId = (e: MetroEdge) => `${e.from}>${e.to}`;
  const animate = visible && !reduced && graph.live;

  // one animation loop moves the markers; React renders only when data changes. With reduced
  // motion they are placed once, evenly along each active line, and only change with the data.
  useEffect(() => {
    if (!animate) {
      for (const e of graph.edges) {
        const p = paths.current.get(edgeId(e));
        if (!p) continue;
        const len = p.getTotalLength();
        if (!Number.isFinite(len) || len <= 0) continue; // not laid out (hidden or changing)
        for (const [dir, r] of [["in", e.rateIn], ["out", e.rateOut]] as const) {
          const n = markerCount(r);
          for (let k = 0; k < n; k++) {
            const m = markers.current.get(`${edgeId(e)}:${dir}:${k}`);
            const pt = p.getPointAtLength(((k + (dir === "in" ? 0.3 : 0.7)) / n) * len);
            if (Number.isFinite(pt.x) && Number.isFinite(pt.y)) {
              m?.setAttribute("transform", `translate(${pt.x.toFixed(1)} ${pt.y.toFixed(1)})`);
            }
          }
        }
      }
      return;
    }
    // Sample each line once per data update; frames only interpolate (getPointAtLength on every
    // frame for every marker kept a core busy). Markers move at most 30 times a second.
    const SAMPLES = 96;
    const tables = new Map<string, Float32Array>();
    for (const e of graph.edges) {
      const p = paths.current.get(edgeId(e));
      if (!p) continue;
      const len = p.getTotalLength();
      if (!Number.isFinite(len) || len <= 0) continue; // not laid out (hidden or changing)
      const t = new Float32Array((SAMPLES + 1) * 2);
      let ok = true;
      for (let i = 0; i <= SAMPLES && ok; i++) {
        const pt = p.getPointAtLength((i / SAMPLES) * len);
        ok = Number.isFinite(pt.x) && Number.isFinite(pt.y);
        t[i * 2] = pt.x;
        t[i * 2 + 1] = pt.y;
      }
      if (ok) tables.set(edgeId(e), t);
    }
    let raf = 0;
    let last = 0;
    const start = performance.now();
    const frame = (now: number) => {
      raf = requestAnimationFrame(frame);
      if (now - last < 1000 / 30) return;
      last = now;
      const t = (now - start) / 1000;
      for (const e of graph.edges) {
        const table = tables.get(edgeId(e));
        if (!table) continue;
        for (const [dir, r] of [["in", e.rateIn], ["out", e.rateOut]] as const) {
          const n = markerCount(r);
          const period = travelSecs(r);
          for (let k = 0; k < n; k++) {
            const m = markers.current.get(`${edgeId(e)}:${dir}:${k}`);
            if (!m) continue;
            let f = (t / period + k / n) % 1;
            if (dir === "in") f = 1 - f; // downloads travel from the network towards the app
            const pos = f * SAMPLES;
            const i = Math.min(SAMPLES - 1, Math.floor(pos));
            const w = pos - i;
            const x = table[i * 2] + (table[i * 2 + 2] - table[i * 2]) * w;
            const y = table[i * 2 + 1] + (table[i * 2 + 3] - table[i * 2 + 1]) * w;
            if (!Number.isFinite(x) || !Number.isFinite(y)) continue;
            m.setAttribute("transform", `translate(${x.toFixed(1)} ${y.toFixed(1)})`);
          }
        }
      }
    };
    raf = requestAnimationFrame(frame);
    return () => cancelAnimationFrame(raf);
  }, [animate, graph]);

  const activate = (n: MetroNode) => {
    if (n.group) return onToggleGroup(n.id);
    if (n.kind === "app") return n.key !== "*other" && nav.openApp(n.key);
    if (n.kind === "service") return nav.openService(n.key);
    if (n.key) nav.investigate({ kind: "asn", value: n.key });
    else nav.filterRiver({ asn: "" });
  };
  const onKey = (e: ReactKeyboardEvent, n: MetroNode) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      activate(n);
    }
  };
  const connected = (e: MetroEdge) => !focus || e.from === focus || e.to === focus;
  const shown = hoverEdge ? graph.edges.find((e) => edgeId(e) === hoverEdge) : undefined;
  const focusNode = focus ? byId.get(focus) : undefined;

  return (
    <figure className="metro">
      <svg viewBox={`0 0 ${W} ${H}`} role="group" aria-label="Network Metro diagram: apps, services and networks" className="metro-svg">
        <g aria-hidden="true" className="metro-heads">
          <text x={X.app} y={18} textAnchor="middle">Apps</text>
          <text x={X.service} y={18} textAnchor="middle">Services</text>
          <text x={X.network} y={18} textAnchor="start">Networks</text>
        </g>
        <g className="metro-lines">
          {graph.edges.map((e) => {
            const a = placed.get(e.from);
            const b = placed.get(e.to);
            if (!a || !b) return null;
            const x1 = a.x + (a.node.kind === "app" ? 18 : 8);
            const x2 = b.x - 8;
            const d = route(x1, a.y, x2, b.y);
            const id = edgeId(e);
            const dim = !connected(e);
            const f = filterFor(e, byId);
            return (
              <g key={id} className={`metro-edge ${e.confidence}${dim ? " dim" : ""}${hoverEdge === id ? " hot" : ""}`}>
                <path
                  ref={(el) => {
                    if (el) paths.current.set(id, el);
                    else paths.current.delete(id);
                  }}
                  className="metro-line"
                  d={d}
                  strokeWidth={width(e)}
                />
                <path
                  className="metro-hit"
                  d={d}
                  strokeWidth={Math.max(14, width(e) + 8)}
                  onMouseEnter={() => setHoverEdge(id)}
                  onMouseLeave={() => setHoverEdge(null)}
                  onClick={() => f && nav.filterRiver(f)}
                >
                  <title>{describeEdge(e, byId)} · Click to open in Packet River</title>
                </path>
                {graph.live && (["in", "out"] as const).flatMap((dir) => {
                  const r = dir === "in" ? e.rateIn : e.rateOut;
                  const n = markerCount(r);
                  return Array.from({ length: n }, (_, k) => {
                    return (
                      <circle
                        key={`${dir}${k}`}
                        ref={(el) => {
                          const key = `${id}:${dir}:${k}`;
                          if (el) markers.current.set(key, el);
                          else markers.current.delete(key);
                        }}
                        className={`metro-marker ${dir}`}
                        r={3.2}
                        cx={0}
                        cy={0}
                        transform="translate(-20 -20)"
                      />
                    );
                  });
                })}
              </g>
            );
          })}
        </g>
        <g className="metro-nodes">
          {[...placed.values()].map(({ node: n, x, y }) => {
            const label = nodeLabel(n);
            const active = rate(n) > 0;
            const cls = `metro-node ${n.kind}${n.group ? " group" : ""}${active ? " active" : ""}${
              (n.kind === "service" && (n.key === "" || n.key === "*shared")) || (n.kind === "network" && n.key === "") ? " unknown" : ""
            }${focus && focus !== n.id && !graph.edges.some((e) => (e.from === focus && e.to === n.id) || (e.to === focus && e.from === n.id)) ? " dim" : ""}`;
            const icon = n.iconKey ? icons[n.iconKey] : undefined;
            const action = n.group
              ? "expand or collapse"
              : n.kind === "app"
                ? "open app"
                : n.kind === "service"
                  ? "open service"
                  : n.key
                    ? "investigate network"
                    : "open in Packet River";
            return (
              <g
                key={n.id}
                className={cls}
                transform={`translate(${x},${y})`}
                role="button"
                tabIndex={0}
                aria-label={`${describeNode(n)}. Press Enter to ${action}.`}
                aria-expanded={n.group ? false : undefined}
                onClick={() => activate(n)}
                onKeyDown={(e) => onKey(e, n)}
                onMouseEnter={() => setFocus(n.id)}
                onMouseLeave={() => setFocus(null)}
                onFocus={() => setFocus(n.id)}
                onBlur={() => setFocus(null)}
              >
                <title>{describeNode(n)}</title>
                {n.kind === "app" ? (
                  <>
                    <rect className="metro-hitbox" x={-200} y={-20} width={222} height={40} rx={8} />
                    {icon && !n.group ? (
                      <image href={icon} x={-14} y={-14} width={28} height={28} />
                    ) : (
                      <>
                        <rect className="metro-app-tile" x={-14} y={-14} width={28} height={28} rx={7} />
                        <text className="metro-tile-text" y={5} textAnchor="middle">
                          {n.group ? "+" : n.appKind === "unattributed" ? "?" : (label[0] ?? "?").toUpperCase()}
                        </text>
                      </>
                    )}
                    <text className="metro-label" x={-24} y={-2} textAnchor="end">
                      {clip(label, 24)}
                    </text>
                    <text className="metro-sub" x={-24} y={13} textAnchor="end">
                      {active ? formatRate(rate(n)) : formatBytes(total(n))}
                    </text>
                  </>
                ) : n.kind === "service" ? (
                  <>
                    <rect className="metro-hitbox" x={-90} y={-36} width={180} height={50} rx={8} />
                    <circle className="metro-station" r={n.group ? 8 : 7} />
                    {n.group && <text className="metro-plus" y={4} textAnchor="middle">+</text>}
                    <text className="metro-label" y={-15} textAnchor="middle">
                      {clip(label, 26)}
                    </text>
                  </>
                ) : (
                  <>
                    <rect className="metro-hitbox" x={-12} y={-20} width={222} height={40} rx={8} />
                    <circle className="metro-station" r={n.group ? 8 : 7} />
                    {n.group && <text className="metro-plus" y={4} textAnchor="middle">+</text>}
                    <text className="metro-label" x={16} y={-2}>
                      {clip(label, 30)}
                    </text>
                    <text className="metro-sub" x={16} y={13}>
                      {active ? formatRate(rate(n)) : formatBytes(total(n))}
                    </text>
                  </>
                )}
              </g>
            );
          })}
        </g>
      </svg>
      <p className="metro-inspect" aria-live="polite">
        {shown ? describeEdge(shown, byId) : focusNode ? describeNode(focusNode) : "Point at a station or line for details. Click to investigate."}
      </p>
    </figure>
  );
}

function Legend({ graph }: { graph: MetroGraph }) {
  const maxEdge = Math.max(0, ...graph.edges.map(total));
  return (
    <div className="metro-legend" aria-label="Legend">
      <span>
        <svg width="34" height="10" aria-hidden="true"><path className="metro-line observed" d="M2,5 H32" /></svg>
        Observed
      </span>
      <span>
        <svg width="34" height="10" aria-hidden="true"><path className="metro-line inferred" d="M2,5 H32" /></svg>
        Inferred
      </span>
      <span>
        <svg width="34" height="10" aria-hidden="true"><path className="metro-line unknown" d="M2,5 H32" /></svg>
        Unknown
      </span>
      <span>
        <svg width="14" height="10" aria-hidden="true"><circle className="metro-marker in" cx="7" cy="5" r="3.2" /></svg>
        Download now
      </span>
      <span>
        <svg width="14" height="10" aria-hidden="true"><circle className="metro-marker out" cx="7" cy="5" r="3.2" /></svg>
        Upload now
      </span>
      <span className="subtle">
        Line width ∝ √ traffic in the window{maxEdge > 0 ? ` (widest: ${formatBytes(maxEdge)})` : ""}. Markers move only on lines with
        traffic in the last 3 s; more markers, faster: higher rate.
      </span>
    </div>
  );
}

function ListView({ snapshot, icons }: { snapshot: NowSnapshot; icons: Record<string, string> }) {
  const nav = useNav();
  const apps = useStableRanking(snapshot.apps.filter((a) => rateOf(a) > 0 || totalOf(a) > 0), rateOf, totalOf);
  const maxRate = Math.max(1, ...apps.map(rateOf));
  const names = new Map(snapshot.appNames);
  const appName = (id: string) => {
    const a = snapshot.apps.find((x) => x.id === id);
    return a ? displayName(a) : id === "unattributed" ? "Unidentified apps" : (names.get(id) ?? id);
  };
  return (
    <div className="columns three">
      <section className="stack">
        <h2 className="list-title">Apps</h2>
        {apps.length === 0 ? (
          <p className="subtle">No app has used the network since monitoring started.</p>
        ) : (
          <ul className="app-list" role="list">
            {apps.slice(0, 20).map((a) => (
              <AppRow key={a.id} app={a} icon={a.iconKey ? icons[a.iconKey] : undefined} share={rateOf(a) / maxRate} onOpen={nav.openApp} />
            ))}
          </ul>
        )}
      </section>
      <section className="stack">
        <h2 className="list-title">Services, last hour</h2>
        <RankedList rows={serviceRows(snapshot.services.slice(0, 20), appName, nav.openService)} empty="Nothing recorded in the last hour." />
      </section>
      <section className="stack">
        <h2 className="list-title">Networks, last hour</h2>
        <RankedList
          rows={networkRows(snapshot.networks.slice(0, 20), appName).map((r, i) => {
            const asn = snapshot.networks[i]?.asn;
            return asn ? { ...r, onOpen: () => nav.investigate({ kind: "asn", value: asn }) } : r;
          })}
          empty="Nothing recorded in the last hour."
        />
      </section>
    </div>
  );
}

export default function Metro({ snapshot, icons }: { snapshot: NowSnapshot; icons: Record<string, string> }) {
  const [view, setView] = useState(() => readPref(VIEW_KEY, "diagram", ["diagram", "list"] as const));
  const [windowSecs, setWindowSecs] = useState(900);
  const [expand, setExpand] = useState<string[]>([]);
  const graph = useLivePoll(() => fetchMetroGraph(windowSecs, expand), [windowSecs, expand.join(",")], 2000, view === "diagram");
  const g = graph.value;
  const toggle = (id: string) => setExpand((x) => (x.includes(id) ? x.filter((y) => y !== id) : [...x, id]));
  const choose = (v: "diagram" | "list") => {
    setView(v);
    writePref(VIEW_KEY, v);
  };
  const paused = snapshot.paused;
  const windowLabel = WINDOWS.find((w) => w.secs === windowSecs)?.label ?? `${windowSecs} s`;
  const empty = g && g.nodes.length === 0;
  const grouped = g?.nodes.filter((n) => n.group) ?? [];

  return (
    <>
      <header className="page-header metro-header">
        <div>
          <h1 tabIndex={-1}>Network Metro</h1>
          <p className="subtle">
            {paused
              ? "Monitoring is paused — nothing new is recorded, so current rates are unknown."
              : `Now ↓ ${formatRate(snapshot.bandwidth.rateIn)} · ↑ ${formatRate(snapshot.bandwidth.rateOut)}`}
          </p>
        </div>
        <div className="metro-controls">
          {view === "diagram" && (
            <div className="segmented" role="radiogroup" aria-label="Time window">
              {WINDOWS.map((w) => (
                <button key={w.secs} type="button" role="radio" aria-checked={windowSecs === w.secs} onClick={() => setWindowSecs(w.secs)}>
                  {w.label}
                </button>
              ))}
            </div>
          )}
          <div className="segmented" role="radiogroup" aria-label="View">
            <button type="button" role="radio" aria-checked={view === "diagram"} onClick={() => choose("diagram")}>
              Diagram
            </button>
            <button type="button" role="radio" aria-checked={view === "list"} onClick={() => choose("list")}>
              List
            </button>
          </div>
        </div>
      </header>
      <CaptureNotice s={snapshot} />

      {view === "list" ? (
        <ListView snapshot={snapshot} icons={icons} />
      ) : !g ? (
        <p className="subtle" role="status">
          {graph.error ? `The map can’t be loaded (${graph.error}).` : "Drawing the map…"}
        </p>
      ) : empty ? (
        <div className="metro-empty">
          <p className="summary">
            {paused ? "Monitoring is paused." : `No traffic was attributed in the last ${windowLabel}.`}
          </p>
          <p className="subtle">
            Lines appear as apps use the network. Per-second detail is kept for 15 minutes; History covers longer periods.
          </p>
        </div>
      ) : (
        <>
          <Diagram graph={g} icons={icons} onToggleGroup={toggle} />
          {(grouped.length > 0 || expand.length > 0) && (
            <p className="subtle metro-groups">
              {grouped.map((n) => (
                <button key={n.id} type="button" className="link" onClick={() => toggle(n.id)}>
                  Show {nodeLabel(n)}
                </button>
              ))}
              {expand.map((id) => (
                <button key={id} type="button" className="link" onClick={() => toggle(id)}>
                  Collapse {id === "more:app" ? "apps" : id === "more:svc" ? "services" : "networks"}
                </button>
              ))}
            </p>
          )}
          <Legend graph={g} />
        </>
      )}
      <footer className="footnote">
        This diagram shows which services and networks (autonomous systems) your apps’ traffic was attributed to over the
        last {windowLabel}. It is not the physical path packets take through the Internet. Services are observed from
        server names in the connections, or inferred from DNS answers; unknown stays unknown.
        {g && g.foldedBytes > 0 && ` ${formatBytes(g.foldedBytes)} from very busy seconds is counted for its app without service or network detail.`}
      </footer>
    </>
  );
}
