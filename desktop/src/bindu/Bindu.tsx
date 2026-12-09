// Bindu: the observatory. This computer is the third eye at the centre; apps, the services they
// reached and the networks that carried them sit on three orbits, joined by filaments of light
// whose density follows real bytes. Radius is logical distance from you, not geography.
//
// Rendering: the field (filaments, petals) is drawn once per data tick into a canvas and cross-
// faded; the eye breathes on a separate small canvas at ≤10 fps only when motion is allowed and
// the window is visible. Nodes and labels are DOM buttons, so they are focusable and readable.
import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { formatBytes, formatRate } from "../api";
import { useNav } from "../nav";
import { useLivePoll } from "../glance/live";
import { fetchMetroGraph, type MetroEdge, type MetroGraph, type NodeKind } from "../metro/api";
import { budgetWatch, canvasDpr, paced, useLighterDrawing, useMotion } from "../cosmos/perf";
import { Sigil, fetchFingerprints, sigilBins } from "../cosmos/sigils";
import { hashStr, mulberry } from "../cosmos/flame";

const PER_RING = 6;
const WINDOWS = [
  { secs: 60, label: "1 min" },
  { secs: 300, label: "5 min" },
  { secs: 900, label: "15 min" },
];

export interface BNode {
  id: string;
  kind: NodeKind;
  key: string;
  label: string;
  bytesIn: number;
  bytesOut: number;
  rate: number;
  folded: number; // members folded into a "+n more" node
  iconKey: string | null;
}
export interface BEdge {
  from: string;
  to: string;
  bytes: number;
  up: number;
  evidence: [number, number, number];
}

const bytesOf = (n: { bytesIn: number; bytesOut: number }) => n.bytesIn + n.bytesOut;
const MORE: Record<NodeKind, string> = { app: "more:app", service: "more:svc", network: "more:net" };
const KIND_WORD: Record<NodeKind, [string, string]> = { app: ["app", "apps"], service: ["service", "services"], network: ["network", "networks"] };

/** Top `n` per ring; the rest (and Metro's own "more" nodes) fold into one body per ring. Bytes are kept. */
export function fold(g: MetroGraph, n = PER_RING): { nodes: BNode[]; edges: BEdge[] } {
  const map = new Map<string, string>();
  const out = new Map<string, BNode>();
  for (const kind of ["app", "service", "network"] as NodeKind[]) {
    const ring = g.nodes.filter((x) => x.kind === kind);
    const real = ring.filter((x) => !x.id.startsWith("more:")).sort((a, b) => bytesOf(b) - bytesOf(a));
    const keep = real.slice(0, n);
    const rest = [...real.slice(n), ...ring.filter((x) => x.id.startsWith("more:"))];
    for (const k of keep)
      out.set(k.id, { id: k.id, kind, key: k.key, label: k.label, bytesIn: k.bytesIn, bytesOut: k.bytesOut, rate: k.rateIn + k.rateOut, folded: 0, iconKey: k.iconKey });
    if (rest.length) {
      const id = MORE[kind];
      const folded = rest.reduce((t, r) => t + (r.group ? r.group.count : 1), 0);
      out.set(id, {
        id, kind, key: "", label: `+${folded} more ${KIND_WORD[kind][folded === 1 ? 0 : 1]}`,
        bytesIn: rest.reduce((t, r) => t + r.bytesIn, 0), bytesOut: rest.reduce((t, r) => t + r.bytesOut, 0),
        rate: rest.reduce((t, r) => t + r.rateIn + r.rateOut, 0), folded, iconKey: null,
      });
      rest.forEach((r) => map.set(r.id, id));
    }
  }
  const m = (id: string) => map.get(id) ?? id;
  const edges = new Map<string, BEdge>();
  for (const e of g.edges as MetroEdge[]) {
    const from = m(e.from), to = m(e.to);
    if (!out.has(from) || !out.has(to)) continue;
    const k = `${from}>${to}`;
    const x = edges.get(k) ?? { from, to, bytes: 0, up: 0, evidence: [0, 0, 0] as [number, number, number] };
    x.bytes += e.bytesIn + e.bytesOut;
    x.up += e.bytesOut;
    e.evidence.forEach((v, i) => (x.evidence[i] += v));
    edges.set(k, x);
  }
  return { nodes: [...out.values()], edges: [...edges.values()].filter((e) => e.bytes > 0) };
}

// ---------- layout: stable angular slots ----------
const TAU = Math.PI * 2;
const angDist = (a: number, b: number) => {
  const d = Math.abs(((a - b) % TAU) + TAU) % TAU;
  return Math.min(d, TAU - d);
};
function circMean(angles: [number, number][]): number | null {
  let x = 0, y = 0;
  for (const [a, w] of angles) {
    x += Math.cos(a) * w;
    y += Math.sin(a) * w;
  }
  return x === 0 && y === 0 ? null : Math.atan2(y, x);
}
/** Keeps existing angles; puts each new node in a free place close to `prefer` (its partners). */
export function placeRing(ids: string[], prev: Map<string, number>, prefer: (id: string) => number | null): Map<string, number> {
  const out = new Map<string, number>();
  for (const id of ids) if (prev.has(id)) out.set(id, prev.get(id)!);
  const sep = (TAU / Math.max(ids.length, 6)) * 0.8;
  for (const id of ids) {
    if (out.has(id)) continue;
    const taken = [...out.values()];
    const want = prefer(id) ?? (taken.length ? null : -Math.PI / 2);
    let best = -Math.PI / 2, bestScore = -Infinity;
    for (let k = 0; k < 72; k++) {
      const c = -Math.PI / 2 + (k * TAU) / 72;
      const gap = taken.length ? Math.min(...taken.map((t) => angDist(c, t))) : Math.PI;
      const score = (gap >= sep ? 10 : gap) - (want === null ? -gap : angDist(c, want));
      if (score > bestScore) {
        bestScore = score;
        best = c;
      }
    }
    out.set(id, best);
  }
  return out;
}

// ---------- colour ----------
function hsl(h: number, s: number, l: number): string {
  return `hsl(${Math.round(((h % 1) + 1) % 1 * 360)} ${Math.round(s * 100)}% ${Math.round(l * 100)}%`;
}
/** An app's identity hue: stable from its id, so it never changes with rank. */
export const appHue = (id: string) => (hashStr(id) % 1000) / 1000;
const SERVICE_COLOUR = "hsl(192 85% 78%";
const NETWORK_COLOUR = "hsl(266 85% 72%";
const colourOf = (n: BNode, a: number) =>
  n.kind === "app" ? `${hsl(appHue(n.key || n.id), n.id.startsWith("more:") ? 0.05 : 0.85, 0.62)} / ${a})` : `${n.kind === "service" ? SERVICE_COLOUR : NETWORK_COLOUR} / ${a})`;

interface Geometry {
  w: number;
  h: number;
  cx: number;
  cy: number;
  radius: Record<NodeKind, number>;
  pos: Map<string, { x: number; y: number; a: number }>;
}

/** Filaments, petals and faint orbits. Pure drawing; `focus` dims everything off its paths. */
function drawField(ctx: CanvasRenderingContext2D, G: Geometry, nodes: BNode[], edges: BEdge[], focus: Set<string> | null, lighter: boolean, dpr: number) {
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, G.w, G.h);
  // orbits
  ctx.globalCompositeOperation = "source-over";
  ctx.lineWidth = 1;
  for (const r of Object.values(G.radius)) {
    ctx.strokeStyle = "rgba(160, 180, 230, 0.07)";
    ctx.beginPath();
    ctx.arc(G.cx, G.cy, r, 0, TAU);
    ctx.stroke();
  }
  ctx.globalCompositeOperation = "lighter";
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const appTotal = edges.filter((e) => byId.get(e.from)?.kind === "app").reduce((t, e) => t + e.bytes, 0) || 1;
  const svcTotal = edges.filter((e) => byId.get(e.from)?.kind === "service").reduce((t, e) => t + e.bytes, 0) || 1;
  const onPath = (e: BEdge) => !focus || (focus.has(e.from) && focus.has(e.to));
  // petals: one per app, from the eye toward its orbit, length by bytes
  const maxApp = Math.max(1, ...nodes.filter((n) => n.kind === "app").map(bytesOf));
  for (const n of nodes) {
    if (n.kind !== "app") continue;
    const p = G.pos.get(n.id);
    if (!p) continue;
    const dim = focus && !focus.has(n.id) ? 0.12 : 1;
    const len = 30 + (G.radius.app - 44) * Math.sqrt(bytesOf(n) / maxApp);
    const wdt = 10 + 12 * Math.sqrt(bytesOf(n) / maxApp);
    const ca = Math.cos(p.a), sa = Math.sin(p.a);
    const r0 = 30, r1 = r0 + len;
    const gx = ctx.createLinearGradient(G.cx + ca * r0, G.cy + sa * r0, G.cx + ca * r1, G.cy + sa * r1);
    gx.addColorStop(0, colourOf(n, 0.05 * dim));
    gx.addColorStop(0.55, colourOf(n, 0.32 * dim));
    gx.addColorStop(1, colourOf(n, 0));
    ctx.fillStyle = gx;
    ctx.beginPath();
    const px = (r: number, s: number) => [G.cx + ca * r - sa * s, G.cy + sa * r + ca * s] as const;
    ctx.moveTo(...px(r0, 0));
    ctx.quadraticCurveTo(...px(r0 + len * 0.5, wdt), ...px(r1, 0));
    ctx.quadraticCurveTo(...px(r0 + len * 0.5, -wdt), ...px(r0, 0));
    ctx.fill();
  }
  ctx.lineCap = "round";
  // rays: from the eye to each app, as many as its share of the window's bytes (the app's colour)
  for (const n of nodes) {
    if (n.kind !== "app") continue;
    const p = G.pos.get(n.id);
    if (!p) continue;
    const t = Math.sqrt(bytesOf(n) / maxApp);
    const k = Math.round(lighter ? 2 + 6 * t : 6 + 30 * t);
    const alpha = (0.1 + 0.25 * t) * (focus ? (focus.has(n.id) ? 1.6 : 0.08) : 1);
    const R = mulberry(hashStr("ray>" + n.id));
    const x0 = G.cx + Math.cos(p.a) * 26, y0 = G.cy + Math.sin(p.a) * 26;
    const dx = p.x - x0, dy = p.y - y0, dist = Math.hypot(dx, dy) || 1, nx = -dy / dist, ny = dx / dist;
    const grad = ctx.createLinearGradient(x0, y0, p.x, p.y);
    grad.addColorStop(0, colourOf(n, alpha * 0.4));
    grad.addColorStop(1, colourOf(n, alpha));
    ctx.strokeStyle = grad;
    ctx.lineWidth = 1;
    for (let i = 0; i < k; i++) {
      const s1 = (R() - 0.5) * dist * 0.5, s2 = (R() - 0.5) * dist * 0.3;
      ctx.beginPath();
      ctx.moveTo(x0, y0);
      ctx.bezierCurveTo(x0 + dx * 0.33 + nx * s1, y0 + dy * 0.33 + ny * s1, x0 + dx * 0.7 + nx * s2, y0 + dy * 0.7 + ny * s2, p.x, p.y);
      ctx.stroke();
    }
  }
  // filaments
  for (const e of edges) {
    const a = byId.get(e.from), b = byId.get(e.to);
    const p0 = G.pos.get(e.from), p1 = G.pos.get(e.to);
    if (!a || !b || !p0 || !p1) continue;
    const first = a.kind === "app";
    const share = e.bytes / (first ? appTotal : svcTotal);
    const lit = onPath(e);
    const n = Math.round(Math.min(lighter ? 12 : 45, Math.max(lighter ? 2 : 5, Math.sqrt(share) * (lighter ? 30 : 90))));
    const depth = first ? 1 : 0.6;
    const alpha = Math.min(0.6, Math.max(0.22, (1.1 / Math.sqrt(n)) * (0.3 + 0.7 * Math.pow(share, 0.3)))) * depth * (focus ? (lit ? 1.6 : 0.06) : 1);
    const ev = e.evidence, evT = ev[0] + ev[1] + ev[2] || 1;
    const nObserved = Math.round((n * ev[0]) / evT), nInferred = Math.round((n * ev[1]) / evT);
    const R = mulberry(hashStr(e.from + ">" + e.to));
    const dx = p1.x - p0.x, dy = p1.y - p0.y, dist = Math.hypot(dx, dy) || 1, nx = -dy / dist, ny = dx / dist;
    const grad = ctx.createLinearGradient(p0.x, p0.y, p1.x, p1.y);
    grad.addColorStop(0, colourOf(a, alpha));
    grad.addColorStop(1, colourOf(b, alpha * 0.8));
    ctx.strokeStyle = grad;
    for (let i = 0; i < n; i++) {
      // observed: continuous; inferred: broken; unknown: sparse dots (a cooler, smokier thread)
      ctx.setLineDash(i < nObserved ? [] : i < nObserved + nInferred ? [3, 4] : [1, 6]);
      ctx.lineWidth = i < nObserved ? 1.2 : 0.9;
      const s1 = (R() - 0.5) * dist * 0.38, s2 = (R() - 0.5) * dist * 0.38;
      // bend through the space between the orbits, like a current
      const swirl = (R() - 0.5) * 0.25 * dist;
      ctx.beginPath();
      ctx.moveTo(p0.x, p0.y);
      ctx.bezierCurveTo(
        p0.x + dx * 0.33 + nx * (s1 + swirl), p0.y + dy * 0.33 + ny * (s1 + swirl),
        p0.x + dx * 0.66 + nx * (s2 + swirl), p0.y + dy * 0.66 + ny * (s2 + swirl),
        p1.x, p1.y,
      );
      ctx.stroke();
    }
  }
  ctx.setLineDash([]);
  // orb glows
  const maxNode = Math.max(1, ...nodes.map(bytesOf));
  for (const nd of nodes) {
    const p = G.pos.get(nd.id);
    if (!p) continue;
    const dim = focus && !focus.has(nd.id) ? 0.2 : 1;
    const r = 14 + 26 * Math.sqrt(bytesOf(nd) / maxNode);
    const gl = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, r * 1.6);
    gl.addColorStop(0, colourOf(nd, 0.85 * dim));
    gl.addColorStop(0.3, colourOf(nd, 0.4 * dim));
    gl.addColorStop(1, colourOf(nd, 0));
    ctx.fillStyle = gl;
    ctx.beginPath();
    ctx.arc(p.x, p.y, r * 1.6, 0, TAU);
    ctx.fill();
  }
  ctx.globalCompositeOperation = "source-over";
}

/** The third eye: aperture = activity. `t` animates the corona when motion is allowed. */
function drawEye(ctx: CanvasRenderingContext2D, size: number, open: number, t: number, lighter: boolean, dpr: number, paused: boolean) {
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, size, size);
  const c = size / 2, hgt = size * 0.16, wid = 3 + 27 * open;
  ctx.globalCompositeOperation = "lighter";
  if (!lighter) {
    const R = mulberry(9), rays = Math.round(14 + 160 * open);
    for (let i = 0; i < rays; i++) {
      const a = R() * TAU, base = (0.3 + R() * R()) * (40 + 150 * open), breathe = 1 + 0.08 * Math.sin(t * 1.3 + i);
      const len = base * breathe, r0 = 26;
      const g = ctx.createLinearGradient(c + Math.cos(a) * r0, c + Math.sin(a) * r0, c + Math.cos(a) * (r0 + len), c + Math.sin(a) * (r0 + len));
      const hue = 20 + R() * 30;
      g.addColorStop(0, `hsl(${hue} 100% 65% / ${0.12 + 0.3 * open})`);
      g.addColorStop(1, `hsl(${hue} 100% 60% / 0)`);
      ctx.strokeStyle = g;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(c + Math.cos(a) * r0, c + Math.sin(a) * r0 * 1.15);
      ctx.lineTo(c + Math.cos(a) * (r0 + len), c + Math.sin(a) * (r0 + len) * 1.15);
      ctx.stroke();
    }
  }
  const halo = ctx.createRadialGradient(c, c, 0, c, c, hgt * 2.2);
  halo.addColorStop(0, `rgba(255, 170, 90, ${0.18 + 0.3 * open})`);
  halo.addColorStop(1, "rgba(255, 120, 60, 0)");
  ctx.fillStyle = halo;
  ctx.fillRect(0, 0, size, size);
  ctx.globalCompositeOperation = "source-over";
  ctx.save();
  ctx.translate(c, c);
  const eye = new Path2D();
  eye.moveTo(0, -hgt);
  eye.bezierCurveTo(wid * 1.7, -hgt * 0.35, wid * 1.7, hgt * 0.35, 0, hgt);
  eye.bezierCurveTo(-wid * 1.7, hgt * 0.35, -wid * 1.7, -hgt * 0.35, 0, -hgt);
  const ir = ctx.createRadialGradient(0, 0, 1, 0, 0, hgt);
  const heat = paused ? 0 : open;
  ir.addColorStop(0, `rgba(255, 252, 235, ${0.6 + 0.4 * heat})`);
  ir.addColorStop(0.25, `rgba(255, 180, 80, ${0.5 + 0.5 * heat})`);
  ir.addColorStop(0.6, `rgba(230, 70, 30, ${0.35 + 0.4 * heat})`);
  ir.addColorStop(1, "rgba(60, 10, 40, 0.2)");
  ctx.fillStyle = ir;
  ctx.fill(eye);
  ctx.lineWidth = 1.2;
  ctx.strokeStyle = "rgba(255, 225, 180, 0.85)";
  ctx.stroke(eye);
  ctx.fillStyle = "rgba(3, 2, 8, 0.92)";
  ctx.beginPath();
  ctx.ellipse(0, 0, Math.max(1, wid * 0.28), hgt * 0.42, 0, 0, TAU);
  ctx.fill();
  ctx.restore();
}

/** Nodes on the paths of `id` (both directions), or null. */
function pathsOf(id: string | null, edges: BEdge[]): Set<string> | null {
  if (!id) return null;
  const s = new Set([id]);
  // downstream
  let grow = true;
  const down = new Set([id]);
  while (grow) {
    grow = false;
    for (const e of edges) if (down.has(e.from) && !down.has(e.to)) (down.add(e.to), (grow = true));
  }
  const up = new Set([id]);
  grow = true;
  while (grow) {
    grow = false;
    for (const e of edges) if (up.has(e.to) && !up.has(e.from)) (up.add(e.from), (grow = true));
  }
  down.forEach((x) => s.add(x));
  up.forEach((x) => s.add(x));
  return s;
}

function useSize(ref: React.RefObject<HTMLElement | null>) {
  const [size, setSize] = useState({ w: 0, h: 0 });
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setSize({ w: el.clientWidth, h: el.clientHeight }));
    ro.observe(el);
    return () => ro.disconnect();
  }, [ref]);
  return size;
}

export default function Bindu({ appName, icons }: { appName: (id: string) => string; icons: Record<string, string> }) {
  const nav = useNav();
  const [windowSecs, setWindowSecs] = useState(300);
  const [focusId, setFocusId] = useState<string | null>(null);
  const [hoverId, setHoverId] = useState<string | null>(null);
  const [table, setTable] = useState(false);
  const [full, setFull] = useState(false);
  const [lighter, setLighter] = useLighterDrawing();
  const { visible, motion } = useMotion();
  const graph = useLivePoll(() => fetchMetroGraph(windowSecs, []), [windowSecs], 2000, !table).value;
  const prints = useLivePoll(() => fetchFingerprints(4), [], 60_000).value;
  const stage = useRef<HTMLDivElement>(null);
  const { w, h } = useSize(stage);
  const fieldA = useRef<HTMLCanvasElement>(null);
  const fieldB = useRef<HTMLCanvasElement>(null);
  const [front, setFront] = useState<0 | 1>(0);
  const eyeCanvas = useRef<HTMLCanvasElement>(null);
  const angles = useRef<Record<NodeKind, Map<string, number>>>({ app: new Map(), service: new Map(), network: new Map() });
  const watch = useMemo(() => budgetWatch(40), []);

  const data = useMemo(() => (graph ? fold(graph) : { nodes: [] as BNode[], edges: [] as BEdge[] }), [graph]);
  const nodes = data.nodes.map((n) => (n.kind === "app" && !n.id.startsWith("more:") ? { ...n, label: appName(n.key) || n.label } : n));
  const edges = data.edges;

  // geometry; angles persist across ticks so nothing jumps
  const G: Geometry | null = useMemo(() => {
    if (!w || !h) return null;
    // labels need room beside the outer ring; a narrow stage gives them less, and shorter names
    const S = Math.max(120, Math.min(w / 2 - (w < 720 ? 124 : 130), h / 2 - 40));
    const cx = w / 2, cy = h / 2;
    const radius = { app: S * 0.42, service: S * 0.71, network: S * 0.98 };
    const pos = new Map<string, { x: number; y: number; a: number }>();
    const ring = (kind: NodeKind) => nodes.filter((n) => n.kind === kind).sort((a, b) => bytesOf(b) - bytesOf(a)).map((n) => n.id);
    const prefer = (id: string, side: "from" | "to") =>
      circMean(
        edges
          .filter((e) => (side === "from" ? e.to === id : e.from === id))
          .map((e) => [pos.get(side === "from" ? e.from : e.to)?.a ?? NaN, e.bytes] as [number, number])
          .filter(([a]) => !Number.isNaN(a)),
      );
    const set = (kind: NodeKind, pref: (id: string) => number | null) => {
      const a = placeRing(ring(kind), angles.current[kind], pref);
      angles.current[kind] = a;
      a.forEach((ang, id) => pos.set(id, { x: cx + Math.cos(ang) * radius[kind], y: cy + Math.sin(ang) * radius[kind], a: ang }));
    };
    set("app", () => null);
    set("service", (id) => prefer(id, "from"));
    set("network", (id) => prefer(id, "from"));
    return { w, h, cx, cy, radius, pos };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [w, h, data]);

  const lit = pathsOf(focusId ?? hoverId, edges);
  const litKey = lit ? [...lit].sort().join("|") : "";

  // field: redraw into the back canvas, then cross-fade
  useEffect(() => {
    if (!G || !visible || table) return;
    const back = front === 0 ? fieldB.current : fieldA.current;
    if (!back) return;
    const dpr = canvasDpr();
    back.width = Math.round(G.w * dpr);
    back.height = Math.round(G.h * dpr);
    const ctx = back.getContext("2d");
    if (!ctx) return;
    const t0 = performance.now();
    drawField(ctx, G, nodes, edges, lit, lighter, dpr);
    watch(performance.now() - t0);
    setFront((f) => (f === 0 ? 1 : 0));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [G, litKey, lighter, visible, table]);

  // eye: aperture follows the current rate; breathes only with motion allowed
  const rate = nodes.filter((n) => n.kind === "app").reduce((t, n) => t + n.rate, 0);
  const open = graph?.paused ? 0.02 : Math.max(0.04, Math.min(1, Math.log10(rate + 1) / 7.2));
  const eyeSize = G ? Math.min(420, G.radius.app * 2.4) : 300;
  useEffect(() => {
    const c = eyeCanvas.current;
    if (!c || !visible || table) return;
    const dpr = canvasDpr();
    c.width = Math.round(eyeSize * dpr);
    c.height = Math.round(eyeSize * dpr);
    const ctx = c.getContext("2d");
    if (!ctx) return;
    if (!motion || lighter) {
      drawEye(ctx, eyeSize, open, 0, lighter, dpr, !!graph?.paused);
      return;
    }
    // ≤10 fps: slow breathing needs no more
    return paced(100, (now) => drawEye(ctx, eyeSize, open, now / 1000, false, dpr, !!graph?.paused));
  }, [eyeSize, open, motion, lighter, visible, table, graph?.paused]);

  // immersive fullscreen: the window, and the sidebar hidden
  useEffect(() => {
    document.documentElement.classList.toggle("bindu-full", full);
    getCurrentWindow()
      .setFullscreen(full)
      .catch(() => {});
    return () => {
      document.documentElement.classList.remove("bindu-full");
      if (full) getCurrentWindow().setFullscreen(false).catch(() => {});
    };
  }, [full]);

  const byPrint = new Map((prints ?? []).map((f) => [f.app, f]));
  const focusNode = nodes.find((n) => n.id === (focusId ?? hoverId));
  const total = graph ? graph.bytesIn + graph.bytesOut : 0;
  const ordered = (["app", "service", "network"] as NodeKind[]).flatMap((k) =>
    nodes.filter((n) => n.kind === k).sort((a, b) => (angles.current[k].get(a.id) ?? 0) - (angles.current[k].get(b.id) ?? 0)),
  );

  // labels that would overprint a busier node's label or orb are hidden until pointed at
  const maxNode = Math.max(1, ...nodes.map(bytesOf));
  const orbR = (n: BNode) => (n.kind === "app" ? 17 : 6 + 9 * Math.sqrt(bytesOf(n) / maxNode));
  // network names drop their AS number unless two networks would then read the same
  const bare = (n: BNode) => n.label.replace(/\s*\(AS\d+\)$/, "");
  const bareCount = new Map<string, number>();
  for (const n of nodes) if (n.kind === "network") bareCount.set(bare(n), (bareCount.get(bare(n)) ?? 0) + 1);
  const shownName = (n: BNode) => (n.kind === "network" && (bareCount.get(bare(n)) ?? 0) < 2 ? bare(n) : n.label);
  const hiddenLabels = new Set<string>();
  const labelWidth = new Map<string, number>();
  if (G) {
    type Box = [number, number, number, number];
    const narrow = window.innerWidth <= 1240;
    const hit = (a: Box, b: Box) => a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3];
    // other labels, and the cores of app orbs (their icons), are obstacles
    const taken: Box[] = nodes.flatMap((n) => {
      const p = G.pos.get(n.id);
      const r = n.kind === "app" ? 10 : 0;
      return p && r ? [[p.x - r, p.y - r, p.x + r, p.y + r] as Box] : [];
    });
    for (const n of [...nodes].sort((a, b) => bytesOf(b) - bytesOf(a))) {
      const p = G.pos.get(n.id);
      if (!p) continue;
      const r = orbR(n);
      const below = n.kind !== "network";
      const tw = Math.min(shownName(n).length * 6.6, narrow ? 96 : below ? 130 : 112) + 4;
      const own = (b: Box) => b[0] === p.x - 10 && b[1] === p.y - 10;
      const others = taken.filter((b) => !own(b));
      if (below) {
        // a label under its orb narrows (with an ellipsis) to fit between its neighbours
        const top = p.y + r + 3, bottom = top + 30;
        let half = tw / 2;
        for (const b of others) {
          if (b[1] >= bottom || b[3] <= top) continue;
          half = Math.min(half, b[0] >= p.x ? b[0] - p.x : b[2] <= p.x ? p.x - b[2] : 0);
        }
        half -= 3;
        if (half < 26) hiddenLabels.add(n.id);
        else {
          if (half * 2 < tw) labelWidth.set(n.id, Math.floor(half * 2));
          taken.push([p.x - half, top, p.x + half, bottom]);
        }
      } else {
        const box: Box = Math.cos(p.a) >= 0 ? [p.x + r + 7, p.y - 15, p.x + r + 7 + tw, p.y + 15] : [p.x - r - 7 - tw, p.y - 15, p.x - r - 7, p.y + 15];
        if (others.some((b) => hit(b, box))) hiddenLabels.add(n.id);
        else taken.push(box);
      }
    }
  }

  const open_ = (n: BNode) => {
    if (n.id.startsWith("more:")) return nav.push({ section: "metro" });
    if (n.kind === "app") nav.openApp(n.key);
    else if (n.kind === "service") nav.openService(n.key);
    else if (n.key) nav.investigate({ kind: "asn", value: n.key });
  };
  const river = (n: BNode) =>
    nav.filterRiver(n.kind === "app" ? { app: n.key } : n.kind === "service" ? { service: n.key } : { asn: n.key });

  const onKey = (e: ReactKeyboardEvent) => {
    if (e.key === "Escape" && (focusId || full)) {
      e.stopPropagation();
      e.preventDefault();
      if (focusId) setFocusId(null);
      else setFull(false);
    } else if (e.key.toLowerCase() === "f" && !e.ctrlKey && !e.altKey) setFull((v) => !v);
    else if (e.key.toLowerCase() === "t" && !e.ctrlKey && !e.altKey) setTable((v) => !v);
    else if (e.key.toLowerCase() === "r" && focusNode && !e.ctrlKey) river(focusNode);
  };

  const partners = focusNode
    ? edges
        .filter((e) => e.from === focusNode.id || e.to === focusNode.id)
        .map((e) => ({ id: e.from === focusNode.id ? e.to : e.from, bytes: e.bytes, ev: e.evidence }))
        .sort((a, b) => b.bytes - a.bytes)
    : [];
  const evid = focusNode
    ? partners.reduce((t, p) => [t[0] + p.ev[0], t[1] + p.ev[1], t[2] + p.ev[2]], [0, 0, 0])
    : [0, 0, 0];
  const evT = evid[0] + evid[1] + evid[2] || 1;
  const pct = (v: number) => `${Math.round((100 * v) / evT)}%`;
  const label = (id: string) => nodes.find((n) => n.id === id)?.label ?? id;
  const win = WINDOWS.find((x) => x.secs === windowSecs)!;

  return (
    <div className={full ? "bindu full" : "bindu"} onKeyDown={onKey}>
      <div className="bindu-stage" ref={stage} onClick={(e) => e.target === e.currentTarget && setFocusId(null)}>
        {!table && (
          <>
            <canvas ref={fieldA} className={front === 0 ? "bindu-field on" : "bindu-field"} aria-hidden="true" />
            <canvas ref={fieldB} className={front === 1 ? "bindu-field on" : "bindu-field"} aria-hidden="true" />
            {G && (
              <canvas
                ref={eyeCanvas}
                className="bindu-eye"
                aria-hidden="true"
                style={{ width: eyeSize, height: eyeSize, left: G.cx - eyeSize / 2, top: G.cy - eyeSize / 2 }}
              />
            )}
            {G &&
              ordered.map((n) => {
                const p = G.pos.get(n.id);
                if (!p) return null;
                const r = orbR(n);
                const outward = `${n.kind !== "network" ? "below" : Math.cos(p.a) >= 0 ? "right" : "left"}${hiddenLabels.has(n.id) ? " crowded" : ""}`;
                const dim = lit && !lit.has(n.id);
                const word = n.kind === "app" ? "App" : n.kind === "service" ? "Service" : "Network";
                return (
                  <button
                    key={n.id}
                    type="button"
                    className={`bindu-node ${n.kind} ${outward}${dim ? " dim" : ""}${focusId === n.id ? " focused" : ""}`}
                    style={{ left: p.x, top: p.y, ["--r" as string]: `${r}px` }}
                    aria-pressed={focusId === n.id}
                    aria-label={`${word} ${n.label}: ${formatBytes(bytesOf(n))} in the last ${win.label}, ${formatBytes(n.bytesIn)} down, ${formatBytes(n.bytesOut)} up`}
                    onMouseEnter={() => setHoverId(n.id)}
                    onMouseLeave={() => setHoverId(null)}
                    onFocus={() => setHoverId(n.id)}
                    onBlur={() => setHoverId(null)}
                    onClick={() => setFocusId((f) => (f === n.id ? null : n.id))}
                    onDoubleClick={() => open_(n)}
                    onKeyDown={(e) => e.key === "Enter" && (e.preventDefault(), focusId === n.id ? open_(n) : setFocusId(n.id))}
                  >
                    <span className="bindu-orb" aria-hidden="true">
                      {n.kind === "app" && !n.id.startsWith("more:") ? (
                        <>
                          <Sigil name={n.key} bins={sigilBins(n.key, byPrint.get(n.key))} size={34} level={Math.min(1, 0.3 + Math.log10(n.rate + 1) / 8)} />
                          {n.iconKey && icons[n.iconKey] && <img className="bindu-icon" src={icons[n.iconKey]} alt="" />}
                        </>
                      ) : null}
                    </span>
                    <span className="bindu-label" aria-hidden="true">
                      <span className="bindu-name" style={labelWidth.has(n.id) ? { maxWidth: labelWidth.get(n.id) } : undefined}>{shownName(n)}</span>
                      <span className="bindu-bytes">{formatBytes(bytesOf(n))}</span>
                    </span>
                  </button>
                );
              })}
            {graph && nodes.length === 0 && (
              <p className="bindu-quiet" role="status">
                {graph.paused ? "Monitoring is paused." : `Quiet. Nothing used the network in the last ${win.label}.`}
              </p>
            )}
          </>
        )}
        {table && (
          <div className="bindu-table">
            <h2 className="list-title">Apps → services</h2>
            <EdgeTable edges={edges.filter((e) => e.from.startsWith("app:") || e.from === "more:app")} label={label} />
            <h2 className="list-title">Services → networks</h2>
            <EdgeTable edges={edges.filter((e) => !(e.from.startsWith("app:") || e.from === "more:app"))} label={label} />
          </div>
        )}
        <p className="bindu-note">Radius is logical distance from you, not geography</p>
      </div>

      <aside className="bindu-panel" aria-label="Bindu">
        <p className="caps">Trinetra · Bindu</p>
        <h1 tabIndex={-1}>{graph?.paused ? "Paused" : open > 0.6 ? "Busy" : open > 0.25 ? "Active" : "Quiet"}</h1>
        <div className="segmented" role="radiogroup" aria-label="Time window">
          {WINDOWS.map((x) => (
            <button key={x.secs} type="button" role="radio" aria-checked={windowSecs === x.secs} onClick={() => setWindowSecs(x.secs)}>
              {x.label}
            </button>
          ))}
        </div>
        <p className="bindu-total">{formatBytes(total)}</p>
        <p className="bindu-split">
          <span className="down">↓ {formatBytes(graph?.bytesIn ?? 0)}</span> <span className="up">↑ {formatBytes(graph?.bytesOut ?? 0)}</span>
          <span className="subtle"> · now {formatRate(rate)}</span>
        </p>

        {focusNode ? (
          <section className="bindu-readout" aria-live="polite">
            <p className="caps">{focusId ? "Focused" : "Pointing at"} {focusNode.kind}</p>
            <p className="bindu-focus-name">{focusNode.label}</p>
            <p className="mono">
              {formatBytes(bytesOf(focusNode))} · ↓ {formatBytes(focusNode.bytesIn)} · ↑ {formatBytes(focusNode.bytesOut)}
            </p>
            <p className="mono subtle">
              seen {pct(evid[0])} · inferred {pct(evid[1])} · unknown {pct(evid[2])}
            </p>
            <ul className="bindu-partners">
              {partners.slice(0, 6).map((p) => (
                <li key={p.id}>
                  <span>{label(p.id)}</span>
                  <span className="mono">{formatBytes(p.bytes)}</span>
                </li>
              ))}
            </ul>
            <div className="bindu-actions">
              <button type="button" className="link" onClick={() => open_(focusNode)}>
                Open details
              </button>
              {!focusNode.id.startsWith("more:") && (
                <button type="button" className="link" onClick={() => river(focusNode)}>
                  Show in River
                </button>
              )}
            </div>
          </section>
        ) : (
          <p className="subtle bindu-hint">Point at a light to read it. Click to follow its paths; Enter opens it.</p>
        )}

        <dl className="bindu-legend">
          <dt>Centre</dt>
          <dd>This computer. The eye opens with activity.</dd>
          <dt>Orbits</dt>
          <dd>Apps · services reached · networks that carried them</dd>
          <dt>Threads</dt>
          <dd>Real bytes. Solid = seen in the connection, broken = inferred, dotted = unknown.</dd>
        </dl>
        <div className="bindu-tools">
          <button type="button" className="link" onClick={() => setTable((v) => !v)} aria-pressed={table}>
            {table ? "Show the observatory" : "Show as a table"} <kbd>T</kbd>
          </button>
          <button type="button" className="link" onClick={() => setFull((v) => !v)} aria-pressed={full}>
            {full ? "Leave full screen" : "Full screen"} <kbd>F</kbd>
          </button>
          <label className="check">
            <input type="checkbox" checked={lighter} onChange={(e) => setLighter(e.target.checked)} /> Lighter drawing
          </label>
        </div>
      </aside>
    </div>
  );
}

function EdgeTable({ edges, label }: { edges: BEdge[]; label: (id: string) => string }) {
  if (!edges.length) return <p className="subtle">Nothing in this window.</p>;
  return (
    <table className="data-table">
      <thead>
        <tr>
          <th scope="col">From</th>
          <th scope="col">To</th>
          <th scope="col" className="num">Bytes</th>
          <th scope="col" className="num">Upload</th>
          <th scope="col">How it is known</th>
        </tr>
      </thead>
      <tbody>
        {[...edges]
          .sort((a, b) => b.bytes - a.bytes)
          .map((e) => {
            const t = e.evidence[0] + e.evidence[1] + e.evidence[2] || 1;
            return (
              <tr key={e.from + e.to}>
                <td>{label(e.from)}</td>
                <td>{label(e.to)}</td>
                <td className="num">{formatBytes(e.bytes)}</td>
                <td className="num">{formatBytes(e.up)}</td>
                <td>
                  {Math.round((100 * e.evidence[0]) / t)}% seen · {Math.round((100 * e.evidence[1]) / t)}% inferred ·{" "}
                  {Math.round((100 * e.evidence[2]) / t)}% unknown
                </td>
              </tr>
            );
          })}
      </tbody>
    </table>
  );
}
