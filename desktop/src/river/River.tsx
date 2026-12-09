// Packet River. OWNER: UX workstream.
// A horizontally scrolling timeline: one lane per app, download above each lane's centre line
// (glacier), upload below (alpenglow). Aggregated per second for the last 15 minutes, 5-minute
// history buckets beyond. Gaps (monitoring paused or not observed) are hatched, never drawn as
// zero. Rendering is one canvas; React re-renders only when data or controls change.
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent } from "react";
import { fetchNow, formatBytes, networkLabel, serviceLabel, type NowSnapshot } from "../api";
import { displayName } from "../apps";
import { useNav, type TrafficFilter } from "../nav";
import { CopyValue } from "../ui/CopyValue";
import { ContextTarget } from "../ui/ContextMenu";
import { useLivePoll, useReducedMotion, useVisible } from "../glance/live";
import { fetchActivityWindow, fetchIntervalDetail, RING_SECS, type ActivityWindow, type IntervalDetail, type Share } from "./api";

const WINDOWS = [
  { secs: 10, label: "10 s" },
  { secs: 60, label: "60 s" },
  { secs: 300, label: "5 min" },
  { secs: 900, label: "15 min" },
  { secs: 3600, label: "1 h" },
  { secs: 6 * 3600, label: "6 h" },
  { secs: 24 * 3600, label: "24 h" },
] as const;
const LANE_H = 42;
const AXIS_H = 24;
const MAX_VISIBLE_LANES = 16;

interface Selection {
  from: number;
  to: number;
  /** Narrowed to one lane (a clicked burst) */
  app?: string;
}

const nowSec = () => Date.now() / 1000;
const clockTime = (t: number, secs = true) =>
  new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: secs ? "2-digit" : undefined });
const isoTime = (t: number) => new Date(t * 1000).toISOString();
const total = (x: { bytesIn: number; bytesOut: number }) => x.bytesIn + x.bytesOut;

function cssColors() {
  const cs = getComputedStyle(document.documentElement);
  const v = (n: string, f: string) => cs.getPropertyValue(n).trim() || f;
  return {
    down: v("--glacier", "#8cc4d4"),
    up: v("--alpenglow", "#e6a68c"),
    gold: v("--gold", "#eec27e"),
    text2: v("--text-2", "#9aa6b8"),
    slate: v("--slate", "#2e3a4d"),
    raised: v("--navy-raised", "#1a2336"),
  };
}

/** Names for app ids from the live snapshot (refreshed every few seconds). */
function useAppNames() {
  const { value } = useLivePoll<NowSnapshot>(fetchNow, [], 5000);
  return useMemo(() => {
    const names = new Map(value?.appNames ?? []);
    for (const a of value?.apps ?? []) names.set(a.id, displayName(a));
    names.set("unattributed", "Unidentified apps");
    names.set("system", "System traffic");
    names.set("*other", "Other apps");
    return (id: string) => names.get(id) ?? id;
  }, [value]);
}

/** Keeps lane order stable: existing lanes keep their place, new ones join at the bottom. */
function useLaneOrder(data: ActivityWindow | undefined): string[] {
  const order = useRef<string[]>([]);
  return useMemo(() => {
    if (!data) return order.current;
    const present = new Set(data.lanes.filter((l) => l.bytesIn + l.bytesOut > 0).map((l) => l.app));
    const kept = order.current.filter((a) => present.has(a));
    for (const l of data.lanes) if (present.has(l.app) && !kept.includes(l.app)) kept.push(l.app);
    // "Other apps" always last
    const next = [...kept.filter((a) => a !== "*other"), ...kept.filter((a) => a === "*other")];
    order.current = next;
    return next;
  }, [data]);
}

interface DrawState {
  data?: ActivityWindow;
  order: string[];
  viewEnd: number;
  windowSecs: number;
  follow: boolean;
  selection: Selection | null;
  cursor: number | null;
  dragging: Selection | null;
}

function draw(canvas: HTMLCanvasElement, st: DrawState, colors: ReturnType<typeof cssColors>, live: number) {
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.width / dpr;
  const h = canvas.height / dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const lanesH = h - AXIS_H;
  const end = st.follow ? live : st.viewEnd;
  const start = end - st.windowSecs;
  const x = (t: number) => ((t - start) / st.windowSecs) * w;
  const d = st.data;
  const lanes = st.order.slice(0, MAX_VISIBLE_LANES);

  // lane backgrounds and centre lines
  lanes.forEach((_, i) => {
    if (i % 2) {
      ctx.fillStyle = "rgba(255,255,255,0.018)";
      ctx.fillRect(0, i * LANE_H, w, LANE_H);
    }
    ctx.fillStyle = "rgba(232,236,242,0.08)";
    ctx.fillRect(0, i * LANE_H + LANE_H / 2, w, 1);
  });

  if (d) {
    const res = d.resolution;
    const n = d.covered.length;
    // gaps: monitoring not recording (paused or not observed) — hatched, never zero
    ctx.save();
    ctx.beginPath();
    for (let i = 0; i < n; i++) {
      const t = d.from + i * res;
      if (d.covered[i] || t >= Math.floor(nowSec()) - 1) continue;
      const x0 = x(t);
      const x1 = x(t + res);
      if (x1 < 0 || x0 > w) continue;
      ctx.rect(x0, 0, x1 - x0, lanesH);
    }
    ctx.clip();
    ctx.fillStyle = "rgba(154,166,184,0.07)";
    ctx.fillRect(0, 0, w, lanesH);
    ctx.strokeStyle = "rgba(154,166,184,0.16)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let k = -lanesH; k < w + lanesH; k += 8) {
      ctx.moveTo(k, lanesH);
      ctx.lineTo(k + lanesH, 0);
    }
    ctx.stroke();
    ctx.restore();

    let max = 1;
    for (const l of d.lanes) for (const [a, b] of l.series) max = Math.max(max, a, b);
    const half = LANE_H / 2 - 3;
    const bw = Math.max(1, (res / st.windowSecs) * w - (res / st.windowSecs) * w * 0.18);
    lanes.forEach((app, li) => {
      const lane = d.lanes.find((l) => l.app === app);
      if (!lane) return;
      const cy = li * LANE_H + LANE_H / 2;
      for (let i = 0; i < lane.series.length; i++) {
        const [vin, vout] = lane.series[i];
        if (!vin && !vout) continue;
        const t = d.from + i * res;
        const x0 = x(t);
        if (x0 + bw < 0 || x0 > w) continue;
        if (vin) {
          const hh = Math.max(1.5, Math.sqrt(vin / max) * half);
          ctx.fillStyle = lane.split ? colors.down : colors.gold;
          ctx.fillRect(x0, cy - hh, bw, hh);
        }
        if (vout) {
          const hh = Math.max(1.5, Math.sqrt(vout / max) * half);
          ctx.fillStyle = colors.up;
          ctx.fillRect(x0, cy + 1, bw, hh);
        }
      }
    });
  }

  // selection and drag
  for (const [sel, alpha] of [
    [st.selection, 0.16],
    [st.dragging, 0.22],
  ] as const) {
    if (!sel) continue;
    const x0 = x(sel.from);
    const x1 = x(sel.to);
    const li = sel.app ? lanes.indexOf(sel.app) : -1;
    const y0 = li >= 0 ? li * LANE_H : 0;
    const hh = li >= 0 ? LANE_H : lanesH;
    ctx.fillStyle = `rgba(140,196,212,${alpha})`;
    ctx.fillRect(x0, y0, Math.max(2, x1 - x0), hh);
    ctx.strokeStyle = colors.down;
    ctx.lineWidth = 1;
    ctx.strokeRect(x0 + 0.5, y0 + 0.5, Math.max(2, x1 - x0) - 1, hh - 1);
  }
  if (st.cursor !== null) {
    ctx.fillStyle = colors.gold;
    ctx.fillRect(Math.round(x(st.cursor)), 0, 1.5, lanesH);
  }

  // time axis
  ctx.fillStyle = colors.text2;
  ctx.font = "11px 'Segoe UI Variable Text', 'Segoe UI', system-ui, sans-serif";
  ctx.textBaseline = "top";
  const step = niceStep(st.windowSecs, w);
  const first = Math.ceil(start / step) * step;
  for (let t = first; t <= end; t += step) {
    const px = x(t);
    ctx.fillRect(px, lanesH, 1, 4);
    const label = st.follow && st.windowSecs <= RING_SECS ? relLabel(t - end) : clockTime(t, step < 60);
    const tw = ctx.measureText(label).width;
    if (px - tw / 2 > 0 && px + tw / 2 < w) ctx.fillText(label, px - tw / 2, lanesH + 7);
  }
}

function niceStep(windowSecs: number, w: number): number {
  const target = windowSecs / Math.max(2, w / 90);
  const steps = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600];
  return steps.find((s) => s >= target) ?? 21600;
}
const relLabel = (d: number) => (Math.round(d) === 0 ? "now" : Math.abs(d) < 60 ? `${Math.round(d)} s` : `${Math.round(d / 60)} min`);

function ShareBars({ items, label, render }: { items: Share[]; label: string; render: (s: Share) => ReactNode }) {
  const sum = Math.max(1, items.reduce((a, s) => a + total(s), 0));
  if (items.length === 0) return null;
  return (
    <section className="river-share" aria-label={label}>
      <h3>{label}</h3>
      <ul role="list">
        {items.slice(0, 8).map((s) => (
          <li key={s.key + s.label}>
            <span className="river-share-name">{render(s)}</span>
            <span className="river-share-value">
              <CopyValue value={String(total(s))} label={`${label} bytes`}>
                {formatBytes(total(s))}
              </CopyValue>
              <span className="subtle"> {Math.round((total(s) / sum) * 100)}%</span>
            </span>
            <span className="bar" aria-hidden="true">
              <span className="fill" style={{ width: `${Math.max(1.5, (total(s) / sum) * 100)}%` }} />
            </span>
          </li>
        ))}
      </ul>
      {items.length > 8 && <p className="subtle">and {items.length - 8} more</p>}
    </section>
  );
}

function Detail({ sel, filter, appName, onClose }: { sel: Selection; filter: TrafficFilter; appName: (id: string) => string; onClose: () => void }) {
  const nav = useNav();
  const f: TrafficFilter = { ...filter, ...(sel.app ? { app: sel.app } : {}) };
  const live = sel.to > nowSec() - 2;
  const { value: d, error } = useLivePoll<IntervalDetail>(() => fetchIntervalDetail(sel.from, sel.to, f), [sel.from, sel.to, sel.app, JSON.stringify(filter)], live ? 2000 : 60_000);
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => heading.current?.focus(), [sel.from, sel.to, sel.app]);
  const span = sel.to - sel.from;
  const scoped = { ...f, from: sel.from, to: sel.to };
  const topNet = d?.networks.find((n) => n.key);
  return (
    <aside className="river-detail" aria-labelledby="river-detail-title">
      <header>
        <h2 id="river-detail-title" tabIndex={-1} ref={heading}>
          {span <= 1 ? clockTime(sel.from) : `${clockTime(sel.from)} – ${clockTime(sel.to)}`}
          {sel.app ? ` · ${appName(sel.app)}` : ""}
        </h2>
        <button type="button" className="river-close" aria-label="Close interval details" onClick={onClose}>
          ×
        </button>
      </header>
      <p className="subtle">
        <CopyValue value={isoTime(sel.from)} label="start time">
          {span} s from {new Date(sel.from * 1000).toLocaleString()}
        </CopyValue>
      </p>
      {error && <p className="notice">Details can’t be loaded ({error}).</p>}
      {d && (
        <>
          <div className="river-figures">
            <div>
              <span className="rate-label"><span className="dot in" aria-hidden="true" />Download</span>
              <CopyValue value={String(d.bytesIn)} label="bytes downloaded">{formatBytes(d.bytesIn)}</CopyValue>
            </div>
            <div>
              <span className="rate-label"><span className="dot out" aria-hidden="true" />Upload</span>
              <CopyValue value={String(d.bytesOut)} label="bytes uploaded">{formatBytes(d.bytesOut)}</CopyValue>
            </div>
            <div>
              <span className="rate-label">Recorded</span>
              <span>{Math.min(d.coveredSecs, span)} of {span} s</span>
            </div>
          </div>
          {d.truncated && (
            <p className="notice">Per-connection detail is kept for 15 minutes. Older parts of this interval only appear in History totals.</p>
          )}
          {d.coveredSecs < span && !d.truncated && (
            <p className="subtle">Monitoring wasn’t recording for part of this interval (paused or not observed); that time is a gap, not zero.</p>
          )}
          <div className="river-actions">
            <button type="button" className="action" onClick={() => nav.inspectPackets(scoped)}>
              Inspect packets
            </button>
            <button type="button" className="link" onClick={() => nav.inspectPackets(scoped, true)}>
              Start a targeted capture…
            </button>
            {topNet && (
              <button type="button" className="link" onClick={() => nav.investigate({ kind: "asn", value: topNet.key })}>
                Investigate AS{topNet.key} in Atlas
              </button>
            )}
          </div>
          <p className="subtle">
            Packets are available only where the Packet Lab’s rolling capture kept this interval. Traffic in the same interval
            isn’t necessarily related.
          </p>
          <ShareBars items={d.protocols} label="Protocols" render={(s) => s.key || "Not recorded"} />
          <ShareBars items={d.apps} label="Apps" render={(s) => (
            <button type="button" className="link" onClick={() => nav.openApp(s.key)}>{appName(s.key)}</button>
          )} />
          <ShareBars items={d.services} label="Services" render={(s) => (
            <button type="button" className="link" onClick={() => nav.openService(s.key)}>
              {serviceLabel(s.key)}
              {s.key && s.key !== "*shared" && (
                <span className="subtle"> · {s.observedBytes > 0 ? "observed" : "inferred"}</span>
              )}
            </button>
          )} />
          <ShareBars items={d.networks} label="Networks" render={(s) =>
            s.key ? (
              <ContextTarget target={{ kind: "asn", value: s.key }} filter={{ asn: s.key, from: sel.from, to: sel.to }}>
                <button type="button" className="link" onClick={() => nav.investigate({ kind: "asn", value: s.key })}>
                  {networkLabel({ asn: s.key, organisation: s.label })}
                </button>
              </ContextTarget>
            ) : (
              "Unknown network"
            )
          } />
          <section className="river-share">
            <h3>Connections</h3>
            {d.connections.length === 0 ? (
              <p className="subtle">No connections recorded in this interval.</p>
            ) : (
              <div className="river-table-wrap">
                <table className="river-table">
                  <thead>
                    <tr>
                      <th scope="col">Remote</th>
                      <th scope="col">Port</th>
                      <th scope="col">Proto</th>
                      <th scope="col">App</th>
                      <th scope="col">Service</th>
                      <th scope="col">Network</th>
                      <th scope="col" className="num">Bytes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.connections.slice(0, 100).map((c, i) => (
                      <tr key={i}>
                        <td>
                          {c.remote ? (
                            <CopyValue value={c.remote} target={{ kind: "ip", value: c.remote }} label="IP address" />
                          ) : (
                            <span className="subtle" title="Address detail folded during a very busy second">Several</span>
                          )}
                        </td>
                        <td>{c.port !== null ? <CopyValue value={String(c.port)} label="port" /> : "—"}</td>
                        <td>{c.protocol ?? "—"}</td>
                        <td>{appName(c.app)}</td>
                        <td>
                          {c.service === null ? <span className="subtle">Not identified</span> : serviceLabel(c.service)}
                          {c.service && c.service !== "*shared" && (
                            <span className="subtle">{c.observedBytes > 0 ? " · observed" : " · inferred"}</span>
                          )}
                        </td>
                        <td>
                          {c.asn ? (
                            <CopyValue value={`AS${c.asn}`} target={{ kind: "asn", value: c.asn }} label="AS number">
                              {c.organisation ? `${c.organisation} (AS${c.asn})` : `AS${c.asn}`}
                            </CopyValue>
                          ) : (
                            <span className="subtle">Unknown</span>
                          )}
                        </td>
                        <td className="num">
                          <CopyValue value={String(c.bytesIn + c.bytesOut)} label="bytes">
                            ↓ {formatBytes(c.bytesIn)} · ↑ {formatBytes(c.bytesOut)}
                          </CopyValue>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {d.connections.length + d.moreConnections > 100 && (
              <p className="subtle">Showing the 100 largest of {d.connections.length + d.moreConnections}.</p>
            )}
            {d.endpointlessBytes > 0 && (
              <p className="subtle">
                {formatBytes(d.endpointlessBytes)} came from seconds with very many connections; their addresses were folded
                to keep memory bounded (bytes are kept).
              </p>
            )}
            {d.undeterminedBytes > 0 && (
              <p className="subtle">{formatBytes(d.undeterminedBytes)} can’t be checked against this filter (detail folded).</p>
            )}
          </section>
        </>
      )}
    </aside>
  );
}

const sameFilter = (a: TrafficFilter, b: TrafficFilter) => JSON.stringify(a) === JSON.stringify(b);

export default function River({ filter: initial }: { filter?: TrafficFilter }) {
  const nav = useNav();
  const appName = useAppNames();
  const visible = useVisible();
  const reduced = useReducedMotion();
  const startRange = initial?.from !== undefined ? { from: initial.from, to: initial.to ?? initial.from + 60 } : null;
  const [windowSecs, setWindowSecs] = useState<number>(() => {
    if (!startRange) return 60;
    const span = startRange.to - startRange.from;
    return WINDOWS.find((w) => w.secs >= span * 2)?.secs ?? 24 * 3600;
  });
  const [follow, setFollow] = useState(!startRange);
  const [viewEnd, setViewEnd] = useState(() => (startRange ? Math.ceil(startRange.to + (startRange.to - startRange.from) / 2) : Math.floor(nowSec())));
  const [filter, setFilter] = useState<TrafficFilter>(() => {
    const { from: _f, to: _t, ...rest } = initial ?? {};
    return rest;
  });
  const [selection, setSelection] = useState<Selection | null>(startRange);
  const [cursor, setCursor] = useState<number | null>(null);
  const [dragging, setDragging] = useState<Selection | null>(null);

  const history = windowSecs > RING_SECS;
  const fetchEnd = follow ? 0 : viewEnd; // follow mode recomputes "now" per poll
  const poll = useLivePoll<ActivityWindow>(
    () => {
      const e = follow ? Math.floor(nowSec()) + 1 : viewEnd;
      return fetchActivityWindow(e - windowSecs - 1, e, filter);
    },
    [windowSecs, fetchEnd, follow, JSON.stringify(filter)],
    follow ? (history ? 10_000 : 1000) : 60_000,
  );
  const data = poll.value;
  const order = useLaneOrder(data);
  const lanes = order.slice(0, MAX_VISIBLE_LANES);

  // options for the filter menus: everything in the per-second ring
  const options = useLivePoll<IntervalDetail>(() => fetchIntervalDetail(Math.floor(nowSec()) - RING_SECS, Math.floor(nowSec()) + 1), [], 15_000);

  // canvas sizing
  const wrap = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const [size, setSize] = useState({ w: 600, h: 200 });
  const height = Math.max(1, lanes.length) * LANE_H + AXIS_H;
  useLayoutEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setSize({ w: Math.max(200, el.clientWidth), h: height }));
    ro.observe(el);
    setSize({ w: Math.max(200, el.clientWidth), h: height });
    return () => ro.disconnect();
  }, [height]);

  // drawing: a frame loop while following live (smooth scroll), else redraw on change
  const stRef = useRef<DrawState>({ order: [], viewEnd, windowSecs, follow, selection, cursor, dragging });
  stRef.current = { data, order: lanes, viewEnd, windowSecs, follow, selection, cursor, dragging };
  const colors = useMemo(cssColors, []);
  useEffect(() => {
    const c = canvas.current;
    if (!c) return;
    const dpr = window.devicePixelRatio || 1;
    c.width = Math.round(size.w * dpr);
    c.height = Math.round(size.h * dpr);
    c.style.width = `${size.w}px`;
    c.style.height = `${size.h}px`;
    // the newest complete second sits at the right edge; continuous scroll unless reduced motion
    const liveEnd = () => (reduced || history ? Math.floor(nowSec()) : nowSec() - 1);
    draw(c, stRef.current, colors, liveEnd());
    if (!follow || !visible || reduced || history) return;
    let raf = 0;
    const frame = () => {
      draw(c, stRef.current, colors, liveEnd());
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
    return () => cancelAnimationFrame(raf);
  }, [size, follow, visible, reduced, history, colors, data, selection, cursor, dragging, viewEnd, windowSecs, lanes.join("|")]);

  // time / lane under the pointer
  const viewStartNow = () => (follow ? (reduced || history ? Math.floor(nowSec()) : nowSec() - 1) : viewEnd) - windowSecs;
  const res = data?.resolution ?? 1;
  const timeAt = (clientX: number) => {
    const r = canvas.current!.getBoundingClientRect();
    const t = viewStartNow() + ((clientX - r.left) / r.width) * windowSecs;
    return Math.floor(t / res) * res;
  };
  const laneAt = (clientY: number) => {
    const r = canvas.current!.getBoundingClientRect();
    return lanes[Math.floor((clientY - r.top) / LANE_H)];
  };
  const freeze = () => {
    if (follow) {
      setViewEnd(Math.floor(nowSec()) + 1);
      setFollow(false);
    }
  };
  const drag = useRef<{ x: number; t: number } | null>(null);
  const onDown = (e: ReactPointerEvent<HTMLCanvasElement>) => {
    if (e.button !== 0) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    drag.current = { x: e.clientX, t: timeAt(e.clientX) };
  };
  const onMove = (e: ReactPointerEvent<HTMLCanvasElement>) => {
    if (!drag.current || Math.abs(e.clientX - drag.current.x) < 4) return;
    const t = timeAt(e.clientX);
    setDragging({ from: Math.min(t, drag.current.t), to: Math.max(t, drag.current.t) + res });
  };
  const onUp = (e: ReactPointerEvent<HTMLCanvasElement>) => {
    const start = drag.current;
    drag.current = null;
    if (!start) return;
    freeze();
    if (Math.abs(e.clientX - start.x) < 4) {
      // a click: the step under the pointer, in that lane if it has traffic there
      const t = start.t;
      const app = laneAt(e.clientY);
      const lane = data?.lanes.find((l) => l.app === app);
      const i = data ? Math.floor((t - data.from) / res) : -1;
      const busy = lane && i >= 0 && lane.series[i] && (lane.series[i][0] || lane.series[i][1]);
      setSelection({ from: t, to: t + res, app: busy ? app : undefined });
      setCursor(t);
    } else if (dragging) {
      setSelection(dragging);
    }
    setDragging(null);
  };
  const onKey = (e: ReactKeyboardEvent<HTMLCanvasElement>) => {
    const base = cursor ?? Math.floor((follow ? nowSec() - 2 : viewEnd - 1) / res) * res;
    const move = (to: number) => {
      e.preventDefault();
      freeze();
      if (e.shiftKey) {
        const anchor = selection && (selection.from === base || selection.to === base + res) ? (selection.from === base ? selection.to - res : selection.from) : base;
        setSelection({ from: Math.min(anchor, to), to: Math.max(anchor, to) + res });
      }
      setCursor(to);
      if (to < viewEnd - windowSecs || to >= viewEnd) setViewEnd(to + Math.floor(windowSecs / 2));
    };
    if (e.key === "ArrowLeft") move(base - res);
    else if (e.key === "ArrowRight") move(base + res);
    else if (e.key === "PageUp") move(base - res * 10);
    else if (e.key === "PageDown") move(base + res * 10);
    else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      freeze();
      setSelection({ from: base, to: base + res });
    } else if (e.key === "Escape" && (selection || cursor !== null)) {
      e.preventDefault();
      e.stopPropagation();
      setSelection(null);
      setCursor(null);
    }
  };

  // filter menus
  const opt = options.value;
  const setF = (k: keyof TrafficFilter, v: string) =>
    setFilter((f) => {
      const next = { ...f };
      if (v === "*any") delete next[k];
      else (next as Record<string, unknown>)[k] = v;
      return next;
    });
  const sel = (k: "app" | "service" | "asn" | "protocol", label: string, items: Share[] | undefined, name: (s: Share) => string) => {
    const current = filter[k];
    const list = items ?? [];
    const has = current === undefined || list.some((s) => s.key === current);
    return (
      <label className="river-filter">
        <span>{label}</span>
        <select value={current ?? "*any"} onChange={(e) => setF(k, e.target.value)}>
          <option value="*any">All</option>
          {!has && current !== undefined && <option value={current}>{current || "Unknown"}</option>}
          {list.map((s) => (
            <option key={s.key} value={s.key}>
              {name(s)}
            </option>
          ))}
        </select>
      </label>
    );
  };

  const windowTotal = data ? data.total.reduce((a, [i, o]) => [a[0] + i, a[1] + o], [0, 0]) : [0, 0];
  const gapSecs = data ? data.covered.filter((c) => !c).length * data.resolution : 0;
  const filtered = !sameFilter(filter, {});
  const scrubMin = Math.floor(nowSec()) - (history ? 72 * 3600 : RING_SECS) + windowSecs;

  return (
    <>
      <header className="page-header river-header">
        <div>
          <h1 tabIndex={-1}>Packet River</h1>
          <p className="subtle">
            Each app is a lane: download above its line, upload below. Blocks are real aggregated traffic per{" "}
            {history ? "5 minutes" : "second"}; hatched stretches were not recorded.
          </p>
        </div>
        <div className="river-controls">
          <div className="segmented" role="radiogroup" aria-label="Time window">
            {WINDOWS.map((w) => (
              <button
                key={w.secs}
                type="button"
                role="radio"
                aria-checked={windowSecs === w.secs}
                onClick={() => {
                  setWindowSecs(w.secs);
                  setCursor(null);
                }}
              >
                {w.label}
              </button>
            ))}
          </div>
          <button type="button" className={follow ? "pill" : "pill on"} aria-pressed={!follow} onClick={() => (follow ? freeze() : setFollow(true))}>
            {follow ? "❚❚ Pause view" : "▶ Follow live"}
          </button>
        </div>
      </header>
      <p className="subtle river-pause-note">
        {data?.paused
          ? "Monitoring is paused: nothing is recorded, so new time appears as a gap. Resume monitoring from the sidebar."
          : follow
            ? "Pausing the view only stops scrolling — monitoring continues."
            : "View paused — monitoring continues in the background. Drag the timeline or use the slider to scrub."}
      </p>

      <div className="river-filters" role="group" aria-label="Filters">
        {sel("app", "App", opt?.apps, (s) => appName(s.key))}
        {sel("service", "Service", opt?.services, (s) => serviceLabel(s.key))}
        {sel("asn", "Network", opt?.networks, (s) => (s.key ? networkLabel({ asn: s.key, organisation: s.label }) : "Unknown network"))}
        {sel("protocol", "Protocol", opt?.protocols, (s) => s.key || "Not recorded")}
        {filter.address && (
          <span className="river-chip">
            Address <CopyValue value={filter.address} target={{ kind: "ip", value: filter.address }} label="IP address" />
          </span>
        )}
        {filter.port !== undefined && <span className="river-chip">Port {filter.port}</span>}
        {filtered && (
          <button type="button" className="link" onClick={() => setFilter({})}>
            Clear filters
          </button>
        )}
      </div>

      <div className={selection ? "river-body with-detail" : "river-body"}>
        <div className="river-main">
          <div className="river-stage">
            <ul className="river-gutter" role="list" aria-label="Lanes" style={{ height: lanes.length * LANE_H }}>
              {lanes.map((app) => {
                const l = data?.lanes.find((x) => x.app === app);
                return (
                  <li key={app} style={{ height: LANE_H }}>
                    <button
                      type="button"
                      className="river-lane-name"
                      title={`Filter to ${appName(app)}`}
                      onClick={() => app !== "*other" && setFilter((f) => ({ ...f, app }))}
                    >
                      {appName(app)}
                    </button>
                    {l && (
                      <span className="subtle">
                        {l.split ? `↓ ${formatBytes(l.bytesIn)} · ↑ ${formatBytes(l.bytesOut)}` : formatBytes(l.bytesIn)}
                      </span>
                    )}
                  </li>
                );
              })}
            </ul>
            <div className="river-canvas" ref={wrap}>
              <canvas
                ref={canvas}
                tabIndex={0}
                role="img"
                aria-label={`Traffic timeline, ${WINDOWS.find((w) => w.secs === windowSecs)?.label}: ${lanes.length} apps, ${formatBytes(windowTotal[0])} down, ${formatBytes(windowTotal[1])} up${gapSecs ? `, ${gapSecs} s not recorded` : ""}. Arrow keys move the cursor, Shift extends a selection, Enter selects, Escape clears.`}
                onPointerDown={onDown}
                onPointerMove={onMove}
                onPointerUp={onUp}
                onPointerCancel={() => {
                  drag.current = null;
                  setDragging(null);
                }}
                onKeyDown={onKey}
              />
              {data && lanes.length === 0 && (
                <p className="river-empty subtle">
                  {data.paused
                    ? "Monitoring is paused."
                    : filtered
                      ? "No traffic matches these filters in this window."
                      : "No traffic in this window."}
                </p>
              )}
            </div>
          </div>
          {order.length > MAX_VISIBLE_LANES && (
            <p className="subtle">{order.length - MAX_VISIBLE_LANES} quieter apps are not shown; filter by app to see one.</p>
          )}
          {!follow && (
            <label className="river-scrub">
              <span className="subtle">Position</span>
              <input
                type="range"
                min={scrubMin}
                max={Math.floor(nowSec()) + 1}
                step={history ? 300 : 1}
                value={Math.max(scrubMin, viewEnd)}
                onChange={(e) => setViewEnd(Number(e.target.value))}
                aria-valuetext={`View ends at ${clockTime(viewEnd)}`}
              />
              <span className="subtle">{clockTime(viewEnd - windowSecs)} – {clockTime(viewEnd)}</span>
            </label>
          )}
          <div className="river-legend" aria-hidden="true">
            <span><span className="dot in" /> Download</span>
            <span><span className="dot out" /> Upload</span>
            {history && <span><span className="dot gold" /> App total (direction not stored)</span>}
            <span><span className="swatch hatch" /> Not recorded (paused or not observed)</span>
            <span className="subtle">Block height ∝ √ bytes per {history ? "5 minutes" : "second"}, same scale for every lane.</span>
          </div>
          {data?.note && <p className="subtle">{data.note}</p>}
          {poll.error && <p className="notice">Activity can’t be loaded ({poll.error}).</p>}
          {data && data.undeterminedBytes > 0 && (
            <p className="subtle">{formatBytes(data.undeterminedBytes)} in this window can’t be checked against the filter (detail folded in very busy seconds).</p>
          )}
          <details className="advanced">
            <summary>Lane totals as a table</summary>
            <table className="river-table">
              <thead>
                <tr>
                  <th scope="col">App</th>
                  <th scope="col" className="num">Download</th>
                  <th scope="col" className="num">Upload</th>
                </tr>
              </thead>
              <tbody>
                {(data?.lanes ?? []).map((l) => (
                  <tr key={l.app}>
                    <td>{appName(l.app)}</td>
                    <td className="num">{formatBytes(l.bytesIn)}</td>
                    <td className="num">{l.split ? formatBytes(l.bytesOut) : "Not stored"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
        </div>
        {selection && (
          <Detail
            sel={selection}
            filter={filter}
            appName={appName}
            onClose={() => {
              setSelection(null);
              setCursor(null);
              canvas.current?.focus();
            }}
          />
        )}
      </div>
      <footer className="footnote">
        Packet River shows aggregated activity per app from this computer’s connections;
        individual packets are in the Packet Lab. <button type="button" className="link" onClick={() => nav.go("history")}>History</button> keeps
        longer periods.
      </footer>
    </>
  );
}
