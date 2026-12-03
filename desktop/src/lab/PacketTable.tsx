// Virtualised packet table: only the visible window of rows is fetched and rendered, so the
// full ring (50 000 packets) scrolls smoothly. OWNER: Packet engineering.
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { CopyValue } from "../ui/CopyValue";
import { ContextTarget } from "../ui/ContextMenu";
import { ISSUE, formatTs, lab, type PacketPage, type PacketRow } from "./api";

const ROW = 26;
const OVERSCAN = 30;

interface Props {
  filter: string;
  fromUs?: number;
  toUs?: number;
  selected: number | null;
  onSelect: (id: number) => void;
  /** Bumped by the parent to force a refetch (e.g. after Clear) */
  refresh: number;
  onPage: (p: PacketPage | null, error: string | null) => void;
}

function Address({ ip, port }: { ip: string | null; port: number | null }) {
  if (!ip) return <span className="subtle">—</span>;
  const shown = port == null ? ip : ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`;
  return (
    <ContextTarget target={{ kind: "ip", value: ip }}>
      <CopyValue value={ip} target={{ kind: "ip", value: ip }} label="IP address">
        {shown}
      </CopyValue>
    </ContextTarget>
  );
}

function Row({ r, selected, onSelect }: { r: PacketRow; selected: boolean; onSelect: (id: number) => void }) {
  const flagged = r.notes.length > 0 || (r.issues & (ISSUE.malformed | ISSUE.truncated | ISSUE.fragment)) !== 0;
  return (
    <div
      role="row"
      aria-selected={selected}
      tabIndex={-1}
      className={`lab-row${selected ? " selected" : ""}${flagged ? " flagged" : ""}`}
      onClick={() => onSelect(r.id)}
    >
      <span role="cell" className="c-no">{r.id}</span>
      <span role="cell" className="c-time"><CopyValue value={formatTs(r.tsUs)} label="timestamp" /></span>
      <span role="cell" className="c-addr"><Address ip={r.src} port={r.srcPort} /></span>
      <span role="cell" className="c-addr"><Address ip={r.dst} port={r.dstPort} /></span>
      <span role="cell" className="c-proto">{r.protocol}</span>
      <span role="cell" className="c-len"><CopyValue value={String(r.length)} label="length" /></span>
      <span role="cell" className="c-app">{r.app ? <CopyValue value={r.app} label="application" /> : <span className="subtle" title="Not attributed: the connection ended before attribution or is unknown">unknown</span>}</span>
      <span role="cell" className="c-info" title={r.info}>
        {r.notes.length > 0 && <span className="lab-derived" title="Derived analysis">[{r.notes.join("; ")}] </span>}
        {r.info}
      </span>
    </div>
  );
}

export function PacketTable({ filter, fromUs, toUs, selected, onSelect, refresh, onPage }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const [height, setHeight] = useState(400);
  const [scrollTop, setScrollTop] = useState(0);
  const [page, setPage] = useState<PacketPage | null>(null);
  const [follow, setFollow] = useState(true);
  const [visible, setVisible] = useState(!document.hidden);
  const totalRef = useRef(0);

  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setHeight(el.clientHeight));
    ro.observe(el);
    setHeight(el.clientHeight);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const on = () => setVisible(!document.hidden);
    document.addEventListener("visibilitychange", on);
    return () => document.removeEventListener("visibilitychange", on);
  }, []);

  const first = Math.max(0, Math.floor(scrollTop / ROW) - OVERSCAN);
  const count = Math.ceil(height / ROW) + 2 * OVERSCAN;

  const fetchPage = useCallback(
    (offset: number) =>
      lab.packets({ filter, fromUs, toUs, offset, limit: count }).then(
        (p) => {
          totalRef.current = p.total;
          setPage(p);
          onPage(p, null);
          return p;
        },
        (e) => {
          onPage(null, String(e));
          return null;
        },
      ),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [filter, fromUs, toUs, count],
  );

  // follow mode jumps to the newest rows as they arrive
  useEffect(() => {
    let alive = true;
    const tick = async () => {
      if (!alive) return;
      const offset = follow ? Math.max(0, totalRef.current - count) : first;
      const p = await fetchPage(offset);
      if (alive && follow && p && box.current) {
        const bottom = p.total * ROW - box.current.clientHeight;
        if (bottom > 0) box.current.scrollTop = bottom;
      }
    };
    tick();
    if (!visible) return () => void (alive = false);
    const t = setInterval(tick, 1000);
    return () => {
      alive = false;
      clearInterval(t);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fetchPage, first, follow, visible, refresh]);

  const rows = page?.rows ?? [];
  const total = page?.total ?? 0;
  const top = (page?.offset ?? 0) * ROW;

  return (
    <div className="lab-table" role="table" aria-label="Packets" aria-rowcount={total}>
      <div className="lab-row lab-head" role="row">
        <span className="c-no">No.</span>
        <span className="c-time">Time</span>
        <span className="c-addr">Source</span>
        <span className="c-addr">Destination</span>
        <span className="c-proto">Protocol</span>
        <span className="c-len">Length</span>
        <span className="c-app">App</span>
        <span className="c-info">Info</span>
      </div>
      <div
        className="lab-scroll"
        ref={box}
        onScroll={(e) => {
          const el = e.currentTarget;
          setScrollTop(el.scrollTop);
          const atBottom = el.scrollTop + el.clientHeight >= el.scrollHeight - ROW * 2;
          if (follow !== atBottom) setFollow(atBottom);
        }}
        onKeyDown={(e) => {
          if (!rows.length || (e.key !== "ArrowDown" && e.key !== "ArrowUp")) return;
          e.preventDefault();
          const i = rows.findIndex((r) => r.id === selected);
          const next = rows[Math.min(rows.length - 1, Math.max(0, i + (e.key === "ArrowDown" ? 1 : -1)))];
          if (next) onSelect(next.id);
        }}
        tabIndex={0}
      >
        <div style={{ height: total * ROW, position: "relative" }}>
          <div style={{ position: "absolute", top, left: 0, right: 0 }}>
            {rows.map((r) => (
              <Row key={r.id} r={r} selected={r.id === selected} onSelect={onSelect} />
            ))}
          </div>
        </div>
      </div>
      <div className="lab-table-foot subtle">
        {total.toLocaleString()} matching · {follow ? "following newest" : <button type="button" className="lab-link" onClick={() => setFollow(true)}>Jump to newest</button>}
      </div>
    </div>
  );
}
