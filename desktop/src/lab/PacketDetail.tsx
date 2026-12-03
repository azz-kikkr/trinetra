// Packet detail: raw protocol tree, derived analysis (kept separate) and hex view of the
// retained header bytes. OWNER: Packet engineering.
import { useEffect, useState } from "react";
import { CopyValue } from "../ui/CopyValue";
import { ContextTarget } from "../ui/ContextMenu";
import { isIP } from "../ui/target";
import { formatTs, lab, type PacketDetail as Detail, type TreeNode } from "./api";

function Value({ v }: { v: string }) {
  const ip = isIP(v) ? v : null;
  if (ip)
    return (
      <ContextTarget target={{ kind: "ip", value: ip }}>
        <CopyValue value={ip} target={{ kind: "ip", value: ip }} label="IP address" />
      </ContextTarget>
    );
  return v ? <CopyValue value={v} label="field value" /> : null;
}

function Node({ n, depth, onHover }: { n: TreeNode; depth: number; onHover: (r: [number, number] | null) => void }) {
  const [open, setOpen] = useState(depth === 0);
  const kids = n.children ?? [];
  return (
    <li onMouseEnter={() => n.range && onHover(n.range)} onMouseLeave={() => n.range && onHover(null)}>
      <div className="lab-node">
        {kids.length > 0 ? (
          <button type="button" className="lab-twisty" aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? "▾" : "▸"}
          </button>
        ) : (
          <span className="lab-twisty" />
        )}
        <span className="lab-node-name">{n.name}</span>
        <span className="lab-node-value"><Value v={n.value} /></span>
      </div>
      {open && kids.length > 0 && (
        <ul className="lab-tree">
          {kids.map((c, i) => (
            <Node key={i} n={c} depth={depth + 1} onHover={onHover} />
          ))}
        </ul>
      )}
    </li>
  );
}

function Hex({ bytes, mark }: { bytes: number[]; mark: [number, number] | null }) {
  const lines = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const chunk = bytes.slice(off, off + 16);
    lines.push(
      <div key={off} className="lab-hex-line">
        <span className="subtle">{off.toString(16).padStart(4, "0")}</span>
        <span>
          {chunk.map((b, i) => {
            const at = off + i;
            const on = mark && at >= mark[0] && at < mark[1];
            return (
              <span key={i} className={on ? "lab-hex-on" : undefined}>
                {b.toString(16).padStart(2, "0")}
                {i === 7 ? "  " : " "}
              </span>
            );
          })}
        </span>
        <span className="lab-hex-ascii">{chunk.map((b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : ".")).join("")}</span>
      </div>,
    );
  }
  return <div className="lab-hex" aria-label="Retained header bytes">{lines}</div>;
}

export function PacketDetailView({ id, onOpenFlow }: { id: number; onOpenFlow: (flow: string) => void }) {
  const [d, setD] = useState<Detail | null | undefined>(undefined);
  const [mark, setMark] = useState<[number, number] | null>(null);
  useEffect(() => {
    let alive = true;
    lab.packet(id).then((x) => alive && setD(x), () => alive && setD(null));
    return () => void (alive = false);
  }, [id]);
  if (d === undefined) return <p className="subtle">Loading…</p>;
  if (d === null) return <p className="subtle">Packet {id} is no longer retained (the ring evicted it or it was cleared).</p>;
  const hexText = d.headerBytes.map((b) => b.toString(16).padStart(2, "0")).join("");
  return (
    <div className="lab-detail">
      <div className="lab-detail-head">
        <strong>Packet {d.row.id}</strong>
        <span className="subtle">
          <CopyValue value={formatTs(d.row.tsUs)} label="timestamp" /> · {d.row.length} bytes on the wire, {d.capturedLen} captured · link type {d.linkType}
        </span>
        {d.flow && (
          <button type="button" className="lab-link" onClick={() => onOpenFlow(d.flow!)}>
            Analyse this flow
          </button>
        )}
      </div>
      <section aria-label="Raw fields">
        <h3 className="lab-h3">Raw fields <span className="subtle">read from the packet headers</span></h3>
        <ul className="lab-tree root">
          {d.tree.map((n, i) => (
            <Node key={i} n={n} depth={0} onHover={setMark} />
          ))}
        </ul>
      </section>
      <section aria-label="Derived analysis">
        <h3 className="lab-h3">Derived analysis <span className="subtle">inferred from the retained packets of this flow; a missing packet can change it</span></h3>
        {d.noteTexts.length === 0 && d.relativeSeq == null ? (
          <p className="subtle">Nothing derived for this packet.</p>
        ) : (
          <ul className="lab-derived-list">
            {d.relativeSeq != null && <li>Relative sequence number <CopyValue value={String(d.relativeSeq)} label="relative sequence" /></li>}
            {d.relativeAck != null && <li>Relative acknowledgment number <CopyValue value={String(d.relativeAck)} label="relative ack" /></li>}
            {d.noteTexts.map((t, i) => (
              <li key={i} className="lab-derived">{t}</li>
            ))}
          </ul>
        )}
      </section>
      <section aria-label="Header bytes">
        <h3 className="lab-h3">
          Retained bytes <span className="subtle">headers only ({d.headerBytes.length} bytes); payload was discarded</span>{" "}
          <CopyValue value={hexText} label="header bytes as hex">copy as hex</CopyValue>
        </h3>
        <Hex bytes={d.headerBytes} mark={mark} />
      </section>
    </div>
  );
}
