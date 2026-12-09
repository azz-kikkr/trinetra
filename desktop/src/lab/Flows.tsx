import { isShown } from "../glance/live";
// Per-flow TCP/UDP analysis over the retained packets. Everything here is derived.
// OWNER: Packet engineering.
import { useEffect, useState } from "react";
import { CopyValue } from "../ui/CopyValue";
import { ContextTarget } from "../ui/ContextMenu";
import { formatBytes, formatMs, formatTs, lab, type FlowDetail, type FlowSummary } from "./api";

function Ep({ ip, port }: { ip: string; port: number }) {
  return (
    <ContextTarget target={{ kind: "ip", value: ip }}>
      <CopyValue value={ip} target={{ kind: "ip", value: ip }} label="IP address" />
      <span className="subtle">:{port}</span>
    </ContextTarget>
  );
}

const opt = (v: number | null | undefined, f: (x: number) => string = String) => (v == null ? "not seen" : f(v));

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="lab-stat">
      <span className="subtle">{label}</span>
      <CopyValue value={value} label={label} />
    </div>
  );
}

export function FlowView({ id, onSelectPacket, onBack }: { id: string; onSelectPacket: (id: number) => void; onBack: () => void }) {
  const [d, setD] = useState<FlowDetail | null | undefined>(undefined);
  useEffect(() => {
    let alive = true;
    const load = () => lab.flow(id).then((x) => alive && setD(x), () => alive && setD(null));
    load();
    const t = setInterval(() => isShown() && load(), 2000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, [id]);
  if (d === undefined) return <p className="subtle">Loading…</p>;
  if (d === null)
    return (
      <div className="lab-detail">
        <button type="button" className="lab-link" onClick={onBack}>← All flows</button>
        <p className="subtle">No retained packets for this flow any more.</p>
      </div>
    );
  const s = d.summary;
  const t = s.tcp;
  const lo = (fromLo: boolean) => (fromLo ? "→" : "←");
  return (
    <div className="lab-detail">
      <button type="button" className="lab-link" onClick={onBack}>← All flows</button>
      <div className="lab-detail-head">
        <strong>{s.protocol} flow</strong>
        <span><Ep ip={s.loIp} port={s.loPort} /> ⇄ <Ep ip={s.hiIp} port={s.hiPort} /></span>
        <span className="subtle">{s.app ?? "application unknown"} · {formatTs(s.firstUs)} – {formatTs(s.lastUs)}</span>
      </div>
      <p className="subtle">Derived analysis from {d.packets.length} retained packets. Packets that were not captured, were dropped or were evicted from the ring are not visible here.</p>
      <div className="lab-stats">
        <Stat label="Packets →" value={String(s.packetsLoToHi)} />
        <Stat label="Packets ←" value={String(s.packetsHiToLo)} />
        <Stat label="Bytes →" value={formatBytes(s.bytesLoToHi)} />
        <Stat label="Bytes ←" value={formatBytes(s.bytesHiToLo)} />
      </div>
      {t && (
        <div className="lab-stats">
          <Stat label="State" value={t.state} />
          <Stat label="Client" value={t.client === "lo" ? `${s.loIp}:${s.loPort}` : t.client === "hi" ? `${s.hiIp}:${s.hiPort}` : "no SYN retained"} />
          <Stat label="SYN → SYN/ACK" value={opt(t.handshakeRttUs, formatMs)} />
          <Stat label="SYN/ACK → ACK" value={opt(t.ackDelayUs, formatMs)} />
          <Stat label="Retransmissions" value={String(t.retransmissions)} />
          <Stat label="Out of order" value={String(t.outOfOrder)} />
          <Stat label="Segments not captured" value={String(t.notCaptured)} />
          <Stat label="Duplicate ACKs" value={String(t.duplicateAcks)} />
          <Stat label="Zero windows" value={String(t.zeroWindows)} />
          <Stat label="Window updates" value={String(t.windowUpdates)} />
          <Stat label="Resets" value={String(t.resets)} />
          <Stat label="MSS →/←" value={`${opt(t.mssLo)} / ${opt(t.mssHi)}`} />
          <Stat label="Window scale →/←" value={`${opt(t.wscaleLo)} / ${opt(t.wscaleHi)}`} />
          <Stat label="Window range →" value={t.minWindowLo == null ? "not seen" : `${t.minWindowLo}–${t.maxWindowLo}`} />
          <Stat label="Window range ←" value={t.minWindowHi == null ? "not seen" : `${t.minWindowHi}–${t.maxWindowHi}`} />
        </div>
      )}
      {s.udp && (
        <div className="lab-stats">
          <Stat label="Datagrams" value={String(s.packetsLoToHi + s.packetsHiToLo)} />
          <Stat label="Payload length" value={s.udp.minLen == null ? "—" : `${s.udp.minLen}–${s.udp.maxLen} bytes`} />
          <Stat label="Payload total" value={formatBytes(s.udp.totalPayload)} />
          <Stat label="Active seconds" value={String(s.udp.activity.length)} />
          <p className="subtle">UDP has no sequence numbers: loss can't be inferred from headers.</p>
        </div>
      )}
      <div className="lab-flow-packets" role="table" aria-label="Flow packets">
        <div className="lab-flow-row lab-head" role="row">
          <span>No.</span><span>Time</span><span>Dir</span><span>Flags</span><span>Rel seq</span><span>Rel ack</span><span>Len</span><span>Win</span><span>Analysis</span>
        </div>
        {d.packets.map((p) => (
          <div key={p.id} role="row" className={`lab-flow-row${p.notes.length ? " flagged" : ""}`} onClick={() => onSelectPacket(p.id)}>
            <span>{p.id}</span>
            <span>{formatTs(p.tsUs)}</span>
            <span>{lo(p.fromLo)}</span>
            <span>{p.flags ?? "—"}</span>
            <span>{p.relativeSeq ?? "—"}</span>
            <span>{p.relativeAck ?? "—"}</span>
            <span>{p.segmentLen ?? "—"}</span>
            <span>{p.window ?? "—"}</span>
            <span className="lab-derived">{p.notes.join("; ")}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function FlowList({ onOpen }: { onOpen: (id: string) => void }) {
  const [flows, setFlows] = useState<FlowSummary[]>();
  useEffect(() => {
    let alive = true;
    const load = () => lab.flows().then((f) => alive && setFlows(f), () => {});
    load();
    const t = setInterval(() => isShown() && load(), 2000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);
  if (!flows) return <p className="subtle">Loading…</p>;
  if (!flows.length) return <p className="subtle">No TCP or UDP flows among the retained packets.</p>;
  return (
    <div className="lab-flow-list" role="table" aria-label="Flows">
      <div className="lab-flow-item lab-head" role="row">
        <span>Proto</span><span>Endpoints</span><span>App</span><span>Packets</span><span>Handshake</span><span>Indicators</span>
      </div>
      {flows.map((f) => {
        const t = f.tcp;
        const ind = t ? [t.retransmissions && `${t.retransmissions} retrans`, t.duplicateAcks && `${t.duplicateAcks} dup ACK`, t.outOfOrder && `${t.outOfOrder} OOO`, t.resets && "reset", t.zeroWindows && "zero window"].filter(Boolean).join(", ") : "";
        return (
          <button type="button" key={f.id} className="lab-flow-item plain-row" onClick={() => onOpen(f.id)}>
            <span>{f.protocol}</span>
            <span>{f.loIp}:{f.loPort} ⇄ {f.hiIp}:{f.hiPort}</span>
            <span>{f.app ?? <span className="subtle">unknown</span>}</span>
            <span>{f.packetsLoToHi + f.packetsHiToLo}</span>
            <span>{t?.handshakeRttUs != null ? formatMs(t.handshakeRttUs) : <span className="subtle">{t ? "not retained" : "—"}</span>}</span>
            <span className="lab-derived">{ind}</span>
          </button>
        );
      })}
    </div>
  );
}
