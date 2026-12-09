import { isShown } from "../glance/live";
// Rolling capture: limits, consent, recording status, saved segments, export, Wireshark.
// OWNER: Packet engineering.
import { useEffect, useState } from "react";
import { CopyValue } from "../ui/CopyValue";
import { DEFAULT_LIMITS, formatBytes, lab, type LabStatus, type Limits, type Segment, type Tools } from "./api";

const MIB = 2 ** 20;

function Field({ label, value, unit, onChange, min, max }: { label: string; value: number; unit: string; onChange: (v: number) => void; min: number; max: number }) {
  return (
    <label className="lab-field">
      <span className="subtle">{label}</span>
      <span>
        <input type="number" min={min} max={max} value={value} onChange={(e) => onChange(Number(e.target.value))} /> {unit}
      </span>
    </label>
  );
}

export function ConsentDialog({ snapLen, onAccept, onCancel }: { snapLen: number | null; onAccept: (l: Limits) => void; onCancel: () => void }) {
  const [l, setL] = useState<Limits>(DEFAULT_LIMITS);
  const [ack, setAck] = useState(false);
  const mib = (k: keyof Limits) => Math.round(l[k] / MIB);
  const setMib = (k: keyof Limits) => (v: number) => setL({ ...l, [k]: v * MIB });
  return (
    <div className="lab-modal" role="dialog" aria-modal="true" aria-labelledby="lab-consent-title">
      <div className="lab-modal-body">
        <h2 id="lab-consent-title">Record full packets?</h2>
        <div className="notice">
          <strong>Privacy warning</strong>
          <p>
            Full capture writes complete packets, including their contents, to files on this computer. Unencrypted traffic
            (plain HTTP, DNS, some local-network protocols) can contain personal data, credentials or messages, of you and of
            anyone else on this network. Encrypted traffic stays encrypted. Files stay on this computer in Trinetra's
            captures folder, readable only by your user account where the system supports it, until they rotate out, you
            delete them, or you export them.
          </p>
        </div>
        {snapLen != null && (
          <p className="subtle">
            Note: the monitoring capture currently records at most {snapLen} bytes per packet, so files will contain only the first {snapLen} bytes of each packet.
          </p>
        )}
        <div className="lab-fields">
          <Field label="Segment size" value={mib("segmentBytes")} unit="MiB" min={1} max={1024} onChange={setMib("segmentBytes")} />
          <Field label="Segment time" value={l.segmentSeconds} unit="s" min={10} max={3600} onChange={(v) => setL({ ...l, segmentSeconds: v })} />
          <Field label="Rolling total" value={mib("ringBytes")} unit="MiB" min={2} max={65536} onChange={setMib("ringBytes")} />
          <Field label="Saved captures limit" value={mib("protectedBytes")} unit="MiB" min={1} max={65536} onChange={setMib("protectedBytes")} />
          <Field label="Stop after" value={Math.round(l.durationSeconds / 60)} unit="min" min={1} max={10080} onChange={(v) => setL({ ...l, durationSeconds: v * 60 })} />
          <Field label="Stop when free space below" value={mib("minFreeBytes")} unit="MiB" min={256} max={1048576} onChange={setMib("minFreeBytes")} />
        </div>
        <label className="lab-check">
          <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> I understand that full packets, including contents, will be saved.
        </label>
        <div className="lab-actions">
          <button type="button" className="action" disabled={!ack} onClick={() => onAccept(l)}>Start recording</button>
          <button type="button" className="lab-button" onClick={onCancel}>Cancel</button>
        </div>
      </div>
    </div>
  );
}

export function RecordingBar({ status }: { status: LabStatus }) {
  const r = status.recorder;
  const drops = [
    status.queueDropped ? `${status.queueDropped} dropped by the Laboratory queue` : null,
    status.captureDroppedBuffer != null ? `${status.captureDroppedBuffer} by capture buffers` : "capture buffer drops not reported",
    status.captureDroppedAdapter != null ? `${status.captureDroppedAdapter} by the adapter` : null,
  ].filter(Boolean);
  return (
    <div className={`lab-status${r?.recording ? " recording" : ""}`} role="status">
      <span className="lab-mode-pill">{status.mode === "full" ? (r?.recording ? "● Recording full packets" : "Full capture stopped") : status.mode === "headers" ? "Header investigation" : "Everyday"}</span>
      <span>Interface {status.interface ? <CopyValue value={status.interface} label="interface" /> : "not started"}</span>
      <span>
        Retained {status.retainedPackets.toLocaleString()} / {status.maxPackets.toLocaleString()} packets ({formatBytes(status.retainedBytes)} of {formatBytes(status.maxBytes)})
        {status.evicted > 0 && `, ${status.evicted.toLocaleString()} older evicted`}
      </span>
      {status.captureFilter && <span>Capture filter <code>{status.captureFilter}</code> ({status.filteredOut.toLocaleString()} skipped)</span>}
      {status.malformed > 0 && <span>{status.malformed} malformed</span>}
      <span className="subtle">{drops.join(" · ")}</span>
      {status.snapLen != null && (
        <span className="lab-warn">
          The monitoring capture keeps only the first {status.snapLen} bytes of each packet ({status.snapTruncated.toLocaleString()} cut so far): header fields are complete,
          but DNS answers, TLS hellos and QUIC Initials may be cut, and capture files hold only those bytes.
        </span>
      )}
      {r && (
        <span>
          {r.currentSegment ? <>Writing <CopyValue value={r.currentSegment} label="segment" /> · </> : null}
          {r.packetsWritten.toLocaleString()} packets, {formatBytes(r.bytesWritten)} · ring {formatBytes(r.ringBytes)}
          {r.limits && ` of ${formatBytes(r.limits.ringBytes)}`} · saved {formatBytes(r.protectedBytes)}
          {r.limits && ` of ${formatBytes(r.limits.protectedBytes)}`}
          {r.freeBytes != null && ` · ${formatBytes(r.freeBytes)} free`}
          {r.limits && r.recording && ` · stops after ${Math.round(r.limits.durationSeconds / 60)} min (${Math.round(r.elapsedSeconds / 60)} elapsed)`}
          {r.stopReason && <strong> · {r.stopReason}</strong>}
        </span>
      )}
    </div>
  );
}

export function CaptureFiles({ status, onMessage }: { status: LabStatus; onMessage: (m: string) => void }) {
  const [segs, setSegs] = useState<Segment[]>([]);
  const [tools, setTools] = useState<Tools | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [tshark, setTshark] = useState<{ name: string; filter: string; out: string } | null>(null);
  useEffect(() => {
    let alive = true;
    const load = () => lab.segments().then((s) => alive && setSegs(s), () => {});
    load();
    const t = setInterval(() => isShown() && load(), 2000);
    lab.tools().then((t) => alive && setTools(t), () => {});
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);
  const run = async (what: () => Promise<string>) => {
    setBusy(true);
    try {
      onMessage(await what());
    } catch (e) {
      onMessage(String(e));
    } finally {
      setBusy(false);
      lab.segments().then(setSegs, () => {});
    }
  };
  const names = [...picked].filter((n) => segs.some((s) => s.name === n));
  const toggle = (n: string) => {
    const p = new Set(picked);
    if (p.has(n)) p.delete(n);
    else p.add(n);
    setPicked(p);
  };
  const recording = !!status.recorder?.recording;
  return (
    <section className="lab-files" aria-label="Capture files">
      <div className="lab-actions">
        <button type="button" className="lab-button" disabled={busy} onClick={() => run(async () => `Saved ${await lab.saveRecent()} segment(s); they won't rotate out.`)}>
          Save recent activity
        </button>
        <button type="button" className="lab-button" disabled={busy || !names.length} onClick={() => run(async () => {
          const to = await lab.exportSegments(names);
          return to ? `Exported ${names.length} file(s) to ${to}. Trinetra never deletes exports.` : "Export cancelled.";
        })}>
          Export selected…
        </button>
        <button type="button" className="lab-button" disabled={busy || names.length !== 1 || !tools?.wireshark} title={tools?.wireshark ? "" : "Wireshark isn't installed"} onClick={() => run(async () => {
          await lab.openWireshark(names[0]);
          return `Opened ${names[0]} in Wireshark.`;
        })}>
          Open in Wireshark
        </button>
        <button type="button" className="lab-button" disabled={busy || names.length !== 1 || !tools?.tshark} onClick={() => setTshark({ name: names[0], filter: "", out: "" })}>
          Analyse with TShark…
        </button>
        <button type="button" className="lab-button danger" disabled={busy || recording || !segs.length} title={recording ? "Stop recording first" : ""} onClick={() => {
          if (window.confirm("Delete all rolling and saved capture files? Exported copies elsewhere are not affected.")) run(async () => `Deleted ${await lab.deleteHistory()} file(s).`);
        }}>
          Delete capture history
        </button>
      </div>
      <p className="subtle">
        Wireshark tools: {tools == null ? "checking…" : tools.tshark || tools.wireshark ? `${tools.tsharkVersion ?? "TShark"}${tools.wireshark ? ", Wireshark" : ""}${tools.dumpcap ? ", dumpcap" : ""} found (separately installed; optional).` : "not installed. Everything else works without them."}
        {status.capturesDir && <> Folder <CopyValue value={status.capturesDir} label="captures folder" />.</>}
      </p>
      {segs.length === 0 ? (
        <p className="subtle">No capture files. Full packet capture creates them; nothing earlier can be reconstructed.</p>
      ) : (
        <ul className="lab-seg-list">
          {segs.map((s) => (
            <li key={s.name}>
              <label>
                <input type="checkbox" checked={picked.has(s.name)} onChange={() => toggle(s.name)} />
                <CopyValue value={s.name} label="file name" />
              </label>
              <span className="subtle">{formatBytes(s.bytes)} · {new Date(s.started * 1000).toLocaleString()}</span>
              {s.protected && <span className="lab-tag">saved</span>}
              {s.active && <span className="lab-tag live">recording</span>}
            </li>
          ))}
        </ul>
      )}
      {tshark && (
        <div className="lab-tshark">
          <h3 className="lab-h3">TShark on {tshark.name} <span className="subtle">runs locally, no name resolution, 30 s limit, output capped</span></h3>
          <div className="lab-actions">
            <input className="lab-input" placeholder="TShark display filter (e.g. tcp.analysis.retransmission)" value={tshark.filter} onChange={(e) => setTshark({ ...tshark, filter: e.target.value })} />
            <button type="button" className="lab-button" disabled={busy} onClick={async () => {
              setBusy(true);
              try {
                const v = await lab.tsharkDissect(tshark.name, tshark.filter || null, 100);
                setTshark({ ...tshark, out: JSON.stringify(v, null, 1) });
              } catch (e) {
                setTshark({ ...tshark, out: String(e) });
              } finally {
                setBusy(false);
              }
            }}>Dissect (100 packets)</button>
            {["tcp", "udp"].map((k) => (
              <button key={k} type="button" className="lab-button" disabled={busy} onClick={async () => {
                setBusy(true);
                try {
                  setTshark({ ...tshark, out: await lab.tsharkConversations(tshark.name, k) });
                } catch (e) {
                  setTshark({ ...tshark, out: String(e) });
                } finally {
                  setBusy(false);
                }
              }}>{k.toUpperCase()} conversations</button>
            ))}
            <button type="button" className="lab-button" onClick={() => setTshark(null)}>Close</button>
          </div>
          {tshark.out && <pre className="lab-pre">{tshark.out.length > 200_000 ? tshark.out.slice(0, 200_000) + "\n… (display truncated)" : tshark.out}</pre>}
        </div>
      )}
    </section>
  );
}
