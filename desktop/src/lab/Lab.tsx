import { isShown } from "../glance/live";
// Packet Laboratory. OWNER: Packet engineering workstream.
import { useEffect, useMemo, useState } from "react";
import type { TrafficFilter } from "../nav";
import { CaptureFiles, ConsentDialog, RecordingBar } from "./Capture";
import { FlowList, FlowView } from "./Flows";
import { PacketDetailView } from "./PacketDetail";
import { PacketTable } from "./PacketTable";
import { formatTs, lab, type LabStatus, type Limits, type Mode, type PacketPage } from "./api";
import "./lab.css";

const MODES: { mode: Mode; title: string; text: string }[] = [
  { mode: "everyday", title: "Everyday", text: "Flow and traffic summaries only. Nothing is kept per packet." },
  { mode: "headers", title: "Header investigation", text: "Each packet is decoded and only its headers are kept, in memory, up to 50 000 packets. Contents are discarded before anything is stored." },
  { mode: "full", title: "Full packet capture", text: "Complete packets are written to rotating pcap files you can open in Wireshark. Needs your consent each time." },
];

/** Native display filter equivalent of a navigation filter (fields the packet level can't see are reported). */
export function displayFilterOf(f?: TrafficFilter): { filter: string; unsupported: string[] } {
  const parts: string[] = [];
  const unsupported: string[] = [];
  if (!f) return { filter: "", unsupported };
  if (f.protocol) parts.push(f.protocol.toLowerCase());
  if (f.address) parts.push(`ip == ${f.address}`);
  if (f.port != null) parts.push(`port == ${f.port}`);
  if (f.app) parts.push(`app == "${f.app.replace(/"/g, "")}"`);
  if (f.service) unsupported.push("service");
  if (f.asn) unsupported.push("ASN");
  return { filter: parts.join(" and "), unsupported };
}

/** BPF capture filter for a targeted capture (apps and services can't be expressed in BPF). */
export function captureFilterOf(f?: TrafficFilter): string {
  if (!f) return "";
  const parts: string[] = [];
  const proto = f.protocol?.toLowerCase();
  if (proto && ["tcp", "udp", "icmp", "icmp6"].includes(proto)) parts.push(proto);
  if (f.address && /^[0-9a-fA-F:.]+$/.test(f.address)) parts.push(`host ${f.address}`);
  if (f.port != null && Number.isInteger(f.port)) parts.push(`port ${f.port}`);
  return parts.join(" and ");
}

type Pane = { kind: "packet"; id: number } | { kind: "flows" } | { kind: "flow"; id: string } | { kind: "files" };

export default function Lab({ filter, startCapture }: { filter?: TrafficFilter; startCapture?: boolean }) {
  const initial = useMemo(() => displayFilterOf(filter), [filter]);
  const [draft, setDraft] = useState(initial.filter);
  const [applied, setApplied] = useState(initial.filter);
  const [filterError, setFilterError] = useState<string | null>(null);
  const [status, setStatus] = useState<LabStatus | null>(null);
  const [page, setPage] = useState<PacketPage | null>(null);
  const [pane, setPane] = useState<Pane>({ kind: "flows" });
  const [selected, setSelected] = useState<number | null>(null);
  const [consent, setConsent] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [captureDraft, setCaptureDraft] = useState("");
  const [offer, setOffer] = useState(!!startCapture);
  const fromUs = filter?.from != null ? filter.from * 1_000_000 : undefined;
  const toUs = filter?.to != null ? filter.to * 1_000_000 : undefined;

  useEffect(() => {
    setDraft(initial.filter);
    setApplied(initial.filter);
    setOffer(!!startCapture);
  }, [initial, startCapture]);

  useEffect(() => {
    let alive = true;
    const poll = () => lab.status().then((s) => {
      if (!alive) return;
      setStatus(s);
      setCaptureDraft((d) => (d === "" && s.captureFilter ? s.captureFilter : d));
    }, () => {});
    poll();
    const t = setInterval(() => isShown() && poll(), 1000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  const act = async (f: () => Promise<unknown>, ok?: string) => {
    try {
      await f();
      if (ok) setMessage(ok);
      setStatus(await lab.status());
    } catch (e) {
      setMessage(String(e));
    }
  };

  const chooseMode = (m: Mode) => {
    if (m === "full") setConsent(true);
    else act(() => lab.setMode(m), m === "everyday" ? "Stopped collecting packets. Retained headers stay until you clear them." : "Header investigation started.");
  };

  const startFull = (limits: Limits) => {
    setConsent(false);
    act(() => lab.setMode("full", true, limits), "Recording full packets.");
  };

  const applyFilter = async (f: string) => {
    try {
      await lab.checkFilter(f);
      setFilterError(null);
      setApplied(f);
    } catch (e) {
      setFilterError(String(e));
    }
  };

  const targeted = captureFilterOf(filter);
  const startTargeted = () =>
    act(async () => {
      await lab.setCaptureFilter(targeted || null);
      setCaptureDraft(targeted);
      await lab.setMode("headers");
      setOffer(false);
    }, `Header investigation started${targeted ? ` with capture filter "${targeted}"` : ""}.`);

  // say plainly when the requested time range has no retained packet evidence
  const noEvidence =
    (fromUs != null || toUs != null) &&
    page &&
    page.total === 0 &&
    (page.retainedFromUs == null || (toUs != null && toUs <= page.retainedFromUs) || (fromUs != null && page.retainedToUs != null && fromUs > page.retainedToUs));

  const mode = status?.mode ?? "everyday";

  return (
    <div className="lab">
      <header className="page-header">
        <h1 tabIndex={-1}>Packet Laboratory</h1>
        <p className="subtle">Inspect actual packet headers captured from now on. Packets from before a capture started can't be recovered.</p>
      </header>

      <div className="lab-modes" role="radiogroup" aria-label="Capture mode">
        {MODES.map((m) => (
          <button key={m.mode} type="button" role="radio" aria-checked={mode === m.mode} className={`lab-mode${mode === m.mode ? " on" : ""}`} onClick={() => mode !== m.mode && chooseMode(m.mode)}>
            <strong>{m.title}</strong>
            <span className="subtle">{m.text}</span>
          </button>
        ))}
      </div>

      {status && <RecordingBar status={status} />}
      {message && (
        <p className="lab-message" role="status">
          {message} <button type="button" className="lab-link" onClick={() => setMessage(null)}>Dismiss</button>
        </p>
      )}

      {offer && (
        <div className="notice">
          <strong>Inspect packets for {[filter?.app && `app ${filter.app}`, filter?.address, filter?.port != null && `port ${filter.port}`, filter?.protocol].filter(Boolean).join(", ") || "this selection"}</strong>
          <p className="subtle">
            Trinetra only has packets captured while header investigation or full capture is on. Start a targeted header capture now
            {targeted ? <> with capture filter <code>{targeted}</code></> : null}
            {filter?.app ? "; the app is matched by the display filter, since capture filters can't select applications" : ""}.
          </p>
          <div className="lab-actions">
            <button type="button" className="action" onClick={startTargeted}>Start targeted capture</button>
            <button type="button" className="lab-button" onClick={() => setOffer(false)}>Not now</button>
          </div>
        </div>
      )}

      <div className="lab-filters">
        <form
          className="lab-filter"
          onSubmit={(e) => {
            e.preventDefault();
            applyFilter(draft);
          }}
        >
          <label htmlFor="lab-display-filter" className="subtle">Display filter</label>
          <input
            id="lab-display-filter"
            className={`lab-input${filterError ? " invalid" : ""}`}
            value={draft}
            spellCheck={false}
            placeholder='e.g. tcp and port 443 and not ip 10.0.0.0/8 · dns.name ~ example · note == retransmission · app == firefox'
            onChange={(e) => setDraft(e.target.value)}
            aria-invalid={!!filterError}
            aria-describedby="lab-filter-help"
          />
          <button type="submit" className="lab-button">Apply</button>
          {applied && <button type="button" className="lab-button" onClick={() => { setDraft(""); applyFilter(""); }}>Clear</button>}
        </form>
        <p id="lab-filter-help" className="subtle">
          {filterError ?? "Fields: ip ip.src ip.dst port src.port dst.port len app sni dns.name proto info note · protocols: tcp udp icmp icmpv6 dns tls quic arp ipv4 ipv6 frag malformed truncated · flags: tcp.syn tcp.ack tcp.fin tcp.rst tcp.psh · operators: == != < <= > >= ~ and or not ( )"}
          {initial.unsupported.length > 0 && ` · ${initial.unsupported.join(" and ")} can't be matched per packet; that part of the selection isn't applied.`}
          {(fromUs != null || toUs != null) && ` · Time range ${fromUs != null ? formatTs(fromUs) : "…"} – ${toUs != null ? formatTs(toUs) : "…"}`}
        </p>
        <form
          className="lab-filter"
          onSubmit={(e) => {
            e.preventDefault();
            act(() => lab.setCaptureFilter(captureDraft.trim() || null), captureDraft.trim() ? "Capture filter set: only matching packets are retained from now on." : "Capture filter removed.");
          }}
        >
          <label htmlFor="lab-capture-filter" className="subtle">Capture filter (BPF)</label>
          <input id="lab-capture-filter" className="lab-input" value={captureDraft} spellCheck={false} placeholder="e.g. host 192.0.2.1 and tcp port 443" onChange={(e) => setCaptureDraft(e.target.value)} />
          <button type="submit" className="lab-button">Set</button>
          <button type="button" className="lab-button" onClick={() => act(async () => { await lab.clear(); setRefresh((r) => r + 1); setSelected(null); }, "Retained headers cleared.")}>Clear retained</button>
        </form>
      </div>

      {noEvidence && (
        <div className="notice">
          <strong>No packet evidence for this time range</strong>
          <p className="subtle">
            {page?.retainedFromUs == null
              ? "No packets are retained. Packets are kept only while header investigation or full capture is running."
              : `Retained packets start at ${formatTs(page.retainedFromUs)}${page.evicted ? ` (${page.evicted.toLocaleString()} older ones were evicted to stay within limits)` : ""}. Earlier packets weren't kept and can't be reconstructed.`}
          </p>
        </div>
      )}

      <div className="lab-main">
        <PacketTable
          filter={applied}
          fromUs={fromUs}
          toUs={toUs}
          selected={selected}
          refresh={refresh}
          onSelect={(id) => {
            setSelected(id);
            setPane({ kind: "packet", id });
          }}
          onPage={(p, err) => {
            setPage(p);
            if (err) setFilterError(err);
          }}
        />
        <aside className="lab-side" aria-label="Details">
          <div className="lab-tabs" role="tablist">
            <button type="button" role="tab" aria-selected={pane.kind === "packet"} disabled={selected == null} onClick={() => selected != null && setPane({ kind: "packet", id: selected })}>Packet</button>
            <button type="button" role="tab" aria-selected={pane.kind === "flows" || pane.kind === "flow"} onClick={() => setPane({ kind: "flows" })}>Flows</button>
            <button type="button" role="tab" aria-selected={pane.kind === "files"} onClick={() => setPane({ kind: "files" })}>Capture files</button>
          </div>
          <div className="lab-pane">
            {pane.kind === "packet" && <PacketDetailView id={pane.id} onOpenFlow={(id) => setPane({ kind: "flow", id })} />}
            {pane.kind === "flows" && <FlowList onOpen={(id) => setPane({ kind: "flow", id })} />}
            {pane.kind === "flow" && (
              <FlowView id={pane.id} onBack={() => setPane({ kind: "flows" })} onSelectPacket={(id) => { setSelected(id); setPane({ kind: "packet", id }); }} />
            )}
            {pane.kind === "files" && status && <CaptureFiles status={status} onMessage={setMessage} />}
          </div>
        </aside>
      </div>

      <details className="lab-boundary">
        <summary className="subtle">What is and isn't captured</summary>
        <p className="subtle">{status?.boundary}</p>
        <p className="subtle">
          Capture uses the interface Trinetra monitors; choosing another interface isn't supported yet. Header investigation keeps at most
          {" "}{status?.maxPackets.toLocaleString() ?? "50 000"} packets in memory and discards it when Trinetra closes. Raw fields are read from
          headers; derived analysis (retransmissions, duplicate ACKs, out-of-order, handshake timing) is inferred from the retained packets and
          labelled as such. TShark and Wireshark are optional, separately installed programs; Trinetra doesn't claim to match their dissection.
        </p>
      </details>

      {consent && <ConsentDialog snapLen={status?.snapLen ?? null} onAccept={startFull} onCancel={() => setConsent(false)} />}
    </div>
  );
}
