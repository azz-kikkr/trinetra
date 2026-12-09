import { isShown } from "./glance/live";
import { useEffect, useState } from "react";
import type { AppDetail as Detail, ConnectionSummary, NowSnapshot } from "./api";
import { fetchAppDetail, formatAgo, formatBytes, placeName } from "./api";
import { AppIcon, describe, displayName, glowOf } from "./apps";
import { Sigil, fetchFingerprints, sigilBins, sigilReading } from "./cosmos/sigils";
import { useLivePoll } from "./glance/live";
import Explorer from "./Explorer";
import { Rate } from "./Now";
import { networkRows, RankedList, serviceRows } from "./Sections";

interface Props {
  id: string;
  snapshot: NowSnapshot;
  icons: Record<string, string>;
  place: string | null;
  connectionId: string | null;
  appName: (id: string) => string;
  onOpenPlace: (name: string) => void;
  onOpenConnection: (id: string | null) => void;
  onOpenService: (name: string) => void;
  onIntel: (address: string, port: number | null) => void;
}

const placeOf = (c: ConnectionSummary) => placeName(c.remoteHost, c.remoteOrganisation, c.remoteAddress);
/** What a connection reached, most specific evidence first: service, hostname, then network. */
const targetOf = (c: ConnectionSummary) => c.serviceName ?? c.hostname ?? placeOf(c);
const CONFIDENCE = { high: "Seen in the connection", medium: "Inferred, not confirmed", unknown: "Unknown" } as const;
const SOURCE = {
  tls: "requested in this connection’s TLS handshake",
  quic: "requested in this connection’s QUIC handshake",
  dns: "from a DNS answer for this address",
  browser: "reported by the Firefox companion for this address",
} as const;

function ConnectionList({ connections, onOpen }: { connections: ConnectionSummary[]; onOpen: (id: string) => void }) {
  if (connections.length === 0) return <p className="subtle">No connections recorded.</p>;
  return (
    <ul className="plain-list" role="list">
      {connections.map((c) => {
        const place = targetOf(c);
        const likely = c.serviceName && c.serviceConfidence === "medium" ? " · inferred from DNS" : "";
        return (
          <li key={c.id}>
            <button
              type="button"
              className="plain-row clickable"
              aria-label={`${c.outgoing ? "Sent to" : "Received from"} ${place}${likely}${c.ownProcess ? ", Trinetra" : ""}, ${formatBytes(c.bytes)}, ${formatAgo(c.secondsSinceActivity)}. Open connection details.`}
              onClick={() => onOpen(c.id)}
            >
              <span className="plain-main" aria-hidden="true">
                <span className="app-name">
                  {c.outgoing ? "Sent to " : "Received from "}
                  {place}
                </span>
                <span className="subtle">
                  {c.protocol}
                  {likely}
                  {c.portProtocol && c.portProtocol !== "?" ? ` · ${c.portProtocol}` : ""} · {formatAgo(c.secondsSinceActivity)}
                  {c.ownProcess ? " · Trinetra" : ""}
                </span>
              </span>
              <span className="app-rates" aria-hidden="true">
                <span>{formatBytes(c.bytes)}</span>
              </span>
              <span className="chevron" aria-hidden="true">
                ›
              </span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}

/** Polls the backend for one app's detail while it is shown. */
function useAppDetail(id: string) {
  const [detail, setDetail] = useState<Detail | null | undefined>(undefined);
  useEffect(() => {
    let alive = true;
    const poll = () =>
      fetchAppDetail(id)
        .then((d) => alive && setDetail(d))
        .catch(() => alive && setDetail(null));
    poll();
    const timer = setInterval(() => isShown() && poll(), 1000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [id]);
  return detail;
}

const ATTRIBUTION_LABEL = {
  confirmed: "Confirmed",
  inferred: "Likely",
  unknown: "Unknown",
} as const;

function Field({ label, value }: { label: string; value: string }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </>
  );
}

function Inspector({ c, iface, onIntel }: { c: ConnectionSummary; iface: string | null; onIntel: (address: string, port: number | null) => void }) {
  const remote = c.outgoing ? c.destination : c.source;
  const port = c.protocol === "TCP" ? Number(remote.slice(remote.lastIndexOf(":") + 1)) || null : null;
  return (
    <section className="inspector" aria-labelledby="inspector-title">
      <h2 id="inspector-title" tabIndex={-1}>
        {targetOf(c)}
      </h2>
      <dl className="fields">
        <Field label="Direction" value={c.outgoing ? "Outgoing (from this computer)" : "Incoming (to this computer)"} />
        <Field label="Protocol" value={c.protocol} />
        <Field
          label="Service"
          value={`${c.serviceName ?? "Unknown"} (${CONFIDENCE[c.serviceConfidence]}). ${c.serviceEvidence}`}
        />
        <Field
          label="Server name"
          value={
            c.hostname
              ? `${c.hostname} (${c.hostnameSource ? SOURCE[c.hostnameSource] : "source unknown"})`
              : (c.handshakeNote ?? "Not observed")
          }
        />
        {c.hostname && c.handshakeNote && <Field label="Handshake" value={c.handshakeNote} />}
        {c.hostnameAliases.length > 0 && <Field label="DNS aliases" value={c.hostnameAliases.join(" → ")} />}
        <Field label="Content delivery network" value={c.cdn ?? "None identified"} />
        <Field label="Port protocol" value={c.portProtocol && c.portProtocol !== "?" ? c.portProtocol : "Not identified"} />
        <Field label="Source" value={c.source} />
        <Field label="Destination" value={c.destination} />
        <Field label="Remote address" value={c.remoteAddress} />
        <Field label="Network operator" value={c.remoteOrganisation || "Unknown"} />
        <Field label="Data" value={`${formatBytes(c.bytes)} in ${c.packets.toLocaleString()} packets`} />
        <Field label="Last activity" value={formatAgo(c.secondsSinceActivity)} />
        <Field label="Process ID" value={c.pid !== null ? String(c.pid) : "Unknown"} />
        {c.ownProcess && (
          <Field
            label="Owner"
            value="Trinetra — its Microsoft WebView2 runtime, which opens connections Trinetra does not request"
          />
        )}
        <Field label="Attribution" value={`${ATTRIBUTION_LABEL[c.attribution]} — ${c.attributionSource}`} />
        <Field label="Interface" value={iface ?? "Unknown"} />
      </dl>
      <button type="button" className="action" onClick={() => onIntel(c.remoteAddress, port)}>
        Network intelligence for {c.remoteAddress}
      </button>
      <p className="subtle">Packet and payload inspection are not available in this version.</p>
    </section>
  );
}

function snapshotNote(s: NowSnapshot): string {
  return `Services are identified from ${s.serviceIdentification}.`;
}

export default function AppDetail({
  id,
  snapshot,
  icons,
  place,
  connectionId,
  appName,
  onOpenPlace,
  onOpenConnection,
  onOpenService,
  onIntel,
}: Props) {
  const detail = useAppDetail(id);
  const prints = useLivePoll(() => fetchFingerprints(4), [], 60_000).value;
  const bins = sigilBins(id, prints?.find((f) => f.app === id));

  if (detail === undefined) return <p className="subtle">Loading…</p>;
  if (detail === null)
    return (
      <>
        <h1 tabIndex={-1}>App not found</h1>
        <p className="subtle">This app has no recorded network activity in the current session.</p>
      </>
    );

  const { app, destinations, connections } = detail;
  const icon = app.iconKey ? icons[app.iconKey] : undefined;
  const selected = connections.find((c) => c.id === connectionId) ?? null;
  // one row per readable place (several addresses of one operator are one destination)
  const places = new Map<
    string,
    { name: string; bytesIn: number; bytesOut: number; connections: number; addresses: typeof destinations }
  >();
  for (const d of destinations) {
    const name = placeName(d.host, d.organisation, d.address);
    const p = places.get(name) ?? { name, bytesIn: 0, bytesOut: 0, connections: 0, addresses: [] };
    p.bytesIn += d.bytesIn;
    p.bytesOut += d.bytesOut;
    p.connections += d.connections;
    p.addresses.push(d);
    places.set(name, p);
  }
  const placeList = [...places.values()].sort((a, b) => b.bytesIn + b.bytesOut - (a.bytesIn + a.bytesOut));

  if (connectionId) {
    return selected ? (
      <Inspector c={selected} iface={snapshot.interface} onIntel={onIntel} />
    ) : (
      <>
        <h1 tabIndex={-1}>Connection ended</h1>
        <p className="subtle">This connection is no longer in the current session.</p>
      </>
    );
  }

  if (place) {
    const p = places.get(place);
    if (!p)
      return (
        <>
          <h1 tabIndex={-1}>{place}</h1>
          <p className="subtle">{displayName(app)} has no recorded traffic with this destination in the current session.</p>
        </>
      );
    return (
      <>
        <header className="page-header">
          <h1 tabIndex={-1}>{p.name}</h1>
          <p className="subtle">Traffic between {displayName(app)} and this destination since opening</p>
        </header>
        <div className="rates">
          <div className="rate">
            <span className="rate-label">
              <span className="dot in" aria-hidden="true" />
              Downloaded
            </span>
            <span className="rate-value">{formatBytes(p.bytesIn)}</span>
          </div>
          <div className="rate">
            <span className="rate-label">
              <span className="dot out" aria-hidden="true" />
              Uploaded
            </span>
            <span className="rate-value">{formatBytes(p.bytesOut)}</span>
          </div>
        </div>
        <h2 className="list-title">Addresses</h2>
        <ul className="plain-list" role="list">
          {p.addresses.map((d) => (
            <li key={d.address} className="plain-row">
              <span className="plain-main">
                <span className="app-name">{d.address}</span>
                <span className="subtle">
                  {[d.host && d.host !== d.address ? d.host : "", d.organisation].filter(Boolean).join(" · ") ||
                    "No name or operator known"}
                </span>
              </span>
              <span className="app-rates">
                <span>{formatBytes(d.bytesIn + d.bytesOut)}</span>
              </span>
            </li>
          ))}
        </ul>
        <h2 className="list-title">Connections</h2>
        <ConnectionList connections={connections.filter((c) => placeOf(c) === p.name)} onOpen={onOpenConnection} />
      </>
    );
  }

  return (
    <>
      <header className="app-header with-sigil">
        <span className="sigil-hero" aria-hidden="true">
          <Sigil name={app.id} bins={bins} size={132} level={glowOf(app)} detail />
          <span className="sigil-badge">
            <AppIcon app={app} icon={icon} size={28} />
          </span>
        </span>
        <div>
          <h1 tabIndex={-1}>{displayName(app)}</h1>
          <p className="subtle">{describe(app)}</p>
          <p className="sigil-reading">
            Its sigil: {sigilReading(bins)}
          </p>
          <details className="sigil-help">
            <summary>How to read a sigil</summary>
            <p>
              The shape is drawn from this app’s last 4 hours of traffic, recorded on this computer. Regular, repeating
              traffic folds into a mandala (more folds, more rhythm); a steady stream is mirrored; irregular bursts become
              smoke. Reaching more services adds arms. Cool blue means mostly download, magenta two-way, ember mostly
              upload. Smoky, broken light means the services were inferred rather than seen in the connections. Part of
              the shape is fixed by the app’s name, so apps with little history still differ. The shape changes only
              when the behaviour changes, at most once every 5 minutes; it glows while the app is active.
            </p>
          </details>
        </div>
      </header>

      <p className="summary">{plainSummary(displayName(app), detail.services)}</p>

      <div className="rates">
        <Rate label="Download" dir="in" rate={app.bandwidth.rateIn} total={app.bandwidth.totalIn} />
        <Rate label="Upload" dir="out" rate={app.bandwidth.rateOut} total={app.bandwidth.totalOut} />
      </div>

      <section className="stack">
        <h2 className="list-title">What it uses</h2>
          <RankedList
            rows={serviceRows(detail.services, appName, onOpenService).map((r) => ({
              ...r,
              subtitle: r.subtitle.split(" · ")[0],
            }))}
            empty={`No traffic recorded. ${snapshotNote(snapshot)}`}
          />
      </section>

      <section className="stack">
        <h2 className="list-title">How it connects</h2>
        <Explorer
          appName={displayName(app)}
          iface={snapshot.interface}
          connections={connections}
          onOpenService={onOpenService}
          onIntel={onIntel}
        />
      </section>

      <details className="advanced">
        <summary>Technical details: networks, addresses and individual connections</summary>
        <div className="stack">
      <h2 className="list-title">Networks (autonomous systems)</h2>
      <RankedList
        rows={networkRows(detail.networks, appName).map((r) => ({ ...r, subtitle: "Operator of the destination addresses" }))}
        empty="No traffic recorded."
      />
      <h2 className="list-title">Recent destinations</h2>
      {placeList.length === 0 ? (
        <p className="subtle">No destinations recorded.</p>
      ) : (
        <ul className="plain-list" role="list">
          {placeList.map((p) => {
            const sub = `${p.connections} ${p.connections === 1 ? "connection" : "connections"}${
              p.addresses.length > 1 ? ` to ${p.addresses.length} addresses` : ""
            }`;
            const total = formatBytes(p.bytesIn + p.bytesOut);
            return (
              <li key={p.name}>
                <button
                  type="button"
                  className="plain-row clickable"
                  aria-label={`${p.name}, ${total}, ${sub}. Open destination.`}
                  onClick={() => onOpenPlace(p.name)}
                >
                  <span className="plain-main" aria-hidden="true">
                    <span className="app-name">{p.name}</span>
                    <span className="subtle">{sub}</span>
                  </span>
                  <span className="app-rates" aria-hidden="true">
                    <span>{total}</span>
                  </span>
                  <span className="chevron" aria-hidden="true">
                    ›
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      )}

      <h2 className="list-title">Recent connections</h2>
      <ConnectionList connections={connections} onOpen={onOpenConnection} />
        </div>
      </details>
    </>
  );
}

/** One sentence a non-technical reader can act on; inferred results are called inferred. */
function plainSummary(name: string, services: Detail["services"]): string {
  const total = services.reduce((t, s) => t + s.bytesIn + s.bytesOut, 0);
  const top = services.find((s) => s.name && s.name !== "*shared");
  if (total === 0) return `${name} hasn’t used the network in the recorded period.`;
  if (!top) return `${name} used ${formatBytes(total)}; the services it used couldn’t be identified.`;
  const share = Math.round(((top.bytesIn + top.bytesOut) / total) * 100);
  const how = top.confidence === "high" ? "seen in its connections" : "inferred from DNS or your browser";
  return `${name} used ${formatBytes(total)}. ${share}% of it went to ${top.name} (${how}).`;
}
