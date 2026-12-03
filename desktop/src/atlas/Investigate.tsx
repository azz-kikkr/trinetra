// Atlas for one target. Local facts first (offline); every external lookup sits behind its own
// button that names the service and what is sent. The kinds of evidence stay visually distinct.
import { useState } from "react";
import type { AtlasTab } from "../nav";
import { useNav } from "../nav";
import { usePoll } from "../Sections";
import { CopyValue } from "../ui/CopyValue";
import { targetLabel, type Target } from "../ui/target";
import * as api from "./api";
import { Asn, bytes, External, Field, Value, useAppName, useOnDemand, when } from "./common";
import { WorldMap } from "./WorldMap";

const RPKI: Record<string, string> = {
  valid: "Valid — a ROA authorises this origin",
  invalid: "Invalid — ROAs exist but none authorises this origin",
  invalid_asn: "Invalid — origin AS not authorised",
  invalid_length: "Invalid — announced prefix more specific than authorised",
  unknown: "Not found — no ROA covers this prefix",
};
const ms = (v: number | null) => (v === null ? "no reply" : `${v < 10 ? v.toFixed(1) : Math.round(v)} ms`);

export function tabsFor(t: Target): { id: AtlasTab; label: string }[] {
  const tabs: { id: AtlasTab; label: string }[] = [{ id: "overview", label: "Local" }, { id: "registration", label: "Registration" }];
  if (t.kind === "ip" || t.kind === "domain") tabs.push({ id: "dns", label: "DNS" });
  if (t.kind !== "domain") tabs.push({ id: "routing", label: "Routing" });
  if (t.kind === "ip") tabs.push({ id: "trace", label: "Traceroute" });
  return tabs;
}

export function Investigate({ target, tab, port }: { target: Target; tab: AtlasTab; port?: number | null }) {
  const local = usePoll(() => api.atlasLocal(target), [target.kind, target.value], 4000);
  const refusal = local?.externalRefusal ?? null;
  return (
    <>
      {tab === "overview" && <LocalView local={local} target={target} />}
      {tab === "registration" && <Registration target={target} refusal={refusal} />}
      {tab === "dns" && <DnsView target={target} refusal={refusal} />}
      {tab === "routing" && <RoutingView target={target} refusal={refusal} />}
      {tab === "trace" && target.kind === "ip" && <TraceView address={target.value} port={port ?? null} refusal={refusal} />}
    </>
  );
}

function LocalView({ local, target }: { local?: api.AtlasLocal; target: Target }) {
  const nav = useNav();
  const appName = useAppName();
  if (!local) return <p className="subtle">Reading local observations…</p>;
  const g = local.geo;
  const o = local.observed;
  const place = g ? [g.city, g.region, g.countryName].filter(Boolean).join(", ") : null;
  return (
    <>
      {local.externalRefusal && (
        <p className="notice">{local.externalRefusal}: only local information is shown, and external lookups are disabled.</p>
      )}
      <div className="columns three">
        {(target.kind === "ip" || target.kind === "prefix") && (
          <section className="atlas-card">
            <header className="atlas-card-head"><h3>Estimated location</h3><span className="atlas-badge geo">IP geolocation</span></header>
            {g ? (
              <dl className="fields">
                <Field label="Estimate"><CopyValue value={place ?? g.countryName} label="estimated location" /></Field>
                <Field label="Country code"><CopyValue value={g.countryCode} label="country code" /></Field>
                {!g.city && <Field label="Precision">Country only{local.cityDatabase ? "" : " — install DB-IP City Lite (Atlas home, Offline data) for region and city"}</Field>}
                <Field label="Source">{g.source} · {g.attribution}</Field>
              </dl>
            ) : (
              <p className="subtle">No estimate: {local.externalRefusal ? "not a public address" : "not in the database"}.</p>
            )}
            <p className="subtle">
              An estimate of where the address is used, from DB-IP. It is not a registration record and not the location of a
              server or person.
            </p>
            {g && g.latitude !== null && g.longitude !== null && g.city ? (
              <WorldMap highlight={g.countryCode} marker={{ lat: g.latitude, lon: g.longitude, label: `Estimated: ${place}` }} caption={`Estimated: ${place} (DB-IP)`} />
            ) : g ? (
              <WorldMap highlight={g.countryCode} caption={`Estimated country: ${g.countryName} (DB-IP)`} />
            ) : null}
          </section>
        )}
        <section className="atlas-card">
          <header className="atlas-card-head"><h3>Network ownership</h3><span className="atlas-badge own">ASN</span></header>
          {local.network ? (
            <dl className="fields">
              <Field label="Autonomous system">{local.network.asn ? <Asn asn={local.network.asn} /> : "Unknown"}</Field>
              <Field label="Organisation">{local.network.organisation ? <CopyValue value={local.network.organisation} label="organisation" /> : "Unknown"}</Field>
              {local.network.block && <Field label="Network block"><Value value={local.network.block} label="prefix" /></Field>}
              <Field label="Source">{local.network.source}; not a live routing view</Field>
            </dl>
          ) : (
            <p className="subtle">{target.kind === "domain" ? "Domains map to addresses: see the addresses below or use DNS." : "Not in the bundled database."}</p>
          )}
          {local.history && (
            <p className="subtle">
              History (last {local.historyHours} h): {bytes(local.history.bytesIn + local.history.bytesOut)} with this network.
            </p>
          )}
        </section>
        <section className="atlas-card">
          <header className="atlas-card-head"><h3>Observed on this computer</h3><span className="atlas-badge local">Local traffic</span></header>
          {o.connections === 0 ? (
            <p className="subtle">No connections to {targetLabel(target)} in memory. (Unknown is not zero: older traffic may be in history only.)</p>
          ) : (
            <dl className="fields">
              <Field label="Traffic"><CopyValue value={String(o.bytesIn + o.bytesOut)} label="bytes">{`${bytes(o.bytesIn)} in · ${bytes(o.bytesOut)} out`}</CopyValue></Field>
              <Field label="Connections">{o.connections} to {o.addresses} address{o.addresses === 1 ? "" : "es"}</Field>
              <Field label="Apps">
                {o.apps.map(([a, b]) => (
                  <button key={a} type="button" className="atlas-link" onClick={() => nav.openApp(a)}>{appName(a)} ({bytes(b)})</button>
                ))}
              </Field>
              {o.services.length > 0 && (
                <Field label="Services">
                  {o.services.map(([s, b]) => (
                    <button key={s} type="button" className="atlas-link" onClick={() => nav.openService(s)}>{s} ({bytes(b)})</button>
                  ))}
                </Field>
              )}
            </dl>
          )}
          <p className="subtle">{o.scope}.</p>
        </section>
      </div>
      {o.byAddress.length > 0 && (
        <section className="stack">
          <div>
            <h2 className="list-title atlas-title">Addresses</h2>
            <table className="atlas-table">
              <thead><tr><th>Address</th><th>Names seen</th><th>Ports</th><th>Network</th><th>Country (est.)</th><th>Traffic</th></tr></thead>
              <tbody>
                {o.byAddress.map((a) => (
                  <tr key={a.address}>
                    <td><Value value={a.address} label="IP address" /></td>
                    <td>{a.hostnames.map((h) => <div key={h}><Value value={h} label="host name" /></div>)}</td>
                    <td>{a.ports.join(", ")}</td>
                    <td>{a.asn ? <Asn asn={a.asn} /> : "—"} <span className="subtle">{a.organisation}</span></td>
                    <td>{a.country || "—"}</td>
                    <td>{bytes(a.bytesIn + a.bytesOut)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {o.addressesTruncated && <p className="subtle">Only the first 200 addresses are listed.</p>}
            <p className="atlas-actions">
              {target.kind !== "domain" && (
                <button type="button" className="atlas-link" onClick={() => nav.filterRiver(target.kind === "asn" ? { asn: target.value } : target.kind === "ip" ? { address: target.value } : {})}>
                  Show in Packet River
                </button>
              )}
            </p>
          </div>
        </section>
      )}
    </>
  );
}

function ContactCard({ c }: { c: api.Contact }) {
  return (
    <div className="atlas-contact">
      <strong>{c.organisation || c.name || c.handle}</strong> <span className="subtle">{c.roles.join(", ")}</span>
      {c.handle && <div><CopyValue value={c.handle} label="handle" /></div>}
      {c.emails.map((e) => <div key={e}><CopyValue value={e} label="e-mail" /></div>)}
      {c.phones.map((p) => <div key={p}><CopyValue value={p} label="phone" /></div>)}
      {c.address && <div className="subtle">{c.address}</div>}
    </div>
  );
}

function Registration({ target, refusal }: { target: Target; refusal: string | null }) {
  const rdap = useOnDemand(() => api.atlasRdap(target));
  const whois = useOnDemand(() => api.atlasWhois(target));
  const object = target.kind === "domain" ? "the registered domain" : targetLabel(target);
  return (
    <div className="columns">
      <External
        title="RDAP registration"
        kind="Registration record"
        sends={<>Finds the authoritative registry from the IANA bootstrap data (offline), then sends {object} to that registry's RDAP server over HTTPS. Registration country is where the holder registered — not where the network or a server is.</>}
        button="Look up RDAP"
        refusal={refusal}
        state={rdap}
      >
        {(r) => (
          <>
            <dl className="fields">
              <Field label="Name">{r.name ? <CopyValue value={r.name} label="name" /> : "—"}</Field>
              <Field label="Handle">{r.handle ? <CopyValue value={r.handle} label="handle" /> : "—"}</Field>
              {r.range.length > 0 && <Field label="Range">{r.range.map((x) => <div key={x}><Value value={x.split(" ")[0]} label="range">{x}</Value></div>)}</Field>}
              {r.kind && <Field label="Type">{r.kind}</Field>}
              <Field label="Registration country">{r.registrationCountry ? <CopyValue value={r.registrationCountry} label="registration country" /> : "Not published"}</Field>
              {r.status.length > 0 && <Field label="Status">{r.status.join(", ")}</Field>}
              {r.events.map((e) => <Field key={e.action + e.date} label={e.action}><CopyValue value={e.date} label="date" /></Field>)}
              {r.nameservers.length > 0 && <Field label="Name servers">{r.nameservers.map((n) => <div key={n}><Value value={n} label="name server" /></div>)}</Field>}
              {r.remarks.length > 0 && <Field label="Remarks">{r.remarks.map((x, i) => <div key={i} className="subtle">{x}</div>)}</Field>}
              <Field label="Source"><CopyValue value={r.queryUrl} label="RDAP URL">{r.server}</CopyValue>, {when(r.fetchedUnix)}</Field>
            </dl>
            <h4 className="atlas-sub">Abuse contacts</h4>
            {r.abuse.length ? r.abuse.map((c, i) => <ContactCard key={i} c={c} />) : <p className="subtle">None published in RDAP.</p>}
            {r.contacts.filter((c) => !c.roles.includes("abuse")).length > 0 && (
              <details>
                <summary>Other contacts ({r.contacts.filter((c) => !c.roles.includes("abuse")).length})</summary>
                {r.contacts.filter((c) => !c.roles.includes("abuse")).map((c, i) => <ContactCard key={i} c={c} />)}
              </details>
            )}
          </>
        )}
      </External>
      <External
        title="WHOIS"
        kind="Registration record"
        sends={<>Sends {object} in clear text (TCP port 43) to whois.iana.org, then to at most three servers it refers to. Answers are shown as published.</>}
        button="Look up WHOIS"
        refusal={refusal}
        state={whois}
      >
        {(w) => (
          <>
            <dl className="fields">
              <Field label="Abuse e-mail">{w.abuseEmails.length ? w.abuseEmails.map((e) => <div key={e}><CopyValue value={e} label="abuse e-mail" /></div>) : "None found"}</Field>
              <Field label="Servers">{w.hops.map((h) => h.server).join(" → ")}</Field>
              {w.note && <Field label="Note">{w.note}</Field>}
              <Field label="Fetched">{when(w.fetchedUnix)}</Field>
            </dl>
            {w.hops.map((h) => (
              <details key={h.server}>
                <summary>{h.server}{h.truncated ? " (truncated at 64 KB)" : ""}</summary>
                <pre className="atlas-pre">{h.text}</pre>
              </details>
            ))}
          </>
        )}
      </External>
    </div>
  );
}

function DnsView({ target, refusal }: { target: Target; refusal: string | null }) {
  const resolvers = usePoll(api.atlasResolvers, [], 60000);
  const dns = useOnDemand(() => api.atlasDns(target));
  const what = target.kind === "ip" ? `a reverse (PTR) query for ${target.value}` : `A, AAAA, CNAME, MX, NS and TXT queries for ${target.value}`;
  return (
    <External
      title={target.kind === "ip" ? "Reverse DNS" : "DNS records"}
      kind="DNS"
      sends={<>Sends {what} to this computer's configured resolvers{resolvers?.length ? ` (${resolvers.join(", ")})` : ""}, which may forward them further.</>}
      button="Query DNS"
      refusal={refusal}
      state={dns}
    >
      {(d) => (
        <dl className="fields">
          {d.answers.map((a) => (
            <Field key={a.recordType} label={a.recordType}>
              {a.records.length
                ? a.records.map((r, i) => (
                    <div key={i}>
                      <Value value={r.value.replace(/\.$/, "").replace(/^\d+ /, "")} label={`${r.recordType} record`}>{r.value}</Value>{" "}
                      <span className="subtle">{r.recordType !== a.recordType ? `${r.recordType} · ` : ""}TTL {r.ttl} s</span>
                    </div>
                  ))
                : <span className="subtle">{a.error ?? "No records"}</span>}
            </Field>
          ))}
          <Field label="Resolvers">{d.resolvers.join(", ") || "System default"}</Field>
          <Field label="Queried">{when(d.fetchedUnix)}</Field>
        </dl>
      )}
    </External>
  );
}

function RoutingView({ target, refusal }: { target: Target; refusal: string | null }) {
  const isAsn = target.kind === "asn";
  const routing = useOnDemand(() => api.atlasRouting(target));
  const asRouting = useOnDemand(() => api.atlasAsRouting(Number(target.value)));
  const history = useOnDemand(() => api.atlasRoutingHistory(target));
  const origin = routing.value?.announcements[0]?.origins[0]?.[0];
  const neighbourAsn = isAsn ? Number(target.value) : origin;
  const neighbours = useOnDemand(() => api.atlasNeighbours(neighbourAsn ?? 0));
  const label = targetLabel(target);
  const disclaimer = "Public collector view (RIPE RIS): what BGP peers elsewhere report — not the path your packets take.";
  return (
    <>
      <p className="subtle">{disclaimer}</p>
      <div className="columns">
        {isAsn ? (
          <External title="Announced prefixes" kind="BGP origin" sends={<>Sends {label} to RIPEstat (RIPE NCC) over HTTPS.</>} button="Look up on RIPEstat" refusal={refusal} state={asRouting}>
            {(a) => (
              <dl className="fields">
                <Field label="Holder">{a.holder ? <CopyValue value={a.holder} label="holder" /> : "—"}</Field>
                <Field label="Announced">{a.announced === null ? "Unknown" : a.announced ? "Yes" : "No"}</Field>
                <Field label={`Prefixes (${a.prefixes.length}${a.truncated ? "+" : ""})`}>
                  <div className="atlas-list">{a.prefixes.map((p) => <div key={p}><Value value={p} label="prefix" /></div>)}</div>
                </Field>
                <Field label="Source">{a.source}, {when(a.fetchedUnix)}</Field>
              </dl>
            )}
          </External>
        ) : (
          <External title="BGP origin, RPKI and AS paths" kind="BGP / public AS paths" sends={<>Sends {label} (and its announced prefix) to RIPEstat (RIPE NCC) over HTTPS.</>} button="Look up on RIPEstat" refusal={refusal} state={routing}>
            {(r) => (
              <dl className="fields">
                {r.block && <Field label="Registry block">{r.block}</Field>}
                {r.announcements.map((a) => (
                  <Field key={a.prefix} label="Announced prefix">
                    {a.prefix ? <Value value={a.prefix} label="prefix" /> : "Not announced"}
                    {a.origins.map(([n, h]) => <div key={n}>origin <Asn asn={n} /> <span className="subtle">{h}</span></div>)}
                  </Field>
                ))}
                {r.rpki.map((x) => <Field key={x.origin} label={`RPKI (AS${x.origin})`}>{RPKI[x.status] ?? x.status}</Field>)}
                {r.paths.map((p) => (
                  <Field key={p.collector} label={p.collector}>
                    <span className="atlas-path">{p.asPath.map((a, i) => <span key={i}>{i > 0 && " → "}<Asn asn={a} /></span>)}</span>{" "}
                    <span className="subtle">seen {p.lastUpdated}</span>
                  </Field>
                ))}
                {r.pathsError && <Field label="AS paths">Not available: {r.pathsError}</Field>}
                <Field label="Source">{r.source}, {when(r.fetchedUnix)}</Field>
              </dl>
            )}
          </External>
        )}
        <div className="stack">
          <External title="Routing history" kind="BGP history" sends={<>Sends {label} to RIPEstat (RIPE NCC) over HTTPS.</>} button="Load routing history" refusal={refusal} state={history}>
            {(h) => (
              <dl className="fields">
                {h.origins.length === 0 && <Field label="History">Nothing recorded</Field>}
                {h.origins.map((o) => (
                  <Field key={o.origin} label={`Origin AS${o.origin}`}>
                    {o.prefixes.map(([p, periods]) => (
                      <div key={p}>
                        <Value value={p} label="prefix" />{" "}
                        <span className="subtle">{periods.map((x) => `${x.start.slice(0, 10)} – ${x.end.slice(0, 10)}`).join("; ")}</span>
                      </div>
                    ))}
                  </Field>
                ))}
                {h.truncated && <Field label="Note">Showing the first 50 prefixes</Field>}
                <Field label="Source">{h.source}, {when(h.fetchedUnix)}</Field>
              </dl>
            )}
          </External>
          {neighbourAsn ? (
            <External
              title={`Observed AS adjacencies of AS${neighbourAsn}`}
              kind="Public AS paths"
              sends={<>Sends AS{neighbourAsn} to RIPEstat (RIPE NCC) over HTTPS. Adjacencies are inferred from paths seen by RIS peers.</>}
              button="Load neighbours"
              refusal={refusal}
              state={neighbours}
            >
              {(n) => (
                <dl className="fields">
                  {n.neighbours.slice(0, 60).map((x) => (
                    <Field key={x.asn} label={x.side === "left" ? "Upstream side" : x.side === "right" ? "Downstream side" : "Uncertain"}>
                      <Asn asn={x.asn} /> <span className="subtle">seen by {x.power} peer{x.power === 1 ? "" : "s"}</span>
                    </Field>
                  ))}
                  {n.neighbours.length > 60 && <Field label="More">{n.neighbours.length - 60} not shown</Field>}
                  <Field label="Source">{n.source}, {when(n.fetchedUnix)}</Field>
                </dl>
              )}
            </External>
          ) : (
            <p className="subtle">Look up the BGP origin first to see its observed AS adjacencies.</p>
          )}
        </div>
      </div>
    </>
  );
}

function TraceView({ address, port, refusal }: { address: string; port: number | null; refusal: string | null }) {
  const [p, setP] = useState(port ? String(port) : "443");
  const portNum = /^\d{1,5}$/.test(p) && Number(p) > 0 && Number(p) < 65536 ? Number(p) : null;
  const m = useOnDemand(() => api.atlasTrace(address, portNum));
  return (
    <External
      title="Measured from this computer"
      kind="Measured path"
      sends={
        <>
          Times three TCP handshakes to {address}
          {portNum ? ` port ${portNum}` : ""} and runs the system traceroute, which sends probes to {address} and the routers on the way.
          This is the forwarding path measured now; routers may not answer, and the return path can differ.{" "}
          <label>
            Port <input className="atlas-port" value={p} onChange={(e) => setP(e.target.value)} inputMode="numeric" aria-label="TCP port" />
          </label>
        </>
      }
      button="Measure latency and path (up to a minute)"
      refusal={refusal}
      state={m}
    >
      {(v) => (
        <dl className="fields">
          {v.handshakePort !== null && <Field label={`TCP handshake (${v.handshakePort})`}>{v.handshakeMs.map(ms).join(", ")}</Field>}
          {v.hops.map((h) => (
            <Field key={h.hop} label={`Hop ${h.hop}`}>
              {h.address ? <Value value={h.address} label="hop address" /> : "no reply"} <span className="subtle">{h.rtts.map(ms).join(", ")}</span>
            </Field>
          ))}
          {v.traceError && <Field label="Traceroute">{v.traceError}</Field>}
          <Field label="Measured">{when(v.measuredUnix)}</Field>
        </dl>
      )}
    </External>
  );
}
