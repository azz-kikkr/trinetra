// Atlas without a target: local traffic by estimated country and network, observed prefixes,
// and the offline data sets. Offline only.
import { useMemo, useState } from "react";
import { useNav } from "../nav";
import { usePoll } from "../Sections";
import { CopyValue } from "../ui/CopyValue";
import { atlasOverview } from "./api";
import { Asn, bytes, useAppName, Value } from "./common";
import { OfflineData } from "./OfflineData";
import { WorldMap } from "./WorldMap";

export function Overview() {
  const nav = useNav();
  const appName = useAppName();
  const o = usePoll(atlasOverview, [], 5000);
  const [query, setQuery] = useState("");
  const [country, setCountry] = useState<string | null>(null);
  const values = useMemo(
    () => o?.countries.map((c) => ({ code: c.code, value: c.bytesIn + c.bytesOut, label: `${bytes(c.bytesIn + c.bytesOut)}, ${c.connections} connections` })),
    [o],
  );
  const q = query.trim().toLowerCase();
  const prefixes = (o?.prefixes ?? []).filter(
    (p) =>
      (!country || p.country === country) &&
      (!q || p.prefix.includes(q) || p.asn === q.replace(/^as/, "") || p.organisation.toLowerCase().includes(q) || p.country.toLowerCase() === q),
  );
  const networks = (o?.networks ?? []).filter((n) => !country || n.countries.includes(country));

  if (!o) return <p className="subtle">Loading local observations…</p>;
  return (
    <>
      <WorldMap
        values={values}
        highlight={country ?? undefined}
        onSelect={(c) => setCountry((cur) => (cur === c ? null : c))}
        caption="Traffic by estimated country of the remote address (DB-IP). Click a country to filter."
      />
      <p className="subtle">
        {o.scope}. Countries are DB-IP estimates of where an address is used — not registration records, and not where a
        server or person is. {o.attribution}.
      </p>

      <div className="columns">
        <section className="stack">
          <div>
            <h2 className="list-title atlas-title">By estimated country</h2>
            {country && (
              <button type="button" className="atlas-chip" onClick={() => setCountry(null)}>
                Showing {country} only ✕
              </button>
            )}
            <table className="atlas-table">
              <thead>
                <tr><th>Country</th><th>Traffic</th><th>Conn.</th><th>Addr.</th></tr>
              </thead>
              <tbody>
                {o.countries.map((c) => (
                  <tr key={c.code} className={c.code === country ? "selected" : undefined}>
                    <td>
                      <button type="button" className="atlas-link" onClick={() => setCountry(c.code === country ? null : c.code)}>
                        {c.name}
                      </button>{" "}
                      <CopyValue value={c.code} label="country code" />
                    </td>
                    <td><CopyValue value={String(c.bytesIn + c.bytesOut)} label="bytes">{bytes(c.bytesIn + c.bytesOut)}</CopyValue></td>
                    <td>{c.connections}</td>
                    <td>{c.addresses}</td>
                  </tr>
                ))}
                <tr className="atlas-unknown">
                  <td>No estimated country (local, private or not in the database)</td>
                  <td>{bytes(o.unlocated.bytesIn + o.unlocated.bytesOut)}</td>
                  <td>{o.unlocated.connections}</td>
                  <td>{o.unlocated.addresses}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
        <section className="stack">
          <div>
            <h2 className="list-title atlas-title">By network (ASN){country ? ` in ${country}` : ""}</h2>
            <p className="subtle">Network ownership from DB-IP IP to ASN Lite. Public addresses only.</p>
            <table className="atlas-table">
              <thead>
                <tr><th>Network</th><th>Traffic</th><th>Conn.</th><th>Apps</th></tr>
              </thead>
              <tbody>
                {networks.slice(0, 60).map((n) => (
                  <tr key={n.asn || "unknown"}>
                    <td>
                      {n.asn ? <Asn asn={n.asn} /> : <span className="subtle">Unknown AS</span>}{" "}
                      <span className="subtle">{n.organisation}</span>
                    </td>
                    <td>{bytes(n.bytesIn + n.bytesOut)}</td>
                    <td>{n.connections}</td>
                    <td className="atlas-apps">
                      {n.apps.slice(0, 4).map((a) => (
                        <button key={a} type="button" className="atlas-link" onClick={() => nav.openApp(a)}>{appName(a)}</button>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {networks.length === 0 && <p className="subtle">No public networks observed yet.</p>}
          </div>
        </section>
      </div>

      <section className="stack">
        <div>
          <h2 className="list-title atlas-title">Observed network prefixes</h2>
          <p className="subtle">
            DB-IP network blocks containing addresses this computer talked to (from routing data when the database was built,
            not a live BGP view). Search by prefix, ASN, organisation or country code.
          </p>
          <input
            className="atlas-search"
            type="search"
            placeholder="Filter prefixes…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Filter observed prefixes"
          />
          <table className="atlas-table">
            <thead>
              <tr><th>Prefix</th><th>Network</th><th>Country (est.)</th><th>Traffic</th><th>Addr.</th></tr>
            </thead>
            <tbody>
              {prefixes.slice(0, 200).map((p) => (
                <tr key={p.prefix}>
                  <td><Value value={p.prefix} label="prefix" /></td>
                  <td>{p.asn ? <Asn asn={p.asn} /> : "—"} <span className="subtle">{p.organisation}</span></td>
                  <td>{p.country || "—"}</td>
                  <td>{bytes(p.bytesIn + p.bytesOut)}</td>
                  <td>{p.addresses}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="subtle">
            {prefixes.length > 200 ? `Showing 200 of ${prefixes.length}. ` : ""}
            {o.prefixesTruncated ? "Only the first 2000 prefixes are tracked." : ""}
          </p>
        </div>
      </section>

      {o.historyNetworks.length > 0 && (
        <section className="stack">
          <div>
            <h2 className="list-title atlas-title">Networks in history (last {o.historyHours} h)</h2>
            <p className="subtle">From the local history database; it records networks, not countries.</p>
            <table className="atlas-table">
              <tbody>
                {o.historyNetworks.slice(0, 30).map((n) => (
                  <tr key={n.asn || "unknown"}>
                    <td>{n.asn ? <Asn asn={n.asn} /> : "Unknown AS"} <span className="subtle">{n.organisation}</span></td>
                    <td>{bytes(n.bytesIn + n.bytesOut)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <OfflineData databases={o.databases} />
    </>
  );
}
