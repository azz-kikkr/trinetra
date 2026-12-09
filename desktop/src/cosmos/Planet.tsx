// Networks → Planet: the Living Earth with the countries list, the "not placed" tally and the
// selected country's networks. Data: atlas_overview (DB-IP country estimates of remote
// addresses, offline). Falls back to the flat Atlas map when WebGL is unavailable.
import { lazy, Suspense, useCallback, useMemo, useState } from "react";
import { formatBytes } from "../api";
import { useNav } from "../nav";
import { useLivePoll } from "../glance/live";
import { atlasOverview, type CountryTotal } from "../atlas/api";
import { WorldMap } from "../atlas/WorldMap";
import "../atlas/atlas.css";
import { useLighterDrawing } from "./perf";

const Earth = lazy(() => import("./Earth"));

const total = (x: { bytesIn: number; bytesOut: number }) => x.bytesIn + x.bytesOut;

export default function Planet({ appName }: { appName: (id: string) => string }) {
  const nav = useNav();
  const o = useLivePoll(atlasOverview, [], 5000).value;
  const [selected, setSelected] = useState<string | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const [face, setFace] = useState<{ code: string; n: number } | null>(null);
  const [flat, setFlat] = useState<string | null>(null);
  const [lighter, setLighter] = useLighterDrawing();

  const countries: CountryTotal[] = o?.countries ?? [];
  const placed = countries.reduce((t, c) => t + total(c), 0);
  const unplaced = o ? total(o.unlocated) : 0;
  const all = placed + unplaced;
  const intensity = useMemo(() => {
    const max = Math.max(1, ...countries.map(total));
    // log scale with a floor, so a country with any traffic is visibly lit
    return new Map(countries.map((c) => [c.code, total(c) > 0 ? 0.22 + 0.78 * (Math.log1p(total(c)) / Math.log1p(max)) : 0]));
  }, [o]); // eslint-disable-line react-hooks/exhaustive-deps
  const onSelect = useCallback((code: string | null) => setSelected(code), []);
  const onHover = useCallback((code: string | null) => setHover(code), []);
  const sel = countries.find((c) => c.code === selected);
  const hov = countries.find((c) => c.code === hover);
  const networks = (o?.networks ?? []).filter((n) => selected && n.countries.includes(selected)).sort((a, b) => total(b) - total(a));
  const choose = (code: string) => {
    setSelected(code);
    setFace((f) => ({ code, n: (f?.n ?? 0) + 1 }));
  };

  return (
    <div className="planet">
      <div className="planet-stage">
        {flat === null ? (
          <Suspense fallback={<p className="subtle">Loading the planet…</p>}>
            <Earth intensity={intensity} selected={selected} onSelect={onSelect} onHover={onHover} onUnsupported={setFlat} face={face} />
          </Suspense>
        ) : (
          <>
            <WorldMap
              values={countries.map((c) => ({ code: c.code, value: total(c), label: formatBytes(total(c)) }))}
              highlight={selected ?? undefined}
              onSelect={(c) => setSelected((cur) => (cur === c ? null : c))}
              caption="Traffic by estimated country of the remote address (DB-IP)."
            />
            <p className="subtle">{flat}. Showing the flat map instead.</p>
          </>
        )}
        {hov && !sel && (
          <p className="planet-hover" aria-hidden="true">
            {hov.name} · {formatBytes(total(hov))}
          </p>
        )}
      </div>

      <aside className="planet-panel" aria-label="Countries">
        <p className="caps">Trinetra · Living Earth</p>
        <p className="planet-total">{formatBytes(placed)}</p>
        <p className="subtle">placed on the map, by estimated country of the remote address</p>
        <p className="planet-unplaced" title="Private, local, unknown or ungeolocated addresses">
          Not placed: <strong>{all ? Math.round((100 * unplaced) / all) : 0}%</strong> <span className="subtle">({formatBytes(unplaced)})</span>
        </p>
        {sel ? (
          <section className="planet-country" aria-live="polite">
            <p className="caps">Selected</p>
            <p className="planet-name">{sel.name}</p>
            <p className="mono">
              {formatBytes(total(sel))} · ↓ {formatBytes(sel.bytesIn)} · ↑ {formatBytes(sel.bytesOut)} · {sel.connections} connections ·{" "}
              {sel.addresses} addresses
            </p>
            {sel.apps.length > 0 && <p className="subtle">Apps: {sel.apps.map(appName).join(", ")}</p>}
            {networks.length > 0 && (
              <ul className="planet-networks">
                {networks.slice(0, 8).map((n) => (
                  <li key={n.asn}>
                    <button type="button" className="link" onClick={() => nav.investigate({ kind: "asn", value: n.asn })}>
                      {n.organisation || `AS${n.asn}`}
                    </button>
                    <span className="mono">{formatBytes(total(n))}</span>
                  </li>
                ))}
              </ul>
            )}
            <button type="button" className="link" onClick={() => setSelected(null)}>
              Clear selection
            </button>
          </section>
        ) : null}
        <ul className="planet-list" role="list">
          {countries.map((c) => (
            <li key={c.code}>
              <button type="button" className={c.code === selected ? "planet-row on" : "planet-row"} aria-pressed={c.code === selected} onClick={() => choose(c.code)}>
                <span>{c.name}</span>
                <span className="mono">{formatBytes(total(c))}</span>
              </button>
            </li>
          ))}
          {countries.length === 0 && <li className="subtle">{o ? "No traffic placed yet." : "Loading…"}</li>}
        </ul>
        <p className="subtle planet-note">
          Glow is soft because a country is all the database can say. No lines are drawn: where traffic went is not where
          it travelled. {o?.attribution}
        </p>
        <label className="check">
          <input type="checkbox" checked={lighter} onChange={(e) => setLighter(e.target.checked)} /> Lighter drawing
        </label>
      </aside>
    </div>
  );
}
