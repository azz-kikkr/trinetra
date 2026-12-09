// Internet Atlas. OWNER: Internet intelligence workstream.
// Without a target: local traffic by estimated country and network on an offline world map.
// With a target: local facts, then explicit, per-section external lookups.
import { useEffect, useState } from "react";
import { useNav, type AtlasTab } from "../nav";
import { CopyValue } from "../ui/CopyValue";
import { parseTarget, targetLabel, type Target } from "../ui/target";
import "./atlas.css";
import { Investigate, tabsFor } from "./Investigate";
import { Overview } from "./Overview";

const KIND = { ip: "IP address", asn: "Autonomous system", prefix: "Network prefix", domain: "Domain" } as const;

function SearchBox({ initial }: { initial?: string }) {
  const nav = useNav();
  const [text, setText] = useState(initial ?? "");
  const parsed = parseTarget(text);
  return (
    <form
      className="atlas-searchbar"
      role="search"
      onSubmit={(e) => {
        e.preventDefault();
        if (parsed) nav.investigate(parsed);
      }}
    >
      <input
        type="search"
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder="IP address, prefix (1.1.1.0/24), ASN (AS13335) or domain"
        aria-label="Investigate an address, prefix, ASN or domain"
        aria-invalid={text.trim() !== "" && !parsed}
      />
      <button type="submit" className="action" disabled={!parsed}>
        Investigate
      </button>
      <span className="subtle atlas-hint">
        {text.trim() === "" ? "Opens local information first; nothing is sent until you ask." : parsed ? `${KIND[parsed.kind]}: ${targetLabel(parsed)}` : "Not an address, prefix, ASN or domain"}
      </span>
    </form>
  );
}

export default function Atlas({ target, tab, port }: { target?: Target; tab?: AtlasTab; port?: number | null }) {
  const tabs = target ? tabsFor(target) : [];
  const initial = tab && tabs.some((t) => t.id === tab) ? tab : "overview";
  const [active, setActive] = useState<AtlasTab>(initial);
  useEffect(() => setActive(initial), [target?.kind, target?.value, initial]);

  return (
    <div className="atlas">
      <header className="page-header">
        <h1 tabIndex={-1}>
          {target ? (
            <>
              <span className="atlas-kind">{KIND[target.kind]}</span>{" "}
              <CopyValue value={target.kind === "asn" ? `AS${target.value}` : target.value} label={KIND[target.kind]} />
            </>
          ) : (
            "Internet Atlas"
          )}
        </h1>
        <SearchBox key={target ? `${target.kind}:${target.value}` : "home"} />
      </header>
      {target ? (
        <>
          <nav className="atlas-tabs" role="tablist" aria-label="Investigation sections">
            {tabs.map((t) => (
              <button key={t.id} type="button" role="tab" aria-selected={active === t.id} className={active === t.id ? "active" : undefined} onClick={() => setActive(t.id)}>
                {t.label}
              </button>
            ))}
          </nav>
          <Investigate key={`${target.kind}:${target.value}`} target={target} tab={active} port={port} />
        </>
      ) : (
        <Overview />
      )}
    </div>
  );
}
