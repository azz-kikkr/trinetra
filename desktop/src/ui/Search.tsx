// Universal search (Ctrl+K). Interface OWNER: lead; implementation and polish: UX workstream.
// Recognises IPv4, IPv6, ASN, CIDR and domains; searches local observations first (apps,
// services, networks and addresses seen in the last 15 minutes); external investigation only
// when the user chooses it. Opening search contacts nothing outside this computer.
// The shortcut letter can be changed with localStorage "trinetra.searchKey" (default "k").
import { useEffect, useMemo, useRef, useState } from "react";
import { fetchNow, networkLabel, serviceLabel, type NowSnapshot } from "../api";
import { displayName } from "../apps";
import { useNav } from "../nav";
import { fetchMetroGraph, type MetroGraph } from "../metro/api";
import { fetchIntervalDetail, type IntervalDetail } from "../river/api";
import { isPrivateOrSpecial, parseTarget, targetLabel } from "./target";

interface Result {
  id: string;
  group: string;
  title: string;
  hint: string;
  run: () => void;
}

interface Local {
  now?: NowSnapshot;
  graph?: MetroGraph;
  recent?: IntervalDetail;
}

function shortcutKey(): string {
  try {
    const k = localStorage.getItem("trinetra.searchKey");
    return k && /^[a-z]$/i.test(k) ? k.toLowerCase() : "k";
  } catch {
    return "k";
  }
}

const PER_GROUP = 6;

export function SearchHost() {
  const nav = useNav();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);
  const [local, setLocal] = useState<Local>({});
  const input = useRef<HTMLInputElement>(null);
  const returnTo = useRef<HTMLElement | null>(null);

  useEffect(() => {
    const key = shortcutKey();
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === key) {
        e.preventDefault();
        returnTo.current = document.activeElement as HTMLElement | null;
        setOpen(true);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // local observations, loaded once per opening (local IPC only)
  useEffect(() => {
    if (!open) return;
    setQ("");
    setActive(0);
    let alive = true;
    const now = Math.floor(Date.now() / 1000);
    Promise.allSettled([fetchNow(), fetchMetroGraph(900, ["more:app", "more:svc", "more:net"]), fetchIntervalDetail(now - 900, now + 1)]).then(
      ([a, b, c]) => {
        if (!alive) return;
        setLocal({
          now: a.status === "fulfilled" ? a.value : undefined,
          graph: b.status === "fulfilled" ? b.value : undefined,
          recent: c.status === "fulfilled" ? c.value : undefined,
        });
      },
    );
    setTimeout(() => input.current?.focus(), 0);
    return () => {
      alive = false;
    };
  }, [open]);

  const close = () => {
    setOpen(false);
    returnTo.current?.focus?.();
  };

  const results = useMemo<Result[]>(() => {
    const s = q.trim().toLowerCase();
    const out: Result[] = [];
    const go = (run: () => void) => () => {
      setOpen(false);
      run();
    };
    if (s) {
      const hit = (...fields: string[]) => fields.some((f) => f.toLowerCase().includes(s));
      // apps
      const apps = new Map<string, string>();
      for (const a of local.now?.apps ?? []) apps.set(a.id, displayName(a));
      for (const [id, name] of local.now?.appNames ?? []) if (!apps.has(id)) apps.set(id, name);
      [...apps].filter(([id, name]) => hit(name, id)).slice(0, PER_GROUP).forEach(([id, name]) =>
        out.push({ id: `app:${id}`, group: "Apps", title: name, hint: "Open app", run: go(() => nav.openApp(id)) }),
      );
      // services (last hour, plus the map's)
      const services = new Set<string>();
      for (const x of local.now?.services ?? []) services.add(x.name);
      for (const n of local.graph?.nodes ?? []) if (n.kind === "service" && !n.group) services.add(n.key);
      [...services].filter((name) => hit(serviceLabel(name))).slice(0, PER_GROUP).forEach((name) =>
        out.push({ id: `svc:${name}`, group: "Services", title: serviceLabel(name), hint: "Open service", run: go(() => nav.openService(name)) }),
      );
      // networks
      const nets = new Map<string, string>();
      for (const n of local.now?.networks ?? []) if (n.asn) nets.set(n.asn, n.organisation);
      for (const n of local.recent?.networks ?? []) if (n.key && !nets.has(n.key)) nets.set(n.key, n.label);
      const asq = s.replace(/^as\s*/, "");
      [...nets].filter(([asn, org]) => hit(org, asn, `as${asn}`) || asn === asq).slice(0, PER_GROUP).forEach(([asn, org]) =>
        out.push({
          id: `net:${asn}`,
          group: "Networks",
          title: networkLabel({ asn, organisation: org }),
          hint: "Investigate network",
          run: go(() => nav.investigate({ kind: "asn", value: asn })),
        }),
      );
      // addresses seen in the last 15 minutes
      const addrs = new Map<string, string>();
      for (const c of local.recent?.connections ?? []) if (c.remote && !addrs.has(c.remote)) addrs.set(c.remote, c.organisation);
      [...addrs].filter(([ip, org]) => ip.toLowerCase().startsWith(s) || (s.length > 2 && hit(org))).slice(0, PER_GROUP).forEach(([ip, org]) =>
        out.push({
          id: `ip:${ip}`,
          group: "Addresses seen recently",
          title: ip,
          hint: org || "Investigate address",
          run: go(() => nav.investigate({ kind: "ip", value: ip })),
        }),
      );
    }
    const t = parseTarget(q);
    if (t) {
      const local_ = t.kind === "ip" && isPrivateOrSpecial(t.value);
      out.push({
        id: `atlas:${t.kind}:${t.value}`,
        group: "Investigate",
        title: `Investigate ${targetLabel(t)} in Atlas`,
        hint: local_
          ? "Private or special address: local information only"
          : "Opens Atlas; nothing is looked up online until you choose a source there",
        run: go(() => nav.investigate(t)),
      });
      if (t.kind === "ip" || t.kind === "asn") {
        out.push({
          id: `river:${t.kind}:${t.value}`,
          group: "Investigate",
          title: `Filter Packet River by ${targetLabel(t)}`,
          hint: "Local activity only",
          run: go(() => nav.filterRiver(t.kind === "ip" ? { address: t.value } : { asn: t.value })),
        });
      }
    }
    return out;
  }, [q, local, nav]);

  useEffect(() => setActive(0), [q]);
  if (!open) return null;
  const t = parseTarget(q);
  const listId = "search-results";
  const optId = (i: number) => `search-opt-${i}`;
  const loading = !local.now && !local.graph && !local.recent;
  return (
    <div
      className="search-overlay"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) close();
      }}
    >
      <div className="search-panel" role="dialog" aria-modal="true" aria-label="Search">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            results[active]?.run();
          }}
        >
          <svg className="search-glyph" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
            <circle cx="11" cy="11" r="6.5" />
            <path d="M16 16l4.5 4.5" />
          </svg>
          <input
            ref={input}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActive((i) => Math.min(results.length - 1, i + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActive((i) => Math.max(0, i - 1));
              } else if (e.key === "Escape") {
                e.preventDefault();
                e.stopPropagation();
                close();
              }
            }}
            placeholder="App, service, network, IP address, AS number, prefix or domain"
            role="combobox"
            aria-expanded={results.length > 0}
            aria-controls={listId}
            aria-activedescendant={results[active] ? optId(active) : undefined}
            aria-autocomplete="list"
            aria-label="Search"
            spellCheck={false}
            autoComplete="off"
          />
          {t && <span className="search-kind">{t.kind === "ip" ? "IP" : t.kind === "asn" ? "ASN" : t.kind === "prefix" ? "Prefix" : "Domain"}</span>}
        </form>
        <ul id={listId} role="listbox" className="search-results" aria-label="Results">
          {results.map((r, i) => (
            <li key={r.id} role="presentation">
              {(i === 0 || results[i - 1].group !== r.group) && (
                <div className="search-group" aria-hidden="true">
                  {r.group}
                </div>
              )}
              <div
                id={optId(i)}
                role="option"
                aria-selected={i === active}
                className="search-option"
                onMouseMove={() => setActive(i)}
                onClick={r.run}
              >
                <span>{r.title}</span>
                <span className="subtle">{r.hint}</span>
              </div>
            </li>
          ))}
        </ul>
        {q.trim() && results.length === 0 && (
          <p className="search-empty subtle" role="status">
            {loading ? "Loading local observations…" : "Nothing local matches. Type an IP address, AS number, prefix or domain to investigate it."}
          </p>
        )}
        {!q.trim() && (
          <p className="search-empty subtle">Searches what this computer has seen first. ↑↓ to choose, Enter to open, Esc to close.</p>
        )}
      </div>
    </div>
  );
}
