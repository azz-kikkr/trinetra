// Context menus for investigable values (interface OWNER: lead; styling and polish: UX).
// Right-click (or Shift+F10 / the Menu key) on a ContextTarget offers only the applicable actions.
// No action contacts the network until the user chooses it.
import { useEffect, useRef, useState, type ReactNode } from "react";
import { useNav, type TrafficFilter } from "../nav";
import { isPrivateOrSpecial, targetLabel, type Target } from "./target";

export interface MenuAction {
  id: string;
  label: string;
  run: () => void;
}

/** Applicable actions for a target. External lookups are omitted for private/special addresses. */
export function actionsFor(t: Target, nav: ReturnType<typeof useNav>, extra?: { filter?: TrafficFilter }): MenuAction[] {
  const external = !(t.kind === "ip" && isPrivateOrSpecial(t.value));
  const filter: TrafficFilter =
    extra?.filter ?? (t.kind === "ip" ? { address: t.value } : t.kind === "asn" ? { asn: t.value } : {});
  const a: MenuAction[] = [
    { id: "copy", label: `Copy ${targetLabel(t)}`, run: () => void navigator.clipboard.writeText(t.kind === "asn" ? `AS${t.value}` : t.value) },
    { id: "investigate", label: "Investigate", run: () => nav.investigate(t) },
  ];
  if (external) {
    a.push({ id: "rdap", label: "Registration (RDAP / WHOIS)", run: () => nav.investigate(t, "registration") });
    if (t.kind === "ip" || t.kind === "domain") a.push({ id: "dns", label: "DNS", run: () => nav.investigate(t, "dns") });
    if (t.kind !== "domain") a.push({ id: "bgp", label: "BGP and RPKI", run: () => nav.investigate(t, "routing") });
    if (t.kind === "ip") a.push({ id: "trace", label: "Traceroute", run: () => nav.investigate(t, "trace") });
  }
  if (t.kind === "ip") a.push({ id: "geo", label: "Geolocation (offline)", run: () => nav.investigate(t, "overview") });
  if (t.kind === "ip" || t.kind === "asn") {
    a.push({ id: "river", label: "Filter Packet River", run: () => nav.filterRiver(filter) });
    a.push({ id: "packets", label: "Inspect packets", run: () => nav.inspectPackets(filter) });
    a.push({ id: "capture", label: "Start targeted capture…", run: () => nav.inspectPackets(filter, true) });
  }
  return a;
}

interface Open {
  x: number;
  y: number;
  actions: MenuAction[];
}

let openMenu: ((o: Open | null) => void) | null = null;

/** Wrap an investigable value. */
export function ContextTarget({ target, filter, children }: { target: Target; filter?: TrafficFilter; children: ReactNode }) {
  const nav = useNav();
  const show = (x: number, y: number) => openMenu?.({ x, y, actions: actionsFor(target, nav, { filter }) });
  return (
    <span
      className="context-target"
      onContextMenu={(e) => {
        e.preventDefault();
        show(e.clientX, e.clientY);
      }}
      onKeyDown={(e) => {
        if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
          e.preventDefault();
          const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
          show(r.left, r.bottom);
        }
      }}
    >
      {children}
    </span>
  );
}

/** Mount once at the app root. */
export function ContextMenuHost() {
  const [menu, setMenu] = useState<Open | null>(null);
  const ref = useRef<HTMLUListElement>(null);
  useEffect(() => {
    openMenu = setMenu;
    return () => {
      openMenu = null;
    };
  }, []);
  useEffect(() => {
    if (!menu) return;
    ref.current?.querySelector<HTMLButtonElement>("button")?.focus();
    const close = () => setMenu(null);
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && close();
    window.addEventListener("click", close);
    window.addEventListener("keydown", onKey);
    window.addEventListener("blur", close);
    return () => {
      window.removeEventListener("click", close);
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("blur", close);
    };
  }, [menu]);
  if (!menu) return null;
  return (
    <ul ref={ref} className="context-menu" role="menu" style={{ left: menu.x, top: menu.y }}>
      {menu.actions.map((a) => (
        <li key={a.id} role="none">
          <button
            type="button"
            role="menuitem"
            onClick={() => {
              setMenu(null);
              a.run();
            }}
          >
            {a.label}
          </button>
        </li>
      ))}
    </ul>
  );
}
