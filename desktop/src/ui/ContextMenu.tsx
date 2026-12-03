// Context menus for investigable values (interface OWNER: lead; styling and polish: UX).
// Right-click (or Shift+F10 / the Menu key) on a ContextTarget offers only the applicable actions.
// No action contacts the network until the user chooses it.
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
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
    { id: "copy", label: `Copy ${targetLabel(t)}`, run: () => void navigator.clipboard.writeText(t.kind === "asn" ? `AS${t.value}` : t.value).catch(() => {}) },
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
  /** Element to return focus to when the menu closes */
  origin: HTMLElement | null;
}

let openMenu: ((o: Open | null) => void) | null = null;

/** Wrap an investigable value. */
export function ContextTarget({ target, filter, children }: { target: Target; filter?: TrafficFilter; children: ReactNode }) {
  const nav = useNav();
  const show = (x: number, y: number, origin: HTMLElement | null) =>
    openMenu?.({ x, y, actions: actionsFor(target, nav, { filter }), origin });
  return (
    <span
      className="context-target"
      onContextMenu={(e) => {
        e.preventDefault();
        e.stopPropagation();
        show(e.clientX, e.clientY, document.activeElement as HTMLElement | null);
      }}
      onKeyDown={(e) => {
        if (e.key === "ContextMenu" || (e.shiftKey && e.key === "F10")) {
          e.preventDefault();
          e.stopPropagation();
          const origin = (document.activeElement as HTMLElement | null) ?? (e.currentTarget as HTMLElement);
          const r = origin.getBoundingClientRect();
          show(r.left, r.bottom + 2, origin);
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
  const [pos, setPos] = useState<{ left: number; top: number } | null>(null);
  const ref = useRef<HTMLUListElement>(null);
  useEffect(() => {
    openMenu = (o) => {
      setPos(null);
      setMenu(o);
    };
    return () => {
      openMenu = null;
    };
  }, []);
  // keep the menu inside the viewport: flip left/up when it would overflow
  useLayoutEffect(() => {
    if (!menu || !ref.current) return;
    const r = ref.current.getBoundingClientRect();
    const m = 8;
    let left = menu.x;
    let top = menu.y;
    if (left + r.width > window.innerWidth - m) left = Math.max(m, menu.x - r.width);
    if (top + r.height > window.innerHeight - m) top = Math.max(m, window.innerHeight - m - r.height);
    setPos({ left, top });
    ref.current.querySelector<HTMLButtonElement>("button")?.focus();
  }, [menu]);
  useEffect(() => {
    if (!menu) return;
    const close = (restore: boolean) => {
      setMenu(null);
      if (restore) menu.origin?.focus?.();
    };
    const onDown = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) close(false);
    };
    const onKey = (e: KeyboardEvent) => {
      const items = [...(ref.current?.querySelectorAll<HTMLButtonElement>("button") ?? [])];
      const i = items.indexOf(document.activeElement as HTMLButtonElement);
      const go = (k: number) => {
        e.preventDefault();
        items[(k + items.length) % items.length]?.focus();
      };
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        close(true);
      } else if (e.key === "Tab") close(true);
      else if (e.key === "ArrowDown") go(i + 1);
      else if (e.key === "ArrowUp") go(i < 0 ? items.length - 1 : i - 1);
      else if (e.key === "Home") go(0);
      else if (e.key === "End") go(items.length - 1);
      else if (e.key.length === 1 && /\S/.test(e.key)) {
        // type-ahead: first item starting with the letter after the current one
        const l = e.key.toLowerCase();
        const order = [...items.slice(i + 1), ...items.slice(0, i + 1)];
        const hit = order.find((b) => b.textContent?.trim().toLowerCase().startsWith(l));
        if (hit) {
          e.preventDefault();
          hit.focus();
        }
      }
    };
    const onScroll = () => close(false);
    window.addEventListener("mousedown", onDown, true);
    window.addEventListener("keydown", onKey, true);
    window.addEventListener("blur", onScroll);
    window.addEventListener("resize", onScroll);
    window.addEventListener("wheel", onScroll, { passive: true });
    return () => {
      window.removeEventListener("mousedown", onDown, true);
      window.removeEventListener("keydown", onKey, true);
      window.removeEventListener("blur", onScroll);
      window.removeEventListener("resize", onScroll);
      window.removeEventListener("wheel", onScroll);
    };
  }, [menu]);
  if (!menu) return null;
  return (
    <ul
      ref={ref}
      className="context-menu"
      role="menu"
      aria-label="Actions"
      style={{ left: pos?.left ?? menu.x, top: pos?.top ?? menu.y, visibility: pos ? "visible" : "hidden" }}
      onContextMenu={(e) => e.preventDefault()}
    >
      {menu.actions.map((a, i) => (
        <li key={a.id} role="none" className={a.id === "rdap" || a.id === "river" ? "sep" : undefined} data-index={i}>
          <button
            type="button"
            role="menuitem"
            tabIndex={-1}
            onClick={() => {
              setMenu(null);
              menu.origin?.focus?.();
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
