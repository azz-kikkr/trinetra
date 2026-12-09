// Shared navigation contract (OWNER: lead). Every surface navigates through `useNav()`, so a
// click anywhere (Metro, River, Atlas, Lab, a context menu, search) opens the same views.
import { createContext, useContext } from "react";
import type { Target } from "./ui/target";

export type Section =
  | "metro" // Network Metro, the home screen
  | "bindu" // the observatory
  | "river" // Packet River
  | "atlas" // Internet Atlas
  | "lab" // Packet Laboratory
  | "apps"
  | "services"
  | "networks"
  | "history"
  | "about";

/** What a traffic view is narrowed to. Every field is optional; all given fields must match. */
export interface TrafficFilter {
  app?: string; // app id as in AppSummary.id
  service?: string; // service key ("" = not identified)
  asn?: string; // digits only
  protocol?: string; // "TCP" | "UDP" | ...
  address?: string; // remote IP
  port?: number;
  /** Unix seconds, inclusive start / exclusive end */
  from?: number;
  to?: number;
}

/** Atlas tabs, so a context-menu action can open the right part directly. */
export type AtlasTab = "overview" | "registration" | "dns" | "routing" | "trace";

/** One page in the navigation stack. Exactly one of the page-specific fields is set (or none for a section root). */
export interface Frame {
  section: Section;
  app?: string;
  place?: string;
  connection?: string;
  service?: string;
  /** Legacy v0.2 intel page (kept until Atlas replaces it) */
  intel?: string;
  port?: number | null;
  /** Atlas investigation */
  target?: Target;
  atlasTab?: AtlasTab;
  /** River or Lab narrowed to a filter */
  filter?: TrafficFilter;
  /** Lab: offer to start a targeted capture for `filter` */
  startCapture?: boolean;
}

export interface Nav {
  /** Open a page on top of the current one (Back returns) */
  push: (f: Frame) => void;
  /** Replace the stack with a section root */
  go: (section: Section) => void;
  back: () => void;
  // convenience actions used by context menus, search and visualisations
  openApp: (id: string) => void;
  openService: (name: string) => void;
  investigate: (target: Target, tab?: AtlasTab) => void;
  filterRiver: (filter: TrafficFilter) => void;
  inspectPackets: (filter: TrafficFilter, startCapture?: boolean) => void;
}

export const NavContext = createContext<Nav | null>(null);

export function useNav(): Nav {
  const nav = useContext(NavContext);
  if (!nav) throw new Error("useNav outside NavContext");
  return nav;
}
