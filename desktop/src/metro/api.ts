// Network Metro bindings (OWNER: UX). Command: metro_graph in desktop/src-tauri/src/cmd_ux.rs.
import { invoke } from "@tauri-apps/api/core";
import type { AppKind } from "../api";

export type NodeKind = "app" | "service" | "network";
export type Confidence = "observed" | "inferred" | "unknown";

export interface MetroGroup {
  count: number;
  members: string[];
  memberLabels: string[];
}

export interface MetroNode {
  /** "app:<id>", "svc:<key>", "net:<asn>", or "more:app" / "more:svc" / "more:net" */
  id: string;
  kind: NodeKind;
  /** App id, service key ("" not identified) or ASN digits ("" unknown) */
  key: string;
  label: string;
  bytesIn: number;
  bytesOut: number;
  rateIn: number;
  rateOut: number;
  observedBytes: number;
  foldedBytes: number;
  group: MetroGroup | null;
  appKind: AppKind | null;
  iconKey: string | null;
}

export interface MetroEdge {
  from: string;
  to: string;
  bytesIn: number;
  bytesOut: number;
  rateIn: number;
  rateOut: number;
  /** Bytes by how the relationship is known: [observed, inferred, unknown] */
  evidence: [number, number, number];
  confidence: Confidence;
}

export interface MetroGraph {
  from: number;
  to: number;
  windowSecs: number;
  nodes: MetroNode[];
  edges: MetroEdge[];
  bytesIn: number;
  bytesOut: number;
  foldedBytes: number;
  paused: boolean;
  live: boolean;
  ringStart: number | null;
}

export const fetchMetroGraph = (windowSecs: number, expand: string[]) =>
  invoke<MetroGraph>("metro_graph", { windowSecs, expand });
