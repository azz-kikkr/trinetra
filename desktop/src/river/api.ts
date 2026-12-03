// Packet River bindings (OWNER: UX). Commands live in desktop/src-tauri/src/cmd_ux.rs.
import { invoke } from "@tauri-apps/api/core";
import type { TrafficFilter } from "../nav";

export interface Lane {
  /** App id; "*other" sums the lanes beyond the limit */
  app: string;
  bytesIn: number;
  bytesOut: number;
  /** [in, out] bytes per step, oldest first */
  series: [number, number][];
  /** false: history buckets keep only per-app totals (reported as download) */
  split: boolean;
}

export interface ActivityWindow {
  from: number;
  to: number;
  /** Seconds per step: 1 (live ring) or the history bucket width */
  resolution: number;
  source: "live" | "history";
  note: string | null;
  /** Per step: monitoring was recording. Uncovered steps are gaps, never zero. */
  covered: boolean[];
  total: [number, number][];
  lanes: Lane[];
  undeterminedBytes: number;
  ringStart: number | null;
  latest: number | null;
  paused: boolean;
}

export interface IntervalConnection {
  app: string;
  service: string | null;
  asn: string;
  organisation: string;
  protocol: string | null;
  /** null when the endpoint was folded (many simultaneous connections) */
  remote: string | null;
  port: number | null;
  bytesIn: number;
  bytesOut: number;
  observedBytes: number;
  first: number;
  last: number;
}

export interface Share {
  key: string;
  label: string;
  bytesIn: number;
  bytesOut: number;
  observedBytes: number;
}

export interface IntervalDetail {
  from: number;
  to: number;
  bytesIn: number;
  bytesOut: number;
  connections: IntervalConnection[];
  moreConnections: number;
  apps: Share[];
  services: Share[];
  networks: Share[];
  protocols: Share[];
  coveredSecs: number;
  undeterminedBytes: number;
  endpointlessBytes: number;
  truncated: boolean;
  ringStart: number | null;
}

/** Strips time bounds and empty values: the backend takes from/to separately. */
export function trafficOnly(f?: TrafficFilter): TrafficFilter | null {
  if (!f) return null;
  const { from: _f, to: _t, ...rest } = f;
  const out: TrafficFilter = {};
  for (const [k, v] of Object.entries(rest)) if (v !== undefined && v !== null) (out as Record<string, unknown>)[k] = v;
  return Object.keys(out).length ? out : null;
}

export const fetchActivityWindow = (from: number, to: number, filter?: TrafficFilter) =>
  invoke<ActivityWindow>("activity_window", { from, to, filter: trafficOnly(filter) });
export const fetchIntervalDetail = (from: number, to: number, filter?: TrafficFilter) =>
  invoke<IntervalDetail>("interval_detail", { from, to, filter: trafficOnly(filter) });

/** Per-second activity retained by the backend (RETAIN_SECS). */
export const RING_SECS = 900;
