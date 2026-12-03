// Glance bindings (OWNER: UX). Command: glance_summary in desktop/src-tauri/src/cmd_ux.rs.
import { invoke } from "@tauri-apps/api/core";
import type { AppKind } from "../api";

export interface GlanceApp {
  id: string;
  name: string;
  kind: AppKind;
  iconKey: string | null;
  rateIn: number;
  rateOut: number;
}

export interface GlanceSummary {
  state: "starting" | "running" | "failed";
  message: string | null;
  paused: boolean;
  interface: string | null;
  rateIn: number;
  rateOut: number;
  /** Last 60 ticks, oldest first */
  timeline: [number, number][];
  topApps: GlanceApp[];
  todayIn: number;
  todayOut: number;
}

export const fetchGlance = (since: number) => invoke<GlanceSummary>("glance_summary", { since });
