// Bandwidth accounting (operating-system interface counters): bindings for cmd_acct.rs.
// Field names follow the Rust structs' serde camelCase.
import { invoke } from "@tauri-apps/api/core";

export type Granularity = "fivemin" | "hour" | "day" | "week" | "month" | "year";

export interface AcctRequest {
  /** Unix seconds, inclusive */
  from: number;
  /** Unix seconds, exclusive */
  to: number;
  granularity: Granularity;
  /** null = internet estimate (physical interfaces only) */
  interface: string | null;
}

export type PeriodState = "measured" | "partial" | "recovered" | "unavailable";

export interface AcctPeriod {
  start: number;
  end: number;
  rx: number;
  tx: number;
  recRx: number;
  recTx: number;
  measuredSecs: number;
  state: PeriodState;
}

export interface InterfaceInfo {
  id: string;
  name: string;
  kind: "physical" | "tunnel" | "virtual" | "loopback" | string;
  detail: string;
  lastSeen: number;
  internet: boolean;
}

export interface AcctReport {
  granularity: Granularity;
  resolution: string;
  periods: AcctPeriod[];
  total: AcctPeriod;
  peak: AcctPeriod | null;
  interfaces: InterfaceInfo[];
  included: string[];
  recordingSince: number | null;
  notes: string[];
}

export interface Retention {
  fiveMinDays: number;
  hourDays: number;
  dayDays: number;
  monthDays: number | null;
}

export interface AcctStatus {
  enabled: boolean;
  running: boolean;
  error: string | null;
  lastSample: number | null;
  lastFlush: number | null;
  interfacesSeen: number;
  rejected: number;
  databaseBytes: number;
}

export interface AcctSettings {
  status: AcctStatus;
  retention: Retention | null;
  autostart: boolean;
  autostartError: string | null;
}

export const acctReport = (request: AcctRequest) => invoke<AcctReport>("acct_report", { request });
export const acctSettings = () => invoke<AcctSettings>("acct_settings");
export const acctSetEnabled = (enabled: boolean) => invoke<void>("acct_set_enabled", { enabled });
export const acctSetRetention = (retention: Retention) => invoke<Retention>("acct_set_retention", { retention });
export const acctSetAutostart = (enabled: boolean) => invoke<boolean>("acct_set_autostart", { enabled });
export const acctExportCsv = (request: AcctRequest) => invoke<string | null>("acct_export_csv", { request });

export const periodTotal = (p: AcctPeriod) => p.rx + p.tx + p.recRx + p.recTx;
