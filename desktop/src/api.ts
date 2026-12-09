import { invoke } from "@tauri-apps/api/core";

export interface Bandwidth {
  rateIn: number;
  rateOut: number;
  totalIn: number;
  totalOut: number;
}

export type AppKind = "process" | "unattributed" | "system";

export interface AppSummary {
  id: string;
  name: string;
  path: string;
  kind: AppKind;
  iconKey: string | null;
  bandwidth: Bandwidth;
  connections: number;
  activeConnections: number;
}

export interface NowSnapshot {
  state: "starting" | "running" | "failed";
  message: string | null;
  interface: string | null;
  attribution: string;
  kernelAttribution: boolean;
  serviceIdentification: string;
  bandwidth: Bandwidth;
  timeline: [number, number][];
  apps: AppSummary[];
  services: ServiceTotal[];
  networks: NetworkTotal[];
  /** Periods with nothing recorded since launch (newest last; `to` null while ongoing) */
  captureGaps: CaptureGap[];
  paused: boolean;
  appNames: [string, string][];
  historyError: string | null;
}

export interface Summary {
  bytesIn: number;
  bytesOut: number;
  hourly: [number, number, number][];
  apps: [string, number][];
  appNames: [string, string][];
  services: ServiceTotal[];
  networks: NetworkTotal[];
  windowsBytes: number;
  unattributedAppBytes: number;
  unidentifiedServiceBytes: number;
}

/** Traffic of one service over a window; `name` is empty for unidentified traffic. */
export interface ServiceTotal {
  name: string;
  bytesIn: number;
  bytesOut: number;
  confidence: "high" | "medium";
  apps: string[];
}

export interface NetworkTotal {
  asn: string;
  organisation: string;
  bytesIn: number;
  bytesOut: number;
  apps: string[];
}

export interface HostSummary {
  host: string;
  service: string | null;
  requests: number;
  addresses: string[];
}

export interface WebsiteSummary {
  site: string;
  service: string | null;
  openTabs: number;
  requests: number;
  cached: number;
  measuredBytes: number;
  sharedBytes: number;
  firstParty: HostSummary[];
  thirdParty: HostSummary[];
  secondsSinceActivity: number;
}

export interface BrowserSnapshot {
  connected: boolean;
  websites: WebsiteSummary[];
}

export interface ServiceDetail {
  service: ServiceTotal;
  apps: [string, number][];
  networks: NetworkTotal[];
  websites: WebsiteSummary[];
}

export interface Period {
  start: number;
  bytesIn: number;
  bytesOut: number;
  topApps: [string, number][];
  topServices: [string, number][];
}

export interface HistorySnapshot {
  retentionHours: number;
  bucketSeconds: number;
  periods: Period[];
}

export interface DestinationSummary {
  address: string;
  host: string;
  organisation: string;
  bytesIn: number;
  bytesOut: number;
  connections: number;
}

export interface ConnectionSummary {
  id: string;
  protocol: string;
  source: string;
  destination: string;
  outgoing: boolean;
  bytes: number;
  packets: number;
  pid: number | null;
  hostname: string | null;
  hostnameSource: "tls" | "quic" | "dns" | "browser" | null;
  hostnameAliases: string[];
  handshakeNote: string | null;
  serviceName: string | null;
  serviceConfidence: "high" | "medium" | "unknown";
  serviceEvidence: string;
  cdn: string | null;
  ownProcess: boolean;
  attribution: "confirmed" | "inferred" | "unknown";
  attributionSource: string;
  remoteAddress: string;
  remoteHost: string;
  remoteOrganisation: string;
  remoteAsn: string;
  portProtocol: string;
  secondsSinceActivity: number;
}



export interface AppDetail {
  app: AppSummary;
  services: ServiceTotal[];
  networks: NetworkTotal[];
  destinations: DestinationSummary[];
  connections: ConnectionSummary[];
}

export const fetchNow = () => invoke<NowSnapshot>("now");
export const fetchAppDetail = (id: string) => invoke<AppDetail | null>("app_detail", { id });
export const fetchServices = () => invoke<ServiceTotal[]>("services");
export const fetchServiceDetail = (name: string) => invoke<ServiceDetail | null>("service_detail", { name });
export const fetchNetworks = () => invoke<NetworkTotal[]>("networks");
export const fetchBrowser = () => invoke<BrowserSnapshot>("browser");
export const fetchHistory = () => invoke<HistorySnapshot>("history");
export const setHistoryRetention = (hours: number) => invoke<void>("set_history_retention", { hours });
export const fetchSummary = (since: number) => invoke<Summary>("summary", { since });
export const setPaused = (paused: boolean) => invoke<void>("set_paused", { paused });
export const deleteHistory = () => invoke<void>("delete_history");
/** Unix seconds at the start of today, local time. */
export const startOfToday = () => {
  const d = new Date();
  d.setHours(0, 0, 0, 0);
  return Math.floor(d.getTime() / 1000);
};
export const fetchIcon = (key: string) => invoke<string | null>("app_icon", { key });

const UNITS = ["B", "KB", "MB", "GB", "TB"];
export function formatBytes(n: number): string {
  let i = 0;
  while (n >= 1000 && i < UNITS.length - 1) {
    n /= 1000;
    i++;
  }
  return `${n < 10 && i > 0 ? n.toFixed(1) : Math.round(n)} ${UNITS[i]}`;
}
export const formatRate = (n: number) => `${formatBytes(n)}/s`;

export function formatAgo(secs: number): string {
  if (secs < 5) return "just now";
  if (secs < 60) return `${secs} s ago`;
  if (secs < 3600) return `${Math.floor(secs / 60)} min ago`;
  return `${Math.floor(secs / 3600)} h ago`;
}

/** "MediaTek Wi-Fi 6E MT7922 … Wireless LAN Card" → "Wi-Fi"; the full name stays in advanced views. */
export function friendlyInterface(name: string): string {
  if (/wi-?fi|wireless|wlan|802\.11/i.test(name)) return "Wi-Fi";
  if (/ethernet|gbe|gigabit/i.test(name)) return "Ethernet";
  return name;
}

/** A remote endpoint as people read it: hostname if resolved, else the operator, else the address. */
export function placeName(host: string, organisation: string, address: string): string {
  if (host && host !== address) return host;
  return organisation || address;
}

export const SHARED = "*shared";
export const serviceLabel = (name: string) =>
  name === SHARED ? "Shared infrastructure" : name || "Not identified";
export const networkLabel = (n: { asn: string; organisation: string }) =>
  n.asn ? `${n.organisation || "Unnamed network"} (AS${n.asn})` : "Unknown network";

/** A period when capture wasn't recording: the network or VPN changed, or the interface went away. */
export interface CaptureGap {
  from: number;
  to: number | null;
  reason: string;
  resumedOn: string | null;
}
