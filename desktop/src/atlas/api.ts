// Internet Atlas bindings (OWNER: Internet intelligence workstream). Mirrors cmd_atlas.rs.
// Offline: atlasOverview, atlasLocal, bootstrapInfo, cityStatus, resolvers.
// External (call only from an explicit button): everything else. The backend refuses private
// and special-purpose targets regardless.
import { invoke } from "@tauri-apps/api/core";
import type { Target } from "../ui/target";

export interface Totals {
  bytesIn: number;
  bytesOut: number;
  connections: number;
  addresses: number;
}
export interface CountryTotal extends Totals {
  code: string;
  name: string;
  apps: string[];
}
export interface NetworkLive extends Totals {
  asn: string;
  organisation: string;
  apps: string[];
  countries: string[];
}
export interface ObservedPrefix extends Totals {
  prefix: string;
  asn: string;
  organisation: string;
  country: string;
}
export interface NetworkTotal {
  asn: string;
  organisation: string;
  bytesIn: number;
  bytesOut: number;
  apps: string[];
}
export interface DatabaseInfo {
  name: string;
  built: string;
}
export interface AtlasOverview {
  scope: string;
  countries: CountryTotal[];
  unlocated: Totals;
  networks: NetworkLive[];
  prefixes: ObservedPrefix[];
  prefixesTruncated: boolean;
  historyNetworks: NetworkTotal[];
  historyHours: number;
  databases: DatabaseInfo[];
  attribution: string;
}
export interface Geo {
  countryCode: string;
  countryName: string;
  region: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  source: string;
  attribution: string;
}
export interface ObservedAddress extends Totals {
  address: string;
  apps: string[];
  services: string[];
  hostnames: string[];
  ports: string[];
  asn: string;
  organisation: string;
  country: string;
}
export interface Observed extends Totals {
  scope: string;
  byAddress: ObservedAddress[];
  addressesTruncated: boolean;
  apps: [string, number][];
  services: [string, number][];
}
export interface AtlasLocal {
  kind: Target["kind"];
  label: string;
  externalRefusal: string | null;
  geo: Geo | null;
  network: { asn: string; organisation: string; block: string | null; source: string } | null;
  observed: Observed;
  history: NetworkTotal | null;
  historyHours: number;
  cityDatabase: boolean;
  databases: DatabaseInfo[];
}
export interface Routing {
  source: string;
  fetchedUnix: number;
  announcements: { prefix: string; origins: [number, string][] }[];
  rpki: { prefix: string; origin: number; status: string; roas: number }[];
  paths: { collector: string; peerAsn: string; asPath: string[]; lastUpdated: string }[];
  pathsError: string | null;
  announced: boolean | null;
  block: string | null;
}
export interface AsRouting {
  source: string;
  fetchedUnix: number;
  asn: number;
  holder: string;
  announced: boolean | null;
  prefixes: string[];
  truncated: boolean;
}
export interface RoutingHistory {
  source: string;
  fetchedUnix: number;
  resource: string;
  origins: { origin: string; prefixes: [string, { start: string; end: string }[]][] }[];
  truncated: boolean;
}
export interface Neighbours {
  source: string;
  fetchedUnix: number;
  asn: number;
  neighbours: { asn: number; side: string; power: number }[];
  truncated: boolean;
}
export interface Contact {
  roles: string[];
  handle: string;
  name: string;
  organisation: string;
  kind: string;
  emails: string[];
  phones: string[];
  address: string;
  country: string;
}
export interface Rdap {
  server: string;
  queryUrl: string;
  fetchedUnix: number;
  objectClass: string;
  handle: string;
  name: string;
  kind: string;
  range: string[];
  registrationCountry: string;
  parentHandle: string;
  status: string[];
  events: { action: string; date: string }[];
  contacts: Contact[];
  abuse: Contact[];
  nameservers: string[];
  port43: string;
  remarks: string[];
}
export interface Whois {
  fetchedUnix: number;
  hops: { server: string; query: string; text: string; truncated: boolean }[];
  abuseEmails: string[];
  note: string | null;
}
export interface Dns {
  query: string;
  fetchedUnix: number;
  resolvers: string[];
  answers: { recordType: string; records: { name: string; recordType: string; value: string; ttl: number }[]; error: string | null }[];
}
export interface Measurement {
  measuredUnix: number;
  handshakePort: number | null;
  handshakeMs: (number | null)[];
  hops: { hop: number; address: string | null; rtts: (number | null)[] }[];
  traceError: string | null;
}
export interface BootstrapInfo {
  source: string;
  files: { name: string; publication: string; origin: "bundled" | "refreshed" }[];
}
export interface CityDbStatus {
  present: boolean;
  sizeBytes: number;
  built: string;
  downloading: boolean;
  progressBytes: number;
  totalBytes: number;
  error: string | null;
  sourceUrl: string;
  approxDownloadMb: number;
  licence: string;
}

const raw = (t: Target) => ({ target: { kind: t.kind, value: t.value } });

export const atlasOverview = () => invoke<AtlasOverview>("atlas_overview");
export const atlasLocal = (t: Target) => invoke<AtlasLocal>("atlas_local", raw(t));
export const atlasRouting = (t: Target) => invoke<Routing>("atlas_routing", raw(t));
export const atlasAsRouting = (asn: number) => invoke<AsRouting>("atlas_as_routing", { asn });
export const atlasRoutingHistory = (t: Target) => invoke<RoutingHistory>("atlas_routing_history", raw(t));
export const atlasNeighbours = (asn: number) => invoke<Neighbours>("atlas_neighbours", { asn });
export const atlasRdap = (t: Target) => invoke<Rdap>("atlas_rdap", raw(t));
export const atlasWhois = (t: Target) => invoke<Whois>("atlas_whois", raw(t));
export const atlasDns = (t: Target) => invoke<Dns>("atlas_dns", raw(t));
export const atlasResolvers = () => invoke<string[]>("atlas_resolvers");
export const atlasTrace = (address: string, port: number | null) => invoke<Measurement>("atlas_trace", { address, port });
export const bootstrapInfo = () => invoke<BootstrapInfo>("atlas_bootstrap_info");
export const bootstrapRefresh = () => invoke<BootstrapInfo>("atlas_bootstrap_refresh");
export const cityStatus = () => invoke<CityDbStatus>("atlas_city_status");
export const cityDownload = () => invoke<CityDbStatus>("atlas_city_download");
export const cityRemove = () => invoke<CityDbStatus>("atlas_city_remove");
