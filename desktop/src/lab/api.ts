// Packet Laboratory bindings (OWNER: Packet engineering). Mirrors src/backend/packets.
import { invoke } from "@tauri-apps/api/core";

export type Mode = "everyday" | "headers" | "full";

export interface Limits {
  segmentBytes: number;
  segmentSeconds: number;
  ringBytes: number;
  protectedBytes: number;
  durationSeconds: number;
  minFreeBytes: number;
}

export interface RecorderStatus {
  recording: boolean;
  startedUnix: number | null;
  elapsedSeconds: number;
  currentSegment: string | null;
  segments: number;
  ringBytes: number;
  protectedBytes: number;
  packetsWritten: number;
  bytesWritten: number;
  freeBytes: number | null;
  stopReason: string | null;
  limits: Limits | null;
}

export interface LabStatus {
  mode: Mode;
  interface: string | null;
  captureFilter: string | null;
  retainedPackets: number;
  retainedBytes: number;
  maxPackets: number;
  maxBytes: number;
  evicted: number;
  oldestUs: number | null;
  newestUs: number | null;
  tapped: number;
  queueDropped: number;
  filteredOut: number;
  decoded: number;
  malformed: number;
  snapTruncated: number;
  snapLen: number | null;
  captureDroppedAdapter: number | null;
  captureDroppedBuffer: number | null;
  recorder: RecorderStatus | null;
  capturesDir: string | null;
  boundary: string;
}

export interface PacketQuery {
  filter: string;
  fromUs?: number;
  toUs?: number;
  offset: number;
  limit: number;
}

export interface PacketRow {
  id: number;
  tsUs: number;
  src: string | null;
  dst: string | null;
  srcPort: number | null;
  dstPort: number | null;
  protocol: string;
  length: number;
  app: string | null;
  appId: string | null;
  info: string;
  notes: string[];
  issues: number;
}

export interface PacketPage {
  total: number;
  offset: number;
  rows: PacketRow[];
  retainedFromUs: number | null;
  retainedToUs: number | null;
  evicted: number;
}

export interface TreeNode {
  name: string;
  value: string;
  children?: TreeNode[];
  range?: [number, number];
}

export type Note =
  | { kind: "retransmission" | "outOfOrder" | "previousSegmentNotCaptured" | "zeroWindow" | "windowUpdate" | "keepAlive" | "reset" }
  | { kind: "duplicateAck"; count: number }
  | { kind: "handshakeSynAck"; rttUs: number }
  | { kind: "handshakeAck"; deltaUs: number };

export interface PacketDetail {
  row: PacketRow;
  capturedLen: number;
  linkType: number;
  headerBytes: number[];
  tree: TreeNode[];
  notes: Note[];
  noteTexts: string[];
  relativeSeq: number | null;
  relativeAck: number | null;
  flow: string | null;
}

export interface TcpFlow {
  client: "lo" | "hi" | null;
  synUs: number | null;
  synAckUs: number | null;
  ackUs: number | null;
  handshakeRttUs: number | null;
  ackDelayUs: number | null;
  state: string;
  finLo: boolean;
  finHi: boolean;
  resets: number;
  retransmissions: number;
  outOfOrder: number;
  notCaptured: number;
  duplicateAcks: number;
  zeroWindows: number;
  windowUpdates: number;
  keepAlives: number;
  mssLo: number | null;
  mssHi: number | null;
  wscaleLo: number | null;
  wscaleHi: number | null;
  minWindowLo: number | null;
  minWindowHi: number | null;
  maxWindowLo: number | null;
  maxWindowHi: number | null;
  payloadLoToHi: number;
  payloadHiToLo: number;
}

export interface UdpFlow {
  minLen: number | null;
  maxLen: number | null;
  totalPayload: number;
  activity: [number, number][];
}

export interface FlowSummary {
  id: string;
  protocol: "TCP" | "UDP";
  loIp: string;
  loPort: number;
  hiIp: string;
  hiPort: number;
  firstUs: number;
  lastUs: number;
  packetsLoToHi: number;
  packetsHiToLo: number;
  bytesLoToHi: number;
  bytesHiToLo: number;
  tcp?: TcpFlow;
  udp?: UdpFlow;
  app: string | null;
}

export interface FlowPacket {
  id: number;
  tsUs: number;
  fromLo: boolean;
  flags: string | null;
  relativeSeq: number | null;
  relativeAck: number | null;
  segmentLen: number | null;
  window: number | null;
  length: number;
  notes: string[];
}

export interface FlowDetail {
  summary: FlowSummary;
  packets: FlowPacket[];
}

export interface Segment {
  name: string;
  bytes: number;
  started: number;
  protected: boolean;
  active: boolean;
}

export interface Tools {
  tshark: string | null;
  tsharkVersion: string | null;
  dumpcap: string | null;
  wireshark: string | null;
}

export const lab = {
  status: () => invoke<LabStatus>("lab_status"),
  setMode: (mode: Mode, consent = false, limits?: Limits) => invoke<LabStatus>("lab_set_mode", { mode, consent, limits: limits ?? null }),
  setCaptureFilter: (filter: string | null) => invoke<void>("lab_set_capture_filter", { filter }),
  checkFilter: (filter: string) => invoke<void>("lab_check_filter", { filter }),
  packets: (query: PacketQuery) => invoke<PacketPage>("lab_packets", { query }),
  packet: (id: number) => invoke<PacketDetail | null>("lab_packet", { id }),
  flows: () => invoke<FlowSummary[]>("lab_flows"),
  flow: (id: string) => invoke<FlowDetail | null>("lab_flow", { id }),
  clear: () => invoke<void>("lab_clear"),
  segments: () => invoke<Segment[]>("lab_segments"),
  saveRecent: () => invoke<number>("lab_save_recent"),
  deleteHistory: () => invoke<number>("lab_delete_history"),
  exportSegments: (names: string[]) => invoke<string | null>("lab_export", { names }),
  tools: () => invoke<Tools>("lab_tools"),
  tsharkDissect: (name: string, filter: string | null, count: number) => invoke<unknown>("lab_tshark_dissect", { name, filter, count }),
  tsharkConversations: (name: string, kind: string) => invoke<string>("lab_tshark_conversations", { name, kind }),
  openWireshark: (name: string) => invoke<void>("lab_open_wireshark", { name }),
};

export const ISSUE = { truncated: 1, malformed: 2, fragment: 4, ipIncomplete: 8, clipped: 16, unknownLink: 32 } as const;

export const DEFAULT_LIMITS: Limits = {
  segmentBytes: 64 * 2 ** 20,
  segmentSeconds: 300,
  ringBytes: 512 * 2 ** 20,
  protectedBytes: 2 * 2 ** 30,
  durationSeconds: 3600,
  minFreeBytes: 2 * 2 ** 30,
};

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

/** Local wall-clock time with microseconds. */
export function formatTs(us: number): string {
  const d = new Date(Math.floor(us / 1000));
  const pad = (x: number, n = 2) => String(x).padStart(n, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(((us % 1_000_000) + 1_000_000) % 1_000_000, 6)}`;
}

export const formatMs = (us: number) => `${(us / 1000).toFixed(3)} ms`;
