import type { ConnectionSummary } from "./api";
import { formatBytes, friendlyInterface } from "./api";

interface Props {
  appName: string;
  iface: string | null;
  connections: ConnectionSummary[];
  onOpenService: (name: string) => void;
  onIntel: (address: string, port: number | null) => void;
}

interface NetworkNode {
  key: string;
  label: string;
  bytes: number;
  cdns: Set<string>;
  top: ConnectionSummary;
}
interface ServiceNode {
  key: string;
  bytes: number;
  observed: boolean;
}

const W = 1000;
const ROW = 46;
const COL = [20, 210, 400, 600, 810];
const BOX = 170;

function Node({
  x,
  y,
  title,
  subtitle,
  dashed,
  onClick,
  label,
}: {
  x: number;
  y: number;
  title: string;
  subtitle: string;
  dashed?: boolean;
  onClick?: () => void;
  label?: string;
}) {
  const interactive = onClick
    ? {
        role: "button",
        tabIndex: 0,
        "aria-label": label,
        onClick,
        onKeyDown: (e: React.KeyboardEvent) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), onClick()),
        className: "node clickable",
      }
    : { className: "node" };
  const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
  return (
    <g {...interactive} transform={`translate(${x},${y})`}>
      <rect width={BOX} height={38} rx={8} strokeDasharray={dashed ? "4 3" : undefined} />
      <text x={10} y={16} className="node-title">
        {clip(title, 24)}
      </text>
      <text x={10} y={30} className="node-sub">
        {clip(subtitle, 30)}
      </text>
    </g>
  );
}

/** How this app's recent traffic reaches what it uses: app → this computer's interface → your
 * internet provider → destination networks → services. Only what the connections show is drawn;
 * the networks between your provider and each destination aren't observed and aren't drawn. */
export default function Explorer({ appName, iface, connections, onOpenService, onIntel }: Props) {
  if (connections.length === 0) return <p className="subtle">No recent connections to show.</p>;
  const networks = new Map<string, NetworkNode>();
  const services = new Map<string, ServiceNode>();
  const links = new Map<string, number>(); // "network→service" -> bytes
  for (const c of connections) {
    const nk = c.remoteAsn || c.remoteOrganisation || "unknown";
    const n = networks.get(nk) ?? {
      key: nk,
      label: c.remoteOrganisation || (c.remoteAsn ? `AS${c.remoteAsn}` : "Unknown network"),
      bytes: 0,
      cdns: new Set<string>(),
      top: c,
    };
    n.bytes += c.bytes;
    if (c.bytes > n.top.bytes) n.top = c;
    if (c.cdn) n.cdns.add(c.cdn);
    networks.set(nk, n);
    const sk = c.serviceName ?? "";
    const s = services.get(sk) ?? { key: sk, bytes: 0, observed: false };
    s.bytes += c.bytes;
    s.observed ||= c.serviceConfidence === "high";
    services.set(sk, s);
    links.set(`${nk}→${sk}`, (links.get(`${nk}→${sk}`) ?? 0) + c.bytes);
  }
  const nets = [...networks.values()].sort((a, b) => b.bytes - a.bytes).slice(0, 7);
  const svcs = [...services.values()].sort((a, b) => b.bytes - a.bytes).slice(0, 8);
  const total = Math.max(1, connections.reduce((t, c) => t + c.bytes, 0));
  const rows = Math.max(nets.length, svcs.length, 1);
  const H = rows * ROW + 20;
  const mid = H / 2 - 19;
  const yOf = (i: number, n: number) => 10 + i * ROW + ((rows - n) * ROW) / 2;
  const width = (b: number) => Math.max(1.2, (b / total) * 14);
  const curve = (x1: number, y1: number, x2: number, y2: number) =>
    `M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`;
  const port = (c: ConnectionSummary) => {
    const remote = c.outgoing ? c.destination : c.source;
    return c.protocol === "TCP" ? Number(remote.slice(remote.lastIndexOf(":") + 1)) || null : null;
  };

  return (
    <figure className="explorer">
      <svg viewBox={`0 0 ${W} ${H}`} role="group" aria-label={`How ${appName} reaches what it uses`}>
        <path className="link solid" d={curve(COL[0] + BOX, mid + 19, COL[1], mid + 19)} strokeWidth={14} />
        <path className="link solid" d={curve(COL[1] + BOX, mid + 19, COL[2], mid + 19)} strokeWidth={14} />
        {nets.map((n, i) => (
          <path
            key={n.key}
            className="link unobserved"
            d={curve(COL[2] + BOX, mid + 19, COL[3], yOf(i, nets.length) + 19)}
            strokeWidth={width(n.bytes)}
          />
        ))}
        {nets.flatMap((n, i) =>
          svcs.map((s, j) => {
            const b = links.get(`${n.key}→${s.key}`);
            return b ? (
              <path
                key={`${n.key}→${s.key}`}
                className={!s.key ? "link unobserved" : s.observed ? "link solid" : "link inferred"}
                d={curve(COL[3] + BOX, yOf(i, nets.length) + 19, COL[4], yOf(j, svcs.length) + 19)}
                strokeWidth={width(b)}
              />
            ) : null;
          }),
        )}
        <Node x={COL[0]} y={mid} title={appName} subtitle={`${formatBytes(total)} recently`} />
        <Node x={COL[1]} y={mid} title="This computer" subtitle={iface ? friendlyInterface(iface) : "Network interface"} />
        <Node x={COL[2]} y={mid} title="Your internet provider" subtitle="Not identifiable locally" dashed />
        {nets.map((n, i) => (
          <Node
            key={n.key}
            x={COL[3]}
            y={yOf(i, nets.length)}
            title={n.label}
            subtitle={`${formatBytes(n.bytes)}${n.cdns.size ? ` · CDN ${[...n.cdns].join(", ")}` : ""}`}
            label={`${n.label}, ${formatBytes(n.bytes)}. Open network details.`}
            onClick={() => onIntel(n.top.remoteAddress, port(n.top))}
          />
        ))}
        {svcs.map((s, j) => (
          <Node
            key={s.key}
            x={COL[4]}
            y={yOf(j, svcs.length)}
            title={s.key === "*shared" ? "Shared infrastructure" : s.key || "Not identified"}
            subtitle={`${formatBytes(s.bytes)} · ${s.key ? (s.observed ? "seen in connection" : "inferred") : "no evidence"}`}
            dashed={!s.observed}
            label={`${s.key || "Not identified"}, ${formatBytes(s.bytes)}. Open service.`}
            onClick={s.key ? () => onOpenService(s.key) : undefined}
          />
        ))}
      </svg>
      <figcaption className="subtle">
        Recent connections only. Blue lines are services seen in the connections; orange dotted lines are inferred from
        DNS or your browser. The grey dashed stretch between your provider and each destination network isn’t observed,
        so no networks are drawn there; public routing data (prefix, AS paths, RPKI) and a measured traceroute are in
        each network’s details. Select a network or service for more.
      </figcaption>
    </figure>
  );
}
