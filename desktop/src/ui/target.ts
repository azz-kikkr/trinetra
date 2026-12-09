// Investigation targets (OWNER: lead). Used by search, context menus and Atlas.

export type TargetKind = "ip" | "asn" | "prefix" | "domain";

/** A normalised thing to investigate: "203.0.113.7", "13335" (ASN digits), "104.16.0.0/13", "example.com". */
export interface Target {
  kind: TargetKind;
  value: string;
}

const V4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function isIPv4(s: string): boolean {
  return V4.test(s);
}

export function isIPv6(s: string): boolean {
  if (!s.includes(":") || !/^[0-9a-fA-F:.]+$/.test(s)) return false;
  const parts = s.split("::");
  if (parts.length > 2) return false;
  const groups = (p: string) => (p === "" ? [] : p.split(":"));
  const all = parts.flatMap(groups);
  const v4tail = all.length > 0 && isIPv4(all[all.length - 1]);
  const count = all.length + (v4tail ? 1 : 0);
  if (!all.every((g, i) => (i === all.length - 1 && v4tail) || /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  return parts.length === 2 ? count < 8 : count === 8;
}

export const isIP = (s: string) => isIPv4(s) || isIPv6(s);

/** Recognise what the user typed. Returns null when it is none of IP, ASN, CIDR or domain. */
export function parseTarget(input: string): Target | null {
  const s = input.trim();
  if (!s) return null;
  const asn = /^(?:AS)?\s*(\d{1,10})$/i.exec(s);
  if (asn && (/^AS/i.test(s) || !isIP(s))) {
    const n = Number(asn[1]);
    if (n > 0 && n <= 4294967295) return { kind: "asn", value: String(n) };
  }
  const cidr = /^(.+)\/(\d{1,3})$/.exec(s);
  if (cidr) {
    const bits = Number(cidr[2]);
    if (isIPv4(cidr[1]) && bits <= 32) return { kind: "prefix", value: `${cidr[1]}/${bits}` };
    if (isIPv6(cidr[1]) && bits <= 128) return { kind: "prefix", value: `${cidr[1].toLowerCase()}/${bits}` };
    return null;
  }
  const bracketed = s.replace(/^\[(.*)\]$/, "$1");
  if (isIPv4(bracketed)) return { kind: "ip", value: bracketed };
  if (isIPv6(bracketed)) return { kind: "ip", value: bracketed.toLowerCase() };
  const host = s.toLowerCase().replace(/\.$/, "");
  if (/^(?=.{1,253}$)([a-z0-9_]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$/.test(host)) {
    return { kind: "domain", value: host };
  }
  return null;
}

/**
 * Addresses that must never be sent to public enrichment services: private, loopback,
 * link-local, CGNAT, multicast, documentation and other special-purpose ranges. The backend
 * enforces this too; the UI uses it to hide external actions.
 */
export function isPrivateOrSpecial(ip: string): boolean {
  if (isIPv4(ip)) {
    const [a, b, c] = ip.split(".").map(Number);
    return (
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || // CGNAT
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0 && (c === 0 || c === 2)) || // IETF, TEST-NET-1
      (a === 198 && (b === 18 || b === 19)) || // benchmarking
      (a === 198 && b === 51 && c === 100) || // TEST-NET-2
      (a === 203 && b === 0 && c === 113) // TEST-NET-3
    );
  }
  if (isIPv6(ip)) {
    const s = ip.toLowerCase();
    return (
      s === "::" || s === "::1" ||
      /^f[cd]/.test(s) || // unique local
      /^fe[89ab]/.test(s) || // link-local
      /^ff/.test(s) || // multicast
      /^2001:db8:/.test(s) || // documentation
      /^::ffff:/.test(s) // mapped: decide on the IPv4 part in the backend
    );
  }
  return true;
}

export const targetLabel = (t: Target) => (t.kind === "asn" ? `AS${t.value}` : t.value);
