import { invoke } from "@tauri-apps/api/core";
import { useState } from "react";
import { usePoll } from "./Sections";

interface LocalIntel {
  address: string;
  asn: string;
  organisation: string;
  geoliteNetwork: string | null;
  hostnames: [string, "tls" | "quic" | "dns" | "browser"][];
  transports: string[];
  interface: string | null;
  localAddresses: string[];
  apps: string[];
}
interface Routing {
  source: string;
  fetchedUnix: number;
  announcements: { prefix: string; origins: [number, string][] }[];
  rpki: { prefix: string; origin: number; status: string; roas: number }[];
  paths: { collector: string; peerAsn: string; asPath: string[]; lastUpdated: string }[];
  pathsError: string | null;
}
interface Measurement {
  measuredUnix: number;
  handshakePort: number | null;
  handshakeMs: (number | null)[];
  hops: { hop: number; address: string | null; rtts: (number | null)[] }[];
  traceError: string | null;
}

const SOURCE = { tls: "TLS handshake", quic: "QUIC handshake", dns: "DNS answer", browser: "Firefox companion" } as const;
const RPKI: Record<string, string> = {
  valid: "Valid — a ROA authorises this origin",
  invalid: "Invalid — ROAs exist but none authorises this origin",
  invalid_asn: "Invalid — origin AS not authorised",
  invalid_length: "Invalid — announced prefix more specific than authorised",
  unknown: "Not found — no ROA covers this prefix",
};
const when = (unix: number) => new Date(unix * 1000).toLocaleString();
const ms = (v: number | null) => (v === null ? "no reply" : `${v < 10 ? v.toFixed(1) : Math.round(v)} ms`);

function Field({ label, value }: { label: string; value: string }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </>
  );
}

/** Runs `run` when the user asks; shows its state. Nothing is sent before the button is pressed. */
function useOnDemand<T>(run: () => Promise<T>) {
  const [state, setState] = useState<{ busy: boolean; value?: T; error?: string }>({ busy: false });
  const start = () => {
    setState({ busy: true });
    run().then(
      (value) => setState({ busy: false, value }),
      (e) => setState({ busy: false, error: String(e) }),
    );
  };
  return { ...state, start };
}

export default function Intel({ address, port, appName }: { address: string; port: number | null; appName: (id: string) => string }) {
  const local = usePoll(() => invoke<LocalIntel>("local_intel", { address }), [address], 3000);
  const routing = useOnDemand(() => invoke<Routing>("routing", { address }));
  const measure = useOnDemand(() => invoke<Measurement>("measure", { address, port }));

  return (
    <>
      <header className="page-header">
        <h1 tabIndex={-1}>Network intelligence</h1>
        <p className="subtle">{address}</p>
      </header>
      <div className="columns">
        <section className="stack">
          <h2 className="list-title">On this computer</h2>
          <dl className="fields">
            <Field label="Address" value={address} />
            <Field
              label="Autonomous system"
              value={local?.asn ? `AS${local.asn} — ${local.organisation || "unnamed"}` : "Not in the bundled database"}
            />
            <Field label="Network block" value={local?.geoliteNetwork ? `${local.geoliteNetwork} (DB-IP Lite database, not a live routing view)` : "Unknown"} />
            <Field
              label="Server names"
              value={local?.hostnames.length ? local.hostnames.map(([n, s]) => `${n} (${SOURCE[s]})`).join(", ") : "None observed"}
            />
            <Field label="Transport" value={local?.transports.join(", ") || "No recent connection"} />
            <Field label="Apps" value={local?.apps.map(appName).join(", ") || "None recently"} />
            <Field label="Interface" value={local?.interface ?? "Unknown"} />
            <Field label="Local address used" value={local?.localAddresses.join(", ") || "Unknown"} />
          </dl>
        </section>

        <section className="stack">
          <h2 className="list-title">Routing (control plane)</h2>
          <p className="subtle">
            What BGP route collectors report about this address: the announced prefix, its origin, RPKI status and AS paths
            seen by RIPE RIS peers. These are observations from elsewhere on the internet, not the path your traffic took.
            Looking them up sends this address to the RIPE NCC (RIPEstat).
          </p>
          {!routing.value && (
            <button type="button" className="action" disabled={routing.busy} onClick={routing.start}>
              {routing.busy ? "Looking up…" : "Look up routing on RIPEstat"}
            </button>
          )}
          {routing.error && <p className="notice">{routing.error}</p>}
          {routing.value && (
            <dl className="fields">
              {routing.value.announcements.map((a) => (
                <Field
                  key={a.prefix}
                  label="Announced prefix"
                  value={`${a.prefix || "not announced"} — origin ${a.origins.map(([n, h]) => `AS${n} ${h}`).join(", ") || "none"}`}
                />
              ))}
              {routing.value.rpki.map((r) => (
                <Field key={r.origin} label={`RPKI (AS${r.origin})`} value={RPKI[r.status] ?? r.status} />
              ))}
              {routing.value.paths.map((p) => (
                <Field
                  key={p.collector}
                  label={p.collector}
                  value={`${p.asPath.map((a) => `AS${a}`).join(" → ")} (seen ${p.lastUpdated})`}
                />
              ))}
              {routing.value.pathsError && <Field label="AS paths" value={`Not available: ${routing.value.pathsError}`} />}
              <Field label="Source" value={`${routing.value.source}, ${when(routing.value.fetchedUnix)}`} />
            </dl>
          )}

          <h2 className="list-title">Measured from this computer (forwarding path)</h2>
          <p className="subtle">
            Times a TCP handshake{port ? ` to port ${port}` : ""} and runs traceroute, which sends probes to {address} and
            the routers on the way.
          </p>
          {!measure.value && (
            <button type="button" className="action" disabled={measure.busy} onClick={measure.start}>
              {measure.busy ? "Measuring… (up to a minute)" : "Measure latency and path"}
            </button>
          )}
          {measure.error && <p className="notice">{measure.error}</p>}
          {measure.value && (
            <dl className="fields">
              {measure.value.handshakePort !== null && (
                <Field label={`TCP handshake (${measure.value.handshakePort})`} value={measure.value.handshakeMs.map(ms).join(", ")} />
              )}
              {measure.value.hops.map((h) => (
                <Field key={h.hop} label={`Hop ${h.hop}`} value={`${h.address ?? "no reply"} — ${h.rtts.map(ms).join(", ")}`} />
              ))}
              {measure.value.traceError && <Field label="Traceroute" value={measure.value.traceError} />}
              <Field label="Measured" value={when(measure.value.measuredUnix)} />
            </dl>
          )}
        </section>
      </div>
    </>
  );
}
