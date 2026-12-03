// Packet Laboratory. OWNER: Packet engineering workstream.
import type { TrafficFilter } from "../nav";

export default function Lab({ filter, startCapture }: { filter?: TrafficFilter; startCapture?: boolean }) {
  return (
    <header className="page-header">
      <h1 tabIndex={-1}>Packet Laboratory</h1>
      <p className="subtle">{filter ? JSON.stringify(filter) : "All packets"}{startCapture ? " · capture requested" : ""} · not implemented yet</p>
    </header>
  );
}
