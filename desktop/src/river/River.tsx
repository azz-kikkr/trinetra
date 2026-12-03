// Packet River. OWNER: UX workstream.
import type { TrafficFilter } from "../nav";

export default function River({ filter }: { filter?: TrafficFilter }) {
  return (
    <header className="page-header">
      <h1 tabIndex={-1}>Packet River</h1>
      <p className="subtle">{filter ? JSON.stringify(filter) : "All traffic"} · not implemented yet</p>
    </header>
  );
}
