// Network Metro: the home screen. OWNER: UX workstream.
import type { NowSnapshot } from "../api";

export default function Metro({ snapshot }: { snapshot: NowSnapshot; icons: Record<string, string> }) {
  return (
    <header className="page-header">
      <h1 tabIndex={-1}>Network Metro</h1>
      <p className="subtle">{snapshot.apps.length} apps · not implemented yet</p>
    </header>
  );
}
