// Internet Atlas. OWNER: Internet intelligence workstream.
import type { AtlasTab } from "../nav";
import { targetLabel, type Target } from "../ui/target";

export default function Atlas({ target, tab }: { target?: Target; tab?: AtlasTab }) {
  return (
    <header className="page-header">
      <h1 tabIndex={-1}>Internet Atlas</h1>
      <p className="subtle">{target ? `${targetLabel(target)} (${tab ?? "overview"})` : "Search an address, network, prefix or domain"} · not implemented yet</p>
    </header>
  );
}
