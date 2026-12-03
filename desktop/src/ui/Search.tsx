// Universal search (Ctrl+K). Interface OWNER: lead; implementation and polish: UX workstream.
// Recognises IPv4, IPv6, ASN, CIDR and domains; searches local observations first; external
// investigation only when the user chooses it.
import { useEffect, useState } from "react";
import { useNav } from "../nav";
import { parseTarget } from "./target";

export function SearchHost() {
  const nav = useNav();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen(true);
      } else if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  if (!open) return null;
  const t = parseTarget(q);
  return (
    <div className="search-overlay" role="dialog" aria-label="Search">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (t) {
            setOpen(false);
            nav.investigate(t);
          }
        }}
      >
        <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} placeholder="IP address, AS number, prefix or domain" aria-label="Search" />
      </form>
    </div>
  );
}
