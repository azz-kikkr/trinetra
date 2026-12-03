// Hover-to-copy (interface OWNER: lead; styling and polish: UX). Use for every copyable value:
// IPs, MACs, ASNs, prefixes, domains, ports, statistics, timestamps, paths, packet fields.
// The clipboard changes only on an explicit click or keyboard activation, never on hover.
import { useState, type ReactNode } from "react";
import { ContextTarget } from "./ContextMenu";
import type { Target } from "./target";

interface Props {
  /** The exact value copied (may differ from what is shown, e.g. full-precision numbers) */
  value: string;
  /** What is shown; defaults to `value` */
  children?: ReactNode;
  /** Makes the value investigable: right-click offers the actions for this target */
  target?: Target;
  /** Accessible description of what is copied, e.g. "IP address" */
  label?: string;
}

export function CopyValue({ value, children, target, label }: Props) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1200);
    } catch {
      /* clipboard unavailable: leave the value selectable */
    }
  };
  const body = (
    <span className="copy-value">
      <span className="copy-text">{children ?? value}</span>
      <button
        type="button"
        className="copy-button"
        aria-label={`Copy ${label ?? "value"} ${value}`}
        onClick={(e) => {
          e.stopPropagation();
          copy();
        }}
      >
        {copied ? "✓" : "⧉"}
      </button>
      <span className="copy-status" role="status" aria-live="polite">
        {copied ? "Copied" : ""}
      </span>
    </span>
  );
  return target ? <ContextTarget target={target}>{body}</ContextTarget> : body;
}
