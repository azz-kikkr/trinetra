// Hover-to-copy (interface OWNER: lead; styling and polish: UX). Use for every copyable value:
// IPs, MACs, ASNs, prefixes, domains, ports, statistics, timestamps, paths, packet fields.
// The clipboard changes only on an explicit click or keyboard activation, never on hover.
// The copy icon's space is always reserved, so revealing it never shifts the layout.
import { useEffect, useRef, useState, type ReactNode } from "react";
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

/** Writes text to the clipboard; falls back to a hidden textarea where the API is unavailable. */
export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }
}

export function CopyValue({ value, children, target, label }: Props) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  const copy = async () => {
    const ok = await copyText(value);
    setState(ok ? "copied" : "failed");
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setState("idle"), 1400);
  };
  const what = label ?? "value";
  const body = (
    <span className="copy-value" data-state={state}>
      <span className="copy-text">{children ?? value}</span>
      <button
        type="button"
        className="copy-button"
        aria-label={`Copy ${what} ${value}`}
        title={state === "copied" ? "Copied" : `Copy ${what}`}
        onClick={(e) => {
          e.stopPropagation();
          e.preventDefault();
          void copy();
        }}
        onMouseDown={(e) => e.stopPropagation()}
      >
        {state === "copied" ? (
          <svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true">
            <path d="M3 8.5l3 3 7-7" />
          </svg>
        ) : (
          <svg viewBox="0 0 16 16" width="12" height="12" aria-hidden="true">
            <rect x="5.5" y="5.5" width="8" height="8" rx="1.5" />
            <path d="M10.5 3.5v-.5a1 1 0 0 0-1-1h-6a1 1 0 0 0-1 1v6a1 1 0 0 0 1 1h.5" />
          </svg>
        )}
      </button>
      {state !== "idle" && (
        <span className="copy-toast" aria-hidden="true">
          {state === "copied" ? "Copied" : "Can’t copy"}
        </span>
      )}
      <span className="copy-status" role="status" aria-live="polite">
        {state === "copied" ? `Copied ${what}` : state === "failed" ? "Copy failed; select the text instead" : ""}
      </span>
    </span>
  );
  return target ? <ContextTarget target={target}>{body}</ContextTarget> : body;
}
