// Shared bits for the Atlas pages.
import { useState, type ReactNode } from "react";
import { fetchNow } from "../api";
import { displayName } from "../apps";
import { usePoll } from "../Sections";
import { CopyValue } from "../ui/CopyValue";
import { parseTarget, type Target } from "../ui/target";

export const when = (unix: number) => new Date(unix * 1000).toLocaleString();

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const u = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${u[i]}`;
}

/** A copyable value; investigable (right-click, click) when it parses as a target. */
export function Value({ value, label, children, investigable = true }: { value: string; label?: string; children?: ReactNode; investigable?: boolean }) {
  const target = investigable ? parseTarget(value) ?? undefined : undefined;
  return (
    <CopyValue value={value} target={target} label={label}>
      {children ?? value}
    </CopyValue>
  );
}

export const asnTarget = (asn: string | number): Target => ({ kind: "asn", value: String(asn) });

/** `AS13335`, copyable and investigable. */
export function Asn({ asn }: { asn: string | number }) {
  return <CopyValue value={`AS${asn}`} target={asnTarget(asn)} label="AS number" />;
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </>
  );
}

export interface OnDemand<T> {
  busy: boolean;
  value?: T;
  error?: string;
  start: () => void;
}

/** Runs `run` only when the user presses the button; shows progress and errors. */
export function useOnDemand<T>(run: () => Promise<T>): OnDemand<T> {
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

/**
 * One external lookup: what it is, which service receives what, and a button. Nothing is sent
 * before the button is pressed; `refusal` hides the button entirely.
 */
export function External<T>({
  title,
  kind,
  sends,
  button,
  refusal,
  state,
  children,
}: {
  title: string;
  /** What kind of evidence this is, shown as a badge */
  kind: string;
  sends: ReactNode;
  button: string;
  refusal?: string | null;
  state: OnDemand<T>;
  children: (value: T) => ReactNode;
}) {
  return (
    <section className="atlas-card">
      <header className="atlas-card-head">
        <h3>{title}</h3>
        <span className="atlas-badge">{kind}</span>
      </header>
      {refusal ? (
        <p className="notice">{refusal}. External lookups are only made for public resources; nothing is sent.</p>
      ) : (
        <>
          <p className="subtle atlas-sends">{sends}</p>
          {!state.value && (
            <button type="button" className="action" disabled={state.busy} onClick={state.start}>
              {state.busy ? "Looking up…" : button}
            </button>
          )}
          {state.error && <p className="notice">{state.error}</p>}
          {state.value !== undefined && children(state.value)}
        </>
      )}
    </section>
  );
}

/** Display names for app ids (as the rest of the app shows them), refreshed with the live snapshot. */
export function useAppName(): (id: string) => string {
  const now = usePoll(fetchNow, [], 5000);
  return (id: string) => {
    const a = now?.apps.find((x) => x.id === id);
    if (a) return displayName(a);
    if (id === "unattributed") return "Unidentified apps";
    return now?.appNames.find(([k]) => k === id)?.[1] ?? id;
  };
}
