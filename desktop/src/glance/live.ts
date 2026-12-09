// Live-update helpers shared by Glance, Metro and River (OWNER: UX). Polling and animation stop
// while the page is hidden, and every poll waits for the previous answer (no pile-up).
import { useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";

// The main window's shell reports minimise/restore ("window-minimized"), because WebView2 keeps
// saying "visible" while minimised. One listener for the whole page.
let minimized = false;
const minimizedListeners = new Set<() => void>();
let minimizedHooked = false;
function hookMinimized() {
  if (minimizedHooked) return;
  minimizedHooked = true;
  listen<boolean>("window-minimized", (e) => {
    minimized = e.payload;
    minimizedListeners.forEach((l) => l());
  }).catch(() => {});
}
/** Shown: the document is visible and the window isn't minimised. Safe to call outside React. */
export const isShown = () => document.visibilityState !== "hidden" && !minimized;

/** Whether the window is shown (not hidden, not minimised, tab not hidden). */
export function useVisible(): boolean {
  const [visible, setVisible] = useState(isShown);
  useEffect(() => {
    hookMinimized();
    const on = () => setVisible(isShown());
    document.addEventListener("visibilitychange", on);
    minimizedListeners.add(on);
    return () => {
      document.removeEventListener("visibilitychange", on);
      minimizedListeners.delete(on);
    };
  }, []);
  return visible;
}

/** `prefers-reduced-motion: reduce`, following changes. */
export function useReducedMotion(): boolean {
  const [reduced, setReduced] = useState(() => matchMedia("(prefers-reduced-motion: reduce)").matches);
  useEffect(() => {
    const m = matchMedia("(prefers-reduced-motion: reduce)");
    const on = () => setReduced(m.matches);
    m.addEventListener("change", on);
    return () => m.removeEventListener("change", on);
  }, []);
  return reduced;
}

export interface Live<T> {
  value: T | undefined;
  error: string | null;
  /** Fetch again now (e.g. after an action) */
  refresh: () => void;
}

/**
 * Calls `fetch` every `ms` while visible and `enabled`; the next call starts only after the
 * previous one settles. Errors are kept (not retried faster) and shown by the caller.
 */
export function useLivePoll<T>(fetch: () => Promise<T>, deps: unknown[], ms = 1000, enabled = true): Live<T> {
  const visible = useVisible();
  const [value, setValue] = useState<T>();
  const [error, setError] = useState<string | null>(null);
  const kick = useRef<() => void>(() => {});
  useEffect(() => {
    if (!visible || !enabled) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let busy = false;
    const run = async () => {
      if (busy) return;
      busy = true;
      clearTimeout(timer);
      try {
        const v = await fetch();
        if (alive) {
          setValue(v);
          setError(null);
        }
      } catch (e) {
        if (alive) setError(String(e));
      } finally {
        busy = false;
        if (alive) timer = setTimeout(run, ms);
      }
    };
    kick.current = run;
    run();
    return () => {
      alive = false;
      clearTimeout(timer);
      kick.current = () => {};
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visible, enabled, ms, ...deps]);
  return { value, error, refresh: () => kick.current() };
}

/** Local midnight in unix seconds. */
export function startOfTodayUnix(): number {
  const d = new Date();
  d.setHours(0, 0, 0, 0);
  return Math.floor(d.getTime() / 1000);
}

/** Path for a tiny rate sparkline: download (index 0) or upload (1), scaled to `max`. */
export function sparkPath(points: [number, number][], idx: 0 | 1, w: number, h: number, max: number, span = points.length): string {
  if (points.length === 0) return "";
  const off = span - points.length;
  const x = (k: number) => (((off + k) / Math.max(1, span - 1)) * w).toFixed(1);
  const y = (v: number) => (h - (v / Math.max(1, max)) * (h - 2) - 1).toFixed(1);
  return points.map((p, k) => `${k ? "L" : "M"}${x(k)},${y(p[idx])}`).join(" ");
}
