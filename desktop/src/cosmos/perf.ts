// Shared performance and motion policy for the immersive views (Bindu, Earth, sigils).
// "Lighter drawing" is a user setting, and is also switched on automatically when a view
// measures that it cannot meet its frame budget on this machine.
import { useEffect, useState } from "react";
import { useReducedMotion, useVisible } from "../glance/live";

const KEY = "trinetra.lighterDrawing";
const listeners = new Set<(v: boolean) => void>();

export function lighterDrawing(): boolean {
  return localStorage.getItem(KEY) === "1";
}
export function setLighterDrawing(on: boolean) {
  localStorage.setItem(KEY, on ? "1" : "0");
  listeners.forEach((l) => l(on));
}
export function useLighterDrawing(): [boolean, (on: boolean) => void] {
  const [v, setV] = useState(lighterDrawing);
  useEffect(() => {
    listeners.add(setV);
    return () => void listeners.delete(setV);
  }, []);
  return [v, setLighterDrawing];
}

/** Whether ambient animation may run: visible, motion allowed. */
export function useMotion(): { visible: boolean; motion: boolean } {
  const visible = useVisible();
  const reduced = useReducedMotion();
  return { visible, motion: visible && !reduced };
}

/** Tracks a view's draw times; after `strikes` over-budget draws it turns on lighter drawing. */
export function budgetWatch(budgetMs: number, strikes = 3) {
  let over = 0;
  return (ms: number) => {
    if (ms > budgetMs) {
      over++;
      if (over >= strikes && !lighterDrawing()) setLighterDrawing(true);
    } else over = Math.max(0, over - 1);
  };
}

/** Device pixel ratio for canvases, capped (2× is plenty for glowing light). */
export const canvasDpr = () => Math.min(2, window.devicePixelRatio || 1);
