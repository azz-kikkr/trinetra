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

/**
 * Calls `step` about every `frameMs`, aligned to display frames, until it returns false or the
 * returned cancel is called. Sleeps between frames instead of waking on every display refresh
 * (a 30 fps or 10 fps animation on a 75–144 Hz display would otherwise wake 2–14× too often).
 */
export function paced(frameMs: number, step: (now: number) => boolean | void): () => void {
  let raf = 0, timer = 0, stopped = false;
  const run = (now: number) => {
    if (stopped || step(now) === false) return;
    // wake a little early; requestAnimationFrame then lands on the next display frame
    timer = window.setTimeout(() => (raf = requestAnimationFrame(run)), Math.max(0, frameMs - 8));
  };
  raf = requestAnimationFrame(run);
  return () => {
    stopped = true;
    cancelAnimationFrame(raf);
    clearTimeout(timer);
  };
}
