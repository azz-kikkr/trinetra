// Sigils in the UI: a bounded cache of rendered images, a worker queue with a main-thread fallback,
// and the <Sigil> element. Shape is identity (recomputed only when an app's bins change, at most
// once per history bucket); brightness is "now" (a CSS variable, no re-render of the flame).
import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { binsKey, binsOf, reading, renderSigil, type Bins, type FingerprintInput, type RenderOptions } from "./flame";
import { useVisible } from "../glance/live";

export type Fingerprint = FingerprintInput;
export const fetchFingerprints = (hours = 4) => invoke<Fingerprint[]>("app_fingerprints", { hours });

/** Latest bins per app, so hysteresis survives re-renders. */
const lastBins = new Map<string, Bins>();
export function sigilBins(app: string, f: Fingerprint | undefined): Bins {
  const empty: Fingerprint = { app, down: [0], up: [0], services: 0, networks: 0, observedBytes: 0, total: 0 };
  if (!f) return binsOf(empty); // no history (yet): a seedling, and no influence on hysteresis
  const prev = lastBins.get(app);
  const b = binsOf(f, prev && !prev.seedling ? prev : undefined);
  if (lastBins.size > 400) lastBins.clear();
  lastBins.set(app, b);
  return b;
}
export const sigilReading = (b: Bins) => reading(b).words.join(" · ");

// ---- render queue -------------------------------------------------------------------------
const CACHE_MAX = 160;
// Finished sigils are kept as PNG data URLs and shown as <img>: a static image is far cheaper to
// composite than a live canvas layer (measured: 17 canvases cost ~6 CPU s/min while rows update).
const cache = new Map<string, string>(); // insertion order = LRU order
const waiting = new Map<string, ((url: string | null) => void)[]>();
let encoder: HTMLCanvasElement | null = null;
function encode(img: ImageData): string | null {
  encoder ??= document.createElement("canvas");
  encoder.width = img.width;
  encoder.height = img.height;
  const ctx = encoder.getContext("2d");
  if (!ctx) return null;
  ctx.putImageData(img, 0, 0);
  return encoder.toDataURL("image/png");
}
let worker: Worker | null | undefined;
let nextId = 1;
const inflight = new Map<number, { key: string; started: number }>();
const queue: { key: string; name: string; bins: Bins; size: number; iters: number; opt: RenderOptions }[] = [];
const WORKER_TIMEOUT_MS = 8000;

function getWorker(): Worker | null {
  if (worker !== undefined) return worker;
  try {
    worker = new Worker(new URL("./sigil.worker.ts", import.meta.url), { type: "module" });
    worker.onmessage = (e: MessageEvent<{ id: number; size: number; rgba?: Uint8ClampedArray; error?: string }>) => {
      const job = inflight.get(e.data.id);
      if (!job) return;
      inflight.delete(e.data.id);
      const img = e.data.rgba ? new ImageData(new Uint8ClampedArray(e.data.rgba), e.data.size, e.data.size) : null;
      finish(job.key, img);
      pump();
    };
    worker.onerror = () => {
      // the worker is unusable here: render the rest on the main thread
      worker?.terminate();
      worker = null;
      for (const [, job] of inflight) requeue(job.key);
      inflight.clear();
      pump();
    };
  } catch {
    worker = null;
  }
  return worker;
}
const pendingJobs = new Map<string, (typeof queue)[number]>();
function requeue(key: string) {
  const j = pendingJobs.get(key);
  if (j) queue.unshift(j);
}
function finish(key: string, img: ImageData | null) {
  pendingJobs.delete(key);
  const url = img ? encode(img) : null;
  if (url) {
    cache.set(key, url);
    while (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value!);
  }
  for (const cb of waiting.get(key) ?? []) cb(url);
  waiting.delete(key);
}
let pumping = false;
function pump() {
  // stale worker jobs fail over instead of waiting forever
  const now = performance.now();
  for (const [id, job] of inflight)
    if (now - job.started > WORKER_TIMEOUT_MS) {
      inflight.delete(id);
      finish(job.key, null);
    }
  const w = getWorker();
  if (w) {
    while (inflight.size < 2 && queue.length) {
      const j = queue.shift()!;
      const id = nextId++;
      inflight.set(id, { key: j.key, started: performance.now() });
      w.postMessage({ id, name: j.name, bins: j.bins, size: j.size, iters: j.iters, opt: j.opt });
    }
    if (inflight.size) setTimeout(pump, WORKER_TIMEOUT_MS + 100);
    return;
  }
  // fallback: one small sigil per macrotask on the main thread
  if (pumping) return;
  pumping = true;
  const tick = () => {
    const j = queue.shift();
    if (!j) {
      pumping = false;
      return;
    }
    let img: ImageData | null = null;
    try {
      img = new ImageData(renderSigil(j.name, j.bins, j.size, Math.min(j.iters, 60000), j.opt), j.size, j.size);
    } catch {
      img = null;
    }
    finish(j.key, img);
    setTimeout(tick, 8);
  };
  setTimeout(tick, 0);
}

function request(name: string, bins: Bins, size: number, iters: number, opt: RenderOptions, cb: (url: string | null) => void) {
  const key = `${binsKey(name, bins)}@${size}`;
  const hit = cache.get(key);
  if (hit) {
    cache.delete(key);
    cache.set(key, hit);
    cb(hit);
    return () => {};
  }
  const list = waiting.get(key) ?? [];
  list.push(cb);
  waiting.set(key, list);
  if (!pendingJobs.has(key)) {
    const job = { key, name, bins, size, iters, opt };
    pendingJobs.set(key, job);
    queue.push(job);
    pump();
  }
  return () => {
    const l = waiting.get(key);
    if (l) waiting.set(key, l.filter((x) => x !== cb));
  };
}

/**
 * An app's sigil. `level` 0..1 is how active it is now (glow); 0 = ember. Decorative for
 * assistive technology: callers put the reading in text.
 */
const EMPTY = "data:image/gif;base64,R0lGODlhAQABAAAAACH5BAEKAAEALAAAAAABAAEAAAICTAEAOw==";

export function Sigil({ name, bins, size, level = 1, detail = false }: { name: string; bins: Bins; size: number; level?: number; detail?: boolean }) {
  const [url, setUrl] = useState<string | null>(null);
  const visible = useVisible();
  const dpr = Math.min(2, window.devicePixelRatio || 1);
  // small sigils: render at 2× and keep only the dense structure (low gamma), so they stay crisp
  const px = detail ? Math.min(480, Math.round(size * dpr)) : Math.min(128, Math.round(size * 2));
  const iters = detail ? 700_000 : Math.min(160_000, px * px * 14);
  const opt: RenderOptions = detail ? { gamma: 2.0 } : { gamma: 1.6, exposure: 6, fit: 0.8 };
  const key = binsKey(name, bins);
  useEffect(() => {
    if (!visible) return;
    return request(name, bins, px, iters, opt, (u) => u && setUrl(u));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, px, visible]);
  return (
    <img
      src={url ?? EMPTY}
      alt=""
      draggable={false}
      className={`sigil${url ? " ready" : ""}${level <= 0 ? " idle" : ""}`}
      aria-hidden="true"
      style={{ width: size, height: size, ["--glow" as string]: String(Math.round(Math.max(0, Math.min(1, level)) * 20) / 20) }}
    />
  );
}
