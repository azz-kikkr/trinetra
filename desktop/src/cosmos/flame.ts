// Sigils: fractal flames (the Electric Sheep technique) whose parameters come from an app's own
// traffic. Pure code with no DOM, so it runs in a worker. Shape stability matters more than
// sensitivity: the inputs are quantised into a few bins and the shape is a pure function of the
// bins and the app's name, so one noisy bucket never changes a sigil.

export interface FingerprintInput {
  app: string;
  down: number[];
  up: number[];
  services: number;
  networks: number;
  observedBytes: number;
  total: number;
}

/** The quantised description of an app's behaviour. Equal bins mean an identical sigil. */
export interface Bins {
  rhythm: number; // 0..4 autocorrelation strength
  burst: number; // 0..4 coefficient of variation
  up: number; // 0..4 upload share
  active: number; // 0..4 share of buckets with traffic
  services: number; // log2 bucket 0..5
  networks: number; // log2 bucket 0..5
  observed: number; // 0 inferred, 1 observed
  profile: number[]; // 4 quantiles of the non-zero buckets, each 0..3
  seedling: boolean; // too little history: name-only shape
}

export interface Reading {
  symmetry: number;
  words: string[];
}

const clamp = (x: number, a: number, b: number) => Math.max(a, Math.min(b, x));
const mix = (a: number, b: number, t: number) => a + (b - a) * t;
const smooth = (a: number, b: number, x: number) => {
  const t = clamp((x - a) / (b - a), 0, 1);
  return t * t * (3 - 2 * t);
};
export function mulberry(seed: number): () => number {
  let a = seed | 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
export function hashStr(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

/** Raw features in 0..1-ish ranges, before binning. */
export function features(f: FingerprintInput) {
  const tot = f.down.map((v, i) => v + (f.up[i] ?? 0));
  const n = Math.max(1, tot.length);
  const sum = tot.reduce((a, b) => a + b, 0);
  const mean = sum / n || 1;
  const sd = Math.sqrt(tot.reduce((a, b) => a + (b - mean) ** 2, 0) / n);
  // Rhythm = periodicity: autocorrelation of the bucket-to-bucket changes at lags of 10–60 min.
  // (On the raw series, lag 1 mostly measures persistence: any app busy for an hour looked
  // "rhythmic", and nearly every sigil became the same mandala.)
  const diff = tot.slice(1).map((v, i) => v - tot[i]);
  const dm = diff.reduce((a, b) => a + b, 0) / Math.max(1, diff.length);
  let rhythm = 0;
  for (let lag = 2; lag <= 12; lag++) {
    let num = 0, d1 = 0, d2 = 0;
    for (let i = 0; i + lag < diff.length; i++) {
      num += (diff[i] - dm) * (diff[i + lag] - dm);
      d1 += (diff[i] - dm) ** 2;
      d2 += (diff[i + lag] - dm) ** 2;
    }
    rhythm = Math.max(rhythm, num / (Math.sqrt(d1 * d2) || 1));
  }
  const upBytes = f.up.reduce((a, b) => a + b, 0);
  const active = tot.filter((v) => v > 0).length;
  const nz = tot.filter((v) => v > 0).sort((a, b) => a - b);
  const mx = nz[nz.length - 1] || 1;
  const profile = [0.2, 0.45, 0.7, 0.95].map((q) => (nz.length ? nz[Math.floor(q * (nz.length - 1))] / mx : 0));
  return {
    rhythm: clamp(rhythm, 0, 1),
    burst: sd / mean,
    up: sum ? upBytes / sum : 0,
    active: active / n,
    activeBuckets: active,
    services: f.services,
    networks: f.networks,
    observed: f.total ? f.observedBytes / f.total : 0,
    profile,
  };
}

type Feat = ReturnType<typeof features>;
const bin5 = (x: number) => clamp(Math.floor(x * 5), 0, 4);
const binLog = (x: number) => clamp(Math.floor(Math.log2(x + 1)), 0, 5);

/** Bins with one-step hysteresis against the previous bins of the same app. */
export function binsOf(f: FingerprintInput, prev?: Bins): Bins {
  const F = features(f);
  const keep = (raw: number, scale: number, old: number | undefined, fresh: number) => {
    if (old === undefined || old === fresh) return fresh;
    // stay in the old bin unless the value is a quarter-bin past its edge
    const lo = old / scale, hi = (old + 1) / scale, margin = 0.25 / scale;
    return raw >= lo - margin && raw < hi + margin ? old : fresh;
  };
  // a single bucket says nothing about rhythm: show a name-only seedling until there are two
  const seedling = F.activeBuckets < 2;
  const burstN = clamp(F.burst / 6, 0, 0.999);
  return {
    rhythm: keep(F.rhythm, 5, prev?.rhythm, bin5(F.rhythm)),
    burst: keep(burstN, 5, prev?.burst, bin5(burstN)),
    up: keep(F.up, 5, prev?.up, bin5(F.up)),
    active: keep(F.active, 5, prev?.active, bin5(F.active)),
    services: binLog(F.services),
    networks: binLog(F.networks),
    observed: F.observed >= 0.5 ? 1 : 0,
    profile: F.profile.map((p) => clamp(Math.floor(p * 4), 0, 3)),
    seedling,
  };
}

export const binsKey = (name: string, b: Bins) =>
  b.seedling
    ? `${name}|seed`
    : `${name}|${b.rhythm}${b.burst}${b.up}${b.active}${b.services}${b.networks}${b.observed}|${b.profile.join("")}`;

export function reading(b: Bins, f?: Feat): Reading {
  const symmetry = symmetryOf(b);
  if (b.seedling) return { symmetry, words: ["learning"] };
  return {
    symmetry,
    words: [
      b.rhythm >= 2 ? `rhythmic · ${symmetry}-fold` : symmetry === 2 ? "steady · mirrored" : "irregular",
      b.up >= 3 ? "mostly upload" : b.up >= 1 ? "two-way" : "mostly download",
      b.observed ? "observed" : "inferred",
      ...(f ? [] : []),
    ],
  };
}

function symmetryOf(b: Bins): number {
  if (b.seedling) return 1;
  if (b.rhythm >= 2) return clamp(3 + b.rhythm * 1.5, 3, 9) | 0;
  return b.active >= 4 ? 2 : 1;
}

// palette: night indigo → blue → glacier cyan (download) → Neelkanth violet → magenta (two-way)
// → alpenglow ember (upload) → deep red
const PAL = [
  [30, 26, 90], [60, 70, 200], [80, 140, 255], [110, 220, 255], [170, 150, 255],
  [240, 130, 240], [255, 185, 140], [255, 150, 80], [255, 105, 70],
];
const LUT = (() => {
  const out = new Float32Array(256 * 3);
  for (let k = 0; k < 256; k++) {
    const t = (k / 255) * (PAL.length - 1), i = Math.min(PAL.length - 2, Math.floor(t)), f = t - i;
    for (let c = 0; c < 3; c++) out[k * 3 + c] = PAL[i][c] + (PAL[i + 1][c] - PAL[i][c]) * f;
  }
  return out;
})();

/**
 * Renders a sigil into straight-alpha RGBA (`size`×`size`), transparent where there is no light.
 * Cost is roughly linear in `iters` (about 0.45 µs per iteration on a 2024 laptop).
 */
export interface RenderOptions {
  /** Tone-mapping gamma: higher lifts faint smoke, lower keeps only dense structure (small sizes) */
  gamma?: number;
  exposure?: number;
  /** Share of the figure's radius that fills the tile */
  fit?: number;
}
export function renderSigil(name: string, b: Bins, size: number, iters: number, opt: RenderOptions = {}): Uint8ClampedArray<ArrayBuffer> {
  const R = mulberry(hashStr(binsKey(name, b)));
  const N = (x: number) => x / 4; // bin → 0..1
  const services = b.seedling ? 1 : (1 << b.services) - 1;
  const nT = clamp(2 + Math.floor(Math.log2(services + 1)), 2, 6);
  const sym = symmetryOf(b);
  const prof = b.seedling ? [1, 1, 2, 2] : b.profile;
  const T: { a: number; b: number; c: number; d: number; e: number; f: number; col: number; w: number }[] = [];
  for (let t = 0; t < nT; t++) {
    const v1 = prof[t % 4] / 3, v2 = prof[(t + 1) % 4] / 3, v3 = prof[(t + 2) % 4] / 3;
    const sc = mix(0.45, 0.8, Math.sqrt(v1)), th = (v2 * 2 - 1) * Math.PI + t * 2.4 + R() * 1.6, sh = (v3 - 0.5) * 0.6 + (R() - 0.5) * 0.3;
    T.push({
      a: sc * Math.cos(th), b: -sc * Math.sin(th) + sh, c: sc * Math.sin(th), d: sc * Math.cos(th),
      e: (v2 - 0.5) * 1.6 + (R() - 0.5) * 0.5, f: (v3 - 0.5) * 1.6 + (R() - 0.5) * 0.5, col: 0, w: 0.4 + v1,
    });
  }
  const up = b.seedling ? 0.3 : N(b.up), active = b.seedling ? 0.1 : N(b.active), rhythm = N(b.rhythm);
  const burst = N(b.burst) * 6, observed = b.seedling ? 0 : b.observed;
  const vw = {
    lin: 0.45, sin: clamp(burst / 7, 0.05, 0.7), sph: clamp(rhythm * 0.7, 0, 0.5), swirl: clamp(up * 1.1, 0, 0.7),
    horse: services > 5 ? 0.35 : 0, heart: clamp(active * 0.25, 0, 0.25),
    julia: clamp((1 - observed) * 0.5 + (active < 0.25 ? 0.55 : 0), 0, 0.9),
  };
  if (active < 0.25) {
    vw.sin += 0.35;
    vw.lin = 0.6;
  }
  const networks = b.seedling ? 1 : (1 << b.networks) - 1;
  const centre = mix(0.34, 0.86, up), spread = clamp(0.18 + 0.05 * networks, 0.18, 0.62);
  T.forEach((t, i) => (t.col = clamp(centre + (i / Math.max(1, T.length - 1) - 0.5) * spread, 0, 1)));
  const wsum = T.reduce((a, t) => a + t.w, 0);
  const rot = Array.from({ length: sym }, (_, k) => [Math.cos((k * 2 * Math.PI) / sym), Math.sin((k * 2 * Math.PI) / sym)]);

  let x = R() - 0.5, y = R() - 0.5, c = 0.5;
  const step = () => {
    let r = R() * wsum, t = T[0];
    for (const tt of T) {
      r -= tt.w;
      if (r <= 0) {
        t = tt;
        break;
      }
    }
    const ax = t.a * x + t.b * y + t.e, ay = t.c * x + t.d * y + t.f, r2 = ax * ax + ay * ay + 1e-9, rr = Math.sqrt(r2);
    let nx = vw.lin * ax + vw.sin * Math.sin(ax) + (vw.sph * ax) / r2, ny = vw.lin * ay + vw.sin * Math.sin(ay) + (vw.sph * ay) / r2;
    const s2 = Math.sin(r2), c2 = Math.cos(r2);
    nx += vw.swirl * (ax * s2 - ay * c2);
    ny += vw.swirl * (ax * c2 + ay * s2);
    if (vw.horse) {
      nx += (vw.horse * (ax - ay) * (ax + ay)) / rr;
      ny += (vw.horse * 2 * ax * ay) / rr;
    }
    if (vw.heart) {
      const th = Math.atan2(ay, ax);
      nx += vw.heart * rr * Math.sin(th * rr);
      ny += vw.heart * -rr * Math.cos(th * rr);
    }
    if (vw.julia > 0) {
      const th = Math.atan2(ay, ax) / 2 + (R() < 0.5 ? Math.PI : 0), sr = Math.sqrt(rr);
      nx += vw.julia * sr * Math.cos(th);
      ny += vw.julia * sr * Math.sin(th);
    }
    x = nx;
    y = ny;
    c = (c + t.col) / 2;
    if (!Number.isFinite(x) || Math.abs(x) > 1e4 || !Number.isFinite(y)) {
      x = R() - 0.5;
      y = R() - 0.5;
      return false;
    }
    return true;
  };
  // robust extent from a short warm-up, so every sigil fills its tile
  const radii: number[] = [];
  for (let i = 0; i < 6000; i++) if (step() && i > 20) radii.push(Math.hypot(x, y));
  radii.sort((a, b2) => a - b2);
  const ext = radii[Math.floor(radii.length * (opt.fit ?? 0.92))] || 1, scale = (size * 0.36) / ext;

  const n = size * size, Ar = new Float32Array(n), Ag = new Float32Array(n), Ab = new Float32Array(n), An = new Float32Array(n);
  const half = size / 2, edge = size * 0.5;
  for (let i = 0; i < iters; i++) {
    if (!step()) continue;
    const k = Math.floor(R() * sym), cs = rot[k][0], sn = rot[k][1];
    const px = (x * cs - y * sn) * scale, py = (x * sn + y * cs) * scale;
    const fade = 1 - smooth(0.72, 1, Math.hypot(px, py) / edge);
    if (fade <= 0) continue;
    const xi = (half + px) | 0, yi = (half + py) | 0;
    if (xi < 0 || yi < 0 || xi >= size || yi >= size) continue;
    const p = yi * size + xi, li = ((c * 255) | 0) * 3;
    Ar[p] += LUT[li] * fade;
    Ag[p] += LUT[li + 1] * fade;
    Ab[p] += LUT[li + 2] * fade;
    An[p] += fade;
  }
  // fractal-flame tone mapping: colour = mean colour, brightness = log density
  const sample: number[] = [];
  for (let i = 0; i < n; i += 3) if (An[i] > 0) sample.push(An[i]);
  sample.sort((a, b2) => a - b2);
  const exposure = opt.exposure ?? 6, gamma = opt.gamma ?? 2.4;
  const nmax = sample[Math.floor(sample.length * 0.995)] || 1, lmax = Math.log1p(nmax * exposure);
  const out = new Uint8ClampedArray(n * 4);
  for (let i = 0; i < n; i++) {
    const d = An[i];
    if (d <= 0) continue;
    const a = Math.pow(clamp(Math.log1p(d * exposure) / lmax, 0, 1.3), 1 / gamma);
    // straight alpha: the light's colour, and how much of it there is
    // the densest light burns towards white, as in a flame
    const o = i * 4, hot = clamp((a - 0.72) * 2.2, 0, 0.75);
    out[o] = Ar[i] / d + (255 - Ar[i] / d) * hot;
    out[o + 1] = Ag[i] / d + (255 - Ag[i] / d) * hot;
    out[o + 2] = Ab[i] / d + (255 - Ab[i] / d) * hot;
    out[o + 3] = Math.min(255, a * 255);
  }
  return out;
}
