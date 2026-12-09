// Living Earth: a WebGL planet lit by the real sun, glowing where traffic is estimated to be.
// Honesty rules: glow is drawn at country precision (soft edges, never points); no lines or
// routes, ever; whatever can't be placed is counted beside the globe by the caller.
//
// Cost: one quad, one fragment shader. The CPU uploads a 256-entry intensity table when the
// data changes. Auto-rotation runs at ≤30 fps while visible and focused, 5 fps unfocused,
// never when hidden; on a software renderer or with reduced motion the planet only moves when
// dragged. Without WebGL the caller shows the flat map instead (onUnsupported).
import { useEffect, useRef, useState } from "react";
import albedoUrl from "../assets/earth/albedo.jpg";
import metaUrl from "../assets/earth/meta.png";
import ISO from "../assets/earth/countries.json";
import { useVisible } from "../glance/live";
import { budgetWatch, canvasDpr, useLighterDrawing, useMotion } from "./perf";

export const EARTH_ISO: string[] = ISO as string[];

const VS = `attribute vec2 p; varying vec2 v; void main(){ v = p; gl_Position = vec4(p, 0.0, 1.0); }`;
const FS = `
precision highp float;
varying vec2 v;
uniform sampler2D uAlbedo, uMeta, uLight;
uniform vec2 uRes;      // canvas pixels
uniform float uR;       // globe radius in pixels
uniform vec2 uRot;      // lon0, lat0 (radians)
uniform vec3 uSun;      // sun direction, world space
uniform float uSel;     // selected country index (0 none)
uniform float uLighter;
const float PI = 3.14159265;
float light(vec2 uv) {
  float id = texture2D(uMeta, uv).r * 255.0;
  return id < 0.5 ? 0.0 : texture2D(uLight, vec2((id + 0.5) / 256.0, 0.5)).r;
}
void main() {
  vec2 px = (v * 0.5 + 0.5) * uRes;
  vec2 q = (px - uRes * 0.5) / uR;
  float r2 = dot(q, q);
  if (r2 > 1.0) {
    float d = sqrt(r2) - 1.0;
    float halo = exp(-d * 16.0) * 0.85;
    gl_FragColor = vec4(vec3(0.16, 0.47, 1.0) * halo, halo);
    return;
  }
  float Z = sqrt(1.0 - r2);
  float cl = cos(uRot.y), sl = sin(uRot.y);
  float y1 = q.y * cl + Z * sl, z1 = -q.y * sl + Z * cl;
  float lat = asin(clamp(y1, -1.0, 1.0));
  float lon = atan(q.x, z1) + uRot.x;
  vec3 w = vec3(cos(lat) * cos(lon), cos(lat) * sin(lon), sin(lat));
  vec2 uv = vec2(fract(lon / (2.0 * PI) + 0.5), 0.5 - lat / PI);
  vec3 alb = texture2D(uAlbedo, uv).rgb;
  vec4 meta = texture2D(uMeta, uv);
  float land = meta.g;
  float day = dot(w, uSun);
  float dayL = smoothstep(-0.12, 0.25, day), nightL = 1.0 - smoothstep(-0.25, 0.05, day);
  // ocean a touch deeper than the photograph; land keeps its colour
  alb = mix(alb * vec3(0.55, 0.7, 1.0), alb, land);
  float lam = 0.95 * dayL * clamp(day * 1.4 + 0.25, 0.0, 1.0);
  vec3 col = alb * lam + alb * 0.16 * (1.0 - dayL) * vec3(0.7, 0.85, 1.25);
  // sun glint on water
  if (land < 0.5 && day > 0.0) col += vec3(0.9, 0.85, 0.7) * pow(clamp(Z * 0.5 + day * 0.5, 0.0, 1.0), 60.0) * 0.8;
  // terminator warmth
  col += vec3(0.16, 0.07, 0.02) * exp(-pow(day / 0.06, 2.0)) * dayL;
  // traffic: country-precision glow, soft-edged by jittered taps (about 2 degrees)
  float L = light(uv) * 0.3;
  if (uLighter < 0.5) {
    for (int i = 0; i < 12; i++) {
      float a = float(i) * 0.523599;
      L += light(uv + vec2(cos(a), sin(a) * 2.0) * 0.004) * 0.03;
      L += light(uv + vec2(cos(a + 0.26), sin(a + 0.26) * 2.0) * 0.009) * 0.025;
      L += light(uv + vec2(cos(a + 0.13), sin(a + 0.13) * 2.0) * 0.016) * 0.02;
    }
  } else L *= 2.2;
  // a fine shimmer so a lit country reads as light, not paint (texture only: it carries no location)
  vec2 gp = floor(uv * vec2(2048.0, 1024.0));
  float grain = 0.94 + 0.12 * fract(sin(dot(gp, vec2(12.9898, 78.233))) * 43758.5453);
  col += vec3(1.0, 0.62, 0.26) * L * grain * mix(0.22, 0.95, nightL);
  // selected country: a gold veil
  float id = meta.r * 255.0;
  if (uSel > 0.5 && abs(id - uSel) < 0.5) col = mix(col, vec3(0.93, 0.76, 0.49), 0.22);
  // rim scattering
  float rim = pow(1.0 - Z, 2.6);
  col = mix(col, vec3(0.35, 0.67, 1.0), rim * 0.6);
  float edge = smoothstep(1.0, 0.995, sqrt(r2));
  gl_FragColor = vec4(col * edge + vec3(0.16, 0.47, 1.0) * 0.85 * (1.0 - edge), 1.0);
}`;

/** Sun direction for a time (ignores the equation of time: well within a pixel at this size). */
export function sunDirection(ms: number): [number, number, number] {
  const d = new Date(ms);
  const day = (ms - Date.UTC(d.getUTCFullYear(), 0, 0)) / 86_400_000;
  const decl = (-23.44 * Math.cos(((2 * Math.PI) / 365) * (day + 10)) * Math.PI) / 180;
  const utcH = d.getUTCHours() + d.getUTCMinutes() / 60;
  const lon = ((12 - utcH) * 15 * Math.PI) / 180;
  return [Math.cos(decl) * Math.cos(lon), Math.cos(decl) * Math.sin(lon), Math.sin(decl)];
}

/** Lon/lat (degrees) under a canvas point, or null off the globe. Same maths as the shader. */
export function pick(x: number, y: number, w: number, h: number, R: number, lon0: number, lat0: number): [number, number] | null {
  const qx = (x - w / 2) / R, qy = (h / 2 - y) / R, r2 = qx * qx + qy * qy;
  if (r2 > 1) return null;
  const Z = Math.sqrt(1 - r2), cl = Math.cos(lat0), sl = Math.sin(lat0);
  const y1 = qy * cl + Z * sl, z1 = -qy * sl + Z * cl;
  const lat = Math.asin(Math.max(-1, Math.min(1, y1)));
  const lon = Math.atan2(qx, z1) + lon0;
  return [((((lon * 180) / Math.PI + 180) % 360) + 360) % 360 - 180, (lat * 180) / Math.PI];
}

function loadImage(src: string): Promise<HTMLImageElement> {
  return new Promise((ok, fail) => {
    const im = new Image();
    im.onload = () => ok(im);
    im.onerror = () => fail(new Error(`image ${src}`));
    im.src = src;
  });
}

interface MetaMap {
  w: number;
  h: number;
  ids: Uint8Array;
  centroid: Map<number, [number, number]>;
}
let metaCache: Promise<MetaMap> | null = null;
/** CPU copy of the country map: picking, and where to turn to show a country. */
function metaMap(): Promise<MetaMap> {
  metaCache ??= loadImage(metaUrl).then((im) => {
    const c = document.createElement("canvas");
    c.width = im.width;
    c.height = im.height;
    const g = c.getContext("2d", { willReadFrequently: true })!;
    g.drawImage(im, 0, 0);
    const d = g.getImageData(0, 0, im.width, im.height).data;
    const ids = new Uint8Array(im.width * im.height);
    const acc = new Map<number, [number, number, number, number]>();
    for (let y = 0; y < im.height; y++)
      for (let x = 0; x < im.width; x++) {
        const id = d[(y * im.width + x) * 4];
        ids[y * im.width + x] = id;
        if (!id) continue;
        const lon = ((x + 0.5) / im.width) * 2 * Math.PI, lat = Math.PI / 2 - ((y + 0.5) / im.height) * Math.PI;
        const e = acc.get(id) ?? [0, 0, 0, 0];
        const wgt = Math.cos(lat);
        e[0] += Math.cos(lon) * wgt;
        e[1] += Math.sin(lon) * wgt;
        e[2] += lat * wgt;
        e[3] += wgt;
        acc.set(id, e);
      }
    const centroid = new Map<number, [number, number]>();
    acc.forEach(([cx, cy, la, wt], id) => centroid.set(id, [(Math.atan2(cy, cx) * 180) / Math.PI - 180, ((la / wt) * 180) / Math.PI]));
    return { w: im.width, h: im.height, ids, centroid };
  });
  return metaCache;
}
export async function countryAt(lon: number, lat: number): Promise<string | null> {
  const m = await metaMap();
  const x = Math.min(m.w - 1, Math.floor(((lon + 180) / 360) * m.w)), y = Math.min(m.h - 1, Math.floor(((90 - lat) / 180) * m.h));
  const id = m.ids[y * m.w + x];
  return id ? EARTH_ISO[id - 1] : null;
}

function webglRenderer(gl: WebGLRenderingContext): { software: boolean; name: string } {
  const ext = gl.getExtension("WEBGL_debug_renderer_info");
  const name = String(ext ? gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER));
  return { software: /swiftshader|llvmpipe|softpipe|software|basic render/i.test(name), name };
}

export interface EarthProps {
  /** Country code → relative intensity 0..1 */
  intensity: Map<string, number>;
  selected: string | null;
  onSelect: (code: string | null) => void;
  onHover?: (code: string | null) => void;
  onUnsupported: (why: string) => void;
  /** Country to turn towards (e.g. chosen from the list) */
  face?: { code: string; n: number } | null;
}

export default function Earth({ intensity, selected, onSelect, onHover, onUnsupported, face }: EarthProps) {
  const wrap = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const visible = useVisible();
  const { motion } = useMotion();
  const [lighter] = useLighterDrawing();
  const [focused, setFocused] = useState(() => document.hasFocus());
  const [software, setSoftware] = useState(false);
  const state = useRef({ lon: (-60 * Math.PI) / 180, lat: (22 * Math.PI) / 180, zoom: 1, vel: 0, dragging: false, idleSince: 0 });
  const gl = useRef<{ gl: WebGLRenderingContext; prog: WebGLProgram; lightTex: WebGLTexture; draw: () => void } | null>(null);
  const sel = useRef(0);

  useEffect(() => {
    const on = () => setFocused(document.hasFocus());
    window.addEventListener("focus", on);
    window.addEventListener("blur", on);
    return () => {
      window.removeEventListener("focus", on);
      window.removeEventListener("blur", on);
    };
  }, []);

  // set up WebGL once
  useEffect(() => {
    const c = canvas.current!;
    const ctx = (c.getContext("webgl", { antialias: false, premultipliedAlpha: false, alpha: true }) ||
      c.getContext("experimental-webgl")) as WebGLRenderingContext | null;
    if (!ctx) {
      onUnsupported("WebGL isn’t available here");
      return;
    }
    const g = ctx;
    if (g.isContextLost()) {
      onUnsupported("The graphics context was lost");
      return;
    }
    const r = webglRenderer(g);
    setSoftware(r.software);
    const sh = (type: number, src: string) => {
      const s = g.createShader(type)!;
      g.shaderSource(s, src);
      g.compileShader(s);
      if (!g.getShaderParameter(s, g.COMPILE_STATUS)) throw new Error(g.getShaderInfoLog(s) ?? "shader");
      return s;
    };
    let prog: WebGLProgram;
    try {
      prog = g.createProgram()!;
      g.attachShader(prog, sh(g.VERTEX_SHADER, VS));
      g.attachShader(prog, sh(g.FRAGMENT_SHADER, FS));
      g.linkProgram(prog);
      if (!g.getProgramParameter(prog, g.LINK_STATUS)) throw new Error(g.getProgramInfoLog(prog) ?? "link");
    } catch (e) {
      onUnsupported(`The planet couldn’t be drawn (${String(e).slice(0, 80)})`);
      return;
    }
    g.useProgram(prog);
    const buf = g.createBuffer();
    g.bindBuffer(g.ARRAY_BUFFER, buf);
    g.bufferData(g.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), g.STATIC_DRAW);
    const loc = g.getAttribLocation(prog, "p");
    g.enableVertexAttribArray(loc);
    g.vertexAttribPointer(loc, 2, g.FLOAT, false, 0, 0);
    const tex = (unit: number, nearest: boolean) => {
      const t = g.createTexture()!;
      g.activeTexture(g.TEXTURE0 + unit);
      g.bindTexture(g.TEXTURE_2D, t);
      g.texParameteri(g.TEXTURE_2D, g.TEXTURE_WRAP_S, g.REPEAT);
      g.texParameteri(g.TEXTURE_2D, g.TEXTURE_WRAP_T, g.CLAMP_TO_EDGE);
      const f = nearest ? g.NEAREST : g.LINEAR;
      g.texParameteri(g.TEXTURE_2D, g.TEXTURE_MIN_FILTER, f);
      g.texParameteri(g.TEXTURE_2D, g.TEXTURE_MAG_FILTER, f);
      g.texImage2D(g.TEXTURE_2D, 0, g.RGBA, 1, 1, 0, g.RGBA, g.UNSIGNED_BYTE, new Uint8Array([8, 12, 30, 255]));
      return t;
    };
    const albedoTex = tex(0, false), metaTex = tex(1, true), lightTex = tex(2, true);
    g.uniform1i(g.getUniformLocation(prog, "uAlbedo"), 0);
    g.uniform1i(g.getUniformLocation(prog, "uMeta"), 1);
    g.uniform1i(g.getUniformLocation(prog, "uLight"), 2);
    const u = (n: string) => g.getUniformLocation(prog, n);
    const uRes = u("uRes"), uR = u("uR"), uRot = u("uRot"), uSun = u("uSun"), uSel = u("uSel"), uLighter = u("uLighter");
    const draw = () => {
      const dpr = canvasDpr();
      const w = c.clientWidth, h = c.clientHeight;
      if (!w || !h) return;
      if (c.width !== Math.round(w * dpr) || c.height !== Math.round(h * dpr)) {
        c.width = Math.round(w * dpr);
        c.height = Math.round(h * dpr);
      }
      g.viewport(0, 0, c.width, c.height);
      const s = state.current;
      g.uniform2f(uRes, c.width, c.height);
      g.uniform1f(uR, (Math.min(c.width, c.height) / 2) * 0.82 * s.zoom);
      g.uniform2f(uRot, s.lon, s.lat);
      g.uniform3f(uSun, ...sunDirection(Date.now()));
      g.uniform1f(uSel, sel.current);
      g.uniform1f(uLighter, lighterRef.current ? 1 : 0);
      g.clearColor(0, 0, 0, 0);
      g.clear(g.COLOR_BUFFER_BIT);
      g.drawArrays(g.TRIANGLE_STRIP, 0, 4);
    };
    gl.current = { gl: g, prog, lightTex, draw };
    const upload = (unit: number, t: WebGLTexture, im: HTMLImageElement) => {
      g.activeTexture(g.TEXTURE0 + unit);
      g.bindTexture(g.TEXTURE_2D, t);
      g.texImage2D(g.TEXTURE_2D, 0, g.RGBA, g.RGBA, g.UNSIGNED_BYTE, im);
      draw();
    };
    loadImage(albedoUrl).then((im) => upload(0, albedoTex, im), () => onUnsupported("The planet image is missing"));
    loadImage(metaUrl).then((im) => upload(1, metaTex, im), () => onUnsupported("The country map is missing"));
    const lost = (e: Event) => {
      e.preventDefault();
      onUnsupported("The graphics context was lost");
    };
    c.addEventListener("webglcontextlost", lost);
    const ro = new ResizeObserver(() => draw());
    ro.observe(c);
    return () => {
      ro.disconnect();
      c.removeEventListener("webglcontextlost", lost);
      gl.current = null;
      // the context is released with the canvas; losing it here would break a remount of the same canvas
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const lighterRef = useRef(lighter);
  lighterRef.current = lighter;

  // traffic intensities → 256×1 table
  useEffect(() => {
    const G = gl.current;
    if (!G) return;
    const data = new Uint8Array(256 * 4);
    EARTH_ISO.forEach((iso, i) => {
      const v = intensity.get(iso) ?? 0;
      data[(i + 1) * 4] = Math.round(Math.max(0, Math.min(1, v)) * 255);
    });
    G.gl.activeTexture(G.gl.TEXTURE2);
    G.gl.bindTexture(G.gl.TEXTURE_2D, G.lightTex);
    G.gl.texImage2D(G.gl.TEXTURE_2D, 0, G.gl.RGBA, 256, 1, 0, G.gl.RGBA, G.gl.UNSIGNED_BYTE, data);
    sel.current = selected ? EARTH_ISO.indexOf(selected) + 1 : 0;
    G.draw();
  }, [intensity, selected, lighter]);

  // turn towards a country chosen elsewhere
  useEffect(() => {
    if (!face) return;
    metaMap().then((m) => {
      const id = EARTH_ISO.indexOf(face.code) + 1;
      const c = m.centroid.get(id);
      if (!c) return;
      const s = state.current;
      s.lon = (c[0] * Math.PI) / 180;
      s.lat = Math.max(-1, Math.min(1, (c[1] * Math.PI) / 180));
      s.vel = 0;
      s.idleSince = performance.now();
      gl.current?.draw();
    });
  }, [face]);

  // animation: ≤30 fps focused, 5 fps unfocused, none when hidden / reduced motion / software
  const spin = motion && !software && !lighter;
  useEffect(() => {
    if (!visible) return;
    let raf = 0, last = performance.now();
    const frameMs = focused ? 1000 / 30 : 200;
    // a GPU that can't keep a slow spin near its frame rate gets lighter drawing (and no spin)
    const watch = budgetWatch(frameMs * 3, 5);
    const loop = (now: number) => {
      raf = requestAnimationFrame(loop);
      const dt = now - last;
      if (dt < frameMs - 2) return;
      last = now;
      const s = state.current;
      if (s.dragging) return;
      if (Math.abs(s.vel) > 1e-5) {
        s.lon += s.vel * dt;
        s.vel *= Math.pow(0.9, dt / 16);
      } else if (spin && now - s.idleSince > 30_000) {
        s.lon += ((2 * Math.PI) / 240_000) * dt; // one turn every 4 minutes
        if (focused && dt < 2000) watch(dt);
      } else if (!spin) {
        // nothing moves: stop the loop until the next interaction
        cancelAnimationFrame(raf);
        return;
      } else return;
      gl.current?.draw();
    };
    raf = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(raf);
  }, [visible, focused, spin]);

  // pointer: drag to rotate, wheel to zoom, click to select
  useEffect(() => {
    const c = canvas.current!;
    let down: { x: number; y: number; lon: number; lat: number; t: number; moved: boolean } | null = null;
    let lastMove = { x: 0, t: 0 };
    const R = () => (Math.min(c.clientWidth, c.clientHeight) / 2) * 0.82 * state.current.zoom;
    const onDown = (e: PointerEvent) => {
      c.setPointerCapture(e.pointerId);
      const s = state.current;
      down = { x: e.clientX, y: e.clientY, lon: s.lon, lat: s.lat, t: performance.now(), moved: false };
      s.dragging = true;
      s.vel = 0;
      lastMove = { x: e.clientX, t: performance.now() };
    };
    const onMove = (e: PointerEvent) => {
      const s = state.current;
      if (down) {
        const dx = e.clientX - down.x, dy = e.clientY - down.y;
        if (Math.hypot(dx, dy) > 3) down.moved = true;
        s.lon = down.lon - dx / R();
        s.lat = Math.max(-1.1, Math.min(1.1, down.lat + dy / R()));
        const now = performance.now();
        if (now > lastMove.t) s.vel = (-(e.clientX - lastMove.x) / R()) / (now - lastMove.t);
        lastMove = { x: e.clientX, t: now };
        gl.current?.draw();
      } else if (onHover) {
        const b = c.getBoundingClientRect();
        const ll = pick(e.clientX - b.left, e.clientY - b.top, b.width, b.height, R(), s.lon, s.lat);
        if (!ll) onHover(null);
        else countryAt(ll[0], ll[1]).then(onHover);
      }
    };
    const onUp = (e: PointerEvent) => {
      const s = state.current;
      s.dragging = false;
      s.idleSince = performance.now();
      if (down && !down.moved) {
        s.vel = 0;
        const b = c.getBoundingClientRect();
        const ll = pick(e.clientX - b.left, e.clientY - b.top, b.width, b.height, R(), s.lon, s.lat);
        if (!ll) onSelect(null);
        else countryAt(ll[0], ll[1]).then((code) => onSelect(code));
      } else if (!motion) s.vel = 0;
      down = null;
      // restart the loop so inertia plays out
      gl.current?.draw();
      c.dispatchEvent(new Event("earth-kick"));
    };
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      const s = state.current;
      s.zoom = Math.max(1, Math.min(2.5, s.zoom * Math.exp(-e.deltaY * 0.0015)));
      s.idleSince = performance.now();
      gl.current?.draw();
    };
    c.addEventListener("pointerdown", onDown);
    c.addEventListener("pointermove", onMove);
    c.addEventListener("pointerup", onUp);
    c.addEventListener("pointercancel", onUp);
    c.addEventListener("pointerleave", () => onHover?.(null));
    c.addEventListener("wheel", onWheel, { passive: false });
    return () => {
      c.removeEventListener("pointerdown", onDown);
      c.removeEventListener("pointermove", onMove);
      c.removeEventListener("pointerup", onUp);
      c.removeEventListener("pointercancel", onUp);
      c.removeEventListener("wheel", onWheel);
    };
  }, [onSelect, onHover, motion]);

  // inertia after a drag needs frames even when auto-spin is off
  const [kick, setKick] = useState(0);
  useEffect(() => {
    const c = canvas.current!;
    const on = () => setKick((k) => k + 1);
    c.addEventListener("earth-kick", on);
    return () => c.removeEventListener("earth-kick", on);
  }, []);
  useEffect(() => {
    if (spin || !visible) return;
    let raf = 0, last = performance.now();
    const loop = (now: number) => {
      const s = state.current, dt = now - last;
      last = now;
      if (Math.abs(s.vel) < 1e-5 || !motion) return;
      s.lon += s.vel * dt;
      s.vel *= Math.pow(0.9, dt / 16);
      gl.current?.draw();
      raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(raf);
  }, [kick, spin, visible, motion]);

  const onKey = (e: React.KeyboardEvent) => {
    const s = state.current, step = (10 * Math.PI) / 180;
    if (e.key === "ArrowLeft") s.lon -= step;
    else if (e.key === "ArrowRight") s.lon += step;
    else if (e.key === "ArrowUp") s.lat = Math.min(1.1, s.lat + step);
    else if (e.key === "ArrowDown") s.lat = Math.max(-1.1, s.lat - step);
    else if (e.key === "+" || e.key === "=") s.zoom = Math.min(2.5, s.zoom * 1.2);
    else if (e.key === "-") s.zoom = Math.max(1, s.zoom / 1.2);
    else return;
    e.preventDefault();
    s.idleSince = performance.now();
    gl.current?.draw();
  };

  return (
    <div className="earth" ref={wrap}>
      <canvas
        ref={canvas}
        className="earth-canvas"
        tabIndex={0}
        role="img"
        aria-label="The Earth, lit where your traffic is estimated to be. Arrow keys turn it, plus and minus zoom. The country list beside it has the same information."
        onKeyDown={onKey}
      />
      <p className="earth-motion">
        {software
          ? "Still image: this computer draws graphics in software"
          : !motion
            ? "Turns only when you drag it"
            : lighter
              ? "Lighter drawing: turns only when you drag it"
              : "One turn every 4 minutes · only while visible"}
      </p>
    </div>
  );
}
