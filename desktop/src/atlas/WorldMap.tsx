// Offline world map (Natural Earth 1:110m, public domain). No tiles, no network.
import { useMemo, useState } from "react";
import { COUNTRIES, WORLD_HEIGHT, WORLD_WIDTH } from "./world";

/** Natural Earth I projection, matching the generated paths in world.ts. */
function project(lon: number, lat: number): [number, number] {
  const f = (l: number, p: number) => {
    const p2 = p * p, p4 = p2 * p2;
    return [
      l * (0.8707 - 0.131979 * p2 - 0.013791 * p4 + 0.003971 * p4 * p4 * p2 - 0.001529 * p4 * p4 * p4),
      p * (1.007226 + 0.015085 * p2 - 0.044475 * p4 * p2 + 0.028874 * p4 * p4 - 0.005916 * p4 * p4 * p2),
    ];
  };
  const xmax = f(Math.PI, 0)[0];
  const ymax = f(0, Math.PI / 2)[1];
  const s = WORLD_WIDTH / (2 * xmax);
  const [x, y] = f((lon * Math.PI) / 180, (lat * Math.PI) / 180);
  return [(x + xmax) * s, (ymax - y) * s];
}

export interface MapValue {
  code: string;
  value: number;
  label: string;
}

/**
 * Countries shaded by `values` (log scale); optional `marker` at an estimated location.
 * `onSelect` makes shaded countries clickable.
 */
export function WorldMap({
  values,
  highlight,
  marker,
  onSelect,
  caption,
}: {
  values?: MapValue[];
  highlight?: string;
  marker?: { lat: number; lon: number; label: string };
  onSelect?: (code: string) => void;
  caption: string;
}) {
  const [hover, setHover] = useState<string | null>(null);
  const byCode = useMemo(() => new Map((values ?? []).map((v) => [v.code, v])), [values]);
  const max = Math.max(1, ...(values ?? []).map((v) => v.value));
  const level = (v: number) => (v <= 0 ? 0 : Math.max(0.15, Math.log1p(v) / Math.log1p(max)));
  const hovered = hover ? byCode.get(hover) : undefined;
  const hoveredName = hover ? COUNTRIES.find((c) => c.iso === hover)?.name : undefined;
  const pin = marker ? project(marker.lon, marker.lat) : null;
  return (
    <figure className="atlas-map">
      <svg viewBox={`0 0 ${WORLD_WIDTH} ${WORLD_HEIGHT}`} role="img" aria-label={caption}>
        <path className="atlas-sphere" d={sphere()} />
        {COUNTRIES.map((c, i) => {
          const v = byCode.get(c.iso);
          const active = c.iso !== "" && (c.iso === highlight || (v && v.value > 0));
          return (
            <path
              key={`${c.iso}-${i}`}
              d={c.d}
              className={`atlas-country${active ? " active" : ""}${c.iso === highlight ? " highlight" : ""}`}
              style={v ? { fillOpacity: 0.25 + 0.75 * level(v.value) } : undefined}
              onMouseEnter={() => setHover(c.iso || null)}
              onMouseLeave={() => setHover(null)}
              onClick={v && onSelect ? () => onSelect(c.iso) : undefined}
            >
              <title>{v ? `${c.name}: ${v.label}` : c.name}</title>
            </path>
          );
        })}
        {pin && (
          <g className="atlas-pin" transform={`translate(${pin[0]} ${pin[1]})`}>
            <circle r="9" className="atlas-pin-halo" />
            <circle r="3.5" />
            <title>{marker?.label}</title>
          </g>
        )}
      </svg>
      <figcaption className="subtle">
        {hoveredName ? `${hoveredName}${hovered ? ` — ${hovered.label}` : ""}` : caption}
      </figcaption>
    </figure>
  );
}

/** Outline of the projected globe. */
function sphere(): string {
  const pts: string[] = [];
  for (let lat = -90; lat <= 90; lat += 5) pts.push(project(180, lat).join(" "));
  for (let lat = 90; lat >= -90; lat -= 5) pts.push(project(-180, lat).join(" "));
  return `M${pts.join("L")}Z`;
}
