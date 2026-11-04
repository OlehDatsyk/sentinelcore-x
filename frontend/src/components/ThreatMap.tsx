import { geoNaturalEarth1, geoPath } from "d3-geo";
import type { Feature, FeatureCollection, Geometry } from "geojson";
import { useMemo, useState } from "react";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import atlas from "world-atlas/countries-110m.json";
import { countryName, countryNumericId } from "../lib/geo";
import { formatNumber } from "../lib/format";
import type { GeoCountry } from "../lib/types";

const WIDTH = 800;
const HEIGHT = 390;
const topology = atlas as unknown as Topology<{ countries: GeometryCollection<{ name: string }> }>;
const land = feature(topology, topology.objects.countries) as unknown as FeatureCollection<Geometry, { name: string }>;
const projection = geoNaturalEarth1().fitExtent([[6, 6], [WIDTH - 6, HEIGHT - 6]], { type: "Sphere" });
const pathFor = geoPath(projection);

/** One hue, darker to brighter by volume. Square-root scaling stops one country flattening the rest. */
function shade(value: number, max: number): string {
  const t = Math.sqrt(value / Math.max(1, max));
  const mix = (from: number, to: number) => Math.round(from + (to - from) * t);
  return `rgb(${mix(18, 34)} ${mix(62, 211)} ${mix(92, 238)})`;
}

export function ThreatMap({ countries }: { countries: GeoCountry[] }) {
  const [hover, setHover] = useState<{ country: GeoCountry; x: number; y: number } | null>(null);
  const byId = useMemo(() => {
    const map = new Map<string, GeoCountry>();
    countries.forEach((country) => { const id = countryNumericId(country.country_code); if (id) map.set(id, country); });
    return map;
  }, [countries]);
  const max = countries[0]?.events ?? 1;
  return (
    <div className="relative">
      <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} className="block w-full" role="img" aria-label="World map shaded by event count per country. The same values are listed beside the map.">
        <path d={pathFor({ type: "Sphere" }) ?? ""} fill="#0c1525" stroke="#1a2738" />
        {land.features.map((shape: Feature<Geometry, { name: string }>) => {
          const match = byId.get(String(shape.id));
          return (
            <path key={String(shape.id) + shape.properties.name} d={pathFor(shape) ?? ""} fill={match ? shade(match.events, max) : "#1a2738"} stroke="#0c1525" strokeWidth={0.5}
              className={match ? "cursor-pointer transition-opacity hover:opacity-80" : ""}
              onMouseMove={match ? (event) => {
                const box = event.currentTarget.ownerSVGElement!.getBoundingClientRect();
                setHover({ country: match, x: event.clientX - box.left, y: event.clientY - box.top });
              } : undefined}
              onMouseLeave={match ? () => setHover(null) : undefined} />
          );
        })}
      </svg>
      {hover && (
        <div className="pointer-events-none absolute z-10 rounded-md border border-line bg-raised px-2.5 py-1.5 text-xs shadow-xl" style={{ left: Math.min(hover.x + 12, 520), top: hover.y + 12 }}>
          <p className="font-semibold">{countryName(hover.country.country_code)}</p>
          <p className="tabular text-ink-2">{formatNumber(hover.country.events)} events, {formatNumber(hover.country.high_severity)} high or critical</p>
        </div>
      )}
    </div>
  );
}

export function CountryList({ countries, limit = 8 }: { countries: GeoCountry[]; limit?: number }) {
  const max = countries[0]?.events ?? 1;
  return (
    <ul className="space-y-2">
      {countries.slice(0, limit).map((country) => (
        <li key={country.country_code}>
          <div className="mb-0.5 flex items-baseline justify-between gap-2 text-xs">
            <span className="truncate text-ink-2">{countryName(country.country_code)}</span>
            <span className="tabular font-medium">{formatNumber(country.events)}</span>
          </div>
          <div className="h-1 rounded-full bg-raised"><div className="h-full rounded-full bg-cyan/70" style={{ width: `${Math.max(2, (100 * country.events) / max)}%` }} /></div>
        </li>
      ))}
    </ul>
  );
}
