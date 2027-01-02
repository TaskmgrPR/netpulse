import React, { useMemo, useRef, useState } from "react";
import {
  Crosshair,
  Globe2,
  Lock,
  MapPin,
  Minus,
  Plus,
  RotateCcw,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import { geoGraticule10, geoInterpolate, geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import type { Topology, GeometryCollection } from "topojson-specification";
import countries50m from "world-atlas/countries-50m.json";
import {
  EngineStatus,
  MapFilter,
  RemoteHostNode,
  SelectedEntity,
  TelemetrySnapshot,
} from "../types/telemetry";
import { countryCodeToFlag, formatBps, shortenHostname } from "../utils/format";

interface WorldGeoMapProps {
  snapshot: TelemetrySnapshot | null;
  engineStatus: EngineStatus | null;
  filter: MapFilter;
  searchQuery: string;
  selected: SelectedEntity;
  onSelect: (entity: SelectedEntity) => void;
}

interface LocalOriginConfig {
  lat: number;
  lon: number;
  label: string;
  city: string;
  manual?: boolean;
}

const LOCAL_ORIGIN_STORAGE_KEY = "netpulse.localOrigin.v1";

const MAP_W = 1000;
const MAP_H = 520;

// Real Natural Earth 1:50m projection (100% offline bundled cartography!)
const PROJECTION = geoNaturalEarth1().fitExtent(
  [
    [14, 14],
    [MAP_W - 14, MAP_H - 14],
  ],
  { type: "Sphere" }
);
const GEO_PATH = geoPath(PROJECTION);
const SPHERE_PATH = GEO_PATH({ type: "Sphere" }) ?? "";
const GRATICULE_PATH = GEO_PATH(geoGraticule10()) ?? "";

interface CountryFeature {
  id: string;
  name: string;
  d: string;
}

// Precompute Natural Earth 1:50m country paths once at module load (instant render, zero per-frame cost!)
const COUNTRIES: CountryFeature[] = (() => {
  const topo = countries50m as unknown as Topology<{
    countries: GeometryCollection<{ name?: string }>;
  }>;
  const fc = feature(topo, topo.objects.countries);
  const out: CountryFeature[] = [];
  for (const f of fc.features) {
    const d = GEO_PATH(f);
    if (!d) continue;
    out.push({
      id: String(f.id ?? out.length),
      name: String(f.properties?.name ?? ""),
      d,
    });
  }
  return out;
})();

const ORIGIN_PRESETS: LocalOriginConfig[] = [
  { lat: 18.4655, lon: -66.1057, label: "PR", city: "San Juan, Puerto Rico" },
  { lat: 18.4861, lon: -69.9312, label: "DO", city: "Santo Domingo, RD" },
  { lat: 25.7617, lon: -80.1918, label: "US-FL", city: "Miami, USA" },
  { lat: 40.7128, lon: -74.006, label: "US-NY", city: "New York, USA" },
  { lat: 34.0522, lon: -118.2437, label: "US-CA", city: "Los Angeles, USA" },
  { lat: 19.4326, lon: -99.1332, label: "MX", city: "Ciudad de México" },
  { lat: 4.711, lon: -74.0721, label: "CO", city: "Bogotá, Colombia" },
  { lat: -12.0464, lon: -77.0428, label: "PE", city: "Lima, Perú" },
  { lat: -33.4489, lon: -70.6693, label: "CL", city: "Santiago, Chile" },
  { lat: -34.6037, lon: -58.3816, label: "AR", city: "Buenos Aires, Argentina" },
  { lat: -23.5505, lon: -46.6333, label: "BR", city: "São Paulo, Brasil" },
  { lat: 40.4168, lon: -3.7038, label: "ES", city: "Madrid, España" },
  { lat: 51.5072, lon: -0.1276, label: "GB", city: "London, UK" },
  { lat: 35.6762, lon: 139.6503, label: "JP", city: "Tokyo, Japan" },
];

const REGION_COORDS: Record<string, LocalOriginConfig> = {
  PR: { lat: 18.4655, lon: -66.1057, label: "PR", city: "San Juan, Puerto Rico" },
  DO: { lat: 18.4861, lon: -69.9312, label: "DO", city: "Santo Domingo, RD" },
  VI: { lat: 18.3381, lon: -64.8941, label: "VI", city: "St. Thomas, USVI" },
  CU: { lat: 23.1136, lon: -82.3666, label: "CU", city: "La Habana, Cuba" },
  VE: { lat: 10.4806, lon: -66.9036, label: "VE", city: "Caracas, Venezuela" },
  BO: { lat: -16.4897, lon: -68.1193, label: "BO", city: "La Paz, Bolivia" },
  MX: { lat: 19.4326, lon: -99.1332, label: "MX", city: "Ciudad de México" },
  CO: { lat: 4.711, lon: -74.0721, label: "CO", city: "Bogotá, Colombia" },
  PE: { lat: -12.0464, lon: -77.0428, label: "PE", city: "Lima, Perú" },
  CL: { lat: -33.4489, lon: -70.6693, label: "CL", city: "Santiago, Chile" },
  AR: { lat: -34.6037, lon: -58.3816, label: "AR", city: "Buenos Aires, Argentina" },
  BR: { lat: -23.5505, lon: -46.6333, label: "BR", city: "São Paulo, Brasil" },
  PA: { lat: 8.9824, lon: -79.5199, label: "PA", city: "Panamá" },
  CR: { lat: 9.9281, lon: -84.0907, label: "CR", city: "San José, Costa Rica" },
  GT: { lat: 14.6349, lon: -90.5069, label: "GT", city: "Guatemala" },
  EC: { lat: -0.1807, lon: -78.4678, label: "EC", city: "Quito, Ecuador" },
  UY: { lat: -34.9011, lon: -56.1645, label: "UY", city: "Montevideo, Uruguay" },
  PY: { lat: -25.2637, lon: -57.5759, label: "PY", city: "Asunción, Paraguay" },
  ES: { lat: 40.4168, lon: -3.7038, label: "ES", city: "Madrid, España" },
  GB: { lat: 51.5072, lon: -0.1276, label: "GB", city: "London, UK" },
  FR: { lat: 48.8566, lon: 2.3522, label: "FR", city: "Paris, France" },
  DE: { lat: 52.52, lon: 13.405, label: "DE", city: "Berlin, Germany" },
  IT: { lat: 41.9028, lon: 12.4964, label: "IT", city: "Rome, Italy" },
  PT: { lat: 38.7223, lon: -9.1393, label: "PT", city: "Lisbon, Portugal" },
  CA: { lat: 43.6532, lon: -79.3832, label: "CA", city: "Toronto, Canada" },
  JP: { lat: 35.6762, lon: 139.6503, label: "JP", city: "Tokyo, Japan" },
};

function projectLonLat(lon: number, lat: number): { x: number; y: number } {
  const pt = PROJECTION([lon, lat]);
  if (!pt) return { x: MAP_W / 2, y: MAP_H / 2 };
  return { x: pt[0], y: pt[1] };
}

function buildGeodesicPath(
  originLon: number,
  originLat: number,
  targetLon: number,
  targetLat: number,
  finalX: number,
  finalY: number
): string {
  const interp = geoInterpolate([originLon, originLat], [targetLon, targetLat]);
  const steps = 20;
  const pts: Array<[number, number]> = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const [lon, lat] = interp(t);
    const p = PROJECTION([lon, lat]);
    if (!p) continue;
    if (i === steps) {
      pts.push([finalX, finalY]);
    } else if (t > 0.75) {
      const blend = (t - 0.75) / 0.25;
      const anchor = PROJECTION([targetLon, targetLat]) ?? p;
      pts.push([
        p[0] + (finalX - anchor[0]) * blend,
        p[1] + (finalY - anchor[1]) * blend,
      ]);
    } else {
      pts.push([p[0], p[1]]);
    }
  }
  if (pts.length < 2) return "";
  let d = `M ${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`;
  for (let i = 1; i < pts.length; i++) {
    const jump = Math.abs(pts[i][0] - pts[i - 1][0]);
    d +=
      jump > 350
        ? ` M ${pts[i][0].toFixed(1)} ${pts[i][1].toFixed(1)}`
        : ` L ${pts[i][0].toFixed(1)} ${pts[i][1].toFixed(1)}`;
  }
  return d;
}

function loadSavedOrigin(): LocalOriginConfig | null {
  try {
    const raw = window.localStorage.getItem(LOCAL_ORIGIN_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<LocalOriginConfig>;
    if (
      typeof parsed.lat === "number" &&
      typeof parsed.lon === "number" &&
      Number.isFinite(parsed.lat) &&
      Number.isFinite(parsed.lon)
    ) {
      return {
        lat: Math.max(-85, Math.min(85, parsed.lat)),
        lon: Math.max(-180, Math.min(180, parsed.lon)),
        label: typeof parsed.label === "string" && parsed.label ? parsed.label : "LOCAL",
        city: typeof parsed.city === "string" && parsed.city ? parsed.city : "Ubicación fijada",
        manual: true,
      };
    }
  } catch {
    // ignore
  }
  return null;
}

function detectBrowserRegionCodes(): string[] {
  const regions: string[] = [];
  try {
    const candidates: string[] = [];
    const intlLocale = Intl.DateTimeFormat().resolvedOptions().locale;
    if (intlLocale) candidates.push(intlLocale);
    if (typeof navigator !== "undefined") {
      if (Array.isArray(navigator.languages)) candidates.push(...navigator.languages);
      if (navigator.language) candidates.push(navigator.language);
    }
    for (const loc of candidates) {
      const parts = loc.replace("_", "-").split("-");
      for (let i = 1; i < parts.length; i++) {
        const seg = parts[i].toUpperCase();
        if (/^[A-Z]{2}$/.test(seg) && seg !== "419" && !regions.includes(seg)) {
          regions.push(seg);
        }
      }
    }
  } catch {
    // ignore
  }
  return regions;
}

// Strict UTC-4 region subset ONLY (prevents es-ES/es-MX display locales in Puerto Rico from teleporting to Madrid/Mexico!)
const UTC_MINUS_4_REGIONS: Record<string, LocalOriginConfig> = {
  PR: { lat: 18.4655, lon: -66.1057, label: "PR", city: "San Juan, Puerto Rico" },
  DO: { lat: 18.4861, lon: -69.9312, label: "DO", city: "Santo Domingo, RD" },
  VI: { lat: 18.3381, lon: -64.8941, label: "VI", city: "St. Thomas, USVI" },
  VE: { lat: 10.4806, lon: -66.9036, label: "VE", city: "Caracas, Venezuela" },
  BO: { lat: -16.4897, lon: -68.1193, label: "BO", city: "La Paz, Bolivia" },
  CU: { lat: 23.1136, lon: -82.3666, label: "CU", city: "La Habana, Cuba" },
  BB: { lat: 13.1939, lon: -59.5432, label: "BB", city: "Bridgetown, Barbados" },
  TT: { lat: 10.6549, lon: -61.5019, label: "TT", city: "Port of Spain, T&T" },
  GY: { lat: 6.8013, lon: -58.1551, label: "GY", city: "Georgetown, Guyana" },
  AW: { lat: 12.5211, lon: -69.9683, label: "AW", city: "Oranjestad, Aruba" },
  CW: { lat: 12.1696, lon: -68.99, label: "CW", city: "Willemstad, Curaçao" },
};

// 100% offline local origin resolver using OS timezone + timezone-scoped locale disambiguation (zero network requests!)
function inferOfflineOrigin(): LocalOriginConfig {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    const regions = detectBrowserRegionCodes();

    // Windows "(UTC-04:00) Georgetown, La Paz, Manaus, San Juan" maps to America/La_Paz in Chromium/ICU!
    // Disambiguate ONLY against UTC-4 Caribbean/South America regions (never global locales like es-ES/es-MX).
    const sharedUtcMinus4Zones = new Set([
      "America/La_Paz",
      "America/Port_of_Spain",
      "America/Manaus",
      "America/Guyana",
      "America/Barbados",
      "America/Lower_Princes",
      "America/Blanc-Sablon",
      "America/Martinique",
    ]);

    if (sharedUtcMinus4Zones.has(tz)) {
      for (const r of regions) {
        if (UTC_MINUS_4_REGIONS[r]) return UTC_MINUS_4_REGIONS[r];
      }
    }

    const tzTable: Record<string, LocalOriginConfig> = {
      "America/Puerto_Rico": { lat: 18.4655, lon: -66.1057, label: "PR", city: "San Juan, Puerto Rico" },
      "America/St_Thomas": { lat: 18.3381, lon: -64.8941, label: "VI", city: "St. Thomas, USVI" },
      "America/Virgin": { lat: 18.3381, lon: -64.8941, label: "VI", city: "US Virgin Islands" },
      "America/Santo_Domingo": { lat: 18.4861, lon: -69.9312, label: "DO", city: "Santo Domingo, RD" },
      "America/Havana": { lat: 23.1136, lon: -82.3666, label: "CU", city: "La Habana, Cuba" },
      "America/Caracas": { lat: 10.4806, lon: -66.9036, label: "VE", city: "Caracas, Venezuela" },
      // Windows maps "(UTC-04:00) Georgetown, La Paz, Manaus, San Juan" -> America/La_Paz
      "America/La_Paz": { lat: 18.4655, lon: -66.1057, label: "PR", city: "San Juan, Puerto Rico" },
      "America/Halifax": { lat: 44.6488, lon: -63.5752, label: "CA-AT", city: "Halifax, Canada" },
      "America/New_York": { lat: 40.7128, lon: -74.006, label: "US-E", city: "New York, USA" },
      "America/Detroit": { lat: 42.3314, lon: -83.0458, label: "US-E", city: "Detroit, USA" },
      "America/Toronto": { lat: 43.6532, lon: -79.3832, label: "CA", city: "Toronto, Canada" },
      "America/Chicago": { lat: 41.8781, lon: -87.6298, label: "US-C", city: "Chicago, USA" },
      "America/Denver": { lat: 39.7392, lon: -104.9903, label: "US-M", city: "Denver, USA" },
      "America/Phoenix": { lat: 33.4484, lon: -112.074, label: "US-AZ", city: "Phoenix, USA" },
      "America/Los_Angeles": { lat: 34.0522, lon: -118.2437, label: "US-W", city: "Los Angeles, USA" },
      "America/Vancouver": { lat: 49.2827, lon: -123.1207, label: "CA-W", city: "Vancouver, Canada" },
      "America/Mexico_City": { lat: 19.4326, lon: -99.1332, label: "MX", city: "Ciudad de México" },
      "America/Monterrey": { lat: 25.6866, lon: -100.3161, label: "MX", city: "Monterrey, México" },
      "America/Bogota": { lat: 4.711, lon: -74.0721, label: "CO", city: "Bogotá, Colombia" },
      "America/Panama": { lat: 8.9824, lon: -79.5199, label: "PA", city: "Panamá" },
      "America/Costa_Rica": { lat: 9.9281, lon: -84.0907, label: "CR", city: "San José, Costa Rica" },
      "America/Guatemala": { lat: 14.6349, lon: -90.5069, label: "GT", city: "Guatemala" },
      "America/Lima": { lat: -12.0464, lon: -77.0428, label: "PE", city: "Lima, Perú" },
      "America/Guayaquil": { lat: -2.171, lon: -79.9224, label: "EC", city: "Guayaquil, Ecuador" },
      "America/Santiago": { lat: -33.4489, lon: -70.6693, label: "CL", city: "Santiago, Chile" },
      "America/Argentina/Buenos_Aires": { lat: -34.6037, lon: -58.3816, label: "AR", city: "Buenos Aires, Argentina" },
      "America/Montevideo": { lat: -34.9011, lon: -56.1645, label: "UY", city: "Montevideo, Uruguay" },
      "America/Sao_Paulo": { lat: -23.5505, lon: -46.6333, label: "BR", city: "São Paulo, Brasil" },
      "Europe/Madrid": { lat: 40.4168, lon: -3.7038, label: "ES", city: "Madrid, España" },
      "Europe/Lisbon": { lat: 38.7223, lon: -9.1393, label: "PT", city: "Lisbon, Portugal" },
      "Europe/London": { lat: 51.5072, lon: -0.1276, label: "GB", city: "London, UK" },
      "Europe/Paris": { lat: 48.8566, lon: 2.3522, label: "FR", city: "Paris, France" },
      "Europe/Berlin": { lat: 52.52, lon: 13.405, label: "DE", city: "Berlin, Germany" },
      "Europe/Rome": { lat: 41.9028, lon: 12.4964, label: "IT", city: "Rome, Italy" },
      "Europe/Amsterdam": { lat: 52.3676, lon: 4.9041, label: "NL", city: "Amsterdam, NL" },
      "Asia/Tokyo": { lat: 35.6762, lon: 139.6503, label: "JP", city: "Tokyo, Japan" },
      "Australia/Sydney": { lat: -33.8688, lon: 151.2093, label: "AU", city: "Sydney, Australia" },
      "Australia/Melbourne": { lat: -37.8136, lon: 144.9631, label: "AU", city: "Melbourne, Australia" },
    };

    if (tzTable[tz]) return tzTable[tz];
    if (tz.startsWith("Europe/")) return { lat: 48.86, lon: 8.68, label: "EU", city: "Europa Central" };
    if (tz.startsWith("Asia/")) return { lat: 35.68, lon: 115.0, label: "AS", city: "Asia" };
    if (tz.startsWith("Australia/")) return { lat: -33.87, lon: 151.21, label: "AU", city: "Australia" };
    if (tz.startsWith("Africa/")) return { lat: 6.52, lon: 15.0, label: "AF", city: "África" };
    if (tz.startsWith("Pacific/")) return { lat: 21.31, lon: -157.86, label: "PAC", city: "Pacífico" };

    for (const r of regions) {
      if (REGION_COORDS[r]) return REGION_COORDS[r];
    }

    // Land-safe UTC offset fallback (never drops pin into open ocean!)
    const offsetHrs = Math.round(-new Date().getTimezoneOffset() / 60);
    const offsetTable: Record<number, LocalOriginConfig> = {
      [-8]: { lat: 34.0522, lon: -118.2437, label: "US-W", city: "West Coast (UTC-8)" },
      [-7]: { lat: 39.7392, lon: -104.9903, label: "US-M", city: "Mountain (UTC-7)" },
      [-6]: { lat: 19.4326, lon: -99.1332, label: "MX", city: "Central (UTC-6)" },
      [-5]: { lat: 25.7617, lon: -80.1918, label: "US-E", city: "East Coast (UTC-5)" },
      [-4]: { lat: 18.4655, lon: -66.1057, label: "PR", city: "San Juan, Puerto Rico" },
      [-3]: { lat: -23.5505, lon: -46.6333, label: "SA-E", city: "Sudamérica Este (UTC-3)" },
      [0]: { lat: 51.5072, lon: -0.1276, label: "UTC", city: "London (UTC)" },
      [1]: { lat: 48.8566, lon: 2.3522, label: "EU", city: "Europa Central (UTC+1)" },
      [2]: { lat: 50.4501, lon: 30.5234, label: "EU-E", city: "Europa Este (UTC+2)" },
      [8]: { lat: 1.3521, lon: 103.8198, label: "SG", city: "Asia (UTC+8)" },
      [9]: { lat: 35.6762, lon: 139.6503, label: "JP", city: "Tokyo (UTC+9)" },
      [10]: { lat: -33.8688, lon: 151.2093, label: "AU", city: "Sydney (UTC+10)" },
    };
    if (offsetTable[offsetHrs]) return offsetTable[offsetHrs];
  } catch {
    // ignore
  }
  return { lat: 40.7128, lon: -74.006, label: "LOCAL", city: "Ubicación aproximada" };
}

function normalizeCountryKey(name: string): string {
  const n = name.toLowerCase();
  if (n.includes("united states") || n.includes("north america")) return "united states of america";
  if (n.includes("united kingdom")) return "united kingdom";
  if (n.includes("korea")) return "south korea";
  return n.replace(/\s*\(.*?\)\s*/g, "").trim();
}

interface PositionedHost {
  host: RemoteHostNode;
  anchorX: number;
  anchorY: number;
  x: number;
  y: number;
  wasSpread: boolean;
  arcD: string;
}

export const WorldGeoMap: React.FC<WorldGeoMapProps> = ({
  snapshot,
  engineStatus,
  filter,
  searchQuery,
  selected,
  onSelect,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);

  const [zoom, setZoom] = useState<number>(1.0);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [spreadEnabled, setSpreadEnabled] = useState<boolean>(true);
  const [hoveredHostId, setHoveredHostId] = useState<string | null>(null);
  const [hoveredCountry, setHoveredCountry] = useState<string | null>(null);
  const [savedOrigin, setSavedOrigin] = useState<LocalOriginConfig | null>(() => loadSavedOrigin());
  const [originPickerOpen, setOriginPickerOpen] = useState<boolean>(false);
  const [pinningOnMap, setPinningOnMap] = useState<boolean>(false);

  const dragRef = useRef<{
    active: boolean;
    startClientX: number;
    startClientY: number;
    startPanX: number;
    startPanY: number;
    moved: boolean;
  }>({
    active: false,
    startClientX: 0,
    startClientY: 0,
    startPanX: 0,
    startPanY: 0,
    moved: false,
  });

  const autoOrigin = useMemo(() => inferOfflineOrigin(), []);

  const origin = useMemo(() => {
    const chosen = savedOrigin ?? {
      lat: snapshot?.localHost.lat ?? autoOrigin.lat,
      lon: snapshot?.localHost.lon ?? autoOrigin.lon,
      label: snapshot?.localHost.countryCode ?? autoOrigin.label,
      city: autoOrigin.city,
    };
    return {
      ...projectLonLat(chosen.lon, chosen.lat),
      lat: chosen.lat,
      lon: chosen.lon,
      code: chosen.label,
      city: chosen.city,
    };
  }, [snapshot, autoOrigin, savedOrigin]);

  const applyManualOrigin = (cfg: LocalOriginConfig) => {
    const next: LocalOriginConfig = { ...cfg, manual: true };
    setSavedOrigin(next);
    setOriginPickerOpen(false);
    setPinningOnMap(false);
    try {
      window.localStorage.setItem(LOCAL_ORIGIN_STORAGE_KEY, JSON.stringify(next));
    } catch {
      // ignore
    }
  };

  const resetAutoOrigin = () => {
    setSavedOrigin(null);
    setOriginPickerOpen(false);
    setPinningOnMap(false);
    try {
      window.localStorage.removeItem(LOCAL_ORIGIN_STORAGE_KEY);
    } catch {
      // ignore
    }
  };

  const hosts = useMemo(() => {
    if (!snapshot) return [] as RemoteHostNode[];
    const q = searchQuery.trim().toLowerCase();
    return snapshot.remoteHosts.filter((h) => {
      if (filter === "blocked" && !h.blocked) return false;
      if (filter === "active" && (h.blocked || h.rxBps + h.txBps <= 0)) return false;
      if (filter === "lan") return false;
      if (!q) return true;
      return (
        h.ip.toLowerCase().includes(q) ||
        (h.hostname ?? "").toLowerCase().includes(q) ||
        h.countryName.toLowerCase().includes(q) ||
        h.countryCode.toLowerCase().includes(q) ||
        (h.org ?? "").toLowerCase().includes(q)
      );
    });
  }, [snapshot, filter, searchQuery]);

  const activeCountryStatus = useMemo(() => {
    const map = new Map<string, "active" | "blocked" | "suspicious">();
    for (const h of hosts) {
      const key = normalizeCountryKey(h.countryName);
      if (!key) continue;
      const cur = map.get(key);
      if (h.blocked) {
        map.set(key, "blocked");
      } else if (h.reputation === "suspicious" && cur !== "blocked") {
        map.set(key, "suspicious");
      } else if (!cur) {
        map.set(key, "active");
      }
    }
    return map;
  }, [hosts]);

  const positionedHosts = useMemo<PositionedHost[]>(() => {
    const buckets = new Map<string, RemoteHostNode[]>();
    for (const h of hosts) {
      if (h.lat === undefined || h.lon === undefined) continue;
      const p = projectLonLat(h.lon, h.lat);
      const key = `${Math.round(p.x / 8)}:${Math.round(p.y / 8)}`;
      const arr = buckets.get(key) ?? [];
      arr.push(h);
      buckets.set(key, arr);
    }

    const out: PositionedHost[] = [];
    const goldenAngle = 2.399963229728653;
    const scaleFactor = 1 / Math.pow(zoom, 0.58);

    for (const group of buckets.values()) {
      group.sort((a, b) => a.ip.localeCompare(b.ip));

      group.forEach((h, idx) => {
        const anchor = projectLonLat(h.lon!, h.lat!);
        let x = anchor.x;
        let y = anchor.y;
        let wasSpread = false;

        if (spreadEnabled && group.length > 1) {
          const radius = (9 + Math.sqrt(idx + 1) * 9.5) * scaleFactor;
          const angle = idx * goldenAngle - Math.PI / 2;
          x = Math.min(MAP_W - 14, Math.max(14, anchor.x + Math.cos(angle) * radius));
          y = Math.min(MAP_H - 14, Math.max(14, anchor.y + Math.sin(angle) * radius));
          wasSpread = true;
        }

        const arcD = buildGeodesicPath(origin.lon, origin.lat, h.lon!, h.lat!, x, y);
        out.push({ host: h, anchorX: anchor.x, anchorY: anchor.y, x, y, wasSpread, arcD });
      });
    }

    return out;
  }, [hosts, spreadEnabled, zoom, origin.lon, origin.lat]);

  const selectedRemoteId = selected?.kind === "remote" ? selected.id : null;

  const vbW = MAP_W / zoom;
  const vbH = MAP_H / zoom;
  const vbX = Math.max(-100, Math.min(MAP_W - vbW + 100, (MAP_W - vbW) / 2 - pan.x));
  const vbY = Math.max(-60, Math.min(MAP_H - vbH + 60, (MAP_H - vbH) / 2 - pan.y));

  const invScale = 1 / Math.pow(zoom, 0.78);

  const handleWheel = (e: React.WheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    const svg = svgRef.current;
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    // Account for preserveAspectRatio="xMidYMid meet" letterboxing so zoom stays anchored under cursor
    const scale = Math.min(rect.width / vbW, rect.height / vbH);
    const renderedW = vbW * scale;
    const renderedH = vbH * scale;
    const offsetX = (rect.width - renderedW) / 2;
    const offsetY = (rect.height - renderedH) / 2;
    const relX = Math.max(0, Math.min(1, (e.clientX - rect.left - offsetX) / renderedW));
    const relY = Math.max(0, Math.min(1, (e.clientY - rect.top - offsetY) / renderedH));

    const factor = e.deltaY < 0 ? 1.28 : 0.78;
    const nextZoom = Math.min(12, Math.max(1, zoom * factor));
    if (nextZoom === zoom) return;

    const worldX = vbX + relX * vbW;
    const worldY = vbY + relY * vbH;
    const nextVbW = MAP_W / nextZoom;
    const nextVbH = MAP_H / nextZoom;
    const nextVbX = worldX - relX * nextVbW;
    const nextVbY = worldY - relY * nextVbH;

    setZoom(nextZoom);
    if (nextZoom <= 1.01) {
      setPan({ x: 0, y: 0 });
    } else {
      setPan({
        x: (MAP_W - nextVbW) / 2 - nextVbX,
        y: (MAP_H - nextVbH) / 2 - nextVbY,
      });
    }
  };

  const handleSvgClick = (e: React.MouseEvent<SVGSVGElement>) => {
    if (!pinningOnMap || dragRef.current.moved || !svgRef.current) return;
    const rect = svgRef.current.getBoundingClientRect();
    // Convert screen click into SVG viewBox coordinates accounting for preserveAspectRatio="xMidYMid meet"
    const scale = Math.min(rect.width / vbW, rect.height / vbH);
    const renderedW = vbW * scale;
    const renderedH = vbH * scale;
    const offsetX = (rect.width - renderedW) / 2;
    const offsetY = (rect.height - renderedH) / 2;
    const worldX = vbX + (e.clientX - rect.left - offsetX) / scale;
    const worldY = vbY + (e.clientY - rect.top - offsetY) / scale;
    const inverted = PROJECTION.invert?.([worldX, worldY]);
    if (inverted && Number.isFinite(inverted[0]) && Number.isFinite(inverted[1])) {
      const [lon, lat] = inverted;
      applyManualOrigin({
        lat: Number(lat.toFixed(4)),
        lon: Number(lon.toFixed(4)),
        label: hoveredCountry ? hoveredCountry.slice(0, 2).toUpperCase() : "PIN",
        city: hoveredCountry
          ? `${hoveredCountry} (${lat.toFixed(2)}°, ${lon.toFixed(2)}°)`
          : `Fijado (${lat.toFixed(2)}°, ${lon.toFixed(2)}°)`,
      });
    }
  };

  const handleMouseDown = (e: React.MouseEvent<SVGSVGElement>) => {
    dragRef.current = {
      active: true,
      startClientX: e.clientX,
      startClientY: e.clientY,
      startPanX: pan.x,
      startPanY: pan.y,
      moved: false,
    };
  };

  const handleMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    if (!dragRef.current.active || !svgRef.current) return;
    const dxPx = e.clientX - dragRef.current.startClientX;
    const dyPx = e.clientY - dragRef.current.startClientY;
    if (Math.hypot(dxPx, dyPx) > 4) dragRef.current.moved = true;

    const rect = svgRef.current.getBoundingClientRect();
    // Issue #26: Use rendered preserveAspectRatio="xMidYMid meet" scale so drag matches cursor 1:1
    const scale = Math.min(rect.width / vbW, rect.height / vbH);
    const dxWorld = scale > 0 ? dxPx / scale : 0;
    const dyWorld = scale > 0 ? dyPx / scale : 0;
    setPan({
      x: dragRef.current.startPanX + dxWorld,
      y: dragRef.current.startPanY + dyWorld,
    });
  };

  const handleMouseUp = () => {
    dragRef.current.active = false;
  };

  const adjustZoom = (mult: number) => {
    const next = Math.min(12, Math.max(1, zoom * mult));
    setZoom(next);
    if (next <= 1.01) setPan({ x: 0, y: 0 });
  };

  const resetCamera = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const mmdbLoaded = Boolean(engineStatus?.geoipLoaded);

  return (
    <div className="relative w-full h-full flex flex-col bg-[#08090A] overflow-hidden select-none">
      {/* Header badge (Top-Left) */}
      <div className="absolute top-3.5 left-4 z-10 flex flex-wrap items-center gap-2.5 px-3 py-1.5 rounded-xl glass-panel text-xs">
        <Globe2 className="w-4 h-4 text-cyan-400" />
        <span className="font-medium text-slate-200">Mapa Mundial GeoIP (Natural Earth 1:50m)</span>
        <span className="text-slate-500">·</span>
        <span className="font-mono-num text-cyan-300">{hosts.length} destinos</span>
        <span className="text-slate-500">·</span>
        <span
          className="inline-flex items-center gap-1 text-[11px] text-emerald-300 font-medium"
          title={
            mmdbLoaded
              ? "Usando base local MaxMind/DB-IP .mmdb (100% offline, cero fugas de IP)"
              : "100% Offline con base integrada de prefijos. Coloca GeoLite2-City.mmdb en %APPDATA%\\LumenVein\\geoip\\ o ~/.config/lumenvein/geoip/ para precision exacta por ciudad."
          }
        >
          <Lock className="w-3 h-3" />
          {mmdbLoaded ? "100% Offline · MMDB" : "100% Offline · Prefix DB"}
        </span>
        {hoveredCountry && (
          <>
            <span className="text-slate-500">·</span>
            <span className="text-slate-200 font-medium">{hoveredCountry}</span>
          </>
        )}
      </div>

      {/* Zoom, Local Origin & Declutter Controls (Top-Right) */}
      <div className="absolute top-3.5 right-4 z-20 flex items-center gap-1.5 glass-panel rounded-xl p-1.5">
        <div className="relative">
          <button
            onClick={() => setOriginPickerOpen((v) => !v)}
            title="Cambiar o fijar tu ubicación local en el mapa (100% offline)"
            className={`flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] font-medium transition-colors cursor-pointer ${
              pinningOnMap || originPickerOpen
                ? "bg-emerald-500/20 text-emerald-200 border border-emerald-400/35"
                : "text-emerald-300 hover:bg-slate-800/80 border border-transparent"
            }`}
          >
            <MapPin className="w-3 h-3" />
            <span className="hidden sm:inline">{origin.code}</span>
          </button>

          {originPickerOpen && (
            <div className="absolute right-0 mt-2 w-64 rounded-2xl glass-panel border border-slate-700/80 p-3 shadow-2xl space-y-2.5 z-30">
              <div className="flex items-center justify-between">
                <div>
                  <div className="text-xs font-semibold text-white">Ubicación Local (Tu PC)</div>
                  <div className="text-[10px] text-slate-400 truncate max-w-[165px]">
                    {origin.city}
                  </div>
                </div>
                {savedOrigin && (
                  <button
                    onClick={resetAutoOrigin}
                    title="Volver a detección automática"
                    className="flex items-center gap-1 px-2 py-1 rounded-lg text-[10px] bg-slate-800 hover:bg-slate-700 text-slate-300 cursor-pointer"
                  >
                    <RotateCcw className="w-2.5 h-2.5" />
                    Auto
                  </button>
                )}
              </div>

              <button
                onClick={() => {
                  setPinningOnMap(true);
                  setOriginPickerOpen(false);
                }}
                className="w-full py-1.5 px-2.5 rounded-xl bg-emerald-500/18 hover:bg-emerald-500/28 border border-emerald-400/35 text-emerald-200 text-[11px] font-medium flex items-center justify-center gap-1.5 cursor-pointer"
              >
                <MapPin className="w-3.5 h-3.5" />
                Fijar haciendo clic en el mapa
              </button>

              <div className="grid grid-cols-2 gap-1 max-h-44 overflow-y-auto pt-1 border-t border-slate-800">
                {ORIGIN_PRESETS.map((p) => (
                  <button
                    key={p.city}
                    onClick={() => applyManualOrigin(p)}
                    className="text-left px-2 py-1 rounded-lg text-[10px] text-slate-300 hover:bg-cyan-500/15 hover:text-white truncate cursor-pointer"
                  >
                    {p.city}
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>

        <span className="w-px h-4 bg-slate-700/70" />
        <button
          onClick={() => setSpreadEnabled((v) => !v)}
          title="Separar conexiones cercanas automáticamente (anti-solapamiento)"
          className={`flex items-center gap-1 px-2 py-1 rounded-lg text-[11px] font-medium transition-colors cursor-pointer ${
            spreadEnabled
              ? "bg-cyan-500/20 text-cyan-200 border border-cyan-400/30"
              : "text-slate-400 hover:text-slate-200 border border-transparent"
          }`}
        >
          <Sparkles className="w-3 h-3" />
          <span className="hidden sm:inline">Separar</span>
        </button>
        <span className="w-px h-4 bg-slate-700/70" />
        <button
          onClick={() => adjustZoom(0.72)}
          title="Alejar mapa"
          className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800/80 cursor-pointer"
        >
          <Minus className="w-3.5 h-3.5" />
        </button>
        <span className="font-mono-num text-[11px] text-slate-200 min-w-[46px] text-center">
          {Math.round(zoom * 100)}%
        </span>
        <button
          onClick={() => adjustZoom(1.4)}
          title="Acercar mapa (hasta 1200%)"
          className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800/80 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
        </button>
        <button
          onClick={resetCamera}
          title="Restablecer vista global"
          className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800/80 cursor-pointer"
        >
          <Crosshair className="w-3.5 h-3.5" />
        </button>
      </div>

      {pinningOnMap && (
        <div className="absolute top-16 left-1/2 -translate-x-1/2 z-20 px-4 py-2 rounded-xl bg-emerald-500/20 border border-emerald-400/45 text-emerald-100 text-xs flex items-center gap-3 shadow-xl">
          <MapPin className="w-4 h-4 text-emerald-300" />
          <span>Haz clic en tu ciudad o isla en el mapa para fijar tu PC</span>
          <button
            onClick={() => setPinningOnMap(false)}
            className="px-2 py-0.5 rounded bg-slate-900/70 text-slate-200 hover:text-white text-[11px] cursor-pointer"
          >
            Cancelar
          </button>
        </div>
      )}

      {/* Main Interactive Zoom/Pan Natural Earth SVG Map */}
      <div className="flex-1 relative overflow-hidden">
        <svg
          ref={svgRef}
          viewBox={`${vbX.toFixed(2)} ${vbY.toFixed(2)} ${vbW.toFixed(2)} ${vbH.toFixed(2)}`}
          className={`w-full h-full block ${
            pinningOnMap
              ? "cursor-crosshair"
              : dragRef.current.active
                ? "cursor-grabbing"
                : "cursor-grab"
          }`}
          preserveAspectRatio="xMidYMid meet"
          onWheel={handleWheel}
          onClick={handleSvgClick}
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
          onMouseLeave={() => {
            handleMouseUp();
            setHoveredCountry(null);
          }}
        >
          <defs>
            <radialGradient id="oceanGrad" cx="50%" cy="46%" r="60%">
              <stop offset="0%" stopColor="#101217" />
              <stop offset="68%" stopColor="#090A0D" />
              <stop offset="100%" stopColor="#060709" />
            </radialGradient>
          </defs>

          <path
            d={SPHERE_PATH}
            fill="url(#oceanGrad)"
            stroke="rgba(255, 255, 255, 0.09)"
            strokeWidth={0.9 * invScale}
          />

          <path
            d={GRATICULE_PATH}
            fill="none"
            stroke="rgba(255, 255, 255, 0.04)"
            strokeWidth={0.55 * invScale}
          />

          <g>
            {COUNTRIES.map((c) => {
              const status = activeCountryStatus.get(c.name.toLowerCase());
              const isHov = hoveredCountry === c.name;
              const fill =
                status === "blocked"
                  ? "rgba(244, 63, 94, 0.22)"
                  : status === "suspicious"
                    ? "rgba(245, 158, 11, 0.20)"
                    : status === "active"
                      ? "rgba(34, 211, 238, 0.13)"
                      : isHov
                        ? "#1E212B"
                        : "#15171D";
              const stroke =
                status === "blocked"
                  ? "rgba(244, 63, 94, 0.55)"
                  : status === "active"
                    ? "rgba(34, 211, 238, 0.42)"
                    : isHov
                      ? "rgba(255, 255, 255, 0.26)"
                      : "rgba(255, 255, 255, 0.09)";

              return (
                <path
                  key={c.id}
                  d={c.d}
                  fill={fill}
                  stroke={stroke}
                  strokeWidth={(status || isHov ? 0.8 : 0.45) * invScale}
                  onMouseEnter={() => setHoveredCountry(c.name)}
                />
              );
            })}
          </g>

          {positionedHosts.map(({ host: h, x, y, anchorX, anchorY, wasSpread, arcD }) => {
            if (!arcD) return null;
            const isSel = selectedRemoteId === h.id || hoveredHostId === h.id;
            const hasFocus = Boolean(selectedRemoteId || hoveredHostId);
            const strokeColor = h.blocked
              ? "#F43F5E"
              : h.reputation === "suspicious"
                ? "#F59E0B"
                : "#22D3EE";

            return (
              <g key={`arc-${h.id}`}>
                {wasSpread && (
                  <line
                    x1={anchorX}
                    y1={anchorY}
                    x2={x}
                    y2={y}
                    stroke="rgba(148, 163, 184, 0.36)"
                    strokeWidth={0.75 * invScale}
                    strokeDasharray={`${2 * invScale} ${2 * invScale}`}
                  />
                )}
                <path
                  d={arcD}
                  fill="none"
                  stroke={strokeColor}
                  strokeOpacity={isSel ? 0.96 : hasFocus ? 0.15 : 0.52}
                  strokeWidth={(isSel ? 2.1 : 1.1) * invScale}
                  strokeDasharray={h.blocked ? `${5 * invScale} ${4 * invScale}` : undefined}
                />
                {!h.blocked && h.rxBps + h.txBps > 0 && (!hasFocus || isSel) && (
                  <circle r={2.3 * invScale} fill="#67E8F9">
                    <animateMotion dur="2.6s" repeatCount="indefinite" path={arcD} />
                  </circle>
                )}
              </g>
            );
          })}

          {/* Local Origin Beacon */}
          <g
            className="cursor-pointer"
            onClick={() => {
              if (!pinningOnMap && !dragRef.current.moved) onSelect({ kind: "host" });
            }}
          >
            <circle cx={origin.x} cy={origin.y} r={11 * invScale} fill="rgba(16,185,129,0.24)" />
            <circle
              cx={origin.x}
              cy={origin.y}
              r={4.5 * invScale}
              fill="#10B981"
              stroke="#ECFDF5"
              strokeWidth={1.3 * invScale}
            />
            <text
              x={origin.x}
              y={origin.y + 13 * invScale}
              textAnchor="middle"
              fill="#A7F3D0"
              fontSize={8.5 * invScale}
              fontFamily="JetBrains Mono, monospace"
              fontWeight="600"
            >
              TU PC ({origin.code})
            </text>
          </g>

          {/* Remote Host Markers */}
          {positionedHosts.map(({ host: h, x, y }, idx) => {
            const isSel = selectedRemoteId === h.id;
            const isHov = hoveredHostId === h.id;
            const isFocused = isSel || isHov;
            const dotColor = h.blocked
              ? "#F43F5E"
              : h.reputation === "suspicious"
                ? "#F59E0B"
                : "#38BDF8";

            const showLabel = isFocused || zoom >= 1.8 || idx < 10;

            return (
              <g
                key={h.id}
                className="cursor-pointer"
                onMouseEnter={() => setHoveredHostId(h.id)}
                onMouseLeave={() => setHoveredHostId((prev) => (prev === h.id ? null : prev))}
                onClick={(e) => {
                  if (pinningOnMap) return;
                  e.stopPropagation();
                  if (!dragRef.current.moved) onSelect({ kind: "remote", id: h.id });
                }}
              >
                <circle
                  cx={x}
                  cy={y}
                  r={(isFocused ? 11.5 : 7.5) * invScale}
                  fill={dotColor}
                  fillOpacity={isFocused ? 0.36 : 0.18}
                />
                <circle
                  cx={x}
                  cy={y}
                  r={(isFocused ? 4.6 : 3.3) * invScale}
                  fill={dotColor}
                  stroke="#F8FAFC"
                  strokeWidth={(isFocused ? 1.4 : 0.85) * invScale}
                />
                {showLabel && (
                  <g pointerEvents="none">
                    <text
                      x={x}
                      y={y - 7.5 * invScale}
                      textAnchor="middle"
                      fill={isFocused ? "#FFFFFF" : "#E2E8F0"}
                      fontSize={(isFocused ? 9.8 : 8.4) * invScale}
                      fontFamily="Inter, sans-serif"
                      fontWeight={isFocused ? "600" : "500"}
                    >
                      {h.org?.split(" ")[0] || shortenHostname(h.hostname, h.ip)}
                    </text>
                    {(isFocused || zoom >= 2.2) && (
                      <text
                        x={x}
                        y={y + 11 * invScale}
                        textAnchor="middle"
                        fill="#94A3B8"
                        fontSize={7.4 * invScale}
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {h.city ? `${h.city} · ` : ""}
                        {h.ip}
                      </text>
                    )}
                  </g>
                )}
              </g>
            );
          })}
        </svg>

        <div className="pointer-events-none absolute bottom-2 left-4 text-[10px] text-slate-500">
          Rueda del mouse para hacer zoom (hasta 1200%) · Arrastra para explorar · Usa 📍 {origin.code} arriba para ajustar tu ubicación exacta
        </div>
      </div>

      {/* Bottom Floating Country Cards Strip */}
      <div className="px-4 py-2.5 border-t border-slate-800/70 flex items-center gap-2 overflow-x-auto bg-[#070B14]/90">
        {hosts.map((h) => {
          const isSel = selectedRemoteId === h.id;
          return (
            <button
              key={`pill-${h.id}`}
              onClick={() => {
                onSelect({ kind: "remote", id: h.id });
                if (h.lat !== undefined && h.lon !== undefined) {
                  const p = projectLonLat(h.lon, h.lat);
                  const targetZoom = Math.max(zoom, 3.2);
                  setZoom(targetZoom);
                  setPan({ x: MAP_W / 2 - p.x, y: MAP_H / 2 - p.y });
                }
              }}
              className={`shrink-0 flex items-center gap-2.5 px-3 py-1.5 rounded-xl border text-left transition-all cursor-pointer ${
                isSel
                  ? "bg-cyan-500/18 border-cyan-400/45 text-white"
                  : "glass-card text-slate-200"
              }`}
            >
              <span className="text-base leading-none">{countryCodeToFlag(h.countryCode)}</span>
              <div>
                <div className="text-xs font-medium flex items-center gap-1.5">
                  <span>{h.org || h.countryName}</span>
                  {h.reputation === "suspicious" && (
                    <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                  )}
                </div>
                <div className="text-[10px] font-mono-num text-slate-400">
                  {h.ip} · {h.blocked ? "BLOQUEADO" : formatBps(h.rxBps + h.txBps)}
                </div>
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );
};
