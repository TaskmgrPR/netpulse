import React, { useMemo, useRef, useState } from "react";
import { Crosshair, Globe2, Lock, Minus, Plus, ShieldAlert, Sparkles } from "lucide-react";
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

function projectLonLat(lon: number, lat: number): { x: number; y: number } {
  const pt = PROJECTION([lon, lat]);
  if (!pt) return { x: MAP_W / 2, y: MAP_H / 2 };
  return { x: pt[0], y: pt[1] };
}

// Build a true geodesic great-circle path between origin & remote host on Natural Earth projection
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
    // Blend the last 25% smoothly into the spiderfy-separated marker position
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
  // Break path cleanly if crossing antimeridian (large horizontal jump)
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

// 100% offline approximate local origin inferred from OS timezone (zero network requests)
function inferOfflineOrigin(): { lat: number; lon: number; label: string } {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    const tzTable: Record<string, { lat: number; lon: number; label: string }> = {
      "America/Puerto_Rico": { lat: 18.4655, lon: -66.1057, label: "PR" },
      "America/Santo_Domingo": { lat: 18.4861, lon: -69.9312, label: "DO" },
      "America/New_York": { lat: 40.7128, lon: -74.006, label: "US-E" },
      "America/Chicago": { lat: 41.8781, lon: -87.6298, label: "US-C" },
      "America/Denver": { lat: 39.7392, lon: -104.9903, label: "US-M" },
      "America/Los_Angeles": { lat: 34.0522, lon: -118.2437, label: "US-W" },
      "America/Mexico_City": { lat: 19.4326, lon: -99.1332, label: "MX" },
      "America/Bogota": { lat: 4.711, lon: -74.0721, label: "CO" },
      "America/Lima": { lat: -12.0464, lon: -77.0428, label: "PE" },
      "America/Santiago": { lat: -33.4489, lon: -70.6693, label: "CL" },
      "America/Argentina/Buenos_Aires": { lat: -34.6037, lon: -58.3816, label: "AR" },
      "America/Sao_Paulo": { lat: -23.5505, lon: -46.6333, label: "BR" },
      "Europe/Madrid": { lat: 40.4168, lon: -3.7038, label: "ES" },
      "Europe/London": { lat: 51.5072, lon: -0.1276, label: "GB" },
      "Europe/Paris": { lat: 48.8566, lon: 2.3522, label: "FR" },
      "Europe/Berlin": { lat: 52.52, lon: 13.405, label: "DE" },
      "Asia/Tokyo": { lat: 35.6762, lon: 139.6503, label: "JP" },
    };
    if (tzTable[tz]) return tzTable[tz];
    if (tz.startsWith("Europe/")) return { lat: 48.86, lon: 8.68, label: "EU" };
    if (tz.startsWith("Asia/")) return { lat: 35.68, lon: 115.0, label: "AS" };
    if (tz.startsWith("America/")) {
      const offsetHrs = -new Date().getTimezoneOffset() / 60;
      const lon = Math.max(-125, Math.min(-45, offsetHrs * 15));
      return { lat: 24, lon, label: "LOCAL" };
    }
  } catch {
    // ignore
  }
  return { lat: 18.4655, lon: -66.1057, label: "PR" };
}

// Match GeoIP countryName to Natural Earth feature names for active country glow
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

  // Camera state in SVG viewBox coordinates (zoom 1x -> 12x!)
  const [zoom, setZoom] = useState<number>(1.0);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [spreadEnabled, setSpreadEnabled] = useState<boolean>(true);
  const [hoveredHostId, setHoveredHostId] = useState<string | null>(null);
  const [hoveredCountry, setHoveredCountry] = useState<string | null>(null);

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

  const offlineOrigin = useMemo(() => inferOfflineOrigin(), []);

  const origin = useMemo(() => {
    const lat = snapshot?.localHost.lat ?? offlineOrigin.lat;
    const lon = snapshot?.localHost.lon ?? offlineOrigin.lon;
    const code = snapshot?.localHost.countryCode ?? offlineOrigin.label;
    return { ...projectLonLat(lon, lat), lat, lon, code };
  }, [snapshot, offlineOrigin]);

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

  // Highlight countries that have active connections on the Natural Earth map!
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

  // Anti-collision golden-angle spiderfy spreading + true geodesic curves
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

  // Inverse scale for crisp strokes, dots & labels at any zoom up to 1200%
  const invScale = 1 / Math.pow(zoom, 0.78);

  const handleWheel = (e: React.WheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    const svg = svgRef.current;
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    const relX = (e.clientX - rect.left) / rect.width;
    const relY = (e.clientY - rect.top) / rect.height;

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
    const dxWorld = (dxPx / rect.width) * vbW;
    const dyWorld = (dyPx / rect.height) * vbH;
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
    <div className="relative w-full h-full flex flex-col bg-[#05080F] overflow-hidden select-none">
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
              : "100% Offline con base integrada de prefijos. Coloca GeoLite2-City.mmdb en %APPDATA%\\NetPulse\\geoip\\ o ~/.config/netpulse/geoip/ para precision exacta por ciudad."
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

      {/* Zoom & Declutter Controls (Top-Right) */}
      <div className="absolute top-3.5 right-4 z-10 flex items-center gap-1.5 glass-panel rounded-xl p-1.5">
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

      {/* Main Interactive Zoom/Pan Natural Earth SVG Map */}
      <div className="flex-1 relative overflow-hidden">
        <svg
          ref={svgRef}
          viewBox={`${vbX.toFixed(2)} ${vbY.toFixed(2)} ${vbW.toFixed(2)} ${vbH.toFixed(2)}`}
          className={`w-full h-full block ${
            dragRef.current.active ? "cursor-grabbing" : "cursor-grab"
          }`}
          preserveAspectRatio="xMidYMid meet"
          onWheel={handleWheel}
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
              <stop offset="0%" stopColor="#0C172B" />
              <stop offset="70%" stopColor="#070D19" />
              <stop offset="100%" stopColor="#04070D" />
            </radialGradient>
          </defs>

          {/* Globe Ocean Sphere */}
          <path
            d={SPHERE_PATH}
            fill="url(#oceanGrad)"
            stroke="rgba(56, 189, 248, 0.22)"
            strokeWidth={0.9 * invScale}
          />

          {/* Real Latitude / Longitude Graticule */}
          <path
            d={GRATICULE_PATH}
            fill="none"
            stroke="rgba(148, 163, 184, 0.08)"
            strokeWidth={0.55 * invScale}
          />

          {/* Real Natural Earth 1:50m Countries & Coastlines */}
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
                      ? "rgba(34, 211, 238, 0.16)"
                      : isHov
                        ? "#182742"
                        : "#10192B";
              const stroke =
                status === "blocked"
                  ? "rgba(244, 63, 94, 0.55)"
                  : status === "active"
                    ? "rgba(56, 189, 248, 0.48)"
                    : isHov
                      ? "rgba(125, 211, 252, 0.45)"
                      : "rgba(56, 189, 248, 0.19)";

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

          {/* True Geodesic Great-Circle Arcs */}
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
              if (!dragRef.current.moved) onSelect({ kind: "host" });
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
          Rueda del mouse para hacer zoom (hasta 1200%) · Arrastra para explorar · Clic en un destino para enfocar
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
