import React, { useMemo, useRef, useState } from "react";
import { Crosshair, Globe2, Lock, Minus, Plus, ShieldAlert, Sparkles } from "lucide-react";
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

// Project (lat, lon) onto 1000 x 500 tactical SVG canvas
function project(lat: number, lon: number): { x: number; y: number } {
  const x = ((lon + 180) / 360) * 1000;
  const y = ((90 - lat) / 180) * 500;
  return { x, y };
}

// 100% offline approximate local origin inferred from OS timezone (zero network requests)
function inferOfflineOrigin(): { lat: number; lon: number; label: string } {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    const tzTable: Record<string, { lat: number; lon: number; label: string }> = {
      "America/Puerto_Rico": { lat: 18.46, lon: -66.11, label: "PR" },
      "America/Santo_Domingo": { lat: 18.48, lon: -69.93, label: "DO" },
      "America/New_York": { lat: 40.71, lon: -74.01, label: "US-E" },
      "America/Chicago": { lat: 41.88, lon: -87.63, label: "US-C" },
      "America/Denver": { lat: 39.74, lon: -104.99, label: "US-M" },
      "America/Los_Angeles": { lat: 34.05, lon: -118.24, label: "US-W" },
      "America/Mexico_City": { lat: 19.43, lon: -99.13, label: "MX" },
      "America/Bogota": { lat: 4.71, lon: -74.07, label: "CO" },
      "America/Lima": { lat: -12.05, lon: -77.04, label: "PE" },
      "America/Santiago": { lat: -33.45, lon: -70.66, label: "CL" },
      "America/Argentina/Buenos_Aires": { lat: -34.6, lon: -58.38, label: "AR" },
      "America/Sao_Paulo": { lat: -23.55, lon: -46.63, label: "BR" },
      "Europe/Madrid": { lat: 40.42, lon: -3.7, label: "ES" },
      "Europe/London": { lat: 51.51, lon: -0.13, label: "GB" },
      "Europe/Paris": { lat: 48.86, lon: 2.35, label: "FR" },
      "Europe/Berlin": { lat: 52.52, lon: 13.4, label: "DE" },
      "Asia/Tokyo": { lat: 35.68, lon: 139.65, label: "JP" },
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
  return { lat: 18.46, lon: -66.11, label: "LOCAL" };
}

// Stylized offline dark continent silhouettes (zero external tile dependencies)
const CONTINENT_PATHS = [
  // North America
  "M 85 110 L 140 82 L 210 78 L 265 98 L 295 135 L 270 175 L 238 205 L 215 232 L 230 250 L 208 260 L 185 235 L 160 198 L 130 165 L 98 145 Z",
  // Caribbean Islands
  "M 278 214 L 296 218 L 294 224 L 276 220 Z",
  "M 306 222 L 320 223 L 320 228 L 306 227 Z",
  // South America
  "M 248 265 L 288 268 L 328 302 L 345 342 L 322 390 L 294 438 L 274 446 L 262 408 L 254 358 L 240 315 Z",
  // Greenland
  "M 318 46 L 372 42 L 392 70 L 368 96 L 332 94 L 315 72 Z",
  // Europe
  "M 455 102 L 495 86 L 545 84 L 580 100 L 585 136 L 548 154 L 512 158 L 480 152 L 456 135 Z",
  // UK & Ireland
  "M 472 106 L 484 104 L 486 122 L 474 124 Z",
  // Africa
  "M 462 178 L 518 172 L 568 188 L 598 228 L 592 282 L 568 338 L 542 384 L 514 382 L 496 330 L 485 276 L 452 246 L 448 206 Z",
  // Asia
  "M 584 94 L 668 78 L 765 82 L 852 104 L 875 142 L 842 185 L 802 212 L 758 232 L 716 246 L 680 220 L 642 214 L 605 186 L 582 146 Z",
  // Japan / Islands
  "M 862 152 L 882 148 L 888 174 L 868 186 Z",
  // SE Asia / Indonesia
  "M 772 258 L 826 266 L 855 282 L 814 288 L 768 276 Z",
  // Australia
  "M 786 322 L 852 316 L 892 346 L 886 392 L 842 406 L 792 386 L 778 352 Z",
];

interface PositionedHost {
  host: RemoteHostNode;
  anchorX: number;
  anchorY: number;
  x: number;
  y: number;
  wasSpread: boolean;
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

  // Camera state in SVG viewBox coordinates (zoom 1x -> 8x)
  const [zoom, setZoom] = useState<number>(1.0);
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [spreadEnabled, setSpreadEnabled] = useState<boolean>(true);
  const [hoveredHostId, setHoveredHostId] = useState<string | null>(null);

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
    return { ...project(lat, lon), code };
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

  // Anti-collision golden-angle spiderfy spreading for co-located hosts
  const positionedHosts = useMemo<PositionedHost[]>(() => {
    const buckets = new Map<string, RemoteHostNode[]>();
    for (const h of hosts) {
      if (h.lat === undefined || h.lon === undefined) continue;
      const p = project(h.lat, h.lon);
      // Group points within ~10 SVG units (~3.6 degrees) into the same cluster
      const key = `${Math.round(p.x / 10)}:${Math.round(p.y / 10)}`;
      const arr = buckets.get(key) ?? [];
      arr.push(h);
      buckets.set(key, arr);
    }

    const out: PositionedHost[] = [];
    const goldenAngle = 2.399963229728653; // ~137.5°
    // Spread radius shrinks gently in world units as you zoom in so screen spacing stays clean
    const scaleFactor = 1 / Math.pow(zoom, 0.52);

    for (const group of buckets.values()) {
      // Deterministic ordering by IP so nodes never jump around between 1 Hz ticks
      group.sort((a, b) => a.ip.localeCompare(b.ip));

      group.forEach((h, idx) => {
        const anchor = project(h.lat!, h.lon!);
        if (!spreadEnabled || group.length === 1) {
          out.push({
            host: h,
            anchorX: anchor.x,
            anchorY: anchor.y,
            x: anchor.x,
            y: anchor.y,
            wasSpread: false,
          });
          return;
        }

        const radius = (12 + Math.sqrt(idx + 1) * 11.5) * scaleFactor;
        const angle = idx * goldenAngle - Math.PI / 2;
        const x = Math.min(985, Math.max(15, anchor.x + Math.cos(angle) * radius));
        const y = Math.min(485, Math.max(15, anchor.y + Math.sin(angle) * radius));

        out.push({
          host: h,
          anchorX: anchor.x,
          anchorY: anchor.y,
          x,
          y,
          wasSpread: true,
        });
      });
    }

    return out;
  }, [hosts, spreadEnabled, zoom]);

  const selectedRemoteId = selected?.kind === "remote" ? selected.id : null;

  // Compute clamped SVG viewBox from pan & zoom
  const vbW = 1000 / zoom;
  const vbH = 500 / zoom;
  const vbX = Math.max(-120, Math.min(1000 - vbW + 120, (1000 - vbW) / 2 - pan.x));
  const vbY = Math.max(-80, Math.min(500 - vbH + 80, (500 - vbH) / 2 - pan.y));

  // Inverse scale for crisp strokes, dots & labels at any zoom level
  const invScale = 1 / Math.pow(zoom, 0.72);

  const handleWheel = (e: React.WheelEvent<SVGSVGElement>) => {
    e.preventDefault();
    const svg = svgRef.current;
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    const relX = (e.clientX - rect.left) / rect.width;
    const relY = (e.clientY - rect.top) / rect.height;

    const factor = e.deltaY < 0 ? 1.25 : 0.8;
    const nextZoom = Math.min(8, Math.max(1, zoom * factor));
    if (nextZoom === zoom) return;

    // Keep point under mouse cursor stationary while zooming
    const worldX = vbX + relX * vbW;
    const worldY = vbY + relY * vbH;
    const nextVbW = 1000 / nextZoom;
    const nextVbH = 500 / nextZoom;
    const nextVbX = worldX - relX * nextVbW;
    const nextVbY = worldY - relY * nextVbH;

    setZoom(nextZoom);
    if (nextZoom <= 1.01) {
      setPan({ x: 0, y: 0 });
    } else {
      setPan({
        x: (1000 - nextVbW) / 2 - nextVbX,
        y: (500 - nextVbH) / 2 - nextVbY,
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
    const next = Math.min(8, Math.max(1, zoom * mult));
    setZoom(next);
    if (next <= 1.01) setPan({ x: 0, y: 0 });
  };

  const resetCamera = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const mmdbLoaded = Boolean(engineStatus?.geoipLoaded);

  return (
    <div className="relative w-full h-full flex flex-col bg-[#060910] overflow-hidden select-none">
      {/* Header badge (Top-Left) */}
      <div className="absolute top-3.5 left-4 z-10 flex flex-wrap items-center gap-2.5 px-3 py-1.5 rounded-xl glass-panel text-xs">
        <Globe2 className="w-4 h-4 text-cyan-400" />
        <span className="font-medium text-slate-200">Mapa Global de Conexiones</span>
        <span className="text-slate-500">·</span>
        <span className="font-mono-num text-cyan-300">{hosts.length} destinos</span>
        <span className="text-slate-500">·</span>
        <span
          className="inline-flex items-center gap-1 text-[11px] text-emerald-300 font-medium"
          title={
            mmdbLoaded
              ? "Usando base local MaxMind/DB-IP .mmdb (100% offline, cero fugas de IP)"
              : "100% Offline con base integrada de prefijos. Opcional: coloca GeoLite2-City.mmdb en %APPDATA%\\NetPulse\\geoip\\ o ~/.config/netpulse/geoip/ para precision por ciudad."
          }
        >
          <Lock className="w-3 h-3" />
          {mmdbLoaded ? "100% Offline · MMDB" : "100% Offline · Prefix DB"}
        </span>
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
          onClick={() => adjustZoom(0.75)}
          title="Alejar mapa"
          className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800/80 cursor-pointer"
        >
          <Minus className="w-3.5 h-3.5" />
        </button>
        <span className="font-mono-num text-[11px] text-slate-200 min-w-[44px] text-center">
          {Math.round(zoom * 100)}%
        </span>
        <button
          onClick={() => adjustZoom(1.35)}
          title="Acercar mapa (rueda del mouse)"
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

      {/* Main Interactive Zoom/Pan SVG Map */}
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
          onMouseLeave={handleMouseUp}
        >
          <defs>
            <radialGradient id="worldGlow" cx="50%" cy="50%" r="55%">
              <stop offset="0%" stopColor="#0E1A30" stopOpacity="0.9" />
              <stop offset="100%" stopColor="#060910" stopOpacity="0" />
            </radialGradient>
            <filter id="neonBlur" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="2.2" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          <rect x="-200" y="-120" width="1400" height="740" fill="url(#worldGlow)" />

          {/* Graticule grid */}
          {[50, 100, 150, 200, 250, 300, 350, 400, 450].map((y) => (
            <line
              key={`lat-${y}`}
              x1={0}
              y1={y}
              x2={1000}
              y2={y}
              stroke="rgba(148,163,184,0.06)"
              strokeWidth={0.8 * invScale}
              strokeDasharray={y === 250 ? `${4 * invScale} ${4 * invScale}` : `${2 * invScale} ${6 * invScale}`}
            />
          ))}
          {[125, 250, 375, 500, 625, 750, 875].map((x) => (
            <line
              key={`lon-${x}`}
              x1={x}
              y1={0}
              x2={x}
              y2={500}
              stroke="rgba(148,163,184,0.055)"
              strokeWidth={0.8 * invScale}
              strokeDasharray={`${2 * invScale} ${6 * invScale}`}
            />
          ))}

          {/* Continents */}
          <g>
            {CONTINENT_PATHS.map((d, i) => (
              <path
                key={i}
                d={d}
                fill="#11192A"
                stroke="rgba(56, 189, 248, 0.24)"
                strokeWidth={1.1 * invScale}
              />
            ))}
          </g>

          {/* Curved GeoIP Arcs */}
          {positionedHosts.map(({ host: h, x, y, anchorX, anchorY, wasSpread }) => {
            const mx = (origin.x + x) / 2;
            const dist = Math.hypot(x - origin.x, y - origin.y);
            const my = Math.min(origin.y, y) - Math.min(95, dist * 0.25);
            const pathD = `M ${origin.x} ${origin.y} Q ${mx} ${my} ${x} ${y}`;
            const isSel = selectedRemoteId === h.id || hoveredHostId === h.id;
            const hasFocus = Boolean(selectedRemoteId || hoveredHostId);
            const strokeColor = h.blocked
              ? "#F43F5E"
              : h.reputation === "suspicious"
                ? "#F59E0B"
                : "#22D3EE";

            return (
              <g key={`arc-${h.id}`}>
                {/* Subtle stem line to true geographic city anchor when spread */}
                {wasSpread && (
                  <line
                    x1={anchorX}
                    y1={anchorY}
                    x2={x}
                    y2={y}
                    stroke="rgba(148, 163, 184, 0.28)"
                    strokeWidth={0.8 * invScale}
                    strokeDasharray={`${2 * invScale} ${2 * invScale}`}
                  />
                )}
                <path
                  d={pathD}
                  fill="none"
                  stroke={strokeColor}
                  strokeOpacity={isSel ? 0.95 : hasFocus ? 0.16 : 0.42}
                  strokeWidth={(isSel ? 2.4 : 1.25) * invScale}
                  strokeDasharray={h.blocked ? `${5 * invScale} ${4 * invScale}` : undefined}
                />
                {!h.blocked && h.rxBps + h.txBps > 0 && (!hasFocus || isSel) && (
                  <circle r={2.6 * invScale} fill="#67E8F9">
                    <animateMotion dur="2.8s" repeatCount="indefinite" path={pathD} />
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
            <circle cx={origin.x} cy={origin.y} r={12 * invScale} fill="rgba(16,185,129,0.22)" />
            <circle
              cx={origin.x}
              cy={origin.y}
              r={5 * invScale}
              fill="#10B981"
              stroke="#ECFDF5"
              strokeWidth={1.4 * invScale}
            />
            <text
              x={origin.x}
              y={origin.y + 15 * invScale}
              textAnchor="middle"
              fill="#A7F3D0"
              fontSize={9.5 * invScale}
              fontFamily="JetBrains Mono, monospace"
            >
              TU PC ({origin.code})
            </text>
          </g>

          {/* Remote Host Nodes */}
          {positionedHosts.map(({ host: h, x, y }, idx) => {
            const isSel = selectedRemoteId === h.id;
            const isHov = hoveredHostId === h.id;
            const isFocused = isSel || isHov;
            const dotColor = h.blocked
              ? "#F43F5E"
              : h.reputation === "suspicious"
                ? "#F59E0B"
                : "#38BDF8";

            // Show all labels when zoomed > 1.7x, or focused, or top 10 busiest at 1x
            const showLabel = isFocused || zoom >= 1.7 || idx < 10;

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
                  r={(isFocused ? 13 : 8.5) * invScale}
                  fill={dotColor}
                  fillOpacity={isFocused ? 0.34 : 0.16}
                />
                <circle
                  cx={x}
                  cy={y}
                  r={(isFocused ? 5.2 : 3.8) * invScale}
                  fill={dotColor}
                  stroke="#F8FAFC"
                  strokeWidth={(isFocused ? 1.6 : 0.9) * invScale}
                />
                {showLabel && (
                  <g pointerEvents="none">
                    <text
                      x={x}
                      y={y - 8 * invScale}
                      textAnchor="middle"
                      fill={isFocused ? "#FFFFFF" : "#CBD5E1"}
                      fontSize={(isFocused ? 10.5 : 9) * invScale}
                      fontFamily="Inter, sans-serif"
                      fontWeight={isFocused ? "600" : "500"}
                    >
                      {h.org?.split(" ")[0] || shortenHostname(h.hostname, h.ip)}
                    </text>
                    {(isFocused || zoom >= 2.4) && (
                      <text
                        x={x}
                        y={y + 12 * invScale}
                        textAnchor="middle"
                        fill="#94A3B8"
                        fontSize={8 * invScale}
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {h.ip}
                      </text>
                    )}
                  </g>
                )}
              </g>
            );
          })}
        </svg>

        {/* Subtle zoom hint */}
        <div className="pointer-events-none absolute bottom-2 left-4 text-[10px] text-slate-500">
          Rueda del mouse para hacer zoom · Arrastra para mover · Clic en cualquier nodo para inspeccionar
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
                // Gently focus camera onto this host if zoomed or on click
                if (h.lat !== undefined && h.lon !== undefined) {
                  const p = project(h.lat, h.lon);
                  const targetZoom = Math.max(zoom, 2.4);
                  setZoom(targetZoom);
                  setPan({ x: 500 - p.x, y: 250 - p.y });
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
