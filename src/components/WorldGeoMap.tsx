import React, { useMemo } from "react";
import { Globe2, ShieldAlert } from "lucide-react";
import { MapFilter, RemoteHostNode, SelectedEntity, TelemetrySnapshot } from "../types/telemetry";
import { countryCodeToFlag, formatBps } from "../utils/format";

interface WorldGeoMapProps {
  snapshot: TelemetrySnapshot | null;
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

// Stylized offline dark continent silhouettes (zero external tile dependencies)
const CONTINENT_PATHS = [
  // North America
  "M 85 110 L 140 82 L 210 78 L 265 98 L 295 135 L 270 175 L 238 205 L 215 232 L 230 250 L 208 260 L 185 235 L 160 198 L 130 165 L 98 145 Z",
  // South America
  "M 248 265 L 288 268 L 328 302 L 345 342 L 322 390 L 294 438 L 274 446 L 262 408 L 254 358 L 240 315 Z",
  // Greenland
  "M 318 46 L 372 42 L 392 70 L 368 96 L 332 94 L 315 72 Z",
  // Europe
  "M 455 102 L 495 86 L 545 84 L 580 100 L 585 136 L 548 154 L 512 158 L 480 152 L 456 135 Z",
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

export const WorldGeoMap: React.FC<WorldGeoMapProps> = ({
  snapshot,
  filter,
  searchQuery,
  selected,
  onSelect,
}) => {
  const origin = useMemo(() => {
    const lat = snapshot?.localHost.lat ?? 18.4655;
    const lon = snapshot?.localHost.lon ?? -66.1057;
    return project(lat, lon);
  }, [snapshot]);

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

  const selectedRemoteId = selected?.kind === "remote" ? selected.id : null;

  return (
    <div className="relative w-full h-full flex flex-col bg-[#060910] overflow-hidden select-none">
      {/* Header badge */}
      <div className="absolute top-3.5 left-4 z-10 flex items-center gap-2.5 px-3 py-1.5 rounded-xl glass-panel text-xs">
        <Globe2 className="w-4 h-4 text-cyan-400" />
        <span className="font-medium text-slate-200">Mapa Global de Conexiones (GeoIP)</span>
        <span className="text-slate-500">·</span>
        <span className="font-mono-num text-cyan-300">{hosts.length} destinos</span>
      </div>

      {/* Main SVG Map */}
      <div className="flex-1 flex items-center justify-center p-4">
        <svg
          viewBox="0 0 1000 500"
          className="w-full h-full max-w-[1280px] max-h-[640px]"
          preserveAspectRatio="xMidYMid meet"
        >
          <defs>
            <radialGradient id="worldGlow" cx="50%" cy="50%" r="55%">
              <stop offset="0%" stopColor="#0E1A30" stopOpacity="0.9" />
              <stop offset="100%" stopColor="#060910" stopOpacity="0" />
            </radialGradient>
            <filter id="neonBlur" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="3.2" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          <rect x="0" y="0" width="1000" height="500" fill="url(#worldGlow)" />

          {/* Graticule grid */}
          {[100, 200, 250, 300, 400].map((y) => (
            <line
              key={`lat-${y}`}
              x1={0}
              y1={y}
              x2={1000}
              y2={y}
              stroke="rgba(148,163,184,0.07)"
              strokeDasharray={y === 250 ? "4 4" : "2 6"}
            />
          ))}
          {[125, 250, 375, 500, 625, 750, 875].map((x) => (
            <line
              key={`lon-${x}`}
              x1={x}
              y1={0}
              x2={x}
              y2={500}
              stroke="rgba(148,163,184,0.06)"
              strokeDasharray="2 6"
            />
          ))}

          {/* Continents */}
          <g>
            {CONTINENT_PATHS.map((d, i) => (
              <path
                key={i}
                d={d}
                fill="#11192A"
                stroke="rgba(56, 189, 248, 0.22)"
                strokeWidth="1.2"
              />
            ))}
          </g>

          {/* Curved GeoIP Arcs */}
          {hosts.map((h) => {
            if (h.lat === undefined || h.lon === undefined) return null;
            const target = project(h.lat, h.lon);
            const mx = (origin.x + target.x) / 2;
            const dist = Math.hypot(target.x - origin.x, target.y - origin.y);
            const my = Math.min(origin.y, target.y) - Math.min(110, dist * 0.28);
            const pathD = `M ${origin.x} ${origin.y} Q ${mx} ${my} ${target.x} ${target.y}`;
            const isSel = selectedRemoteId === h.id;
            const strokeColor = h.blocked
              ? "#F43F5E"
              : h.reputation === "suspicious"
                ? "#F59E0B"
                : "#22D3EE";

            return (
              <g key={`arc-${h.id}`}>
                <path
                  d={pathD}
                  fill="none"
                  stroke={strokeColor}
                  strokeOpacity={isSel ? 0.95 : 0.42}
                  strokeWidth={isSel ? 2.6 : Math.min(3, 1.1 + Math.log10(h.rxBps + 100) * 0.24)}
                  strokeDasharray={h.blocked ? "6 5" : undefined}
                  filter="url(#neonBlur)"
                />
                {!h.blocked && h.rxBps + h.txBps > 0 && (
                  <circle r="3" fill="#67E8F9" filter="url(#neonBlur)">
                    <animateMotion dur="2.6s" repeatCount="indefinite" path={pathD} />
                  </circle>
                )}
              </g>
            );
          })}

          {/* Local Origin Beacon */}
          <g
            className="cursor-pointer"
            onClick={() => onSelect({ kind: "host" })}
          >
            <circle cx={origin.x} cy={origin.y} r="13" fill="rgba(16,185,129,0.22)" />
            <circle
              cx={origin.x}
              cy={origin.y}
              r="5.5"
              fill="#10B981"
              stroke="#ECFDF5"
              strokeWidth="1.5"
              filter="url(#neonBlur)"
            />
            <text
              x={origin.x}
              y={origin.y + 18}
              textAnchor="middle"
              fill="#A7F3D0"
              fontSize="10"
              fontFamily="JetBrains Mono, monospace"
            >
              TU PC ({snapshot?.localHost.countryCode ?? "LOCAL"})
            </text>
          </g>

          {/* Remote Host Nodes */}
          {hosts.map((h) => {
            if (h.lat === undefined || h.lon === undefined) return null;
            const p = project(h.lat, h.lon);
            const isSel = selectedRemoteId === h.id;
            const dotColor = h.blocked
              ? "#F43F5E"
              : h.reputation === "suspicious"
                ? "#F59E0B"
                : "#38BDF8";

            return (
              <g
                key={h.id}
                className="cursor-pointer"
                onClick={() => onSelect({ kind: "remote", id: h.id })}
              >
                <circle
                  cx={p.x}
                  cy={p.y}
                  r={isSel ? 15 : 10}
                  fill={dotColor}
                  fillOpacity={isSel ? 0.3 : 0.16}
                />
                <circle
                  cx={p.x}
                  cy={p.y}
                  r={isSel ? 6 : 4.5}
                  fill={dotColor}
                  stroke="#F8FAFC"
                  strokeWidth={isSel ? 1.8 : 1}
                />
                <text
                  x={p.x}
                  y={p.y - 11}
                  textAnchor="middle"
                  fill={isSel ? "#FFFFFF" : "#CBD5E1"}
                  fontSize="10"
                  fontFamily="Inter, sans-serif"
                  fontWeight={isSel ? "600" : "500"}
                >
                  {h.city || h.countryCode} · {h.org?.split(" ")[0] || h.ip}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Bottom Floating Country Cards Strip */}
      <div className="px-4 pb-3 flex items-center gap-2 overflow-x-auto">
        {hosts.map((h) => {
          const isSel = selectedRemoteId === h.id;
          return (
            <button
              key={`pill-${h.id}`}
              onClick={() => onSelect({ kind: "remote", id: h.id })}
              className={`shrink-0 flex items-center gap-2.5 px-3 py-2 rounded-xl border text-left transition-all cursor-pointer ${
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
