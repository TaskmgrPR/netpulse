import React, { useMemo, useState } from "react";
import { Activity, ChevronDown, ChevronUp, AlertTriangle } from "lucide-react";
import { NetworkAlert, TrafficPoint } from "../types/telemetry";
import { formatBps, formatClockTime } from "../utils/format";

interface TrafficSparkBarProps {
  history: TrafficPoint[];
  alerts: NetworkAlert[];
  expanded: boolean;
  onToggleExpand: () => void;
  onSelectAlert?: (alert: NetworkAlert) => void;
}

export const TrafficSparkBar: React.FC<TrafficSparkBarProps> = ({
  history,
  alerts,
  expanded,
  onToggleExpand,
  onSelectAlert,
}) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const width = 960;
  const height = 108;
  const padTop = 12;
  const padBottom = 16;

  const alertById = useMemo(
    () => new Map(alerts.map((a) => [a.id, a])),
    [alerts]
  );

  const { rxPath, rxArea, txPath, txArea, maxBps, coords } = useMemo(() => {
    const pts = history.slice(-75);
    if (pts.length < 2) {
      return { rxPath: "", rxArea: "", txPath: "", txArea: "", maxBps: 1024, coords: [] as Array<{ x: number; rxY: number; txY: number; pt: TrafficPoint }> };
    }

    const peak = Math.max(
      128_000,
      ...pts.map((p) => Math.max(p.rxBps, p.txBps))
    );
    const usableH = height - padTop - padBottom;

    const c = pts.map((pt, i) => {
      const x = (i / (pts.length - 1)) * width;
      const rxY = padTop + usableH * (1 - pt.rxBps / peak);
      const txY = padTop + usableH * (1 - pt.txBps / peak);
      return { x, rxY, txY, pt };
    });

    const buildLine = (key: "rxY" | "txY") =>
      c.map((p, i) => `${i === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p[key].toFixed(1)}`).join(" ");

    const rxL = buildLine("rxY");
    const txL = buildLine("txY");
    const baseY = height - padBottom;
    return {
      rxPath: rxL,
      rxArea: `${rxL} L ${width} ${baseY} L 0 ${baseY} Z`,
      txPath: txL,
      txArea: `${txL} L ${width} ${baseY} L 0 ${baseY} Z`,
      maxBps: peak,
      coords: c,
    };
  }, [history]);

  const hovered = hoverIdx !== null ? coords[hoverIdx] : null;
  const latest = coords[coords.length - 1] ?? null;

  return (
    <div className="shrink-0 bg-[#0C0D10] border-t border-white/[0.07] z-20 transition-all">
      {/* Header strip */}
      <div className="h-9 px-4 flex items-center justify-between text-xs border-b border-white/[0.05]">
        <button
          onClick={onToggleExpand}
          className="flex items-center gap-2 text-slate-300 hover:text-white cursor-pointer"
        >
          <Activity className="w-3.5 h-3.5 text-cyan-400" />
          <span className="font-medium">Tráfico en Vivo</span>
          <span className="text-[11px] text-slate-500 font-mono-num">
            (últimos {Math.max(history.length, 1)}s · escala {formatBps(maxBps)})
          </span>
          {expanded ? (
            <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
          ) : (
            <ChevronUp className="w-3.5 h-3.5 text-slate-400" />
          )}
        </button>

        <div className="flex items-center gap-4 font-mono-num text-[11px]">
          {hovered ? (
            <>
              <span className="text-slate-400">
                {formatClockTime(hovered.pt.timestampMs)}
              </span>
              <span className="text-cyan-300">↓ {formatBps(hovered.pt.rxBps)}</span>
              <span className="text-emerald-300">↑ {formatBps(hovered.pt.txBps)}</span>
            </>
          ) : latest ? (
            <>
              <span className="text-cyan-300">↓ {formatBps(latest.pt.rxBps)}</span>
              <span className="text-emerald-300">↑ {formatBps(latest.pt.txBps)}</span>
            </>
          ) : null}
        </div>
      </div>

      {/* Collapsible Graph Canvas */}
      {expanded && (
        <div
          className="relative h-[112px] w-full px-2 py-1"
          onMouseLeave={() => setHoverIdx(null)}
        >
          <svg
            viewBox={`0 0 ${width} ${height}`}
            preserveAspectRatio="none"
            className="w-full h-full block"
            onMouseMove={(e) => {
              const rect = e.currentTarget.getBoundingClientRect();
              const ratio = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
              const idx = Math.round(ratio * Math.max(0, coords.length - 1));
              setHoverIdx(idx);
            }}
          >
            <defs>
              <linearGradient id="rxAreaGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#22D3EE" stopOpacity="0.34" />
                <stop offset="100%" stopColor="#22D3EE" stopOpacity="0.01" />
              </linearGradient>
              <linearGradient id="txAreaGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#10B981" stopOpacity="0.26" />
                <stop offset="100%" stopColor="#10B981" stopOpacity="0.01" />
              </linearGradient>
            </defs>

            {/* Horizontal subtle grid lines */}
            {[0.25, 0.5, 0.75].map((r) => {
              const y = padTop + (height - padTop - padBottom) * r;
              return (
                <line
                  key={r}
                  x1={0}
                  y1={y}
                  x2={width}
                  y2={y}
                  stroke="rgba(255,255,255,0.045)"
                  strokeDasharray="3 5"
                />
              );
            })}

            {/* Download Area & Line */}
            {rxArea && <path d={rxArea} fill="url(#rxAreaGrad)" />}
            {rxPath && (
              <path
                d={rxPath}
                fill="none"
                stroke="#22D3EE"
                strokeWidth="2"
                strokeLinejoin="round"
              />
            )}

            {/* Upload Area & Line */}
            {txArea && <path d={txArea} fill="url(#txAreaGrad)" />}
            {txPath && (
              <path
                d={txPath}
                fill="none"
                stroke="#10B981"
                strokeWidth="1.6"
                strokeLinejoin="round"
              />
            )}

            {/* GlassWire-style Alert Pins on timeline */}
            {coords.map((c, i) => {
              if (!c.pt.alertId) return null;
              const alert = alertById.get(c.pt.alertId);
              return (
                <g
                  key={`pin-${i}`}
                  className="cursor-pointer"
                  onClick={() => alert && onSelectAlert?.(alert)}
                >
                  <line
                    x1={c.x}
                    y1={padTop}
                    x2={c.x}
                    y2={height - padBottom}
                    stroke="rgba(245, 158, 11, 0.5)"
                    strokeDasharray="2 2"
                  />
                  <circle cx={c.x} cy={c.rxY} r="4.5" fill="#F59E0B" stroke="#08090A" strokeWidth="1.5" />
                </g>
              );
            })}

            {/* Hover crosshair */}
            {hovered && (
              <g>
                <line
                  x1={hovered.x}
                  y1={padTop}
                  x2={hovered.x}
                  y2={height - padBottom}
                  stroke="rgba(226, 232, 240, 0.35)"
                  strokeWidth="1"
                />
                <circle cx={hovered.x} cy={hovered.rxY} r="4" fill="#22D3EE" stroke="#08090A" strokeWidth="1.5" />
                <circle cx={hovered.x} cy={hovered.txY} r="3.5" fill="#10B981" stroke="#08090A" strokeWidth="1.5" />
              </g>
            )}
          </svg>

          {alerts.length > 0 && (
            <div className="pointer-events-none absolute top-2 left-4 flex items-center gap-1.5 text-[10px] text-amber-300/80">
              <AlertTriangle className="w-3 h-3" />
              <span>{alerts[0].title}</span>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
