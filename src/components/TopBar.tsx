import React from "react";
import {
  ArrowDown,
  ArrowUp,
  Pause,
  Play,
  RotateCcw,
  Search,
  ShieldBan,
  X,
} from "lucide-react";
import { useI18n } from "../i18n";
import { MapFilter, TelemetrySnapshot, ViewMode } from "../types/telemetry";
import { formatBps } from "../utils/format";

interface TopBarProps {
  snapshot: TelemetrySnapshot | null;
  viewMode: ViewMode;
  filter: MapFilter;
  onChangeFilter: (f: MapFilter) => void;
  searchQuery: string;
  onChangeSearch: (q: string) => void;
  paused: boolean;
  onTogglePause: () => void;
  onResetCamera?: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  snapshot,
  viewMode,
  filter,
  onChangeFilter,
  searchQuery,
  onChangeSearch,
  paused,
  onTogglePause,
  onResetCamera,
}) => {
  const { t } = useI18n();
  const filterOptions: Array<{ id: MapFilter; label: string }> = [
    { id: "all", label: t.filterAll },
    { id: "active", label: t.filterActive },
    { id: "remote", label: t.filterRemote },
    { id: "lan", label: t.filterLan },
    { id: "blocked", label: t.filterBlocked },
  ];

  const rx = snapshot?.totals.rxBps ?? 0;
  const tx = snapshot?.totals.txBps ?? 0;
  const activeConns = snapshot?.totals.activeConnections ?? 0;
  const blocked = snapshot?.totals.blockedCount ?? 0;

  return (
    <header className="h-[58px] shrink-0 bg-[#0C0D10] border-b border-white/[0.07] px-5 flex items-center justify-between gap-3 z-20">
      {/* Left: Live Telemetry Counters (Linear precision) */}
      <div className="flex items-center gap-3 min-w-0">
        <div className="flex items-center gap-2.5 neu-inset rounded-xl px-3 py-1.5">
          <div className="flex items-center gap-1.5">
            <ArrowDown className="w-3.5 h-3.5 text-cyan-400" />
            <span className="font-mono-num text-xs font-semibold text-[#F7F8F8] min-w-[74px]">
              {formatBps(rx)}
            </span>
          </div>
          <span className="w-px h-3.5 bg-white/[0.08]" />
          <div className="flex items-center gap-1.5">
            <ArrowUp className="w-3.5 h-3.5 text-emerald-400" />
            <span className="font-mono-num text-xs font-semibold text-emerald-300 min-w-[70px]">
              {formatBps(tx)}
            </span>
          </div>
        </div>

        <div className="hidden xl:flex items-center gap-2 text-xs text-[#8A8F98]">
          <span className="px-2.5 py-1 rounded-lg neu-inset font-mono-num">
            <strong className="text-[#F7F8F8]">{activeConns}</strong> {t.flows}
          </span>
          {blocked > 0 && (
            <span className="px-2.5 py-1 rounded-lg bg-rose-500/12 border border-rose-500/30 text-rose-300 font-mono-num flex items-center gap-1">
              <ShieldBan className="w-3.5 h-3.5" />
              {blocked} {t.blockedShort}
            </span>
          )}
        </div>
      </div>

      {/* Center: Filter pills (visible on topology/world) */}
      {(viewMode === "topology" || viewMode === "world") && (
        <div className="hidden md:flex items-center gap-1 bg-slate-900/75 p-1 rounded-xl border border-slate-800/80">
          {filterOptions.map((opt) => {
            const active = filter === opt.id;
            return (
              <button
                key={opt.id}
                onClick={() => onChangeFilter(opt.id)}
                className={`px-2.5 py-1 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                  active
                    ? "bg-cyan-500/20 text-cyan-200 border border-cyan-400/30 shadow-[0_0_12px_rgba(34,211,238,0.12)]"
                    : "text-slate-400 hover:text-slate-200 border border-transparent"
                }`}
              >
                {opt.label}
              </button>
            );
          })}
        </div>
      )}

      {/* Right: Search + Controls */}
      <div className="flex items-center gap-2">
        {viewMode !== "home" && viewMode !== "settings" && (
          <div className="relative w-44 lg:w-60">
            <Search className="w-3.5 h-3.5 text-[#5E636B] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => onChangeSearch(e.target.value)}
              placeholder={t.searchPlaceholder}
              className="w-full neu-inset focus:border-cyan-400/45 rounded-xl pl-8 pr-7 py-1.5 text-xs text-[#F7F8F8] placeholder:text-[#5E636B] outline-none transition-colors"
            />
            {searchQuery && (
              <button
                onClick={() => onChangeSearch("")}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[#8A8F98] hover:text-[#F7F8F8] cursor-pointer"
                aria-label={t.clearSearch}
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        )}

        {viewMode === "topology" && onResetCamera && (
          <button
            onClick={onResetCamera}
            title={t.resetCamera}
            className="p-2 rounded-xl neu-inset hover:border-cyan-400/35 text-[#8A8F98] hover:text-cyan-200 transition-colors cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>
        )}

        <button
          onClick={onTogglePause}
          title={paused ? t.resumeTelemetry : t.pauseTelemetry}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium border transition-all cursor-pointer ${
            paused
              ? "bg-amber-500/15 border-amber-400/35 text-amber-200"
              : "neu-inset text-[#D5D9E0] hover:border-white/[0.16] hover:text-[#F7F8F8]"
          }`}
        >
          {paused ? (
            <>
              <Play className="w-3.5 h-3.5 fill-current" />
              <span className="hidden sm:inline">{t.paused}</span>
            </>
          ) : (
            <>
              <Pause className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">{t.live}</span>
            </>
          )}
        </button>
      </div>
    </header>
  );
};
