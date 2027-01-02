import React from "react";
import {
  Bell,
  Globe2,
  Home,
  Laptop,
  Minimize2,
  Network,
  Settings,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Wifi,
} from "lucide-react";
import { useI18n } from "../i18n";
import { EngineStatus, ViewMode } from "../types/telemetry";
import { LumenVeinEmblem, LumenVeinWordmark } from "./LumenVeinBrand";

interface SidebarProps {
  viewMode: ViewMode;
  onChangeView: (view: ViewMode) => void;
  engineStatus: EngineStatus | null;
  alertCount: number;
  blockedCount: number;
  shieldBlockedCount: number;
  shieldEnabled: boolean;
  lanCount: number;
  appCount: number;
  minimizeToTray: boolean;
  trayAvailable: boolean;
  onToggleMinimizeToTray: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  viewMode,
  onChangeView,
  engineStatus,
  alertCount,
  blockedCount,
  shieldBlockedCount,
  shieldEnabled,
  lanCount,
  appCount,
  minimizeToTray,
  trayAvailable,
  onToggleMinimizeToTray,
}) => {
  const { t } = useI18n();

  const navItems: Array<{
    id: ViewMode;
    label: string;
    icon: React.ReactNode;
    badge?: number;
    badgeTone?: "cyan" | "amber" | "rose" | "indigo" | "emerald";
  }> = [
    {
      id: "home",
      label: t.navHome,
      icon: <Home className="w-[18px] h-[18px]" />,
    },
    {
      id: "topology",
      label: t.navTopology,
      icon: <Network className="w-[18px] h-[18px]" />,
    },
    {
      id: "world",
      label: t.navWorld,
      icon: <Globe2 className="w-[18px] h-[18px]" />,
    },
    {
      id: "shield",
      label: t.navShield,
      icon: <ShieldCheck className="w-[18px] h-[18px]" />,
      badge: shieldBlockedCount > 0 ? shieldBlockedCount : undefined,
      badgeTone: shieldEnabled ? "emerald" : "amber",
    },
    {
      id: "apps",
      label: t.navApps,
      icon: <Shield className="w-[18px] h-[18px]" />,
      badge: blockedCount > 0 ? blockedCount : appCount,
      badgeTone: blockedCount > 0 ? "rose" : "cyan",
    },
    {
      id: "lan",
      label: t.navLan,
      icon: <Wifi className="w-[18px] h-[18px]" />,
      badge: lanCount,
      badgeTone: "indigo",
    },
    {
      id: "alerts",
      label: t.navAlerts,
      icon: <Bell className="w-[18px] h-[18px]" />,
      badge: alertCount,
      badgeTone: alertCount > 0 ? "amber" : undefined,
    },
  ];

  const mode = engineStatus?.engineMode ?? "mock";
  const modeLabel =
    mode === "live"
      ? engineStatus?.etwActive
        ? "LIVE · ETW"
        : engineStatus?.elevated
          ? "LIVE · ADMIN"
          : "LIVE"
      : mode === "partial"
        ? "PARTIAL"
        : "DEMO";
  const modeColor =
    mode === "live"
      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
      : mode === "partial"
        ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
        : "bg-cyan-500/15 text-cyan-300 border-cyan-500/30";

  return (
    <aside className="w-[74px] lg:w-[228px] shrink-0 h-full bg-[#0C0D10] border-r border-white/[0.07] flex flex-col justify-between py-4 px-2.5 lg:px-3.5 select-none z-20">
      <div>
        {/* Brand: LumenVein 3D Emblem + Custom Geometric Wordmark */}
        <div className="flex items-center gap-2.5 px-1 mb-7">
          <div className="relative w-10 h-10 shrink-0 rounded-xl shadow-[0_0_22px_rgba(34,211,238,0.22)]">
            <LumenVeinEmblem className="w-10 h-10" />
            <span className="absolute -top-0.5 -right-0.5 w-2.5 h-2.5 rounded-full bg-emerald-400 shadow-[0_0_10px_#10B981] animate-pulse-soft" />
          </div>
          <div className="hidden lg:block leading-tight min-w-0">
            <div className="flex items-center gap-1.5">
              <LumenVeinWordmark className="h-[15px] w-auto" />
              <span className="text-[9px] font-mono-num px-1.5 py-0.5 rounded bg-slate-800/80 text-slate-400 border border-slate-700/60">
                v0.8.1
              </span>
            </div>
            <div className="text-[10px] text-slate-400 mt-1 truncate">{t.tagline}</div>
          </div>
        </div>

        {/* Navigation */}
        <nav className="flex flex-col gap-1.5">
          {navItems.map((item) => {
            const active = viewMode === item.id;
            const badgeClasses =
              item.badgeTone === "rose"
                ? "bg-rose-500/20 text-rose-300 border-rose-500/30"
                : item.badgeTone === "amber"
                  ? "bg-amber-500/20 text-amber-300 border-amber-500/30"
                  : item.badgeTone === "emerald"
                    ? "bg-emerald-500/20 text-emerald-300 border-emerald-500/30"
                    : item.badgeTone === "indigo"
                      ? "bg-indigo-500/20 text-indigo-300 border-indigo-500/30"
                      : "bg-cyan-500/15 text-cyan-300 border-cyan-500/25";

            return (
              <button
                key={item.id}
                onClick={() => onChangeView(item.id)}
                title={item.label}
                className={`group relative flex items-center justify-center lg:justify-between gap-3 px-2.5 lg:px-3 py-2.5 rounded-xl text-[13px] font-medium transition-all duration-150 cursor-pointer ${
                  active
                    ? "bg-[#151820] text-[#F7F8F8] border border-white/[0.11] shadow-[0_6px_18px_rgba(0,0,0,0.42),inset_0_1px_0_rgba(255,255,255,0.07)]"
                    : "text-[#8A8F98] hover:text-[#F7F8F8] hover:bg-white/[0.04] border border-transparent"
                }`}
              >
                {active && (
                  <span className="absolute left-0 top-1/2 -translate-y-1/2 w-[3px] h-5 rounded-r-full bg-cyan-400 shadow-[0_0_10px_#22D3EE]" />
                )}
                <div className="flex items-center gap-3">
                  <span
                    className={
                      active
                        ? "text-cyan-300"
                        : "text-[#717680] group-hover:text-[#D5D9E0] transition-colors"
                    }
                  >
                    {item.icon}
                  </span>
                  <span className="hidden lg:inline">{item.label}</span>
                </div>
                {item.badge !== undefined && item.badge > 0 && (
                  <span
                    className={`hidden lg:inline-flex items-center justify-center min-w-[22px] h-5 px-1.5 text-[11px] font-mono-num rounded-full border ${badgeClasses}`}
                  >
                    {item.badge > 999 ? "999+" : item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* System Tray + Settings + Engine Status Footer */}
      <div className="space-y-2">
        <button
          onClick={onToggleMinimizeToTray}
          disabled={!trayAvailable}
          title={
            !trayAvailable
              ? t.trayTooltipUnavailable
              : minimizeToTray
                ? t.trayTooltipOn
                : t.trayTooltipOff
          }
          className={`w-full flex items-center justify-center lg:justify-between gap-2 px-2.5 py-2 rounded-xl border text-[11px] transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${
            trayAvailable && minimizeToTray
              ? "bg-cyan-500/10 border-cyan-400/25 text-cyan-200"
              : "bg-slate-900/70 border-slate-800/80 text-slate-400 hover:text-slate-200"
          }`}
        >
          <span className="flex items-center gap-2">
            <Minimize2 className="w-3.5 h-3.5 shrink-0" />
            <span className="hidden lg:inline">
              {trayAvailable ? t.minimizeToTray : t.trayUnavailable}
            </span>
          </span>
          <span
            className={`hidden lg:inline-block text-[10px] font-mono-num font-semibold ${
              trayAvailable && minimizeToTray ? "text-emerald-300" : "text-slate-500"
            }`}
          >
            {trayAvailable ? (minimizeToTray ? "ON" : "OFF") : "N/A"}
          </span>
        </button>

        {/* Settings button right below Minimize to Tray (language, about, GitHub, Buy Me a Coffee) */}
        <button
          onClick={() => onChangeView("settings")}
          title={t.navSettings}
          className={`w-full flex items-center justify-center lg:justify-between gap-2 px-2.5 py-2 rounded-xl border text-[11px] transition-colors cursor-pointer ${
            viewMode === "settings"
              ? "bg-cyan-500/14 border-cyan-400/35 text-cyan-100 shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]"
              : "bg-slate-900/70 border-slate-800/80 text-slate-400 hover:text-slate-100 hover:border-slate-700"
          }`}
        >
          <span className="flex items-center gap-2">
            <Settings
              className={`w-3.5 h-3.5 shrink-0 ${
                viewMode === "settings" ? "text-cyan-300" : ""
              }`}
            />
            <span className="hidden lg:inline">{t.navSettings}</span>
          </span>
          <span className="hidden lg:inline-block text-[10px] font-mono text-slate-500">
            ES/EN
          </span>
        </button>

        <div
          className="rounded-xl p-2.5 lg:p-3 bg-slate-900/70 border border-slate-800/80"
          title={engineStatus?.message ?? t.engineLabel}
        >
          <div className="flex items-center justify-center lg:justify-between gap-2">
            <span className="hidden lg:flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-slate-400 font-medium">
              <Laptop className="w-3.5 h-3.5 text-slate-500" />
              {t.engineLabel}
            </span>
            <span
              className={`inline-flex items-center gap-1.5 text-[10px] font-mono-num font-semibold px-2 py-0.5 rounded-full border ${modeColor}`}
            >
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  mode === "live"
                    ? "bg-emerald-400"
                    : mode === "partial"
                      ? "bg-amber-400"
                      : "bg-cyan-400"
                }`}
              />
              {modeLabel}
            </span>
          </div>

          <div className="hidden lg:grid grid-cols-2 gap-1.5 mt-2.5 text-[10px] text-slate-400">
            <StatusDot label="Sockets" on={Boolean(engineStatus?.ipHelperActive)} />
            <StatusDot label="Shield" on={shieldEnabled} />
            <StatusDot label="MMDB" on={Boolean(engineStatus?.geoipLoaded)} />
            <StatusDot label="Firewall" on={Boolean(engineStatus?.firewallReady)} />
          </div>

          {(engineStatus?.warnings?.length ?? 0) > 0 && (
            <div
              className="hidden lg:flex items-start gap-1.5 mt-2 pt-2 border-t border-amber-500/25 text-[10px] text-amber-300 leading-snug"
              title={engineStatus?.warnings?.join("\n")}
            >
              <ShieldAlert className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
              <span className="truncate">
                {engineStatus?.warnings?.length} {t.diagnosticsWarnings}
              </span>
            </div>
          )}

          {mode === "mock" && (
            <div className="hidden lg:flex items-start gap-1.5 mt-2.5 pt-2 border-t border-slate-800/80 text-[10px] text-slate-400 leading-snug">
              <ShieldAlert className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
              <span>{t.simulatorHint}</span>
            </div>
          )}
        </div>
      </div>
    </aside>
  );
};

const StatusDot: React.FC<{ label: string; on: boolean }> = ({ label, on }) => (
  <div className="flex items-center gap-1.5">
    <span
      className={`w-1.5 h-1.5 rounded-full ${
        on ? "bg-emerald-400 shadow-[0_0_6px_#10B981]" : "bg-slate-600"
      }`}
    />
    <span className={on ? "text-slate-200" : "text-slate-500"}>{label}</span>
  </div>
);
