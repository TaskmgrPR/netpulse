import React from "react";
import {
  Coffee,
  ExternalLink,
  Github,
  Globe,
  Info,
  Minimize2,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { Language, useI18n } from "../i18n";
import { EngineStatus } from "../types/telemetry";
import { LumenVeinEmblem, LumenVeinWordmark } from "./LumenVeinBrand";

const GITHUB_REPO_URL = "https://github.com/TaskmgrPR/lumenvein";
// Placeholder ready to configure whenever the user shares their real Buy Me a Coffee URL
const BUY_ME_A_COFFEE_URL = "";

interface SettingsViewProps {
  engineStatus: EngineStatus | null;
  minimizeToTray: boolean;
  trayAvailable: boolean;
  onToggleMinimizeToTray: () => void;
  splashEnabled: boolean;
  onToggleSplashEnabled: () => void;
  onPreviewSplash: () => void;
  onNotify: (msg: string) => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  engineStatus,
  minimizeToTray,
  trayAvailable,
  onToggleMinimizeToTray,
  splashEnabled,
  onToggleSplashEnabled,
  onPreviewSplash,
  onNotify,
}) => {
  const { lang, setLang, t } = useI18n();

  const openExternal = (url: string) => {
    window.open(url, "_blank", "noopener,noreferrer");
  };

  const handleCoffeeClick = () => {
    if (BUY_ME_A_COFFEE_URL) {
      openExternal(BUY_ME_A_COFFEE_URL);
    } else {
      onNotify(t.coffeeNotConfiguredToast);
    }
  };

  const engineLabel = engineStatus?.etwActive
    ? "LIVE · ETW Kernel (Windows)"
    : engineStatus?.engineMode === "live"
      ? "LIVE · Admin / Root"
      : engineStatus?.engineMode === "partial"
        ? "PARTIAL (Standard)"
        : "DEMO Simulator";

  const langOptions: Array<{ id: Language; label: string; native: string }> = [
    { id: "es", label: "Español", native: "ES" },
    { id: "en", label: "English", native: "EN" },
  ];

  return (
    <div className="h-full w-full overflow-y-auto p-5 lg:p-7 space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
        <div>
          <h2 className="text-lg font-semibold text-white tracking-tight">
            {t.settingsTitle}
          </h2>
          <p className="text-xs text-slate-400 mt-1">{t.settingsSubtitle}</p>
        </div>

        <div className="flex items-center gap-3 px-3.5 py-2 rounded-xl bg-slate-900/80 border border-cyan-400/20">
          <LumenVeinEmblem className="w-9 h-9" />
          <div>
            <LumenVeinWordmark className="h-4 w-auto" />
            <div className="text-[10px] font-mono text-slate-400 mt-0.5">
              v0.7.2 · {t.tagline}
            </div>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left Column: General Preferences */}
        <div className="xl:col-span-7 space-y-4">
          <div className="rounded-2xl p-5 bg-slate-900/65 border border-slate-800/90 space-y-5">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
              <Globe className="w-4 h-4" />
              {t.sectionGeneral}
            </div>

            {/* Language Switcher */}
            <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-800/70">
              <div className="min-w-0 flex-1">
                <div className="text-sm font-medium text-slate-100">{t.languageLabel}</div>
                <div className="text-xs text-slate-400 mt-0.5">{t.languageDesc}</div>
              </div>
              <div className="inline-flex items-center p-1 rounded-xl bg-slate-950/90 border border-slate-800">
                {langOptions.map((opt) => {
                  const active = lang === opt.id;
                  return (
                    <button
                      key={opt.id}
                      onClick={() => setLang(opt.id)}
                      className={`px-3.5 py-1.5 rounded-lg text-xs font-medium transition-all cursor-pointer flex items-center gap-1.5 ${
                        active
                          ? "bg-cyan-500/20 text-cyan-200 border border-cyan-400/35 shadow-[0_0_12px_rgba(34,211,238,0.16)]"
                          : "text-slate-400 hover:text-slate-200 border border-transparent"
                      }`}
                    >
                      <span className="font-mono text-[10px] opacity-80">{opt.native}</span>
                      <span>{opt.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Startup Hero Banner Splash Toggle */}
            <div className="flex flex-wrap items-center justify-between gap-4 pb-4 border-b border-slate-800/70">
              <div className="min-w-0 flex-1">
                <div className="text-sm font-medium text-slate-100 flex items-center gap-2">
                  <Sparkles className="w-4 h-4 text-cyan-300" />
                  {t.splashLabel}
                </div>
                <div className="text-xs text-slate-400 mt-0.5">{t.splashDesc}</div>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={onPreviewSplash}
                  className="px-3 py-1.5 rounded-xl text-xs font-medium bg-slate-800/80 hover:bg-slate-800 border border-slate-700/80 text-slate-200 transition cursor-pointer"
                >
                  {t.splashPreviewBtn}
                </button>
                <button
                  onClick={onToggleSplashEnabled}
                  className={`px-3.5 py-1.5 rounded-xl text-xs font-mono font-semibold border transition cursor-pointer ${
                    splashEnabled
                      ? "bg-emerald-500/15 border-emerald-400/35 text-emerald-300"
                      : "bg-slate-900 border-slate-700 text-slate-400"
                  }`}
                >
                  {splashEnabled ? "ON" : "OFF"}
                </button>
              </div>
            </div>

            {/* Minimize to Tray Toggle */}
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0 flex-1">
                <div className="text-sm font-medium text-slate-100 flex items-center gap-2">
                  <Minimize2 className="w-4 h-4 text-cyan-300" />
                  {t.traySettingLabel}
                </div>
                <div className="text-xs text-slate-400 mt-0.5">{t.traySettingDesc}</div>
              </div>
              <button
                onClick={onToggleMinimizeToTray}
                disabled={!trayAvailable}
                className={`px-3.5 py-1.5 rounded-xl text-xs font-mono font-semibold border transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${
                  trayAvailable && minimizeToTray
                    ? "bg-emerald-500/15 border-emerald-400/35 text-emerald-300"
                    : "bg-slate-900 border-slate-700 text-slate-400"
                }`}
              >
                {trayAvailable ? (minimizeToTray ? "ON" : "OFF") : "N/A"}
              </button>
            </div>
          </div>

          {/* GitHub + Buy Me a Coffee Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {/* GitHub Card */}
            <div className="rounded-2xl p-5 bg-slate-900/65 border border-slate-800/90 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-center gap-2.5 text-sm font-semibold text-white">
                  <div className="w-8 h-8 rounded-xl bg-slate-800 border border-slate-700 flex items-center justify-center">
                    <Github className="w-4 h-4 text-slate-200" />
                  </div>
                  {t.githubCardTitle}
                </div>
                <p className="text-xs text-slate-400 mt-2.5 leading-relaxed">
                  {t.githubCardDesc}
                </p>
              </div>
              <button
                onClick={() => openExternal(GITHUB_REPO_URL)}
                className="w-full flex items-center justify-center gap-2 px-3.5 py-2 rounded-xl text-xs font-medium bg-slate-800 hover:bg-slate-700/90 border border-slate-700 text-slate-100 transition cursor-pointer"
              >
                <span>{t.openGithub}</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* Buy Me a Coffee Card */}
            <div className="rounded-2xl p-5 bg-gradient-to-br from-amber-500/10 via-slate-900/75 to-slate-900/80 border border-amber-400/25 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 text-sm font-semibold text-amber-100">
                    <div className="w-8 h-8 rounded-xl bg-amber-500/15 border border-amber-400/30 flex items-center justify-center">
                      <Coffee className="w-4 h-4 text-amber-300" />
                    </div>
                    {t.coffeeTitle}
                  </div>
                </div>
                {!BUY_ME_A_COFFEE_URL && (
                  <span className="inline-block mt-2 px-2 py-0.5 rounded-full text-[10px] font-mono bg-amber-500/15 text-amber-200 border border-amber-400/30">
                    {t.coffeeBadge}
                  </span>
                )}
                <p className="text-xs text-slate-300/85 mt-2 leading-relaxed">
                  {t.coffeeDesc}
                </p>
              </div>
              <button
                onClick={handleCoffeeClick}
                className="w-full flex items-center justify-center gap-2 px-3.5 py-2 rounded-xl text-xs font-semibold bg-amber-400/20 hover:bg-amber-400/30 border border-amber-400/40 text-amber-200 transition cursor-pointer"
              >
                <Coffee className="w-3.5 h-3.5" />
                <span>{t.coffeeBtn}</span>
              </button>
            </div>
          </div>
        </div>

        {/* Right Column: Program Info */}
        <div className="xl:col-span-5">
          <div className="rounded-2xl p-5 bg-slate-900/65 border border-slate-800/90 space-y-4">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-cyan-300">
              <Info className="w-4 h-4" />
              {t.sectionAbout}
            </div>

            <div className="space-y-2.5 text-xs">
              <InfoRow label={t.aboutVersion} value="v0.7.2 (Beta)" mono />
              <InfoRow label={t.aboutEngine} value={engineLabel} mono />
              <InfoRow label={t.aboutPrivacy} value={t.aboutPrivacyVal} />
              <InfoRow label={t.aboutLicense} value="MIT Open Source" mono />
              <InfoRow label={t.aboutAuthor} value="TaskmgrPR" mono />
            </div>

            <div className="pt-3 border-t border-slate-800/80 flex items-start gap-2.5 text-xs text-slate-400 leading-relaxed">
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              <span>
                {lang === "es"
                  ? "LumenVein funciona 100% en tu equipo: Windows COM Firewall nativo, ETW Kernel, Linux nftables, GeoIP offline y Escudo DNS local."
                  : "LumenVein runs 100% locally on your machine: native Windows COM Firewall, ETW Kernel, Linux nftables, offline GeoIP, and local DNS Shield."}
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

const InfoRow: React.FC<{ label: string; value: string; mono?: boolean }> = ({
  label,
  value,
  mono,
}) => (
  <div className="flex items-center justify-between gap-3 py-2 border-b border-slate-800/60 last:border-b-0">
    <span className="text-slate-400">{label}</span>
    <span className={`text-slate-100 text-right ${mono ? "font-mono" : ""}`}>{value}</span>
  </div>
);
