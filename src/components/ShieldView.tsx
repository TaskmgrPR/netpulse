import React, { useState } from "react";
import {
  Activity,
  Ban,
  FlaskConical,
  FolderOpen,
  Info,
  Lock,
  Plus,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from "lucide-react";
import { useI18n } from "../i18n";
import { ShieldCategories, ShieldStatus } from "../types/telemetry";
import { formatClockTime } from "../utils/format";
import { NumberOdometer } from "./NumberOdometer";

interface ShieldViewProps {
  status: ShieldStatus | null;
  toggling: boolean;
  restoringDns: boolean;
  reloadingLists: boolean;
  onToggleEnabled: (enabled: boolean) => void;
  onRestoreSystemDns: () => void;
  onUpdateCategories: (categories: ShieldCategories) => void;
  onAddCustomDomain: (domain: string) => Promise<void>;
  onRemoveCustomDomain: (domain: string) => Promise<void>;
  onReloadBlocklists: () => void;
  onResetStats: () => void;
  onTestBlock: () => void;
}

const CATEGORY_META: Array<{
  key: keyof ShieldCategories;
  labelEs: string;
  labelEn: string;
  descEs: string;
  descEn: string;
  tone: string;
  countKey: keyof ShieldStatus["categoryCounts"];
}> = [
  {
    key: "malwarePhishing",
    labelEs: "Malware, Criptomineros & Phishing",
    labelEn: "Malware, Cryptominers & Phishing",
    descEs: "Bloquea mineros web, instaladores PUP/adware y dominios de suplantación.",
    descEn: "Blocks web miners, PUP/adware installers, and phishing domains.",
    tone: "text-rose-300",
    countKey: "malwarePhishing",
  },
  {
    key: "scamsSuspicious",
    labelEs: "Páginas Raras, Pop-Unders & IP Loggers",
    labelEn: "Shady Sites, Pop-Unders & IP Loggers",
    descEs: "Bloquea acscdn/exosrv/popads, IP loggers (Grabify/IPLogger), malvertising y sitios falsos.",
    descEn: "Blocks pop-unders, IP loggers (Grabify/IPLogger), malvertising, and scam domains.",
    tone: "text-amber-300",
    countKey: "scamsSuspicious",
  },
  {
    key: "trackers",
    labelEs: "Trackers, Analítica & Telemetría",
    labelEn: "Trackers, Analytics & Telemetry",
    descEs: "Corta histats, cloudflareinsights, google-analytics, doubleclick, píxeles y telemetría.",
    descEn: "Cuts analytics beacons, ad exchanges, social pixels, and telemetry endpoints.",
    tone: "text-cyan-300",
    countKey: "trackers",
  },
  {
    key: "adult",
    labelEs: "Sitios para Adultos (Opcional)",
    labelEn: "Adult / NSFW Filter (Optional)",
    descEs: "Bloquea +150 portales adultos integrados + cualquier lista NSFW en blocklists/.",
    descEn: "Blocks 150+ built-in adult portals plus any local NSFW list placed in blocklists/.",
    tone: "text-purple-300",
    countKey: "adult",
  },
];

function categoryBadge(cat?: string): { label: string; cls: string } {
  switch (cat) {
    case "malware_phishing":
      return {
        label: "Malware",
        cls: "bg-rose-500/20 text-rose-300 border-rose-500/30",
      };
    case "scams_suspicious":
      return {
        label: "Página Rara",
        cls: "bg-amber-500/20 text-amber-300 border-amber-500/30",
      };
    case "trackers":
      return {
        label: "Tracker",
        cls: "bg-cyan-500/20 text-cyan-300 border-cyan-500/30",
      };
    case "adult":
      return {
        label: "Adulto",
        cls: "bg-purple-500/20 text-purple-300 border-purple-500/30",
      };
    case "imported":
      return {
        label: "Lista .txt",
        cls: "bg-emerald-500/20 text-emerald-300 border-emerald-500/30",
      };
    default:
      return {
        label: "Personalizado",
        cls: "bg-indigo-500/20 text-indigo-300 border-indigo-500/30",
      };
  }
}

export const ShieldView: React.FC<ShieldViewProps> = ({
  status,
  toggling,
  restoringDns,
  reloadingLists,
  onToggleEnabled,
  onRestoreSystemDns,
  onUpdateCategories,
  onAddCustomDomain,
  onRemoveCustomDomain,
  onReloadBlocklists,
  onResetStats,
  onTestBlock,
}) => {
  const { lang } = useI18n();
  const isEn = lang === "en";
  const [newDomain, setNewDomain] = useState("");
  const [submittingDomain, setSubmittingDomain] = useState(false);
  const [feedFilter, setFeedFilter] = useState<"all" | "blocked" | "allowed">("all");

  if (!status) {
    return (
      <div className="h-full flex items-center justify-center text-slate-400 text-sm">
        {isEn ? "Loading LumenVein Shield..." : "Cargando LumenVein Shield..."}
      </div>
    );
  }

  const totalLoadedDomains =
    status.bundledDomainCount + status.importedDomainCount + status.customDomains.length;

  const filteredQueries = status.recentQueries.filter((q) => {
    if (feedFilter === "blocked") return q.blocked;
    if (feedFilter === "allowed") return !q.blocked;
    return true;
  });

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newDomain.trim()) return;
    setSubmittingDomain(true);
    try {
      await onAddCustomDomain(newDomain.trim());
      setNewDomain("");
    } finally {
      setSubmittingDomain(false);
    }
  };

  return (
    <div className="h-full overflow-y-auto p-6">
      <div className="max-w-5xl mx-auto space-y-5">
        {status.recoveryPending && (
          <div className="p-4 rounded-2xl bg-amber-500/15 border border-amber-400/40 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <ShieldAlert className="w-5 h-5 text-amber-300 shrink-0 mt-0.5" />
              <div>
                <div className="text-xs font-semibold text-amber-200">
                  Restauración de DNS pendiente de una sesión anterior
                </div>
                <div className="text-[11px] text-amber-100/80 mt-0.5">
                  Si el PC se apagó con el Escudo activo, ejecuta LumenVein como Administrador/sudo y pulsa Restaurar DNS para devolver tu configuración original.
                </div>
              </div>
            </div>
            <button
              onClick={onRestoreSystemDns}
              disabled={toggling || restoringDns}
              className="shrink-0 px-3.5 py-2 rounded-xl text-xs font-semibold bg-amber-500/25 hover:bg-amber-500/35 border border-amber-300/45 text-amber-100 cursor-pointer disabled:opacity-50"
            >
              {restoringDns
                ? isEn
                  ? "Restoring..."
                  : "Restaurando..."
                : isEn
                  ? "Restore DNS"
                  : "Restaurar DNS"}
            </button>
          </div>
        )}

        {/* Hero Card */}
        <div className="p-5 rounded-2xl bento-card-static flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-start gap-4">
            <div
              className={`w-12 h-12 rounded-2xl flex items-center justify-center border shrink-0 ${
                status.enabled
                  ? "bg-emerald-500/20 border-emerald-400/40 text-emerald-300 shadow-[0_0_24px_rgba(16,185,129,0.25)]"
                  : "bg-slate-900 border-slate-700/80 text-slate-400"
              }`}
            >
              {status.enabled ? (
                <ShieldCheck className="w-6 h-6" />
              ) : (
                <ShieldOff className="w-6 h-6" />
              )}
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-lg font-semibold text-white">
                  {isEn
                    ? "LumenVein Shield — Local DNS Blocker"
                    : "LumenVein Shield — Bloqueador DNS Local"}
                </h2>
                <span
                  className={`text-[10px] font-mono-num font-semibold px-2 py-0.5 rounded-full border ${
                    status.enabled
                      ? "bg-emerald-500/18 text-emerald-300 border-emerald-400/35"
                      : "bg-slate-800 text-slate-400 border-slate-700"
                  }`}
                >
                  {status.enabled
                    ? status.ipv6Protected
                      ? isEn
                        ? "ACTIVE · IPv4 + IPv6"
                        : "ACTIVO · IPv4 + IPv6"
                      : isEn
                        ? "ACTIVE · 127.0.0.1:53"
                        : "ACTIVO · 127.0.0.1:53"
                    : isEn
                      ? "INACTIVE"
                      : "INACTIVO"}
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-1 max-w-2xl">
                {isEn
                  ? "Filters shady sites, pop-unders, IP loggers, trackers, and optional adult domains 100% offline with a local DNS sinkhole + anti-DoH canary."
                  : "Filtra páginas raras, pop-unders, IP loggers, trackers y sitios para adultos 100% offline con sinkhole DNS local + canary anti-DoH."}
              </p>
              <div className="flex flex-wrap items-center gap-3 mt-2 text-[11px] font-mono-num text-slate-400">
                <span className="inline-flex items-center gap-1 text-emerald-300">
                  <Lock className="w-3 h-3" /> 100% Offline
                </span>
                <span>·</span>
                <span className="inline-flex items-center gap-1">
                  <NumberOdometer
                    value={totalLoadedDomains}
                    variant="inline"
                    size="sm"
                    toneClassName="text-[#E2E6ED]"
                  />
                  <span>{isEn ? "active domains" : "dominios activos"}</span>
                </span>
                <span>·</span>
                <span className="inline-flex items-center gap-1">
                  <NumberOdometer
                    value={status.totalQueriesSeen}
                    variant="inline"
                    size="sm"
                    toneClassName="text-[#E2E6ED]"
                  />
                  <span>{isEn ? "queries seen" : "consultas vistas"}</span>
                </span>
                <span>·</span>
                <span>Upstream: {status.upstreamDns}</span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              onClick={onRestoreSystemDns}
              disabled={toggling || restoringDns}
              title={
                isEn
                  ? "Emergency DNS reset: restores original or automatic DHCP DNS and clears cache (even after a forced crash)"
                  : "Restauración de emergencia: devuelve tu DNS original o DHCP automático y vacía la caché (incluso tras un cierre brusco)"
              }
              className="px-3 py-2 rounded-xl text-xs font-medium bg-amber-500/12 border border-amber-400/35 hover:bg-amber-500/22 text-amber-200 flex items-center gap-1.5 cursor-pointer transition-colors disabled:opacity-45 disabled:cursor-not-allowed"
            >
              <RotateCcw className={`w-3.5 h-3.5 ${restoringDns ? "animate-spin" : ""}`} />
              {restoringDns
                ? isEn
                  ? "Restoring..."
                  : "Restaurando..."
                : isEn
                  ? "Restore DNS"
                  : "Restaurar DNS"}
            </button>
            <button
              onClick={onTestBlock}
              disabled={!status.enabled}
              title={
                isEn
                  ? "Send a test DNS query to verify +1 blocking"
                  : "Envía una consulta DNS de prueba para verificar el bloqueo +1"
              }
              className="px-3 py-2 rounded-xl text-xs font-medium bg-slate-900/90 border border-slate-700/80 hover:border-cyan-400/40 text-slate-200 flex items-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <FlaskConical className="w-3.5 h-3.5 text-cyan-300" />
              {isEn ? "Test (+1)" : "Probar (+1)"}
            </button>
            <button
              onClick={() => onToggleEnabled(!status.enabled)}
              disabled={toggling}
              className={`px-4 py-2 rounded-xl text-xs font-semibold border flex items-center gap-2 cursor-pointer transition-all disabled:opacity-50 ${
                status.enabled
                  ? "bg-rose-500/20 border-rose-400/40 text-rose-200 hover:bg-rose-500/30"
                  : "bg-emerald-500/22 border-emerald-400/45 text-emerald-200 hover:bg-emerald-500/32 shadow-[0_0_20px_rgba(16,185,129,0.2)]"
              }`}
            >
              <Shield className="w-4 h-4" />
              {toggling
                ? isEn
                  ? "Applying..."
                  : "Aplicando..."
                : status.enabled
                  ? isEn
                    ? "Disable Shield"
                    : "Desactivar Escudo"
                  : isEn
                    ? "Enable Shield"
                    : "Activar Escudo"}
            </button>
          </div>
        </div>

        {/* Helpful Chrome DoH Diagnostic Tip when Shield is active */}
        {status.enabled && status.totalQueriesSeen <= 3 && (
          <div className="p-3.5 rounded-2xl bg-cyan-500/10 border border-cyan-400/30 flex items-start gap-3 text-xs">
            <Info className="w-4 h-4 text-cyan-300 shrink-0 mt-0.5" />
            <div className="text-slate-200 leading-relaxed">
              <strong className="text-cyan-200">Consejo para Google Chrome / Edge:</strong> si abres
              páginas y no ves consultas aparecer en el Monitor DNS de abajo, Chrome tiene activado{" "}
              <em>DNS Seguro (DoH)</em> y se está saltando Windows. Abre{" "}
              <code className="px-1.5 py-0.5 rounded bg-slate-900 text-cyan-200">
                chrome://settings/security
              </code>{" "}
              y desactiva <strong>«Usar DNS seguro»</strong> para que todo pase por LumenVein Shield.
            </div>
          </div>
        )}

        {/* Live Counter KPI Row (Mechanical Number Odometer) */}
        <div className="grid grid-cols-2 lg:grid-cols-6 gap-3">
          <div className="col-span-2 p-4 rounded-2xl bento-card border-cyan-400/20 flex flex-col justify-between">
            <div className="flex items-center justify-between gap-2">
              <div className="text-[11px] text-[#C8CDD6] font-medium">
                {isEn ? "Blocked Today (Resets 00:00)" : "Bloqueados Hoy (Reinicio 00:00)"}
              </div>
              <button
                onClick={onResetStats}
                className="inline-flex items-center gap-1 text-[10px] text-[#8A8F98] hover:text-[#F7F8F8] cursor-pointer transition-colors"
              >
                <RotateCcw className="w-3 h-3" />
                {isEn ? "Reset" : "Reiniciar"}
              </button>
            </div>
            <div className="mt-2.5">
              <NumberOdometer
                value={status.blockedToday}
                minDigits={5}
                variant="drum"
                size="md"
                cyanAccent
              />
            </div>
            <div className="mt-2 flex items-center gap-2 text-[11px] text-[#8A8F98]">
              <span>{isEn ? "All-time total:" : "Total acumulado:"}</span>
              <NumberOdometer
                value={status.totalBlocked}
                variant="inline"
                size="sm"
                toneClassName="text-rose-300"
              />
            </div>
          </div>

          <CounterCard
            label="Malware / Phishing"
            value={status.categoryCounts.malwarePhishing}
            tone="text-rose-300"
          />
          <CounterCard
            label={isEn ? "Shady / Scams" : "Páginas Raras / Estafas"}
            value={status.categoryCounts.scamsSuspicious}
            tone="text-amber-300"
          />
          <CounterCard
            label={isEn ? "Trackers / Analytics" : "Trackers / Analítica"}
            value={status.categoryCounts.trackers}
            tone="text-cyan-300"
          />
          <CounterCard
            label={isEn ? "Custom / .txt / Adult" : "Personalizados / .txt / Adulto"}
            value={
              status.categoryCounts.custom +
              status.categoryCounts.imported +
              status.categoryCounts.adult
            }
            tone="text-indigo-300"
          />
        </div>

        {/* Middle Grid: Categories + Custom Domains & Local .txt Blocklists */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-4 rounded-2xl glass-card space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">
                {isEn ? "Protection Categories" : "Categorías de Protección"}
              </h3>
              <span className="text-[10px] text-slate-400">
                {isEn ? "Instant effect + DNS flush" : "Efecto inmediato + flush DNS"}
              </span>
            </div>

            <div className="space-y-2">
              {CATEGORY_META.map((item) => {
                const on = status.categories[item.key];
                const hits = status.categoryCounts[item.countKey];
                return (
                  <div
                    key={item.key}
                    className="p-3 rounded-xl bg-slate-900/75 border border-slate-800/80 flex items-center justify-between gap-3"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className={`text-xs font-semibold ${item.tone}`}>
                          {isEn ? item.labelEn : item.labelEs}
                        </span>
                        <span className="text-[10px] font-mono-num px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                          {hits} {isEn ? "hits" : "bloq."}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-0.5">
                        {isEn ? item.descEn : item.descEs}
                      </p>
                    </div>
                    <button
                      onClick={() =>
                        onUpdateCategories({
                          ...status.categories,
                          [item.key]: !on,
                        })
                      }
                      className={`shrink-0 w-11 h-6 rounded-full transition-colors p-0.5 cursor-pointer ${
                        on ? "bg-emerald-500/80" : "bg-slate-700"
                      }`}
                      aria-label={isEn ? item.labelEn : item.labelEs}
                    >
                      <span
                        className={`block w-5 h-5 rounded-full bg-white transition-transform ${
                          on ? "translate-x-5" : "translate-x-0"
                        }`}
                      />
                    </button>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="p-4 rounded-2xl glass-card flex flex-col justify-between gap-3">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">Tus Dominios Bloqueados</h3>
                <span className="font-mono-num text-[11px] text-slate-400">
                  {status.customDomains.length} reglas
                </span>
              </div>

              <form onSubmit={handleAdd} className="flex items-center gap-2">
                <input
                  type="text"
                  value={newDomain}
                  onChange={(e) => setNewDomain(e.target.value)}
                  placeholder="ej. acscdn.com o pagina-rara.xyz"
                  className="flex-1 bg-slate-900/90 border border-slate-700/80 focus:border-cyan-400/50 rounded-xl px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 outline-none"
                />
                <button
                  type="submit"
                  disabled={submittingDomain || !newDomain.trim()}
                  className="px-3.5 py-2 rounded-xl text-xs font-medium bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/35 text-cyan-200 flex items-center gap-1.5 cursor-pointer disabled:opacity-40"
                >
                  <Plus className="w-3.5 h-3.5" />
                  Bloquear
                </button>
              </form>

              <div className="max-h-36 overflow-y-auto space-y-1.5 pr-1">
                {status.customDomains.length === 0 ? (
                  <div className="text-xs text-slate-500 py-4 text-center border border-dashed border-slate-800 rounded-xl">
                    Añade dominios aquí o usa «Bloquear» en el Monitor DNS de abajo.
                  </div>
                ) : (
                  status.customDomains.map((dom) => (
                    <div
                      key={dom}
                      className="flex items-center justify-between gap-2 px-3 py-1.5 rounded-xl bg-slate-900/75 border border-slate-800/80"
                    >
                      <span className="font-mono-num text-xs text-slate-200 truncate">{dom}</span>
                      <button
                        onClick={() => void onRemoveCustomDomain(dom)}
                        title="Quitar dominio"
                        className="text-slate-400 hover:text-rose-300 p-1 cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Local Offline .txt Blocklists Card */}
            <div className="p-3 rounded-xl bg-slate-900/80 border border-slate-800/90 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
                  <FolderOpen className="w-3.5 h-3.5" />
                  <span>Listas Locales (.txt / .hosts / AdGuard)</span>
                </div>
                <button
                  onClick={onReloadBlocklists}
                  disabled={reloadingLists}
                  className="px-2.5 py-1 rounded-lg text-[11px] font-medium bg-emerald-500/18 hover:bg-emerald-500/28 border border-emerald-400/35 text-emerald-200 flex items-center gap-1 cursor-pointer disabled:opacity-50"
                >
                  <RefreshCw className={`w-3 h-3 ${reloadingLists ? "animate-spin" : ""}`} />
                  Recargar
                </button>
              </div>
              <div className="text-[10px] text-slate-400">
                Coloca listas offline (HaGeZi, OISD, StevenBlack) en:{" "}
                <span className="font-mono-num text-slate-300 break-all">
                  {status.blocklistsDir}
                </span>
              </div>
              <div className="text-[10px] font-mono-num text-slate-400">
                Cargados:{" "}
                <strong className="text-emerald-300">
                  {status.importedDomainCount.toLocaleString()}
                </strong>{" "}
                dominios ({status.importedFileCount} archivo{status.importedFileCount === 1 ? "" : "s"})
              </div>
            </div>
          </div>
        </div>

        {/* Bottom Grid: Top Blocked Domains + Live DNS Query Feed (Allowed + Blocked with 1-Click Block!) */}
        <div className="grid grid-cols-1 lg:grid-cols-5 gap-4">
          <div className="lg:col-span-2 p-4 rounded-2xl glass-card space-y-3">
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-400" />
              <h3 className="text-sm font-semibold text-white">Top Dominios Bloqueados</h3>
            </div>
            {status.topBlockedDomains.length === 0 ? (
              <div className="text-xs text-slate-500 py-8 text-center">
                Aún no hay bloqueos registrados.
              </div>
            ) : (
              <div className="space-y-1.5 max-h-72 overflow-y-auto">
                {status.topBlockedDomains.map((item) => {
                  const badge = categoryBadge(item.category);
                  return (
                    <div
                      key={item.domain}
                      className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-slate-900/70 border border-slate-800/75"
                    >
                      <div className="min-w-0">
                        <div className="font-mono-num text-xs text-slate-100 truncate">
                          {item.domain}
                        </div>
                        <span
                          className={`inline-block mt-0.5 text-[9px] px-1.5 py-0.5 rounded border ${badge.cls}`}
                        >
                          {badge.label}
                        </span>
                      </div>
                      <span className="font-mono-num text-sm font-semibold text-rose-300 shrink-0">
                        {item.hits}×
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="lg:col-span-3 p-4 rounded-2xl glass-card space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                <h3 className="text-sm font-semibold text-white">Monitor DNS en Vivo</h3>
              </div>
              <div className="flex items-center gap-1 bg-slate-900/80 p-0.5 rounded-lg border border-slate-800 text-[11px]">
                {(["all", "blocked", "allowed"] as const).map((tab) => (
                  <button
                    key={tab}
                    onClick={() => setFeedFilter(tab)}
                    className={`px-2 py-0.5 rounded-md cursor-pointer ${
                      feedFilter === tab
                        ? "bg-cyan-500/20 text-cyan-200"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {tab === "all" ? "Todas" : tab === "blocked" ? "Bloqueadas" : "Permitidas"}
                  </button>
                ))}
              </div>
            </div>

            {filteredQueries.length === 0 ? (
              <div className="text-xs text-slate-500 py-8 text-center">
                {status.enabled
                  ? "Esperando consultas DNS... Navega en Chrome o Firefox para verlas en tiempo real aquí."
                  : "Activa LumenVein Shield arriba para inspeccionar y filtrar consultas DNS en tiempo real."}
              </div>
            ) : (
              <div className="space-y-1.5 max-h-72 overflow-y-auto pr-1">
                {filteredQueries.map((ev) => {
                  const badge = ev.blocked
                    ? categoryBadge(ev.category)
                    : {
                        label: "Permitido",
                        cls: "bg-emerald-500/12 text-emerald-300 border-emerald-500/25",
                      };
                  return (
                    <div
                      key={ev.id}
                      className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-slate-900/70 border border-slate-800/75 text-xs"
                    >
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className={`shrink-0 text-[10px] px-1.5 py-0.5 rounded border ${badge.cls}`}
                        >
                          {badge.label}
                        </span>
                        <span className="font-mono-num text-slate-100 truncate">{ev.domain}</span>
                      </div>
                      <div className="flex items-center gap-2 shrink-0 font-mono-num text-[11px] text-slate-400">
                        {!ev.blocked && (
                          <button
                            onClick={() => void onAddCustomDomain(ev.domain)}
                            title={`Bloquear ${ev.domain} en 1 clic`}
                            className="px-2 py-0.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/30 border border-rose-400/30 text-rose-200 text-[10px] flex items-center gap-1 cursor-pointer"
                          >
                            <Ban className="w-2.5 h-2.5" />
                            Bloquear
                          </button>
                        )}
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
                          {ev.queryType}
                        </span>
                        <span>{formatClockTime(ev.timestampMs)}</span>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};

const CounterCard: React.FC<{ label: string; value: number; tone: string }> = ({
  label,
  value,
  tone,
}) => (
  <div className="p-4 rounded-2xl bento-card flex flex-col justify-between">
    <div className="text-[11px] text-[#8A8F98]">{label}</div>
    <div className="mt-2">
      <NumberOdometer value={value} variant="inline" size="lg" toneClassName={tone} />
    </div>
  </div>
);
