import React, { useState } from "react";
import {
  Activity,
  FlaskConical,
  Lock,
  Plus,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Trash2,
} from "lucide-react";
import { ShieldCategories, ShieldStatus } from "../types/telemetry";
import { formatClockTime } from "../utils/format";

interface ShieldViewProps {
  status: ShieldStatus | null;
  toggling: boolean;
  onToggleEnabled: (enabled: boolean) => void;
  onUpdateCategories: (categories: ShieldCategories) => void;
  onAddCustomDomain: (domain: string) => Promise<void>;
  onRemoveCustomDomain: (domain: string) => Promise<void>;
  onResetStats: () => void;
  onTestBlock: () => void;
}

const CATEGORY_META: Array<{
  key: keyof ShieldCategories;
  label: string;
  desc: string;
  tone: string;
  countKey: keyof ShieldStatus["categoryCounts"];
}> = [
  {
    key: "malwarePhishing",
    label: "Malware, Criptomineros & Phishing",
    desc: "Bloquea mineros web, instaladores maliciosos y dominios de suplantación.",
    tone: "text-rose-300",
    countKey: "malwarePhishing",
  },
  {
    key: "scamsSuspicious",
    label: "Páginas Raras, Estafas & IP Loggers",
    desc: "Bloquea IP loggers (Grabify/IPLogger), pop-unders, malvertising y sitios falsos.",
    tone: "text-amber-300",
    countKey: "scamsSuspicious",
  },
  {
    key: "trackers",
    label: "Trackers, Anuncios & Telemetría",
    desc: "Corta rastreadores publicitarios, píxeles y servidores de telemetría invasiva.",
    tone: "text-cyan-300",
    countKey: "trackers",
  },
  {
    key: "adult",
    label: "Sitios para Adultos (Opcional)",
    desc: "Filtro opcional de dominios para adultos (desactivado por defecto).",
    tone: "text-purple-300",
    countKey: "adult",
  },
];

function categoryBadge(cat: string): { label: string; cls: string } {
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
  onToggleEnabled,
  onUpdateCategories,
  onAddCustomDomain,
  onRemoveCustomDomain,
  onResetStats,
  onTestBlock,
}) => {
  const [newDomain, setNewDomain] = useState("");
  const [submittingDomain, setSubmittingDomain] = useState(false);

  if (!status) {
    return (
      <div className="h-full flex items-center justify-center text-slate-400 text-sm">
        Cargando NetPulse Shield...
      </div>
    );
  }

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
                  Si el PC se apagó con el Escudo activo, ejecuta NetPulse como Administrador/sudo y pulsa Restaurar DNS para devolver tu configuración original.
                </div>
              </div>
            </div>
            <button
              onClick={() => onToggleEnabled(false)}
              disabled={toggling}
              className="shrink-0 px-3.5 py-2 rounded-xl text-xs font-semibold bg-amber-500/25 hover:bg-amber-500/35 border border-amber-300/45 text-amber-100 cursor-pointer"
            >
              Restaurar DNS
            </button>
          </div>
        )}

        {/* Hero Card */}
        <div className="p-5 rounded-2xl glass-panel border border-slate-800/80 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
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
                  NetPulse Shield — Bloqueador DNS Local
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
                      ? "ACTIVO · IPv4 + IPv6"
                      : "ACTIVO · 127.0.0.1:53"
                    : "INACTIVO"}
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-1 max-w-2xl">
                Filtra páginas sospechosas, estafas, IP loggers y trackers 100% offline usando un
                sinkhole DNS local en Rust. Cuenta cada intento bloqueado en tiempo real y restaura
                tu DNS automáticamente al desactivar o cerrar NetPulse. Nota: navegadores con DNS
                seguro (DoH) activado pueden saltarse el DNS del sistema.
              </p>
              <div className="flex flex-wrap items-center gap-3 mt-2 text-[11px] font-mono-num text-slate-400">
                <span className="inline-flex items-center gap-1 text-emerald-300">
                  <Lock className="w-3 h-3" /> 100% Offline
                </span>
                <span>·</span>
                <span>{status.bundledDomainCount + status.customDomains.length} dominios cargados</span>
                <span>·</span>
                <span>Upstream: {status.upstreamDns}</span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              onClick={onTestBlock}
              disabled={!status.enabled}
              title="Envía una consulta DNS de prueba (scam-test.netpulse.local) para verificar el bloqueo +1"
              className="px-3 py-2 rounded-xl text-xs font-medium bg-slate-900/90 border border-slate-700/80 hover:border-cyan-400/40 text-slate-200 flex items-center gap-1.5 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <FlaskConical className="w-3.5 h-3.5 text-cyan-300" />
              Probar (+1)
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
                ? "Aplicando..."
                : status.enabled
                  ? "Desactivar Escudo"
                  : "Activar Escudo"}
            </button>
          </div>
        </div>

        {/* Live Counter KPI Row */}
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
          <div className="col-span-2 lg:col-span-1 p-4 rounded-2xl bg-gradient-to-br from-rose-500/18 via-slate-900/90 to-slate-900/90 border border-rose-400/35">
            <div className="text-[11px] text-rose-200/80 font-medium">Total Bloqueados</div>
            <div className="text-3xl font-bold font-mono-num text-white mt-1">
              {status.totalBlocked.toLocaleString()}
            </div>
            <button
              onClick={onResetStats}
              className="mt-2 inline-flex items-center gap-1 text-[10px] text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              Reiniciar
            </button>
          </div>

          <CounterCard
            label="Malware / Phishing"
            value={status.categoryCounts.malwarePhishing}
            tone="text-rose-300"
          />
          <CounterCard
            label="Páginas Raras / Estafas"
            value={status.categoryCounts.scamsSuspicious}
            tone="text-amber-300"
          />
          <CounterCard
            label="Trackers"
            value={status.categoryCounts.trackers}
            tone="text-cyan-300"
          />
          <CounterCard
            label="Personalizados / Adultos"
            value={status.categoryCounts.custom + status.categoryCounts.adult}
            tone="text-indigo-300"
          />
        </div>

        {/* Middle Grid: Categories + Custom Domain Blocker */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          {/* Categories */}
          <div className="p-4 rounded-2xl glass-card space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Categorías de Protección</h3>
              <span className="text-[10px] text-slate-400">Efecto inmediato</span>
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
                        <span className={`text-xs font-semibold ${item.tone}`}>{item.label}</span>
                        <span className="text-[10px] font-mono-num px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                          {hits} bloq.
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-0.5">{item.desc}</p>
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
                      aria-label={item.label}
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

          {/* Custom Blocked Domains */}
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
                  placeholder="ej. pagina-rara.xyz"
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

              <div className="max-h-56 overflow-y-auto space-y-1.5 pr-1">
                {status.customDomains.length === 0 ? (
                  <div className="text-xs text-slate-500 py-6 text-center border border-dashed border-slate-800 rounded-xl">
                    Añade cualquier página o dominio que quieras bloquear y contar automáticamente.
                  </div>
                ) : (
                  status.customDomains.map((dom) => (
                    <div
                      key={dom}
                      className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-slate-900/75 border border-slate-800/80"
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
          </div>
        </div>

        {/* Bottom Grid: Top Blocked Domains + Live Event Log */}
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
              <div className="space-y-1.5 max-h-64 overflow-y-auto">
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
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-400" />
                <h3 className="text-sm font-semibold text-white">Registro en Vivo de Bloqueos</h3>
              </div>
              <span className="font-mono-num text-[11px] text-slate-400">
                Últimos {status.recentEvents.length}
              </span>
            </div>

            {status.recentEvents.length === 0 ? (
              <div className="text-xs text-slate-500 py-8 text-center">
                Cuando NetPulse Shield bloquee una consulta DNS sospechosa, aparecerá aquí al instante.
              </div>
            ) : (
              <div className="space-y-1.5 max-h-64 overflow-y-auto pr-1">
                {status.recentEvents.map((ev) => {
                  const badge = categoryBadge(ev.category);
                  return (
                    <div
                      key={ev.id}
                      className="flex items-center justify-between gap-3 px-3 py-2 rounded-xl bg-slate-900/70 border border-slate-800/75 text-xs"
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
  <div className="p-4 rounded-2xl glass-card">
    <div className="text-[11px] text-slate-400">{label}</div>
    <div className={`text-2xl font-bold font-mono-num mt-1 ${tone}`}>
      {value.toLocaleString()}
    </div>
  </div>
);
