import React, { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  History,
  Info,
  Lock,
  RefreshCw,
  Router,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Smartphone,
  Trash2,
  XCircle,
} from "lucide-react";
import { useI18n } from "../i18n";
import {
  FirewallHistoryEntry,
  FirewallPolicy,
  NetworkAlert,
  OsFirewallRulesResponse,
  SelectedEntity,
  TelemetrySnapshot,
} from "../types/telemetry";
import { formatBps, formatBytes, formatClockTime } from "../utils/format";

interface AppsViewProps {
  snapshot: TelemetrySnapshot | null;
  searchQuery: string;
  onSelect: (entity: SelectedEntity) => void;
  onToggleAppPolicy: (appId: string, exePath: string, next: FirewallPolicy) => void;
  firewallHistory: FirewallHistoryEntry[];
  osRules: OsFirewallRulesResponse | null;
  loadingOsRules: boolean;
  onRefreshOsRules: () => void;
  onRemoveOsNetpulseRule: (ruleName: string) => void;
  onQuickUnblockHistoryEntry: (entry: FirewallHistoryEntry) => void;
  onClearFirewallHistory: () => void;
}

type FirewallSubTab = "active" | "os_rules" | "history";

export const AppsView: React.FC<AppsViewProps> = ({
  snapshot,
  searchQuery,
  onSelect,
  onToggleAppPolicy,
  firewallHistory,
  osRules,
  loadingOsRules,
  onRefreshOsRules,
  onRemoveOsNetpulseRule,
  onQuickUnblockHistoryEntry,
  onClearFirewallHistory,
}) => {
  const { lang } = useI18n();
  const isEn = lang === "en";
  const [subTab, setSubTab] = useState<FirewallSubTab>("active");
  const [ruleSourceFilter, setRuleSourceFilter] = useState<"all" | "netpulse" | "system">("all");

  if (!snapshot) return null;
  const q = searchQuery.trim().toLowerCase();

  const apps = snapshot.apps
    .filter(
      (a) =>
        !q ||
        a.name.toLowerCase().includes(q) ||
        a.processName.toLowerCase().includes(q) ||
        a.exePath.toLowerCase().includes(q)
    )
    .sort((a, b) => b.rxBps + b.txBps - (a.rxBps + a.txBps));

  const filteredOsRules = (osRules?.rules ?? []).filter((r) => {
    if (ruleSourceFilter !== "all" && r.source !== ruleSourceFilter) return false;
    if (!q) return true;
    return (
      r.name.toLowerCase().includes(q) ||
      (r.program ?? "").toLowerCase().includes(q) ||
      (r.remoteAddresses ?? "").toLowerCase().includes(q)
    );
  });

  const filteredHistory = firewallHistory.filter((h) => {
    if (!q) return true;
    return (
      h.displayName.toLowerCase().includes(q) ||
      h.target.toLowerCase().includes(q) ||
      h.message.toLowerCase().includes(q)
    );
  });

  const handleTabSwitch = (next: FirewallSubTab) => {
    setSubTab(next);
    if (next === "os_rules" && !osRules) {
      onRefreshOsRules();
    }
  };

  return (
    <div className="h-full overflow-y-auto p-6">
      <div className="max-w-5xl mx-auto space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-semibold text-white">
              {isEn ? "Apps & Firewall Control" : "Apps & Control de Firewall"}
            </h2>
            <p className="text-xs text-slate-400">
              {isEn
                ? "Manage active apps, inspect live OS firewall block rules, and review history."
                : "Controla apps activas, inspecciona las reglas bloqueadas del equipo y consulta el historial."}
            </p>
          </div>

          <div className="flex items-center gap-1 bg-slate-900/80 p-1 rounded-xl border border-slate-800/80 self-start">
            <button
              onClick={() => handleTabSwitch("active")}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer transition-colors ${
                subTab === "active"
                  ? "bg-cyan-500/20 text-cyan-200 border border-cyan-400/30"
                  : "text-slate-400 hover:text-slate-200 border border-transparent"
              }`}
            >
              {isEn ? `Active Apps (${apps.length})` : `Apps Activas (${apps.length})`}
            </button>
            <button
              onClick={() => handleTabSwitch("os_rules")}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer transition-colors flex items-center gap-1.5 ${
                subTab === "os_rules"
                  ? "bg-rose-500/20 text-rose-200 border border-rose-400/30"
                  : "text-slate-400 hover:text-slate-200 border border-transparent"
              }`}
            >
              <Lock className="w-3 h-3" />
              {isEn
                ? `OS Blocked Rules (${osRules?.rules.length ?? "…"})`
                : `Bloqueadas del Equipo (${osRules?.rules.length ?? "…"})`}
            </button>
            <button
              onClick={() => handleTabSwitch("history")}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium cursor-pointer transition-colors flex items-center gap-1.5 ${
                subTab === "history"
                  ? "bg-indigo-500/20 text-indigo-200 border border-indigo-400/30"
                  : "text-slate-400 hover:text-slate-200 border border-transparent"
              }`}
            >
              <History className="w-3 h-3" />
              {isEn ? `History (${firewallHistory.length})` : `Historial (${firewallHistory.length})`}
            </button>
          </div>
        </div>

        {/* Sub-tab 1: Active Apps */}
        {subTab === "active" && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {apps.map((app) => {
              const blocked = app.policy === "block";
              return (
                <div
                  key={app.id}
                  onClick={() => onSelect({ kind: "app", id: app.id })}
                  className="p-4 rounded-2xl glass-card flex items-center justify-between gap-4 cursor-pointer transition-all"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span
                        className={`w-2 h-2 rounded-full ${
                          blocked ? "bg-rose-500" : "bg-cyan-400"
                        }`}
                      />
                      <span className="text-sm font-semibold text-white truncate">
                        {app.name}
                      </span>
                      <span className="text-[10px] font-mono-num px-1.5 py-0.5 rounded bg-slate-800 text-slate-400">
                        {app.connectionCount} conn
                      </span>
                    </div>
                    <div className="text-[11px] font-mono-num text-slate-400 truncate mt-1">
                      {app.processName} · Total ↓ {formatBytes(app.totalRxBytes)} / ↑{" "}
                      {formatBytes(app.totalTxBytes)}
                    </div>
                    <div className="flex items-center gap-3 mt-2 text-xs font-mono-num">
                      <span className="text-cyan-300">↓ {formatBps(app.rxBps)}</span>
                      <span className="text-emerald-300">↑ {formatBps(app.txBps)}</span>
                    </div>
                  </div>

                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      onToggleAppPolicy(app.id, app.exePath, blocked ? "allow" : "block");
                    }}
                    className={`shrink-0 px-3 py-2 rounded-xl text-xs font-medium border flex items-center gap-1.5 cursor-pointer transition-colors ${
                      blocked
                        ? "bg-rose-500/20 border-rose-400/40 text-rose-200 hover:bg-rose-500/30"
                        : "bg-slate-900/80 border-slate-700/80 text-slate-200 hover:border-rose-400/40 hover:text-rose-200"
                    }`}
                  >
                    {blocked ? (
                      <>
                        <ShieldBan className="w-3.5 h-3.5" />
                        Bloqueada
                      </>
                    ) : (
                      <>
                        <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                        Permitida
                      </>
                    )}
                  </button>
                </div>
              );
            })}
          </div>
        )}

        {/* Sub-tab 2: Live OS Blocked Rules */}
        {subTab === "os_rules" && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 p-3 rounded-2xl bg-slate-900/75 border border-slate-800/80">
              <div className="flex items-center gap-1.5 text-xs">
                {(["all", "netpulse", "system"] as const).map((src) => (
                  <button
                    key={src}
                    onClick={() => setRuleSourceFilter(src)}
                    className={`px-2.5 py-1 rounded-lg text-[11px] font-medium cursor-pointer ${
                      ruleSourceFilter === src
                        ? "bg-cyan-500/20 text-cyan-200 border border-cyan-400/30"
                        : "text-slate-400 hover:text-slate-200 border border-transparent"
                    }`}
                  >
                    {src === "all"
                      ? "Todas"
                      : src === "netpulse"
                        ? "Creadas por NetPulse"
                        : "Del Sistema"}
                  </button>
                ))}
              </div>
              <div className="flex items-center gap-3">
                {osRules?.message && (
                  <span className="text-[11px] text-slate-400 hidden md:inline">
                    {osRules.message}
                  </span>
                )}
                <button
                  onClick={onRefreshOsRules}
                  disabled={loadingOsRules}
                  className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium bg-cyan-500/18 hover:bg-cyan-500/28 border border-cyan-400/35 text-cyan-200 cursor-pointer disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${loadingOsRules ? "animate-spin" : ""}`} />
                  {loadingOsRules ? "Leyendo..." : "Actualizar reglas"}
                </button>
              </div>
            </div>

            {filteredOsRules.length === 0 ? (
              <div className="p-8 rounded-2xl glass-card text-center text-xs text-slate-400">
                {loadingOsRules
                  ? "Leyendo reglas de bloqueo activas del firewall del sistema..."
                  : osRules?.message || "No se encontraron reglas de bloqueo activas con este filtro."}
              </div>
            ) : (
              <div className="space-y-2">
                {filteredOsRules.map((rule) => (
                  <div
                    key={rule.id}
                    className="p-3.5 rounded-2xl glass-card flex items-center justify-between gap-4"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`text-[10px] font-mono-num px-1.5 py-0.5 rounded border ${
                            rule.source === "netpulse"
                              ? "bg-cyan-500/20 text-cyan-200 border-cyan-400/35"
                              : "bg-slate-800 text-slate-300 border-slate-700"
                          }`}
                        >
                          {rule.source === "netpulse" ? "NetPulse" : "Sistema"}
                        </span>
                        <span className="text-[10px] font-mono-num px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/25">
                          {rule.direction === "outbound"
                            ? "SALIDA"
                            : rule.direction === "inbound"
                              ? "ENTRADA"
                              : "AMBAS"}
                        </span>
                        <span className="text-[10px] font-mono-num px-1.5 py-0.5 rounded bg-slate-800/90 text-slate-400">
                          {rule.protocol}
                        </span>
                        <span className="text-xs font-semibold text-white truncate">
                          {rule.name}
                        </span>
                      </div>
                      {rule.program && (
                        <div className="text-[11px] font-mono-num text-slate-400 truncate">
                          Programa: {rule.program}
                        </div>
                      )}
                      {rule.remoteAddresses && (
                        <div className="text-[11px] font-mono-num text-slate-400 truncate">
                          IP Remota: {rule.remoteAddresses}
                        </div>
                      )}
                    </div>

                    {rule.canRemove ? (
                      <button
                        onClick={() => onRemoveOsNetpulseRule(rule.name)}
                        className="shrink-0 px-3 py-1.5 rounded-xl text-xs font-medium bg-rose-500/18 hover:bg-rose-500/30 border border-rose-400/35 text-rose-200 flex items-center gap-1.5 cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        Quitar
                      </button>
                    ) : (
                      <span
                        className="shrink-0 text-[10px] text-slate-500 px-2 py-1 rounded-lg bg-slate-900/80 border border-slate-800"
                        title="Solo las reglas creadas por NetPulse se eliminan desde aquí para proteger las reglas de tu sistema"
                      >
                        Solo lectura
                      </span>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Sub-tab 3: Persisted Firewall History */}
        {subTab === "history" && (
          <div className="space-y-3">
            <div className="flex items-center justify-between p-3 rounded-2xl bg-slate-900/75 border border-slate-800/80">
              <span className="text-xs text-slate-300">
                Registro local persistente de apps e IPs bloqueadas/desbloqueadas desde NetPulse.
              </span>
              <button
                onClick={onClearFirewallHistory}
                disabled={firewallHistory.length === 0}
                className="flex items-center gap-1.5 px-3 py-1.5 rounded-xl text-xs font-medium bg-slate-800 hover:bg-rose-500/20 border border-slate-700 hover:border-rose-400/35 text-slate-300 hover:text-rose-200 cursor-pointer disabled:opacity-40"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Limpiar historial
              </button>
            </div>

            {filteredHistory.length === 0 ? (
              <div className="p-8 rounded-2xl glass-card text-center text-xs text-slate-400">
                Todavía no hay bloqueos registrados en el historial. Cada vez que bloquees o
                desbloquees una app o IP quedará guardado aquí.
              </div>
            ) : (
              <div className="space-y-2">
                {filteredHistory.map((item) => (
                  <div
                    key={item.id}
                    className="p-3.5 rounded-2xl glass-card flex items-start justify-between gap-4"
                  >
                    <div className="flex items-start gap-3 min-w-0">
                      {item.success ? (
                        <CheckCircle2
                          className={`w-4 h-4 shrink-0 mt-0.5 ${
                            item.action === "block" ? "text-rose-400" : "text-emerald-400"
                          }`}
                        />
                      ) : (
                        <XCircle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                      )}
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`text-[10px] font-mono-num px-1.5 py-0.5 rounded border ${
                              item.action === "block"
                                ? "bg-rose-500/20 text-rose-200 border-rose-400/30"
                                : "bg-emerald-500/18 text-emerald-200 border-emerald-400/30"
                            }`}
                          >
                            {item.action === "block" ? "BLOQUEADO" : "PERMITIDO"}
                          </span>
                          <span className="text-[10px] font-mono-num px-1.5 py-0.5 rounded bg-slate-800 text-slate-400 uppercase">
                            {item.targetType}
                          </span>
                          <span className="text-xs font-semibold text-white truncate">
                            {item.displayName}
                          </span>
                        </div>
                        <div className="text-[11px] font-mono-num text-slate-400 truncate mt-0.5">
                          {item.target}
                        </div>
                        <div className="text-[11px] text-slate-300 mt-1">{item.message}</div>
                      </div>
                    </div>
                    <div className="flex flex-col items-end gap-1.5 shrink-0">
                      <div className="text-right font-mono-num text-[11px] text-slate-400">
                        <div>{formatClockTime(item.timestampMs)}</div>
                        <div className="text-[10px] text-slate-500">
                          {new Date(item.timestampMs).toLocaleDateString()}
                        </div>
                      </div>
                      {item.action === "block" && item.success && (
                        <button
                          onClick={() => onQuickUnblockHistoryEntry(item)}
                          title="Desbloquear rápidamente este objetivo"
                          className="px-2.5 py-1 rounded-lg text-[10px] font-medium bg-emerald-500/15 hover:bg-emerald-500/28 border border-emerald-400/35 text-emerald-200 cursor-pointer"
                        >
                          Desbloquear
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

interface LanViewProps {
  snapshot: TelemetrySnapshot | null;
  searchQuery: string;
  scanning: boolean;
  onScanLan: () => void;
  onSelect: (entity: SelectedEntity) => void;
}

export const LanView: React.FC<LanViewProps> = ({
  snapshot,
  searchQuery,
  scanning,
  onScanLan,
  onSelect,
}) => {
  const { lang } = useI18n();
  const isEn = lang === "en";
  if (!snapshot) return null;
  const q = searchQuery.trim().toLowerCase();
  const devices = snapshot.lanDevices.filter(
    (d) =>
      !q ||
      d.ip.toLowerCase().includes(q) ||
      (d.hostname ?? "").toLowerCase().includes(q) ||
      (d.vendor ?? "").toLowerCase().includes(q)
  );

  const iconFor = (type: string) => {
    if (type === "router") return <Router className="w-5 h-5 text-indigo-400" />;
    if (type === "phone") return <Smartphone className="w-5 h-5 text-cyan-400" />;
    if (type === "server") return <Server className="w-5 h-5 text-emerald-400" />;
    return <Cpu className="w-5 h-5 text-slate-300" />;
  };

  return (
    <div className="h-full overflow-y-auto p-6">
      <div className="max-w-5xl mx-auto space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-lg font-semibold text-white">
              {isEn ? "LAN Things — Local Network" : "LAN Things — Red Local"}
            </h2>
            <p className="text-xs text-slate-400">
              {isEn
                ? `Devices discovered on your subnet (${snapshot.localHost.gatewayIp}/24).`
                : `Equipos descubiertos en tu subred (${snapshot.localHost.gatewayIp}/24).`}
            </p>
          </div>
          <button
            onClick={onScanLan}
            disabled={scanning}
            className="flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-medium bg-indigo-500/20 hover:bg-indigo-500/30 border border-indigo-400/35 text-indigo-200 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${scanning ? "animate-spin" : ""}`} />
            {scanning
              ? isEn
                ? "Scanning..."
                : "Escaneando..."
              : isEn
                ? "Scan LAN"
                : "Escanear LAN"}
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {devices.map((dev) => (
            <div
              key={dev.id}
              onClick={() => onSelect({ kind: "lan", id: dev.id })}
              className="p-4 rounded-2xl glass-card flex items-center justify-between gap-4 cursor-pointer"
            >
              <div className="flex items-center gap-3.5 min-w-0">
                <div className="w-11 h-11 rounded-xl bg-slate-900/90 border border-indigo-500/25 flex items-center justify-center shrink-0">
                  {iconFor(dev.deviceType)}
                </div>
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-semibold text-white truncate">
                      {dev.hostname || dev.ip}
                    </span>
                    {dev.isGateway && (
                      <span className="text-[10px] font-mono-num px-1.5 py-0.5 rounded bg-indigo-500/20 text-indigo-300 border border-indigo-400/30">
                        GATEWAY
                      </span>
                    )}
                  </div>
                  <div className="text-[11px] font-mono-num text-slate-400 mt-0.5">
                    {dev.ip} · {dev.mac}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    {dev.vendor || "Fabricante desconocido"}
                  </div>
                </div>
              </div>
              <div className="text-right font-mono-num text-xs">
                <div className="text-cyan-300">↓ {formatBps(dev.rxBps)}</div>
                <div className="text-emerald-300">↑ {formatBps(dev.txBps)}</div>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

interface AlertsViewProps {
  alerts: NetworkAlert[];
  onSelectAlert: (alert: NetworkAlert) => void;
}

export const AlertsView: React.FC<AlertsViewProps> = ({ alerts, onSelectAlert }) => {
  const { lang } = useI18n();
  const isEn = lang === "en";
  return (
  <div className="h-full overflow-y-auto p-6">
    <div className="max-w-4xl mx-auto space-y-4">
      <div>
        <h2 className="text-lg font-semibold text-white">
          {isEn ? "Network Alerts" : "Alertas de Red"}
        </h2>
        <p className="text-xs text-slate-400">
          {isEn
            ? "Real-time detected events: new apps, LAN devices, and traffic spikes."
            : "Eventos detectados en tiempo real: nuevas apps, dispositivos LAN y picos anómalos."}
        </p>
      </div>

      <div className="space-y-2.5">
        {alerts.map((a) => {
          const tone =
            a.severity === "critical"
              ? "border-rose-500/35 bg-rose-500/8"
              : a.severity === "warning"
                ? "border-amber-500/30 bg-amber-500/8"
                : "border-cyan-500/25 bg-slate-900/60";
          const icon =
            a.severity === "critical" ? (
              <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            ) : a.severity === "warning" ? (
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            ) : (
              <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            );

          return (
            <button
              key={a.id}
              onClick={() => onSelectAlert(a)}
              className={`w-full text-left p-4 rounded-2xl border flex items-start justify-between gap-4 hover:brightness-110 transition-all cursor-pointer ${tone}`}
            >
              <div className="flex items-start gap-3">
                {icon}
                <div>
                  <div className="text-sm font-medium text-white">{a.title}</div>
                  <div className="text-xs text-slate-300 mt-0.5">{a.detail}</div>
                </div>
              </div>
              <span className="font-mono-num text-[11px] text-slate-400 shrink-0">
                {formatClockTime(a.timestampMs)}
              </span>
            </button>
          );
        })}
      </div>
    </div>
  </div>
  );
};
