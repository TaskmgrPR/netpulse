import React from "react";
import {
  AlertTriangle,
  Info,
  RefreshCw,
  Router,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Smartphone,
  Server,
  Cpu,
} from "lucide-react";
import {
  FirewallPolicy,
  NetworkAlert,
  SelectedEntity,
  TelemetrySnapshot,
} from "../types/telemetry";
import { formatBps, formatBytes, formatClockTime } from "../utils/format";

interface AppsViewProps {
  snapshot: TelemetrySnapshot | null;
  searchQuery: string;
  onSelect: (entity: SelectedEntity) => void;
  onToggleAppPolicy: (appId: string, exePath: string, next: FirewallPolicy) => void;
}

export const AppsView: React.FC<AppsViewProps> = ({
  snapshot,
  searchQuery,
  onSelect,
  onToggleAppPolicy,
}) => {
  if (!snapshot) return null;
  const q = searchQuery.trim().toLowerCase();
  const apps = snapshot.apps
    .filter(
      (a) =>
        !q ||
        a.name.toLowerCase().includes(q) ||
        a.processName.toLowerCase().includes(q)
    )
    .sort((a, b) => b.rxBps + b.txBps - (a.rxBps + a.txBps));

  return (
    <div className="h-full overflow-y-auto p-6">
      <div className="max-w-5xl mx-auto space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-lg font-semibold text-white">Apps & Control de Firewall</h2>
            <p className="text-xs text-slate-400">
              Inspecciona el tráfico por ejecutable y bloquea o permite acceso con un clic.
            </p>
          </div>
          <span className="font-mono-num text-xs text-slate-400">
            {apps.length} aplicaciones
          </span>
        </div>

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
            <h2 className="text-lg font-semibold text-white">LAN Things — Red Local</h2>
            <p className="text-xs text-slate-400">
              Equipos descubiertos en tu subred ({snapshot.localHost.gatewayIp}/24).
            </p>
          </div>
          <button
            onClick={onScanLan}
            disabled={scanning}
            className="flex items-center gap-2 px-3.5 py-2 rounded-xl text-xs font-medium bg-indigo-500/20 hover:bg-indigo-500/30 border border-indigo-400/35 text-indigo-200 cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${scanning ? "animate-spin" : ""}`} />
            {scanning ? "Escaneando..." : "Escanear LAN"}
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

export const AlertsView: React.FC<AlertsViewProps> = ({ alerts, onSelectAlert }) => (
  <div className="h-full overflow-y-auto p-6">
    <div className="max-w-4xl mx-auto space-y-4">
      <div>
        <h2 className="text-lg font-semibold text-white">Alertas de Red</h2>
        <p className="text-xs text-slate-400">
          Eventos detectados en tiempo real: nuevas apps, dispositivos LAN y picos anómalos.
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
