import React from "react";
import {
  ArrowDown,
  ArrowUp,
  Cpu,
  Globe2,
  Lock,
  LockOpen,
  Router,
  ShieldBan,
  ShieldCheck,
  X,
} from "lucide-react";
import {
  EngineStatus,
  FirewallPolicy,
  SelectedEntity,
  TelemetrySnapshot,
} from "../types/telemetry";
import {
  countryCodeToFlag,
  formatBps,
  formatBytes,
  shortenHostname,
} from "../utils/format";

interface InspectorDrawerProps {
  selected: SelectedEntity;
  snapshot: TelemetrySnapshot | null;
  engineStatus: EngineStatus | null;
  onClose: () => void;
  onSelect: (entity: SelectedEntity) => void;
  onToggleAppPolicy: (appId: string, exePath: string, next: FirewallPolicy) => void;
  onToggleHostBlock: (ip: string, blocked: boolean) => void;
}

export const InspectorDrawer: React.FC<InspectorDrawerProps> = ({
  selected,
  snapshot,
  engineStatus,
  onClose,
  onSelect,
  onToggleAppPolicy,
  onToggleHostBlock,
}) => {
  if (!selected || !snapshot) return null;

  return (
    <aside className="w-[340px] xl:w-[376px] shrink-0 h-full glass-panel border-y-0 border-r-0 flex flex-col z-30 shadow-2xl">
      {selected.kind === "app" && (
        <AppInspector
          appId={selected.id}
          snapshot={snapshot}
          onClose={onClose}
          onSelect={onSelect}
          onToggleAppPolicy={onToggleAppPolicy}
        />
      )}
      {selected.kind === "remote" && (
        <RemoteInspector
          hostId={selected.id}
          snapshot={snapshot}
          onClose={onClose}
          onSelect={onSelect}
          onToggleHostBlock={onToggleHostBlock}
        />
      )}
      {selected.kind === "lan" && (
        <LanInspector
          lanId={selected.id}
          snapshot={snapshot}
          onClose={onClose}
          onSelect={onSelect}
        />
      )}
      {selected.kind === "host" && (
        <LocalHostInspector
          snapshot={snapshot}
          engineStatus={engineStatus}
          onClose={onClose}
        />
      )}
    </aside>
  );
};

const DrawerHeader: React.FC<{
  icon: React.ReactNode;
  title: string;
  subtitle: string;
  onClose: () => void;
}> = ({ icon, title, subtitle, onClose }) => (
  <div className="p-4 border-b border-slate-800/80 flex items-start justify-between gap-3">
    <div className="flex items-center gap-3 min-w-0">
      <div className="w-10 h-10 rounded-xl bg-slate-900/90 border border-slate-700/80 flex items-center justify-center shrink-0">
        {icon}
      </div>
      <div className="min-w-0">
        <h3 className="text-sm font-semibold text-white truncate">{title}</h3>
        <p className="text-[11px] font-mono-num text-slate-400 truncate">{subtitle}</p>
      </div>
    </div>
    <button
      onClick={onClose}
      className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800/80 cursor-pointer"
      aria-label="Cerrar inspector"
    >
      <X className="w-4 h-4" />
    </button>
  </div>
);

const MetricPair: React.FC<{
  rxBps: number;
  txBps: number;
  totalRx?: number;
  totalTx?: number;
}> = ({ rxBps, txBps, totalRx, totalTx }) => (
  <div className="grid grid-cols-2 gap-2.5">
    <div className="rounded-xl p-3 bg-slate-900/75 border border-slate-800/80">
      <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
        <ArrowDown className="w-3.5 h-3.5 text-cyan-400" />
        Descarga
      </div>
      <div className="font-mono-num text-sm font-semibold text-cyan-300 mt-1">
        {formatBps(rxBps)}
      </div>
      {totalRx !== undefined && (
        <div className="font-mono-num text-[10px] text-slate-500 mt-0.5">
          Sesión: {formatBytes(totalRx)}
        </div>
      )}
    </div>
    <div className="rounded-xl p-3 bg-slate-900/75 border border-slate-800/80">
      <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
        <ArrowUp className="w-3.5 h-3.5 text-emerald-400" />
        Subida
      </div>
      <div className="font-mono-num text-sm font-semibold text-emerald-300 mt-1">
        {formatBps(txBps)}
      </div>
      {totalTx !== undefined && (
        <div className="font-mono-num text-[10px] text-slate-500 mt-0.5">
          Sesión: {formatBytes(totalTx)}
        </div>
      )}
    </div>
  </div>
);

const AppInspector: React.FC<{
  appId: string;
  snapshot: TelemetrySnapshot;
  onClose: () => void;
  onSelect: (e: SelectedEntity) => void;
  onToggleAppPolicy: (appId: string, exePath: string, next: FirewallPolicy) => void;
}> = ({ appId, snapshot, onClose, onSelect, onToggleAppPolicy }) => {
  const app = snapshot.apps.find((a) => a.id === appId);
  if (!app) return null;

  const isBlocked = app.policy === "block";
  const conns = snapshot.connections.filter((c) => c.appId === app.id);
  const remoteMap = new Map(snapshot.remoteHosts.map((h) => [h.id, h]));
  const lanMap = new Map(snapshot.lanDevices.map((d) => [d.id, d]));

  return (
    <>
      <DrawerHeader
        icon={
          isBlocked ? (
            <ShieldBan className="w-5 h-5 text-rose-400" />
          ) : (
            <ShieldCheck className="w-5 h-5 text-cyan-400" />
          )
        }
        title={app.name}
        subtitle={`${app.processName} · PID ${app.pids.join(", ")}`}
        onClose={onClose}
      />

      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        {/* Portmaster-style Quick Firewall Action */}
        <button
          onClick={() =>
            onToggleAppPolicy(app.id, app.exePath, isBlocked ? "allow" : "block")
          }
          className={`w-full py-2.5 px-3.5 rounded-xl font-medium text-xs flex items-center justify-center gap-2 border transition-all cursor-pointer ${
            isBlocked
              ? "bg-emerald-500/15 hover:bg-emerald-500/25 border-emerald-400/40 text-emerald-200"
              : "bg-rose-500/15 hover:bg-rose-500/25 border-rose-400/40 text-rose-200"
          }`}
        >
          {isBlocked ? (
            <>
              <ShieldCheck className="w-4 h-4" />
              Permitir acceso a red
            </>
          ) : (
            <>
              <ShieldBan className="w-4 h-4" />
              Bloquear aplicación (Firewall)
            </>
          )}
        </button>

        <MetricPair
          rxBps={app.rxBps}
          txBps={app.txBps}
          totalRx={app.totalRxBytes}
          totalTx={app.totalTxBytes}
        />

        <div className="rounded-xl p-3 bg-slate-900/60 border border-slate-800/70 space-y-1.5">
          <div className="text-[10px] uppercase tracking-wider text-slate-500 font-medium">
            Ejecutable
          </div>
          <div className="text-[11px] font-mono-num text-slate-300 break-all leading-relaxed">
            {app.exePath}
          </div>
        </div>

        {/* Active connections */}
        <div>
          <div className="flex items-center justify-between mb-2">
            <span className="text-xs font-semibold text-slate-200">
              Conexiones ({conns.length})
            </span>
            <span className="text-[10px] text-slate-500 uppercase">Clic para ver destino</span>
          </div>
          <div className="space-y-2">
            {conns.map((c) => {
              const r = c.targetKind === "remote" ? remoteMap.get(c.targetId) : undefined;
              const l = c.targetKind === "lan" ? lanMap.get(c.targetId) : undefined;
              const title = r
                ? r.org || shortenHostname(r.hostname, r.ip)
                : l?.hostname || l?.ip || c.targetId;
              const sub = r
                ? `${countryCodeToFlag(r.countryCode)} ${r.ip}:${c.remotePort}`
                : `LAN · ${l?.ip ?? ""}:${c.remotePort}`;

              return (
                <button
                  key={c.id}
                  onClick={() =>
                    onSelect(
                      c.targetKind === "remote"
                        ? { kind: "remote", id: c.targetId }
                        : { kind: "lan", id: c.targetId }
                    )
                  }
                  className="w-full text-left p-2.5 rounded-xl glass-card transition-all cursor-pointer"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-slate-100 truncate">
                      {title}
                    </span>
                    <span className="flex items-center gap-1 shrink-0">
                      {c.encrypted ? (
                        <Lock className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <LockOpen className="w-3 h-3 text-amber-400" />
                      )}
                      <span className="text-[10px] font-mono-num px-1.5 py-0.5 rounded bg-slate-800 text-slate-300">
                        {c.protocol}
                      </span>
                    </span>
                  </div>
                  <div className="flex items-center justify-between mt-1 text-[11px] font-mono-num">
                    <span className="text-slate-400 truncate">{sub}</span>
                    <span className={c.blocked ? "text-rose-400" : "text-cyan-300"}>
                      {c.blocked ? "BLOCKED" : formatBps(c.rxBps + c.txBps)}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </>
  );
};

const RemoteInspector: React.FC<{
  hostId: string;
  snapshot: TelemetrySnapshot;
  onClose: () => void;
  onSelect: (e: SelectedEntity) => void;
  onToggleHostBlock: (ip: string, blocked: boolean) => void;
}> = ({ hostId, snapshot, onClose, onSelect, onToggleHostBlock }) => {
  const host = snapshot.remoteHosts.find((h) => h.id === hostId);
  if (!host) return null;

  const conns = snapshot.connections.filter((c) => c.targetId === host.id);
  const appMap = new Map(snapshot.apps.map((a) => [a.id, a]));

  return (
    <>
      <DrawerHeader
        icon={<Globe2 className="w-5 h-5 text-sky-400" />}
        title={host.org || shortenHostname(host.hostname, host.ip)}
        subtitle={`${countryCodeToFlag(host.countryCode)} ${host.city ? `${host.city}, ` : ""}${host.countryName}`}
        onClose={onClose}
      />

      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        <button
          onClick={() => onToggleHostBlock(host.ip, !host.blocked)}
          className={`w-full py-2.5 px-3.5 rounded-xl font-medium text-xs flex items-center justify-center gap-2 border transition-all cursor-pointer ${
            host.blocked
              ? "bg-emerald-500/15 hover:bg-emerald-500/25 border-emerald-400/40 text-emerald-200"
              : "bg-rose-500/15 hover:bg-rose-500/25 border-rose-400/40 text-rose-200"
          }`}
        >
          {host.blocked ? (
            <>
              <ShieldCheck className="w-4 h-4" />
              Desbloquear IP ({host.ip})
            </>
          ) : (
            <>
              <ShieldBan className="w-4 h-4" />
              Bloquear IP remota
            </>
          )}
        </button>

        <MetricPair
          rxBps={host.rxBps}
          txBps={host.txBps}
          totalRx={host.totalRxBytes}
          totalTx={host.totalTxBytes}
        />

        <div className="rounded-xl p-3 bg-slate-900/60 border border-slate-800/70 space-y-2 text-xs">
          <InfoRow label="Dirección IP" value={host.ip} mono />
          <InfoRow label="Dominio / rDNS" value={host.hostname || "Sin registro PTR"} mono />
          <InfoRow label="ASN / Red" value={host.asn || "Desconocido"} mono />
          <InfoRow
            label="Reputación"
            value={
              host.reputation === "trusted"
                ? "Confiable"
                : host.reputation === "suspicious"
                  ? "Sospechoso"
                  : "Neutral"
            }
          />
        </div>

        <div>
          <div className="text-xs font-semibold text-slate-200 mb-2">
            Apps conectadas ({conns.length})
          </div>
          <div className="space-y-2">
            {conns.map((c) => {
              const app = appMap.get(c.appId);
              if (!app) return null;
              return (
                <button
                  key={c.id}
                  onClick={() => onSelect({ kind: "app", id: app.id })}
                  className="w-full text-left p-2.5 rounded-xl glass-card cursor-pointer"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-white">{app.name}</span>
                    <span className="font-mono-num text-[11px] text-cyan-300">
                      :{c.remotePort} ({c.protocol})
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400 font-mono-num mt-0.5">
                    {formatBps(c.rxBps + c.txBps)} · {c.state}
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>
    </>
  );
};

const LanInspector: React.FC<{
  lanId: string;
  snapshot: TelemetrySnapshot;
  onClose: () => void;
  onSelect: (e: SelectedEntity) => void;
}> = ({ lanId, snapshot, onClose, onSelect }) => {
  const dev = snapshot.lanDevices.find((d) => d.id === lanId);
  if (!dev) return null;

  const conns = snapshot.connections.filter((c) => c.targetId === dev.id);
  const appMap = new Map(snapshot.apps.map((a) => [a.id, a]));

  return (
    <>
      <DrawerHeader
        icon={<Router className="w-5 h-5 text-indigo-400" />}
        title={dev.hostname || dev.ip}
        subtitle={`${dev.vendor || "Fabricante desconocido"} · ${dev.isGateway ? "Gateway" : "LAN"}`}
        onClose={onClose}
      />

      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        <MetricPair rxBps={dev.rxBps} txBps={dev.txBps} />

        <div className="rounded-xl p-3 bg-slate-900/60 border border-slate-800/70 space-y-2 text-xs">
          <InfoRow label="IP Local" value={dev.ip} mono />
          <InfoRow label="Dirección MAC" value={dev.mac} mono />
          <InfoRow label="Fabricante (OUI)" value={dev.vendor || "Desconocido"} />
          <InfoRow label="Tipo" value={dev.deviceType.toUpperCase()} />
          <InfoRow label="Estado" value={dev.online ? "En línea" : "Inactivo"} />
        </div>

        {conns.length > 0 && (
          <div>
            <div className="text-xs font-semibold text-slate-200 mb-2">
              Flujos locales ({conns.length})
            </div>
            <div className="space-y-2">
              {conns.map((c) => {
                const app = appMap.get(c.appId);
                if (!app) return null;
                return (
                  <button
                    key={c.id}
                    onClick={() => onSelect({ kind: "app", id: app.id })}
                    className="w-full text-left p-2.5 rounded-xl glass-card cursor-pointer"
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-medium text-white">{app.name}</span>
                      <span className="font-mono-num text-indigo-300">
                        :{c.remotePort} ({c.protocol})
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </>
  );
};

const LocalHostInspector: React.FC<{
  snapshot: TelemetrySnapshot;
  engineStatus: EngineStatus | null;
  onClose: () => void;
}> = ({ snapshot, engineStatus, onClose }) => (
  <>
    <DrawerHeader
      icon={<Cpu className="w-5 h-5 text-cyan-400" />}
      title={snapshot.localHost.hostname}
      subtitle={`${snapshot.localHost.localIp} · ${snapshot.localHost.interfaceName}`}
      onClose={onClose}
    />
    <div className="flex-1 overflow-y-auto p-4 space-y-4">
      <MetricPair
        rxBps={snapshot.totals.rxBps}
        txBps={snapshot.totals.txBps}
        totalRx={snapshot.totals.totalRxBytes}
        totalTx={snapshot.totals.totalTxBytes}
      />

      <div className="rounded-xl p-3 bg-slate-900/60 border border-slate-800/70 space-y-2 text-xs">
        <InfoRow label="Interfaz activa" value={snapshot.localHost.interfaceName} />
        <InfoRow label="IP Local" value={snapshot.localHost.localIp} mono />
        <InfoRow label="Gateway" value={snapshot.localHost.gatewayIp} mono />
        <InfoRow
          label="Modo Motor"
          value={(engineStatus?.engineMode ?? "mock").toUpperCase()}
          mono
        />
        <InfoRow
          label="Privilegios Admin"
          value={
            engineStatus?.etwActive
              ? "Sí (ETW habilitado)"
              : engineStatus?.elevated
                ? "Sí (Administrador / root)"
                : "No (Modo estándar)"
          }
        />
        <InfoRow
          label="Consumo por app"
          value={
            engineStatus?.etwActive
              ? "Exacto por socket (ETW)"
              : "Estimado (NIC real + I/O)"
          }
        />
      </div>

      {(engineStatus?.warnings?.length ?? 0) > 0 && (
        <div className="rounded-xl p-3 bg-amber-500/10 border border-amber-400/30 space-y-1.5 text-[11px] text-amber-200">
          <div className="font-semibold text-amber-300">Diagnósticos del Motor</div>
          {engineStatus?.warnings?.map((w, idx) => (
            <div key={idx} className="text-amber-100/85 leading-snug">
              • {w}
            </div>
          ))}
        </div>
      )}
    </div>
  </>
);

const InfoRow: React.FC<{ label: string; value: string; mono?: boolean }> = ({
  label,
  value,
  mono,
}) => (
  <div className="flex items-center justify-between gap-2">
    <span className="text-slate-400">{label}</span>
    <span
      className={`text-slate-200 truncate text-right ${mono ? "font-mono-num text-[11px]" : ""}`}
    >
      {value}
    </span>
  </div>
);
