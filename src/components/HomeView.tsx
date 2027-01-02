import React, { useMemo } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  ArrowUpRight,
  Cpu,
  Globe2,
  Lock,
  Network,
  Radio,
  ShieldCheck,
  ShieldOff,
  Wifi,
} from "lucide-react";
import { useI18n } from "../i18n";
import {
  EngineStatus,
  SelectedEntity,
  ShieldStatus,
  TelemetrySnapshot,
  TrafficPoint,
  ViewMode,
} from "../types/telemetry";
import { formatBps } from "../utils/format";
import { NumberOdometer } from "./NumberOdometer";

interface HomeViewProps {
  snapshot: TelemetrySnapshot | null;
  engineStatus: EngineStatus | null;
  shieldStatus: ShieldStatus | null;
  history: TrafficPoint[];
  togglingShield: boolean;
  onToggleShield: (enabled: boolean) => void;
  onNavigate: (view: ViewMode) => void;
  onSelectEntity: (entity: SelectedEntity) => void;
}

/** Lightweight smooth SVG Bezier path from normalized Y values */
function buildSmoothPath(points: Array<{ x: number; y: number }>): string {
  if (points.length === 0) return "";
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  let d = `M ${points[0].x.toFixed(1)} ${points[0].y.toFixed(1)}`;
  for (let i = 1; i < points.length; i++) {
    const prev = points[i - 1];
    const curr = points[i];
    const cx = ((prev.x + curr.x) * 0.5).toFixed(1);
    d += ` C ${cx} ${prev.y.toFixed(1)}, ${cx} ${curr.y.toFixed(1)}, ${curr.x.toFixed(1)} ${curr.y.toFixed(1)}`;
  }
  return d;
}

export const HomeView: React.FC<HomeViewProps> = ({
  snapshot,
  engineStatus,
  shieldStatus,
  history,
  togglingShield,
  onToggleShield,
  onNavigate,
  onSelectEntity,
}) => {
  const { t, lang } = useI18n();
  const isEn = lang === "en";

  const rxBps = snapshot?.totals.rxBps ?? 0;
  const txBps = snapshot?.totals.txBps ?? 0;
  const totalBps = rxBps + txBps;
  const activeConnections = snapshot?.totals.activeConnections ?? 0;
  const activeAppsCount = snapshot?.apps.length ?? 0;

  // Protocol breakdown (TCP vs UDP/QUIC)
  const { tcpCount, udpCount } = useMemo(() => {
    let tcp = 0;
    let udp = 0;
    for (const c of snapshot?.connections ?? []) {
      if (c.protocol === "TCP") tcp++;
      else if (c.protocol === "UDP" || c.protocol === "QUIC") udp++;
    }
    return { tcpCount: tcp, udpCount: udp };
  }, [snapshot]);

  // Top bandwidth-consuming application right now
  const topApp = useMemo(() => {
    const apps = snapshot?.apps ?? [];
    if (apps.length === 0) return null;
    return [...apps].sort((a, b) => b.rxBps + b.txBps - (a.rxBps + a.txBps))[0];
  }, [snapshot]);

  const topAppBps = topApp ? topApp.rxBps + topApp.txBps : 0;
  const topAppShare =
    totalBps > 0 && topAppBps > 0 ? Math.min(100, Math.round((topAppBps / totalBps) * 100)) : 0;

  // Top active remote host (resolved 100% offline from embedded Prefix DB / local MMDB)
  const topRemoteHost = useMemo(() => {
    const hosts = snapshot?.remoteHosts ?? [];
    if (hosts.length === 0) return null;
    return [...hosts].sort((a, b) => b.rxBps + b.txBps - (a.rxBps + a.txBps))[0];
  }, [snapshot]);

  // Build SVG Dual Speed Sparkline paths (zero Canvas/GPU overhead)
  const sparkData = useMemo(() => {
    const pts = history.slice(-36);
    const W = 520;
    const H = 108;
    if (pts.length < 2) {
      return { rxLine: "", rxArea: "", txLine: "", miniLine: "" };
    }
    let maxVal = 25_000;
    for (const p of pts) {
      if (p.rxBps > maxVal) maxVal = p.rxBps;
      if (p.txBps > maxVal) maxVal = p.txBps;
    }

    const rxPts = pts.map((p, i) => ({
      x: (i / (pts.length - 1)) * W,
      y: H - 10 - (p.rxBps / maxVal) * (H - 22),
    }));
    const txPts = pts.map((p, i) => ({
      x: (i / (pts.length - 1)) * W,
      y: H - 10 - (p.txBps / maxVal) * (H - 22),
    }));

    const rxLine = buildSmoothPath(rxPts);
    const rxArea = `${rxLine} L ${W} ${H} L 0 ${H} Z`;
    const txLine = buildSmoothPath(txPts);

    // Compact activity mini-sparkline for Card 4
    const mW = 120;
    const mH = 40;
    const sliceMini = pts.slice(-16);
    const miniPts = sliceMini.map((p, i) => ({
      x: (i / Math.max(1, sliceMini.length - 1)) * mW,
      y: mH - 4 - ((p.rxBps + p.txBps) / (maxVal * 1.35)) * (mH - 8),
    }));
    const miniLine = buildSmoothPath(miniPts);

    return { rxLine, rxArea, txLine, miniLine };
  }, [history]);

  const shieldEnabled = Boolean(shieldStatus?.enabled);
  const totalLoadedDomains = shieldStatus
    ? shieldStatus.bundledDomainCount +
      shieldStatus.importedDomainCount +
      shieldStatus.customDomains.length
    : 0;
  const blockedToday = shieldStatus?.blockedToday ?? 0;

  const engineBadge =
    engineStatus?.engineMode === "live"
      ? engineStatus.etwActive
        ? "100% Offline · ETW Kernel"
        : "100% Offline · Live Admin"
      : engineStatus?.engineMode === "partial"
        ? "100% Offline · Partial"
        : "100% Offline · Demo";

  const localInterfaceLabel = snapshot
    ? `${snapshot.localHost.interfaceName} · ${snapshot.localHost.gatewayIp || snapshot.localHost.localIp}`
    : "—";

  const localDnsLabel = shieldStatus?.upstreamDns
    ? `${shieldStatus.upstreamDns} (${isEn ? "Local" : "Local"})`
    : snapshot?.localHost.gatewayIp || "—";

  const remoteServerLabel = topRemoteHost
    ? [
        topRemoteHost.org || topRemoteHost.hostname || topRemoteHost.ip,
        topRemoteHost.asn ? `· ${topRemoteHost.asn}` : "",
        topRemoteHost.city
          ? `(${topRemoteHost.city}, ${topRemoteHost.countryCode})`
          : topRemoteHost.countryCode && topRemoteHost.countryCode !== "??"
            ? `(${topRemoteHost.countryName})`
            : "",
      ]
        .filter(Boolean)
        .join(" ")
    : isEn
      ? "No active remote host"
      : "Sin servidor remoto activo";

  return (
    <div className="h-full overflow-y-auto px-6 py-5 bg-[#08090A]">
      <div className="max-w-[1160px] mx-auto space-y-5">
        {/* Top Calm Linear Header */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-[22px] font-semibold tracking-[-0.02em] text-[#F7F8F8]">
              {t.homeTitle}
            </h1>
            <p className="text-xs text-[#8A8F98] mt-0.5">{t.homeSubtitle}</p>
          </div>
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-2 px-3 py-1.5 rounded-full neu-inset text-[11px] font-mono-num text-[#C8CDD6]">
              <span
                className={`w-2 h-2 rounded-full ${
                  engineStatus?.engineMode === "live"
                    ? "bg-emerald-400 shadow-[0_0_8px_#10B981]"
                    : engineStatus?.engineMode === "partial"
                      ? "bg-amber-400"
                      : "bg-cyan-400"
                }`}
              />
              {engineBadge}
            </span>
          </div>
        </div>

        {/* Asymmetric 3-Column Bento Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {/* CARD 1 (2 cols): Velocidad de Internet */}
          <section className="bento-card rounded-2xl p-5 md:col-span-2 flex flex-col justify-between min-h-[224px]">
            <div className="flex items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2 text-[13px] font-medium text-[#C8CDD6]">
                  <Activity className="w-4 h-4 text-cyan-400" />
                  <span>{t.homeSpeedTitle}</span>
                </div>
                <div className="flex flex-wrap items-baseline gap-7 mt-3">
                  <div>
                    <div className="flex items-baseline gap-2">
                      <span className="text-[30px] leading-none font-semibold tracking-[-0.02em] font-mono-num text-[#F7F8F8]">
                        {formatBps(rxBps)}
                      </span>
                      <ArrowDown className="w-4 h-4 text-cyan-400 shrink-0" />
                    </div>
                    <div className="text-[11px] text-[#8A8F98] mt-1.5">{t.homeDownload}</div>
                  </div>

                  <div>
                    <div className="flex items-baseline gap-2">
                      <span className="text-[30px] leading-none font-semibold tracking-[-0.02em] font-mono-num text-[#F7F8F8]">
                        {formatBps(txBps)}
                      </span>
                      <ArrowUp className="w-4 h-4 text-emerald-400 shrink-0" />
                    </div>
                    <div className="text-[11px] text-[#8A8F98] mt-1.5">{t.homeUpload}</div>
                  </div>
                </div>
              </div>

              <button
                onClick={() => onNavigate("topology")}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[11px] text-[#8A8F98] hover:text-[#F7F8F8] hover:bg-white/[0.05] border border-transparent hover:border-white/[0.08] transition-colors cursor-pointer"
              >
                <span>{t.navTopology}</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* Smooth Dual Area Sparkline */}
            <div className="mt-4 h-[92px] w-full">
              <svg
                viewBox="0 0 520 108"
                preserveAspectRatio="none"
                className="w-full h-full overflow-visible"
              >
                <defs>
                  <linearGradient id="lvHomeRxGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#22D3EE" stopOpacity="0.24" />
                    <stop offset="100%" stopColor="#22D3EE" stopOpacity="0.0" />
                  </linearGradient>
                </defs>
                <line
                  x1="0"
                  y1="36"
                  x2="520"
                  y2="36"
                  stroke="rgba(255,255,255,0.04)"
                  strokeDasharray="3 5"
                />
                <line
                  x1="0"
                  y1="72"
                  x2="520"
                  y2="72"
                  stroke="rgba(255,255,255,0.04)"
                  strokeDasharray="3 5"
                />
                {sparkData.rxArea && <path d={sparkData.rxArea} fill="url(#lvHomeRxGrad)" />}
                {sparkData.txLine && (
                  <path
                    d={sparkData.txLine}
                    fill="none"
                    stroke="#10B981"
                    strokeWidth="1.7"
                    strokeOpacity="0.82"
                    strokeLinecap="round"
                  />
                )}
                {sparkData.rxLine && (
                  <path
                    d={sparkData.rxLine}
                    fill="none"
                    stroke="#22D3EE"
                    strokeWidth="2.1"
                    strokeLinecap="round"
                  />
                )}
              </svg>
            </div>
          </section>

          {/* CARD 2 (1 col): Escudo Web (Shield) */}
          <section className="bento-card rounded-2xl p-5 flex flex-col justify-between min-h-[224px]">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[13px] font-medium text-[#C8CDD6]">
                {shieldEnabled ? (
                  <ShieldCheck className="w-4 h-4 text-emerald-400" />
                ) : (
                  <ShieldOff className="w-4 h-4 text-[#8A8F98]" />
                )}
                <span>{t.homeShieldTitle}</span>
              </div>
              <button
                onClick={() => onNavigate("shield")}
                className="text-[11px] text-[#8A8F98] hover:text-cyan-300 transition-colors cursor-pointer inline-flex items-center gap-0.5"
              >
                {t.homeOpen}
                <ArrowUpRight className="w-3 h-3" />
              </button>
            </div>

            <div className="flex items-center justify-between gap-4 my-4">
              <div
                className={`px-4 py-2 rounded-xl border text-base font-semibold tracking-wide font-mono-num ${
                  shieldEnabled
                    ? "bg-emerald-500/12 border-emerald-400/30 text-emerald-300 shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_6px_18px_rgba(16,185,129,0.12)]"
                    : "neu-inset text-[#8A8F98]"
                }`}
              >
                {shieldEnabled ? t.homeShieldActive : t.homeShieldInactive}
              </div>

              {/* Tactile soft-neumorphic toggle switch */}
              <button
                type="button"
                role="switch"
                aria-checked={shieldEnabled}
                aria-label={t.homeShieldTitle}
                disabled={togglingShield}
                onClick={() => onToggleShield(!shieldEnabled)}
                className={`relative w-14 h-8 rounded-full p-1 transition-all cursor-pointer disabled:opacity-50 ${
                  shieldEnabled
                    ? "bg-emerald-500/20 border border-emerald-400/40 shadow-[inset_0_2px_6px_rgba(0,0,0,0.5)]"
                    : "neu-inset"
                }`}
              >
                <span
                  className={`block w-6 h-6 rounded-full transition-transform duration-200 ${
                    shieldEnabled
                      ? "translate-x-6 bg-gradient-to-br from-cyan-300 to-emerald-400 shadow-[0_0_14px_rgba(34,211,238,0.45)]"
                      : "translate-x-0 bg-[#3B4049]"
                  }`}
                />
              </button>
            </div>

            <div className="space-y-1 text-[11px] font-mono-num text-[#8A8F98]">
              <div className="text-[#C8CDD6]">
                {shieldStatus?.ipv6Protected
                  ? "127.0.0.1:53 · IPv4 + IPv6"
                  : shieldStatus?.listenAddr || "127.0.0.1:53"}
              </div>
              <div>
                {totalLoadedDomains.toLocaleString()} {t.homeOfflineDomains}
              </div>
            </div>
          </section>

          {/* CARD 3 (1 col): Bloqueos Hoy (Number Odometer + Reinicio Diario) */}
          <section
            onClick={() => onNavigate("shield")}
            className="bento-card rounded-2xl p-5 flex flex-col justify-between min-h-[168px] cursor-pointer group"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-[13px] font-medium text-[#C8CDD6]">{t.homeBlockedToday}</span>
              <ArrowUpRight className="w-3.5 h-3.5 text-[#5E636B] group-hover:text-cyan-300 transition-colors" />
            </div>

            <div className="my-3 flex items-center">
              <NumberOdometer
                value={blockedToday}
                minDigits={5}
                variant="drum"
                size="lg"
                cyanAccent
              />
            </div>

            <div className="flex items-center justify-between text-[11px] text-[#8A8F98]">
              <span>{t.homeDailyReset}</span>
              {shieldStatus && shieldStatus.totalBlocked > blockedToday && (
                <span className="font-mono-num text-[#5E636B]">
                  Total: {shieldStatus.totalBlocked.toLocaleString()}
                </span>
              )}
            </div>
          </section>

          {/* CARD 4 (1 col): Conexiones Activas */}
          <section
            onClick={() => onNavigate("topology")}
            className="bento-card rounded-2xl p-5 flex flex-col justify-between min-h-[168px] cursor-pointer group"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[13px] font-medium text-[#C8CDD6]">
                <Network className="w-4 h-4 text-cyan-400" />
                <span>{t.homeActiveConnections}</span>
              </div>
              <ArrowUpRight className="w-3.5 h-3.5 text-[#5E636B] group-hover:text-cyan-300 transition-colors" />
            </div>

            <div className="flex items-end justify-between gap-3 my-2">
              <div>
                <div className="text-[32px] leading-none font-semibold font-mono-num text-[#F7F8F8]">
                  <NumberOdometer value={activeConnections} size="xl" />
                </div>
                <div className="text-[11px] font-mono-num text-[#8A8F98] mt-2">
                  {tcpCount} TCP · {udpCount} UDP/QUIC
                </div>
                <div className="text-[11px] text-[#5E636B] mt-0.5">
                  {activeAppsCount} {t.homeActiveApps}
                </div>
              </div>

              {sparkData.miniLine && (
                <svg viewBox="0 0 120 40" className="w-[104px] h-[36px] shrink-0 overflow-visible">
                  <path
                    d={sparkData.miniLine}
                    fill="none"
                    stroke="#22D3EE"
                    strokeWidth="1.9"
                    strokeLinecap="round"
                  />
                </svg>
              )}
            </div>
          </section>

          {/* CARD 5 (1 col): Mayor Consumo (Top App) */}
          <section
            onClick={() => {
              if (topApp) {
                onSelectEntity({ kind: "app", id: topApp.id });
              } else {
                onNavigate("apps");
              }
            }}
            className="bento-card rounded-2xl p-5 flex flex-col justify-between min-h-[168px] cursor-pointer group"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[13px] font-medium text-[#C8CDD6]">
                <Cpu className="w-4 h-4 text-cyan-400" />
                <span>{t.homeTopConsumer}</span>
              </div>
              <ArrowUpRight className="w-3.5 h-3.5 text-[#5E636B] group-hover:text-cyan-300 transition-colors" />
            </div>

            {topApp ? (
              <div className="space-y-3 my-1">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="w-8 h-8 rounded-lg neu-inset flex items-center justify-center text-xs font-mono-num font-semibold text-cyan-300 shrink-0 uppercase">
                      {topApp.name.slice(0, 2)}
                    </span>
                    <div className="min-w-0">
                      <div className="text-sm font-medium text-[#F7F8F8] truncate">
                        {topApp.processName || topApp.name}
                      </div>
                      <div className="text-[10px] font-mono-num text-[#5E636B]">
                        {topApp.connectionCount} {t.flows}
                      </div>
                    </div>
                  </div>
                  <span className="text-sm font-semibold font-mono-num text-[#F7F8F8] shrink-0">
                    {formatBps(topAppBps)}
                  </span>
                </div>

                <div>
                  <div className="h-1.5 w-full rounded-full neu-inset overflow-hidden">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-cyan-400 to-emerald-400 transition-all duration-300"
                      style={{ width: `${Math.max(topAppShare, topAppBps > 0 ? 6 : 0)}%` }}
                    />
                  </div>
                  <div className="text-[11px] text-[#8A8F98] mt-1.5 font-mono-num">
                    {topAppShare}% {t.homeOfTotalTraffic}
                  </div>
                </div>
              </div>
            ) : (
              <div className="text-xs text-[#5E636B] my-auto">{t.homeNoTrafficYet}</div>
            )}
          </section>

          {/* CARD 6 (3 cols full width): Red Local & Destino Principal (100% Offline) */}
          <section className="bento-card rounded-2xl p-5 md:col-span-2 xl:col-span-3">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3.5">
              <div className="flex items-center gap-2 text-[13px] font-medium text-[#C8CDD6]">
                <Globe2 className="w-4 h-4 text-cyan-400" />
                <span>{t.homeNetworkAndServer}</span>
              </div>
              <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-emerald-500/10 border border-emerald-400/25 text-[11px] font-medium text-emerald-300">
                <Lock className="w-3 h-3" />
                100% Offline
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <div className="flex items-center gap-2.5 px-3 py-2.5 rounded-xl neu-inset min-w-0">
                <Wifi className="w-4 h-4 text-cyan-400 shrink-0" />
                <div className="min-w-0">
                  <div className="text-[10px] text-[#5E636B]">{t.homeInterface}</div>
                  <div
                    className="font-mono-num text-[#E2E6ED] truncate"
                    title={snapshot?.localHost.localIp}
                  >
                    {localInterfaceLabel}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2.5 px-3 py-2.5 rounded-xl neu-inset min-w-0">
                <Radio className="w-4 h-4 text-emerald-400 shrink-0" />
                <div className="min-w-0">
                  <div className="text-[10px] text-[#5E636B]">{t.homeLocalDns}</div>
                  <div className="font-mono-num text-[#E2E6ED] truncate">{localDnsLabel}</div>
                </div>
              </div>

              <button
                type="button"
                onClick={() => {
                  if (topRemoteHost) {
                    onSelectEntity({ kind: "remote", id: topRemoteHost.id });
                  } else {
                    onNavigate("world");
                  }
                }}
                className="flex items-center justify-between gap-2 px-3 py-2.5 rounded-xl neu-inset hover:border-white/[0.14] text-left min-w-0 cursor-pointer transition-colors"
              >
                <div className="min-w-0">
                  <div className="text-[10px] text-[#5E636B]">{t.homePrimaryServer}</div>
                  <div className="font-mono-num text-[#E2E6ED] truncate">{remoteServerLabel}</div>
                </div>
                <ArrowUpRight className="w-3.5 h-3.5 text-[#5E636B] shrink-0" />
              </button>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};
