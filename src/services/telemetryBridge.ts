import {
  AppSettings,
  EngineStatus,
  FirewallHistoryEntry,
  FirewallPolicy,
  LanScanResult,
  NetworkAlert,
  OsFirewallRulesResponse,
  PolicyResult,
  ShieldCategories,
  ShieldStatus,
  TelemetrySnapshot,
  TrafficPoint,
} from "../types/telemetry";
import { MockTelemetryEngine } from "./mockTelemetry";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

export interface BridgeCallbacks {
  onSnapshot: (snapshot: TelemetrySnapshot) => void;
  onAlert: (alert: NetworkAlert) => void;
  onStatus: (status: EngineStatus) => void;
  onFirewallHistory?: (history: FirewallHistoryEntry[]) => void;
  onShieldStatus?: (shield: ShieldStatus) => void;
  onTrayTogglePause?: () => void;
}

export class TelemetryBridge {
  private mockEngine = new MockTelemetryEngine();
  private mockTimer: number | null = null;
  private unlistenFns: Array<() => void> = [];
  private liveModeActive = false;
  private paused = false;

  // Demo state for browser preview mode
  private demoHistory: FirewallHistoryEntry[] = [];
  private demoSettings: AppSettings = { minimizeToTray: false, trayAvailable: true };
  private demoShield: ShieldStatus = {
    enabled: false,
    activeListening: false,
    ipv6Protected: false,
    recoveryPending: false,
    listenAddr: "127.0.0.1:53",
    upstreamDns: "192.168.1.1",
    categories: {
      malwarePhishing: true,
      scamsSuspicious: true,
      trackers: true,
      adult: false,
    },
    customDomains: ["ejemplo-raro.xyz"],
    bundledDomainCount: 412,
    importedDomainCount: 0,
    importedFileCount: 0,
    blocklistsDir: "%APPDATA%\\LumenVein\\blocklists",
    totalQueriesSeen: 0,
    totalBlocked: 0,
    blockedToday: 0,
    dailyBlockedDate: new Date().toISOString().slice(0, 10),
    categoryCounts: {
      malwarePhishing: 0,
      scamsSuspicious: 0,
      trackers: 0,
      adult: 0,
      custom: 0,
      imported: 0,
    },
    topBlockedDomains: [],
    recentEvents: [],
    recentQueries: [],
    message: "Modo Demo: activa y prueba el Escudo Web para simular bloqueos DNS.",
  };

  public getSeedHistory(): TrafficPoint[] {
    return this.mockEngine.generateSeedHistory(75);
  }

  public getInitialAlerts(): NetworkAlert[] {
    return this.mockEngine.createInitialAlerts();
  }

  public setPaused(paused: boolean): void {
    this.paused = paused;
  }

  public async start(callbacks: BridgeCallbacks): Promise<void> {
    if (isTauriRuntime()) {
      try {
        const [{ invoke }, { listen }] = await Promise.all([
          import("@tauri-apps/api/core"),
          import("@tauri-apps/api/event"),
        ]);

        const status = await invoke<EngineStatus>("get_engine_status");
        callbacks.onStatus(status);

        if (status.engineMode !== "mock") {
          this.liveModeActive = true;
          const initial = await invoke<TelemetrySnapshot>("get_initial_snapshot");
          callbacks.onSnapshot(initial);

          const [
            unlistenSnap,
            unlistenAlert,
            unlistenStatus,
            unlistenFwHist,
            unlistenShield,
            unlistenTrayPause,
          ] = await Promise.all([
            listen<TelemetrySnapshot>("netpulse://snapshot", (event) => {
              if (!this.paused) callbacks.onSnapshot(event.payload);
            }),
            listen<NetworkAlert>("netpulse://alert", (event) => {
              callbacks.onAlert(event.payload);
            }),
            listen<EngineStatus>("netpulse://engine-status", (event) => {
              callbacks.onStatus(event.payload);
            }),
            listen<FirewallHistoryEntry[]>("netpulse://firewall-history", (event) => {
              callbacks.onFirewallHistory?.(event.payload);
            }),
            listen<ShieldStatus>("netpulse://shield-status", (event) => {
              callbacks.onShieldStatus?.(event.payload);
            }),
            listen<void>("netpulse://tray-toggle-pause", () => {
              callbacks.onTrayTogglePause?.();
            }),
          ]);

          this.unlistenFns.push(
            unlistenSnap,
            unlistenAlert,
            unlistenStatus,
            unlistenFwHist,
            unlistenShield,
            unlistenTrayPause
          );
          return;
        }
      } catch (err) {
        console.warn("[NetPulse] Tauri live backend unavailable, using Demo Engine:", err);
      }
    }

    // Fallback: Live Demo Simulator (runs smoothly in browser)
    this.liveModeActive = false;
    callbacks.onStatus({
      engineMode: "mock",
      elevated: false,
      etwActive: false,
      ipHelperActive: false,
      lanScannerActive: false,
      geoipLoaded: false,
      firewallReady: false,
      message: "Modo Demo interactivo — listo para conectar colectores nativos en Windows/Linux.",
    });

    const first = this.mockEngine.nextTick();
    callbacks.onSnapshot(first.snapshot);

    this.mockTimer = window.setInterval(() => {
      if (this.paused) return;
      const { snapshot, alert } = this.mockEngine.nextTick();
      callbacks.onSnapshot(snapshot);
      if (alert) callbacks.onAlert(alert);
    }, 1000);
  }

  public stop(): void {
    if (this.mockTimer !== null) {
      window.clearInterval(this.mockTimer);
      this.mockTimer = null;
    }
    for (const unlisten of this.unlistenFns) {
      unlisten();
    }
    this.unlistenFns = [];
  }

  public async setAppPolicy(
    appId: string,
    exePath: string,
    policy: FirewallPolicy
  ): Promise<PolicyResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<PolicyResult>("set_app_firewall_policy", {
        appId,
        exePath,
        policy,
      });
    }
    this.mockEngine.setAppPolicy(appId, policy);
    const msg =
      policy === "block"
        ? `Simulador: ${appId} bloqueado (regla lista para Windows Firewall).`
        : `Simulador: ${appId} permitido nuevamente.`;
    this.demoHistory.unshift({
      id: `demo-fwh-${Date.now()}`,
      timestampMs: Date.now(),
      targetType: "app",
      target: exePath,
      displayName: appId,
      action: policy,
      platform: "demo",
      success: true,
      message: msg,
    });
    return { success: true, message: msg };
  }

  public async setHostBlock(ip: string, blocked: boolean): Promise<PolicyResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<PolicyResult>("set_host_block", { ip, blocked });
    }
    this.mockEngine.setHostBlock(ip, blocked);
    const msg = blocked
      ? `Simulador: tráfico hacia ${ip} bloqueado.`
      : `Simulador: tráfico hacia ${ip} restaurado.`;
    this.demoHistory.unshift({
      id: `demo-fwh-${Date.now()}`,
      timestampMs: Date.now(),
      targetType: "ip",
      target: ip,
      displayName: ip,
      action: blocked ? "block" : "allow",
      platform: "demo",
      success: true,
      message: msg,
    });
    return { success: true, message: msg };
  }

  public async triggerLanScan(): Promise<LanScanResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<LanScanResult>("trigger_lan_scan");
    }
    return { discoveredCount: 4, durationMs: 180 };
  }

  // ---- v0.4.0 Firewall History & OS Blocked Rules ----

  public async getFirewallHistory(): Promise<FirewallHistoryEntry[]> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<FirewallHistoryEntry[]>("get_firewall_history");
    }
    return [...this.demoHistory];
  }

  public async clearFirewallHistory(): Promise<PolicyResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<PolicyResult>("clear_firewall_history");
    }
    this.demoHistory = [];
    return { success: true, message: "Historial demo limpiado." };
  }

  public async getOsBlockedRules(): Promise<OsFirewallRulesResponse> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<OsFirewallRulesResponse>("get_os_blocked_rules");
    }
    return {
      supported: true,
      platform: "demo",
      rules: [
        {
          id: "demo-rule-1",
          name: "NetPulse_Block_App_demo_OUT",
          direction: "outbound",
          program: "C:\\Program Files\\Example\\tracker.exe",
          protocol: "ANY",
          enabled: true,
          source: "netpulse",
          canRemove: true,
        },
        {
          id: "demo-rule-2",
          name: "Windows Defender Telemetry Block (Sistema)",
          direction: "outbound",
          program: "C:\\Windows\\System32\\CompatTelRunner.exe",
          protocol: "TCP",
          enabled: true,
          source: "system",
          canRemove: false,
        },
      ],
      message: "Reglas de ejemplo en modo Demo.",
    };
  }

  public async removeOsNetpulseRule(ruleName: string): Promise<PolicyResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<PolicyResult>("remove_os_netpulse_rule", { ruleName });
    }
    return { success: true, message: `Simulador: regla ${ruleName} eliminada.` };
  }

  // ---- v0.4.0 NetPulse Shield (Local DNS Sinkhole + Exact Counter) ----

  public async getShieldStatus(): Promise<ShieldStatus> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<ShieldStatus>("get_shield_status");
    }
    return { ...this.demoShield };
  }

  public async setShieldEnabled(enabled: boolean): Promise<PolicyResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<PolicyResult>("set_shield_enabled", { enabled });
    }
    this.demoShield = {
      ...this.demoShield,
      enabled,
      activeListening: enabled,
    };
    return {
      success: true,
      message: enabled
        ? "Simulador: LumenVein Shield activo (127.0.0.1:53)."
        : "Simulador: LumenVein Shield desactivado.",
    };
  }

  public async updateShieldCategories(categories: ShieldCategories): Promise<ShieldStatus> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<ShieldStatus>("update_shield_categories", { categories });
    }
    this.demoShield = { ...this.demoShield, categories };
    return { ...this.demoShield };
  }

  public async addShieldCustomDomain(domain: string): Promise<PolicyResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<PolicyResult>("add_shield_custom_domain", { domain });
    }
    const clean = domain.trim().toLowerCase();
    if (!clean.includes(".")) {
      return { success: false, message: "Dominio inválido." };
    }
    if (!this.demoShield.customDomains.includes(clean)) {
      this.demoShield = {
        ...this.demoShield,
        customDomains: [...this.demoShield.customDomains, clean].sort(),
      };
    }
    return { success: true, message: `Dominio añadido: ${clean}` };
  }

  public async removeShieldCustomDomain(domain: string): Promise<PolicyResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<PolicyResult>("remove_shield_custom_domain", { domain });
    }
    this.demoShield = {
      ...this.demoShield,
      customDomains: this.demoShield.customDomains.filter((d) => d !== domain),
    };
    return { success: true, message: `Dominio eliminado: ${domain}` };
  }

  public async resetShieldStats(): Promise<ShieldStatus> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<ShieldStatus>("reset_shield_stats");
    }
    this.demoShield = {
      ...this.demoShield,
      totalQueriesSeen: 0,
      totalBlocked: 0,
      blockedToday: 0,
      dailyBlockedDate: new Date().toISOString().slice(0, 10),
      categoryCounts: {
        malwarePhishing: 0,
        scamsSuspicious: 0,
        trackers: 0,
        adult: 0,
        custom: 0,
        imported: 0,
      },
      topBlockedDomains: [],
      recentEvents: [],
      recentQueries: [],
    };
    return { ...this.demoShield };
  }

  public async reloadShieldBlocklists(): Promise<PolicyResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<PolicyResult>("reload_shield_blocklists");
    }
    return {
      success: true,
      message: "Simulador: listas locales .txt listas para cargar en modo nativo.",
    };
  }

  public async restoreSystemDns(): Promise<PolicyResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<PolicyResult>("restore_system_dns");
    }
    this.demoShield = { ...this.demoShield, enabled: false, activeListening: false, recoveryPending: false };
    return {
      success: true,
      message: "Simulador: DNS del sistema restablecido a automático (DHCP).",
    };
  }

  public async testShieldBlock(): Promise<PolicyResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<PolicyResult>("test_shield_block");
    }
    const now = Date.now();
    this.demoShield = {
      ...this.demoShield,
      totalQueriesSeen: this.demoShield.totalQueriesSeen + 1,
      totalBlocked: this.demoShield.totalBlocked + 1,
      blockedToday: this.demoShield.blockedToday + 1,
      categoryCounts: {
        ...this.demoShield.categoryCounts,
        scamsSuspicious: this.demoShield.categoryCounts.scamsSuspicious + 1,
      },
      topBlockedDomains: [
        {
          domain: "scam-test.netpulse.local",
          category: "scams_suspicious",
          hits: this.demoShield.totalBlocked + 1,
        },
      ],
      recentEvents: [
        {
          id: `demo-sh-${now}`,
          timestampMs: now,
          domain: "scam-test.netpulse.local",
          category: "scams_suspicious",
          queryType: "A",
        },
        ...this.demoShield.recentEvents,
      ].slice(0, 50),
      recentQueries: [
        {
          id: `demo-sq-${now}`,
          timestampMs: now,
          domain: "scam-test.netpulse.local",
          queryType: "A",
          blocked: true,
          category: "scams_suspicious",
        },
        ...this.demoShield.recentQueries,
      ].slice(0, 80),
    };
    return {
      success: true,
      message: "Simulador: scam-test.netpulse.local bloqueado -> 0.0.0.0 (+1).",
    };
  }

  // ---- v0.4.0 App Settings (System Tray) ----

  public async getAppSettings(): Promise<AppSettings> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<AppSettings>("get_app_settings");
    }
    return { ...this.demoSettings };
  }

  public async setMinimizeToTray(enabled: boolean): Promise<AppSettings> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<AppSettings>("set_minimize_to_tray", { enabled });
    }
    this.demoSettings = { minimizeToTray: enabled, trayAvailable: true };
    return { ...this.demoSettings };
  }
}
