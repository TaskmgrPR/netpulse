import {
  EngineStatus,
  FirewallPolicy,
  LanScanResult,
  NetworkAlert,
  PolicyResult,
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
}

export class TelemetryBridge {
  private mockEngine = new MockTelemetryEngine();
  private mockTimer: number | null = null;
  private unlistenFns: Array<() => void> = [];
  private liveModeActive = false;
  private paused = false;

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

          const unlistenSnap = await listen<TelemetrySnapshot>(
            "netpulse://snapshot",
            (event) => {
              if (!this.paused) callbacks.onSnapshot(event.payload);
            }
          );
          const unlistenAlert = await listen<NetworkAlert>(
            "netpulse://alert",
            (event) => {
              callbacks.onAlert(event.payload);
            }
          );
          this.unlistenFns.push(unlistenSnap, unlistenAlert);
          return;
        }
      } catch (err) {
        console.warn("[NetPulse] Tauri live backend unavailable, using Demo Engine:", err);
      }
    }

    // Fallback: Live Demo Simulator (runs smoothly in browser & before Claude implements Rust collectors)
    this.liveModeActive = false;
    callbacks.onStatus({
      engineMode: "mock",
      elevated: false,
      etwActive: false,
      ipHelperActive: false,
      lanScannerActive: false,
      geoipLoaded: false,
      firewallReady: false,
      message: "Modo Demo interactivo — listo para conectar colectores Windows en src-tauri/src/collectors/",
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
    return {
      success: true,
      message:
        policy === "block"
          ? `Simulador: ${appId} bloqueado (regla lista para Windows Firewall).`
          : `Simulador: ${appId} permitido nuevamente.`,
    };
  }

  public async setHostBlock(ip: string, blocked: boolean): Promise<PolicyResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<PolicyResult>("set_host_block", { ip, blocked });
    }
    this.mockEngine.setHostBlock(ip, blocked);
    return {
      success: true,
      message: blocked
        ? `Simulador: tráfico hacia ${ip} bloqueado.`
        : `Simulador: tráfico hacia ${ip} restaurado.`,
    };
  }

  public async triggerLanScan(): Promise<LanScanResult> {
    if (this.liveModeActive && isTauriRuntime()) {
      const { invoke } = await import("@tauri-apps/api/core");
      return invoke<LanScanResult>("trigger_lan_scan");
    }
    return { discoveredCount: 4, durationMs: 180 };
  }
}
