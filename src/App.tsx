import React, { useCallback, useEffect, useRef, useState } from "react";
import { HomeView } from "./components/HomeView";
import { InspectorDrawer } from "./components/InspectorDrawer";
import { LumenVeinSplash } from "./components/LumenVeinBrand";
import { NetworkMapCanvas } from "./components/NetworkMapCanvas";
import { AlertsView, AppsView, LanView } from "./components/SecondaryViews";
import { SettingsView } from "./components/SettingsView";
import { ShieldView } from "./components/ShieldView";
import { Sidebar } from "./components/Sidebar";
import { TopBar } from "./components/TopBar";
import { TrafficSparkBar } from "./components/TrafficSparkBar";
import { WorldGeoMap } from "./components/WorldGeoMap";
import { useI18n } from "./i18n";
import { TelemetryBridge } from "./services/telemetryBridge";
import {
  EngineStatus,
  FirewallHistoryEntry,
  FirewallPolicy,
  MapFilter,
  NetworkAlert,
  OsFirewallRulesResponse,
  SelectedEntity,
  ShieldCategories,
  ShieldStatus,
  TelemetrySnapshot,
  TrafficPoint,
  ViewMode,
} from "./types/telemetry";

const SPLASH_PREF_KEY = "lumenvein.splashEnabled";

function readInitialSplashEnabled(): boolean {
  try {
    return window.localStorage.getItem(SPLASH_PREF_KEY) !== "false";
  } catch {
    return true;
  }
}

export const App: React.FC = () => {
  const { t } = useI18n();
  const bridgeRef = useRef<TelemetryBridge | null>(null);

  const [splashEnabled, setSplashEnabled] = useState<boolean>(readInitialSplashEnabled);
  const [showSplash, setShowSplash] = useState<boolean>(readInitialSplashEnabled);

  const [snapshot, setSnapshot] = useState<TelemetrySnapshot | null>(null);
  const [engineStatus, setEngineStatus] = useState<EngineStatus | null>(null);
  const [history, setHistory] = useState<TrafficPoint[]>([]);
  const [alerts, setAlerts] = useState<NetworkAlert[]>([]);

  // v0.4.0 state: Firewall history, live OS blocked rules, Shield DNS, System Tray
  const [firewallHistory, setFirewallHistory] = useState<FirewallHistoryEntry[]>([]);
  const [osRules, setOsRules] = useState<OsFirewallRulesResponse | null>(null);
  const [loadingOsRules, setLoadingOsRules] = useState<boolean>(false);
  const [shieldStatus, setShieldStatus] = useState<ShieldStatus | null>(null);
  const [togglingShield, setTogglingShield] = useState<boolean>(false);
  const [restoringDns, setRestoringDns] = useState<boolean>(false);
  const [reloadingLists, setReloadingLists] = useState<boolean>(false);
  const [minimizeToTray, setMinimizeToTray] = useState<boolean>(false);
  const [trayAvailable, setTrayAvailable] = useState<boolean>(true);

  const [viewMode, setViewMode] = useState<ViewMode>("home");
  const [filter, setFilter] = useState<MapFilter>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [selected, setSelected] = useState<SelectedEntity>(null);
  const [paused, setPaused] = useState<boolean>(false);
  const [graphExpanded, setGraphExpanded] = useState<boolean>(true);
  const [resetSignal, setResetSignal] = useState<number>(0);
  const [scanningLan, setScanningLan] = useState<boolean>(false);
  const [toast, setToast] = useState<string | null>(null);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    window.setTimeout(() => {
      setToast((prev) => (prev === msg ? null : prev));
    }, 3600);
  }, []);

  const refreshOsRules = useCallback(async () => {
    if (!bridgeRef.current) return;
    setLoadingOsRules(true);
    try {
      const res = await bridgeRef.current.getOsBlockedRules();
      setOsRules(res);
    } finally {
      setLoadingOsRules(false);
    }
  }, []);

  useEffect(() => {
    const bridge = new TelemetryBridge();
    bridgeRef.current = bridge;

    void bridge
      .start({
        onStatus: (st) => {
          setEngineStatus(st);
          if (st.engineMode === "mock") {
            setHistory(bridge.getSeedHistory());
            setAlerts(bridge.getInitialAlerts());
          }
        },
        onSnapshot: (snap) => {
          setSnapshot(snap);
          setHistory((prev) => [...prev.slice(-89), snap.historyPoint]);
        },
        onAlert: (alert) => {
          setAlerts((prev) => [alert, ...prev].slice(0, 60));
        },
        onFirewallHistory: (entries) => {
          setFirewallHistory(entries);
        },
        onShieldStatus: (st) => {
          setShieldStatus(st);
        },
        onTrayTogglePause: () => {
          setPaused((prev) => {
            const next = !prev;
            bridge.setPaused(next);
            return next;
          });
        },
      })
      .then(async () => {
        const [fwHist, shStatus, settings] = await Promise.all([
          bridge.getFirewallHistory(),
          bridge.getShieldStatus(),
          bridge.getAppSettings(),
        ]);
        setFirewallHistory(fwHist);
        setShieldStatus(shStatus);
        setMinimizeToTray(settings.minimizeToTray);
        setTrayAvailable(settings.trayAvailable);
      });

    return () => {
      bridge.stop();
    };
  }, []);

  const handleTogglePause = () => {
    setPaused((prev) => {
      const next = !prev;
      bridgeRef.current?.setPaused(next);
      return next;
    });
  };

  const handleToggleAppPolicy = async (
    appId: string,
    exePath: string,
    policy: FirewallPolicy
  ) => {
    const res = await bridgeRef.current?.setAppPolicy(appId, exePath, policy);
    if (res) {
      showToast(res.message);
      const hist = await bridgeRef.current?.getFirewallHistory();
      if (hist) setFirewallHistory(hist);
    }
  };

  const handleToggleHostBlock = async (ip: string, blocked: boolean) => {
    const res = await bridgeRef.current?.setHostBlock(ip, blocked);
    if (res) {
      showToast(res.message);
      const hist = await bridgeRef.current?.getFirewallHistory();
      if (hist) setFirewallHistory(hist);
    }
  };

  const handleRemoveOsNetpulseRule = async (ruleName: string) => {
    const res = await bridgeRef.current?.removeOsNetpulseRule(ruleName);
    if (res) {
      showToast(res.message);
      await refreshOsRules();
      const hist = await bridgeRef.current?.getFirewallHistory();
      if (hist) setFirewallHistory(hist);
    }
  };

  const handleClearFirewallHistory = async () => {
    const res = await bridgeRef.current?.clearFirewallHistory();
    if (res) {
      setFirewallHistory([]);
      showToast(res.message);
    }
  };

  const handleQuickUnblockHistoryEntry = async (entry: FirewallHistoryEntry) => {
    if (entry.targetType === "ip") {
      await handleToggleHostBlock(entry.target, false);
      return;
    }
    const matchingApp = snapshot?.apps.find(
      (a) =>
        a.exePath.toLowerCase() === entry.target.toLowerCase() ||
        a.name.toLowerCase() === entry.displayName.toLowerCase()
    );
    if (matchingApp) {
      await handleToggleAppPolicy(matchingApp.id, matchingApp.exePath, "allow");
    } else {
      showToast(t.toastNoActiveSockets);
    }
  };

  const handleToggleShieldEnabled = async (enabled: boolean) => {
    setTogglingShield(true);
    try {
      const res = await bridgeRef.current?.setShieldEnabled(enabled);
      if (res) showToast(res.message);
      const st = await bridgeRef.current?.getShieldStatus();
      if (st) setShieldStatus(st);
    } finally {
      setTogglingShield(false);
    }
  };

  const handleUpdateShieldCategories = async (categories: ShieldCategories) => {
    const st = await bridgeRef.current?.updateShieldCategories(categories);
    if (st) setShieldStatus(st);
  };

  const handleAddShieldCustomDomain = async (domain: string) => {
    const res = await bridgeRef.current?.addShieldCustomDomain(domain);
    if (res) showToast(res.message);
    const st = await bridgeRef.current?.getShieldStatus();
    if (st) setShieldStatus(st);
  };

  const handleRemoveShieldCustomDomain = async (domain: string) => {
    const res = await bridgeRef.current?.removeShieldCustomDomain(domain);
    if (res) showToast(res.message);
    const st = await bridgeRef.current?.getShieldStatus();
    if (st) setShieldStatus(st);
  };

  const handleResetShieldStats = async () => {
    const st = await bridgeRef.current?.resetShieldStats();
    if (st) {
      setShieldStatus(st);
      showToast(t.toastShieldReset);
    }
  };

  const handleReloadBlocklists = async () => {
    setReloadingLists(true);
    try {
      const res = await bridgeRef.current?.reloadShieldBlocklists();
      if (res) showToast(res.message);
      const st = await bridgeRef.current?.getShieldStatus();
      if (st) setShieldStatus(st);
    } finally {
      setReloadingLists(false);
    }
  };

  const handleTestShieldBlock = async () => {
    const res = await bridgeRef.current?.testShieldBlock();
    if (res) showToast(res.message);
    const st = await bridgeRef.current?.getShieldStatus();
    if (st) setShieldStatus(st);
  };

  const handleRestoreSystemDns = async () => {
    setRestoringDns(true);
    try {
      const res = await bridgeRef.current?.restoreSystemDns();
      if (res) showToast(res.message);
      const st = await bridgeRef.current?.getShieldStatus();
      if (st) setShieldStatus(st);
    } finally {
      setRestoringDns(false);
    }
  };

  const handleToggleMinimizeToTray = async () => {
    const next = !minimizeToTray;
    const saved = await bridgeRef.current?.setMinimizeToTray(next);
    if (saved) {
      setMinimizeToTray(saved.minimizeToTray);
      setTrayAvailable(saved.trayAvailable);
      showToast(saved.minimizeToTray ? t.toastTrayOn : t.toastTrayOff);
    }
  };

  const handleToggleSplashEnabled = () => {
    setSplashEnabled((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem(SPLASH_PREF_KEY, String(next));
      } catch {
        // ignore
      }
      return next;
    });
  };

  const handleScanLan = async () => {
    setScanningLan(true);
    try {
      const res = await bridgeRef.current?.triggerLanScan();
      if (res) {
        showToast(t.toastLanDone(res.discoveredCount, res.durationMs));
      }
    } finally {
      window.setTimeout(() => setScanningLan(false), 350);
    }
  };

  const handleSelectAlert = (alert: NetworkAlert) => {
    if (!alert.relatedNodeId) return;
    if (alert.relatedNodeId.startsWith("app:")) {
      setSelected({ kind: "app", id: alert.relatedNodeId });
      setViewMode("topology");
    } else if (alert.relatedNodeId.startsWith("host:")) {
      setSelected({ kind: "remote", id: alert.relatedNodeId });
      setViewMode("topology");
    } else if (alert.relatedNodeId.startsWith("lan:")) {
      setSelected({ kind: "lan", id: alert.relatedNodeId });
      setViewMode("topology");
    }
  };

  return (
    <div className="w-screen h-screen flex bg-[#08090A] text-[#F7F8F8] overflow-hidden">
      <LumenVeinSplash visible={showSplash} onFinish={() => setShowSplash(false)} />

      <Sidebar
        viewMode={viewMode}
        onChangeView={setViewMode}
        engineStatus={engineStatus}
        alertCount={alerts.length}
        blockedCount={snapshot?.totals.blockedCount ?? 0}
        shieldBlockedCount={shieldStatus?.totalBlocked ?? 0}
        shieldEnabled={Boolean(shieldStatus?.enabled)}
        lanCount={snapshot?.lanDevices.length ?? 0}
        appCount={snapshot?.apps.length ?? 0}
        minimizeToTray={minimizeToTray}
        trayAvailable={trayAvailable}
        onToggleMinimizeToTray={handleToggleMinimizeToTray}
      />

      <div className="flex-1 flex flex-col min-w-0 h-full overflow-hidden">
        <TopBar
          snapshot={snapshot}
          viewMode={viewMode}
          filter={filter}
          onChangeFilter={setFilter}
          searchQuery={searchQuery}
          onChangeSearch={setSearchQuery}
          paused={paused}
          onTogglePause={handleTogglePause}
          onResetCamera={() => setResetSignal((n) => n + 1)}
        />

        <div className="flex-1 flex min-h-0 overflow-hidden relative">
          <main className="flex-1 flex flex-col min-w-0 h-full overflow-hidden relative">
            <div className="flex-1 min-h-0 relative overflow-hidden">
              <div key={viewMode} className="w-full h-full tab-crossfade">
                {viewMode === "home" && (
                  <HomeView
                    snapshot={snapshot}
                    engineStatus={engineStatus}
                    shieldStatus={shieldStatus}
                    history={history}
                    togglingShield={togglingShield}
                    onToggleShield={(en) => void handleToggleShieldEnabled(en)}
                    onNavigate={setViewMode}
                    onSelectEntity={setSelected}
                  />
                )}
                {viewMode === "topology" && (
                  <NetworkMapCanvas
                    snapshot={snapshot}
                    filter={filter}
                    searchQuery={searchQuery}
                    selected={selected}
                    onSelect={setSelected}
                    resetSignal={resetSignal}
                  />
                )}
                {viewMode === "world" && (
                  <WorldGeoMap
                    snapshot={snapshot}
                    engineStatus={engineStatus}
                    filter={filter}
                    searchQuery={searchQuery}
                    selected={selected}
                    onSelect={setSelected}
                  />
                )}
                {viewMode === "apps" && (
                  <AppsView
                    snapshot={snapshot}
                    searchQuery={searchQuery}
                    onSelect={setSelected}
                    onToggleAppPolicy={handleToggleAppPolicy}
                    firewallHistory={firewallHistory}
                    osRules={osRules}
                    loadingOsRules={loadingOsRules}
                    onRefreshOsRules={() => void refreshOsRules()}
                    onRemoveOsNetpulseRule={(name) => void handleRemoveOsNetpulseRule(name)}
                    onQuickUnblockHistoryEntry={(entry) =>
                      void handleQuickUnblockHistoryEntry(entry)
                    }
                    onClearFirewallHistory={() => void handleClearFirewallHistory()}
                  />
                )}
                {viewMode === "shield" && (
                  <ShieldView
                    status={shieldStatus}
                    toggling={togglingShield}
                    restoringDns={restoringDns}
                    reloadingLists={reloadingLists}
                    onToggleEnabled={(en) => void handleToggleShieldEnabled(en)}
                    onRestoreSystemDns={() => void handleRestoreSystemDns()}
                    onUpdateCategories={(cats) => void handleUpdateShieldCategories(cats)}
                    onAddCustomDomain={handleAddShieldCustomDomain}
                    onRemoveCustomDomain={handleRemoveShieldCustomDomain}
                    onReloadBlocklists={() => void handleReloadBlocklists()}
                    onResetStats={() => void handleResetShieldStats()}
                    onTestBlock={() => void handleTestShieldBlock()}
                  />
                )}
                {viewMode === "lan" && (
                  <LanView
                    snapshot={snapshot}
                    searchQuery={searchQuery}
                    scanning={scanningLan}
                    onScanLan={handleScanLan}
                    onSelect={setSelected}
                  />
                )}
                {viewMode === "alerts" && (
                  <AlertsView alerts={alerts} onSelectAlert={handleSelectAlert} />
                )}
                {viewMode === "settings" && (
                  <SettingsView
                    engineStatus={engineStatus}
                    minimizeToTray={minimizeToTray}
                    trayAvailable={trayAvailable}
                    onToggleMinimizeToTray={() => void handleToggleMinimizeToTray()}
                    splashEnabled={splashEnabled}
                    onToggleSplashEnabled={handleToggleSplashEnabled}
                    onPreviewSplash={() => setShowSplash(true)}
                    onNotify={showToast}
                  />
                )}
              </div>
            </div>

            {(viewMode === "topology" || viewMode === "world") && (
              <TrafficSparkBar
                history={history}
                alerts={alerts}
                expanded={graphExpanded}
                onToggleExpand={() => setGraphExpanded((v) => !v)}
                onSelectAlert={handleSelectAlert}
              />
            )}

            {toast && (
              <div className="absolute bottom-14 left-1/2 -translate-x-1/2 z-40 px-4 py-2 rounded-xl glass-panel border-cyan-400/35 text-xs text-cyan-100 shadow-2xl">
                {toast}
              </div>
            )}
          </main>

          <InspectorDrawer
            selected={selected}
            snapshot={snapshot}
            engineStatus={engineStatus}
            onClose={() => setSelected(null)}
            onSelect={setSelected}
            onToggleAppPolicy={handleToggleAppPolicy}
            onToggleHostBlock={handleToggleHostBlock}
          />
        </div>
      </div>
    </div>
  );
};

export default App;
