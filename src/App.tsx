import React, { useCallback, useEffect, useRef, useState } from "react";
import { InspectorDrawer } from "./components/InspectorDrawer";
import { NetworkMapCanvas } from "./components/NetworkMapCanvas";
import { AlertsView, AppsView, LanView } from "./components/SecondaryViews";
import { Sidebar } from "./components/Sidebar";
import { TopBar } from "./components/TopBar";
import { TrafficSparkBar } from "./components/TrafficSparkBar";
import { WorldGeoMap } from "./components/WorldGeoMap";
import { TelemetryBridge } from "./services/telemetryBridge";
import {
  EngineStatus,
  FirewallPolicy,
  MapFilter,
  NetworkAlert,
  SelectedEntity,
  TelemetrySnapshot,
  TrafficPoint,
  ViewMode,
} from "./types/telemetry";

export const App: React.FC = () => {
  const bridgeRef = useRef<TelemetryBridge | null>(null);

  const [snapshot, setSnapshot] = useState<TelemetrySnapshot | null>(null);
  const [engineStatus, setEngineStatus] = useState<EngineStatus | null>(null);
  const [history, setHistory] = useState<TrafficPoint[]>([]);
  const [alerts, setAlerts] = useState<NetworkAlert[]>([]);

  const [viewMode, setViewMode] = useState<ViewMode>("topology");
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
    }, 3200);
  }, []);

  useEffect(() => {
    const bridge = new TelemetryBridge();
    bridgeRef.current = bridge;

    void bridge.start({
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
    if (res) showToast(res.message);
  };

  const handleToggleHostBlock = async (ip: string, blocked: boolean) => {
    const res = await bridgeRef.current?.setHostBlock(ip, blocked);
    if (res) showToast(res.message);
  };

  const handleScanLan = async () => {
    setScanningLan(true);
    try {
      const res = await bridgeRef.current?.triggerLanScan();
      if (res) {
        showToast(
          `Escaneo LAN completado: ${res.discoveredCount} dispositivos (${res.durationMs} ms).`
        );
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
    <div className="w-screen h-screen flex bg-[#070A10] text-slate-100 overflow-hidden">
      <Sidebar
        viewMode={viewMode}
        onChangeView={setViewMode}
        engineStatus={engineStatus}
        alertCount={alerts.length}
        blockedCount={snapshot?.totals.blockedCount ?? 0}
        lanCount={snapshot?.lanDevices.length ?? 0}
        appCount={snapshot?.apps.length ?? 0}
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
