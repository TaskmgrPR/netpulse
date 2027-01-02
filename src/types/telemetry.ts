// Canonical TypeScript contract — mirrors CONTRACT.md and src-tauri/src/models.rs 1:1

export type EngineMode = "live" | "partial" | "mock";
export type FirewallPolicy = "allow" | "block";
export type TransportProtocol = "TCP" | "UDP" | "ICMP" | "QUIC" | "OTHER";
export type ConnectionState =
  | "ESTABLISHED"
  | "LISTEN"
  | "SYN_SENT"
  | "TIME_WAIT"
  | "CLOSE_WAIT"
  | "UDP_ACTIVE"
  | "BLOCKED";

export type AppCategory =
  | "browser"
  | "dev"
  | "system"
  | "media"
  | "messaging"
  | "game"
  | "other";

export type LanDeviceType = "router" | "phone" | "pc" | "iot" | "server" | "unknown";
export type HostReputation = "trusted" | "neutral" | "suspicious";

export interface TelemetrySnapshot {
  timestampMs: number;
  engineMode: EngineMode;
  elevated: boolean;
  localHost: LocalHostInfo;
  totals: BandwidthTotals;
  apps: AppNode[];
  remoteHosts: RemoteHostNode[];
  lanDevices: LanDeviceNode[];
  connections: ConnectionEdge[];
  historyPoint: TrafficPoint;
}

export interface LocalHostInfo {
  hostname: string;
  localIp: string;
  gatewayIp: string;
  interfaceName: string;
  lat?: number;
  lon?: number;
  countryCode?: string;
}

export interface BandwidthTotals {
  rxBps: number;
  txBps: number;
  totalRxBytes: number;
  totalTxBytes: number;
  activeConnections: number;
  blockedCount: number;
}

export interface AppNode {
  id: string;
  name: string;
  processName: string;
  exePath: string;
  pids: number[];
  category: AppCategory;
  policy: FirewallPolicy;
  rxBps: number;
  txBps: number;
  totalRxBytes: number;
  totalTxBytes: number;
  connectionCount: number;
  firstSeenMs: number;
  isNew?: boolean;
}

export interface RemoteHostNode {
  id: string;
  ip: string;
  hostname?: string;
  countryCode: string;
  countryName: string;
  city?: string;
  asn?: string;
  org?: string;
  lat?: number;
  lon?: number;
  rxBps: number;
  txBps: number;
  totalRxBytes: number;
  totalTxBytes: number;
  reputation: HostReputation;
  blocked: boolean;
}

export interface LanDeviceNode {
  id: string;
  ip: string;
  mac: string;
  hostname?: string;
  vendor?: string;
  deviceType: LanDeviceType;
  isGateway: boolean;
  online: boolean;
  rxBps: number;
  txBps: number;
  lastSeenMs: number;
}

export interface ConnectionEdge {
  id: string;
  appId: string;
  targetId: string;
  targetKind: "remote" | "lan";
  protocol: TransportProtocol;
  localPort: number;
  remotePort: number;
  state: ConnectionState;
  rxBps: number;
  txBps: number;
  encrypted: boolean;
  blocked: boolean;
}

export interface TrafficPoint {
  timestampMs: number;
  rxBps: number;
  txBps: number;
  alertId?: string;
}

export interface NetworkAlert {
  id: string;
  timestampMs: number;
  severity: "info" | "warning" | "critical";
  kind:
    | "new_app"
    | "new_lan_device"
    | "traffic_spike"
    | "blocked_attempt"
    | "suspicious_host";
  title: string;
  detail: string;
  relatedNodeId?: string;
}

export interface EngineStatus {
  engineMode: EngineMode;
  elevated: boolean;
  etwActive: boolean;
  ipHelperActive: boolean;
  lanScannerActive: boolean;
  geoipLoaded: boolean;
  firewallReady: boolean;
  message?: string;
  warnings?: string[];
}

export interface PolicyResult {
  success: boolean;
  message: string;
}

export interface LanScanResult {
  discoveredCount: number;
  durationMs: number;
}

export interface FirewallHistoryEntry {
  id: string;
  timestampMs: number;
  targetType: "app" | "ip";
  target: string;
  displayName: string;
  action: "block" | "allow";
  platform: string;
  success: boolean;
  message: string;
}

export interface OsBlockedRule {
  id: string;
  name: string;
  direction: "outbound" | "inbound" | "both";
  program?: string;
  remoteAddresses?: string;
  protocol: string;
  enabled: boolean;
  source: "netpulse" | "system";
  canRemove: boolean;
}

export interface OsFirewallRulesResponse {
  supported: boolean;
  platform: string;
  rules: OsBlockedRule[];
  message?: string;
}

export interface ShieldCategories {
  malwarePhishing: boolean;
  scamsSuspicious: boolean;
  trackers: boolean;
  adult: boolean;
}

export interface ShieldCategoryCounts {
  malwarePhishing: number;
  scamsSuspicious: number;
  trackers: number;
  adult: number;
  custom: number;
  imported: number;
}

export interface ShieldDomainCount {
  domain: string;
  category: string;
  hits: number;
}

export interface ShieldBlockEvent {
  id: string;
  timestampMs: number;
  domain: string;
  category: string;
  queryType: string;
}

export interface ShieldQueryEvent {
  id: string;
  timestampMs: number;
  domain: string;
  queryType: string;
  blocked: boolean;
  category?: string;
}

export interface ShieldStatus {
  enabled: boolean;
  activeListening: boolean;
  ipv6Protected: boolean;
  recoveryPending: boolean;
  listenAddr: string;
  upstreamDns: string;
  categories: ShieldCategories;
  customDomains: string[];
  bundledDomainCount: number;
  importedDomainCount: number;
  importedFileCount: number;
  blocklistsDir: string;
  totalQueriesSeen: number;
  totalBlocked: number;
  blockedToday: number;
  dailyBlockedDate: string;
  categoryCounts: ShieldCategoryCounts;
  topBlockedDomains: ShieldDomainCount[];
  recentEvents: ShieldBlockEvent[];
  recentQueries: ShieldQueryEvent[];
  message?: string;
}

export interface AppSettings {
  minimizeToTray: boolean;
  trayAvailable: boolean;
}

export type ViewMode =
  | "home"
  | "topology"
  | "world"
  | "apps"
  | "shield"
  | "lan"
  | "alerts"
  | "settings";
export type MapFilter = "all" | "active" | "remote" | "lan" | "blocked";

export type SelectedEntity =
  | { kind: "host" }
  | { kind: "app"; id: string }
  | { kind: "remote"; id: string }
  | { kind: "lan"; id: string }
  | null;
