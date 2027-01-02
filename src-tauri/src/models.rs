use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EngineMode {
    Live,
    Partial,
    Mock,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FirewallPolicy {
    Allow,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "UPPERCASE")]
pub enum TransportProtocol {
    Tcp,
    Udp,
    Icmp,
    Quic,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConnectionState {
    Established,
    Listen,
    SynSent,
    TimeWait,
    CloseWait,
    UdpActive,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetrySnapshot {
    pub timestamp_ms: u64,
    pub engine_mode: EngineMode,
    pub elevated: bool,
    pub local_host: LocalHostInfo,
    pub totals: BandwidthTotals,
    pub apps: Vec<AppNode>,
    pub remote_hosts: Vec<RemoteHostNode>,
    pub lan_devices: Vec<LanDeviceNode>,
    pub connections: Vec<ConnectionEdge>,
    pub history_point: TrafficPoint,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalHostInfo {
    pub hostname: String,
    pub local_ip: String,
    pub gateway_ip: String,
    pub interface_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BandwidthTotals {
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub active_connections: u32,
    pub blocked_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppNode {
    pub id: String,
    pub name: String,
    pub process_name: String,
    pub exe_path: String,
    pub pids: Vec<u32>,
    pub category: String, // "browser" | "dev" | "system" | "media" | "messaging" | "game" | "other"
    pub policy: FirewallPolicy,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub connection_count: u32,
    pub first_seen_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_new: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteHostNode {
    pub id: String,
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub country_code: String,
    pub country_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub reputation: String, // "trusted" | "neutral" | "suspicious"
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanDeviceNode {
    pub id: String,
    pub ip: String,
    pub mac: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    pub device_type: String, // "router" | "phone" | "pc" | "iot" | "server" | "unknown"
    pub is_gateway: bool,
    pub online: bool,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionEdge {
    pub id: String,
    pub app_id: String,
    pub target_id: String,
    pub target_kind: String, // "remote" | "lan"
    pub protocol: TransportProtocol,
    pub local_port: u16,
    pub remote_port: u16,
    pub state: ConnectionState,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub encrypted: bool,
    pub blocked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficPoint {
    pub timestamp_ms: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkAlert {
    pub id: String,
    pub timestamp_ms: u64,
    pub severity: String, // "info" | "warning" | "critical"
    pub kind: String,     // "new_app" | "new_lan_device" | "traffic_spike" | "blocked_attempt" | "suspicious_host"
    pub title: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_node_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineStatus {
    pub engine_mode: EngineMode,
    pub elevated: bool,
    pub etw_active: bool,
    pub ip_helper_active: bool,
    pub lan_scanner_active: bool,
    pub geoip_loaded: bool,
    pub firewall_ready: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyResult {
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanScanResult {
    pub discovered_count: u32,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallHistoryEntry {
    pub id: String,
    pub timestamp_ms: u64,
    pub target_type: String, // "app" | "ip"
    pub target: String,
    pub display_name: String,
    pub action: String, // "block" | "allow"
    pub platform: String,
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsBlockedRule {
    pub id: String,
    pub name: String,
    pub direction: String, // "outbound" | "inbound" | "both"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_addresses: Option<String>,
    pub protocol: String,
    pub enabled: bool,
    pub source: String, // "netpulse" | "system"
    pub can_remove: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OsFirewallRulesResponse {
    pub supported: bool,
    pub platform: String,
    pub rules: Vec<OsBlockedRule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ShieldCategories {
    pub malware_phishing: bool,
    pub scams_suspicious: bool,
    pub trackers: bool,
    pub adult: bool,
}

impl Default for ShieldCategories {
    fn default() -> Self {
        Self {
            malware_phishing: true,
            scams_suspicious: true,
            trackers: true,
            adult: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ShieldCategoryCounts {
    pub malware_phishing: u64,
    pub scams_suspicious: u64,
    pub trackers: u64,
    pub adult: u64,
    pub custom: u64,
    #[serde(default)]
    pub imported: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShieldDomainCount {
    pub domain: String,
    pub category: String,
    pub hits: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShieldBlockEvent {
    pub id: String,
    pub timestamp_ms: u64,
    pub domain: String,
    pub category: String,
    pub query_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShieldQueryEvent {
    pub id: String,
    pub timestamp_ms: u64,
    pub domain: String,
    pub query_type: String,
    pub blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShieldStatus {
    pub enabled: bool,
    pub active_listening: bool,
    pub ipv6_protected: bool,
    pub recovery_pending: bool,
    pub listen_addr: String,
    pub upstream_dns: String,
    pub categories: ShieldCategories,
    pub custom_domains: Vec<String>,
    pub bundled_domain_count: u32,
    pub imported_domain_count: u32,
    pub imported_file_count: u32,
    pub blocklists_dir: String,
    pub total_queries_seen: u64,
    pub total_blocked: u64,
    pub blocked_today: u64,
    pub daily_blocked_date: String,
    pub category_counts: ShieldCategoryCounts,
    pub top_blocked_domains: Vec<ShieldDomainCount>,
    pub recent_events: Vec<ShieldBlockEvent>,
    pub recent_queries: Vec<ShieldQueryEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppSettings {
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub tray_available: bool,
}

fn default_true() -> bool {
    true
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            // Issue #16: default false so closing (X) exits predictably unless user opts into tray minimize
            minimize_to_tray: false,
            tray_available: true,
        }
    }
}
