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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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
