use std::sync::Arc;
use tokio::sync::RwLock;

use crate::collectors::firewall;
use crate::collectors::lan;
use crate::models::{
    BandwidthTotals, EngineMode, EngineStatus, FirewallPolicy, LanScanResult, LocalHostInfo,
    PolicyResult, TelemetrySnapshot, TrafficPoint,
};

pub struct AppState {
    pub latest_snapshot: RwLock<TelemetrySnapshot>,
    pub engine_status: RwLock<EngineStatus>,
}

impl AppState {
    pub fn new_stub() -> Self {
        let now = now_ms();
        Self {
            latest_snapshot: RwLock::new(TelemetrySnapshot {
                timestamp_ms: now,
                engine_mode: EngineMode::Mock,
                elevated: false,
                local_host: LocalHostInfo {
                    hostname: "WINDOWS-PC".to_string(),
                    local_ip: "192.168.1.100".to_string(),
                    gateway_ip: "192.168.1.1".to_string(),
                    interface_name: "Wi-Fi".to_string(),
                    lat: Some(18.4655),
                    lon: Some(-66.1057),
                    country_code: Some("PR".to_string()),
                },
                totals: BandwidthTotals::default(),
                apps: vec![],
                remote_hosts: vec![],
                lan_devices: vec![],
                connections: vec![],
                history_point: TrafficPoint {
                    timestamp_ms: now,
                    rx_bps: 0,
                    tx_bps: 0,
                    alert_id: None,
                },
            }),
            engine_status: RwLock::new(EngineStatus {
                engine_mode: EngineMode::Mock,
                elevated: false,
                etw_active: false,
                ip_helper_active: false,
                lan_scanner_active: false,
                geoip_loaded: false,
                firewall_ready: false,
                message: Some(
                    "Backend collectors are stubbed — ready for Windows ETW / IP Helper implementation."
                        .to_string(),
                ),
            }),
        }
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[tauri::command]
pub async fn get_engine_status(
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<EngineStatus, String> {
    Ok(state.engine_status.read().await.clone())
}

#[tauri::command]
pub async fn get_initial_snapshot(
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<TelemetrySnapshot, String> {
    Ok(state.latest_snapshot.read().await.clone())
}

#[tauri::command]
pub async fn set_app_firewall_policy(
    app_id: String,
    exe_path: String,
    policy: FirewallPolicy,
) -> Result<PolicyResult, String> {
    firewall::apply_app_policy(&app_id, &exe_path, policy).await
}

#[tauri::command]
pub async fn set_host_block(ip: String, blocked: bool) -> Result<PolicyResult, String> {
    firewall::apply_host_block(&ip, blocked).await
}

#[tauri::command]
pub async fn trigger_lan_scan() -> Result<LanScanResult, String> {
    lan::scan_now().await
}
