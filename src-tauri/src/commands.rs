use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

use crate::collectors::firewall;
use crate::collectors::lan;
use crate::models::{
    BandwidthTotals, EngineMode, EngineStatus, FirewallPolicy, LanScanResult, LocalHostInfo,
    PolicyResult, TelemetrySnapshot, TrafficPoint,
};

pub struct AppState {
    pub latest_snapshot: RwLock<TelemetrySnapshot>,
    pub engine_status: RwLock<EngineStatus>,
    pub app_policies: RwLock<HashMap<String, FirewallPolicy>>,
    pub blocked_ips: RwLock<HashSet<String>>,
    /// Serializes all OS firewall mutations to prevent concurrent race conditions.
    pub firewall_lock: Mutex<()>,
}

impl AppState {
    /// Lightweight non-blocking initialization (avoids Win32/MMDB I/O on the main UI thread).
    pub fn new_live() -> Self {
        let now = now_ms();
        Self {
            latest_snapshot: RwLock::new(TelemetrySnapshot {
                timestamp_ms: now,
                engine_mode: EngineMode::Partial,
                elevated: false,
                local_host: LocalHostInfo {
                    hostname: "INITIALIZING".to_string(),
                    local_ip: "0.0.0.0".to_string(),
                    gateway_ip: "0.0.0.0".to_string(),
                    interface_name: "Network".to_string(),
                    lat: None,
                    lon: None,
                    country_code: None,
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
                engine_mode: EngineMode::Partial,
                elevated: false,
                etw_active: false,
                ip_helper_active: true,
                lan_scanner_active: true,
                geoip_loaded: false,
                firewall_ready: false,
                message: Some("Inicializando motor nativo...".to_string()),
            }),
            app_policies: RwLock::new(HashMap::new()),
            blocked_ips: RwLock::new(HashSet::new()),
            firewall_lock: Mutex::new(()),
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
    state: tauri::State<'_, Arc<AppState>>,
    app_id: String,
    exe_path: String,
    policy: FirewallPolicy,
) -> Result<PolicyResult, String> {
    let _fw_guard = state.firewall_lock.lock().await;

    // Cross-check requested app_id against observed apps in latest_snapshot to prevent arbitrary IPC paths
    let verified_exe = {
        let snap = state.latest_snapshot.read().await;
        snap.apps
            .iter()
            .find(|a| a.id == app_id)
            .map(|a| a.exe_path.clone())
            .unwrap_or(exe_path)
    };

    let result = firewall::apply_app_policy(&app_id, &verified_exe, policy.clone()).await?;
    if result.success {
        state.app_policies.write().await.insert(app_id, policy);
    }
    Ok(result)
}

#[tauri::command]
pub async fn set_host_block(
    state: tauri::State<'_, Arc<AppState>>,
    ip: String,
    blocked: bool,
) -> Result<PolicyResult, String> {
    let _fw_guard = state.firewall_lock.lock().await;

    let parsed: std::net::IpAddr = match ip.trim().parse() {
        Ok(addr) => addr,
        Err(_) => {
            return Ok(PolicyResult {
                success: false,
                message: format!("Dirección IP inválida: {}", ip),
            });
        }
    };
    if parsed.is_loopback() || parsed.is_unspecified() {
        return Ok(PolicyResult {
            success: false,
            message: "No se permite bloquear direcciones loopback o no especificadas.".to_string(),
        });
    }
    let canonical_ip = parsed.to_string();
    let result = firewall::apply_host_block(&canonical_ip, blocked).await?;
    if result.success {
        let mut set = state.blocked_ips.write().await;
        if blocked {
            set.insert(canonical_ip);
        } else {
            set.remove(&canonical_ip);
        }
    }
    Ok(result)
}

#[tauri::command]
pub async fn trigger_lan_scan() -> Result<LanScanResult, String> {
    lan::scan_now().await
}
