use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Emitter};
use tokio::sync::{Mutex, RwLock};

static FW_HIST_SEQ: AtomicU64 = AtomicU64::new(1);

use crate::collectors::firewall;
use crate::collectors::lan;
use crate::collectors::shield::ShieldManager;
use crate::collectors::storage;
use crate::models::{
    AppSettings, BandwidthTotals, EngineMode, EngineStatus, FirewallHistoryEntry, FirewallPolicy,
    LanScanResult, LocalHostInfo, OsFirewallRulesResponse, PolicyResult, ShieldCategories,
    ShieldStatus, TelemetrySnapshot, TrafficPoint,
};

pub struct AppState {
    pub latest_snapshot: RwLock<TelemetrySnapshot>,
    pub engine_status: RwLock<EngineStatus>,
    /// Backend-observed map of `app_id -> (exe_path, display_name)` preventing arbitrary IPC exe_path blocking.
    pub known_apps: RwLock<HashMap<String, (String, String)>>,
    pub app_policies: RwLock<HashMap<String, FirewallPolicy>>,
    pub blocked_ips: RwLock<HashSet<String>>,
    pub firewall_history: RwLock<Vec<FirewallHistoryEntry>>,
    pub shield: Arc<ShieldManager>,
    pub minimize_to_tray: AtomicBool,
    pub tray_available: AtomicBool,
    /// Serializes all OS firewall mutations to prevent concurrent race conditions.
    pub firewall_lock: Mutex<()>,
}

impl AppState {
    /// Lightweight non-blocking initialization (avoids Win32/MMDB I/O on the main UI thread).
    pub fn new_live() -> Self {
        let now = now_ms();
        let settings = storage::load_settings();
        let history = storage::load_firewall_history();
        // Issue #13: Non-blocking lazy init; crash DNS recovery & .txt blocklists run async in `setup`
        let shield = Arc::new(ShieldManager::new_lazy());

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
                warnings: vec![],
            }),
            known_apps: RwLock::new(HashMap::new()),
            app_policies: RwLock::new(HashMap::new()),
            blocked_ips: RwLock::new(HashSet::new()),
            firewall_history: RwLock::new(history),
            shield,
            minimize_to_tray: AtomicBool::new(settings.minimize_to_tray),
            tray_available: AtomicBool::new(false),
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

fn current_platform() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "windows"
    }
    #[cfg(target_os = "linux")]
    {
        "linux"
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        "other"
    }
}

#[tauri::command]
pub async fn get_engine_status(
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<EngineStatus, String> {
    let mut st = state.engine_status.read().await.clone();
    st.warnings = crate::collectors::current_warnings();
    Ok(st)
}

#[tauri::command]
pub async fn get_initial_snapshot(
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<TelemetrySnapshot, String> {
    Ok(state.latest_snapshot.read().await.clone())
}

#[tauri::command]
pub async fn set_app_firewall_policy(
    app: AppHandle,
    state: tauri::State<'_, Arc<AppState>>,
    app_id: String,
    _exe_path: String,
    policy: FirewallPolicy,
) -> Result<PolicyResult, String> {
    let _fw_guard = state.firewall_lock.lock().await;

    // Strict backend verification: ONLY allow blocking/unblocking executables actually observed by TelemetryEngine!
    let verified = {
        let known = state.known_apps.read().await;
        known.get(&app_id).cloned()
    };
    let Some((verified_exe, display_name)) = verified else {
        return Ok(PolicyResult {
            success: false,
            message: format!(
                "Aplicación '{}' no observada por el motor nativo (se rechazan rutas arbitrarias por seguridad).",
                app_id
            ),
        });
    };

    let result = firewall::apply_app_policy(&app_id, &verified_exe, policy.clone()).await?;
    if result.success {
        state
            .app_policies
            .write()
            .await
            .insert(app_id.clone(), policy.clone());
    }

    let ts = now_ms();
    let seq = FW_HIST_SEQ.fetch_add(1, Ordering::Relaxed);
    let entry = FirewallHistoryEntry {
        id: format!("fwh-app-{}-{}", ts, seq),
        timestamp_ms: ts,
        target_type: "app".to_string(),
        target: verified_exe,
        display_name,
        action: if policy == FirewallPolicy::Block {
            "block".to_string()
        } else {
            "allow".to_string()
        },
        platform: current_platform().to_string(),
        success: result.success,
        message: result.message.clone(),
    };
    {
        let mut hist = state.firewall_history.write().await;
        storage::append_firewall_history(&mut hist, entry);
        let _ = app.emit("netpulse://firewall-history", hist.clone());
    }

    Ok(result)
}

#[tauri::command]
pub async fn set_host_block(
    app: AppHandle,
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
            set.insert(canonical_ip.clone());
        } else {
            set.remove(&canonical_ip);
        }
    }

    let ts = now_ms();
    let seq = FW_HIST_SEQ.fetch_add(1, Ordering::Relaxed);
    let entry = FirewallHistoryEntry {
        id: format!("fwh-ip-{}-{}", ts, seq),
        timestamp_ms: ts,
        target_type: "ip".to_string(),
        target: canonical_ip.clone(),
        display_name: canonical_ip,
        action: if blocked {
            "block".to_string()
        } else {
            "allow".to_string()
        },
        platform: current_platform().to_string(),
        success: result.success,
        message: result.message.clone(),
    };
    {
        let mut hist = state.firewall_history.write().await;
        storage::append_firewall_history(&mut hist, entry);
        let _ = app.emit("netpulse://firewall-history", hist.clone());
    }

    Ok(result)
}

#[tauri::command]
pub async fn trigger_lan_scan() -> Result<LanScanResult, String> {
    lan::scan_now().await
}

// ============================================================================
// v0.4.0 — Firewall History & Live OS Blocked Rules Commands
// ============================================================================

#[tauri::command]
pub async fn get_firewall_history(
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<Vec<FirewallHistoryEntry>, String> {
    Ok(state.firewall_history.read().await.clone())
}

#[tauri::command]
pub async fn clear_firewall_history(
    app: AppHandle,
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<PolicyResult, String> {
    let mut hist = state.firewall_history.write().await;
    hist.clear();
    let _ = storage::save_firewall_history(&hist);
    let _ = app.emit("netpulse://firewall-history", hist.clone());
    Ok(PolicyResult {
        success: true,
        message: "Historial local del firewall limpiado.".to_string(),
    })
}

#[tauri::command]
pub async fn get_os_blocked_rules() -> Result<OsFirewallRulesResponse, String> {
    firewall::list_os_blocked_rules().await
}

#[tauri::command]
pub async fn remove_os_netpulse_rule(
    app: AppHandle,
    state: tauri::State<'_, Arc<AppState>>,
    rule_name: String,
) -> Result<PolicyResult, String> {
    let _fw_guard = state.firewall_lock.lock().await;
    let res = firewall::remove_netpulse_rule(&rule_name).await?;

    let is_ip_rule = rule_name.starts_with("NetPulse_Block_IP_")
        || rule_name
            .strip_prefix("NetPulse_")
            .map(|rest| rest.parse::<std::net::IpAddr>().is_ok())
            .unwrap_or(false);

    // Issue #6: Reconcile in-memory `blocked_ips` and `app_policies` on BOTH Windows (FNV-1a hash) and Linux!
    if res.success {
        if is_ip_rule {
            if let Some(ip_part) = rule_name.strip_prefix("NetPulse_") {
                if let Ok(ip) = ip_part.parse::<std::net::IpAddr>() {
                    state.blocked_ips.write().await.remove(&ip.to_string());
                }
            }
            if let Some(hash_part) = extract_netpulse_rule_hash(&rule_name, "NetPulse_Block_IP_") {
                let mut blocked = state.blocked_ips.write().await;
                blocked.retain(|ip| firewall::rule_hash_hex(ip) != hash_part);
            }
        } else if let Some(hash_part) = extract_netpulse_rule_hash(&rule_name, "NetPulse_Block_App_") {
            let known = state.known_apps.read().await;
            let matching_ids: Vec<String> = known
                .iter()
                .filter(|(_, (exe_path, _))| {
                    if firewall::rule_hash_hex(exe_path) == hash_part {
                        return true;
                    }
                    if let Ok(canon) = std::fs::canonicalize(exe_path) {
                        let s = canon.to_string_lossy();
                        let norm = s.strip_prefix("\\\\?\\").unwrap_or(&s);
                        if firewall::rule_hash_hex(norm) == hash_part {
                            return true;
                        }
                    }
                    false
                })
                .map(|(id, _)| id.clone())
                .collect();
            drop(known);
            let mut policies = state.app_policies.write().await;
            for id in matching_ids {
                policies.insert(id, FirewallPolicy::Allow);
            }
        }
    }

    let ts = now_ms();
    let seq = FW_HIST_SEQ.fetch_add(1, Ordering::Relaxed);
    let entry = FirewallHistoryEntry {
        id: format!("fwh-rule-{}-{}", ts, seq),
        timestamp_ms: ts,
        target_type: if is_ip_rule { "ip" } else { "app" }.to_string(),
        target: rule_name.clone(),
        display_name: rule_name,
        action: "allow".to_string(),
        platform: current_platform().to_string(),
        success: res.success,
        message: res.message.clone(),
    };
    {
        let mut hist = state.firewall_history.write().await;
        storage::append_firewall_history(&mut hist, entry);
        let _ = app.emit("netpulse://firewall-history", hist.clone());
    }

    Ok(res)
}

// ============================================================================
// v0.4.0 — NetPulse Shield (Local DNS Sinkhole + Exact Blocked Counter)
// ============================================================================

#[tauri::command]
pub async fn get_shield_status(
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<ShieldStatus, String> {
    Ok(state.shield.status(None).await)
}

#[tauri::command]
pub async fn set_shield_enabled(
    app: AppHandle,
    state: tauri::State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<PolicyResult, String> {
    let res = state.shield.set_enabled(enabled, app.clone()).await;
    let st = state.shield.status(Some(res.message.clone())).await;
    let _ = app.emit("netpulse://shield-status", &st);
    Ok(res)
}

#[tauri::command]
pub async fn update_shield_categories(
    app: AppHandle,
    state: tauri::State<'_, Arc<AppState>>,
    categories: ShieldCategories,
) -> Result<ShieldStatus, String> {
    state.shield.update_categories(categories).await?;
    let st = state.shield.status(None).await;
    let _ = app.emit("netpulse://shield-status", &st);
    Ok(st)
}

#[tauri::command]
pub async fn add_shield_custom_domain(
    app: AppHandle,
    state: tauri::State<'_, Arc<AppState>>,
    domain: String,
) -> Result<PolicyResult, String> {
    match state.shield.add_custom_domain(&domain).await {
        Ok(clean) => {
            let st = state.shield.status(None).await;
            let _ = app.emit("netpulse://shield-status", &st);
            Ok(PolicyResult {
                success: true,
                message: format!("Dominio añadido al escudo: {}", clean),
            })
        }
        Err(msg) => Ok(PolicyResult {
            success: false,
            message: msg,
        }),
    }
}

#[tauri::command]
pub async fn remove_shield_custom_domain(
    app: AppHandle,
    state: tauri::State<'_, Arc<AppState>>,
    domain: String,
) -> Result<PolicyResult, String> {
    state.shield.remove_custom_domain(&domain).await?;
    let st = state.shield.status(None).await;
    let _ = app.emit("netpulse://shield-status", &st);
    Ok(PolicyResult {
        success: true,
        message: format!("Dominio eliminado de tu lista personalizada: {}", domain),
    })
}

#[tauri::command]
pub async fn reset_shield_stats(
    app: AppHandle,
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<ShieldStatus, String> {
    state.shield.reset_stats().await?;
    let st = state
        .shield
        .status(Some("Contadores del escudo reiniciados a 0.".to_string()))
        .await;
    let _ = app.emit("netpulse://shield-status", &st);
    Ok(st)
}

#[tauri::command]
pub async fn test_shield_block(
    app: AppHandle,
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<PolicyResult, String> {
    let res = state.shield.test_shield_block().await;
    let st = state.shield.status(Some(res.message.clone())).await;
    let _ = app.emit("netpulse://shield-status", &st);
    Ok(res)
}

#[tauri::command]
pub async fn reload_shield_blocklists(
    app: AppHandle,
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<PolicyResult, String> {
    let res = state.shield.reload_local_blocklists().await;
    let st = state.shield.status(Some(res.message.clone())).await;
    let _ = app.emit("netpulse://shield-status", &st);
    Ok(res)
}

#[tauri::command]
pub async fn restore_system_dns(
    app: AppHandle,
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<PolicyResult, String> {
    let res = state.shield.force_restore_system_dns().await;
    let st = state.shield.status(Some(res.message.clone())).await;
    let _ = app.emit("netpulse://shield-status", &st);
    Ok(res)
}

// ============================================================================
// v0.4.0 — System Tray & App Settings
// ============================================================================

#[tauri::command]
pub async fn get_app_settings(
    state: tauri::State<'_, Arc<AppState>>,
) -> Result<AppSettings, String> {
    Ok(AppSettings {
        minimize_to_tray: state.minimize_to_tray.load(Ordering::Relaxed),
        tray_available: state.tray_available.load(Ordering::Relaxed),
    })
}

#[tauri::command]
pub async fn set_minimize_to_tray(
    state: tauri::State<'_, Arc<AppState>>,
    enabled: bool,
) -> Result<AppSettings, String> {
    let tray_ok = state.tray_available.load(Ordering::Relaxed);
    let effective = enabled && tray_ok;
    state.minimize_to_tray.store(effective, Ordering::Relaxed);
    let settings = AppSettings {
        minimize_to_tray: effective,
        tray_available: tray_ok,
    };
    let _ = storage::save_settings(&settings);
    Ok(settings)
}

fn extract_netpulse_rule_hash<'a>(rule_name: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = rule_name.strip_prefix(prefix)?;
    let hash = rest
        .strip_suffix("_OUT")
        .or_else(|| rest.strip_suffix("_IN"))
        .unwrap_or(rest);
    if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hash)
    } else {
        None
    }
}
