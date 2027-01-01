//! Windows native collector implementations (TODO: Claude).
//!
//! - Connections: `GetExtendedTcpTable` / `GetExtendedUdpTable` + `QueryFullProcessImageNameW`
//! - Bandwidth: ETW `Microsoft-Windows-Kernel-Network` (requiere Admin; fallback a modo `partial`)
//! - LAN: `GetIpNetTable2` + `GetAdaptersAddresses` + MAC OUI
//! - Firewall: Windows Firewall (`INetFwPolicy2` / `netsh advfirewall`) con prefijo `NetPulse_`

use crate::models::{FirewallPolicy, LanDeviceNode, LanScanResult, PolicyResult};
use crate::collectors::bandwidth::PidBandwidth;
use crate::collectors::connections::ActiveConnectionsBatch;
use std::collections::HashMap;

pub async fn sample_connections() -> Result<ActiveConnectionsBatch, String> {
    Ok(ActiveConnectionsBatch {
        apps: vec![],
        connections: vec![],
    })
}

pub fn drain_pid_bandwidth() -> HashMap<u32, PidBandwidth> {
    HashMap::new()
}

pub async fn list_lan_devices() -> Result<Vec<LanDeviceNode>, String> {
    Ok(vec![])
}

pub async fn scan_lan_now() -> Result<LanScanResult, String> {
    Ok(LanScanResult {
        discovered_count: 0,
        duration_ms: 0,
    })
}

pub async fn apply_app_policy(
    app_id: &str,
    _exe_path: &str,
    policy: FirewallPolicy,
) -> Result<PolicyResult, String> {
    Ok(PolicyResult {
        success: false,
        message: format!(
            "Windows Firewall stub: política {:?} para {} pendiente de implementar.",
            policy, app_id
        ),
    })
}

pub async fn apply_host_block(ip: &str, blocked: bool) -> Result<PolicyResult, String> {
    Ok(PolicyResult {
        success: false,
        message: format!(
            "Windows Firewall stub: bloqueo={} para {} pendiente de implementar.",
            blocked, ip
        ),
    })
}
