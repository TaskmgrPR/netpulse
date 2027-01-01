//! Linux native collector implementations (TODO: Claude).
//!
//! - Connections: `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`
//!   (o `netlink` SOCK_DIAG) + mapeo socket inode -> PID vía `/proc/<pid>/fd/*` y `/proc/<pid>/exe`.
//! - Bandwidth: tráfico por proceso/interfaz (`/proc/net/dev` + contadores por socket/eBPF o `AF_PACKET` con `CAP_NET_RAW`,
//!   fallback limpio a modo `partial` sin root).
//! - LAN: `/proc/net/arp` / `ip neigh show` + gateway desde `/proc/net/route` + MAC OUI.
//! - Firewall: reglas en tabla dedicada `nftables` (`inet netpulse`) o `iptables` (con pkexec/root).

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
            "Linux Firewall stub (nftables): política {:?} para {} pendiente de implementar.",
            policy, app_id
        ),
    })
}

pub async fn apply_host_block(ip: &str, blocked: bool) -> Result<PolicyResult, String> {
    Ok(PolicyResult {
        success: false,
        message: format!(
            "Linux Firewall stub (nftables): bloqueo={} para {} pendiente de implementar.",
            blocked, ip
        ),
    })
}
