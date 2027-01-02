//! Cross-platform firewall policy dispatcher & live OS blocked-rule reader (Windows Firewall / Linux iptables).

use crate::models::{FirewallPolicy, OsFirewallRulesResponse, PolicyResult};

/// Deterministic 64-bit FNV-1a hex digest shared between Windows rule naming and IPC state reconciliation (issue #6).
pub fn rule_hash_hex(input: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in input.to_lowercase().as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", hash)
}

pub async fn apply_app_policy(
    app_id: &str,
    exe_path: &str,
    policy: FirewallPolicy,
) -> Result<PolicyResult, String> {
    #[cfg(target_os = "windows")]
    return crate::collectors::windows::apply_app_policy(app_id, exe_path, policy).await;

    #[cfg(target_os = "linux")]
    return crate::collectors::linux::apply_app_policy(app_id, exe_path, policy).await;

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    Ok(PolicyResult {
        success: false,
        message: format!("OS no soportado para política {:?} ({})", policy, app_id),
    })
}

pub async fn apply_host_block(ip: &str, blocked: bool) -> Result<PolicyResult, String> {
    #[cfg(target_os = "windows")]
    return crate::collectors::windows::apply_host_block(ip, blocked).await;

    #[cfg(target_os = "linux")]
    return crate::collectors::linux::apply_host_block(ip, blocked).await;

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    Ok(PolicyResult {
        success: false,
        message: format!("OS no soportado para bloqueo={} ({})", blocked, ip),
    })
}

pub async fn list_os_blocked_rules() -> Result<OsFirewallRulesResponse, String> {
    #[cfg(target_os = "windows")]
    return crate::collectors::windows::list_os_blocked_rules().await;

    #[cfg(target_os = "linux")]
    return crate::collectors::linux::list_os_blocked_rules().await;

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    Ok(OsFirewallRulesResponse {
        supported: false,
        platform: "other".to_string(),
        rules: vec![],
        message: Some("Lectura de reglas del firewall no soportada en esta plataforma.".to_string()),
    })
}

pub async fn remove_netpulse_rule(rule_name: &str) -> Result<PolicyResult, String> {
    #[cfg(target_os = "windows")]
    return crate::collectors::windows::remove_netpulse_rule(rule_name).await;

    #[cfg(target_os = "linux")]
    return crate::collectors::linux::remove_netpulse_rule(rule_name).await;

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    Ok(PolicyResult {
        success: false,
        message: format!("OS no soportado para eliminar regla {}", rule_name),
    })
}
