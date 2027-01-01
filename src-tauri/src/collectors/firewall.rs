//! Cross-platform firewall policy dispatcher (Windows Firewall / Linux nftables).

use crate::models::{FirewallPolicy, PolicyResult};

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
