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

/// Shared canonical `app_id` builder (issues #22 & #29) used by both `TelemetryEngine` and startup firewall sync.
pub fn canonical_app_id(proc_name: &str, exe_path: &str) -> String {
    if exe_path.contains('\\') || exe_path.contains('/') {
        let canon_key = std::fs::canonicalize(exe_path)
            .map(|p| {
                let s = p.to_string_lossy();
                s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string()
            })
            .unwrap_or_else(|_| exe_path.trim().to_string());
        let short_hash = &rule_hash_hex(&canon_key)[..8];
        format!("app:{}:{}", proc_name.to_lowercase(), short_hash)
    } else {
        format!("app:{}", proc_name.to_lowercase())
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_hash_is_deterministic_and_case_insensitive() {
        let h1 = rule_hash_hex(r"C:\Program Files\App\Tool.exe");
        let h2 = rule_hash_hex(r"c:\program files\app\tool.exe");
        assert_eq!(h1.len(), 16);
        assert_eq!(h1, h2);
        assert_ne!(h1, rule_hash_hex(r"C:\Temp\Tool.exe"));
    }

    #[test]
    fn canonical_app_id_distinguishes_same_basename_paths() {
        let a = canonical_app_id("python.exe", r"C:\venvA\python.exe");
        let b = canonical_app_id("python.exe", r"C:\venvB\python.exe");
        assert!(a.starts_with("app:python.exe:"));
        assert!(b.starts_with("app:python.exe:"));
        assert_ne!(a, b);
    }

    #[test]
    fn canonical_app_id_falls_back_when_no_path() {
        assert_eq!(
            canonical_app_id("protected-process", "protected-process"),
            "app:protected-process"
        );
    }
}
