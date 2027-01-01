//! Cross-platform LAN active scan trigger (Windows / Linux).

use crate::models::LanScanResult;

pub async fn scan_now() -> Result<LanScanResult, String> {
    #[cfg(target_os = "windows")]
    return crate::collectors::windows::scan_lan_now().await;

    #[cfg(target_os = "linux")]
    return crate::collectors::linux::scan_lan_now().await;

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    Ok(LanScanResult {
        discovered_count: 0,
        duration_ms: 0,
    })
}
