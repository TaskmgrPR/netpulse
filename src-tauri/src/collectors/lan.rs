//! Cross-platform LAN discovery dispatcher (Windows ARP / Linux ip neigh & /proc/net/arp).

use crate::models::{LanDeviceNode, LanScanResult};

pub async fn list_lan_devices() -> Result<Vec<LanDeviceNode>, String> {
    #[cfg(target_os = "windows")]
    return crate::collectors::windows::list_lan_devices().await;

    #[cfg(target_os = "linux")]
    return crate::collectors::linux::list_lan_devices().await;

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    Ok(vec![])
}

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
