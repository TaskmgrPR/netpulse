pub mod blocklist_data;
pub mod etw;
pub mod firewall;
pub mod geoip;
pub mod lan;
pub mod oui;
pub mod shield;
pub mod storage;
pub mod types;

#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(target_os = "linux")]
pub mod linux;

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use crate::collectors::types::{HostIdentity, InterfaceCounters, RawProcessInfo, RawSocket};
use crate::models::LanDeviceNode;

const MAX_DIAGNOSTIC_WARNINGS: usize = 8;
static DIAGNOSTIC_WARNINGS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

/// Records a non-fatal collector warning to stderr and surfaces it in `EngineStatus.warnings` (zero silent failures).
pub fn record_warning(msg: impl Into<String>) {
    let text = msg.into();
    eprintln!("[NetPulse] {}", text);
    let lock = DIAGNOSTIC_WARNINGS.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut list) = lock.lock() {
        if !list.iter().any(|existing| existing == &text) {
            list.insert(0, text);
            if list.len() > MAX_DIAGNOSTIC_WARNINGS {
                list.truncate(MAX_DIAGNOSTIC_WARNINGS);
            }
        }
    }
}

pub fn current_warnings() -> Vec<String> {
    let lock = DIAGNOSTIC_WARNINGS.get_or_init(|| Mutex::new(Vec::new()));
    lock.lock().map(|g| g.clone()).unwrap_or_default()
}

pub fn is_elevated() -> bool {
    #[cfg(target_os = "windows")]
    return windows::is_elevated();

    #[cfg(target_os = "linux")]
    return linux::is_elevated();

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    false
}

pub fn get_host_identity() -> HostIdentity {
    #[cfg(target_os = "windows")]
    return windows::get_host_identity();

    #[cfg(target_os = "linux")]
    return linux::get_host_identity();

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    HostIdentity {
        hostname: "LOCAL-PC".to_string(),
        local_ip: "127.0.0.1".to_string(),
        gateway_ip: "192.168.1.1".to_string(),
        interface_name: "net0".to_string(),
    }
}

pub fn sample_interface_counters() -> InterfaceCounters {
    #[cfg(target_os = "windows")]
    return windows::sample_interface_counters();

    #[cfg(target_os = "linux")]
    return linux::sample_interface_counters();

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    InterfaceCounters {
        interface_name: "net0".to_string(),
        total_rx_bytes: 0,
        total_tx_bytes: 0,
    }
}

pub fn sample_sockets() -> Vec<RawSocket> {
    #[cfg(target_os = "windows")]
    return windows::sample_sockets();

    #[cfg(target_os = "linux")]
    return linux::sample_sockets();

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    vec![]
}

pub fn sample_processes(pids: &HashSet<u32>) -> HashMap<u32, RawProcessInfo> {
    #[cfg(target_os = "windows")]
    return windows::sample_processes(pids);

    #[cfg(target_os = "linux")]
    return linux::sample_processes(pids);

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    HashMap::new()
}

pub fn list_lan_devices(gateway_ip: &str, now_ms: u64) -> Vec<LanDeviceNode> {
    #[cfg(target_os = "windows")]
    return windows::list_lan_devices(gateway_ip, now_ms);

    #[cfg(target_os = "linux")]
    return linux::list_lan_devices(gateway_ip, now_ms);

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    vec![]
}
