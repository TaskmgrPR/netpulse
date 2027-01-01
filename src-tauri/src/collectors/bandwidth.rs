//! Cross-platform per-process bandwidth dispatcher (Windows ETW / Linux net counters).

use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct PidBandwidth {
    pub rx_bps: u64,
    pub tx_bps: u64,
}

pub fn drain_pid_bandwidth() -> HashMap<u32, PidBandwidth> {
    #[cfg(target_os = "windows")]
    return crate::collectors::windows::drain_pid_bandwidth();

    #[cfg(target_os = "linux")]
    return crate::collectors::linux::drain_pid_bandwidth();

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    HashMap::new()
}
