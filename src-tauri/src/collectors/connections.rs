//! Cross-platform connections dispatcher (Windows IP Helper / Linux procfs & netlink).

use crate::models::{AppNode, ConnectionEdge};

pub struct ActiveConnectionsBatch {
    pub apps: Vec<AppNode>,
    pub connections: Vec<ConnectionEdge>,
}

pub async fn sample_connections() -> Result<ActiveConnectionsBatch, String> {
    #[cfg(target_os = "windows")]
    return crate::collectors::windows::sample_connections().await;

    #[cfg(target_os = "linux")]
    return crate::collectors::linux::sample_connections().await;

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    Ok(ActiveConnectionsBatch {
        apps: vec![],
        connections: vec![],
    })
}
