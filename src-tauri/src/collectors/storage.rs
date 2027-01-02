//! Persistent local JSON storage for NetPulse settings, firewall history, and Shield stats/backups.
//! 100% local disk inside the user's standard config directory (`%APPDATA%\NetPulse` or `~/.config/netpulse`).
//! Uses serialized atomic writes with unique temp filenames and safe fallback (never unlinks target before replacement).

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::models::{
    AppSettings, FirewallHistoryEntry, ShieldBlockEvent, ShieldCategories, ShieldCategoryCounts,
};

const MAX_FIREWALL_HISTORY: usize = 500;
const MAX_SHIELD_EVENTS: usize = 200;

static WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsBackup {
    pub platform: String,
    /// Windows interface index (`u32`) whose DNS was switched to `127.0.0.1`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_interface_index: Option<u32>,
    /// True if Windows interface used DHCP IPv4 DNS prior to enabling Shield
    pub windows_was_dhcp: bool,
    /// Previous static IPv4 DNS servers on Windows
    pub windows_static_servers: Vec<String>,
    /// True if Windows interface had IPv6 DNS redirected to `::1`
    #[serde(default)]
    pub windows_v6_switched: bool,
    /// True if Windows interface used DHCPv6/RA IPv6 DNS prior to enabling Shield
    #[serde(default = "default_true_bool")]
    pub windows_v6_was_dhcp: bool,
    /// Previous static IPv6 DNS servers on Windows
    #[serde(default)]
    pub windows_v6_static_servers: Vec<String>,
    /// Original `/etc/resolv.conf` contents on Linux (when regular file)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linux_resolv_conf: Option<String>,
    /// Original symlink target of `/etc/resolv.conf` on Linux (when symlink, e.g. systemd-resolved)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linux_resolv_symlink_target: Option<String>,
    /// Detected upstream DNS server used to forward allowed queries
    pub upstream_dns: String,
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedShieldState {
    pub categories: ShieldCategories,
    pub custom_domains: Vec<String>,
    pub total_blocked: u64,
    pub category_counts: ShieldCategoryCounts,
    pub domain_hits: HashMap<String, (String, u64)>,
    pub recent_events: Vec<ShieldBlockEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_dns_backup: Option<DnsBackup>,
}

impl Default for PersistedShieldState {
    fn default() -> Self {
        Self {
            categories: ShieldCategories::default(),
            custom_domains: Vec::new(),
            total_blocked: 0,
            category_counts: ShieldCategoryCounts::default(),
            domain_hits: HashMap::new(),
            recent_events: Vec::new(),
            saved_dns_backup: None,
        }
    }
}

pub fn data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let base = std::env::var("APPDATA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|a| PathBuf::from(a).join("NetPulse"));

    #[cfg(not(target_os = "windows"))]
    let base = std::env::var("HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".config").join("netpulse"));

    if let Some(ref dir) = base {
        let _ = fs::create_dir_all(dir);
    }
    base
}

fn read_json_file<T: DeserializeOwned + Default>(filename: &str) -> T {
    let Some(dir) = data_dir() else {
        return T::default();
    };
    let path = dir.join(filename);
    let Ok(bytes) = fs::read(&path) else {
        return T::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn write_json_atomic<T: Serialize>(filename: &str, value: &T) -> Result<(), String> {
    let lock = WRITE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock.lock().map_err(|_| "Storage lock poisoned".to_string())?;

    let Some(dir) = data_dir() else {
        return Err("No se pudo resolver el directorio de configuración de NetPulse.".to_string());
    };
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let target = dir.join(filename);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("{}.{}.{}.tmp", filename, std::process::id(), seq));

    let payload = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    fs::write(&tmp, &payload).map_err(|e| e.to_string())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }

    // Retry atomic rename cleanly; NEVER delete `target` before replacement!
    for attempt in 0..5 {
        if fs::rename(&tmp, &target).is_ok() {
            return Ok(());
        }
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
    }

    // Safe Windows fallback if target exists and rename refused overwrite: copy in place, then remove tmp
    let copy_res = fs::copy(&tmp, &target);
    let _ = fs::remove_file(&tmp);
    copy_res.map(|_| ()).map_err(|e| e.to_string())
}

pub fn load_settings() -> AppSettings {
    read_json_file("settings.json")
}

pub fn save_settings(settings: &AppSettings) -> Result<(), String> {
    write_json_atomic("settings.json", settings)
}

pub fn load_firewall_history() -> Vec<FirewallHistoryEntry> {
    read_json_file("firewall_history.json")
}

pub fn append_firewall_history(
    history: &mut Vec<FirewallHistoryEntry>,
    entry: FirewallHistoryEntry,
) {
    history.insert(0, entry);
    if history.len() > MAX_FIREWALL_HISTORY {
        history.truncate(MAX_FIREWALL_HISTORY);
    }
    let _ = write_json_atomic("firewall_history.json", history);
}

pub fn save_firewall_history(history: &[FirewallHistoryEntry]) -> Result<(), String> {
    write_json_atomic("firewall_history.json", &history)
}

pub fn load_shield_state() -> PersistedShieldState {
    let mut st: PersistedShieldState = read_json_file("shield_state.json");
    if st.recent_events.len() > MAX_SHIELD_EVENTS {
        st.recent_events.truncate(MAX_SHIELD_EVENTS);
    }
    st
}

pub fn save_shield_state(state: &PersistedShieldState) -> Result<(), String> {
    write_json_atomic("shield_state.json", state)
}
