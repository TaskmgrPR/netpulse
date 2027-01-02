//! Persistent local JSON storage for NetPulse settings, firewall history, and Shield stats/backups.
//! Hardened per issues #4 and #8:
//! - Uses `OpenOptions::create_new(true)` with `0o600` at creation time (no post-write chmod race,
//!   unpredictable nanosecond temp names, refuses symlink following).
//! - On Linux when running as root (`euid == 0`), refuses writing into a `$HOME` owned by another UID
//!   (falls back to `/var/lib/netpulse` with mode `0o700`) to prevent root-owned writes in user home.
//! - Uses `#[serde(default)]` on persisted structs and preserves unparseable files as `.corrupt-<ms>`
//!   instead of silently discarding `saved_dns_backup`.

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::models::{
    AppSettings, FirewallHistoryEntry, ShieldBlockEvent, ShieldCategories, ShieldCategoryCounts,
};

const MAX_FIREWALL_HISTORY: usize = 500;
const MAX_SHIELD_EVENTS: usize = 200;

static WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static LEGACY_MIGRATED: OnceLock<()> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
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
    pub windows_v6_switched: bool,
    /// True if Windows interface used DHCPv6/RA IPv6 DNS prior to enabling Shield
    #[serde(default = "default_true_bool")]
    pub windows_v6_was_dhcp: bool,
    /// Previous static IPv6 DNS servers on Windows
    pub windows_v6_static_servers: Vec<String>,
    /// Original `/etc/resolv.conf` contents on Linux (when regular file)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linux_resolv_conf: Option<String>,
    /// Original symlink target of `/etc/resolv.conf` on Linux (when symlink, e.g. systemd-resolved)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linux_resolv_symlink_target: Option<String>,
    /// Linux `resolvectl` link name/index configured via systemd-resolved (issue #9)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linux_resolvectl_link: Option<String>,
    /// Detected upstream DNS server used to forward allowed queries
    pub upstream_dns: String,
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PersistedShieldState {
    pub categories: ShieldCategories,
    pub custom_domains: Vec<String>,
    pub total_blocked: u64,
    pub blocked_today: u64,
    pub daily_blocked_date: String,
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
            blocked_today: 0,
            daily_blocked_date: String::new(),
            category_counts: ShieldCategoryCounts::default(),
            domain_hits: HashMap::new(),
            recent_events: Vec::new(),
            saved_dns_backup: None,
        }
    }
}

pub fn data_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let (base, legacy) = {
        let appdata = std::env::var("APPDATA")
            .ok()
            .filter(|s| !s.trim().is_empty());
        (
            appdata.as_ref().map(|a| PathBuf::from(a).join("LumenVein")),
            appdata.map(|a| PathBuf::from(a).join("NetPulse")),
        )
    };

    #[cfg(not(target_os = "windows"))]
    let (base, legacy) = resolve_unix_data_dirs();

    if let Some(ref dir) = base {
        let _ = fs::create_dir_all(dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Issue #25: `/var/lib/lumenvein` is 0o755 so unprivileged launches can read the public
            // `dns_recovery_pending` marker while JSON state files stay strictly 0o600!
            let mode = if dir == &PathBuf::from("/var/lib/lumenvein") {
                0o755
            } else {
                0o700
            };
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
        }
        if let Some(ref legacy_dir) = legacy {
            LEGACY_MIGRATED.get_or_init(|| {
                migrate_legacy_data(legacy_dir, dir);
            });
        }
    }
    base
}

/// Non-destructively copies existing state files, `blocklists/`, and `geoip/` from the legacy
/// `NetPulse` directory into the canonical `LumenVein` directory without overwriting newer files
/// and without following symlinks.
fn migrate_legacy_data(legacy_dir: &Path, new_dir: &Path) {
    if legacy_dir == new_dir {
        return;
    }
    let Ok(legacy_meta) = fs::symlink_metadata(legacy_dir) else {
        return;
    };
    if legacy_meta.file_type().is_symlink() || !legacy_meta.is_dir() {
        return;
    }

    let _ = fs::create_dir_all(new_dir);

    for filename in ["settings.json", "firewall_history.json", "shield_state.json"] {
        copy_regular_file_if_missing(&legacy_dir.join(filename), &new_dir.join(filename), true);
    }

    for subdir in ["blocklists", "geoip"] {
        let src_sub = legacy_dir.join(subdir);
        let Ok(sub_meta) = fs::symlink_metadata(&src_sub) else {
            continue;
        };
        if sub_meta.file_type().is_symlink() || !sub_meta.is_dir() {
            continue;
        }
        let dst_sub = new_dir.join(subdir);
        if fs::create_dir_all(&dst_sub).is_err() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&src_sub) {
            for entry in entries.flatten() {
                let src_file = entry.path();
                let Some(file_name) = src_file.file_name() else {
                    continue;
                };
                copy_regular_file_if_missing(&src_file, &dst_sub.join(file_name), false);
            }
        }
    }
}

fn copy_regular_file_if_missing(src: &Path, dst: &Path, private_mode: bool) {
    if dst.exists() {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(src) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }
    if fs::copy(src, dst).is_ok() {
        #[cfg(unix)]
        if private_mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dst, fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        let _ = private_mode;
    }
}

#[cfg(unix)]
fn resolve_unix_data_dirs() -> (Option<PathBuf>, Option<PathBuf>) {
    use std::os::unix::fs::MetadataExt;

    let euid = get_unix_euid();
    // Issue #31: Always use ONE canonical root directory (`/var/lib/lumenvein`) when euid == 0
    // regardless of whether invoked via `sudo`, `sudo -i`, `sudo -H`, or `su -`!
    if euid == 0 {
        return (
            Some(PathBuf::from("/var/lib/lumenvein")),
            Some(PathBuf::from("/var/lib/netpulse")),
        );
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            let home_path = PathBuf::from(trimmed);
            if let Ok(meta) = fs::metadata(&home_path) {
                if meta.uid() == euid {
                    return (
                        Some(home_path.join(".config").join("lumenvein")),
                        Some(home_path.join(".config").join("netpulse")),
                    );
                }
            }
        }
    }
    (None, None)
}

#[cfg(unix)]
fn get_unix_euid() -> u32 {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(euid_str) = rest.split_whitespace().nth(1) {
                    if let Ok(uid) = euid_str.parse::<u32>() {
                        return uid;
                    }
                }
            }
        }
    }
    u32::MAX
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Reads a JSON config file; if corrupt/unparseable, preserves it as `<name>.corrupt-<ts>` instead of wiping it (issue #4).
fn read_json_file<T: DeserializeOwned + Default>(filename: &str) -> (T, bool) {
    let Some(dir) = data_dir() else {
        return (T::default(), false);
    };
    let path = dir.join(filename);
    let Ok(bytes) = fs::read(&path) else {
        return (T::default(), false);
    };
    let clean = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
    match serde_json::from_slice::<T>(clean) {
        Ok(val) => (val, false),
        Err(e) => {
            let corrupt_name = format!("{}.corrupt-{}", filename, now_nanos());
            let _ = fs::rename(&path, dir.join(&corrupt_name));
            crate::collectors::record_warning(format!(
                "Archivo {} corrupto ({}); preservado como {}.",
                filename, e, corrupt_name
            ));
            (T::default(), true)
        }
    }
}

fn create_private_temp_file(dir: &PathBuf, filename: &str) -> Result<(PathBuf, fs::File), String> {
    for _ in 0..8 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = now_nanos() ^ ((std::process::id() as u128) << 32) ^ (seq as u128);
        let tmp_path = dir.join(format!(".{}.{:x}.tmp", filename, nonce));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        match opts.open(&tmp_path) {
            Ok(file) => return Ok((tmp_path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("No se pudo crear archivo temporal seguro.".to_string())
}

fn write_json_atomic<T: Serialize>(filename: &str, value: &T) -> Result<(), String> {
    let lock = WRITE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock.lock().map_err(|_| "Storage lock poisoned".to_string())?;

    let Some(dir) = data_dir() else {
        return Err("No se pudo resolver el directorio de configuración de LumenVein.".to_string());
    };
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let target = dir.join(filename);

    let payload = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    let (tmp, mut file) = create_private_temp_file(&dir, filename)?;
    if let Err(e) = file.write_all(&payload).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    drop(file);

    // Atomic replacement (on Windows, ReplaceFileW / retry rename without unlinking target first!)
    #[cfg(target_os = "windows")]
    {
        for attempt in 0..5 {
            if replace_file_windows(&tmp, &target).is_ok() {
                return Ok(());
            }
            if attempt < 4 {
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        }
        let _ = fs::remove_file(&tmp);
        return Err("No se pudo reemplazar el archivo de configuración atómicamente.".to_string());
    }

    #[cfg(not(target_os = "windows"))]
    {
        if let Err(e) = fs::rename(&tmp, &target) {
            let _ = fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn replace_file_windows(tmp: &PathBuf, target: &PathBuf) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let src: Vec<u16> = tmp
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst: Vec<u16> = target
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        MoveFileExW(
            PCWSTR(src.as_ptr()),
            PCWSTR(dst.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
        .map_err(|e| e.to_string())
    }
}

pub fn load_settings() -> AppSettings {
    read_json_file::<AppSettings>("settings.json").0
}

pub fn save_settings(settings: &AppSettings) -> Result<(), String> {
    write_json_atomic("settings.json", settings)
}

pub fn load_firewall_history() -> Vec<FirewallHistoryEntry> {
    read_json_file::<Vec<FirewallHistoryEntry>>("firewall_history.json").0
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

/// Loads `shield_state.json`, returning `(state, was_corrupted)`.
pub fn load_shield_state_checked() -> (PersistedShieldState, bool) {
    let (mut st, corrupted) = read_json_file::<PersistedShieldState>("shield_state.json");
    if st.recent_events.len() > MAX_SHIELD_EVENTS {
        st.recent_events.truncate(MAX_SHIELD_EVENTS);
    }
    (st, corrupted)
}

pub fn load_shield_state() -> PersistedShieldState {
    load_shield_state_checked().0
}

pub fn save_shield_state(state: &PersistedShieldState) -> Result<(), String> {
    let res = write_json_atomic("shield_state.json", state);
    sync_root_recovery_marker(state.saved_dns_backup.is_some());
    res
}

/// Issue #25: Keeps a tiny world-readable marker in `/var/lib/lumenvein/dns_recovery_pending`
/// (zero sensitive data) so unprivileged desktop launches still see the `recoveryPending` banner
/// even when Shield ran under `sudo` with root-owned 0o600 state files.
pub fn sync_root_recovery_marker(pending: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if get_unix_euid() != 0 {
            return;
        }
        let dir = PathBuf::from("/var/lib/lumenvein");
        let marker = dir.join("dns_recovery_pending");
        let legacy_marker = PathBuf::from("/var/lib/netpulse/dns_recovery_pending");
        if pending {
            let _ = fs::create_dir_all(&dir);
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));
            if fs::write(&marker, b"1\n").is_ok() {
                let _ = fs::set_permissions(&marker, fs::Permissions::from_mode(0o644));
            }
        } else {
            let _ = fs::remove_file(&marker);
            let _ = fs::remove_file(&legacy_marker);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pending;
    }
}

pub fn has_root_recovery_marker() -> bool {
    #[cfg(unix)]
    {
        PathBuf::from("/var/lib/lumenvein/dns_recovery_pending").is_file()
            || PathBuf::from("/var/lib/netpulse/dns_recovery_pending").is_file()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrate_legacy_data_copies_files_and_subdirs_without_overwriting() {
        let base = std::env::temp_dir().join(format!("lumenvein-mig-test-{}", now_nanos()));
        let legacy = base.join("NetPulse");
        let target = base.join("LumenVein");

        fs::create_dir_all(legacy.join("blocklists")).unwrap();
        fs::create_dir_all(legacy.join("geoip")).unwrap();
        fs::write(legacy.join("settings.json"), r#"{"minimizeToTray":true}"#).unwrap();
        fs::write(legacy.join("firewall_history.json"), "[]").unwrap();
        fs::write(legacy.join("shield_state.json"), r#"{"totalBlocked":42}"#).unwrap();
        fs::write(
            legacy.join("blocklists").join("custom.txt"),
            "0.0.0.0 bad.example\n",
        )
        .unwrap();
        fs::write(legacy.join("geoip").join("GeoLite2-City.mmdb"), b"mock-mmdb").unwrap();

        // Pre-create one target file to ensure migration never overwrites newer LumenVein data
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("settings.json"), r#"{"minimizeToTray":false}"#).unwrap();

        migrate_legacy_data(&legacy, &target);

        assert_eq!(
            fs::read_to_string(target.join("settings.json")).unwrap(),
            r#"{"minimizeToTray":false}"#
        );
        assert_eq!(
            fs::read_to_string(target.join("shield_state.json")).unwrap(),
            r#"{"totalBlocked":42}"#
        );
        assert_eq!(
            fs::read_to_string(target.join("blocklists").join("custom.txt")).unwrap(),
            "0.0.0.0 bad.example\n"
        );
        assert_eq!(
            fs::read(target.join("geoip").join("GeoLite2-City.mmdb")).unwrap(),
            b"mock-mmdb"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
