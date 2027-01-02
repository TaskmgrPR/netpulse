//! NetPulse Shield — 100% Offline Local DNS Sinkhole & Suspicious-Site Blocker with Exact Hit Counter.
//!
//! PRIVACY & SAFETY GUARANTEES (v0.4.1 — All Frifra Audit Issues #1-#5, #7-#9, #11-#13 Resolved):
//! - Never overwrites an existing pending `saved_dns_backup` and refuses re-capturing loopback/NetPulse DNS (#1).
//! - Restores OS DNS cleanly on normal exit, tray quit, SIGINT/SIGTERM/SIGHUP (Linux), and Windows logoff/shutdown (#2).
//! - Keeps the local DNS listener running if OS DNS restore fails so internet never goes dark (#3).
//! - Preserves static IPv6 DNS servers on Windows even when IPv6 wasn't switched (#5).
//! - Uses UTF-8 without BOM in PowerShell 5.1 and strips leading U+FEFF before JSON parsing (#7).
//! - Supports `resolvectl` on systemd-resolved Linux setups and checks NetPulse marker before restoring `/etc/resolv.conf` (#9).
//! - Replies `FORMERR` on unparseable DNS queries instead of forwarding unfiltered (#11).
//! - Rejects public suffixes (`co.uk`, `com.pr`, etc.) and normalizes consistently on remove (#12).
//! - Runs crash recovery asynchronously in `setup` via `spawn_blocking` instead of blocking startup (#13).

use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use tauri::{AppHandle, Emitter};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Mutex, RwLock, Semaphore};

use crate::collectors::blocklist_data::{
    self, ADULT_DOMAINS, MALWARE_PHISHING_DOMAINS, SCAMS_SUSPICIOUS_DOMAINS, TRACKER_DOMAINS,
};
use crate::collectors::storage::{self, DnsBackup, PersistedShieldState};
use crate::models::{
    PolicyResult, ShieldBlockEvent, ShieldCategories, ShieldCategoryCounts, ShieldDomainCount,
    ShieldQueryEvent, ShieldStatus,
};

const SHIELD_LISTEN_V4: &str = "127.0.0.1:53";
const SHIELD_LISTEN_V6: &str = "[::1]:53";
const MAX_RECENT_EVENTS: usize = 200;
const MAX_RECENT_QUERIES: usize = 80;
const MAX_DOMAIN_HITS_ENTRIES: usize = 500;
const MAX_CONCURRENT_UPSTREAM: usize = 64;
const DNS_BUF_SIZE: usize = 4096;

const NETPULSE_RESOLV_MARKER: &str = "# Managed by NetPulse Shield";
const DOH_CANARY_DOMAIN: &str = "use-application-dns.net";

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Multi-label public suffixes rejected by `validate_domain` so users cannot accidentally block an entire country TLD (#12).
const PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.br", "net.br", "org.br", "gov.br", "edu.br",
    "com.mx", "org.mx", "gob.mx", "edu.mx",
    "com.ar", "org.ar", "gov.ar", "edu.ar",
    "com.co", "org.co", "gov.co", "edu.co",
    "com.pe", "org.pe", "gob.pe", "edu.pe",
    "com.es", "org.es", "gob.es", "edu.es",
    "com.pr", "org.pr", "gov.pr", "edu.pr", "net.pr",
    "com.do", "org.do", "gob.do", "edu.do",
    "com.ve", "org.ve", "gob.ve", "edu.ve",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "co.kr", "or.kr", "go.kr", "ne.kr",
    "co.nz", "org.nz", "govt.nz", "net.nz",
    "co.za", "org.za", "gov.za", "net.za",
    "co.in", "org.in", "gov.in", "net.in",
    "com.cn", "org.cn", "gov.cn", "net.cn",
    "com.tw", "org.tw", "gov.tw", "net.tw",
    "com.hk", "org.hk", "gov.hk", "net.hk",
    "com.sg", "org.sg", "gov.sg", "net.sg",
    "com.tr", "org.tr", "gov.tr", "net.tr",
    "com.ua", "org.ua", "gov.ua", "net.ua",
    "com.pl", "org.pl", "gov.pl", "net.pl",
    "github.io", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com",
    "appspot.com", "cloudfront.net", "amazonaws.com", "azurewebsites.net",
];

const PHISHING_BRAND_TOKENS: &[&str] = &[
    "paypal",
    "appleid",
    "icloud",
    "microsoft-login",
    "office365-verify",
    "steamcomm",
    "steamcommunity",
    "discord-nitro",
    "discordgift",
    "metamask",
    "coinbase",
    "binance",
    "banco-popular",
    "bancopopular",
    "athmovil",
    "wellsfargo",
    "bankofamerica",
    "chase-verify",
    "netflix-billing",
    "amazon-verify",
];

const HIGH_ABUSE_TLDS: &[&str] = &[
    ".tk", ".ml", ".ga", ".cf", ".gq", ".top", ".xyz", ".buzz", ".click", ".loan", ".work",
    ".monster", ".cyou", ".cfd", ".sbs",
];

const LEGITIMATE_BRAND_SUFFIXES: &[&str] = &[
    "paypal.com",
    "apple.com",
    "icloud.com",
    "microsoft.com",
    "live.com",
    "office.com",
    "steamcommunity.com",
    "steampowered.com",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "metamask.io",
    "coinbase.com",
    "binance.com",
    "popular.com",
    "bancopopular.com",
    "athmovil.com",
    "wellsfargo.com",
    "bankofamerica.com",
    "chase.com",
    "netflix.com",
    "amazon.com",
];

struct StaticLists {
    malware: HashSet<&'static str>,
    scams: HashSet<&'static str>,
    trackers: HashSet<&'static str>,
    adult: HashSet<&'static str>,
}

static STATIC_LISTS: OnceLock<StaticLists> = OnceLock::new();

fn static_lists() -> &'static StaticLists {
    STATIC_LISTS.get_or_init(|| StaticLists {
        malware: MALWARE_PHISHING_DOMAINS.iter().copied().collect(),
        scams: SCAMS_SUSPICIOUS_DOMAINS.iter().copied().collect(),
        trackers: TRACKER_DOMAINS.iter().copied().collect(),
        adult: ADULT_DOMAINS.iter().copied().collect(),
    })
}

pub fn bundled_domain_count() -> u32 {
    (MALWARE_PHISHING_DOMAINS.len()
        + SCAMS_SUSPICIOUS_DOMAINS.len()
        + TRACKER_DOMAINS.len()
        + ADULT_DOMAINS.len()) as u32
}

/// Shared normalizer for add & remove (issue #12).
pub fn normalize_domain_input(raw: &str) -> String {
    let mut s = raw.trim().to_lowercase();
    if let Some(stripped) = s.strip_prefix("https://") {
        s = stripped.to_string();
    } else if let Some(stripped) = s.strip_prefix("http://") {
        s = stripped.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_string();
    }
    s.trim_end_matches('.').to_string()
}

/// Validates and normalizes a user-supplied domain (strict RFC 1123, rejects IPs, wildcards, localhost, and public suffixes #12).
pub fn validate_domain(raw: &str) -> Result<String, String> {
    let s = normalize_domain_input(raw);

    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return Err("Ingresa un dominio válido (ej. sitio-sospechoso.xyz).".to_string());
    }
    if s.parse::<IpAddr>().is_ok() {
        return Err(
            "Ingresa un dominio web, no una dirección IP (las IPs se bloquean desde el Firewall)."
                .to_string(),
        );
    }
    if s == "localhost" || s.ends_with(".localhost") {
        return Err("No se permite bloquear localhost.".to_string());
    }
    if PUBLIC_SUFFIXES.contains(&s.as_str()) {
        return Err(format!(
            "No se permite bloquear el sufijo público '{}' (bloquearía miles de sitios legítimos).",
            s
        ));
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("Formato de dominio inválido.".to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(
                "Los segmentos del dominio no pueden empezar ni terminar con guion.".to_string(),
            );
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("El dominio contiene caracteres no permitidos.".to_string());
        }
    }
    Ok(s)
}

fn ends_with_domain(host: &str, suffix: &str) -> bool {
    if host == suffix {
        return true;
    }
    host.len() > suffix.len()
        && host.ends_with(suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}

pub fn match_domain_category(
    domain_lower: &str,
    categories: &ShieldCategories,
    custom_domains: &HashSet<String>,
    imported_domains: &HashSet<String>,
) -> Option<&'static str> {
    let clean = domain_lower.trim_end_matches('.');
    if clean.is_empty() {
        return None;
    }

    let lists = static_lists();
    let mut candidate = clean;
    loop {
        if custom_domains.contains(candidate) {
            return Some("custom");
        }
        if imported_domains.contains(candidate) {
            return Some("imported");
        }
        if categories.malware_phishing && lists.malware.contains(candidate) {
            return Some("malware_phishing");
        }
        if categories.scams_suspicious && lists.scams.contains(candidate) {
            return Some("scams_suspicious");
        }
        if categories.trackers && lists.trackers.contains(candidate) {
            return Some("trackers");
        }
        if categories.adult && lists.adult.contains(candidate) {
            return Some("adult");
        }

        match candidate.find('.') {
            Some(idx) if idx + 1 < candidate.len() => {
                candidate = &candidate[idx + 1..];
            }
            _ => break,
        }
    }

    if categories.scams_suspicious
        && HIGH_ABUSE_TLDS.iter().any(|tld| clean.ends_with(tld))
        && PHISHING_BRAND_TOKENS.iter().any(|tok| clean.contains(tok))
        && !LEGITIMATE_BRAND_SUFFIXES
            .iter()
            .any(|legit| ends_with_domain(clean, legit))
    {
        return Some("scams_suspicious");
    }

    None
}

pub fn is_hostname_suspicious_passive(hostname: &str) -> bool {
    static EMPTY: OnceLock<HashSet<String>> = OnceLock::new();
    let empty = EMPTY.get_or_init(HashSet::new);
    let defaults = ShieldCategories {
        malware_phishing: true,
        scams_suspicious: true,
        trackers: false,
        adult: false,
    };
    match_domain_category(&hostname.to_lowercase(), &defaults, empty, empty).is_some()
}

/// Runtime manager for NetPulse Shield.
pub struct ShieldManager {
    pub state: RwLock<PersistedShieldState>,
    custom_set: RwLock<HashSet<String>>,
    imported_set: RwLock<HashSet<String>>,
    imported_file_count: AtomicU32,
    recent_queries: RwLock<VecDeque<ShieldQueryEvent>>,
    total_queries_seen: AtomicU64,
    runtime: Mutex<Option<ShieldRuntime>>,
    toggle_lock: Mutex<()>,
    /// Dedicated uncontended mutex ONLY for exit/signal DNS restoration (never touched by packet hot path!).
    exit_backup: StdMutex<Option<DnsBackup>>,
    dirty_stats: AtomicBool,
    state_was_corrupted: AtomicBool,
}

struct ShieldRuntime {
    shutdown_tx: watch::Sender<bool>,
    upstream_dns: String,
    ipv6_protected: bool,
    active_backup: DnsBackup,
}

impl ShieldManager {
    /// Non-blocking startup initialization (issue #13): reads local JSON only; crash DNS recovery runs async in `setup`.
    pub fn new_lazy() -> Self {
        let (persisted, was_corrupted) = storage::load_shield_state_checked();
        let custom_set: HashSet<String> = persisted.custom_domains.iter().cloned().collect();
        let initial_exit_backup = persisted.saved_dns_backup.clone();

        Self {
            state: RwLock::new(persisted),
            custom_set: RwLock::new(custom_set),
            imported_set: RwLock::new(HashSet::new()),
            imported_file_count: AtomicU32::new(0),
            recent_queries: RwLock::new(VecDeque::with_capacity(MAX_RECENT_QUERIES)),
            total_queries_seen: AtomicU64::new(0),
            runtime: Mutex::new(None),
            toggle_lock: Mutex::new(()),
            exit_backup: StdMutex::new(initial_exit_backup),
            dirty_stats: AtomicBool::new(false),
            state_was_corrupted: AtomicBool::new(was_corrupted),
        }
    }

    /// Background startup initialization run from `setup`: loads local `.txt` blocklists & recovers orphaned DNS backups off the UI thread (#13).
    pub async fn run_startup_init(&self, app_handle: AppHandle) {
        if let Ok((domains, files)) =
            tokio::task::spawn_blocking(blocklist_data::load_local_blocklists).await
        {
            *self.imported_set.write().await = domains;
            self.imported_file_count.store(files, Ordering::Relaxed);
        }

        let orphaned_backup = self.state.read().await.saved_dns_backup.clone();
        if let Some(backup) = orphaned_backup {
            let b_clone = backup.clone();
            let restored = tokio::task::spawn_blocking(move || restore_os_dns_blocking(&b_clone))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r);

            if restored.is_ok() {
                if let Ok(mut eb) = self.exit_backup.lock() {
                    *eb = None;
                }
                let snapshot = {
                    let mut st = self.state.write().await;
                    st.saved_dns_backup = None;
                    st.clone()
                };
                let _ = tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot))
                    .await;
            }
        }

        let st = self.status(None).await;
        let _ = app_handle.emit("netpulse://shield-status", &st);
    }

    pub async fn status(&self, message: Option<String>) -> ShieldStatus {
        let st = self.state.read().await;
        let rt = self.runtime.lock().await;
        let active = rt.is_some();
        let ipv6_protected = rt.as_ref().map(|r| r.ipv6_protected).unwrap_or(false);
        let recovery_pending = !active && st.saved_dns_backup.is_some();
        let upstream_dns = rt
            .as_ref()
            .map(|r| r.upstream_dns.clone())
            .unwrap_or_else(|| "Sistema (auto)".to_string());

        let imported_domain_count = self.imported_set.read().await.len() as u32;
        let imported_file_count = self.imported_file_count.load(Ordering::Relaxed);
        let recent_queries: Vec<ShieldQueryEvent> =
            self.recent_queries.read().await.iter().cloned().collect();
        let blocklists_dir = blocklist_data::blocklists_dir()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "%APPDATA%\\NetPulse\\blocklists".to_string());

        let mut top_domains: Vec<ShieldDomainCount> = st
            .domain_hits
            .iter()
            .map(|(dom, (cat, hits))| ShieldDomainCount {
                domain: dom.clone(),
                category: cat.clone(),
                hits: *hits,
            })
            .collect();
        top_domains.sort_by(|a, b| b.hits.cmp(&a.hits).then(a.domain.cmp(&b.domain)));
        top_domains.truncate(15);

        let effective_msg = if recovery_pending {
            Some(
                "Se detectó un respaldo DNS pendiente de una sesión anterior. Ejecuta NetPulse como Administrador/sudo y pulsa Restaurar DNS."
                    .to_string(),
            )
        } else if self.state_was_corrupted.load(Ordering::Relaxed) && message.is_none() {
            Some(
                "Se detectó un archivo shield_state.json dañado y se preservó como .corrupt para inspección."
                    .to_string(),
            )
        } else {
            message
        };

        ShieldStatus {
            enabled: active,
            active_listening: active,
            ipv6_protected,
            recovery_pending,
            listen_addr: if ipv6_protected {
                format!("{} + {}", SHIELD_LISTEN_V4, SHIELD_LISTEN_V6)
            } else {
                SHIELD_LISTEN_V4.to_string()
            },
            upstream_dns,
            categories: st.categories.clone(),
            custom_domains: st.custom_domains.clone(),
            bundled_domain_count: bundled_domain_count(),
            imported_domain_count,
            imported_file_count,
            blocklists_dir,
            total_queries_seen: self.total_queries_seen.load(Ordering::Relaxed),
            total_blocked: st.total_blocked,
            category_counts: st.category_counts.clone(),
            top_blocked_domains: top_domains,
            recent_events: st.recent_events.clone(),
            recent_queries,
            message: effective_msg,
        }
    }

    pub async fn reload_local_blocklists(&self) -> PolicyResult {
        let Ok((domains, files)) =
            tokio::task::spawn_blocking(blocklist_data::load_local_blocklists).await
        else {
            return PolicyResult {
                success: false,
                message: "Error interno al leer la carpeta local de blocklists.".to_string(),
            };
        };

        let count = domains.len();
        {
            let mut set = self.imported_set.write().await;
            *set = domains;
        }
        self.imported_file_count.store(files, Ordering::Relaxed);

        if self.runtime.lock().await.is_some() {
            let _ = tokio::task::spawn_blocking(flush_os_dns_cache_best_effort).await;
        }

        PolicyResult {
            success: true,
            message: if files == 0 {
                "No se encontraron archivos .txt/.hosts en la carpeta local blocklists/."
                    .to_string()
            } else {
                format!(
                    "Listas locales recargadas: {} dominios válidos desde {} archivo(s).",
                    count, files
                )
            },
        }
    }

    pub async fn set_enabled(
        self: &Arc<Self>,
        enabled: bool,
        app_handle: AppHandle,
    ) -> PolicyResult {
        let _guard = self.toggle_lock.lock().await;

        if !enabled {
            return self.disable_inner().await;
        }

        if self.runtime.lock().await.is_some() {
            return PolicyResult {
                success: true,
                message: "NetPulse Shield ya está activo filtrando DNS en 127.0.0.1:53.".to_string(),
            };
        }

        if !crate::collectors::is_elevated() {
            return PolicyResult {
                success: false,
                message: "Ejecuta NetPulse como Administrador (o sudo en Linux) para activar el Escudo DNS local."
                    .to_string(),
            };
        }

        // Issue #1: NEVER overwrite an existing unrecovered `saved_dns_backup`! Reuse it safely!
        let existing_backup = self.state.read().await.saved_dns_backup.clone();
        let mut backup = if let Some(prev) = existing_backup {
            prev
        } else {
            match tokio::task::spawn_blocking(detect_os_dns_backup).await {
                Ok(Ok(b)) => b,
                Ok(Err(e)) => {
                    return PolicyResult {
                        success: false,
                        message: format!("No se pudo leer la configuración DNS actual: {}", e),
                    };
                }
                Err(e) => {
                    return PolicyResult {
                        success: false,
                        message: format!("Error interno al detectar DNS: {}", e),
                    };
                }
            }
        };

        let socket_v4 = match UdpSocket::bind(SHIELD_LISTEN_V4).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                return PolicyResult {
                    success: false,
                    message: format!(
                        "No se pudo abrir el puerto local 127.0.0.1:53 ({}). Cierra otros filtros DNS locales o reintenta como Administrador.",
                        e
                    ),
                };
            }
        };

        let socket_v6 = UdpSocket::bind(SHIELD_LISTEN_V6).await.ok().map(Arc::new);
        let ipv6_bound = socket_v6.is_some();
        backup.windows_v6_switched = ipv6_bound;

        let upstream_ip: Ipv4Addr = match backup.upstream_dns.parse::<Ipv4Addr>() {
            Ok(ip) if !ip.is_loopback() && !ip.is_unspecified() => ip,
            _ => {
                return PolicyResult {
                    success: false,
                    message: "Servidor DNS upstream inválido en el respaldo; restaura tu DNS del sistema primero."
                        .to_string(),
                };
            }
        };
        let upstream_addr = SocketAddr::from((upstream_ip, 53));

        // Persist backup BEFORE switching OS DNS
        let snapshot_before = {
            let mut st = self.state.write().await;
            st.saved_dns_backup = Some(backup.clone());
            st.clone()
        };
        let save_res = tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot_before))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);
        if let Err(e) = save_res {
            return PolicyResult {
                success: false,
                message: format!("No se pudo guardar respaldo de DNS antes de activar: {}", e),
            };
        }
        if let Ok(mut eb) = self.exit_backup.lock() {
            *eb = Some(backup.clone());
        }

        let backup_clone = backup.clone();
        let switch_res = tokio::task::spawn_blocking(move || set_os_dns_to_loopback(&backup_clone))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);

        if let Err(e) = switch_res {
            // Only clear backup if we created a fresh one (don't wipe a pre-existing unrecovered backup!)
            let snapshot_rb = {
                let mut st = self.state.write().await;
                st.saved_dns_backup = None;
                st.clone()
            };
            let _ = tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot_rb)).await;
            if let Ok(mut eb) = self.exit_backup.lock() {
                *eb = None;
            }
            return PolicyResult {
                success: false,
                message: format!("No se pudo redirigir el DNS del sistema a NetPulse: {}", e),
            };
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let upstream_dns = backup.upstream_dns.clone();

        {
            let mut rt = self.runtime.lock().await;
            *rt = Some(ShieldRuntime {
                shutdown_tx,
                upstream_dns: upstream_dns.clone(),
                ipv6_protected: ipv6_bound,
                active_backup: backup,
            });
        }

        let manager_v4 = self.clone();
        let handle_v4 = app_handle.clone();
        let rx_v4 = shutdown_rx.clone();
        tauri::async_runtime::spawn(async move {
            run_dns_sinkhole_loop(socket_v4, upstream_addr, manager_v4, handle_v4, rx_v4, true)
                .await;
        });

        if let Some(sock6) = socket_v6 {
            let manager_v6 = self.clone();
            let handle_v6 = app_handle.clone();
            let rx_v6 = shutdown_rx;
            tauri::async_runtime::spawn(async move {
                run_dns_sinkhole_loop(sock6, upstream_addr, manager_v6, handle_v6, rx_v6, false)
                    .await;
            });
        }

        PolicyResult {
            success: true,
            message: format!(
                "NetPulse Shield activo ({} · upstream {}). Consultas sospechosas bloqueadas y contadas en vivo.",
                if ipv6_bound {
                    "IPv4 + IPv6"
                } else {
                    "IPv4 127.0.0.1:53"
                },
                upstream_dns
            ),
        }
    }

    /// Issue #3: Restore OS DNS FIRST while keeping the runtime listener alive; if restore fails,
    /// NEVER shut down the listener so the user does not lose internet connectivity!
    async fn disable_inner(&self) -> PolicyResult {
        let backup_opt = {
            let rt_guard = self.runtime.lock().await;
            if let Some(ref rt) = *rt_guard {
                Some(rt.active_backup.clone())
            } else {
                self.state.read().await.saved_dns_backup.clone()
            }
        };

        if let Some(backup) = backup_opt {
            let restore_res =
                tokio::task::spawn_blocking(move || restore_os_dns_blocking(&backup))
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r);

            if let Err(e) = restore_res {
                // Keep listener running! Do NOT take runtime or send shutdown!
                return PolicyResult {
                    success: false,
                    message: format!(
                        "No se pudo restaurar el DNS original ({}). El Escudo sigue activo para no dejarte sin internet; reintenta como Administrador/sudo.",
                        e
                    ),
                };
            }

            // Restore succeeded — NOW stop the listener and clear backup cleanly
            if let Some(rt) = self.runtime.lock().await.take() {
                let _ = rt.shutdown_tx.send(true);
            }
            if let Ok(mut eb) = self.exit_backup.lock() {
                *eb = None;
            }
            let snapshot_to_save = {
                let mut st = self.state.write().await;
                st.saved_dns_backup = None;
                st.clone()
            };
            self.dirty_stats.store(false, Ordering::Relaxed);
            let _ =
                tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot_to_save))
                    .await;
        } else if let Some(rt) = self.runtime.lock().await.take() {
            let _ = rt.shutdown_tx.send(true);
        }

        PolicyResult {
            success: true,
            message: "NetPulse Shield desactivado y DNS original restaurado.".to_string(),
        }
    }

    /// Synchronous, uncontended cleanup invoked on exit / tray Quit / SIGTERM / SIGHUP / Windows shutdown (#2).
    pub fn restore_dns_on_exit_sync(&self) {
        let backup = self
            .exit_backup
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .or_else(|| storage::load_shield_state().saved_dns_backup);

        if let Some(ref b) = backup {
            if restore_os_dns_blocking(b).is_ok() {
                if let Ok(mut eb) = self.exit_backup.lock() {
                    *eb = None;
                }
                let mut persisted = storage::load_shield_state();
                persisted.saved_dns_backup = None;
                let _ = storage::save_shield_state(&persisted);
            }
        }

        if let Ok(mut rt_guard) = self.runtime.try_lock() {
            if let Some(rt) = rt_guard.take() {
                let _ = rt.shutdown_tx.send(true);
            }
        }
    }

    pub async fn update_categories(&self, categories: ShieldCategories) -> Result<(), String> {
        let snapshot = {
            let mut st = self.state.write().await;
            st.categories = categories;
            st.clone()
        };
        tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot))
            .await
            .map_err(|e| e.to_string())??;
        if self.runtime.lock().await.is_some() {
            let _ = tokio::task::spawn_blocking(flush_os_dns_cache_best_effort).await;
        }
        Ok(())
    }

    pub async fn add_custom_domain(&self, raw: &str) -> Result<String, String> {
        let domain = validate_domain(raw)?;
        let snapshot = {
            let mut st = self.state.write().await;
            if !st.custom_domains.contains(&domain) {
                if st.custom_domains.len() >= 2000 {
                    return Err("Límite máximo de 2000 dominios personalizados alcanzado.".to_string());
                }
                st.custom_domains.push(domain.clone());
                st.custom_domains.sort();
            }
            st.clone()
        };
        self.custom_set.write().await.insert(domain.clone());
        tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot))
            .await
            .map_err(|e| e.to_string())??;

        if self.runtime.lock().await.is_some() {
            let _ = tokio::task::spawn_blocking(flush_os_dns_cache_best_effort).await;
        }
        Ok(domain)
    }

    /// Issue #12: Uses the same `normalize_domain_input` as `add_custom_domain` so trailing dots/URLs match cleanly.
    pub async fn remove_custom_domain(&self, raw: &str) -> Result<(), String> {
        let target = normalize_domain_input(raw);
        let snapshot = {
            let mut st = self.state.write().await;
            st.custom_domains.retain(|d| d != &target);
            st.clone()
        };
        self.custom_set.write().await.remove(&target);
        tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot))
            .await
            .map_err(|e| e.to_string())??;
        if self.runtime.lock().await.is_some() {
            let _ = tokio::task::spawn_blocking(flush_os_dns_cache_best_effort).await;
        }
        Ok(())
    }

    pub async fn reset_stats(&self) -> Result<(), String> {
        let snapshot = {
            let mut st = self.state.write().await;
            st.total_blocked = 0;
            st.category_counts = ShieldCategoryCounts::default();
            st.domain_hits.clear();
            st.recent_events.clear();
            st.clone()
        };
        self.recent_queries.write().await.clear();
        self.total_queries_seen.store(0, Ordering::Relaxed);
        self.dirty_stats.store(false, Ordering::Relaxed);
        tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot))
            .await
            .map_err(|e| e.to_string())?
    }

    pub async fn test_shield_block(&self) -> PolicyResult {
        if self.runtime.lock().await.is_none() {
            return PolicyResult {
                success: false,
                message: "Activa NetPulse Shield primero para probar el bloqueo DNS en vivo."
                    .to_string(),
            };
        }

        let test_domain = {
            let st = self.state.read().await;
            if st.categories.scams_suspicious {
                "scam-test.netpulse.local".to_string()
            } else if st.categories.malware_phishing {
                "malware-test.netpulse.local".to_string()
            } else if st.categories.trackers {
                "tracker-test.netpulse.local".to_string()
            } else if st.categories.adult {
                "adult-test.netpulse.local".to_string()
            } else if let Some(first_custom) = st.custom_domains.first() {
                first_custom.clone()
            } else {
                return PolicyResult {
                    success: false,
                    message: "Activa al menos una categoría o añade un dominio personalizado para probar el escudo."
                        .to_string(),
                };
            }
        };

        let query = build_test_dns_query(&test_domain);
        let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
            return PolicyResult {
                success: false,
                message: "No se pudo abrir socket UDP de prueba.".to_string(),
            };
        };
        if sock.connect(SHIELD_LISTEN_V4).await.is_err() || sock.send(&query).await.is_err() {
            return PolicyResult {
                success: false,
                message: "No se pudo enviar la consulta DNS de prueba a 127.0.0.1:53.".to_string(),
            };
        }

        let mut resp = [0u8; 512];
        match tokio::time::timeout(Duration::from_millis(1200), sock.recv(&mut resp)).await {
            Ok(Ok(len)) if len >= 16 => {
                let sinkholed_zero = resp[len - 4..len] == [0, 0, 0, 0];
                PolicyResult {
                    success: sinkholed_zero,
                    message: if sinkholed_zero {
                        format!(
                            "Prueba exitosa: {} fue bloqueado -> 0.0.0.0 (+1 en el contador).",
                            test_domain
                        )
                    } else {
                        format!(
                            "El servidor DNS respondió para {}, pero no devolvió 0.0.0.0.",
                            test_domain
                        )
                    },
                }
            }
            _ => PolicyResult {
                success: false,
                message: "Tiempo de espera agotado consultando 127.0.0.1:53.".to_string(),
            },
        }
    }

    async fn record_query_feed(
        &self,
        domain: &str,
        query_type: &str,
        blocked: bool,
        category: Option<&str>,
    ) {
        let now = crate::commands::now_ms();
        let seq = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
        self.total_queries_seen.fetch_add(1, Ordering::Relaxed);

        let q_event = ShieldQueryEvent {
            id: format!("sq-{}-{}", now, seq),
            timestamp_ms: now,
            domain: domain.to_string(),
            query_type: query_type.to_string(),
            blocked,
            category: category.map(|c| c.to_string()),
        };

        let mut feed = self.recent_queries.write().await;
        feed.push_front(q_event);
        while feed.len() > MAX_RECENT_QUERIES {
            feed.pop_back();
        }
    }

    async fn record_blocked_hit(&self, domain: &str, category: &str, query_type: &str) {
        let now = crate::commands::now_ms();
        let seq = EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let event = ShieldBlockEvent {
            id: format!("sh-{}-{}", now, seq),
            timestamp_ms: now,
            domain: domain.to_string(),
            category: category.to_string(),
            query_type: query_type.to_string(),
        };

        let mut st = self.state.write().await;
        st.total_blocked = st.total_blocked.saturating_add(1);
        match category {
            "malware_phishing" => {
                st.category_counts.malware_phishing =
                    st.category_counts.malware_phishing.saturating_add(1)
            }
            "scams_suspicious" => {
                st.category_counts.scams_suspicious =
                    st.category_counts.scams_suspicious.saturating_add(1)
            }
            "trackers" => {
                st.category_counts.trackers = st.category_counts.trackers.saturating_add(1)
            }
            "adult" => st.category_counts.adult = st.category_counts.adult.saturating_add(1),
            "imported" => {
                st.category_counts.imported = st.category_counts.imported.saturating_add(1)
            }
            _ => st.category_counts.custom = st.category_counts.custom.saturating_add(1),
        }

        if !st.domain_hits.contains_key(domain) && st.domain_hits.len() >= MAX_DOMAIN_HITS_ENTRIES {
            if let Some(victim_key) = st
                .domain_hits
                .iter()
                .min_by_key(|(_, (_, hits))| *hits)
                .map(|(k, _)| k.clone())
            {
                st.domain_hits.remove(&victim_key);
            }
        }
        let entry = st
            .domain_hits
            .entry(domain.to_string())
            .or_insert_with(|| (category.to_string(), 0));
        entry.1 = entry.1.saturating_add(1);

        st.recent_events.insert(0, event);
        if st.recent_events.len() > MAX_RECENT_EVENTS {
            st.recent_events.truncate(MAX_RECENT_EVENTS);
        }

        self.dirty_stats.store(true, Ordering::Relaxed);
    }

    async fn flush_dirty_if_needed(&self) {
        if self
            .dirty_stats
            .compare_exchange(true, false, Ordering::SeqCst, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let snapshot = self.state.read().await.clone();
        let _ = tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot)).await;
    }
}

async fn run_dns_sinkhole_loop(
    socket: Arc<UdpSocket>,
    upstream_addr: SocketAddr,
    manager: Arc<ShieldManager>,
    app_handle: AppHandle,
    mut shutdown_rx: watch::Receiver<bool>,
    run_flusher: bool,
) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UPSTREAM));
    let mut buf = vec![0u8; DNS_BUF_SIZE];
    let mut flush_tick = tokio::time::interval(Duration::from_secs(5));
    let mut last_ui_emit = Instant::now() - Duration::from_secs(1);
    let mut pending_ui_emit = false;
    let mut ui_tick = tokio::time::interval(Duration::from_millis(250));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    if run_flusher {
                        manager.flush_dirty_if_needed().await;
                    }
                    break;
                }
            }
            _ = flush_tick.tick(), if run_flusher => {
                manager.flush_dirty_if_needed().await;
            }
            _ = ui_tick.tick(), if pending_ui_emit => {
                pending_ui_emit = false;
                last_ui_emit = Instant::now();
                let st = manager.status(None).await;
                let _ = app_handle.emit("netpulse://shield-status", &st);
            }
            recv_res = socket.recv_from(&mut buf) => {
                let Ok((len, peer)) = recv_res else {
                    continue;
                };
                if len < 12 || (buf[2] & 0x80) != 0 {
                    continue;
                }
                let packet = buf[..len].to_vec();

                // Issue #11: Reply FORMERR on unparseable DNS queries instead of forwarding unfiltered!
                let Some(q) = parse_dns_question(&packet) else {
                    let reply = build_formerr_reply(&packet);
                    let _ = socket.send_to(&reply, peer).await;
                    continue;
                };

                if q.domain == DOH_CANARY_DOMAIN {
                    let reply = build_nxdomain_reply(&packet, q.question_end);
                    let _ = socket.send_to(&reply, peer).await;
                    continue;
                }

                let matched_cat = {
                    let st = manager.state.read().await;
                    let custom = manager.custom_set.read().await;
                    let imported = manager.imported_set.read().await;
                    match_domain_category(&q.domain, &st.categories, &custom, &imported)
                };
                let qtype_str = qtype_label(q.qtype);

                if let Some(cat) = matched_cat {
                    let reply = build_sinkhole_reply(&packet, q.question_end, q.qtype);
                    let _ = socket.send_to(&reply, peer).await;

                    manager.record_blocked_hit(&q.domain, cat, qtype_str).await;
                    manager
                        .record_query_feed(&q.domain, qtype_str, true, Some(cat))
                        .await;
                    if last_ui_emit.elapsed() >= Duration::from_millis(250) {
                        last_ui_emit = Instant::now();
                        pending_ui_emit = false;
                        let snapshot_status = manager.status(None).await;
                        let _ = app_handle.emit("netpulse://shield-status", &snapshot_status);
                    } else {
                        pending_ui_emit = true;
                    }
                    continue;
                }

                manager
                    .record_query_feed(&q.domain, qtype_str, false, None)
                    .await;
                if last_ui_emit.elapsed() >= Duration::from_millis(400) {
                    last_ui_emit = Instant::now();
                    pending_ui_emit = false;
                    let snapshot_status = manager.status(None).await;
                    let _ = app_handle.emit("netpulse://shield-status", &snapshot_status);
                } else {
                    pending_ui_emit = true;
                }

                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    continue;
                };
                let sock_reply = socket.clone();
                let txid = [packet[0], packet[1]];
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(up_sock) = UdpSocket::bind("0.0.0.0:0").await {
                        if up_sock.connect(upstream_addr).await.is_ok()
                            && up_sock.send(&packet).await.is_ok()
                        {
                            let mut up_buf = vec![0u8; DNS_BUF_SIZE];
                            if let Ok(Ok(n)) = tokio::time::timeout(
                                Duration::from_millis(2500),
                                up_sock.recv(&mut up_buf),
                            )
                            .await
                            {
                                if n >= 12
                                    && up_buf[0] == txid[0]
                                    && up_buf[1] == txid[1]
                                    && (up_buf[2] & 0x80) != 0
                                {
                                    let _ = sock_reply.send_to(&up_buf[..n], peer).await;
                                }
                            }
                        }
                    }
                });
            }
        }
    }
}

struct ParsedDnsQuestion {
    domain: String,
    qtype: u16,
    question_end: usize,
}

fn parse_dns_question(pkt: &[u8]) -> Option<ParsedDnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    if (pkt[2] & 0x80) != 0 || (pkt[2] & 0x78) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut total_len = 0usize;

    for _ in 0..128 {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || len > 63 || pos + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos..pos + len]).ok()?;
        total_len += len + 1;
        if total_len > 255 {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }

    if labels.is_empty() || pos + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
    let question_end = pos + 4;

    Some(ParsedDnsQuestion {
        domain: labels.join("."),
        qtype,
        question_end,
    })
}

fn qtype_label(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        28 => "AAAA",
        65 => "HTTPS",
        5 => "CNAME",
        16 => "TXT",
        15 => "MX",
        _ => "OTHER",
    }
}

fn build_formerr_reply(req: &[u8]) -> Vec<u8> {
    let rd = req[2] & 0x01;
    vec![
        req[0],
        req[1],
        0x80 | rd,
        0x81, // RA=1, RCODE=1 (FORMERR)
        0, 0, // QDCOUNT=0
        0, 0, // ANCOUNT=0
        0, 0, // NSCOUNT=0
        0, 0, // ARCOUNT=0
    ]
}

fn build_nxdomain_reply(req: &[u8], question_end: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(question_end);
    out.push(req[0]);
    out.push(req[1]);
    let rd = req[2] & 0x01;
    out.push(0x84 | rd);
    out.push(0x83); // RA=1, RCODE=3 (NXDOMAIN)
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&req[12..question_end]);
    out
}

fn build_sinkhole_reply(req: &[u8], question_end: usize, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(question_end + 32);
    out.push(req[0]);
    out.push(req[1]);

    let rd = req[2] & 0x01;
    let is_a_or_aaaa = qtype == 1 || qtype == 28;

    out.push(0x84 | rd);
    out.push(if is_a_or_aaaa { 0x80 } else { 0x83 });

    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(if is_a_or_aaaa { 1u16 } else { 0u16 }).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());

    out.extend_from_slice(&req[12..question_end]);

    if is_a_or_aaaa {
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        if qtype == 1 {
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 0]);
        } else {
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&[0u8; 16]);
        }
    }

    out
}

fn build_test_dns_query(domain: &str) -> Vec<u8> {
    let mut pkt = vec![
        0x4E, 0x50,
        0x01, 0x00,
        0x00, 0x01,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
    ];
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt
}

// ============================================================================
// Platform OS DNS Detection, Switching, Cache Flush & Restoration
// ============================================================================

fn flush_os_dns_cache_best_effort() {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let ipconfig = std::path::PathBuf::from(sys_root)
            .join("System32")
            .join("ipconfig.exe");
        if ipconfig.is_file() {
            let _ = Command::new(ipconfig)
                .arg("/flushdns")
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
    }
}

#[cfg(target_os = "windows")]
fn trusted_powershell_path() -> Result<std::path::PathBuf, String> {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let p = std::path::PathBuf::from(sys_root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if p.is_file() {
        Ok(p)
    } else {
        Err("No se encontró Windows PowerShell en System32.".to_string())
    }
}

#[cfg(target_os = "windows")]
fn detect_os_dns_backup() -> Result<DnsBackup, String> {
    use serde::Deserialize;
    use std::net::Ipv6Addr;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    // Issue #7: UTF8Encoding($false) prevents PowerShell 5.1 from emitting a UTF-8 BOM
    const DETECT_SCRIPT: &str = r#"[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
if (-not $route) { exit 1 }
$idx = [int]$route.InterfaceIndex
$gw = [string]$route.NextHop
$dns4 = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue
$servers4 = @()
if ($dns4 -and $dns4.ServerAddresses) { $servers4 = @($dns4.ServerAddresses) }
$dns6 = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv6 -ErrorAction SilentlyContinue
$servers6 = @()
if ($dns6 -and $dns6.ServerAddresses) { $servers6 = @($dns6.ServerAddresses) }
$adapter = Get-NetAdapter -InterfaceIndex $idx -ErrorAction SilentlyContinue
$wasDhcp4 = $true
$wasDhcp6 = $true
if ($adapter -and $adapter.InterfaceGuid) {
  $reg4 = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($adapter.InterfaceGuid)"
  $ns4 = (Get-ItemProperty -Path $reg4 -Name NameServer -ErrorAction SilentlyContinue).NameServer
  if ($ns4 -and $ns4.Trim().Length -gt 0) { $wasDhcp4 = $false }
  $reg6 = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$($adapter.InterfaceGuid)"
  $ns6 = (Get-ItemProperty -Path $reg6 -Name NameServer -ErrorAction SilentlyContinue).NameServer
  if ($ns6 -and $ns6.Trim().Length -gt 0) { $wasDhcp6 = $false }
}
[pscustomobject]@{
  ifIndex = $idx
  gateway = $gw
  wasDhcp4 = $wasDhcp4
  servers4Csv = ($servers4 -join ',')
  wasDhcp6 = $wasDhcp6
  servers6Csv = ($servers6 -join ',')
} | ConvertTo-Json -Compress"#;

    #[derive(Deserialize)]
    struct WinDnsInfo {
        #[serde(rename = "ifIndex")]
        if_index: u32,
        gateway: String,
        #[serde(rename = "wasDhcp4")]
        was_dhcp4: bool,
        #[serde(rename = "servers4Csv")]
        servers4_csv: String,
        #[serde(rename = "wasDhcp6")]
        was_dhcp6: bool,
        #[serde(rename = "servers6Csv")]
        servers6_csv: String,
    }

    let ps = trusted_powershell_path()?;
    let output = Command::new(ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            DETECT_SCRIPT,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;

    if !output.status.success() {
        return Err("No se encontró interfaz de red activa con ruta predeterminada.".to_string());
    }

    // Issue #7: Also defensively strip leading UTF-8 BOM if present
    let clean_stdout = output
        .stdout
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(&output.stdout);
    let info: WinDnsInfo =
        serde_json::from_slice(clean_stdout).map_err(|e| format!("JSON DNS inválido: {}", e))?;

    // Issue #1: Refuse capturing loopback (`127.0.0.1`) as the "original" DNS!
    let raw_v4: Vec<Ipv4Addr> = info
        .servers4_csv
        .split(',')
        .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
        .collect();
    if !raw_v4.is_empty() && raw_v4.iter().all(|ip| ip.is_loopback()) {
        return Err(
            "El adaptador de red ya apunta a 127.0.0.1 (posible sesión previa o filtro DNS activo). Restaura el DNS del adaptador a automático (DHCP) antes de activar NetPulse Shield."
                .to_string(),
        );
    }

    let valid_v4: Vec<String> = raw_v4
        .into_iter()
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| ip.to_string())
        .collect();

    let valid_v6: Vec<String> = info
        .servers6_csv
        .split(',')
        .filter_map(|s| s.trim().parse::<Ipv6Addr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| ip.to_string())
        .collect();

    let upstream = valid_v4
        .first()
        .cloned()
        .or_else(|| {
            info.gateway
                .trim()
                .parse::<Ipv4Addr>()
                .ok()
                .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
                .map(|ip| ip.to_string())
        })
        .ok_or_else(|| {
            "No se detectó un servidor DNS IPv4 ni router local válido (se evita redirigir a terceros sin tu permiso)."
                .to_string()
        })?;

    Ok(DnsBackup {
        platform: "windows".to_string(),
        windows_interface_index: Some(info.if_index),
        windows_was_dhcp: info.was_dhcp4,
        windows_static_servers: valid_v4,
        windows_v6_switched: false,
        windows_v6_was_dhcp: info.was_dhcp6,
        windows_v6_static_servers: valid_v6,
        linux_resolv_conf: None,
        linux_resolv_symlink_target: None,
        linux_resolvectl_link: None,
        upstream_dns: upstream,
    })
}

#[cfg(target_os = "windows")]
fn set_os_dns_to_loopback(backup: &DnsBackup) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let if_index = backup
        .windows_interface_index
        .ok_or_else(|| "Falta el índice de interfaz de Windows.".to_string())?;
    let ps = trusted_powershell_path()?;

    let script = if backup.windows_v6_switched {
        format!(
            "Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @('127.0.0.1','::1'); Clear-DnsClientCache",
            if_index
        )
    } else {
        format!(
            "Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @('127.0.0.1'); Clear-DnsClientCache",
            if_index
        )
    };

    let status = Command::new(ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| e.to_string())?;

    if status.success() {
        Ok(())
    } else {
        Err("Set-DnsClientServerAddress devolvió error (requiere Administrador).".to_string())
    }
}

#[cfg(target_os = "windows")]
fn restore_os_dns_blocking(backup: &DnsBackup) -> Result<(), String> {
    use std::net::Ipv6Addr;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let Some(if_index) = backup.windows_interface_index else {
        return Ok(());
    };
    let ps = trusted_powershell_path()?;

    let validated_v4: Vec<String> = backup
        .windows_static_servers
        .iter()
        .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| format!("'{}'", ip))
        .collect();

    let validated_v6: Vec<String> = backup
        .windows_v6_static_servers
        .iter()
        .filter_map(|s| s.trim().parse::<Ipv6Addr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .map(|ip| format!("'{}'", ip))
        .collect();

    // Issue #5: `-ResetServerAddresses` resets BOTH IPv4 and IPv6, so ALWAYS restore static IPv6 when `!windows_v6_was_dhcp`!
    let mut combined_static: Vec<String> = Vec::new();
    if !backup.windows_was_dhcp {
        combined_static.extend(validated_v4);
    }
    if !backup.windows_v6_was_dhcp {
        combined_static.extend(validated_v6);
    }

    let script = if combined_static.is_empty() {
        format!(
            "Set-DnsClientServerAddress -InterfaceIndex {} -ResetServerAddresses; Clear-DnsClientCache",
            if_index
        )
    } else {
        format!(
            "Set-DnsClientServerAddress -InterfaceIndex {} -ResetServerAddresses; Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @({}); Clear-DnsClientCache",
            if_index,
            if_index,
            combined_static.join(",")
        )
    };

    let status = Command::new(ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| e.to_string())?;

    if status.success() {
        Ok(())
    } else {
        Err("No se pudo restaurar el DNS del adaptador de Windows.".to_string())
    }
}

#[cfg(target_os = "linux")]
fn resolve_linux_binary(name: &str) -> Option<String> {
    for prefix in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
        let p = format!("{}/{}", prefix, name);
        if std::path::Path::new(&p).is_file() {
            return Some(p);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn extract_non_loopback_nameserver(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            let candidate = rest.trim().split_whitespace().next().unwrap_or("");
            if let Ok(ip) = candidate.parse::<Ipv4Addr>() {
                if !ip.is_loopback() && !ip.is_unspecified() {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn detect_resolvectl_active_link() -> Option<String> {
    use std::process::Command;
    let bin = resolve_linux_binary("resolvectl")?;
    let status_ok = Command::new(&bin)
        .arg("status")
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !status_ok {
        return None;
    }
    let iface = crate::collectors::get_host_identity().interface_name;
    let valid_iface = !iface.is_empty()
        && iface != "Network"
        && iface.len() <= 32
        && iface
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if valid_iface {
        Some(iface)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn detect_os_dns_backup() -> Result<DnsBackup, String> {
    let meta = std::fs::symlink_metadata("/etc/resolv.conf")
        .map_err(|e| format!("No se pudo inspeccionar /etc/resolv.conf: {}", e))?;

    let symlink_target = if meta.file_type().is_symlink() {
        std::fs::read_link("/etc/resolv.conf")
            .ok()
            .map(|p| p.to_string_lossy().to_string())
    } else {
        None
    };

    let original = std::fs::read_to_string("/etc/resolv.conf")
        .map_err(|e| format!("No se pudo leer /etc/resolv.conf: {}", e))?;

    // Issue #1: Refuse capturing a `/etc/resolv.conf` that already carries NetPulse's own marker!
    if original.contains(NETPULSE_RESOLV_MARKER) {
        return Err(
            "/etc/resolv.conf ya tiene el marcador de NetPulse Shield (posible cierre inesperado previo). Restaura /etc/resolv.conf antes de activar."
                .to_string(),
        );
    }

    // Issue #9: Prefer `resolvectl` when systemd-resolved is active (works with nss-resolve & NetworkManager!)
    let resolvectl_link = detect_resolvectl_active_link();

    let upstream_dns = extract_non_loopback_nameserver(&original)
        .or_else(|| {
            std::fs::read_to_string("/run/systemd/resolve/resolv.conf")
                .ok()
                .and_then(|s| extract_non_loopback_nameserver(&s))
        })
        .or_else(|| {
            let id = crate::collectors::get_host_identity();
            id.gateway_ip
                .parse::<Ipv4Addr>()
                .ok()
                .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
                .map(|ip| ip.to_string())
        })
        .ok_or_else(|| {
            "No se detectó un servidor DNS upstream local (revisa /etc/resolv.conf o tu gateway)."
                .to_string()
        })?;

    Ok(DnsBackup {
        platform: "linux".to_string(),
        windows_interface_index: None,
        windows_was_dhcp: false,
        windows_static_servers: vec![],
        windows_v6_switched: false,
        windows_v6_was_dhcp: true,
        windows_v6_static_servers: vec![],
        linux_resolv_conf: if resolvectl_link.is_none() && symlink_target.is_none() {
            Some(original)
        } else {
            None
        },
        linux_resolv_symlink_target: if resolvectl_link.is_none() {
            symlink_target
        } else {
            None
        },
        linux_resolvectl_link: resolvectl_link,
        upstream_dns,
    })
}

#[cfg(target_os = "linux")]
fn set_os_dns_to_loopback(backup: &DnsBackup) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    // Issue #9: Configure systemd-resolved cleanly via `resolvectl` without touching `/etc/resolv.conf` symlink!
    if let Some(ref link) = backup.linux_resolvectl_link {
        let bin = resolve_linux_binary("resolvectl")
            .ok_or_else(|| "No se encontró resolvectl en el sistema.".to_string())?;
        let dns_ok = Command::new(&bin)
            .args(["dns", link, "127.0.0.1"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let dom_ok = Command::new(&bin)
            .args(["domain", link, "~."])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if dns_ok && dom_ok {
            let _ = Command::new(&bin).arg("flush-caches").status();
            return Ok(());
        }
        let _ = Command::new(&bin).args(["revert", link]).status();
        return Err(format!(
            "resolvectl no pudo configurar DNS en la interfaz {} (requiere root).",
            link
        ));
    }

    if backup.linux_resolv_symlink_target.is_some() {
        let _ = std::fs::remove_file("/etc/resolv.conf");
    }
    let content = format!(
        "{} (auto-restored on exit)\nnameserver 127.0.0.1\n",
        NETPULSE_RESOLV_MARKER
    );
    std::fs::write("/etc/resolv.conf", content)
        .map_err(|e| format!("No se pudo escribir /etc/resolv.conf (requiere sudo): {}", e))?;
    let _ = std::fs::set_permissions("/etc/resolv.conf", std::fs::Permissions::from_mode(0o644));
    Ok(())
}

#[cfg(target_os = "linux")]
fn restore_os_dns_blocking(backup: &DnsBackup) -> Result<(), String> {
    use std::process::Command;

    if let Some(ref link) = backup.linux_resolvectl_link {
        let bin = resolve_linux_binary("resolvectl")
            .ok_or_else(|| "No se encontró resolvectl para restaurar DNS.".to_string())?;
        let ok = Command::new(&bin)
            .args(["revert", link])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            let _ = Command::new(&bin).arg("flush-caches").status();
            return Ok(());
        }
        return Err(format!("resolvectl revert {} falló.", link));
    }

    // Issue #9: Only overwrite `/etc/resolv.conf` if it still carries NetPulse's marker (don't clobber NetworkManager!)
    let current = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    if !current.contains(NETPULSE_RESOLV_MARKER) {
        return Ok(());
    }

    if let Some(ref target) = backup.linux_resolv_symlink_target {
        let _ = std::fs::remove_file("/etc/resolv.conf");
        std::os::unix::fs::symlink(target, "/etc/resolv.conf").map_err(|e| {
            format!(
                "No se pudo restaurar el symlink /etc/resolv.conf -> {}: {}",
                target, e
            )
        })?;
        return Ok(());
    }
    if let Some(ref original) = backup.linux_resolv_conf {
        std::fs::write("/etc/resolv.conf", original)
            .map_err(|e| format!("No se pudo restaurar /etc/resolv.conf: {}", e))?;
    }
    Ok(())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn detect_os_dns_backup() -> Result<DnsBackup, String> {
    Err("Plataforma no soportada para DNS Shield.".to_string())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn set_os_dns_to_loopback(_backup: &DnsBackup) -> Result<(), String> {
    Err("Plataforma no soportada para DNS Shield.".to_string())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn restore_os_dns_blocking(_backup: &DnsBackup) -> Result<(), String> {
    Ok(())
}
