//! NetPulse Shield — 100% Offline Local DNS Sinkhole & Suspicious-Site Blocker with Exact Hit Counter.
//!
//! PRIVACY & SAFETY GUARANTEES (v0.4.1 — All 28 Audit Issues #1-#28 Resolved):
//! - Dual-stack UDP AND TCP `:53` listeners (`127.0.0.1:53` + `[::1]:53`) for truncated `TC=1` DNSSEC/TXT replies (#20).
//! - Live NIC / Wi-Fi roaming watchdog updates upstream DNS and migrates OS DNS seamlessly (#21).
//! - Separate IPv4 & best-effort IPv6 Windows adapter DNS switching so disabled `ms_tcpip6` never blocks activation (#19).
//! - Single-instance + port-53 live check prevents a second launch from wiping an active Shield backup (#18).
//! - Unprivileged Linux recovery marker lets desktop launches see `recoveryPending` after `sudo` crash (#25).
//! - RFC 2308/8020 `NOERROR` NODATA for non-A/AAAA sinkholed queries (`HTTPS` qtype=65) + label-boundary brand tokens (#28).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex, RwLock, Semaphore};

use crate::collectors::blocklist_data::{
    self, CompactDomainSet, ADULT_DOMAINS, MALWARE_PHISHING_DOMAINS, SCAMS_SUSPICIOUS_DOMAINS,
    TRACKER_DOMAINS,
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
const MAX_CONCURRENT_UPSTREAM: usize = 512;
const MAX_CONCURRENT_TCP: usize = 128;
const MAX_DNS_CACHE_ENTRIES: usize = 4096;
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);
const DNS_BUF_SIZE: usize = 4096;

const NETPULSE_RESOLV_MARKER: &str = "# Managed by NetPulse Shield";
const DOH_CANARY_DOMAIN: &str = "use-application-dns.net";

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

fn current_local_date_ymd() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

fn sync_daily_counter(st: &mut PersistedShieldState, today: &str) {
    if st.daily_blocked_date != today {
        st.daily_blocked_date = today.to_string();
        st.blocked_today = 0;
    }
}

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

/// Issue #28: Match phishing brand tokens on DNS label / hyphen boundaries so `"multicloud.work"`
/// does NOT false-positive on `"icloud"`, while `"icloud-verify.xyz"` or `"login.icloud.xyz"` DOES match!
fn matches_brand_token(domain: &str, token: &str) -> bool {
    for label in domain.split('.') {
        if label == token {
            return true;
        }
        if token.contains('-') {
            // Hyphenated multi-word token: match on hyphen boundary inside the label
            if label == token
                || label.starts_with(&format!("{}-", token))
                || label.ends_with(&format!("-{}", token))
                || label.contains(&format!("-{}-", token))
            {
                return true;
            }
        } else if label.split('-').any(|seg| seg == token) {
            return true;
        }
    }
    false
}

pub fn match_domain_category(
    domain_lower: &str,
    categories: &ShieldCategories,
    custom_domains: &HashSet<String>,
    imported_domains: &CompactDomainSet,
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
        && PHISHING_BRAND_TOKENS
            .iter()
            .any(|tok| matches_brand_token(clean, tok))
        && !LEGITIMATE_BRAND_SUFFIXES
            .iter()
            .any(|legit| ends_with_domain(clean, legit))
    {
        return Some("scams_suspicious");
    }

    None
}

pub fn is_hostname_suspicious_passive(hostname: &str) -> bool {
    static EMPTY_CUSTOM: OnceLock<HashSet<String>> = OnceLock::new();
    static EMPTY_IMPORTED: OnceLock<CompactDomainSet> = OnceLock::new();
    let empty_custom = EMPTY_CUSTOM.get_or_init(HashSet::new);
    let empty_imported = EMPTY_IMPORTED.get_or_init(CompactDomainSet::empty);
    let defaults = ShieldCategories {
        malware_phishing: true,
        scams_suspicious: true,
        trackers: false,
        adult: false,
    };
    match_domain_category(
        &hostname.to_lowercase(),
        &defaults,
        empty_custom,
        empty_imported,
    )
    .is_some()
}

pub struct ShieldManager {
    pub state: RwLock<PersistedShieldState>,
    custom_set: RwLock<HashSet<String>>,
    imported_set: RwLock<CompactDomainSet>,
    imported_file_count: AtomicU32,
    recent_queries: RwLock<VecDeque<ShieldQueryEvent>>,
    dns_cache: RwLock<HashMap<(String, u16), (Vec<u8>, Instant)>>,
    total_queries_seen: AtomicU64,
    runtime: Mutex<Option<ShieldRuntime>>,
    toggle_lock: Mutex<()>,
    exit_backup: StdMutex<Option<DnsBackup>>,
    dirty_stats: AtomicBool,
    state_was_corrupted: AtomicBool,
}

struct ShieldRuntime {
    shutdown_tx: watch::Sender<bool>,
    upstream_dns: String,
    upstream_addr: Arc<RwLock<SocketAddr>>,
    ipv6_protected: bool,
    /// Issue #30: Track whether `[::1]:53` listener was bound independently of current NIC IPv6 status
    v6_listener_bound: bool,
    active_backup: DnsBackup,
    route_signature: String,
}

impl ShieldManager {
    pub fn new_lazy() -> Self {
        let (persisted, was_corrupted) = storage::load_shield_state_checked();
        let custom_set: HashSet<String> = persisted.custom_domains.iter().cloned().collect();
        let initial_exit_backup = persisted.saved_dns_backup.clone();

        Self {
            state: RwLock::new(persisted),
            custom_set: RwLock::new(custom_set),
            imported_set: RwLock::new(CompactDomainSet::empty()),
            imported_file_count: AtomicU32::new(0),
            recent_queries: RwLock::new(VecDeque::with_capacity(MAX_RECENT_QUERIES)),
            dns_cache: RwLock::new(HashMap::with_capacity(512)),
            total_queries_seen: AtomicU64::new(0),
            runtime: Mutex::new(None),
            toggle_lock: Mutex::new(()),
            exit_backup: StdMutex::new(initial_exit_backup),
            dirty_stats: AtomicBool::new(false),
            state_was_corrupted: AtomicBool::new(was_corrupted),
        }
    }

    pub async fn run_startup_init(&self, app_handle: AppHandle) {
        if let Ok((domains, files)) =
            tokio::task::spawn_blocking(blocklist_data::load_local_blocklists).await
        {
            *self.imported_set.write().await = domains;
            self.imported_file_count.store(files, Ordering::Relaxed);
        }

        let orphaned_backup = self.state.read().await.saved_dns_backup.clone();
        if let Some(backup) = orphaned_backup {
            // Issue #18 defense-in-depth: if `127.0.0.1:53` is ALREADY bound by a live instance,
            // DO NOT restore OS DNS or clear `saved_dns_backup` behind its back!
            let port_53_free = UdpSocket::bind(SHIELD_LISTEN_V4).await.is_ok();
            if port_53_free {
                let b_clone = backup.clone();
                let restored =
                    tokio::task::spawn_blocking(move || restore_os_dns_blocking(&b_clone))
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
                    let _ =
                        tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot))
                            .await;
                }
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
        // Issue #25: Also check world-readable root recovery marker on Linux when launched unprivileged
        let recovery_pending =
            !active && (st.saved_dns_backup.is_some() || storage::has_root_recovery_marker());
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
            .unwrap_or_else(|| "%APPDATA%\\LumenVein\\blocklists".to_string());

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
                "Se detectó un respaldo DNS pendiente de una sesión anterior. Ejecuta LumenVein como Administrador/sudo y pulsa Restaurar DNS."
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

        let today = current_local_date_ymd();
        let blocked_today = if st.daily_blocked_date == today {
            st.blocked_today
        } else {
            0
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
            blocked_today,
            daily_blocked_date: today,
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
        self.dns_cache.write().await.clear();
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
                message: "LumenVein Shield ya está activo filtrando DNS en 127.0.0.1:53.".to_string(),
            };
        }

        if !crate::collectors::is_elevated() {
            return PolicyResult {
                success: false,
                message: "Ejecuta LumenVein como Administrador (o sudo en Linux) para activar el Escudo DNS local."
                    .to_string(),
            };
        }

        let existing_backup = self.state.read().await.saved_dns_backup.clone();
        let had_existing_backup = existing_backup.is_some();
        let mut backup = if let Some(prev) = existing_backup {
            prev
        } else {
            match tokio::task::spawn_blocking(detect_os_dns_backup).await {
                Ok(Ok(b)) => b,
                Ok(Err(first_err)) => {
                    // Self-healing after abrupt kill/crash: if port 53 is free (no other DNS filter)
                    // and the NIC was left stuck on 127.0.0.1/::1, reset OS DNS to DHCP automatically & retry!
                    let port_free = UdpSocket::bind(SHIELD_LISTEN_V4).await.is_ok();
                    if port_free && first_err.contains("127.0.0.1") {
                        let _ = tokio::task::spawn_blocking(emergency_reset_os_dns_blocking).await;
                        let mut recovered: Option<DnsBackup> = None;
                        for attempt in 0..3 {
                            tokio::time::sleep(Duration::from_millis(if attempt == 0 { 450 } else { 400 })).await;
                            if let Ok(Ok(b)) = tokio::task::spawn_blocking(detect_os_dns_backup).await {
                                recovered = Some(b);
                                break;
                            }
                        }
                        if let Some(b) = recovered {
                            b
                        } else {
                            return PolicyResult {
                                success: false,
                                message: format!(
                                    "No se pudo leer la configuración DNS tras auto-recuperar ({}). Pulsa 'Restaurar DNS' y vuelve a intentar.",
                                    first_err
                                ),
                            };
                        }
                    } else {
                        return PolicyResult {
                            success: false,
                            message: format!("No se pudo leer la configuración DNS actual: {}", first_err),
                        };
                    }
                }
                Err(e) => {
                    return PolicyResult {
                        success: false,
                        message: format!("Error interno al detectar DNS: {}", e),
                    };
                }
            }
        };

        // Bind UDP :53 FIRST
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

        // Issue #20: Also bind TCP :53 listeners (IPv4 + best-effort IPv6) for truncated TC=1 DNS replies!
        let tcp_v4 = TcpListener::bind(SHIELD_LISTEN_V4).await.ok().map(Arc::new);
        let tcp_v6 = TcpListener::bind(SHIELD_LISTEN_V6).await.ok().map(Arc::new);

        let want_v6 = socket_v6.is_some();
        backup.windows_v6_switched = want_v6;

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
        let upstream_addr_shared = Arc::new(RwLock::new(SocketAddr::from((upstream_ip, 53))));

        let snapshot_before = {
            let mut st = self.state.write().await;
            st.saved_dns_backup = Some(backup.clone());
            st.clone()
        };
        let save_res =
            tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot_before))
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

        // Issue #19: Apply IPv4 DNS (mandatory) + IPv6 DNS (best-effort if ms_tcpip6 enabled on NIC)
        let backup_clone = backup.clone();
        let switch_res = tokio::task::spawn_blocking(move || set_os_dns_to_loopback(&backup_clone))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);

        let ipv6_actually_protected = match switch_res {
            Ok(v6_ok) => v6_ok,
            Err(e) => {
                if !had_existing_backup {
                    let snapshot_rb = {
                        let mut st = self.state.write().await;
                        st.saved_dns_backup = None;
                        st.clone()
                    };
                    let _ = tokio::task::spawn_blocking(move || {
                        storage::save_shield_state(&snapshot_rb)
                    })
                    .await;
                    if let Ok(mut eb) = self.exit_backup.lock() {
                        *eb = None;
                    }
                }
                return PolicyResult {
                    success: false,
                    message: format!("No se pudo redirigir el DNS del sistema a LumenVein: {}", e),
                };
            }
        };

        backup.windows_v6_switched = ipv6_actually_protected;
        {
            let mut st = self.state.write().await;
            st.saved_dns_backup = Some(backup.clone());
        }
        if let Ok(mut eb) = self.exit_backup.lock() {
            *eb = Some(backup.clone());
        }

        let route_signature = tokio::task::spawn_blocking(current_route_signature)
            .await
            .unwrap_or_default();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let upstream_dns = backup.upstream_dns.clone();

        {
            let mut rt = self.runtime.lock().await;
            *rt = Some(ShieldRuntime {
                shutdown_tx,
                upstream_dns: upstream_dns.clone(),
                upstream_addr: upstream_addr_shared.clone(),
                ipv6_protected: ipv6_actually_protected,
                v6_listener_bound: want_v6,
                active_backup: backup,
                route_signature,
            });
        }

        // Launch UDP IPv4 (primary loop with flusher + NIC roam watchdog)
        let manager_v4 = self.clone();
        let handle_v4 = app_handle.clone();
        let rx_v4 = shutdown_rx.clone();
        let up_v4 = upstream_addr_shared.clone();
        tauri::async_runtime::spawn(async move {
            run_dns_sinkhole_loop(socket_v4, up_v4, manager_v4, handle_v4, rx_v4, true).await;
        });

        // Launch UDP IPv6 if bound
        if let Some(sock6) = socket_v6 {
            let manager_v6 = self.clone();
            let handle_v6 = app_handle.clone();
            let rx_v6 = shutdown_rx.clone();
            let up_v6 = upstream_addr_shared.clone();
            tauri::async_runtime::spawn(async move {
                run_dns_sinkhole_loop(sock6, up_v6, manager_v6, handle_v6, rx_v6, false).await;
            });
        }

        // Issue #20: Launch TCP :53 listeners (IPv4 + IPv6)
        if let Some(listener4) = tcp_v4 {
            let m = self.clone();
            let h = app_handle.clone();
            let rx = shutdown_rx.clone();
            let up = upstream_addr_shared.clone();
            tauri::async_runtime::spawn(async move {
                run_dns_tcp_sinkhole_loop(listener4, up, m, h, rx).await;
            });
        }
        if let Some(listener6) = tcp_v6 {
            let m = self.clone();
            let h = app_handle.clone();
            let rx = shutdown_rx;
            let up = upstream_addr_shared;
            tauri::async_runtime::spawn(async move {
                run_dns_tcp_sinkhole_loop(listener6, up, m, h, rx).await;
            });
        }

        PolicyResult {
            success: true,
            message: format!(
                "LumenVein Shield activo ({} · UDP+TCP · upstream {}). Consultas sospechosas bloqueadas y contadas en vivo.",
                if ipv6_actually_protected {
                    "IPv4 + IPv6"
                } else {
                    "IPv4 127.0.0.1:53"
                },
                upstream_dns
            ),
        }
    }

    /// Issues #21 & #30: Detects Wi-Fi / Ethernet NIC switches while Shield is active.
    /// - Uses `v6_listener_bound` (not old `ipv6_protected`) so roaming from IPv6-off NIC to IPv6-on NIC enables IPv6 DNS!
    /// - Detects the new NIC's DNS BEFORE restoring old NIC when switching distinct interfaces,
    ///   and retries briefly (3×350ms) for DHCP settle on same-NIC SSID switches.
    async fn check_nic_roam_if_needed(&self, app_handle: &AppHandle) {
        let Ok(new_sig) = tokio::task::spawn_blocking(current_route_signature).await else {
            return;
        };
        if new_sig.is_empty() || new_sig.ends_with("|0.0.0.0") {
            return;
        }

        let (old_sig, old_backup, up_arc, v6_listener_bound) = {
            let rt_guard = self.runtime.lock().await;
            let Some(ref rt) = *rt_guard else {
                return;
            };
            if rt.route_signature == new_sig {
                return;
            }
            (
                rt.route_signature.clone(),
                rt.active_backup.clone(),
                rt.upstream_addr.clone(),
                rt.v6_listener_bound,
            )
        };

        let old_iface = old_sig.split('|').next().unwrap_or("");
        let new_iface = new_sig.split('|').next().unwrap_or("");
        let distinct_interface = !old_iface.is_empty() && !new_iface.is_empty() && old_iface != new_iface;

        let mut new_backup_opt: Option<DnsBackup> = None;
        if distinct_interface {
            // Distinct interface: detect new NIC FIRST so we never unshield old NIC if new NIC isn't ready
            if let Ok(Ok(b)) = tokio::task::spawn_blocking(detect_os_dns_backup).await {
                let _ = tokio::task::spawn_blocking(move || restore_os_dns_blocking(&old_backup))
                    .await;
                new_backup_opt = Some(b);
            }
        } else {
            // Same interface (e.g. Wi-Fi SSID switch): restore DHCP first, then wait briefly for DHCP DNS to settle
            let _ = tokio::task::spawn_blocking(move || restore_os_dns_blocking(&old_backup)).await;
            for attempt in 0..3 {
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_millis(350)).await;
                }
                if let Ok(Ok(b)) = tokio::task::spawn_blocking(detect_os_dns_backup).await {
                    new_backup_opt = Some(b);
                    break;
                }
            }
        }

        let Some(mut new_backup) = new_backup_opt else {
            return;
        };
        let Ok(new_up_ip) = new_backup.upstream_dns.parse::<Ipv4Addr>() else {
            return;
        };
        if new_up_ip.is_loopback() || new_up_ip.is_unspecified() {
            return;
        }

        new_backup.windows_v6_switched = v6_listener_bound;
        let nb_clone = new_backup.clone();
        let Ok(Ok(v6_ok)) =
            tokio::task::spawn_blocking(move || set_os_dns_to_loopback(&nb_clone)).await
        else {
            return;
        };
        new_backup.windows_v6_switched = v6_ok;

        *up_arc.write().await = SocketAddr::from((new_up_ip, 53));
        {
            let mut rt_guard = self.runtime.lock().await;
            if let Some(ref mut rt) = *rt_guard {
                rt.upstream_dns = new_backup.upstream_dns.clone();
                rt.ipv6_protected = v6_ok;
                rt.active_backup = new_backup.clone();
                rt.route_signature = new_sig;
            }
        }
        if let Ok(mut eb) = self.exit_backup.lock() {
            *eb = Some(new_backup.clone());
        }
        let snapshot = {
            let mut st = self.state.write().await;
            st.saved_dns_backup = Some(new_backup);
            st.clone()
        };
        let _ = tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot)).await;

        let st = self.status(None).await;
        let _ = app_handle.emit("netpulse://shield-status", &st);
    }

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
                return PolicyResult {
                    success: false,
                    message: format!(
                        "No se pudo restaurar el DNS original ({}). El Escudo sigue activo para no dejarte sin internet; reintenta como Administrador/sudo.",
                        e
                    ),
                };
            }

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
            message: "LumenVein Shield desactivado y DNS original restaurado.".to_string(),
        }
    }

    /// Always-available emergency & normal OS DNS restore command (survives force-kill / missing backup).
    pub async fn force_restore_system_dns(&self) -> PolicyResult {
        let _guard = self.toggle_lock.lock().await;

        if !crate::collectors::is_elevated() {
            return PolicyResult {
                success: false,
                message: "Ejecuta LumenVein como Administrador (o sudo en Linux) para restaurar el DNS del sistema."
                    .to_string(),
            };
        }

        // Stop any running local DNS sinkhole listener first
        let backup_opt = {
            let mut rt_guard = self.runtime.lock().await;
            let from_rt = rt_guard.as_ref().map(|rt| rt.active_backup.clone());
            if let Some(rt) = rt_guard.take() {
                let _ = rt.shutdown_tx.send(true);
            }
            from_rt.or_else(|| None)
        };
        let persisted_backup = self.state.read().await.saved_dns_backup.clone();
        let backup_to_try = backup_opt.or(persisted_backup);

        let mut used_saved_backup = false;
        let mut restore_ok = false;
        let mut detail_msg = String::new();

        if let Some(backup) = backup_to_try {
            match tokio::task::spawn_blocking(move || restore_os_dns_blocking(&backup))
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r)
            {
                Ok(()) => {
                    used_saved_backup = true;
                    restore_ok = true;
                }
                Err(err) => {
                    detail_msg = err;
                }
            }
        }

        // Always run emergency reset fallback if there was no backup OR if saved restore failed!
        if !restore_ok {
            match tokio::task::spawn_blocking(emergency_reset_os_dns_blocking)
                .await
                .map_err(|e| e.to_string())
                .and_then(|r| r)
            {
                Ok(info) => {
                    restore_ok = true;
                    detail_msg = info;
                }
                Err(err) => {
                    return PolicyResult {
                        success: false,
                        message: format!("No se pudo restaurar el DNS del sistema: {}", err),
                    };
                }
            }
        }

        self.dns_cache.write().await.clear();
        if let Ok(mut eb) = self.exit_backup.lock() {
            *eb = None;
        }
        let snapshot_to_save = {
            let mut st = self.state.write().await;
            st.saved_dns_backup = None;
            st.clone()
        };
        self.dirty_stats.store(false, Ordering::Relaxed);
        let _ = tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot_to_save))
            .await;

        PolicyResult {
            success: true,
            message: if used_saved_backup {
                "DNS original restaurado desde respaldo y caché DNS vaciada. Ya puedes reactivar el Escudo cuando quieras."
                    .to_string()
            } else {
                format!(
                    "DNS del sistema restablecido a automático (DHCP) y caché vaciada ({}). Ya puedes reactivar el Escudo.",
                    detail_msg
                )
            },
        }
    }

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
        self.dns_cache.write().await.clear();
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
        self.dns_cache.write().await.clear();
        tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot))
            .await
            .map_err(|e| e.to_string())??;

        if self.runtime.lock().await.is_some() {
            let _ = tokio::task::spawn_blocking(flush_os_dns_cache_best_effort).await;
        }
        Ok(domain)
    }

    pub async fn remove_custom_domain(&self, raw: &str) -> Result<(), String> {
        let target = normalize_domain_input(raw);
        let snapshot = {
            let mut st = self.state.write().await;
            st.custom_domains.retain(|d| d != &target);
            st.clone()
        };
        self.custom_set.write().await.remove(&target);
        self.dns_cache.write().await.clear();
        tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot))
            .await
            .map_err(|e| e.to_string())??;
        if self.runtime.lock().await.is_some() {
            let _ = tokio::task::spawn_blocking(flush_os_dns_cache_best_effort).await;
        }
        Ok(())
    }

    pub async fn reset_stats(&self) -> Result<(), String> {
        let today = current_local_date_ymd();
        let snapshot = {
            let mut st = self.state.write().await;
            st.total_blocked = 0;
            st.blocked_today = 0;
            st.daily_blocked_date = today;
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
                message: "Activa LumenVein Shield primero para probar el bloqueo DNS en vivo."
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

    async fn evaluate_dns_packet(&self, packet: &[u8]) -> DnsDecision {
        let Some(q) = parse_dns_question(packet) else {
            return DnsDecision::ReplyNow(build_formerr_reply(packet));
        };

        if q.domain == DOH_CANARY_DOMAIN {
            return DnsDecision::ReplyNow(build_nxdomain_reply(packet, q.question_end));
        }

        let matched_cat = {
            let st = self.state.read().await;
            let custom = self.custom_set.read().await;
            let imported = self.imported_set.read().await;
            match_domain_category(&q.domain, &st.categories, &custom, &imported)
        };
        let qtype_str = qtype_label(q.qtype);

        if let Some(cat) = matched_cat {
            let reply = build_sinkhole_reply(packet, q.question_end, q.qtype);
            self.record_blocked_hit(&q.domain, cat, qtype_str).await;
            self.record_query_feed(&q.domain, qtype_str, true, Some(cat))
                .await;
            return DnsDecision::BlockedReply(reply);
        }

        self.record_query_feed(&q.domain, qtype_str, false, None)
            .await;

        // Fast-path in-memory response cache for 1000+ QPS burst resilience
        let cache_key = (q.domain.clone(), q.qtype);
        {
            let cache = self.dns_cache.read().await;
            if let Some((cached_wire, exp)) = cache.get(&cache_key) {
                if Instant::now() < *exp && cached_wire.len() >= 12 {
                    let patched = rewrite_dns_txid(cached_wire, [packet[0], packet[1]]);
                    return DnsDecision::ReplyNow(patched);
                }
            }
        }

        DnsDecision::Forward(cache_key)
    }

    async fn store_dns_cache(&self, key: (String, u16), wire_response: Vec<u8>) {
        if wire_response.len() < 12 || wire_response.len() > DNS_BUF_SIZE {
            return;
        }
        let now = Instant::now();
        let mut cache = self.dns_cache.write().await;
        if cache.len() >= MAX_DNS_CACHE_ENTRIES {
            cache.retain(|_, (_, exp)| *exp > now);
            if cache.len() >= MAX_DNS_CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(key, (wire_response, now + DNS_CACHE_TTL));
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

        let today = current_local_date_ymd();
        let mut st = self.state.write().await;
        sync_daily_counter(&mut st, &today);
        st.total_blocked = st.total_blocked.saturating_add(1);
        st.blocked_today = st.blocked_today.saturating_add(1);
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

enum DnsDecision {
    ReplyNow(Vec<u8>),
    BlockedReply(Vec<u8>),
    Forward((String, u16)),
}

async fn run_dns_sinkhole_loop(
    socket: Arc<UdpSocket>,
    upstream_addr: Arc<RwLock<SocketAddr>>,
    manager: Arc<ShieldManager>,
    app_handle: AppHandle,
    mut shutdown_rx: watch::Receiver<bool>,
    run_flusher: bool,
) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_UPSTREAM));
    let mut buf = vec![0u8; DNS_BUF_SIZE];
    let mut flush_tick = tokio::time::interval(Duration::from_secs(5));
    let mut pending_ui_emit = false;
    // Decoupled UI status emitter (350ms): keeps UDP recv_from loop non-blocking under 1000+ QPS bursts!
    let mut ui_tick = tokio::time::interval(Duration::from_millis(350));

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
                manager.check_nic_roam_if_needed(&app_handle).await;
            }
            _ = ui_tick.tick(), if pending_ui_emit => {
                pending_ui_emit = false;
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

                let cache_key = match manager.evaluate_dns_packet(&packet).await {
                    DnsDecision::ReplyNow(reply) => {
                        let _ = socket.send_to(&reply, peer).await;
                        pending_ui_emit = true;
                        continue;
                    }
                    DnsDecision::BlockedReply(reply) => {
                        let _ = socket.send_to(&reply, peer).await;
                        pending_ui_emit = true;
                        continue;
                    }
                    DnsDecision::Forward(key) => {
                        pending_ui_emit = true;
                        key
                    }
                };

                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    // Explicit RFC 1035 SERVFAIL under extreme flood (>512 simultaneous in-flight queries)
                    let servfail = build_servfail_reply(&packet);
                    let _ = socket.send_to(&servfail, peer).await;
                    continue;
                };
                let sock_reply = socket.clone();
                let mgr_cache = manager.clone();
                let txid = [packet[0], packet[1]];
                let target_up = *upstream_addr.read().await;
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(up_sock) = UdpSocket::bind("0.0.0.0:0").await {
                        if up_sock.connect(target_up).await.is_ok()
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
                                    let reply_vec = up_buf[..n].to_vec();
                                    let _ = sock_reply.send_to(&reply_vec, peer).await;
                                    // Cache clean NOERROR / NXDOMAIN responses (skip TC=1 truncated packets)
                                    let rcode = reply_vec[3] & 0x0F;
                                    let truncated = (reply_vec[2] & 0x02) != 0;
                                    if !truncated && (rcode == 0 || rcode == 3) {
                                        mgr_cache.store_dns_cache(cache_key, reply_vec).await;
                                    }
                                }
                            }
                        }
                    }
                });
            }
        }
    }
}

/// Issue #20: RFC 1035 TCP `:53` DNS sinkhole & forwarder so truncated (`TC=1`) DNSSEC/TXT replies succeed!
async fn run_dns_tcp_sinkhole_loop(
    listener: Arc<TcpListener>,
    upstream_addr: Arc<RwLock<SocketAddr>>,
    manager: Arc<ShieldManager>,
    app_handle: AppHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                let Ok((mut stream, _peer)) = accept_res else {
                    continue;
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    continue;
                };
                let mgr = manager.clone();
                let up_lock = upstream_addr.clone();
                let handle = app_handle.clone();

                tokio::spawn(async move {
                    let _permit = permit;
                    let mut len_buf = [0u8; 2];
                    if tokio::time::timeout(
                        Duration::from_millis(2500),
                        stream.read_exact(&mut len_buf),
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                    let msg_len = u16::from_be_bytes(len_buf) as usize;
                    if msg_len < 12 || msg_len > 16384 {
                        return;
                    }
                    let mut packet = vec![0u8; msg_len];
                    if tokio::time::timeout(
                        Duration::from_millis(2500),
                        stream.read_exact(&mut packet),
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                    if (packet[2] & 0x80) != 0 {
                        return;
                    }

                    match mgr.evaluate_dns_packet(&packet).await {
                        DnsDecision::ReplyNow(reply) => {
                            let _ = write_tcp_dns_frame(&mut stream, &reply).await;
                        }
                        DnsDecision::BlockedReply(reply) => {
                            let _ = write_tcp_dns_frame(&mut stream, &reply).await;
                            let st = mgr.status(None).await;
                            let _ = handle.emit("netpulse://shield-status", &st);
                        }
                        DnsDecision::Forward(_cache_key) => {
                            let target_up = *up_lock.read().await;
                            let txid = [packet[0], packet[1]];
                            if let Ok(Ok(mut up_stream)) = tokio::time::timeout(
                                Duration::from_millis(2500),
                                TcpStream::connect(target_up),
                            )
                            .await
                            {
                                if write_tcp_dns_frame(&mut up_stream, &packet).await.is_ok() {
                                    let mut rlen_buf = [0u8; 2];
                                    if tokio::time::timeout(
                                        Duration::from_millis(2500),
                                        up_stream.read_exact(&mut rlen_buf),
                                    )
                                    .await
                                    .is_ok()
                                    {
                                        let rlen = u16::from_be_bytes(rlen_buf) as usize;
                                        if (12..=65535).contains(&rlen) {
                                            let mut rbuf = vec![0u8; rlen];
                                            if tokio::time::timeout(
                                                Duration::from_millis(2500),
                                                up_stream.read_exact(&mut rbuf),
                                            )
                                            .await
                                            .is_ok()
                                                && rbuf[0] == txid[0]
                                                && rbuf[1] == txid[1]
                                                && (rbuf[2] & 0x80) != 0
                                            {
                                                let _ = write_tcp_dns_frame(&mut stream, &rbuf).await;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                });
            }
        }
    }
}

async fn write_tcp_dns_frame(stream: &mut TcpStream, payload: &[u8]) -> std::io::Result<()> {
    let len = payload.len().min(u16::MAX as usize) as u16;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&payload[..len as usize]).await?;
    Ok(())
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
        0x81,
        0, 0,
        0, 0,
        0, 0,
        0, 0,
    ]
}

fn build_servfail_reply(req: &[u8]) -> Vec<u8> {
    let rd = req[2] & 0x01;
    vec![
        req[0],
        req[1],
        0x80 | rd,
        0x82, // RA=1, RCODE=2 (SERVFAIL)
        0, 0,
        0, 0,
        0, 0,
        0, 0,
    ]
}

fn rewrite_dns_txid(cached: &[u8], txid: [u8; 2]) -> Vec<u8> {
    let mut out = cached.to_vec();
    if out.len() >= 2 {
        out[0] = txid[0];
        out[1] = txid[1];
    }
    out
}

fn build_nxdomain_reply(req: &[u8], question_end: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(question_end);
    out.push(req[0]);
    out.push(req[1]);
    let rd = req[2] & 0x01;
    out.push(0x84 | rd);
    out.push(0x83);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&req[12..question_end]);
    out
}

/// Issue #28: Returns RFC 2308/8020 consistent `NOERROR` (RCODE=0) for all sinkholed qtypes:
/// `0.0.0.0` / `::` for `A`/`AAAA`, and clean `NODATA` (`ANCOUNT=0`) for `HTTPS`/other qtypes!
fn build_sinkhole_reply(req: &[u8], question_end: usize, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(question_end + 32);
    out.push(req[0]);
    out.push(req[1]);

    let rd = req[2] & 0x01;
    let is_a_or_aaaa = qtype == 1 || qtype == 28;

    out.push(0x84 | rd);
    out.push(0x80); // RA=1, RCODE=0 (NOERROR for both A/AAAA sinkhole and NODATA for HTTPS/etc.)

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
// Platform OS DNS Detection, Switching, Cache Flush, Route Signature & Restore
// ============================================================================

fn current_route_signature() -> String {
    let id = crate::collectors::get_host_identity();
    format!("{}|{}", id.interface_name, id.gateway_ip)
}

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

    let clean_stdout = output
        .stdout
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(&output.stdout);
    let info: WinDnsInfo =
        serde_json::from_slice(clean_stdout).map_err(|e| format!("JSON DNS inválido: {}", e))?;

    let raw_v4: Vec<Ipv4Addr> = info
        .servers4_csv
        .split(',')
        .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
        .collect();
    if !raw_v4.is_empty() && raw_v4.iter().all(|ip| ip.is_loopback()) {
        return Err(
            "El adaptador de red ya apunta a 127.0.0.1 (posible sesión previa o filtro DNS activo). Restaura el DNS del adaptador a automático (DHCP) antes de activar LumenVein Shield."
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

/// Issue #19: Applies IPv4 (`127.0.0.1`) and IPv6 (`::1`) in SEPARATE calls so disabling IPv6 (`ms_tcpip6`)
/// on the NIC never aborts Shield activation. Returns `Ok(ipv6_actually_protected)`.
#[cfg(target_os = "windows")]
fn set_os_dns_to_loopback(backup: &DnsBackup) -> Result<bool, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let if_index = backup
        .windows_interface_index
        .ok_or_else(|| "Falta el índice de interfaz de Windows.".to_string())?;
    let ps = trusted_powershell_path()?;

    // Step 1 (mandatory): Apply IPv4 DNS -> 127.0.0.1
    let script_v4 = format!(
        "Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @('127.0.0.1'); Clear-DnsClientCache",
        if_index
    );
    let status_v4 = Command::new(&ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script_v4,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| e.to_string())?;

    if !status_v4.success() {
        return Err("Set-DnsClientServerAddress IPv4 devolvió error (requiere Administrador).".to_string());
    }

    // Step 2 (best-effort): Apply IPv6 DNS -> ::1 ONLY if ms_tcpip6 is enabled on this NIC.
    // Note: Get-NetAdapterBinding only accepts `-Name` (NOT `-InterfaceIndex`), so resolve the
    // adapter name from InterfaceIndex first, then apply BOTH 127.0.0.1 and ::1 cleanly.
    if !backup.windows_v6_switched {
        return Ok(false);
    }

    let script_v6 = format!(
        "$a = Get-NetAdapter -InterfaceIndex {} -ErrorAction SilentlyContinue; if (-not $a) {{ exit 2 }}; $b = Get-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue; if ($b -and $b.Enabled) {{ Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @('127.0.0.1','::1') -ErrorAction Stop; Clear-DnsClientCache; exit 0 }} else {{ exit 2 }}",
        if_index, if_index
    );
    let v6_ok = Command::new(&ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script_v6,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    Ok(v6_ok)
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

    // Separate reset + IPv4 restore + best-effort IPv6 restore (issues #5 & #19)
    let mut script = format!(
        "Set-DnsClientServerAddress -InterfaceIndex {} -ResetServerAddresses;",
        if_index
    );
    if !backup.windows_was_dhcp && !validated_v4.is_empty() {
        script.push_str(&format!(
            " Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @({});",
            if_index,
            validated_v4.join(",")
        ));
    }
    if !backup.windows_v6_was_dhcp && !validated_v6.is_empty() {
        script.push_str(&format!(
            " try {{ Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @({}) -ErrorAction SilentlyContinue }} catch {{}};",
            if_index,
            validated_v6.join(",")
        ));
    }
    script.push_str(" Clear-DnsClientCache");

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

/// Emergency OS DNS reset for Windows: resets EVERY adapter pointing to 127.0.0.1/::1 (plus active default-route NIC)
/// back to clean automatic DHCP DNS and flushes Windows DNS cache. Works even with zero saved backup!
#[cfg(target_os = "windows")]
fn emergency_reset_os_dns_blocking() -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    const RESET_SCRIPT: &str = r#"[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$indices = New-Object System.Collections.Generic.HashSet[int]
$route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
if ($route) { [void]$indices.Add([int]$route.InterfaceIndex) }
Get-DnsClientServerAddress -ErrorAction SilentlyContinue | ForEach-Object {
  if ($_.ServerAddresses -and (($_.ServerAddresses -contains '127.0.0.1') -or ($_.ServerAddresses -contains '::1'))) {
    [void]$indices.Add([int]$_.InterfaceIndex)
  }
}
$count = 0
foreach ($idx in $indices) {
  try {
    Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction Stop
    $count++
  } catch {}
}
Clear-DnsClientCache -ErrorAction SilentlyContinue
Write-Output "$count adaptador(es) restablecido(s) a DHCP""#;

    let ps = trusted_powershell_path()?;
    let output = Command::new(ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            RESET_SCRIPT,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;

    if output.status.success() {
        let msg = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(if msg.is_empty() {
            "DHCP restablecido".to_string()
        } else {
            msg
        })
    } else {
        Err("Set-DnsClientServerAddress -ResetServerAddresses falló (requiere Administrador).".to_string())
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

    if original.contains(NETPULSE_RESOLV_MARKER) {
        return Err(
            "/etc/resolv.conf ya tiene el marcador de LumenVein/NetPulse Shield (posible cierre inesperado previo). Restaura /etc/resolv.conf antes de activar."
                .to_string(),
        );
    }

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
fn set_os_dns_to_loopback(backup: &DnsBackup) -> Result<bool, String> {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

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
            return Ok(backup.windows_v6_switched);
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
    Ok(backup.windows_v6_switched)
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

/// Emergency OS DNS reset for Linux: reverts systemd-resolved active link or cleans loopback resolv.conf.
#[cfg(target_os = "linux")]
fn emergency_reset_os_dns_blocking() -> Result<String, String> {
    use std::process::Command;

    if let Some(bin) = resolve_linux_binary("resolvectl") {
        if let Some(link) = detect_resolvectl_active_link() {
            let ok = Command::new(&bin)
                .args(["revert", &link])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let _ = Command::new(&bin).arg("flush-caches").status();
            if ok {
                storage::sync_root_recovery_marker(false);
                return Ok(format!("resolvectl revert {}", link));
            }
        }
    }

    let current = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    if current.contains(NETPULSE_RESOLV_MARKER) || current.contains("127.0.0.1") {
        // Restore systemd-resolved stub symlink if available, else strip loopback nameserver lines
        if std::path::Path::new("/run/systemd/resolve/stub-resolv.conf").exists() {
            let _ = std::fs::remove_file("/etc/resolv.conf");
            let _ = std::os::unix::fs::symlink(
                "/run/systemd/resolve/stub-resolv.conf",
                "/etc/resolv.conf",
            );
        } else {
            let cleaned: Vec<&str> = current
                .lines()
                .filter(|l| {
                    !l.contains(NETPULSE_RESOLV_MARKER)
                        && !l.trim().starts_with("nameserver 127.0.0.1")
                        && !l.trim().starts_with("nameserver ::1")
                })
                .collect();
            let _ = std::fs::write("/etc/resolv.conf", format!("{}\n", cleaned.join("\n")));
        }
    }
    storage::sync_root_recovery_marker(false);
    Ok("DNS de Linux restablecido".to_string())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn emergency_reset_os_dns_blocking() -> Result<String, String> {
    Ok("OS no soportado".to_string())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn detect_os_dns_backup() -> Result<DnsBackup, String> {
    Err("Plataforma no soportada para DNS Shield.".to_string())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn set_os_dns_to_loopback(_backup: &DnsBackup) -> Result<bool, String> {
    Err("Plataforma no soportada para DNS Shield.".to_string())
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn restore_os_dns_blocking(_backup: &DnsBackup) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_domain_normalizes_and_rejects_public_suffixes() {
        assert_eq!(
            validate_domain("https://ACSCDN.COM./script/aclib.js").unwrap(),
            "acscdn.com"
        );
        assert!(validate_domain("co.uk").is_err());
        assert!(validate_domain("com.pr").is_err());
        assert!(validate_domain("localhost").is_err());
        assert!(validate_domain("1.2.3.4").is_err());
        assert!(validate_domain("-bad.com").is_err());
        assert_eq!(normalize_domain_input("Example.COM."), "example.com");
    }

    #[test]
    fn brand_token_heuristic_respects_label_boundaries() {
        let cats = ShieldCategories::default();
        let empty = HashSet::new();
        let empty_imp = CompactDomainSet::empty();
        // Issue #28: "multicloud.work" must NOT false-positive on "icloud"
        assert_eq!(
            match_domain_category("multicloud.work", &cats, &empty, &empty_imp),
            None
        );
        // Real phishing lookalike on high-abuse TLD SHOULD match
        assert_eq!(
            match_domain_category("icloud-verify.xyz", &cats, &empty, &empty_imp),
            Some("scams_suspicious")
        );
        // Real brand domain must NEVER match
        assert_eq!(
            match_domain_category("www.icloud.com", &cats, &empty, &empty_imp),
            None
        );
    }

    #[test]
    fn matches_parent_suffix_for_bundled_and_custom_lists() {
        let cats = ShieldCategories::default();
        let mut custom = HashSet::new();
        custom.insert("weird-site.xyz".to_string());
        let empty_imp = CompactDomainSet::empty();

        assert_eq!(
            match_domain_category("sub.acscdn.com", &cats, &custom, &empty_imp),
            Some("scams_suspicious")
        );
        assert_eq!(
            match_domain_category("s10.histats.com", &cats, &custom, &empty_imp),
            Some("trackers")
        );
        assert_eq!(
            match_domain_category("static.cloudflareinsights.com", &cats, &custom, &empty_imp),
            Some("trackers")
        );
        assert_eq!(
            match_domain_category("cdn.weird-site.xyz", &cats, &custom, &empty_imp),
            Some("custom")
        );
    }

    #[test]
    fn dns_parser_and_sinkhole_replies_follow_rfc() {
        let query_a = build_test_dns_query("acscdn.com");
        let parsed = parse_dns_question(&query_a).expect("valid query");
        assert_eq!(parsed.domain, "acscdn.com");
        assert_eq!(parsed.qtype, 1);

        // A query -> NOERROR (0x80) with 1 answer = 0.0.0.0
        let reply_a = build_sinkhole_reply(&query_a, parsed.question_end, 1);
        assert_eq!(reply_a[3] & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([reply_a[6], reply_a[7]]), 1);
        assert_eq!(&reply_a[reply_a.len() - 4..], &[0, 0, 0, 0]);

        // HTTPS (qtype=65) -> NOERROR (0x80) NODATA (ANCOUNT=0), NOT NXDOMAIN!
        let reply_https = build_sinkhole_reply(&query_a, parsed.question_end, 65);
        assert_eq!(reply_https[3] & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([reply_https[6], reply_https[7]]), 0);

        // Canary -> NXDOMAIN (RCODE=3)
        let reply_nx = build_nxdomain_reply(&query_a, parsed.question_end);
        assert_eq!(reply_nx[3] & 0x0F, 3);

        // Truncated/compressed query -> None -> FORMERR (RCODE=1)
        let bad_pkt = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C];
        assert!(parse_dns_question(&bad_pkt).is_none());
        let formerr = build_formerr_reply(&bad_pkt);
        assert_eq!(formerr[3] & 0x0F, 1);

        // Flood backpressure -> SERVFAIL (RCODE=2) & cache TXID patching
        let servfail = build_servfail_reply(&query_a);
        assert_eq!(servfail[3] & 0x0F, 2);
        let patched = rewrite_dns_txid(&reply_a, [0xAB, 0xCD]);
        assert_eq!(&patched[0..2], &[0xAB, 0xCD]);
    }

    #[test]
    fn stress_evaluates_1500_domains_burst_cleanly() {
        let cats = ShieldCategories {
            malware_phishing: true,
            scams_suspicious: true,
            trackers: true,
            adult: true,
        };
        let custom = HashSet::new();
        let imported = CompactDomainSet::from_vec(
            (0..500)
                .map(|i| format!("spam-domain-{}.example.test", i))
                .collect(),
        );

        let mut blocked = 0usize;
        for i in 0..1500 {
            let domain = if i % 3 == 0 {
                format!("sub.spam-domain-{}.example.test", i % 500)
            } else if i % 3 == 1 {
                "pornhub.com".to_string()
            } else {
                format!("legit-service-{}.github.com", i)
            };
            if match_domain_category(&domain, &cats, &custom, &imported).is_some() {
                blocked += 1;
            }
        }
        assert_eq!(blocked, 1000);
    }

    #[test]
    fn daily_blocked_counter_rolls_over_cleanly() {
        let mut st = PersistedShieldState::default();
        sync_daily_counter(&mut st, "2027-01-01");
        st.blocked_today = 1482;
        sync_daily_counter(&mut st, "2027-01-01");
        assert_eq!(st.blocked_today, 1482);

        // Next local day resets daily counter to 0 cleanly
        sync_daily_counter(&mut st, "2027-01-02");
        assert_eq!(st.blocked_today, 0);
        assert_eq!(st.daily_blocked_date, "2027-01-02");
    }
}
