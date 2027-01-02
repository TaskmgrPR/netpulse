//! NetPulse Shield — 100% Offline Local DNS Sinkhole & Suspicious-Site Blocker with Exact Hit Counter.
//!
//! PRIVACY & SAFETY GUARANTEES (Hardened after v0.4.0 Audit):
//! - 100% offline curated blocklists + custom user domains (zero phone-home or unsolicited downloads).
//! - Explicitly OPT-IN (OFF by default). Requires Administrator/root to bind port 53 and set OS DNS.
//! - Dual-stack IPv4 (`127.0.0.1:53`) + IPv6 (`[::1]:53`) sinkhole so IPv6 ISPs cannot bypass Shield.
//! - Binds port 53 BEFORE modifying OS DNS, persists DNS backup to disk first, keeps an uncontended
//!   backup mutex for guaranteed exit restoration, restores DNS BEFORE stopping the listener,
//!   preserves Linux `/etc/resolv.conf` symlinks (`systemd-resolved`), and flags unrecovered backups.
//! - 4096-byte EDNS0 UDP buffers, connected upstream socket + TXID validation (anti-spoofing),
//!   bounded `domain_hits` (500 cap), and 5s debounced background disk flushes.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};

use tauri::{AppHandle, Emitter};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Mutex, RwLock, Semaphore};

use crate::collectors::storage::{self, DnsBackup, PersistedShieldState};
use crate::models::{
    PolicyResult, ShieldBlockEvent, ShieldCategories, ShieldCategoryCounts, ShieldDomainCount,
    ShieldStatus,
};

const SHIELD_LISTEN_V4: &str = "127.0.0.1:53";
const SHIELD_LISTEN_V6: &str = "[::1]:53";
const MAX_RECENT_EVENTS: usize = 200;
const MAX_DOMAIN_HITS_ENTRIES: usize = 500;
const MAX_CONCURRENT_UPSTREAM: usize = 64;
const DNS_BUF_SIZE: usize = 4096;

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

// Curated 100% offline blocklists
const MALWARE_PHISHING_DOMAINS: &[&str] = &[
    "malware-test.netpulse.local",
    "phishing-test.netpulse.local",
    "coinhive.com",
    "coin-hive.com",
    "authedmine.com",
    "cryptoloot.pro",
    "crypto-loot.com",
    "minero.cc",
    "webminepool.com",
    "jsecoin.com",
    "ppoi.org",
    "monerominer.rocks",
    "miner.pr0gramm.com",
    "deepminer.net",
    "coinerra.com",
    "kisshentai.net",
    "inwemo.com",
    "ad-miner.com",
    "webmine.cz",
    "browsermine.com",
    "cryptonoter.com",
    "lmodr.biz",
    "mataharirama.xyz",
    "listat.biz",
    "d3iz6lralvg77g.cloudfront.net",
    "installmac.com",
    "mackeeper.com",
    "zeobit.com",
    "mysearchdial.com",
    "conduit.com",
    "babylon.com",
    "asktoolbar.com",
    "delta-search.com",
    "sweet-page.com",
    "mystartsearch.com",
    "nationzoom.com",
    "istartsurf.com",
    "omiga-plus.com",
    "trovi.com",
    "searchult.com",
    "snap.do",
    "v9.com",
    "22find.com",
    "qvo6.com",
    "portaldosites.com",
];

const SCAMS_SUSPICIOUS_DOMAINS: &[&str] = &[
    "scam-test.netpulse.local",
    "grabify.link",
    "iplogger.org",
    "iplogger.com",
    "iplogger.ru",
    "2no.co",
    "yip.su",
    "blasze.tk",
    "ps3cfw.com",
    "lovebird.guru",
    "trulove.guru",
    "dateing.club",
    "otherhalf.life",
    "shrekis.life",
    "headshot.monster",
    "gaming-at-my.best",
    "progaming.monster",
    "yourmy.monster",
    "imageshare.best",
    "screenshot.best",
    "gamingfun.me",
    "catsnthing.com",
    "catsnthings.fun",
    "curiouscat.club",
    "joinmy.site",
    "fortnitechat.site",
    "fortnight.space",
    "freegiftcards.co",
    "stopify.co",
    "leancoding.co",
    "popads.net",
    "popcash.net",
    "propellerads.com",
    "adcash.com",
    "adsterra.com",
    "hilltopads.net",
    "clickadu.com",
    "exoclick.com",
    "juicyads.com",
    "trafficjunky.net",
    "trafficstars.com",
    "mgid.com",
    "revcontent.com",
    "zeroredirect1.com",
    "pushame.com",
    "notix.io",
    "adf.ly",
    "bc.vc",
    "ouo.io",
    "ouo.press",
    "shorte.st",
    "sh.st",
    "linkvertise.com",
    "work.ink",
    "loot-link.com",
    "lootdest.org",
    "direct-link.net",
    "file-link.net",
    "mboost.me",
    "sub2unlock.com",
    "rekonise.com",
    "boost.ink",
    "download-manager-free.xyz",
    "free-robux-generator.xyz",
    "steamcommunlty.com",
    "steamcommunnity.com",
    "steampowered-gift.xyz",
    "discord-nitro-free.xyz",
    "dlscord.gift",
    "discorcl.com",
    "paypa1-secure.com",
    "metamask-verify.xyz",
    "binance-airdrop.xyz",
];

const TRACKER_DOMAINS: &[&str] = &[
    "tracker-test.netpulse.local",
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "tpc.googlesyndication.com",
    "pixel.facebook.com",
    "an.facebook.com",
    "ads-api.twitter.com",
    "analytics.twitter.com",
    "analytics.tiktok.com",
    "ads.tiktok.com",
    "log-va.tiktokv.com",
    "bat.bing.com",
    "telemetry.microsoft.com",
    "vortex.data.microsoft.com",
    "settings-win.data.microsoft.com",
    "watson.telemetry.microsoft.com",
    "oca.telemetry.microsoft.com",
    "scorecardresearch.com",
    "quantserve.com",
    "outbrain.com",
    "taboola.com",
    "criteo.com",
    "criteo.net",
    "rubiconproject.com",
    "pubmatic.com",
    "openx.net",
    "adnxs.com",
    "hotjar.com",
    "fullstory.com",
    "mixpanel.com",
    "segment.io",
    "api.segment.io",
    "amplitude.com",
    "appsflyer.com",
    "adjust.com",
    "branch.io",
    "demdex.net",
    "krxd.net",
    "bluekai.com",
    "exelator.com",
    "adsrvr.org",
    "casalemedia.com",
    "smartadserver.com",
    "amazon-adsystem.com",
    "advertising.com",
    "adcolony.com",
    "unityads.unity3d.com",
    "flurry.com",
    "chartboost.com",
    "vungle.com",
    "applovin.com",
    "mopub.com",
    "inmobi.com",
    "tapjoy.com",
    "ironsrc.com",
    "bugsnag.com",
    "newrelic.com",
    "nr-data.net",
    "clarity.ms",
    "mouseflow.com",
    "crazyegg.com",
    "luckyorange.com",
];

const ADULT_DOMAINS: &[&str] = &[
    "adult-test.netpulse.local",
    "pornhub.com",
    "xvideos.com",
    "xnxx.com",
    "xhamster.com",
    "redtube.com",
    "youporn.com",
    "tube8.com",
    "spankbang.com",
    "eporner.com",
    "brazzers.com",
    "chaturbate.com",
    "stripchat.com",
    "bongacams.com",
    "livejasmin.com",
    "cam4.com",
    "onlyfans.com",
    "rule34.xxx",
    "nhentai.net",
    "hanime.tv",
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

/// Validates and normalizes a user-supplied domain (strict RFC 1123, rejects IPs, wildcards, localhost).
pub fn validate_domain(raw: &str) -> Result<String, String> {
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
    s = s.trim_end_matches('.').to_string();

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

/// Matches domain or any parent suffix against active categories + custom set + phishing lookalike heuristic.
pub fn match_domain_category(
    domain_lower: &str,
    categories: &ShieldCategories,
    custom_domains: &HashSet<String>,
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

    // Zero-allocation heuristic: check high-abuse TLD first, then phishing brand tokens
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

/// Passive helper used by TelemetryEngine to flag suspicious reverse-DNS hostnames even when DNS Shield is OFF.
pub fn is_hostname_suspicious_passive(hostname: &str) -> bool {
    static EMPTY: OnceLock<HashSet<String>> = OnceLock::new();
    let defaults = ShieldCategories {
        malware_phishing: true,
        scams_suspicious: true,
        trackers: false,
        adult: false,
    };
    match_domain_category(&hostname.to_lowercase(), &defaults, EMPTY.get_or_init(HashSet::new))
        .is_some()
}

/// Runtime manager for NetPulse Shield (persisted state + uncontended backup lock + live UDP DNS servers).
pub struct ShieldManager {
    pub state: RwLock<PersistedShieldState>,
    custom_set: RwLock<HashSet<String>>,
    runtime: Mutex<Option<ShieldRuntime>>,
    toggle_lock: Mutex<()>,
    /// Dedicated uncontended mutex ONLY for exit/crash DNS restoration (never touched by packet hot path!).
    exit_backup: StdMutex<Option<DnsBackup>>,
    dirty_stats: AtomicBool,
}

struct ShieldRuntime {
    shutdown_tx: watch::Sender<bool>,
    upstream_dns: String,
    ipv6_protected: bool,
    active_backup: DnsBackup,
}

impl ShieldManager {
    pub fn new_with_crash_recovery() -> Self {
        let mut persisted = storage::load_shield_state();

        // CRASH RECOVERY: if a previous session exited abruptly while DNS was pointed to loopback,
        // attempt to restore the user's original OS DNS immediately. If unprivileged, keep saved_dns_backup
        // so `recoveryPending` alerts the user in the UI!
        if let Some(backup) = persisted.saved_dns_backup.clone() {
            if restore_os_dns_blocking(&backup).is_ok() {
                persisted.saved_dns_backup = None;
                let _ = storage::save_shield_state(&persisted);
            }
        }

        let custom_set: HashSet<String> = persisted.custom_domains.iter().cloned().collect();
        let initial_exit_backup = persisted.saved_dns_backup.clone();

        Self {
            state: RwLock::new(persisted),
            custom_set: RwLock::new(custom_set),
            runtime: Mutex::new(None),
            toggle_lock: Mutex::new(()),
            exit_backup: StdMutex::new(initial_exit_backup),
            dirty_stats: AtomicBool::new(false),
        }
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
                "Se detectó un respaldo DNS pendiente de una sesión anterior. Ejecuta NetPulse como Administrador/sudo y pulsa Desactivar para restaurar tu DNS original."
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
            total_blocked: st.total_blocked,
            category_counts: st.category_counts.clone(),
            top_blocked_domains: top_domains,
            recent_events: st.recent_events.clone(),
            message: effective_msg,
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

        // Step 1: Detect original OS DNS (IPv4 + IPv6) & real upstream BEFORE changing anything
        let mut backup = match tokio::task::spawn_blocking(detect_os_dns_backup).await {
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
        };

        // Step 2: Bind UDP 127.0.0.1:53 FIRST (if port 53 is busy, OS DNS is NEVER modified!)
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

        // Best-effort IPv6 loopback bind ([::1]:53) to prevent dual-stack IPv6 DNS bypass!
        let socket_v6 = UdpSocket::bind(SHIELD_LISTEN_V6).await.ok().map(Arc::new);
        let ipv6_bound = socket_v6.is_some();
        backup.windows_v6_switched = ipv6_bound;

        // Step 3: Save DNS backup to disk AND uncontended exit mutex BEFORE modifying OS DNS!
        {
            let mut st = self.state.write().await;
            st.saved_dns_backup = Some(backup.clone());
            if let Err(e) = storage::save_shield_state(&st) {
                st.saved_dns_backup = None;
                return PolicyResult {
                    success: false,
                    message: format!("No se pudo guardar respaldo de DNS antes de activar: {}", e),
                };
            }
        }
        if let Ok(mut eb) = self.exit_backup.lock() {
            *eb = Some(backup.clone());
        }

        // Step 4: Switch OS DNS to 127.0.0.1 (+ ::1 if bound on Windows)
        let backup_clone = backup.clone();
        let switch_res = tokio::task::spawn_blocking(move || set_os_dns_to_loopback(&backup_clone))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);

        if let Err(e) = switch_res {
            let mut st = self.state.write().await;
            st.saved_dns_backup = None;
            let _ = storage::save_shield_state(&st);
            if let Ok(mut eb) = self.exit_backup.lock() {
                *eb = None;
            }
            return PolicyResult {
                success: false,
                message: format!("No se pudo redirigir el DNS del sistema a NetPulse: {}", e),
            };
        }

        // Step 5: Launch async DNS Sinkhole UDP loop(s) + 5s debounced persistence flusher
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let upstream_dns = backup.upstream_dns.clone();
        let upstream_ip: Ipv4Addr = match upstream_dns.parse::<Ipv4Addr>() {
            Ok(ip) if !ip.is_loopback() && !ip.is_unspecified() => ip,
            _ => {
                // Should never happen because detect_os_dns_backup validates upstream
                let _ = restore_os_dns_blocking(&backup);
                return PolicyResult {
                    success: false,
                    message: "Servidor DNS upstream inválido; se revirtió la configuración."
                        .to_string(),
                };
            }
        };
        let upstream_addr = SocketAddr::from((upstream_ip, 53));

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

    async fn disable_inner(&self) -> PolicyResult {
        // Restore OS DNS FIRST while the local sinkhole is still answering queries (zero DNS blackout!)
        let rt_opt = self.runtime.lock().await.take();
        let (shutdown_tx_opt, backup_opt) = if let Some(rt) = rt_opt {
            (Some(rt.shutdown_tx), Some(rt.active_backup))
        } else {
            (None, self.state.read().await.saved_dns_backup.clone())
        };

        if let Some(backup) = backup_opt {
            let restore_res =
                tokio::task::spawn_blocking(move || restore_os_dns_blocking(&backup))
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r);

            if let Some(tx) = shutdown_tx_opt {
                let _ = tx.send(true);
            }

            if let Err(e) = restore_res {
                return PolicyResult {
                    success: false,
                    message: format!(
                        "Escudo detenido, pero falló la restauración automática de DNS ({}). Revisa tus ajustes de red o ejecuta como Administrador.",
                        e
                    ),
                };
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
            let _ = tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot_to_save))
                .await;
        } else if let Some(tx) = shutdown_tx_opt {
            let _ = tx.send(true);
        }

        PolicyResult {
            success: true,
            message: "NetPulse Shield desactivado y DNS original restaurado.".to_string(),
        }
    }

    /// Synchronous, uncontended cleanup invoked on exit / tray Quit / Ctrl+C so OS DNS is ALWAYS restored!
    pub fn restore_dns_on_exit_sync(&self) {
        let backup = self
            .exit_backup
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
            .or_else(|| storage::load_shield_state().saved_dns_backup);

        // Restore OS DNS BEFORE stopping the UDP socket so in-flight lookups succeed smoothly
        if let Some(ref b) = backup {
            if restore_os_dns_blocking(b).is_ok() {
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
            .map_err(|e| e.to_string())?
    }

    pub async fn add_custom_domain(&self, raw: &str) -> Result<String, String> {
        let domain = validate_domain(raw)?;
        let snapshot = {
            let mut st = self.state.write().await;
            if !st.custom_domains.contains(&domain) {
                if st.custom_domains.len() >= 1000 {
                    return Err("Límite máximo de 1000 dominios personalizados alcanzado.".to_string());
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
        Ok(domain)
    }

    pub async fn remove_custom_domain(&self, raw: &str) -> Result<(), String> {
        let target = raw.trim().to_lowercase();
        let snapshot = {
            let mut st = self.state.write().await;
            st.custom_domains.retain(|d| d != &target);
            st.clone()
        };
        self.custom_set.write().await.remove(&target);
        tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot))
            .await
            .map_err(|e| e.to_string())?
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
        self.dirty_stats.store(false, Ordering::Relaxed);
        tokio::task::spawn_blocking(move || storage::save_shield_state(&snapshot))
            .await
            .map_err(|e| e.to_string())?
    }

    /// Sends a real test DNS query matching an active category (or custom domain) to `127.0.0.1:53`!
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
            _ => st.category_counts.custom = st.category_counts.custom.saturating_add(1),
        }

        // Bound `domain_hits` map to MAX_DOMAIN_HITS_ENTRIES to prevent unbounded memory growth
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

        // Mark dirty for 5s debounced background persistence (zero sync disk I/O in hot packet loop!)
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
                if len < 12 {
                    continue;
                }
                // Drop incoming DNS responses (QR=1) so we never reflect/forward spoofed replies
                if (buf[2] & 0x80) != 0 {
                    continue;
                }
                let packet = buf[..len].to_vec();

                if let Some(q) = parse_dns_question(&packet) {
                    let matched_cat = {
                        let st = manager.state.read().await;
                        let custom = manager.custom_set.read().await;
                        match_domain_category(&q.domain, &st.categories, &custom)
                    };

                    if let Some(cat) = matched_cat {
                        let reply = build_sinkhole_reply(&packet, q.question_end, q.qtype);
                        let _ = socket.send_to(&reply, peer).await;

                        manager
                            .record_blocked_hit(&q.domain, cat, qtype_label(q.qtype))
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
                }

                // Forward allowed query asynchronously to original upstream DNS (connected socket + TXID check)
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
                                // Validate DNS response header & matching Transaction ID (anti-spoofing)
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
    // Must be a standard query (QR == 0, OPCODE == 0) with at least 1 question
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
        0x4E, 0x50, // TXID "NP"
        0x01, 0x00, // Standard recursive query
        0x00, 0x01, // QDCOUNT = 1
        0x00, 0x00, // ANCOUNT = 0
        0x00, 0x00, // NSCOUNT = 0
        0x00, 0x00, // ARCOUNT = 0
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
// Platform OS DNS Detection, Switching & Restoration
// ============================================================================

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
    const DETECT_SCRIPT: &str = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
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

    let info: WinDnsInfo =
        serde_json::from_slice(&output.stdout).map_err(|e| format!("JSON DNS inválido: {}", e))?;

    let valid_v4: Vec<String> = info
        .servers4_csv
        .split(',')
        .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok())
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

    // Never silently leak to a hardcoded third-party DNS! Use existing adapter DNS or local router gateway.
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

    // Strictly integer InterfaceIndex -> zero injection surface!
    // Also redirect IPv6 DNS to ::1 when [::1]:53 is bound so dual-stack networks cannot bypass Shield!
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

    // First reset all server addresses cleanly, then re-apply any original static IPv4/IPv6 servers
    let mut combined_static: Vec<String> = Vec::new();
    if !backup.windows_was_dhcp {
        combined_static.extend(validated_v4);
    }
    if backup.windows_v6_switched && !backup.windows_v6_was_dhcp {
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

    // Check /etc/resolv.conf first, then systemd-resolved upstream file, then local gateway (no hardcoded 1.1.1.1!)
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
        linux_resolv_conf: if symlink_target.is_none() {
            Some(original)
        } else {
            None
        },
        linux_resolv_symlink_target: symlink_target,
        upstream_dns,
    })
}

#[cfg(target_os = "linux")]
fn set_os_dns_to_loopback(backup: &DnsBackup) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    // Preserve symlink target (e.g. /run/systemd/resolve/stub-resolv.conf) by unlinking /etc/resolv.conf first!
    if backup.linux_resolv_symlink_target.is_some() {
        let _ = std::fs::remove_file("/etc/resolv.conf");
    }
    let content = "# Managed by NetPulse Shield (auto-restored on exit)\nnameserver 127.0.0.1\n";
    std::fs::write("/etc/resolv.conf", content)
        .map_err(|e| format!("No se pudo escribir /etc/resolv.conf (requiere sudo): {}", e))?;
    let _ = std::fs::set_permissions("/etc/resolv.conf", std::fs::Permissions::from_mode(0o644));
    Ok(())
}

#[cfg(target_os = "linux")]
fn restore_os_dns_blocking(backup: &DnsBackup) -> Result<(), String> {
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
