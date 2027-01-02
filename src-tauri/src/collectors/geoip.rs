//! 100% Offline GeoIP + Local System Reverse DNS enrichment.
//!
//! PRIVACY GUARANTEE:
//! - NetPulse NEVER sends your connected IPs or local IP to any external GeoIP API.
//! - Zero outbound HTTP/HTTPS telemetry requests are made from this module.
//! - Resolution order:
//!   1. Local offline MaxMind / DB-IP `.mmdb` databases if placed in:
//!      - Windows: `%APPDATA%\LumenVein\geoip\` (`GeoLite2-City.mmdb`, `GeoLite2-ASN.mmdb`, or `dbip-city-lite.mmdb`)
//!      - Linux:   `~/.config/lumenvein/geoip/`
//!      - Or `./geoip/` next to the binary / `$LUMENVEIN_GEOIP_DIR` (legacy `NetPulse` paths also supported)
//!   2. Built-in offline IPv4 CIDR/prefix database (major cloud/CDN/ISP blocks + RIR regions)
//!   3. Non-blocking local OS reverse DNS (`dns_lookup::lookup_addr`) cached in memory.

use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};

const MAX_GEO_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone)]
pub struct GeoIpInfo {
    pub ip: String,
    pub hostname: Option<String>,
    pub country_code: String,
    pub country_name: String,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub org: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub reputation: String,
}

#[derive(Deserialize)]
struct MmdbNames {
    en: Option<String>,
}

#[derive(Deserialize)]
struct MmdbCountry {
    iso_code: Option<String>,
    names: Option<MmdbNames>,
}

#[derive(Deserialize)]
struct MmdbCityName {
    names: Option<MmdbNames>,
}

#[derive(Deserialize)]
struct MmdbLocation {
    latitude: Option<f64>,
    longitude: Option<f64>,
}

#[derive(Deserialize)]
struct MmdbCityRecord {
    country: Option<MmdbCountry>,
    city: Option<MmdbCityName>,
    location: Option<MmdbLocation>,
}

#[derive(Deserialize)]
struct MmdbAsnRecord {
    autonomous_system_number: Option<u32>,
    autonomous_system_organization: Option<String>,
}

struct MmdbReaders {
    city: Option<maxminddb::Reader<Vec<u8>>>,
    asn: Option<maxminddb::Reader<Vec<u8>>>,
}

struct GeoCacheState {
    entries: HashMap<String, GeoIpInfo>,
    rdns_in_flight: HashSet<String>,
}

static MMDB_READERS: OnceLock<MmdbReaders> = OnceLock::new();
static GEO_CACHE: OnceLock<Arc<Mutex<GeoCacheState>>> = OnceLock::new();
static RDNS_WORKER_TX: OnceLock<SyncSender<String>> = OnceLock::new();

fn candidate_geoip_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for env_key in ["LUMENVEIN_GEOIP_DIR", "NETPULSE_GEOIP_DIR"] {
        if let Ok(custom) = std::env::var(env_key) {
            if !custom.trim().is_empty() {
                dirs.push(PathBuf::from(custom));
            }
        }
    }
    #[cfg(target_os = "windows")]
    if let Ok(appdata) = std::env::var("APPDATA") {
        dirs.push(PathBuf::from(&appdata).join("LumenVein").join("geoip"));
        dirs.push(PathBuf::from(appdata).join("NetPulse").join("geoip"));
    }
    #[cfg(not(target_os = "windows"))]
    if let Ok(home) = std::env::var("HOME") {
        dirs.push(PathBuf::from(&home).join(".config").join("lumenvein").join("geoip"));
        dirs.push(PathBuf::from(home).join(".config").join("netpulse").join("geoip"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.join("geoip"));
        }
    }
    dirs
}

fn open_first_mmdb(dirs: &[PathBuf], filenames: &[&str]) -> Option<maxminddb::Reader<Vec<u8>>> {
    for dir in dirs {
        for name in filenames {
            let path = dir.join(name);
            if path.is_file() {
                match maxminddb::Reader::open_readfile(&path) {
                    Ok(reader) => return Some(reader),
                    Err(e) => {
                        crate::collectors::record_warning(format!(
                            "Error al abrir base GeoIP local {} ({}); usando Prefix DB integrada.",
                            path.display(),
                            e
                        ));
                    }
                }
            }
        }
    }
    None
}

fn readers() -> &'static MmdbReaders {
    MMDB_READERS.get_or_init(|| {
        let dirs = candidate_geoip_dirs();
        let city = open_first_mmdb(
            &dirs,
            &[
                "GeoLite2-City.mmdb",
                "dbip-city-lite.mmdb",
                "GeoLite2-Country.mmdb",
            ],
        );
        let asn = open_first_mmdb(&dirs, &["GeoLite2-ASN.mmdb", "dbip-asn-lite.mmdb"]);
        MmdbReaders { city, asn }
    })
}

fn cache() -> &'static Arc<Mutex<GeoCacheState>> {
    GEO_CACHE.get_or_init(|| {
        Arc::new(Mutex::new(GeoCacheState {
            entries: HashMap::new(),
            rdns_in_flight: HashSet::new(),
        }))
    })
}

pub fn has_mmdb_loaded() -> bool {
    readers().city.is_some()
}

fn rdns_sender() -> &'static SyncSender<String> {
    RDNS_WORKER_TX.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<String>(128);
        let c_clone = cache().clone();
        std::thread::spawn(move || {
            while let Ok(ip) = rx.recv() {
                if let Ok(parsed_ip) = ip.parse::<IpAddr>() {
                    if let Ok(host) = dns_lookup::lookup_addr(&parsed_ip) {
                        if host != ip && !host.is_empty() {
                            if let Ok(mut guard) = c_clone.lock() {
                                if let Some(entry) = guard.entries.get_mut(&ip) {
                                    entry.hostname = Some(host.clone());
                                    if entry.org.is_none() {
                                        if let Some(org) = infer_org_from_rdns(&host) {
                                            entry.org = Some(org.to_string());
                                            entry.reputation = infer_reputation(Some(org));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if let Ok(mut guard) = c_clone.lock() {
                    guard.rdns_in_flight.remove(&ip);
                }
            }
        });
        tx
    })
}

/// Immediately resolves every IP 100% offline (local MaxMind MMDB if present, otherwise
/// built-in offline IPv4/IPv6 prefix/RIR database) and schedules bounded non-blocking local rDNS.
pub fn lookup_ips_offline(ips: &[String]) -> HashMap<String, GeoIpInfo> {
    let c = cache();
    let mut result = HashMap::new();
    let mut rdns_queue = Vec::new();

    if let Ok(mut guard) = c.lock() {
        // Bound cache growth on long-running sessions
        if guard.entries.len() > MAX_GEO_CACHE_ENTRIES {
            guard.entries.clear();
        }
        for ip in ips {
            if let Some(existing) = guard.entries.get(ip) {
                result.insert(ip.clone(), existing.clone());
            } else {
                let resolved = resolve_offline_single(ip);
                guard.entries.insert(ip.clone(), resolved.clone());
                result.insert(ip.clone(), resolved);
                if !guard.rdns_in_flight.contains(ip) && rdns_queue.len() < 16 {
                    guard.rdns_in_flight.insert(ip.clone());
                    rdns_queue.push(ip.clone());
                }
            }
        }
    }

    if !rdns_queue.is_empty() {
        let tx = rdns_sender();
        for ip in rdns_queue {
            if tx.try_send(ip.clone()).is_err() {
                if let Ok(mut guard) = c.lock() {
                    guard.rdns_in_flight.remove(&ip);
                }
            }
        }
    }

    result
}

fn resolve_offline_single(ip: &str) -> GeoIpInfo {
    let mut info = offline_prefix_lookup(ip);

    if let Ok(parsed) = ip.parse::<IpAddr>() {
        let r = readers();
        if let Some(ref city_reader) = r.city {
            if let Ok(rec) = city_reader.lookup::<MmdbCityRecord>(parsed) {
                if let Some(country) = rec.country {
                    if let Some(cc) = country.iso_code {
                        info.country_code = cc;
                    }
                    if let Some(name) = country.names.and_then(|n| n.en) {
                        info.country_name = name;
                    }
                }
                if let Some(city_name) = rec.city.and_then(|c| c.names).and_then(|n| n.en) {
                    info.city = Some(city_name);
                }
                if let Some(loc) = rec.location {
                    if loc.latitude.is_some() && loc.longitude.is_some() {
                        info.lat = loc.latitude;
                        info.lon = loc.longitude;
                    }
                }
            }
        }
        if let Some(ref asn_reader) = r.asn {
            if let Ok(asn_rec) = asn_reader.lookup::<MmdbAsnRecord>(parsed) {
                if let Some(num) = asn_rec.autonomous_system_number {
                    info.asn = Some(format!("AS{}", num));
                }
                if let Some(org) = asn_rec.autonomous_system_organization {
                    info.reputation = infer_reputation(Some(&org));
                    info.org = Some(org);
                }
            }
        }
    }

    info
}

fn infer_org_from_rdns(host: &str) -> Option<&'static str> {
    let h = host.to_lowercase();
    if h.contains("1e100.net") || h.contains("google") {
        Some("Google LLC")
    } else if h.contains("cloudflare") {
        Some("Cloudflare, Inc.")
    } else if h.contains("amazonaws.com") || h.contains("cloudfront.net") {
        Some("Amazon AWS")
    } else if h.contains("github") {
        Some("GitHub, Inc.")
    } else if h.contains("microsoft") || h.contains("msn.com") || h.contains("azure") {
        Some("Microsoft Corp.")
    } else if h.contains("akamai") {
        Some("Akamai Technologies")
    } else if h.contains("fastly") {
        Some("Fastly, Inc.")
    } else if h.contains("fbcdn") || h.contains("facebook") || h.contains("meta") {
        Some("Meta Platforms")
    } else if h.contains("apple") || h.contains("icloud") {
        Some("Apple Inc.")
    } else if h.contains("steampowered") || h.contains("valve") {
        Some("Valve / Steam")
    } else if h.contains("discord") {
        Some("Discord")
    } else if h.contains("spotify") {
        Some("Spotify")
    } else if h.contains("nflx") || h.contains("netflix") {
        Some("Netflix")
    } else {
        None
    }
}

fn infer_reputation(org: Option<&str>) -> String {
    let o = org.unwrap_or("").to_lowercase();
    let trusted = [
        "google",
        "cloudflare",
        "microsoft",
        "amazon",
        "aws",
        "github",
        "apple",
        "fastly",
        "akamai",
        "valve",
        "discord",
        "spotify",
        "meta",
        "netflix",
        "twitch",
        "anthropic",
        "openai",
        "vercel",
        "digitalocean",
        "hetzner",
        "ovh",
    ];
    if trusted.iter().any(|k| o.contains(k)) {
        "trusted".to_string()
    } else {
        "neutral".to_string()
    }
}

struct PrefixEntry {
    org: &'static str,
    asn: &'static str,
    cc: &'static str,
    cn: &'static str,
    city: &'static str,
    lat: f64,
    lon: f64,
    rep: &'static str,
}

fn offline_prefix_lookup(ip: &str) -> GeoIpInfo {
    let Ok(parsed) = ip.parse::<IpAddr>() else {
        return GeoIpInfo {
            ip: ip.to_string(),
            hostname: None,
            country_code: "UN".to_string(),
            country_name: "Unknown".to_string(),
            city: None,
            asn: None,
            org: None,
            lat: None,
            lon: None,
            reputation: "neutral".to_string(),
        };
    };

    let addr = match parsed {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4
            } else {
                return offline_v6_prefix_lookup(ip, v6);
            }
        }
    };

    let [a, b, _c, _d] = addr.octets();

    let hit: Option<PrefixEntry> = match (a, b) {
        // Google
        (8, 8) | (142, 250..=251) | (172, 217) | (216, 58) | (74, 125) | (34, 64..=127)
        | (35, 184..=247) => Some(PrefixEntry {
            org: "Google LLC",
            asn: "AS15169",
            cc: "US",
            cn: "United States",
            city: "Mountain View",
            lat: 37.42,
            lon: -122.08,
            rep: "trusted",
        }),
        // Cloudflare / Discord edge
        (1, 1) | (1, 0) | (104, 16..=31) | (172, 64..=71) | (162, 158..=159) | (188, 114)
        | (198, 41) => Some(PrefixEntry {
            org: "Cloudflare, Inc.",
            asn: "AS13335",
            cc: "US",
            cn: "United States",
            city: "San Francisco",
            lat: 37.77,
            lon: -122.41,
            rep: "trusted",
        }),
        // GitHub
        (140, 82) | (185, 199) | (192, 30) => Some(PrefixEntry {
            org: "GitHub, Inc.",
            asn: "AS36459",
            cc: "US",
            cn: "United States",
            city: "Ashburn",
            lat: 39.04,
            lon: -77.49,
            rep: "trusted",
        }),
        // Microsoft / Azure
        (13, 64..=107) | (20, _) | (40, 64..=127) | (52, 96..=255) | (104, 40..=47)
        | (104, 208..=215) => Some(PrefixEntry {
            org: "Microsoft Corp.",
            asn: "AS8075",
            cc: "US",
            cn: "United States",
            city: "Redmond",
            lat: 47.67,
            lon: -122.12,
            rep: "trusted",
        }),
        // Amazon AWS (split rough regions by block)
        (3, 0..=119) | (18, 200..=239) | (52, 0..=95) | (54, 64..=245) | (44, 192..=255)
        | (99, 77..=86) => Some(PrefixEntry {
            org: "Amazon AWS",
            asn: "AS16509",
            cc: "US",
            cn: "United States",
            city: "Virginia",
            lat: 38.95,
            lon: -77.45,
            rep: "trusted",
        }),
        (3, 120..=127) | (18, 156..=199) | (35, 156..=158) => Some(PrefixEntry {
            org: "Amazon AWS EU",
            asn: "AS16509",
            cc: "DE",
            cn: "Germany",
            city: "Frankfurt",
            lat: 50.11,
            lon: 8.68,
            rep: "trusted",
        }),
        // Fastly CDN
        (151, 101) | (199, 232) => Some(PrefixEntry {
            org: "Fastly, Inc.",
            asn: "AS54113",
            cc: "US",
            cn: "United States",
            city: "New York",
            lat: 40.71,
            lon: -74.01,
            rep: "trusted",
        }),
        // Akamai CDN
        (23, 0..=79) | (23, 192..=223) | (104, 64..=127) => Some(PrefixEntry {
            org: "Akamai Technologies",
            asn: "AS20940",
            cc: "US",
            cn: "United States",
            city: "Cambridge",
            lat: 42.37,
            lon: -71.11,
            rep: "trusted",
        }),
        // Apple
        (17, _) => Some(PrefixEntry {
            org: "Apple Inc.",
            asn: "AS714",
            cc: "US",
            cn: "United States",
            city: "Cupertino",
            lat: 37.33,
            lon: -122.03,
            rep: "trusted",
        }),
        // Meta / Facebook / Instagram / WhatsApp
        (31, 13) | (157, 240) | (179, 60) | (69, 171) => Some(PrefixEntry {
            org: "Meta Platforms",
            asn: "AS32934",
            cc: "US",
            cn: "United States",
            city: "Menlo Park",
            lat: 37.45,
            lon: -122.18,
            rep: "trusted",
        }),
        // Valve / Steam
        (155, 133) | (162, 254) | (208, 78) => Some(PrefixEntry {
            org: "Valve / Steam",
            asn: "AS32590",
            cc: "US",
            cn: "United States",
            city: "Bellevue",
            lat: 47.61,
            lon: -122.20,
            rep: "trusted",
        }),
        // DigitalOcean
        (104, 131) | (134, 209) | (138, 197) | (143, 198) | (159, 65) | (164, 90..=92) => {
            Some(PrefixEntry {
                org: "DigitalOcean",
                asn: "AS14061",
                cc: "US",
                cn: "United States",
                city: "New York",
                lat: 40.71,
                lon: -74.01,
                rep: "trusted",
            })
        }
        // Hetzner / OVH Europe
        (5, 9) | (78, 46..=47) | (88, 99) | (95, 216..=217) | (116, 202..=203)
        | (138, 201) => Some(PrefixEntry {
            org: "Hetzner Online",
            asn: "AS24940",
            cc: "DE",
            cn: "Germany",
            city: "Falkenstein",
            lat: 50.48,
            lon: 12.37,
            rep: "trusted",
        }),
        (51, 38) | (51, 68) | (51, 75..=91) | (54, 36..=38) | (141, 94..=95) => Some(PrefixEntry {
            org: "OVHcloud",
            asn: "AS16276",
            cc: "FR",
            cn: "France",
            city: "Paris",
            lat: 48.86,
            lon: 2.35,
            rep: "trusted",
        }),
        // Regional IANA / RIR fallback (100% offline approximate region)
        _ => match a {
            // RIPE NCC (Europe)
            2 | 5 | 31 | 37 | 46 | 62 | 77..=95 | 109 | 145 | 151 | 176 | 178 | 185 | 188 | 193..=195
            | 212..=213 | 217 => Some(PrefixEntry {
                org: "RIPE Europe Network",
                asn: "RIPE",
                cc: "EU",
                cn: "Europe (RIPE)",
                city: "Frankfurt",
                lat: 50.11,
                lon: 8.68,
                rep: "neutral",
            }),
            // APNIC (Asia-Pacific)
            1 | 14 | 27 | 36 | 39 | 42..=43 | 49 | 58..=61 | 101 | 103 | 106 | 110..=126 | 133
            | 150 | 153 | 163 | 175 | 180 | 182..=183 | 202..=203 | 210..=211 | 218..=223 => {
                Some(PrefixEntry {
                    org: "APNIC Asia-Pacific",
                    asn: "APNIC",
                    cc: "JP",
                    cn: "Asia-Pacific (APNIC)",
                    city: "Tokyo",
                    lat: 35.68,
                    lon: 139.65,
                    rep: "neutral",
                })
            }
            // LACNIC (Latin America & Caribbean)
            177 | 179 | 181 | 186..=187 | 189..=191 | 200..=201 => Some(PrefixEntry {
                org: "LACNIC LatAm",
                asn: "LACNIC",
                cc: "BR",
                cn: "Latin America (LACNIC)",
                city: "São Paulo",
                lat: -23.55,
                lon: -46.63,
                rep: "neutral",
            }),
            // AFRINIC (Africa)
            41 | 102 | 105 | 154 | 196..=197 => Some(PrefixEntry {
                org: "AFRINIC Africa",
                asn: "AFRINIC",
                cc: "ZA",
                cn: "Africa (AFRINIC)",
                city: "Johannesburg",
                lat: -26.20,
                lon: 28.05,
                rep: "neutral",
            }),
            // ARIN (North America)
            _ => Some(PrefixEntry {
                org: "ARIN North America",
                asn: "ARIN",
                cc: "US",
                cn: "North America (ARIN)",
                city: "Ashburn",
                lat: 39.04,
                lon: -77.49,
                rep: "neutral",
            }),
        },
    };

    match hit {
        Some(h) => GeoIpInfo {
            ip: ip.to_string(),
            hostname: None,
            country_code: h.cc.to_string(),
            country_name: h.cn.to_string(),
            city: Some(h.city.to_string()),
            asn: Some(h.asn.to_string()),
            org: Some(h.org.to_string()),
            lat: Some(h.lat),
            lon: Some(h.lon),
            reputation: h.rep.to_string(),
        },
        None => GeoIpInfo {
            ip: ip.to_string(),
            hostname: None,
            country_code: "UN".to_string(),
            country_name: "Unknown".to_string(),
            city: None,
            asn: None,
            org: None,
            lat: None,
            lon: None,
            reputation: "neutral".to_string(),
        },
    }
}

fn offline_v6_prefix_lookup(ip: &str, v6: std::net::Ipv6Addr) -> GeoIpInfo {
    let seg = v6.segments();
    let (org, asn, cc, cn, city, lat, lon, rep) = match (seg[0], seg[1]) {
        (0x2607, 0xf8b0) | (0x2001, 0x4860) | (0x2a00, 0x1450) => (
            "Google LLC", "AS15169", "US", "United States", "Mountain View", 37.42, -122.08, "trusted",
        ),
        (0x2606, 0x4700) | (0x2400, 0xcb00) | (0x2803, 0xf800) => (
            "Cloudflare, Inc.", "AS13335", "US", "United States", "San Francisco", 37.77, -122.41, "trusted",
        ),
        (0x2606, 0x50c0) => (
            "GitHub, Inc.", "AS36459", "US", "United States", "Ashburn", 39.04, -77.49, "trusted",
        ),
        (0x2603, 0x1000..=0x10ff) | (0x2620, 0x01ec) => (
            "Microsoft Corp.", "AS8075", "US", "United States", "Redmond", 47.67, -122.12, "trusted",
        ),
        (0x2600, 0x1f00..=0x1fff) | (0x2406, 0xda00..=0xdaff) => (
            "Amazon AWS", "AS16509", "US", "United States", "Virginia", 38.95, -77.45, "trusted",
        ),
        (0x2a03, 0x2880) => (
            "Meta Platforms", "AS32934", "US", "United States", "Menlo Park", 37.45, -122.18, "trusted",
        ),
        (0x2a04, 0x4e42) => (
            "Fastly, Inc.", "AS54113", "US", "United States", "New York", 40.71, -74.01, "trusted",
        ),
        (0x2600, 0x1400..=0x14ff) => (
            "Akamai Technologies", "AS20940", "US", "United States", "Cambridge", 42.37, -71.11, "trusted",
        ),
        (0x2620, 0x0149) => (
            "Apple Inc.", "AS714", "US", "United States", "Cupertino", 37.33, -122.03, "trusted",
        ),
        // Regional IANA IPv6 RIR blocks
        (0x2a00..=0x2aff, _) => (
            "RIPE Europe IPv6", "RIPE", "EU", "Europe (RIPE)", "Frankfurt", 50.11, 8.68, "neutral",
        ),
        (0x2400..=0x24ff, _) => (
            "APNIC Asia-Pacific IPv6", "APNIC", "JP", "Asia-Pacific (APNIC)", "Tokyo", 35.68, 139.65, "neutral",
        ),
        (0x2800..=0x28ff, _) => (
            "LACNIC LatAm IPv6", "LACNIC", "BR", "Latin America (LACNIC)", "São Paulo", -23.55, -46.63, "neutral",
        ),
        (0x2c00..=0x2cff, _) => (
            "AFRINIC Africa IPv6", "AFRINIC", "ZA", "Africa (AFRINIC)", "Johannesburg", -26.20, 28.05, "neutral",
        ),
        _ => (
            "ARIN North America IPv6", "ARIN", "US", "North America (ARIN)", "Ashburn", 39.04, -77.49, "neutral",
        ),
    };

    GeoIpInfo {
        ip: ip.to_string(),
        hostname: None,
        country_code: cc.to_string(),
        country_name: cn.to_string(),
        city: Some(city.to_string()),
        asn: Some(asn.to_string()),
        org: Some(org.to_string()),
        lat: Some(lat),
        lon: Some(lon),
        reputation: rep.to_string(),
    }
}

pub fn is_private_or_local_ip(ip: &str) -> bool {
    let Ok(addr) = ip.parse::<IpAddr>() else {
        return true;
    };
    match addr {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_v4(v4);
            }
            let seg0 = v6.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local
                || is_link_local
        }
    }
}

fn is_private_v4(addr: Ipv4Addr) -> bool {
    addr.is_private()
        || addr.is_loopback()
        || addr.is_link_local()
        || addr.is_broadcast()
        || addr.is_unspecified()
        || addr.is_multicast()
        || (addr.octets()[0] == 100 && (addr.octets()[1] & 0b1100_0000) == 64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ipv4_and_ipv6_local_vs_public_accurately() {
        assert!(is_private_or_local_ip("192.168.1.10"));
        assert!(is_private_or_local_ip("10.0.0.1"));
        assert!(is_private_or_local_ip("100.64.0.1")); // CGNAT
        assert!(is_private_or_local_ip("127.0.0.1"));
        assert!(is_private_or_local_ip("::1"));
        assert!(is_private_or_local_ip("fe80::1"));
        assert!(is_private_or_local_ip("fd12:3456::1")); // ULA
        assert!(is_private_or_local_ip("::ffff:192.168.0.5"));

        assert!(!is_private_or_local_ip("1.1.1.1"));
        assert!(!is_private_or_local_ip("8.8.8.8"));
        assert!(!is_private_or_local_ip("2606:4700:4700::1111"));
        assert!(!is_private_or_local_ip("::ffff:8.8.8.8"));
    }

    #[test]
    fn offline_prefix_lookup_resolves_known_public_ips() {
        let map = lookup_ips_offline(&["1.1.1.1".to_string(), "8.8.8.8".to_string()]);
        let cf = map.get("1.1.1.1").expect("1.1.1.1 resolved");
        let gg = map.get("8.8.8.8").expect("8.8.8.8 resolved");
        assert_ne!(cf.country_code, "UN");
        assert_ne!(gg.country_code, "UN");
    }
}
