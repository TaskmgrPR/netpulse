//! Shared GeoIP + Reverse DNS enrichment with async background queue & in-memory cache.
//!
//! - Instant offline classification for major global cloud/CDN prefixes (0 ms latency).
//! - Non-blocking background enrichment via `dns-lookup` (reverse DNS) and cached
//!   batch GeoIP lookup (`ip-api.com/batch`, 1 request per batch of new IPs) so every
//!   real remote connection gets accurate Country, City, Lat/Lon, ASN, and Org on the World Map.

use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};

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
    pub enriched: bool,
}

#[derive(Debug, Clone)]
pub struct LocalGeoInfo {
    pub lat: f64,
    pub lon: f64,
    pub country_code: String,
}

struct GeoCacheState {
    entries: HashMap<String, GeoIpInfo>,
    in_flight: HashSet<String>,
    local_geo: Option<LocalGeoInfo>,
    local_geo_requested: bool,
}

static GEO_CACHE: OnceLock<Arc<Mutex<GeoCacheState>>> = OnceLock::new();

fn cache() -> &'static Arc<Mutex<GeoCacheState>> {
    GEO_CACHE.get_or_init(|| {
        Arc::new(Mutex::new(GeoCacheState {
            entries: HashMap::new(),
            in_flight: HashSet::new(),
            local_geo: None,
            local_geo_requested: false,
        }))
    })
}

pub fn is_geoip_ready() -> bool {
    true
}

pub fn get_local_geo() -> Option<LocalGeoInfo> {
    let c = cache();
    let mut guard = c.lock().ok()?;
    if let Some(ref geo) = guard.local_geo {
        return Some(geo.clone());
    }
    if !guard.local_geo_requested {
        guard.local_geo_requested = true;
        let c_clone = c.clone();
        std::thread::spawn(move || {
            if let Ok(resp) = ureq::get("http://ip-api.com/json/?fields=status,countryCode,lat,lon")
                .timeout(std::time::Duration::from_secs(4))
                .call()
            {
                #[derive(Deserialize)]
                struct SelfGeo {
                    status: Option<String>,
                    #[serde(rename = "countryCode")]
                    country_code: Option<String>,
                    lat: Option<f64>,
                    lon: Option<f64>,
                }
                if let Ok(parsed) = resp.into_json::<SelfGeo>() {
                    if parsed.status.as_deref() == Some("success") {
                        if let (Some(lat), Some(lon), Some(cc)) =
                            (parsed.lat, parsed.lon, parsed.country_code)
                        {
                            if let Ok(mut g) = c_clone.lock() {
                                g.local_geo = Some(LocalGeoInfo {
                                    lat,
                                    lon,
                                    country_code: cc,
                                });
                            }
                        }
                    }
                }
            }
        });
    }
    None
}

/// Immediately returns cached or offline-heuristic GeoIP info and queues async enrichment
/// for any never-before-seen public IPs so the 1 Hz telemetry loop never blocks.
pub fn lookup_ips_and_schedule(ips: &[String]) -> HashMap<String, GeoIpInfo> {
    let c = cache();
    let mut result = HashMap::new();
    let mut to_fetch = Vec::new();

    if let Ok(mut guard) = c.lock() {
        for ip in ips {
            if let Some(existing) = guard.entries.get(ip) {
                result.insert(ip.clone(), existing.clone());
            } else {
                let seed = offline_heuristic(ip);
                guard.entries.insert(ip.clone(), seed.clone());
                result.insert(ip.clone(), seed);
                if !guard.in_flight.contains(ip) && to_fetch.len() < 40 {
                    guard.in_flight.insert(ip.clone());
                    to_fetch.push(ip.clone());
                }
            }
        }
    }

    if !to_fetch.is_empty() {
        let c_clone = c.clone();
        std::thread::spawn(move || {
            enrich_batch(&c_clone, to_fetch);
        });
    }

    result
}

#[derive(Deserialize)]
struct IpApiItem {
    query: Option<String>,
    status: Option<String>,
    #[serde(rename = "countryCode")]
    country_code: Option<String>,
    country: Option<String>,
    city: Option<String>,
    lat: Option<f64>,
    lon: Option<f64>,
    isp: Option<String>,
    org: Option<String>,
    #[serde(rename = "as")]
    asn: Option<String>,
}

fn enrich_batch(cache_arc: &Arc<Mutex<GeoCacheState>>, ips: Vec<String>) {
    // 1. Batch GeoIP call (1 HTTP request for up to 40 IPs)
    let body = serde_json::json!(ips);
    if let Ok(resp) = ureq::post(
        "http://ip-api.com/batch?fields=query,status,countryCode,country,city,lat,lon,isp,org,as",
    )
    .timeout(std::time::Duration::from_secs(5))
    .send_json(body)
    {
        if let Ok(items) = resp.into_json::<Vec<IpApiItem>>() {
            if let Ok(mut guard) = cache_arc.lock() {
                for item in items {
                    if item.status.as_deref() != Some("success") {
                        continue;
                    }
                    let Some(ip) = item.query else { continue };
                    let org = item
                        .org
                        .filter(|s| !s.is_empty())
                        .or(item.isp.filter(|s| !s.is_empty()));
                    let asn_short = item
                        .asn
                        .as_deref()
                        .and_then(|s| s.split_whitespace().next())
                        .map(|s| s.to_string());
                    let reputation = infer_reputation(org.as_deref());

                    if let Some(entry) = guard.entries.get_mut(&ip) {
                        if let Some(cc) = item.country_code {
                            entry.country_code = cc;
                        }
                        if let Some(cn) = item.country {
                            entry.country_name = cn;
                        }
                        entry.city = item.city.filter(|s| !s.is_empty());
                        entry.lat = item.lat;
                        entry.lon = item.lon;
                        entry.org = org;
                        entry.asn = asn_short.or(item.asn);
                        entry.reputation = reputation;
                        entry.enriched = true;
                    }
                }
            }
        }
    }

    // 2. Reverse DNS lookup (bounded, non-blocking to main loop)
    for ip in &ips {
        if let Ok(parsed_ip) = ip.parse::<IpAddr>() {
            if let Ok(host) = dns_lookup::lookup_addr(&parsed_ip) {
                if host != *ip && !host.is_empty() {
                    if let Ok(mut guard) = cache_arc.lock() {
                        if let Some(entry) = guard.entries.get_mut(ip) {
                            entry.hostname = Some(host);
                        }
                    }
                }
            }
        }
    }

    if let Ok(mut guard) = cache_arc.lock() {
        for ip in ips {
            guard.in_flight.remove(&ip);
        }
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
        "facebook",
        "netflix",
        "twitch",
        "anthropic",
        "openai",
        "vercel",
    ];
    if trusted.iter().any(|k| o.contains(k)) {
        "trusted".to_string()
    } else {
        "neutral".to_string()
    }
}

fn offline_heuristic(ip: &str) -> GeoIpInfo {
    let (org, cc, cn, lat, lon, rep) = if ip.starts_with("142.250.")
        || ip.starts_with("172.217.")
        || ip.starts_with("8.8.")
        || ip.starts_with("216.58.")
    {
        (Some("Google LLC"), "US", "United States", Some(37.42), Some(-122.08), "trusted")
    } else if ip.starts_with("1.1.1.")
        || ip.starts_with("104.16.")
        || ip.starts_with("104.18.")
        || ip.starts_with("172.64.")
        || ip.starts_with("162.159.")
    {
        (Some("Cloudflare, Inc."), "US", "United States", Some(37.77), Some(-122.41), "trusted")
    } else if ip.starts_with("140.82.") || ip.starts_with("185.199.") {
        (Some("GitHub, Inc."), "US", "United States", Some(37.78), Some(-122.39), "trusted")
    } else if ip.starts_with("13.107.")
        || ip.starts_with("20.")
        || ip.starts_with("40.")
        || ip.starts_with("52.")
    {
        (Some("Microsoft Corp."), "US", "United States", Some(47.67), Some(-122.12), "trusted")
    } else if ip.starts_with("155.133.") || ip.starts_with("162.254.") {
        (Some("Valve / Steam"), "US", "United States", Some(47.61), Some(-122.20), "trusted")
    } else {
        (None, "UN", "Resolving...", None, None, "neutral")
    };

    GeoIpInfo {
        ip: ip.to_string(),
        hostname: None,
        country_code: cc.to_string(),
        country_name: cn.to_string(),
        city: None,
        asn: None,
        org: org.map(|s| s.to_string()),
        lat,
        lon,
        reputation: rep.to_string(),
        enriched: false,
    }
}

pub fn is_private_or_local_ip(ip: &str) -> bool {
    let Ok(addr) = ip.parse::<std::net::Ipv4Addr>() else {
        return true;
    };
    addr.is_private()
        || addr.is_loopback()
        || addr.is_link_local()
        || addr.is_broadcast()
        || addr.is_unspecified()
        || addr.is_multicast()
        || (addr.octets()[0] == 100 && (addr.octets()[1] & 0b1100_0000) == 64) // CGNAT
}
