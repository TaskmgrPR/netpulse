//! TODO(Claude): Local GeoIP (MaxMind GeoLite2 MMDB) + async Reverse DNS cache.
//!
//! - Cargar `GeoLite2-City.mmdb` y `GeoLite2-ASN.mmdb` si existen en `%APPDATA%/NetPulse/geoip/`.
//! - Mantener caché en memoria IP -> (country_code, country_name, city, lat, lon, asn, org, hostname).
//! - Resolver reverse DNS de forma asíncrona en background para nunca bloquear el tick de 1 Hz.

#[derive(Debug, Clone)]
pub struct GeoIpInfo {
    pub country_code: String,
    pub country_name: String,
    pub city: Option<String>,
    pub asn: Option<String>,
    pub org: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
}

pub fn lookup_ip(_ip: &str) -> GeoIpInfo {
    GeoIpInfo {
        country_code: "UN".to_string(),
        country_name: "Unknown".to_string(),
        city: None,
        asn: None,
        org: None,
        lat: None,
        lon: None,
    }
}
