//! Offline MAC OUI vendor lookup & device-type inference for LAN Things.

pub fn lookup_vendor(mac: &str) -> Option<&'static str> {
    let clean: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(6)
        .collect::<String>()
        .to_uppercase();

    if clean.len() < 6 {
        return None;
    }

    match clean.as_str() {
        // Apple
        "F01898" | "3C0630" | "A483E7" | "DC2B2A" | "28CFDA" | "8C8590" | "ACBC32"
        | "B8E856" | "D0034B" | "F45C89" | "705681" | "147DDA" | "9801A7" | "001CB3" => {
            Some("Apple, Inc.")
        }
        // Ubiquiti / UniFi
        "74ACB9" | "F09FC2" | "24A43C" | "802AA8" | "788A20" | "B4FBE4" | "FC3497"
        | "E063DA" | "68D79A" | "D021F9" => Some("Ubiquiti Inc."),
        // TP-Link
        "50C7BF" | "C025E9" | "98DAC4" | "B0BE76" | "14CC20" | "30B5C2" | "54AF97"
        | "60E327" | "E848B8" | "F4F26D" => Some("TP-Link Technologies"),
        // ASUS
        "04D4C4" | "2CFDA1" | "38D547" | "50465D" | "6045CB" | "708BCD" | "B06EBF"
        | "D45D64" | "F02F74" => Some("ASUSTek Computer"),
        // Netgear
        "204E7F" | "28C68E" | "4494FC" | "6CB0CE" | "841B5E" | "A040A0" | "C40415"
        | "E0469A" => Some("Netgear"),
        // Cisco / Linksys
        "001A2B" | "001E13" | "0023AB" | "0026CB" | "3C08F6" | "58AC78" | "68BDAB" => {
            Some("Cisco Systems")
        }
        // MikroTik
        "4C5E0C" | "6C3B6B" | "B869F4" | "CC2DE0" | "D4CA6D" | "E48D8C" => {
            Some("MikroTik")
        }
        // Synology / QNAP
        "001132" | "9009D0" => Some("Synology Inc."),
        "00089B" | "245EBE" => Some("QNAP Systems"),
        // Raspberry Pi
        "B827EB" | "DCA632" | "E45F01" | "28CDC1" | "D83ADD" => {
            Some("Raspberry Pi Foundation")
        }
        // Espressif (ESP32 / ESP8266 IoT)
        "240AC4" | "30AEA4" | "3C71BF" | "5CCF7F" | "84CCA8" | "A4CF12" | "C82B96"
        | "ECFAB9" => Some("Espressif IoT"),
        // Intel
        "001B21" | "3C970E" | "4851B7" | "6805CA" | "8C8D28" | "A44CC8" | "B4B676"
        | "D8F2CA" | "F81654" => Some("Intel Corporate"),
        // Realtek
        "00E04C" | "525400" | "7085C2" | "B42E99" | "D8BBC1" => Some("Realtek Semiconductor"),
        // Samsung
        "001632" | "183A2D" | "3423BA" | "503275" | "78471D" | "94350A" | "BC72B1"
        | "CC07AB" | "E47CF9" => Some("Samsung Electronics"),
        // Google / Nest
        "3C5AB4" | "546009" | "641666" | "94EB2C" | "D86C63" | "F4F5D8" => {
            Some("Google LLC")
        }
        // Amazon / Echo / Ring
        "00FC8B" | "18742E" | "34D270" | "44650D" | "6837E9" | "74C246" | "A002DC"
        | "FC65DE" => Some("Amazon Technologies"),
        // Sony / PlayStation
        "00041F" | "0019C5" | "280DFC" | "709E29" | "A8E3EE" | "F8D0AC" => {
            Some("Sony Interactive")
        }
        // Microsoft / Xbox
        "0050F2" | "281878" | "6045BD" | "7C1E52" | "B4AE2B" => Some("Microsoft Corp."),
        // Dell / HP
        "001422" | "180373" | "3417EB" | "B083FE" | "F8BC12" => Some("Dell Inc."),
        "001CC4" | "3C5282" | "645106" | "A0D3C1" | "D4C9EF" => Some("HP Inc."),
        // VMware / VirtualBox / Hyper-V
        "000C29" | "005056" => Some("VMware Virtual"),
        "080027" => Some("VirtualBox"),
        "00155D" => Some("Microsoft Hyper-V"),
        _ => None,
    }
}

pub fn infer_device_type(is_gateway: bool, vendor: Option<&str>, hostname: Option<&str>) -> String {
    if is_gateway {
        return "router".to_string();
    }
    let v = vendor.unwrap_or("").to_lowercase();
    let h = hostname.unwrap_or("").to_lowercase();

    if h.contains("router") || h.contains("gateway") || h.contains("unifi") || v.contains("ubiquiti") || v.contains("mikrotik") || v.contains("netgear") {
        return "router".to_string();
    }
    if h.contains("nas") || h.contains("server") || h.contains("pve") || v.contains("synology") || v.contains("qnap") || v.contains("raspberry") {
        return "server".to_string();
    }
    if h.contains("iphone") || h.contains("ipad") || h.contains("pixel") || h.contains("galaxy") || h.contains("android") {
        return "phone".to_string();
    }
    if v.contains("espressif") || v.contains("amazon") || h.contains("esp") || h.contains("cam") || h.contains("tv") || h.contains("plug") || h.contains("hue") {
        return "iot".to_string();
    }
    if v.contains("intel") || v.contains("realtek") || v.contains("dell") || v.contains("hp") || v.contains("asus") || v.contains("apple") || v.contains("microsoft") {
        return "pc".to_string();
    }
    "unknown".to_string()
}
