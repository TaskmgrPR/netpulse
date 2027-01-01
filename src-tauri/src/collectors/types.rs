//! Platform-agnostic raw telemetry types returned by OS-specific collectors (windows.rs / linux.rs).

use crate::models::{ConnectionState, TransportProtocol};

#[derive(Debug, Clone)]
pub struct RawSocket {
    pub pid: u32,
    pub protocol: TransportProtocol,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub state: ConnectionState,
}

#[derive(Debug, Clone)]
pub struct RawProcessInfo {
    pub pid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct InterfaceCounters {
    pub interface_name: String,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct HostIdentity {
    pub hostname: String,
    pub local_ip: String,
    pub gateway_ip: String,
    pub interface_name: String,
}

pub fn infer_app_category(process_name: &str) -> String {
    let p = process_name.to_lowercase();
    if p.contains("chrome")
        || p.contains("firefox")
        || p.contains("msedge")
        || p.contains("brave")
        || p.contains("opera")
        || p.contains("vivaldi")
        || p.contains("arc")
        || p.contains("zen")
    {
        return "browser".to_string();
    }
    if p.contains("code")
        || p.contains("cursor")
        || p.contains("antigravity")
        || p.contains("node")
        || p.contains("python")
        || p.contains("cargo")
        || p.contains("rustc")
        || p.contains("git")
        || p.contains("docker")
        || p.contains("obsidian")
        || p.contains("claude")
        || p.contains("ssh")
        || p.contains("wt")
        || p.contains("powershell")
    {
        return "dev".to_string();
    }
    if p.contains("discord")
        || p.contains("slack")
        || p.contains("telegram")
        || p.contains("whatsapp")
        || p.contains("teams")
        || p.contains("signal")
        || p.contains("zoom")
    {
        return "messaging".to_string();
    }
    if p.contains("spotify")
        || p.contains("vlc")
        || p.contains("obs")
        || p.contains("music")
        || p.contains("mpv")
    {
        return "media".to_string();
    }
    if p.contains("steam")
        || p.contains("epic")
        || p.contains("riot")
        || p.contains("battle.net")
        || p.contains("xbox")
        || p.contains("lutris")
    {
        return "game".to_string();
    }
    if p.contains("svchost")
        || p.contains("system")
        || p.contains("systemd")
        || p.contains("lsass")
        || p.contains("services")
        || p.contains("networkmanager")
        || p.contains("avahi")
        || p.contains("dnsmasq")
    {
        return "system".to_string();
    }
    "other".to_string()
}

pub fn friendly_app_name(process_name: &str) -> String {
    let base = process_name
        .strip_suffix(".exe")
        .or_else(|| process_name.strip_suffix(".EXE"))
        .unwrap_or(process_name);

    match base.to_lowercase().as_str() {
        "chrome" => "Google Chrome".to_string(),
        "msedge" => "Microsoft Edge".to_string(),
        "firefox" => "Mozilla Firefox".to_string(),
        "brave" => "Brave Browser".to_string(),
        "code" => "VS Code".to_string(),
        "discord" => "Discord".to_string(),
        "spotify" => "Spotify".to_string(),
        "steam" | "steamwebhelper" => "Steam".to_string(),
        "obsidian" => "Obsidian".to_string(),
        "svchost" => "Windows Service Host".to_string(),
        "system" => "Windows Kernel".to_string(),
        "antigravity" => "Google Antigravity".to_string(),
        "claude" => "Claude Desktop".to_string(),
        "telegram" => "Telegram".to_string(),
        "whatsapp" => "WhatsApp".to_string(),
        "dockerd" | "com.docker.backend" => "Docker".to_string(),
        "node" => "Node.js".to_string(),
        "python" | "python3" => "Python".to_string(),
        "protected-process" => "Protected Process (sudo)".to_string(),
        "system-socket" => "System Socket".to_string(),
        _ => {
            let mut chars = base.chars();
            match chars.next() {
                None => "Unknown".to_string(),
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
            }
        }
    }
}

pub fn detect_local_ip_fallback() -> String {
    std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|sock| {
            sock.connect("8.8.8.8:80")?;
            sock.local_addr()
        })
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string())
}
