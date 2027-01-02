//! Native Linux telemetry & firewall implementation via /proc (IPv4 + IPv6), nftables (primary), and iptables/ip6tables (fallback).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

static LAN_SCAN_ACTIVE: AtomicBool = AtomicBool::new(false);

use crate::collectors::oui;
use crate::collectors::types::{
    detect_local_ip_fallback, HostIdentity, InterfaceCounters, RawProcessInfo, RawSocket,
};
use crate::models::{
    ConnectionState, FirewallPolicy, LanDeviceNode, LanScanResult, PolicyResult, TransportProtocol,
};

pub fn is_elevated() -> bool {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(effective) = parts.next() {
                    return effective == "0";
                }
            }
        }
    }
    false
}

pub fn get_host_identity() -> HostIdentity {
    let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "LINUX-HOST".to_string());

    let local_ip = detect_local_ip_fallback();
    let (iface, gateway_ip) =
        get_default_route().unwrap_or_else(|| ("eth0".to_string(), "192.168.1.1".to_string()));

    HostIdentity {
        hostname,
        local_ip,
        gateway_ip,
        interface_name: iface,
    }
}

fn get_default_route() -> Option<(String, String)> {
    let content = fs::read_to_string("/proc/net/route").ok()?;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[1] == "00000000" {
            if let Ok(gw_hex) = u32::from_str_radix(cols[2], 16) {
                let ip = Ipv4Addr::from(gw_hex.to_ne_bytes());
                return Some((cols[0].to_string(), ip.to_string()));
            }
        }
    }
    None
}

pub fn sample_interface_counters() -> InterfaceCounters {
    let default_iface = get_default_route().map(|(i, _)| i);
    let Ok(content) = fs::read_to_string("/proc/net/dev") else {
        return InterfaceCounters {
            interface_name: default_iface.unwrap_or_else(|| "net0".to_string()),
            total_rx_bytes: 0,
            total_tx_bytes: 0,
        };
    };

    let mut fallback_name = "net0".to_string();
    let mut fallback_rx = 0u64;
    let mut fallback_tx = 0u64;

    for line in content.lines().skip(2) {
        let Some((iface_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim();
        if iface == "lo" {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let rx = cols[0].parse::<u64>().unwrap_or(0);
        let tx = cols[8].parse::<u64>().unwrap_or(0);

        if default_iface.as_deref() == Some(iface) {
            return InterfaceCounters {
                interface_name: iface.to_string(),
                total_rx_bytes: rx,
                total_tx_bytes: tx,
            };
        }

        if rx + tx >= fallback_rx + fallback_tx {
            fallback_name = iface.to_string();
            fallback_rx = rx;
            fallback_tx = tx;
        }
    }

    InterfaceCounters {
        interface_name: fallback_name,
        total_rx_bytes: fallback_rx,
        total_tx_bytes: fallback_tx,
    }
}

pub fn sample_sockets() -> Vec<RawSocket> {
    let inode_to_pid = build_inode_pid_map();
    let mut out = Vec::new();
    // Read BOTH IPv4 and IPv6/dual-stack socket tables
    parse_proc_net("/proc/net/tcp", TransportProtocol::Tcp, false, &inode_to_pid, &mut out);
    parse_proc_net("/proc/net/tcp6", TransportProtocol::Tcp, true, &inode_to_pid, &mut out);
    parse_proc_net("/proc/net/udp", TransportProtocol::Udp, false, &inode_to_pid, &mut out);
    parse_proc_net("/proc/net/udp6", TransportProtocol::Udp, true, &inode_to_pid, &mut out);
    out
}

fn build_inode_pid_map() -> HashMap<u64, u32> {
    let mut map = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return map;
    };

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(pid_str) = file_name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };

        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(fd_dir) else {
            continue;
        };

        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                if let Some(s) = target.to_str() {
                    if let Some(inner) = s.strip_prefix("socket:[").and_then(|v| v.strip_suffix(']'))
                    {
                        if let Ok(inode) = inner.parse::<u64>() {
                            map.insert(inode, pid);
                        }
                    }
                }
            }
        }
    }
    map
}

fn parse_proc_net(
    path: &str,
    protocol: TransportProtocol,
    is_v6: bool,
    inode_to_pid: &HashMap<u64, u32>,
    out: &mut Vec<RawSocket>,
) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let Some((local_ip, local_port)) = parse_hex_endpoint(cols[1], is_v6) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_hex_endpoint(cols[2], is_v6) else {
            continue;
        };

        if remote_ip.is_unspecified() || remote_ip.is_loopback() || remote_port == 0 {
            continue;
        }

        let state = if protocol == TransportProtocol::Udp {
            ConnectionState::UdpActive
        } else {
            match cols[3] {
                "01" => ConnectionState::Established,
                "02" => ConnectionState::SynSent,
                "06" => ConnectionState::TimeWait,
                "08" => ConnectionState::CloseWait,
                _ => continue,
            }
        };

        let inode = cols[9].parse::<u64>().unwrap_or(0);
        // 0 means socket inode could not be mapped (typically unprivileged /proc/<pid>/fd)
        let pid = inode_to_pid.get(&inode).copied().unwrap_or(0);

        out.push(RawSocket {
            pid,
            protocol: protocol.clone(),
            local_ip: local_ip.to_string(),
            local_port,
            remote_ip: remote_ip.to_string(),
            remote_port,
            state,
        });
    }
}

fn parse_hex_endpoint(raw: &str, is_v6: bool) -> Option<(IpAddr, u16)> {
    let (ip_hex, port_hex) = raw.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    if !is_v6 {
        let ip_u32 = u32::from_str_radix(ip_hex, 16).ok()?;
        return Some((IpAddr::V4(Ipv4Addr::from(ip_u32.to_ne_bytes())), port));
    }

    // Linux /proc/net/{tcp6,udp6} encodes IPv6 as 4 host-endian 32-bit hex words (32 hex chars)
    if ip_hex.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
        let wb = word.to_ne_bytes();
        bytes[i * 4..i * 4 + 4].copy_from_slice(&wb);
    }
    let v6 = Ipv6Addr::from(bytes);
    // Unwrap dual-stack IPv4-mapped IPv6 addresses (::ffff:a.b.c.d) to canonical IPv4
    if let Some(v4) = v6.to_ipv4_mapped() {
        Some((IpAddr::V4(v4), port))
    } else {
        Some((IpAddr::V6(v6), port))
    }
}

pub fn sample_processes(pids: &HashSet<u32>) -> HashMap<u32, RawProcessInfo> {
    let elevated = is_elevated();
    let mut map = HashMap::new();
    for &pid in pids {
        if pid == 0 {
            let (name, path) = if elevated {
                ("system-socket".to_string(), "Kernel / Unowned Socket".to_string())
            } else {
                (
                    "protected-process".to_string(),
                    "Ejecuta con sudo para identificar procesos de otros usuarios/root".to_string(),
                )
            };
            map.insert(
                0,
                RawProcessInfo {
                    pid: 0,
                    process_name: name,
                    exe_path: path,
                    io_read_bytes: 0,
                    io_write_bytes: 0,
                },
            );
            continue;
        }

        let comm = fs::read_to_string(format!("/proc/{}/comm", pid))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("pid-{}", pid));

        let exe_path = fs::read_link(format!("/proc/{}/exe", pid))
            .ok()
            .and_then(|p| p.to_str().map(|s| s.to_string()))
            .unwrap_or_else(|| format!("/proc/{}", pid));

        let (io_read, io_write) = read_proc_io(pid);

        map.insert(
            pid,
            RawProcessInfo {
                pid,
                process_name: comm,
                exe_path,
                io_read_bytes: io_read,
                io_write_bytes: io_write,
            },
        );
    }
    map
}

fn read_proc_io(pid: u32) -> (u64, u64) {
    let Ok(content) = fs::read_to_string(format!("/proc/{}/io", pid)) else {
        return (0, 0);
    };
    let mut r = 0u64;
    let mut w = 0u64;
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("rchar:") {
            r = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("wchar:") {
            w = v.trim().parse().unwrap_or(0);
        }
    }
    (r, w)
}

pub fn list_lan_devices(gateway_ip: &str, now_ms: u64) -> Vec<LanDeviceNode> {
    let mut devices = Vec::new();
    let Ok(content) = fs::read_to_string("/proc/net/arp") else {
        return devices;
    };

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let ip = cols[0].to_string();
        let flags = cols[2];
        let mac = cols[3].to_uppercase();
        if flags == "0x0" || mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
            continue;
        }
        let is_gateway = ip == gateway_ip;
        let vendor = oui::lookup_vendor(&mac).map(|s| s.to_string());
        let device_type = oui::infer_device_type(is_gateway, vendor.as_deref(), None);

        devices.push(LanDeviceNode {
            id: format!("lan:{}", ip),
            ip,
            mac,
            hostname: if is_gateway {
                Some("Router / Gateway".to_string())
            } else {
                None
            },
            vendor,
            device_type,
            is_gateway,
            online: true,
            rx_bps: 0,
            tx_bps: 0,
            last_seen_ms: now_ms,
        });
    }

    devices.sort_by(|a, b| b.is_gateway.cmp(&a.is_gateway).then(a.ip.cmp(&b.ip)));
    devices
}

pub async fn scan_lan_now() -> Result<LanScanResult, String> {
    if LAN_SCAN_ACTIVE
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Ok(LanScanResult {
            discovered_count: 0,
            duration_ms: 0,
        });
    }

    let start = std::time::Instant::now();
    let gw = get_default_route()
        .map(|(_, g)| g)
        .unwrap_or_else(|| "192.168.1.1".to_string());
    let local_ip = detect_local_ip_fallback();

    if let Ok(gw_ip) = gw.parse::<Ipv4Addr>() {
        let [a, b, c, _] = gw_ip.octets();
        let sem = Arc::new(tokio::sync::Semaphore::new(32));
        let mut handles = Vec::new();
        for host in 1u8..=254u8 {
            let candidate = format!("{}.{}.{}.{}", a, b, c, host);
            if candidate == local_ip {
                continue;
            }
            let addr = format!("{}:80", candidate);
            let permit_sem = sem.clone();
            handles.push(tokio::spawn(async move {
                if let Ok(_permit) = permit_sem.acquire_owned().await {
                    let _ = tokio::time::timeout(
                        std::time::Duration::from_millis(100),
                        tokio::net::TcpStream::connect(addr),
                    )
                    .await;
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    }

    let now = crate::commands::now_ms();
    let devices = tokio::task::spawn_blocking(move || list_lan_devices(&gw, now))
        .await
        .unwrap_or_default();
    LAN_SCAN_ACTIVE.store(false, Ordering::SeqCst);

    Ok(LanScanResult {
        discovered_count: devices.len() as u32,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

/// Honest Linux per-app firewall handler:
/// Neither nftables nor iptables can safely filter by executable path (only UID/cgroup/eBPF).
/// Never return fake `success: true` when no real kernel rule was enforced.
pub async fn apply_app_policy(
    app_id: &str,
    _exe_path: &str,
    _policy: FirewallPolicy,
) -> Result<PolicyResult, String> {
    if !is_elevated() {
        return Ok(PolicyResult {
            success: false,
            message:
                "En Linux el firewall requiere root (sudo). Además, nftables/iptables solo soportan bloqueo por IP remota (bloqueo por app vía cgroup/eBPF en desarrollo)."
                    .to_string(),
        });
    }

    Ok(PolicyResult {
        success: false,
        message: format!(
            "Bloqueo por aplicación ({}) aún no disponible en Linux (evitamos bloquear tu usuario entero). Usa el bloqueo por IP remota desde el Inspector.",
            app_id
        ),
    })
}

pub async fn apply_host_block(ip: &str, blocked: bool) -> Result<PolicyResult, String> {
    if !is_elevated() {
        return Ok(PolicyResult {
            success: false,
            message: "Ejecuta NetPulse con sudo/root para bloquear IPs con nftables o iptables/ip6tables."
                .to_string(),
        });
    }

    let parsed: IpAddr = match ip.trim().parse() {
        Ok(addr) => addr,
        Err(_) => {
            return Ok(PolicyResult {
                success: false,
                message: format!("Dirección IP inválida: {}", ip),
            });
        }
    };
    if parsed.is_loopback() || parsed.is_unspecified() {
        return Ok(PolicyResult {
            success: false,
            message: "Por seguridad, no se permite bloquear direcciones loopback o 0.0.0.0/::."
                .to_string(),
        });
    }

    let ip_str = parsed.to_string();

    tokio::task::spawn_blocking(move || {
        // Primary backend: native Linux nftables (`table inet netpulse`, unified IPv4 + IPv6)
        if let Some(nft) = resolve_usable_nft_binary() {
            let result = apply_host_block_nft(&nft, parsed, blocked);
            if !blocked {
                // Also clean up any legacy v0.5.0 iptables/ip6tables rule for this IP if present
                let legacy_bin_name = if parsed.is_ipv6() { "ip6tables" } else { "iptables" };
                if let Some(legacy_bin) = resolve_sbin_binary(legacy_bin_name) {
                    let comment = format!("NetPulse_{}", ip_str);
                    let out_spec = [
                        "OUTPUT", "-d", &ip_str, "-m", "comment", "--comment", &comment, "-j", "DROP",
                    ];
                    let in_spec = [
                        "INPUT", "-s", &ip_str, "-m", "comment", "--comment", &comment, "-j", "DROP",
                    ];
                    let _ = remove_all_matching_rules(&legacy_bin, &out_spec);
                    let _ = remove_all_matching_rules(&legacy_bin, &in_spec);
                }
            }
            return result;
        }

        // Fallback backend: legacy iptables / ip6tables
        let bin_name = if parsed.is_ipv6() { "ip6tables" } else { "iptables" };
        let Some(bin) = resolve_sbin_binary(bin_name) else {
            return PolicyResult {
                success: false,
                message: format!(
                    "No se encontró nft ni {} en /usr/sbin o /sbin.",
                    bin_name
                ),
            };
        };

        let comment = format!("NetPulse_{}", ip_str);
        let out_spec = [
            "OUTPUT", "-d", &ip_str, "-m", "comment", "--comment", &comment, "-j", "DROP",
        ];
        let in_spec = [
            "INPUT", "-s", &ip_str, "-m", "comment", "--comment", &comment, "-j", "DROP",
        ];

        if blocked {
            let out_ok = ensure_rule_present(&bin, &out_spec);
            let in_ok = if out_ok {
                ensure_rule_present(&bin, &in_spec)
            } else {
                false
            };
            if out_ok && !in_ok {
                // Atomic rollback so outbound rule is never left half-applied
                let _ = remove_all_matching_rules(&bin, &out_spec);
            }
            PolicyResult {
                success: out_ok && in_ok,
                message: if out_ok && in_ok {
                    format!("{}: tráfico bloqueado hacia {}", bin_name, ip_str)
                } else {
                    format!("No se pudo aplicar la regla en {} para {}", bin_name, ip_str)
                },
            }
        } else {
            let out_removed = remove_all_matching_rules(&bin, &out_spec);
            let in_removed = remove_all_matching_rules(&bin, &in_spec);
            PolicyResult {
                success: out_removed && in_removed,
                message: if out_removed && in_removed {
                    format!("{}: tráfico restaurado para {}", bin_name, ip_str)
                } else {
                    format!("Error al eliminar regla de {} para {}", bin_name, ip_str)
                },
            }
        }
    })
    .await
    .map_err(|e| e.to_string())
}

fn resolve_usable_nft_binary() -> Option<String> {
    let nft = resolve_sbin_binary("nft")?;
    let ok = Command::new(&nft)
        .args(["list", "tables"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if ok {
        Some(nft)
    } else {
        None
    }
}

fn ensure_nft_table_and_chains(nft: &str) -> bool {
    let table_ok = Command::new(nft)
        .args(["add", "table", "inet", "netpulse"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !table_ok {
        return false;
    }

    let out_chain_ok = Command::new(nft)
        .args([
            "add",
            "chain",
            "inet",
            "netpulse",
            "output",
            "{ type filter hook output priority 0; policy accept; }",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let in_chain_ok = Command::new(nft)
        .args([
            "add",
            "chain",
            "inet",
            "netpulse",
            "input",
            "{ type filter hook input priority 0; policy accept; }",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    out_chain_ok && in_chain_ok
}

fn parse_nft_handles_from_table_output(text: &str, target_comment: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut current_chain: Option<String> = None;
    let needle = format!("comment \"{}\"", target_comment);

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("chain ") {
            if let Some(name) = rest.split_whitespace().next() {
                current_chain = Some(name.trim_end_matches('{').to_string());
            }
            continue;
        }
        if line == "}" {
            if current_chain.is_some() {
                current_chain = None;
            }
            continue;
        }
        if let Some(ref chain) = current_chain {
            if line.contains(&needle) {
                if let Some((_, handle_part)) = line.rsplit_once("# handle ") {
                    if let Ok(handle) = handle_part.trim().parse::<u64>() {
                        out.push((chain.clone(), handle));
                    }
                }
            }
        }
    }
    out
}

fn nft_remove_by_comment(nft: &str, comment: &str) -> bool {
    let Ok(output) = Command::new(nft)
        .args(["-a", "list", "table", "inet", "netpulse"])
        .output()
    else {
        return true;
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("No such file or directory") || stderr.contains("does not exist") {
            // Table does not exist yet -> nothing to remove
            return true;
        }
        return false;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let handles = parse_nft_handles_from_table_output(&text, comment);
    for (chain, handle) in handles {
        let handle_str = handle.to_string();
        let ok = Command::new(nft)
            .args([
                "delete",
                "rule",
                "inet",
                "netpulse",
                &chain,
                "handle",
                &handle_str,
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return false;
        }
    }
    true
}

fn apply_host_block_nft(nft: &str, parsed: IpAddr, blocked: bool) -> PolicyResult {
    let ip_str = parsed.to_string();
    let comment = format!("NetPulse_{}", ip_str);
    let comment_quoted = format!("\"{}\"", comment);
    let family_kw = if parsed.is_ipv6() { "ip6" } else { "ip" };

    if blocked {
        if !ensure_nft_table_and_chains(nft) {
            return PolicyResult {
                success: false,
                message: "No se pudo inicializar la tabla 'inet netpulse' en nftables.".to_string(),
            };
        }
        // Remove any existing rule for this IP to prevent duplicates
        let _ = nft_remove_by_comment(nft, &comment);

        let out_ok = Command::new(nft)
            .args([
                "insert",
                "rule",
                "inet",
                "netpulse",
                "output",
                family_kw,
                "daddr",
                &ip_str,
                "drop",
                "comment",
                &comment_quoted,
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !out_ok {
            return PolicyResult {
                success: false,
                message: format!("nftables: error al bloquear salida hacia {}", ip_str),
            };
        }

        let in_ok = Command::new(nft)
            .args([
                "insert",
                "rule",
                "inet",
                "netpulse",
                "input",
                family_kw,
                "saddr",
                &ip_str,
                "drop",
                "comment",
                &comment_quoted,
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !in_ok {
            let _ = nft_remove_by_comment(nft, &comment);
            return PolicyResult {
                success: false,
                message: format!(
                    "nftables: error al bloquear entrada desde {} (se revirtió la salida)",
                    ip_str
                ),
            };
        }

        PolicyResult {
            success: true,
            message: format!("nftables (inet netpulse): tráfico bloqueado hacia {}", ip_str),
        }
    } else {
        let removed = nft_remove_by_comment(nft, &comment);
        PolicyResult {
            success: removed,
            message: if removed {
                format!("nftables (inet netpulse): tráfico restaurado para {}", ip_str)
            } else {
                format!("nftables: error al eliminar regla para {}", ip_str)
            },
        }
    }
}

fn rule_exists(bin: &str, spec: &[&str]) -> bool {
    Command::new(bin)
        .arg("-C")
        .args(spec)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn ensure_rule_present(bin: &str, spec: &[&str]) -> bool {
    if rule_exists(bin, spec) {
        return true;
    }
    Command::new(bin)
        .arg("-I")
        .args(spec)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn remove_all_matching_rules(bin: &str, spec: &[&str]) -> bool {
    for _ in 0..8 {
        if !rule_exists(bin, spec) {
            return true;
        }
        let ok = Command::new(bin)
            .arg("-D")
            .args(spec)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return false;
        }
    }
    !rule_exists(bin, spec)
}

fn resolve_sbin_binary(name: &str) -> Option<String> {
    for prefix in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let p = format!("{}/{}", prefix, name);
        if std::path::Path::new(&p).is_file() {
            return Some(p);
        }
    }
    None
}

/// Reads active DROP/REJECT rules from Linux `nft list ruleset` (primary) and `iptables-save`/`ip6tables-save` (deduplicated).
pub async fn list_os_blocked_rules() -> Result<crate::models::OsFirewallRulesResponse, String> {
    let elevated = is_elevated();

    tokio::task::spawn_blocking(move || {
        use crate::models::{OsBlockedRule, OsFirewallRulesResponse};

        if !elevated {
            return OsFirewallRulesResponse {
                supported: true,
                platform: "linux".to_string(),
                rules: vec![],
                message: Some(
                    "En Linux se requiere root (sudo) para leer las tablas activas de nftables / iptables."
                        .to_string(),
                ),
            };
        }

        let mut rules: Vec<OsBlockedRule> = Vec::new();
        let mut dedup_keys: HashSet<(String, String, Option<String>)> = HashSet::new();
        let mut backends_used: Vec<&str> = Vec::new();

        // 1. Primary: native nftables ruleset
        if let Some(nft_path) = resolve_usable_nft_binary() {
            if let Ok(output) = Command::new(&nft_path).args(["list", "ruleset"]).output() {
                if output.status.success() {
                    backends_used.push("nftables");
                    let text = String::from_utf8_lossy(&output.stdout);
                    for rule in parse_nft_ruleset(&text, elevated) {
                        let norm_addr = rule.remote_addresses.as_deref().map(|a| {
                            a.strip_suffix("/32")
                                .or_else(|| a.strip_suffix("/128"))
                                .unwrap_or(a)
                                .to_string()
                        });
                        let key = (rule.name.clone(), rule.direction.clone(), norm_addr);
                        if dedup_keys.insert(key) {
                            rules.push(rule);
                        }
                    }
                }
            }
        }

        // 2. Legacy / complementary iptables-save & ip6tables-save
        let mut saw_iptables = false;
        for (bin_name, family) in [("iptables-save", "IPv4"), ("ip6tables-save", "IPv6")] {
            let Some(bin_path) = resolve_sbin_binary(bin_name) else {
                continue;
            };
            let Ok(output) = Command::new(bin_path).output() else {
                continue;
            };
            if !output.status.success() {
                continue;
            }
            saw_iptables = true;
            let text = String::from_utf8_lossy(&output.stdout);
            for (line_idx, line) in text.lines().enumerate() {
                if let Some(rule) = parse_iptables_rule_line(line, family, line_idx, elevated) {
                    let norm_addr = rule
                        .remote_addresses
                        .as_deref()
                        .map(|a| a.strip_suffix("/32").or_else(|| a.strip_suffix("/128")).unwrap_or(a).to_string());
                    let key = (rule.name.clone(), rule.direction.clone(), norm_addr);
                    if dedup_keys.insert(key) {
                        rules.push(rule);
                    }
                }
            }
        }
        if saw_iptables {
            backends_used.push("iptables");
        }

        rules.sort_by(|a, b| {
            let a_np = a.source == "netpulse";
            let b_np = b.source == "netpulse";
            b_np.cmp(&a_np).then(a.name.cmp(&b.name))
        });

        let total = rules.len();
        let backend_label = if backends_used.is_empty() {
            "Linux Firewall".to_string()
        } else {
            backends_used.join(" + ")
        };
        OsFirewallRulesResponse {
            supported: true,
            platform: "linux".to_string(),
            rules,
            message: Some(format!(
                "{} reglas DROP/REJECT activas leídas desde {}.",
                total, backend_label
            )),
        }
    })
    .await
    .map_err(|e| e.to_string())
}

/// Parses `nft list ruleset` text output into structured `OsBlockedRule` records.
fn parse_nft_ruleset(text: &str, elevated: bool) -> Vec<crate::models::OsBlockedRule> {
    let mut rules = Vec::new();
    let mut current_table = String::new();
    let mut current_chain = String::new();
    let mut current_direction = "both".to_string();
    let mut rule_idx = 0usize;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("table ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 {
                current_table = format!("{} {}", parts[0], parts[1].trim_end_matches('{'));
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("chain ") {
            let name = rest
                .split_whitespace()
                .next()
                .unwrap_or("chain")
                .trim_end_matches('{');
            current_chain = name.to_string();
            let lower = name.to_lowercase();
            current_direction = if lower.contains("output") {
                "outbound".to_string()
            } else if lower.contains("input") {
                "inbound".to_string()
            } else {
                "both".to_string()
            };
            continue;
        }
        if line == "}" {
            if !current_chain.is_empty() {
                current_chain.clear();
                current_direction = "both".to_string();
            } else {
                current_table.clear();
            }
            continue;
        }
        if current_chain.is_empty() {
            continue;
        }
        if line.starts_with("type ") && line.contains("hook ") {
            if line.contains("hook output") {
                current_direction = "outbound".to_string();
            } else if line.contains("hook input") {
                current_direction = "inbound".to_string();
            }
            continue;
        }

        // Strip only trailing ` # handle <N>` metadata so `#` inside quoted comments is preserved
        let rule_part = line
            .rsplit_once(" # handle ")
            .map(|(left, _)| left)
            .unwrap_or(line)
            .trim();
        let tokens = split_iptables_tokens(rule_part);
        if tokens.is_empty() {
            continue;
        }

        // Must contain an actual `drop` or `reject` verdict token (not chain policy declarations)
        let has_block_verdict = tokens.iter().any(|t| matches!(t.as_str(), "drop" | "reject"));
        if !has_block_verdict {
            continue;
        }

        let mut src_ip: Option<String> = None;
        let mut dst_ip: Option<String> = None;
        let mut proto = "ANY".to_string();
        let mut comment: Option<String> = None;

        let mut i = 0usize;
        while i < tokens.len() {
            let tok = tokens[i].as_str();
            match tok {
                "ip" | "ip6" if i + 2 < tokens.len() => {
                    let field = tokens[i + 1].as_str();
                    if field == "saddr" || field == "daddr" {
                        let (val, consumed) = if tokens[i + 2] == "!=" && i + 3 < tokens.len() {
                            (format!("! {}", tokens[i + 3]), 4)
                        } else {
                            (tokens[i + 2].clone(), 3)
                        };
                        if field == "saddr" {
                            src_ip = Some(val);
                        } else {
                            dst_ip = Some(val);
                        }
                        i += consumed;
                        continue;
                    }
                    i += 1;
                }
                "tcp" | "udp" | "icmp" | "icmpv6" => {
                    proto = tok.to_uppercase();
                    i += 1;
                }
                "comment" if i + 1 < tokens.len() => {
                    comment = Some(tokens[i + 1].clone());
                    i += 2;
                }
                _ => {
                    i += 1;
                }
            }
        }

        let remote_ip = match current_direction.as_str() {
            "outbound" => dst_ip.or(src_ip),
            "inbound" => src_ip.or(dst_ip),
            _ => dst_ip.or(src_ip),
        };

        let is_netpulse = comment
            .as_deref()
            .map(|c| c.starts_with("NetPulse_"))
            .unwrap_or(false);
        let display_name = comment.unwrap_or_else(|| {
            format!("nft {} {} ({})", current_table, current_chain, rule_idx)
        });

        rules.push(crate::models::OsBlockedRule {
            id: format!("linux-nft-{}-{}", current_chain, rule_idx),
            name: display_name,
            direction: current_direction.clone(),
            program: None,
            remote_addresses: remote_ip,
            protocol: proto,
            enabled: true,
            source: if is_netpulse { "netpulse" } else { "system" }.to_string(),
            can_remove: is_netpulse && elevated,
        });
        rule_idx += 1;
    }

    rules
}

/// Safely removes ONLY NetPulse-created IP rules (`NetPulse_<ip>`) on Linux.
pub async fn remove_netpulse_rule(rule_name: &str) -> Result<PolicyResult, String> {
    let Some(ip_part) = rule_name.trim().strip_prefix("NetPulse_") else {
        return Ok(PolicyResult {
            success: false,
            message: "Por seguridad, solo se pueden eliminar reglas creadas por NetPulse (prefijo NetPulse_)."
                .to_string(),
        });
    };
    apply_host_block(ip_part, false).await
}

/// Splits an `iptables-save` line while preserving quoted arguments like `--comment "Allow SSH"`.
fn split_iptables_tokens(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if ch.is_whitespace() && !in_quotes {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_iptables_rule_line(
    line: &str,
    family: &str,
    line_idx: usize,
    elevated: bool,
) -> Option<crate::models::OsBlockedRule> {
    let l = line.trim();
    if !l.starts_with("-A ") {
        return None;
    }
    let tokens = split_iptables_tokens(l);
    let chain = tokens.get(1).map(|s| s.as_str()).unwrap_or("OTHER");
    let direction = match chain {
        "OUTPUT" => "outbound",
        "INPUT" => "inbound",
        _ => "both",
    };

    let mut jump_target: Option<String> = None;
    let mut src_ip: Option<String> = None;
    let mut dst_ip: Option<String> = None;
    let mut proto = "ANY".to_string();
    let mut comment: Option<String> = None;
    let mut negated = false;

    let mut i = 2usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok == "!" {
            negated = true;
            i += 1;
            continue;
        }
        match tok {
            "-j" | "--jump" if i + 1 < tokens.len() => {
                jump_target = Some(tokens[i + 1].clone());
                negated = false;
                i += 2;
            }
            "-s" | "--source" if i + 1 < tokens.len() => {
                let val = if negated {
                    format!("! {}", tokens[i + 1])
                } else {
                    tokens[i + 1].clone()
                };
                src_ip = Some(val);
                negated = false;
                i += 2;
            }
            "-d" | "--destination" if i + 1 < tokens.len() => {
                let val = if negated {
                    format!("! {}", tokens[i + 1])
                } else {
                    tokens[i + 1].clone()
                };
                dst_ip = Some(val);
                negated = false;
                i += 2;
            }
            "-p" | "--protocol" if i + 1 < tokens.len() => {
                proto = if negated {
                    format!("! {}", tokens[i + 1].to_uppercase())
                } else {
                    tokens[i + 1].to_uppercase()
                };
                negated = false;
                i += 2;
            }
            "--comment" if i + 1 < tokens.len() => {
                comment = Some(tokens[i + 1].clone());
                negated = false;
                i += 2;
            }
            _ => {
                negated = false;
                i += 1;
            }
        }
    }

    if !matches!(jump_target.as_deref(), Some("DROP") | Some("REJECT")) {
        return None;
    }

    let remote_ip = match chain {
        "OUTPUT" => dst_ip.or(src_ip),
        "INPUT" => src_ip.or(dst_ip),
        _ => dst_ip.or(src_ip),
    };

    let is_netpulse = comment
        .as_deref()
        .map(|c| c.starts_with("NetPulse_"))
        .unwrap_or(false);
    let display_name = comment.unwrap_or_else(|| format!("{} {} ({})", family, chain, line_idx));

    Some(crate::models::OsBlockedRule {
        id: format!("linux-{}-{}-{}", family, chain, line_idx),
        name: display_name,
        direction: direction.to_string(),
        program: None,
        remote_addresses: remote_ip,
        protocol: proto,
        enabled: true,
        source: if is_netpulse { "netpulse" } else { "system" }.to_string(),
        can_remove: is_netpulse && elevated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_iptables_tokens_preserves_quoted_comments() {
        let toks = split_iptables_tokens(
            r#"-A INPUT -s 10.0.0.5 -m comment --comment "Block Bad Scanner" -j DROP"#,
        );
        assert!(toks.contains(&"Block Bad Scanner".to_string()));
    }

    #[test]
    fn parse_iptables_preserves_negated_source_and_direction() {
        let rule = parse_iptables_rule_line(
            "-A INPUT ! -s 192.168.1.0/24 -p tcp -j DROP",
            "IPv4",
            1,
            true,
        )
        .expect("should parse DROP rule");
        assert_eq!(rule.direction, "inbound");
        assert_eq!(rule.remote_addresses.as_deref(), Some("! 192.168.1.0/24"));
        assert_eq!(rule.protocol, "TCP");
        assert_eq!(rule.source, "system");
    }

    #[test]
    fn parse_iptables_identifies_netpulse_rule_and_ignores_accept() {
        let np = parse_iptables_rule_line(
            r#"-A OUTPUT -d 1.2.3.4/32 -m comment --comment "NetPulse_1.2.3.4" -j DROP"#,
            "IPv4",
            2,
            true,
        )
        .expect("should parse NetPulse rule");
        assert_eq!(np.source, "netpulse");
        assert!(np.can_remove);
        assert_eq!(np.remote_addresses.as_deref(), Some("1.2.3.4/32"));

        assert!(parse_iptables_rule_line(
            "-A INPUT -s 10.0.0.1 -j ACCEPT",
            "IPv4",
            3,
            true
        )
        .is_none());
    }

    #[test]
    fn parse_nft_handles_extracts_exact_chain_and_handle() {
        let sample = r#"
table inet netpulse {
    chain output {
        type filter hook output priority 0; policy accept;
        ip daddr 1.2.3.4 drop comment "NetPulse_1.2.3.4" # handle 14
        ip6 daddr 2606:4700::1111 drop comment "NetPulse_2606:4700::1111" # handle 22
    }
    chain input {
        type filter hook input priority 0; policy accept;
        ip saddr 1.2.3.4 drop comment "NetPulse_1.2.3.4" # handle 15
    }
}
"#;
        let handles = parse_nft_handles_from_table_output(sample, "NetPulse_1.2.3.4");
        assert_eq!(
            handles,
            vec![("output".to_string(), 14), ("input".to_string(), 15)]
        );

        let v6_handles = parse_nft_handles_from_table_output(sample, "NetPulse_2606:4700::1111");
        assert_eq!(v6_handles, vec![("output".to_string(), 22)]);
    }

    #[test]
    fn parse_nft_ruleset_handles_netpulse_system_negation_and_ignores_policy_drop() {
        let sample = r#"
table inet netpulse {
    chain output {
        type filter hook output priority 0; policy accept;
        ip daddr 198.51.100.7 drop comment "NetPulse_198.51.100.7" # handle 9
    }
}
table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
        ip saddr != 192.168.1.0/24 tcp dport 22 reject
        ip saddr 10.0.0.1 accept
    }
}
"#;
        let rules = parse_nft_ruleset(sample, true);
        assert_eq!(rules.len(), 2);

        assert_eq!(rules[0].name, "NetPulse_198.51.100.7");
        assert_eq!(rules[0].source, "netpulse");
        assert!(rules[0].can_remove);
        assert_eq!(rules[0].direction, "outbound");
        assert_eq!(rules[0].remote_addresses.as_deref(), Some("198.51.100.7"));

        assert_eq!(rules[1].source, "system");
        assert!(!rules[1].can_remove);
        assert_eq!(rules[1].direction, "inbound");
        assert_eq!(rules[1].protocol, "TCP");
        assert_eq!(rules[1].remote_addresses.as_deref(), Some("! 192.168.1.0/24"));
    }
}
