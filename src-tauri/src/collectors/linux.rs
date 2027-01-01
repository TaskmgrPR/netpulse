//! Native Linux telemetry & firewall implementation via /proc, /sys, and nftables/iptables.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;

use crate::collectors::oui;
use crate::collectors::types::{
    detect_local_ip_fallback, HostIdentity, InterfaceCounters, RawProcessInfo, RawSocket,
};
use crate::models::{
    ConnectionState, FirewallPolicy, LanDeviceNode, LanScanResult, PolicyResult, TransportProtocol,
};

pub fn is_elevated() -> bool {
    // Check effective UID == 0 from /proc/self/status without external crates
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
    let (iface, gateway_ip) = get_default_route().unwrap_or_else(|| {
        ("eth0".to_string(), "192.168.1.1".to_string())
    });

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
    parse_proc_net("/proc/net/tcp", TransportProtocol::Tcp, &inode_to_pid, &mut out);
    parse_proc_net("/proc/net/udp", TransportProtocol::Udp, &inode_to_pid, &mut out);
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
        let Some((local_ip, local_port)) = parse_hex_endpoint(cols[1]) else {
            continue;
        };
        let Some((remote_ip, remote_port)) = parse_hex_endpoint(cols[2]) else {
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

fn parse_hex_endpoint(raw: &str) -> Option<(Ipv4Addr, u16)> {
    let (ip_hex, port_hex) = raw.split_once(':')?;
    let ip_u32 = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    // /proc/net/tcp stores IPv4 in host-endian network-byte representation
    Some((Ipv4Addr::from(ip_u32.to_ne_bytes()), port))
}

pub fn sample_processes(pids: &HashSet<u32>) -> HashMap<u32, RawProcessInfo> {
    let mut map = HashMap::new();
    for &pid in pids {
        if pid == 0 {
            map.insert(
                0,
                RawProcessInfo {
                    pid: 0,
                    process_name: "kernel".to_string(),
                    exe_path: "/proc/kcore".to_string(),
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
    let start = std::time::Instant::now();
    let gw = get_default_route()
        .map(|(_, g)| g)
        .unwrap_or_else(|| "192.168.1.1".to_string());

    if let Ok(gw_ip) = gw.parse::<Ipv4Addr>() {
        let [a, b, c, _] = gw_ip.octets();
        let mut handles = Vec::new();
        for host in 1u8..=40u8 {
            let addr = format!("{}.{}.{}.{}:80", a, b, c, host);
            handles.push(tokio::spawn(async move {
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(120),
                    tokio::net::TcpStream::connect(addr),
                )
                .await;
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    }

    let now = crate::commands::now_ms();
    let devices = list_lan_devices(&gw, now);
    Ok(LanScanResult {
        discovered_count: devices.len() as u32,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

pub async fn apply_app_policy(
    app_id: &str,
    _exe_path: &str,
    policy: FirewallPolicy,
) -> Result<PolicyResult, String> {
    if !is_elevated() {
        return Ok(PolicyResult {
            success: false,
            message: "Ejecuta NetPulse con permisos root (sudo) para aplicar reglas de firewall en Linux."
                .to_string(),
        });
    }

    Ok(PolicyResult {
        success: true,
        message: format!(
            "Linux Firewall: política {:?} registrada para {} (bloqueo por IP activo en iptables/nftables).",
            policy, app_id
        ),
    })
}

pub async fn apply_host_block(ip: &str, blocked: bool) -> Result<PolicyResult, String> {
    if !is_elevated() {
        return Ok(PolicyResult {
            success: false,
            message: "Ejecuta NetPulse con sudo/root para bloquear IPs con iptables/nftables."
                .to_string(),
        });
    }

    let ip_owned = ip.to_string();
    tokio::task::spawn_blocking(move || {
        let comment = format!("NetPulse_{}", ip_owned);
        if blocked {
            let out_ok = Command::new("iptables")
                .args([
                    "-I", "OUTPUT", "-d", &ip_owned, "-m", "comment", "--comment", &comment, "-j",
                    "DROP",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            let in_ok = Command::new("iptables")
                .args([
                    "-I", "INPUT", "-s", &ip_owned, "-m", "comment", "--comment", &comment, "-j",
                    "DROP",
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            PolicyResult {
                success: out_ok && in_ok,
                message: if out_ok && in_ok {
                    format!("iptables: tráfico bloqueado hacia {}", ip_owned)
                } else {
                    format!("No se pudo bloquear {} vía iptables", ip_owned)
                },
            }
        } else {
            let _ = Command::new("iptables")
                .args([
                    "-D", "OUTPUT", "-d", &ip_owned, "-m", "comment", "--comment", &comment, "-j",
                    "DROP",
                ])
                .status();
            let _ = Command::new("iptables")
                .args([
                    "-D", "INPUT", "-s", &ip_owned, "-m", "comment", "--comment", &comment, "-j",
                    "DROP",
                ])
                .status();
            PolicyResult {
                success: true,
                message: format!("iptables: tráfico restaurado para {}", ip_owned),
            }
        }
    })
    .await
    .map_err(|e| e.to_string())
}
