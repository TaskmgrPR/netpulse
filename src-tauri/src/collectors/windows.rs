//! Native Windows telemetry & firewall implementation using Win32 IP Helper & Windows Firewall.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;

use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetBestInterface, GetExtendedTcpTable, GetExtendedUdpTable, GetIfTable2,
    GetIpForwardTable, GetIpNetTable, MIB_IF_TABLE2, MIB_IPFORWARDTABLE, MIB_IPNETTABLE,
    MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessIoCounters, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, IO_COUNTERS, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::collectors::oui;
use crate::collectors::types::{
    detect_local_ip_fallback, HostIdentity, InterfaceCounters, RawProcessInfo, RawSocket,
};
use crate::models::{
    ConnectionState, FirewallPolicy, LanDeviceNode, LanScanResult, PolicyResult, TransportProtocol,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

pub fn get_host_identity() -> HostIdentity {
    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WINDOWS-PC".to_string());
    let local_ip = detect_local_ip_fallback();
    let gateway_ip = get_default_gateway().unwrap_or_else(|| "192.168.1.1".to_string());
    let interface_name = sample_interface_counters().interface_name;

    HostIdentity {
        hostname,
        local_ip,
        gateway_ip,
        interface_name,
    }
}

fn get_default_gateway() -> Option<String> {
    unsafe {
        let mut size = 0u32;
        let _ = GetIpForwardTable(None, &mut size, false);
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let ret = GetIpForwardTable(Some(buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE), &mut size, false);
        if ret != NO_ERROR.0 {
            return None;
        }
        let table = &*(buf.as_ptr() as *const MIB_IPFORWARDTABLE);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        let mut best_metric = u32::MAX;
        let mut best_gw: Option<String> = None;

        for row in rows {
            if row.dwForwardDest == 0 && row.dwForwardNextHop != 0 {
                if row.dwForwardMetric1 < best_metric {
                    best_metric = row.dwForwardMetric1;
                    let ip = Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes());
                    best_gw = Some(ip.to_string());
                }
            }
        }
        best_gw
    }
}

pub fn sample_interface_counters() -> InterfaceCounters {
    unsafe {
        let mut best_idx = 0u32;
        // 8.8.8.8 in network byte order
        let dest_google = u32::from_ne_bytes([8, 8, 8, 8]);
        let has_best = GetBestInterface(dest_google, &mut best_idx) == NO_ERROR.0;

        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr).is_err() || table_ptr.is_null() {
            return InterfaceCounters {
                interface_name: "Network".to_string(),
                total_rx_bytes: 0,
                total_tx_bytes: 0,
            };
        }

        let table = &*table_ptr;
        let rows = std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize);

        let mut chosen_name = "Network".to_string();
        let mut rx_total = 0u64;
        let mut tx_total = 0u64;
        let mut matched_best = false;

        for row in rows {
            if row.OperStatus != IfOperStatusUp {
                continue;
            }
            // Skip software loopback (24)
            if row.Type == 24 {
                continue;
            }
            if has_best && row.InterfaceIndex == best_idx {
                rx_total = row.InOctets;
                tx_total = row.OutOctets;
                let alias_end = row.Alias.iter().position(|&c| c == 0).unwrap_or(row.Alias.len());
                let name = String::from_utf16_lossy(&row.Alias[..alias_end]);
                if !name.is_empty() {
                    chosen_name = name;
                }
                matched_best = true;
                break;
            }
        }

        if !matched_best {
            // Fallback: pick active hardware interface with highest traffic
            let mut best_octets = 0u64;
            for row in rows {
                if row.OperStatus != IfOperStatusUp || row.Type == 24 {
                    continue;
                }
                let is_hw = (row.InterfaceAndOperStatusFlags._bitfield & 1) != 0;
                if !is_hw {
                    continue;
                }
                let total = row.InOctets.saturating_add(row.OutOctets);
                if total >= best_octets {
                    best_octets = total;
                    rx_total = row.InOctets;
                    tx_total = row.OutOctets;
                    let alias_end = row.Alias.iter().position(|&c| c == 0).unwrap_or(row.Alias.len());
                    let name = String::from_utf16_lossy(&row.Alias[..alias_end]);
                    if !name.is_empty() {
                        chosen_name = name;
                    }
                }
            }
        }

        FreeMibTable(table_ptr as *const c_void);

        InterfaceCounters {
            interface_name: chosen_name,
            total_rx_bytes: rx_total,
            total_tx_bytes: tx_total,
        }
    }
}

pub fn sample_sockets() -> Vec<RawSocket> {
    let mut sockets = Vec::new();
    collect_tcp_v4(&mut sockets);
    collect_udp_v4(&mut sockets);
    sockets
}

fn collect_tcp_v4(out: &mut Vec<RawSocket>) {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return;
        }

        let mut buf = vec![0u8; size as usize + 1024];
        let mut cap = buf.len() as u32;
        let mut ret = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut cap,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );

        if ret == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize(cap as usize + 1024, 0);
            cap = buf.len() as u32;
            ret = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut cap,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }

        if ret != NO_ERROR.0 {
            return;
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);

        for row in rows {
            let state = match row.dwState {
                2 => ConnectionState::Listen,
                3 => ConnectionState::SynSent,
                5 => ConnectionState::Established,
                8 => ConnectionState::CloseWait,
                11 => ConnectionState::TimeWait,
                _ => continue,
            };

            // Skip LISTEN / unspecified remote endpoints to keep Network Map focused on active flows
            if state == ConnectionState::Listen || row.dwRemoteAddr == 0 {
                continue;
            }

            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            if remote_ip.is_loopback() || remote_ip.is_unspecified() {
                continue;
            }

            let local_port = u16::from_be(row.dwLocalPort as u16);
            let remote_port = u16::from_be(row.dwRemotePort as u16);
            if remote_port == 0 {
                continue;
            }

            out.push(RawSocket {
                pid: row.dwOwningPid,
                protocol: TransportProtocol::Tcp,
                local_ip: local_ip.to_string(),
                local_port,
                remote_ip: remote_ip.to_string(),
                remote_port,
                state,
            });
        }
    }
}

fn collect_udp_v4(out: &mut Vec<RawSocket>) {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if size == 0 {
            return;
        }

        let mut buf = vec![0u8; size as usize + 512];
        let mut cap = buf.len() as u32;
        let ret = GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut cap,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );

        if ret != NO_ERROR.0 {
            return;
        }

        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        let mut seen_pids = HashSet::new();

        // Surface notable QUIC / DNS UDP sockets tied to gateway when non-loopback
        let gw = get_default_gateway().unwrap_or_else(|| "192.168.1.1".to_string());
        for row in rows {
            if row.dwOwningPid == 0 || !seen_pids.insert(row.dwOwningPid) {
                continue;
            }
            let local_port = u16::from_be(row.dwLocalPort as u16);
            if local_port == 5353 || local_port == 1900 {
                let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                out.push(RawSocket {
                    pid: row.dwOwningPid,
                    protocol: TransportProtocol::Udp,
                    local_ip: local_ip.to_string(),
                    local_port,
                    remote_ip: gw.clone(),
                    remote_port: local_port,
                    state: ConnectionState::UdpActive,
                });
            }
        }
    }
}

pub fn sample_processes(pids: &HashSet<u32>) -> HashMap<u32, RawProcessInfo> {
    let mut map = HashMap::new();
    for &pid in pids {
        if pid == 0 || pid == 4 {
            map.insert(
                pid,
                RawProcessInfo {
                    pid,
                    process_name: "System".to_string(),
                    exe_path: "C:\\Windows\\System32\\ntoskrnl.exe".to_string(),
                    io_read_bytes: 0,
                    io_write_bytes: 0,
                },
            );
            continue;
        }

        unsafe {
            let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                map.insert(
                    pid,
                    RawProcessInfo {
                        pid,
                        process_name: format!("pid-{}.exe", pid),
                        exe_path: format!("PID {}", pid),
                        io_read_bytes: 0,
                        io_write_bytes: 0,
                    },
                );
                continue;
            };

            let mut path_buf = [0u16; 1024];
            let mut len = path_buf.len() as u32;
            let exe_path = if QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(path_buf.as_mut_ptr()),
                &mut len,
            )
            .is_ok()
            {
                String::from_utf16_lossy(&path_buf[..len as usize])
            } else {
                format!("PID {}", pid)
            };

            let process_name = exe_path
                .rsplit('\\')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown.exe")
                .to_string();

            let mut io = IO_COUNTERS::default();
            let (io_read, io_write) = if GetProcessIoCounters(handle, &mut io).is_ok() {
                (io.ReadTransferCount, io.WriteTransferCount)
            } else {
                (0, 0)
            };

            let _ = CloseHandle(handle);

            map.insert(
                pid,
                RawProcessInfo {
                    pid,
                    process_name,
                    exe_path,
                    io_read_bytes: io_read,
                    io_write_bytes: io_write,
                },
            );
        }
    }
    map
}

pub fn list_lan_devices(gateway_ip: &str, now_ms: u64) -> Vec<LanDeviceNode> {
    let mut devices = Vec::new();
    let mut seen_ips = HashSet::new();

    unsafe {
        let mut size = 0u32;
        let _ = GetIpNetTable(None, &mut size, false);
        if size == 0 {
            return devices;
        }
        let mut buf = vec![0u8; size as usize + 512];
        let mut cap = buf.len() as u32;
        let ret = GetIpNetTable(
            Some(buf.as_mut_ptr() as *mut MIB_IPNETTABLE),
            &mut cap,
            false,
        );
        if ret != NO_ERROR.0 {
            return devices;
        }

        let table = &*(buf.as_ptr() as *const MIB_IPNETTABLE);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);

        for row in rows {
            // 3 = Dynamic, 4 = Static
            let row_type = row.Anonymous.dwType;
            if row_type != 3 && row_type != 4 {
                continue;
            }
            if row.dwPhysAddrLen != 6 {
                continue;
            }

            let ip = Ipv4Addr::from(row.dwAddr.to_ne_bytes());
            if ip.is_multicast() || ip.is_broadcast() || ip.is_loopback() || ip.octets()[3] == 255 {
                continue;
            }

            let ip_str = ip.to_string();
            if !seen_ips.insert(ip_str.clone()) {
                continue;
            }

            let mac = format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                row.bPhysAddr[0],
                row.bPhysAddr[1],
                row.bPhysAddr[2],
                row.bPhysAddr[3],
                row.bPhysAddr[4],
                row.bPhysAddr[5]
            );
            if mac == "FF:FF:FF:FF:FF:FF" || mac == "00:00:00:00:00:00" {
                continue;
            }

            let is_gateway = ip_str == gateway_ip;
            let vendor = oui::lookup_vendor(&mac).map(|s| s.to_string());
            let device_type = oui::infer_device_type(is_gateway, vendor.as_deref(), None);

            devices.push(LanDeviceNode {
                id: format!("lan:{}", ip_str),
                ip: ip_str,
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
    }

    devices.sort_by(|a, b| b.is_gateway.cmp(&a.is_gateway).then(a.ip.cmp(&b.ip)));
    devices
}

pub async fn scan_lan_now() -> Result<LanScanResult, String> {
    let start = std::time::Instant::now();
    let gw = get_default_gateway().unwrap_or_else(|| "192.168.1.1".to_string());

    // Gentle non-blocking subnet probe on /24 to refresh Windows ARP cache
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
    exe_path: &str,
    policy: FirewallPolicy,
) -> Result<PolicyResult, String> {
    if !is_elevated() {
        return Ok(PolicyResult {
            success: false,
            message: "Ejecuta NetPulse como Administrador para aplicar bloqueos reales en Windows Firewall."
                .to_string(),
        });
    }

    let trimmed_exe = exe_path.trim();
    if trimmed_exe.is_empty()
        || trimmed_exe.chars().any(|c| c.is_control() || matches!(c, '"' | '|' | '&' | ';' | '='))
    {
        return Ok(PolicyResult {
            success: false,
            message: "Ruta de ejecutable inválida o con caracteres no permitidos.".to_string(),
        });
    }
    let path_obj = std::path::Path::new(trimmed_exe);
    if !path_obj.is_absolute() || !path_obj.is_file() {
        return Ok(PolicyResult {
            success: false,
            message: format!("No se encontró el ejecutable en disco: {}", trimmed_exe),
        });
    }

    let rule_name = format!("NetPulse_Block_{}", sanitize_rule_name(app_id));
    let exe = trimmed_exe.to_string();

    tokio::task::spawn_blocking(move || match policy {
        FirewallPolicy::Block => {
            // Remove existing duplicate rule if any
            let _ = run_netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={}", rule_name)]);
            let out_ok = run_netsh(&[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", rule_name),
                "dir=out",
                "action=block",
                &format!("program={}", exe),
                "enable=yes",
            ]);
            let in_ok = run_netsh(&[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", rule_name),
                "dir=in",
                "action=block",
                &format!("program={}", exe),
                "enable=yes",
            ]);
            if out_ok && in_ok {
                PolicyResult {
                    success: true,
                    message: format!("Windows Firewall: bloqueado {}", exe),
                }
            } else {
                PolicyResult {
                    success: false,
                    message: format!("No se pudo crear la regla en Windows Firewall para {}", exe),
                }
            }
        }
        FirewallPolicy::Allow => {
            let ok = run_netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={}", rule_name)]);
            PolicyResult {
                success: ok,
                message: if ok {
                    format!("Windows Firewall: regla eliminada para {}", exe)
                } else {
                    format!("No había regla activa para {} en Windows Firewall", exe)
                },
            }
        }
    })
    .await
    .map_err(|e| e.to_string())
}

pub async fn apply_host_block(ip: &str, blocked: bool) -> Result<PolicyResult, String> {
    if !is_elevated() {
        return Ok(PolicyResult {
            success: false,
            message: "Ejecuta NetPulse como Administrador para bloquear IPs en Windows Firewall."
                .to_string(),
        });
    }

    let parsed: std::net::IpAddr = match ip.trim().parse() {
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

    let ip_owned = parsed.to_string();
    let rule_name = format!("NetPulse_Block_IP_{}", sanitize_rule_name(&ip_owned));

    tokio::task::spawn_blocking(move || {
        let _ = run_netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={}", rule_name)]);
        if blocked {
            let out_ok = run_netsh(&[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", rule_name),
                "dir=out",
                "action=block",
                &format!("remoteip={}", ip_owned),
                "enable=yes",
            ]);
            let in_ok = run_netsh(&[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", rule_name),
                "dir=in",
                "action=block",
                &format!("remoteip={}", ip_owned),
                "enable=yes",
            ]);
            PolicyResult {
                success: out_ok && in_ok,
                message: if out_ok && in_ok {
                    format!("Windows Firewall: tráfico bloqueado hacia {}", ip_owned)
                } else {
                    format!("Error al bloquear IP {} en Windows Firewall", ip_owned)
                },
            }
        } else {
            PolicyResult {
                success: true,
                message: format!("Windows Firewall: tráfico restaurado para {}", ip_owned),
            }
        }
    })
    .await
    .map_err(|e| e.to_string())
}

fn run_netsh(args: &[&str]) -> bool {
    Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn sanitize_rule_name(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' })
        .collect()
}
