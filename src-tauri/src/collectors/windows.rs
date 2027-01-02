//! Hardened native Windows telemetry & firewall collector (Win32 IP Helper IPv4/IPv6 + Windows Firewall).

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetBestInterface, GetExtendedTcpTable, GetExtendedUdpTable, GetIfTable2,
    GetIpForwardTable, GetIpNetTable, MIB_IF_TABLE2, MIB_IPFORWARDROW, MIB_IPFORWARDTABLE,
    MIB_IPNETROW_LH, MIB_IPNETTABLE, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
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
const MAX_FFI_RETRIES: usize = 4;
static LAN_SCAN_ACTIVE: AtomicBool = AtomicBool::new(false);

/// RAII guard for Win32 HANDLE so handles never leak on early returns or panics.
struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII guard for `GetIfTable2` MIB allocation.
struct OwnedIfTable2(*mut MIB_IF_TABLE2);
impl Drop for OwnedIfTable2 {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                FreeMibTable(self.0 as *const c_void);
            }
        }
    }
}

/// Allocates an 8-byte aligned buffer large enough for `byte_len` bytes (prevents alignment UB).
fn aligned_u64_buf(byte_len: usize) -> Vec<u64> {
    let words = (byte_len + 7) / 8;
    vec![0u64; words.max(1)]
}

/// Safely reads `dwNumEntries` and iterates variable-length Win32 table rows with strict bounds checking.
unsafe fn read_win32_table_rows<Row: Copy>(
    buf: &[u64],
    rows_offset: usize,
) -> Vec<Row> {
    let byte_len = buf.len() * size_of::<u64>();
    if byte_len < size_of::<u32>() || byte_len < rows_offset {
        return Vec::new();
    }
    let base = buf.as_ptr() as *const u8;
    let count = std::ptr::read_unaligned(base as *const u32) as usize;
    let Some(rows_bytes) = count.checked_mul(size_of::<Row>()) else {
        return Vec::new();
    };
    let Some(total_needed) = rows_offset.checked_add(rows_bytes) else {
        return Vec::new();
    };
    if total_needed > byte_len {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let row_ptr = base.add(rows_offset + i * size_of::<Row>()) as *const Row;
        out.push(std::ptr::read_unaligned(row_ptr));
    }
    out
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut raw_token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token).is_err() {
            return false;
        }
        let token = OwnedHandle(raw_token);
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token.0,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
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

        let mut buf = aligned_u64_buf(size as usize + 512);
        let mut ret = ERROR_INSUFFICIENT_BUFFER.0;
        for _ in 0..MAX_FFI_RETRIES {
            let mut cap = (buf.len() * size_of::<u64>()) as u32;
            ret = GetIpForwardTable(
                Some(buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE),
                &mut cap,
                false,
            );
            if ret == NO_ERROR.0 {
                break;
            }
            if ret == ERROR_INSUFFICIENT_BUFFER.0 {
                buf = aligned_u64_buf(cap as usize + 512);
            } else {
                return None;
            }
        }
        if ret != NO_ERROR.0 {
            return None;
        }

        let rows: Vec<MIB_IPFORWARDROW> =
            read_win32_table_rows(&buf, offset_of!(MIB_IPFORWARDTABLE, table));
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
        let dest_google = u32::from_ne_bytes([8, 8, 8, 8]);
        let has_best = GetBestInterface(dest_google, &mut best_idx) == NO_ERROR.0;

        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table_ptr).is_err() || table_ptr.is_null() {
            crate::collectors::record_warning(
                "Windows GetIfTable2 falló al leer contadores de interfaz de red.",
            );
            return InterfaceCounters {
                interface_name: "Network".to_string(),
                total_rx_bytes: 0,
                total_tx_bytes: 0,
            };
        }
        let _guard = OwnedIfTable2(table_ptr);

        let num_entries = (*table_ptr).NumEntries as usize;
        let table_base = (table_ptr as *const u8).add(offset_of!(MIB_IF_TABLE2, Table))
            as *const windows::Win32::NetworkManagement::IpHelper::MIB_IF_ROW2;
        let rows = std::slice::from_raw_parts(table_base, num_entries);

        let mut chosen_name = "Network".to_string();
        let mut rx_total = 0u64;
        let mut tx_total = 0u64;
        let mut matched_best = false;

        for row in rows {
            if row.OperStatus != IfOperStatusUp || row.Type == 24 {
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
            // Fallback: pick active non-loopback interface (including VPN/tunnel) with highest traffic
            let mut best_octets = 0u64;
            for row in rows {
                if row.OperStatus != IfOperStatusUp || row.Type == 24 {
                    continue;
                }
                let is_filter = (row.InterfaceAndOperStatusFlags._bitfield & 2) != 0;
                if is_filter {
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
    collect_tcp_v6(&mut sockets);
    // v0.5.0: Collect active Windows UDP IPv4 & IPv6 endpoints per PID (`GetExtendedUdpTable`)
    let gateway_ip = get_default_gateway().unwrap_or_else(|| "192.168.1.1".to_string());
    collect_udp_v4(&mut sockets, &gateway_ip);
    collect_udp_v6(&mut sockets, &gateway_ip);
    sockets
}

fn map_win_tcp_state(dw_state: u32) -> Option<ConnectionState> {
    match dw_state {
        3 => Some(ConnectionState::SynSent),
        5 => Some(ConnectionState::Established),
        8 => Some(ConnectionState::CloseWait),
        11 => Some(ConnectionState::TimeWait),
        _ => None,
    }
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

        let mut buf = aligned_u64_buf(size as usize + 1024);
        let mut ret = ERROR_INSUFFICIENT_BUFFER.0;
        for _ in 0..MAX_FFI_RETRIES {
            let mut cap = (buf.len() * size_of::<u64>()) as u32;
            ret = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut cap,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret == NO_ERROR.0 {
                break;
            }
            if ret == ERROR_INSUFFICIENT_BUFFER.0 {
                buf = aligned_u64_buf(cap as usize + 1024);
            } else {
                return;
            }
        }
        if ret != NO_ERROR.0 {
            crate::collectors::record_warning(format!(
                "Windows GetExtendedTcpTable (IPv4) devolvió código {}.",
                ret
            ));
            return;
        }

        let rows: Vec<MIB_TCPROW_OWNER_PID> =
            read_win32_table_rows(&buf, offset_of!(MIB_TCPTABLE_OWNER_PID, table));

        for row in rows {
            let Some(state) = map_win_tcp_state(row.dwState) else {
                continue;
            };
            if row.dwRemoteAddr == 0 {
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

fn collect_tcp_v6(out: &mut Vec<RawSocket>) {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size == 0 {
            return;
        }

        let mut buf = aligned_u64_buf(size as usize + 1024);
        let mut ret = ERROR_INSUFFICIENT_BUFFER.0;
        for _ in 0..MAX_FFI_RETRIES {
            let mut cap = (buf.len() * size_of::<u64>()) as u32;
            ret = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut cap,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if ret == NO_ERROR.0 {
                break;
            }
            if ret == ERROR_INSUFFICIENT_BUFFER.0 {
                buf = aligned_u64_buf(cap as usize + 1024);
            } else {
                return;
            }
        }
        if ret != NO_ERROR.0 {
            crate::collectors::record_warning(format!(
                "Windows GetExtendedTcpTable (IPv4) devolvió código {}.",
                ret
            ));
            return;
        }

        let rows: Vec<MIB_TCP6ROW_OWNER_PID> =
            read_win32_table_rows(&buf, offset_of!(MIB_TCP6TABLE_OWNER_PID, table));

        for row in rows {
            let Some(state) = map_win_tcp_state(row.dwState) else {
                continue;
            };

            let local_v6 = Ipv6Addr::from(row.ucLocalAddr);
            let remote_v6 = Ipv6Addr::from(row.ucRemoteAddr);
            if remote_v6.is_loopback() || remote_v6.is_unspecified() {
                continue;
            }

            let local_port = u16::from_be(row.dwLocalPort as u16);
            let remote_port = u16::from_be(row.dwRemotePort as u16);
            if remote_port == 0 {
                continue;
            }

            let local_ip = match local_v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => local_v6.to_string(),
            };
            let remote_ip = match remote_v6.to_ipv4_mapped() {
                Some(v4) => {
                    if v4.is_loopback() || v4.is_unspecified() {
                        continue;
                    }
                    v4.to_string()
                }
                None => remote_v6.to_string(),
            };

            out.push(RawSocket {
                pid: row.dwOwningPid,
                protocol: TransportProtocol::Tcp,
                local_ip,
                local_port,
                remote_ip,
                remote_port,
                state,
            });
        }
    }
}

/// Collects active Windows IPv4 UDP sockets per PID (`GetExtendedUdpTable` / `UDP_TABLE_OWNER_PID`).
/// Note: Windows UDP tables expose `(local_ip, local_port, pid)` because UDP is connectionless;
/// endpoints are mapped cleanly to the LAN gateway rather than inventing fake remote GeoIP hosts.
fn collect_udp_v4(out: &mut Vec<RawSocket>, gateway_ip: &str) {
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

        let mut buf = aligned_u64_buf(size as usize + 1024);
        let mut ret = ERROR_INSUFFICIENT_BUFFER.0;
        for _ in 0..MAX_FFI_RETRIES {
            let mut cap = (buf.len() * size_of::<u64>()) as u32;
            ret = GetExtendedUdpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut cap,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if ret == NO_ERROR.0 {
                break;
            }
            if ret == ERROR_INSUFFICIENT_BUFFER.0 {
                buf = aligned_u64_buf(cap as usize + 1024);
            } else {
                crate::collectors::record_warning(format!(
                    "Windows GetExtendedUdpTable (IPv4) devolvió código {}.",
                    ret
                ));
                return;
            }
        }
        if ret != NO_ERROR.0 {
            return;
        }

        let rows: Vec<MIB_UDPROW_OWNER_PID> =
            read_win32_table_rows(&buf, offset_of!(MIB_UDPTABLE_OWNER_PID, table));

        let mut seen = HashSet::new();
        for row in rows {
            if row.dwOwningPid == 0 {
                continue;
            }
            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            if local_ip.is_loopback() {
                continue;
            }
            let local_port = u16::from_be(row.dwLocalPort as u16);
            if local_port == 0 {
                continue;
            }
            if !seen.insert((row.dwOwningPid, local_port)) {
                continue;
            }
            out.push(RawSocket {
                pid: row.dwOwningPid,
                protocol: TransportProtocol::Udp,
                local_ip: local_ip.to_string(),
                local_port,
                remote_ip: gateway_ip.to_string(),
                remote_port: local_port,
                state: ConnectionState::UdpActive,
            });
        }
    }
}

/// Collects active Windows IPv6 UDP sockets per PID (`GetExtendedUdpTable` / `AF_INET6`).
fn collect_udp_v6(out: &mut Vec<RawSocket>, gateway_ip: &str) {
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET6.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if size == 0 {
            return;
        }

        let mut buf = aligned_u64_buf(size as usize + 1024);
        let mut ret = ERROR_INSUFFICIENT_BUFFER.0;
        for _ in 0..MAX_FFI_RETRIES {
            let mut cap = (buf.len() * size_of::<u64>()) as u32;
            ret = GetExtendedUdpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut cap,
                false,
                AF_INET6.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if ret == NO_ERROR.0 {
                break;
            }
            if ret == ERROR_INSUFFICIENT_BUFFER.0 {
                buf = aligned_u64_buf(cap as usize + 1024);
            } else {
                return;
            }
        }
        if ret != NO_ERROR.0 {
            return;
        }

        let rows: Vec<MIB_UDP6ROW_OWNER_PID> =
            read_win32_table_rows(&buf, offset_of!(MIB_UDP6TABLE_OWNER_PID, table));

        let mut seen = HashSet::new();
        for row in rows {
            if row.dwOwningPid == 0 {
                continue;
            }
            let local_v6 = Ipv6Addr::from(row.ucLocalAddr);
            if local_v6.is_loopback() {
                continue;
            }
            let local_port = u16::from_be(row.dwLocalPort as u16);
            if local_port == 0 {
                continue;
            }
            if !seen.insert((row.dwOwningPid, local_port)) {
                continue;
            }
            let local_ip = match local_v6.to_ipv4_mapped() {
                Some(v4) => {
                    if v4.is_loopback() {
                        continue;
                    }
                    v4.to_string()
                }
                None => local_v6.to_string(),
            };
            out.push(RawSocket {
                pid: row.dwOwningPid,
                protocol: TransportProtocol::Udp,
                local_ip,
                local_port,
                remote_ip: gateway_ip.to_string(),
                remote_port: local_port,
                state: ConnectionState::UdpActive,
            });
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
                    process_name: "system-socket".to_string(),
                    exe_path: "Windows Kernel / System".to_string(),
                    io_read_bytes: 0,
                    io_write_bytes: 0,
                },
            );
            continue;
        }

        unsafe {
            let Ok(raw_handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                // Group inaccessible/PPL/elevated processes cleanly instead of per-PID alert spam
                map.insert(
                    pid,
                    RawProcessInfo {
                        pid,
                        process_name: "protected-process".to_string(),
                        exe_path: "Proceso protegido del sistema (ejecuta como Administrador para inspeccionar)"
                            .to_string(),
                        io_read_bytes: 0,
                        io_write_bytes: 0,
                    },
                );
                continue;
            };
            let handle = OwnedHandle(raw_handle);

            let mut path_buf = [0u16; 1024];
            let mut len = path_buf.len() as u32;
            let exe_path = if QueryFullProcessImageNameW(
                handle.0,
                PROCESS_NAME_WIN32,
                PWSTR(path_buf.as_mut_ptr()),
                &mut len,
            )
            .is_ok()
            {
                String::from_utf16_lossy(&path_buf[..len as usize])
            } else {
                "Proceso protegido del sistema".to_string()
            };

            let process_name = exe_path
                .rsplit('\\')
                .next()
                .filter(|s| !s.is_empty() && !s.contains(' '))
                .unwrap_or("protected-process")
                .to_string();

            let mut io = IO_COUNTERS::default();
            let (io_read, io_write) = if GetProcessIoCounters(handle.0, &mut io).is_ok() {
                (io.ReadTransferCount, io.WriteTransferCount)
            } else {
                (0, 0)
            };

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
        let mut buf = aligned_u64_buf(size as usize + 512);
        let mut ret = ERROR_INSUFFICIENT_BUFFER.0;
        for _ in 0..MAX_FFI_RETRIES {
            let mut cap = (buf.len() * size_of::<u64>()) as u32;
            ret = GetIpNetTable(
                Some(buf.as_mut_ptr() as *mut MIB_IPNETTABLE),
                &mut cap,
                false,
            );
            if ret == NO_ERROR.0 {
                break;
            }
            if ret == ERROR_INSUFFICIENT_BUFFER.0 {
                buf = aligned_u64_buf(cap as usize + 512);
            } else {
                return devices;
            }
        }
        if ret != NO_ERROR.0 {
            return devices;
        }

        let rows: Vec<MIB_IPNETROW_LH> =
            read_win32_table_rows(&buf, offset_of!(MIB_IPNETTABLE, table));

        for row in rows {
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
    let gw = get_default_gateway().unwrap_or_else(|| "192.168.1.1".to_string());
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

/// Resolves trusted `%SystemRoot%\System32\netsh.exe` explicitly (prevents CWE-426 PATH hijacking).
fn trusted_netsh_path() -> Option<PathBuf> {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let candidate = PathBuf::from(sys_root).join("System32").join("netsh.exe");
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

/// Validates & canonicalizes a local Windows drive-letter executable path (rejects UNC, 8.3/trailing-dot tricks, critical OS binaries, and self).
fn validate_local_exe_path(exe_path: &str) -> Result<String, String> {
    let trimmed = exe_path.trim();
    if trimmed.len() < 4 {
        return Err("Ruta de ejecutable inválida.".to_string());
    }
    let bytes = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(
            "Solo se permiten rutas locales con letra de unidad (ej. C:\\...); se rechazan rutas UNC o relativas."
                .to_string(),
        );
    }
    if trimmed.starts_with("\\\\") || trimmed.contains('%') || trimmed.chars().any(|c| c.is_control() || c == '"') {
        return Err("Ruta de ejecutable contiene caracteres o variables no permitidas.".to_string());
    }

    let path_obj = Path::new(trimmed);
    if !path_obj.is_file() {
        return Err(format!("No se encontró el ejecutable local en disco: {}", trimmed));
    }

    // Canonicalize to defeat 8.3 short-name (SVCHOS~1.EXE), trailing-dot, and symlink bypasses
    let canonical = std::fs::canonicalize(path_obj)
        .map_err(|_| format!("No se pudo resolver la ruta canónica del ejecutable: {}", trimmed))?;
    let canon_str = canonical.to_string_lossy();
    if canon_str.starts_with("\\\\?\\UNC\\") {
        return Err("No se permiten rutas UNC resueltas por enlaces simbólicos.".to_string());
    }
    let normalized = canon_str
        .strip_prefix("\\\\?\\")
        .unwrap_or(&canon_str)
        .to_string();

    let lower = normalized.to_lowercase();
    let file_name = lower.rsplit('\\').next().unwrap_or("");
    const PROTECTED_BINARIES: &[&str] = &[
        "ntoskrnl.exe",
        "lsass.exe",
        "csrss.exe",
        "services.exe",
        "wininit.exe",
        "smss.exe",
        "svchost.exe",
        "system",
        "msmpeng.exe",
        "dwm.exe",
        "explorer.exe",
        "netsh.exe",
        "powershell.exe",
        "cmd.exe",
    ];
    if PROTECTED_BINARIES.contains(&file_name) {
        return Err(format!(
            "Por seguridad, NetPulse no permite bloquear binarios críticos de Windows ({}).",
            file_name
        ));
    }

    if let Ok(self_exe) = std::env::current_exe().and_then(std::fs::canonicalize) {
        let self_norm = self_exe
            .to_string_lossy()
            .strip_prefix("\\\\?\\")
            .unwrap_or(&self_exe.to_string_lossy())
            .to_lowercase();
        if self_norm == lower {
            return Err("No puedes bloquear el propio ejecutable de NetPulse.".to_string());
        }
    }

    Ok(normalized)
}

/// Deterministic 64-bit FNV-1a hex digest to avoid rule-name collisions in Windows Firewall.
fn fnv1a_hex(input: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in input.to_lowercase().as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", hash)
}

pub async fn apply_app_policy(
    _app_id: &str,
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

    let exe_owned = exe_path.to_string();

    tokio::task::spawn_blocking(move || {
        let Some(netsh) = trusted_netsh_path() else {
            return PolicyResult {
                success: false,
                message: "No se encontró %SystemRoot%\\System32\\netsh.exe.".to_string(),
            };
        };

        let validated_exe = match validate_local_exe_path(&exe_owned) {
            Ok(p) => p,
            Err(msg) => return PolicyResult { success: false, message: msg },
        };

        let hash = fnv1a_hex(&validated_exe);
        let rule_out = format!("NetPulse_Block_App_{}_OUT", hash);
        let rule_in = format!("NetPulse_Block_App_{}_IN", hash);

        match policy {
            FirewallPolicy::Block => {
                let _ = delete_rule_if_present(&netsh, &rule_out);
                let _ = delete_rule_if_present(&netsh, &rule_in);

                let out_ok = run_netsh(
                    &netsh,
                    &[
                        "advfirewall",
                        "firewall",
                        "add",
                        "rule",
                        &format!("name={}", rule_out),
                        "dir=out",
                        "action=block",
                        &format!("program={}", validated_exe),
                        "enable=yes",
                    ],
                );
                if !out_ok {
                    return PolicyResult {
                        success: false,
                        message: format!(
                            "Error al crear regla saliente en Windows Firewall para {}",
                            validated_exe
                        ),
                    };
                }

                let in_ok = run_netsh(
                    &netsh,
                    &[
                        "advfirewall",
                        "firewall",
                        "add",
                        "rule",
                        &format!("name={}", rule_in),
                        "dir=in",
                        "action=block",
                        &format!("program={}", validated_exe),
                        "enable=yes",
                    ],
                );
                if !in_ok {
                    // Roll back outbound rule so firewall & UI never desync!
                    let _ = delete_rule_if_present(&netsh, &rule_out);
                    return PolicyResult {
                        success: false,
                        message: format!(
                            "Error al crear regla entrante (se revirtió el bloqueo) para {}",
                            validated_exe
                        ),
                    };
                }

                PolicyResult {
                    success: true,
                    message: format!("Windows Firewall: bloqueado {}", validated_exe),
                }
            }
            FirewallPolicy::Allow => {
                let ok_out = delete_rule_if_present(&netsh, &rule_out);
                let ok_in = delete_rule_if_present(&netsh, &rule_in);
                // Issue #14: Also clean up legacy v0.3.1 rules hashed from the non-canonical path if different
                let raw_hash = fnv1a_hex(exe_owned.trim());
                let mut ok_legacy = true;
                if raw_hash != hash {
                    let legacy_out = format!("NetPulse_Block_App_{}_OUT", raw_hash);
                    let legacy_in = format!("NetPulse_Block_App_{}_IN", raw_hash);
                    ok_legacy = delete_rule_if_present(&netsh, &legacy_out)
                        && delete_rule_if_present(&netsh, &legacy_in);
                }
                PolicyResult {
                    success: ok_out && ok_in && ok_legacy,
                    message: if ok_out && ok_in && ok_legacy {
                        format!("Windows Firewall: tráfico permitido nuevamente para {}", validated_exe)
                    } else {
                        format!(
                            "Error al eliminar una regla de Windows Firewall para {}",
                            validated_exe
                        )
                    },
                }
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

    let ip_owned = parsed.to_string();
    let hash = fnv1a_hex(&ip_owned);
    let rule_out = format!("NetPulse_Block_IP_{}_OUT", hash);
    let rule_in = format!("NetPulse_Block_IP_{}_IN", hash);

    tokio::task::spawn_blocking(move || {
        let Some(netsh) = trusted_netsh_path() else {
            return PolicyResult {
                success: false,
                message: "No se encontró %SystemRoot%\\System32\\netsh.exe.".to_string(),
            };
        };

        if blocked {
            let _ = delete_rule_if_present(&netsh, &rule_out);
            let _ = delete_rule_if_present(&netsh, &rule_in);

            let out_ok = run_netsh(
                &netsh,
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    &format!("name={}", rule_out),
                    "dir=out",
                    "action=block",
                    &format!("remoteip={}", ip_owned),
                    "enable=yes",
                ],
            );
            if !out_ok {
                return PolicyResult {
                    success: false,
                    message: format!("Error al bloquear salida hacia {} en Windows Firewall", ip_owned),
                };
            }

            let in_ok = run_netsh(
                &netsh,
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    &format!("name={}", rule_in),
                    "dir=in",
                    "action=block",
                    &format!("remoteip={}", ip_owned),
                    "enable=yes",
                ],
            );
            if !in_ok {
                let _ = delete_rule_if_present(&netsh, &rule_out);
                return PolicyResult {
                    success: false,
                    message: format!(
                        "Error al bloquear entrada desde {} (se revirtió la regla saliente)",
                        ip_owned
                    ),
                };
            }

            PolicyResult {
                success: true,
                message: format!("Windows Firewall: tráfico bloqueado hacia {}", ip_owned),
            }
        } else {
            let ok_out = delete_rule_if_present(&netsh, &rule_out);
            let ok_in = delete_rule_if_present(&netsh, &rule_in);
            PolicyResult {
                success: ok_out && ok_in,
                message: if ok_out && ok_in {
                    format!("Windows Firewall: tráfico restaurado para {}", ip_owned)
                } else {
                    format!("Error al desbloquear {} en Windows Firewall", ip_owned)
                },
            }
        }
    })
    .await
    .map_err(|e| e.to_string())
}

fn rule_exists(netsh: &Path, rule_name: &str) -> bool {
    run_netsh(netsh, &["advfirewall", "firewall", "show", "rule", &format!("name={}", rule_name)])
}

fn delete_rule_if_present(netsh: &Path, rule_name: &str) -> bool {
    if !rule_exists(netsh, rule_name) {
        return true;
    }
    let deleted = run_netsh(
        netsh,
        &["advfirewall", "firewall", "delete", "rule", &format!("name={}", rule_name)],
    );
    deleted && !rule_exists(netsh, rule_name)
}

fn run_netsh(netsh: &Path, args: &[&str]) -> bool {
    Command::new(netsh)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn trusted_powershell_path() -> Option<PathBuf> {
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let candidate = PathBuf::from(sys_root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

/// Reads active BLOCK rules from Windows Defender Firewall using locale-independent COM (`HNetCfg.FwPolicy2`).
/// Uses a static read-only script with zero dynamic arguments (immune to injection) and works without Admin.
pub async fn list_os_blocked_rules() -> Result<crate::models::OsFirewallRulesResponse, String> {
    let elevated = is_elevated();

    tokio::task::spawn_blocking(move || {
        use serde::Deserialize;
        use crate::models::{OsBlockedRule, OsFirewallRulesResponse};

        // Issue #7: UTF8Encoding($false) avoids UTF-8 BOM in Windows PowerShell 5.1
        const READ_RULES_SCRIPT: &str = r#"[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$fw = New-Object -ComObject HNetCfg.FwPolicy2
$list = New-Object System.Collections.ArrayList
foreach ($r in $fw.Rules) {
  if ($r.Enabled -and $r.Action -eq 0) {
    $null = $list.Add([pscustomobject]@{
      name = [string]$r.Name
      dir = [int]$r.Direction
      app = [string]$r.ApplicationName
      remote = [string]$r.RemoteAddresses
      proto = [int]$r.Protocol
      enabled = [bool]$r.Enabled
    })
  }
}
ConvertTo-Json -InputObject @($list) -Compress -Depth 2"#;

        #[derive(Deserialize)]
        struct RawWinRule {
            name: String,
            dir: i32,
            app: String,
            remote: String,
            proto: i32,
            enabled: bool,
        }

        let Some(ps) = trusted_powershell_path() else {
            return OsFirewallRulesResponse {
                supported: false,
                platform: "windows".to_string(),
                rules: vec![],
                message: Some("No se encontró Windows PowerShell en System32.".to_string()),
            };
        };

        let output = match Command::new(ps)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                READ_RULES_SCRIPT,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                return OsFirewallRulesResponse {
                    supported: true,
                    platform: "windows".to_string(),
                    rules: vec![],
                    message: Some(format!("No se pudieron consultar las reglas de Windows Firewall: {}", e)),
                };
            }
        };

        if !output.status.success() {
            return OsFirewallRulesResponse {
                supported: true,
                platform: "windows".to_string(),
                rules: vec![],
                message: Some("Windows Firewall no devolvió reglas (verifica el servicio MpsSvc).".to_string()),
            };
        }

        let stdout_raw = String::from_utf8_lossy(&output.stdout);
        let stdout_trimmed = stdout_raw.trim().trim_start_matches('\u{FEFF}').trim().to_string();
        if stdout_trimmed.is_empty() {
            return OsFirewallRulesResponse {
                supported: true,
                platform: "windows".to_string(),
                rules: vec![],
                message: Some("No hay reglas de bloqueo activas en Windows Firewall.".to_string()),
            };
        }

        let raw_rules: Vec<RawWinRule> = match serde_json::from_str(&stdout_trimmed) {
            Ok(parsed) => parsed,
            Err(e) => {
                return OsFirewallRulesResponse {
                    supported: true,
                    platform: "windows".to_string(),
                    rules: vec![],
                    message: Some(format!(
                        "Error al interpretar la respuesta de Windows Firewall ({}).",
                        e
                    )),
                };
            }
        };
        let mut rules: Vec<OsBlockedRule> = raw_rules
            .into_iter()
            .enumerate()
            .map(|(idx, r)| {
                let is_netpulse = r.name.starts_with("NetPulse_");
                let direction = match r.dir {
                    1 => "inbound",
                    2 => "outbound",
                    _ => "both",
                };
                let protocol = match r.proto {
                    6 => "TCP",
                    17 => "UDP",
                    1 => "ICMPv4",
                    58 => "ICMPv6",
                    256 => "ANY",
                    _ => "OTHER",
                };
                let app_opt = if r.app.trim().is_empty() {
                    None
                } else {
                    Some(r.app.trim().to_string())
                };
                let remote_opt = if r.remote.trim().is_empty() || r.remote.trim() == "*" {
                    None
                } else {
                    Some(r.remote.trim().to_string())
                };
                OsBlockedRule {
                    id: format!("win-rule-{}-{}", idx, fnv1a_hex(&r.name)),
                    name: r.name,
                    direction: direction.to_string(),
                    program: app_opt,
                    remote_addresses: remote_opt,
                    protocol: protocol.to_string(),
                    enabled: r.enabled,
                    source: if is_netpulse { "netpulse" } else { "system" }.to_string(),
                    can_remove: is_netpulse && elevated,
                }
            })
            .collect();

        // Sort NetPulse rules first, then alphabetically
        rules.sort_by(|a, b| {
            let a_np = a.source == "netpulse";
            let b_np = b.source == "netpulse";
            b_np.cmp(&a_np).then(a.name.cmp(&b.name))
        });

        let total = rules.len();
        OsFirewallRulesResponse {
            supported: true,
            platform: "windows".to_string(),
            rules,
            message: Some(format!(
                "{} reglas de bloqueo activas leídas desde Windows Defender Firewall.",
                total
            )),
        }
    })
    .await
    .map_err(|e| e.to_string())
}

/// Safely removes ONLY rules created by NetPulse (`NetPulse_*`) with strict character validation.
pub async fn remove_netpulse_rule(rule_name: &str) -> Result<PolicyResult, String> {
    if !is_elevated() {
        return Ok(PolicyResult {
            success: false,
            message: "Ejecuta NetPulse como Administrador para eliminar reglas de Windows Firewall."
                .to_string(),
        });
    }

    let trimmed = rule_name.trim().to_string();
    let valid_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !trimmed.starts_with("NetPulse_") || !valid_chars || trimmed.len() > 128 {
        return Ok(PolicyResult {
            success: false,
            message: "Por seguridad, solo se pueden eliminar reglas creadas por NetPulse (prefijo NetPulse_)."
                .to_string(),
        });
    }

    tokio::task::spawn_blocking(move || {
        let Some(netsh) = trusted_netsh_path() else {
            return PolicyResult {
                success: false,
                message: "No se encontró %SystemRoot%\\System32\\netsh.exe.".to_string(),
            };
        };

        let ok_main = delete_rule_if_present(&netsh, &trimmed);
        // Clean up sibling OUT/IN pair created by NetPulse so no half-blocked rule stays orphaned
        let sibling = if let Some(prefix) = trimmed.strip_suffix("_OUT") {
            Some(format!("{}_IN", prefix))
        } else if let Some(prefix) = trimmed.strip_suffix("_IN") {
            Some(format!("{}_OUT", prefix))
        } else {
            None
        };
        let ok_sibling = sibling
            .as_deref()
            .map(|sib| delete_rule_if_present(&netsh, sib))
            .unwrap_or(true);

        let ok = ok_main && ok_sibling;
        PolicyResult {
            success: ok,
            message: if ok {
                format!("Regla eliminada de Windows Firewall: {}", trimmed)
            } else {
                format!("No se pudo eliminar la regla {} en Windows Firewall.", trimmed)
            },
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_exe_rejects_unc_relative_env_and_control_chars() {
        assert!(validate_local_exe_path(r"\\evil-server\share\app.exe").is_err());
        assert!(validate_local_exe_path(r"relative\app.exe").is_err());
        assert!(validate_local_exe_path(r"C:\Users\%USERNAME%\app.exe").is_err());
        assert!(validate_local_exe_path("C:\\app.exe\n").is_err());
        assert!(validate_local_exe_path(r#"C:\bad"quote\app.exe"#).is_err());
    }

    #[test]
    fn validate_exe_rejects_critical_windows_system_binaries() {
        assert!(validate_local_exe_path(r"C:\Windows\System32\svchost.exe").is_err());
        assert!(validate_local_exe_path(r"C:\Windows\System32\lsass.exe").is_err());
        assert!(validate_local_exe_path(r"C:\Windows\System32\netsh.exe").is_err());
        assert!(validate_local_exe_path(r"C:\Windows\System32\cmd.exe").is_err());
    }

    #[test]
    fn fnv1a_matches_shared_firewall_hash() {
        assert_eq!(
            fnv1a_hex(r"C:\Apps\Demo.exe"),
            crate::collectors::firewall::rule_hash_hex(r"c:\apps\demo.exe")
        );
    }
}
