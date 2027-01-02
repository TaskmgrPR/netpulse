//! Hardened native Windows telemetry & firewall collector (Win32 IP Helper IPv4/IPv6 + Native COM Firewall API).

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use windows::core::{Interface, BSTR, HRESULT, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR, RPC_E_CHANGED_MODE, S_FALSE, S_OK,
    VARIANT_TRUE,
};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetBestInterface, GetExtendedTcpTable, GetExtendedUdpTable, GetIfTable2,
    GetIpForwardTable, GetIpNetTable, MIB_IF_TABLE2, MIB_IPFORWARDROW, MIB_IPFORWARDTABLE,
    MIB_IPNETROW_LH, MIB_IPNETTABLE, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NetFwPolicy2, NetFwRule, NET_FW_ACTION_BLOCK,
    NET_FW_IP_PROTOCOL_ANY, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIRECTION, NET_FW_RULE_DIR_IN,
    NET_FW_RULE_DIR_OUT,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IDispatch, CLSCTX_ALL, COINIT_MULTITHREADED,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessIoCounters, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, IO_COUNTERS, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::Variant::VARIANT;

use crate::collectors::oui;
use crate::collectors::types::{
    detect_local_ip_fallback, HostIdentity, InterfaceCounters, RawProcessInfo, RawSocket,
};
use crate::models::{
    ConnectionState, FirewallPolicy, LanDeviceNode, LanScanResult, PolicyResult, TransportProtocol,
};

const MAX_FFI_RETRIES: usize = 4;
const HRESULT_FILE_NOT_FOUND: HRESULT = HRESULT(0x8007_0002u32 as i32);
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
                "Windows GetExtendedTcpTable (IPv6) devolvió código {}.",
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

/// RAII guard for COM apartment initialization (handles `S_OK`, `S_FALSE`, and `RPC_E_CHANGED_MODE`).
struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init_mta() -> Result<Self, String> {
        unsafe {
            let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
            if hr == S_OK || hr == S_FALSE {
                Ok(Self {
                    should_uninit: true,
                })
            } else if hr == RPC_E_CHANGED_MODE {
                // Thread is already initialized (e.g. STA); safe to invoke COM without calling CoUninitialize.
                Ok(Self {
                    should_uninit: false,
                })
            } else {
                Err(format!(
                    "CoInitializeEx falló al inicializar COM (0x{:08X}).",
                    hr.0 as u32
                ))
            }
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// Opens the native Windows Defender Firewall COM policy rules collection (`INetFwPolicy2::Rules`).
/// Zero external subprocesses (`netsh.exe` / `powershell.exe`) are ever spawned.
fn open_fw_rules() -> Result<(ComGuard, INetFwRules), String> {
    let guard = ComGuard::init_mta()?;
    unsafe {
        let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL)
            .map_err(|e| format!("No se pudo abrir INetFwPolicy2 (Windows Firewall COM): {}", e))?;
        let rules = policy
            .Rules()
            .map_err(|e| format!("No se pudo obtener la colección INetFwRules: {}", e))?;
        Ok((guard, rules))
    }
}

/// Deletes every Windows Firewall rule matching `rule_name` via native COM (`INetFwRules::Remove`).
fn com_delete_rule_if_present(rules: &INetFwRules, rule_name: &str) -> Result<(), String> {
    let name_bstr = BSTR::from(rule_name);
    unsafe {
        for _ in 0..8 {
            match rules.Item(&name_bstr) {
                Ok(_) => {
                    rules.Remove(&name_bstr).map_err(|e| {
                        format!("COM Remove falló para regla '{}': {}", rule_name, e)
                    })?;
                }
                Err(e) if e.code() == HRESULT_FILE_NOT_FOUND => return Ok(()),
                Err(e) => {
                    return Err(format!(
                        "COM Item falló verificando regla '{}': {}",
                        rule_name, e
                    ))
                }
            }
        }
        match rules.Item(&name_bstr) {
            Err(e) if e.code() == HRESULT_FILE_NOT_FOUND => Ok(()),
            _ => Err(format!(
                "La regla '{}' persistió en Windows Firewall después de eliminarla.",
                rule_name
            )),
        }
    }
}

/// Creates a native Windows Defender Firewall BLOCK rule via COM (`INetFwRule` + `INetFwRules::Add`).
fn com_add_block_rule(
    rules: &INetFwRules,
    rule_name: &str,
    direction: NET_FW_RULE_DIRECTION,
    program: Option<&str>,
    remote_ip: Option<&str>,
) -> Result<(), String> {
    unsafe {
        let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_ALL)
            .map_err(|e| format!("No se pudo crear instancia INetFwRule: {}", e))?;

        rule.SetName(&BSTR::from(rule_name))
            .map_err(|e| format!("SetName falló: {}", e))?;
        rule.SetDescription(&BSTR::from("Managed by NetPulse (native COM Firewall API)"))
            .map_err(|e| format!("SetDescription falló: {}", e))?;
        rule.SetGrouping(&BSTR::from("NetPulse"))
            .map_err(|e| format!("SetGrouping falló: {}", e))?;
        rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)
            .map_err(|e| format!("SetProtocol falló: {}", e))?;
        rule.SetDirection(direction)
            .map_err(|e| format!("SetDirection falló: {}", e))?;
        rule.SetAction(NET_FW_ACTION_BLOCK)
            .map_err(|e| format!("SetAction falló: {}", e))?;
        rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
            .map_err(|e| format!("SetProfiles falló: {}", e))?;

        if let Some(prog) = program {
            rule.SetApplicationName(&BSTR::from(prog))
                .map_err(|e| format!("SetApplicationName falló: {}", e))?;
        }
        if let Some(ip) = remote_ip {
            rule.SetRemoteAddresses(&BSTR::from(ip))
                .map_err(|e| format!("SetRemoteAddresses falló: {}", e))?;
        }

        rule.SetEnabled(VARIANT_TRUE)
            .map_err(|e| format!("SetEnabled falló: {}", e))?;

        rules
            .Add(&rule)
            .map_err(|e| format!("INetFwRules::Add falló para '{}': {}", rule_name, e))?;
        Ok(())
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
        let validated_exe = match validate_local_exe_path(&exe_owned) {
            Ok(p) => p,
            Err(msg) => return PolicyResult { success: false, message: msg },
        };

        let (_com, rules) = match open_fw_rules() {
            Ok(pair) => pair,
            Err(msg) => return PolicyResult { success: false, message: msg },
        };

        let hash = fnv1a_hex(&validated_exe);
        let rule_out = format!("NetPulse_Block_App_{}_OUT", hash);
        let rule_in = format!("NetPulse_Block_App_{}_IN", hash);

        match policy {
            FirewallPolicy::Block => {
                let _ = com_delete_rule_if_present(&rules, &rule_out);
                let _ = com_delete_rule_if_present(&rules, &rule_in);

                if let Err(err) = com_add_block_rule(
                    &rules,
                    &rule_out,
                    NET_FW_RULE_DIR_OUT,
                    Some(&validated_exe),
                    None,
                ) {
                    return PolicyResult {
                        success: false,
                        message: format!(
                            "Error al crear regla saliente (COM) para {}: {}",
                            validated_exe, err
                        ),
                    };
                }

                if let Err(err) = com_add_block_rule(
                    &rules,
                    &rule_in,
                    NET_FW_RULE_DIR_IN,
                    Some(&validated_exe),
                    None,
                ) {
                    // Roll back outbound rule so firewall & UI never desync!
                    let _ = com_delete_rule_if_present(&rules, &rule_out);
                    return PolicyResult {
                        success: false,
                        message: format!(
                            "Error al crear regla entrante (COM, se revirtió la salida) para {}: {}",
                            validated_exe, err
                        ),
                    };
                }

                PolicyResult {
                    success: true,
                    message: format!("Windows Firewall (COM): bloqueado {}", validated_exe),
                }
            }
            FirewallPolicy::Allow => {
                let ok_out = com_delete_rule_if_present(&rules, &rule_out).is_ok();
                let ok_in = com_delete_rule_if_present(&rules, &rule_in).is_ok();
                // Issue #14: Also clean up legacy v0.3.1 rules hashed from the non-canonical path if different
                let raw_hash = fnv1a_hex(exe_owned.trim());
                let mut ok_legacy = true;
                if raw_hash != hash {
                    let legacy_out = format!("NetPulse_Block_App_{}_OUT", raw_hash);
                    let legacy_in = format!("NetPulse_Block_App_{}_IN", raw_hash);
                    ok_legacy = com_delete_rule_if_present(&rules, &legacy_out).is_ok()
                        && com_delete_rule_if_present(&rules, &legacy_in).is_ok();
                }
                PolicyResult {
                    success: ok_out && ok_in && ok_legacy,
                    message: if ok_out && ok_in && ok_legacy {
                        format!(
                            "Windows Firewall (COM): tráfico permitido nuevamente para {}",
                            validated_exe
                        )
                    } else {
                        format!(
                            "Error al eliminar una regla de Windows Firewall (COM) para {}",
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
        let (_com, rules) = match open_fw_rules() {
            Ok(pair) => pair,
            Err(msg) => return PolicyResult { success: false, message: msg },
        };

        if blocked {
            let _ = com_delete_rule_if_present(&rules, &rule_out);
            let _ = com_delete_rule_if_present(&rules, &rule_in);

            if let Err(err) = com_add_block_rule(
                &rules,
                &rule_out,
                NET_FW_RULE_DIR_OUT,
                None,
                Some(&ip_owned),
            ) {
                return PolicyResult {
                    success: false,
                    message: format!(
                        "Error al bloquear salida hacia {} en Windows Firewall (COM): {}",
                        ip_owned, err
                    ),
                };
            }

            if let Err(err) = com_add_block_rule(
                &rules,
                &rule_in,
                NET_FW_RULE_DIR_IN,
                None,
                Some(&ip_owned),
            ) {
                let _ = com_delete_rule_if_present(&rules, &rule_out);
                return PolicyResult {
                    success: false,
                    message: format!(
                        "Error al bloquear entrada desde {} (se revirtió la salida): {}",
                        ip_owned, err
                    ),
                };
            }

            PolicyResult {
                success: true,
                message: format!("Windows Firewall (COM): tráfico bloqueado hacia {}", ip_owned),
            }
        } else {
            let ok_out = com_delete_rule_if_present(&rules, &rule_out).is_ok();
            let ok_in = com_delete_rule_if_present(&rules, &rule_in).is_ok();
            PolicyResult {
                success: ok_out && ok_in,
                message: if ok_out && ok_in {
                    format!("Windows Firewall (COM): tráfico restaurado para {}", ip_owned)
                } else {
                    format!("Error al desbloquear {} en Windows Firewall (COM)", ip_owned)
                },
            }
        }
    })
    .await
    .map_err(|e| e.to_string())
}

/// Reads active BLOCK rules directly from Windows Defender Firewall via native COM (`INetFwPolicy2` + `IEnumVARIANT`).
/// Zero child processes (`powershell.exe` / `netsh.exe`), locale-independent, and works even without Admin privileges.
pub async fn list_os_blocked_rules() -> Result<crate::models::OsFirewallRulesResponse, String> {
    let elevated = is_elevated();

    tokio::task::spawn_blocking(move || {
        use crate::models::{OsBlockedRule, OsFirewallRulesResponse};

        let (_com, fw_rules) = match open_fw_rules() {
            Ok(pair) => pair,
            Err(msg) => {
                crate::collectors::record_warning(msg.clone());
                return OsFirewallRulesResponse {
                    supported: true,
                    platform: "windows".to_string(),
                    rules: vec![],
                    message: Some(msg),
                };
            }
        };

        let enumerator: IEnumVARIANT = match unsafe { fw_rules._NewEnum() }
            .and_then(|unk| unk.cast::<IEnumVARIANT>())
        {
            Ok(e) => e,
            Err(err) => {
                let msg = format!(
                    "No se pudo enumerar las reglas de Windows Firewall (COM): {}",
                    err
                );
                crate::collectors::record_warning(msg.clone());
                return OsFirewallRulesResponse {
                    supported: true,
                    platform: "windows".to_string(),
                    rules: vec![],
                    message: Some(msg),
                };
            }
        };

        let mut rules: Vec<OsBlockedRule> = Vec::new();
        let mut idx: usize = 0;

        loop {
            let mut var = VARIANT::default();
            let mut fetched: u32 = 0;
            let hr = unsafe {
                enumerator.Next(
                    std::slice::from_mut(&mut var),
                    &mut fetched as *mut u32,
                )
            };
            if hr.is_err() || fetched == 0 {
                break;
            }

            let Ok(disp) = IDispatch::try_from(&var) else {
                continue;
            };
            let Ok(rule) = disp.cast::<INetFwRule>() else {
                continue;
            };

            unsafe {
                let enabled = rule.Enabled().map(|v| v == VARIANT_TRUE).unwrap_or(false);
                if !enabled {
                    continue;
                }
                let action = match rule.Action() {
                    Ok(a) => a,
                    Err(_) => continue,
                };
                if action != NET_FW_ACTION_BLOCK {
                    continue;
                }

                let name = rule
                    .Name()
                    .map(|b| b.to_string())
                    .unwrap_or_default();
                let dir_val = rule.Direction().map(|d| d.0).unwrap_or(0);
                let app_str = rule
                    .ApplicationName()
                    .map(|b| b.to_string())
                    .unwrap_or_default();
                let remote_str = rule
                    .RemoteAddresses()
                    .map(|b| b.to_string())
                    .unwrap_or_default();
                let proto_val = rule.Protocol().unwrap_or(256);

                let is_netpulse = name.starts_with("NetPulse_");
                let direction = match dir_val {
                    1 => "inbound",
                    2 => "outbound",
                    _ => "both",
                };
                let protocol = match proto_val {
                    6 => "TCP",
                    17 => "UDP",
                    1 => "ICMPv4",
                    58 => "ICMPv6",
                    256 => "ANY",
                    _ => "OTHER",
                };
                let app_opt = if app_str.trim().is_empty() {
                    None
                } else {
                    Some(app_str.trim().to_string())
                };
                let remote_opt = if remote_str.trim().is_empty() || remote_str.trim() == "*" {
                    None
                } else {
                    Some(remote_str.trim().to_string())
                };

                rules.push(OsBlockedRule {
                    id: format!("win-rule-{}-{}", idx, fnv1a_hex(&name)),
                    name,
                    direction: direction.to_string(),
                    program: app_opt,
                    remote_addresses: remote_opt,
                    protocol: protocol.to_string(),
                    enabled: true,
                    source: if is_netpulse { "netpulse" } else { "system" }.to_string(),
                    can_remove: is_netpulse && elevated,
                });
                idx += 1;
            }
        }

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
                "{} reglas de bloqueo activas leídas directamente vía Windows Firewall COM API.",
                total
            )),
        }
    })
    .await
    .map_err(|e| e.to_string())
}

/// Safely removes ONLY rules created by NetPulse (`NetPulse_*`) via native COM API with strict character validation.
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
        let (_com, rules) = match open_fw_rules() {
            Ok(pair) => pair,
            Err(msg) => return PolicyResult { success: false, message: msg },
        };

        let ok_main = com_delete_rule_if_present(&rules, &trimmed).is_ok();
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
            .map(|sib| com_delete_rule_if_present(&rules, sib).is_ok())
            .unwrap_or(true);

        let ok = ok_main && ok_sibling;
        PolicyResult {
            success: ok,
            message: if ok {
                format!("Regla eliminada de Windows Firewall (COM): {}", trimmed)
            } else {
                format!("No se pudo eliminar la regla {} en Windows Firewall (COM).", trimmed)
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
