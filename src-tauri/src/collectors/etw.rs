//! Real-time Windows ETW Network Tracer (`EVENT_TRACE_FLAG_NETWORK_TCPIP` via `EVENT_TRACE_SYSTEM_LOGGER_MODE`)
//! with cross-platform bounds-checked MOF payload parsing and unit tests.
//!
//! When elevated on Windows, captures kernel-level `TcpIp` and `UdpIp` Send/Recv events directly
//! in a dedicated non-conflicting session (`NetPulseEtwNet`) — delivering exact per-socket `rxBps`/`txBps`
//! without disk I/O contamination AND real remote endpoints for Windows UDP (QUIC, DNS, VoIP, games).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use crate::collectors::geoip;
use crate::models::TransportProtocol;

const MAX_FLOWS_PER_TICK: usize = 4096;

/// Aggregated per-socket flow key emitted by the ETW consumer within a 1 Hz tick.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EtwFlowKey {
    pub pid: u32,
    pub protocol: TransportProtocol,
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_port: u16,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EtwFlowBytes {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtwNetSample {
    pub pid: u32,
    pub protocol: TransportProtocol,
    pub local_ip: IpAddr,
    pub remote_ip: IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
    pub bytes: u64,
    pub is_tx: bool,
}

static ETW_ACTIVE: AtomicBool = AtomicBool::new(false);
static ETW_ACCUM: OnceLock<Mutex<HashMap<EtwFlowKey, EtwFlowBytes>>> = OnceLock::new();
static LOCAL_IP_HINT: OnceLock<Mutex<Option<IpAddr>>> = OnceLock::new();

fn accum_map() -> &'static Mutex<HashMap<EtwFlowKey, EtwFlowBytes>> {
    ETW_ACCUM.get_or_init(|| Mutex::new(HashMap::with_capacity(256)))
}

fn local_hint_lock() -> &'static Mutex<Option<IpAddr>> {
    LOCAL_IP_HINT.get_or_init(|| Mutex::new(None))
}

pub fn is_active() -> bool {
    ETW_ACTIVE.load(Ordering::Relaxed)
}

/// Records a parsed ETW sample into the bounded per-tick map (never grows beyond `MAX_FLOWS_PER_TICK`).
pub fn record_sample(sample: EtwNetSample) {
    let Ok(mut map) = accum_map().lock() else {
        return;
    };
    let key = EtwFlowKey {
        pid: sample.pid,
        protocol: sample.protocol,
        remote_ip: sample.remote_ip.to_string(),
        remote_port: sample.remote_port,
        local_port: sample.local_port,
    };
    if !map.contains_key(&key) && map.len() >= MAX_FLOWS_PER_TICK {
        return;
    }
    let entry = map.entry(key).or_default();
    if sample.is_tx {
        entry.tx_bytes = entry.tx_bytes.saturating_add(sample.bytes);
    } else {
        entry.rx_bytes = entry.rx_bytes.saturating_add(sample.bytes);
    }
}

/// Drains all ETW network byte totals accumulated since the previous 1 Hz tick.
pub fn drain_tick_flows() -> HashMap<EtwFlowKey, EtwFlowBytes> {
    let Ok(mut map) = accum_map().lock() else {
        return HashMap::new();
    };
    std::mem::take(&mut *map)
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Disambiguates `(local_ip, local_port, remote_ip, remote_port)` cleanly across both Windows MOF
/// `TcpIp_TypeGroup1/2` / `UdpIp_TypeGroup1/2` conventions and standard packet-direction headers.
fn resolve_endpoints(
    is_tx: bool,
    saddr: IpAddr,
    sport: u16,
    daddr: IpAddr,
    dport: u16,
    local_hint: Option<IpAddr>,
) -> (IpAddr, u16, IpAddr, u16) {
    if is_tx {
        if let Some(local) = local_hint {
            if daddr == local && saddr != local {
                return (daddr, dport, saddr, sport);
            }
        }
        return (saddr, sport, daddr, dport);
    }

    // Recv event: Windows kernel MOF sometimes puts local in `saddr` and remote in `daddr`,
    // whereas packet-header order puts remote sender in `saddr` and local receiver in `daddr`.
    if let Some(local) = local_hint {
        if saddr == local && daddr != local {
            return (saddr, sport, daddr, dport);
        }
        if daddr == local && saddr != local {
            return (daddr, dport, saddr, sport);
        }
    }

    let s_priv = geoip::is_private_or_local_ip(&saddr.to_string());
    let d_priv = geoip::is_private_or_local_ip(&daddr.to_string());
    if s_priv && !d_priv {
        return (saddr, sport, daddr, dport);
    }
    if d_priv && !s_priv {
        return (daddr, dport, saddr, sport);
    }

    // Default for Recv when both are LAN/public: source is sender (remote), dest is local
    (daddr, dport, saddr, sport)
}

/// Pure-Rust bounds-checked decoder for Windows Kernel ETW `TcpIp` and `UdpIp` MOF payloads:
/// - IPv4 (`TcpIp_SendIPV4` / `TcpIp_TypeGroup1` / `UdpIp_TypeGroup1`):
///   `opcode 10` = Send (TX), `opcode 11` = Recv (RX), minimum 20 bytes:
///   `[0..4] PID (u32 NE)`, `[4..8] size (u32 NE)`, `[8..12] daddr`, `[12..16] saddr`,
///   `[16..18] dport (u16 BE)`, `[18..20] sport (u16 BE)`.
/// - IPv6 (`TcpIp_SendIPV6` / `TcpIp_TypeGroup2` / `UdpIp_TypeGroup2`):
///   `opcode 26` = Send (TX), `opcode 27` = Recv (RX), minimum 44 bytes:
///   `[0..4] PID (u32 NE)`, `[4..8] size (u32 NE)`, `[8..24] daddr`, `[24..40] saddr`,
///   `[40..42] dport (u16 BE)`, `[42..44] sport (u16 BE)`.
pub fn parse_etw_network_payload(
    is_udp: bool,
    opcode: u8,
    payload: &[u8],
    local_hint: Option<IpAddr>,
) -> Option<EtwNetSample> {
    let (is_v6, is_tx) = match opcode {
        10 => (false, true),  // SendIPV4
        11 => (false, false), // RecvIPV4
        26 => (true, true),   // SendIPV6
        27 => (true, false),  // RecvIPV6
        _ => return None,
    };

    let (pid, size, daddr, saddr, dport, sport) = if !is_v6 {
        if payload.len() < 20 {
            return None;
        }
        let pid = u32::from_ne_bytes(payload[0..4].try_into().ok()?);
        let size = u32::from_ne_bytes(payload[4..8].try_into().ok()?) as u64;
        let daddr = IpAddr::V4(Ipv4Addr::new(payload[8], payload[9], payload[10], payload[11]));
        let saddr = IpAddr::V4(Ipv4Addr::new(
            payload[12],
            payload[13],
            payload[14],
            payload[15],
        ));
        let dport = u16::from_be_bytes([payload[16], payload[17]]);
        let sport = u16::from_be_bytes([payload[18], payload[19]]);
        (pid, size, daddr, saddr, dport, sport)
    } else {
        if payload.len() < 44 {
            return None;
        }
        let pid = u32::from_ne_bytes(payload[0..4].try_into().ok()?);
        let size = u32::from_ne_bytes(payload[4..8].try_into().ok()?) as u64;
        let d_raw: [u8; 16] = payload[8..24].try_into().ok()?;
        let s_raw: [u8; 16] = payload[24..40].try_into().ok()?;
        let daddr = normalize_ip(IpAddr::V6(Ipv6Addr::from(d_raw)));
        let saddr = normalize_ip(IpAddr::V6(Ipv6Addr::from(s_raw)));
        let dport = u16::from_be_bytes([payload[40], payload[41]]);
        let sport = u16::from_be_bytes([payload[42], payload[43]]);
        (pid, size, daddr, saddr, dport, sport)
    };

    if size == 0 {
        return None;
    }

    let (local_ip, local_port, remote_ip, remote_port) =
        resolve_endpoints(is_tx, saddr, sport, daddr, dport, local_hint);

    if remote_ip.is_loopback() || remote_ip.is_unspecified() || remote_port == 0 {
        return None;
    }

    let protocol = if is_udp {
        if remote_port == 443 {
            TransportProtocol::Quic
        } else {
            TransportProtocol::Udp
        }
    } else {
        TransportProtocol::Tcp
    };

    Some(EtwNetSample {
        pid,
        protocol,
        local_ip,
        remote_ip,
        local_port,
        remote_port,
        bytes: size,
        is_tx,
    })
}

#[cfg(not(target_os = "windows"))]
pub fn start_session_if_elevated(_local_ip_hint: &str) -> bool {
    false
}

#[cfg(not(target_os = "windows"))]
pub fn stop_session_sync() {
    ETW_ACTIVE.store(false, Ordering::SeqCst);
}

#[cfg(target_os = "windows")]
mod win_impl {
    use super::*;
    use std::mem::size_of;
    use std::sync::atomic::AtomicU64;
    use windows::core::{GUID, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
    use windows::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
        EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG_NETWORK_TCPIP,
        EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
        EVENT_TRACE_SYSTEM_LOGGER_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
        PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
    };

    const SESSION_NAME: &str = "NetPulseEtwNet";
    const INVALID_TRACE_HANDLE_VALUE: u64 = u64::MAX;

    // Dedicated session GUID for NetPulse's system logger (never collides with NT Kernel Logger)
    const NETPULSE_SESSION_GUID: GUID = GUID::from_u128(0x6e657470_756c_4e65_9750_756c73654554);
    // Standard Microsoft Windows Kernel ETW Network provider GUIDs
    const TCPIP_PROVIDER_GUID: GUID = GUID::from_u128(0x9a280ac0_c8e0_11d1_84e2_00c04fb998a2);
    const UDPIP_PROVIDER_GUID: GUID = GUID::from_u128(0xbf3a50c5_a9c9_4988_a005_2df0b7c80f80);

    static CONSUMER_HANDLE: AtomicU64 = AtomicU64::new(INVALID_TRACE_HANDLE_VALUE);

    fn encode_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Allocates an 8-byte aligned `EVENT_TRACE_PROPERTIES` buffer with generous trailing space for LoggerName + LogFileName.
    fn build_trace_properties_buf() -> (Vec<u64>, u32) {
        let props_size = size_of::<EVENT_TRACE_PROPERTIES>();
        let extra_bytes = 1024usize;
        let total_bytes = props_size + extra_bytes;
        let words = (total_bytes + 7) / 8;
        let mut buf = vec![0u64; words];

        unsafe {
            let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            (*props).Wnode.BufferSize = (words * 8) as u32;
            (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            (*props).Wnode.ClientContext = 1; // QPC clock
            (*props).Wnode.Guid = NETPULSE_SESSION_GUID;
            (*props).BufferSize = 64; // 64 KB buffers
            (*props).MinimumBuffers = 4;
            (*props).MaximumBuffers = 16;
            (*props).FlushTimer = 1; // Flush every 1s to align with 1 Hz engine
            (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
            (*props).EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
            (*props).LoggerNameOffset = props_size as u32;
        }
        (buf, (words * 8) as u32)
    }

    unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
        if record.is_null() {
            return;
        }
        // Catch any unexpected panic so unwinding NEVER crosses the Win32 FFI boundary
        let _ = std::panic::catch_unwind(|| {
            let rec = &*record;
            let guid = rec.EventHeader.ProviderId;
            let is_udp = if guid == TCPIP_PROVIDER_GUID {
                false
            } else if guid == UDPIP_PROVIDER_GUID {
                true
            } else {
                return;
            };

            let data_len = rec.UserDataLength as usize;
            if rec.UserData.is_null() || data_len < 20 {
                return;
            }
            let payload = std::slice::from_raw_parts(rec.UserData as *const u8, data_len);
            let opcode = rec.EventHeader.EventDescriptor.Opcode;
            let local_hint = local_hint_lock().lock().ok().and_then(|g| *g);

            if let Some(mut sample) = parse_etw_network_payload(is_udp, opcode, payload, local_hint) {
                // Fallback to EventHeader.ProcessId when MOF payload reports PID 0
                if sample.pid == 0 && rec.EventHeader.ProcessId != 0 && rec.EventHeader.ProcessId != u32::MAX {
                    sample.pid = rec.EventHeader.ProcessId;
                }
                record_sample(sample);
            }
        });
    }

    pub fn stop_session_sync() {
        ETW_ACTIVE.store(false, Ordering::SeqCst);
        let wide_name = encode_wide(SESSION_NAME);
        let (mut buf, _) = build_trace_properties_buf();

        unsafe {
            let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            let _ = ControlTraceW(
                CONTROLTRACE_HANDLE::default(),
                PCWSTR(wide_name.as_ptr()),
                props,
                EVENT_TRACE_CONTROL_STOP,
            );
            let raw_handle = CONSUMER_HANDLE.swap(INVALID_TRACE_HANDLE_VALUE, Ordering::SeqCst);
            if raw_handle != INVALID_TRACE_HANDLE_VALUE {
                let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: raw_handle });
            }
        }
    }

    pub fn start_session_if_elevated(local_ip_hint: &str) -> bool {
        if !crate::collectors::windows::is_elevated() {
            return false;
        }
        if ETW_ACTIVE.load(Ordering::SeqCst) {
            return true;
        }

        if let Ok(ip) = local_ip_hint.trim().parse::<IpAddr>() {
            if let Ok(mut guard) = local_hint_lock().lock() {
                *guard = Some(normalize_ip(ip));
            }
        }

        // Clean up any stale NetPulseEtwNet session left from a previous abnormal termination
        stop_session_sync();

        let wide_name = encode_wide(SESSION_NAME);
        let (mut buf, _) = build_trace_properties_buf();
        let mut session_handle = CONTROLTRACE_HANDLE::default();

        let start_status = unsafe {
            let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            StartTraceW(&mut session_handle, PCWSTR(wide_name.as_ptr()), props)
        };

        if start_status == ERROR_ALREADY_EXISTS {
            stop_session_sync();
            let (mut retry_buf, _) = build_trace_properties_buf();
            let retry_status = unsafe {
                let props = retry_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
                StartTraceW(&mut session_handle, PCWSTR(wide_name.as_ptr()), props)
            };
            if retry_status != ERROR_SUCCESS {
                crate::collectors::record_warning(format!(
                    "Windows ETW StartTraceW falló tras reintento (código {}). Usando estimación NIC + I/O.",
                    retry_status.0
                ));
                return false;
            }
        } else if start_status != ERROR_SUCCESS {
            crate::collectors::record_warning(format!(
                "Windows ETW StartTraceW no disponible (código {}). Usando estimación NIC + I/O.",
                start_status.0
            ));
            return false;
        }

        // Open real-time ETW consumer handle
        let mut wide_logger = encode_wide(SESSION_NAME);
        let mut logfile = EVENT_TRACE_LOGFILEW::default();
        logfile.LoggerName = PWSTR(wide_logger.as_mut_ptr());
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(event_record_callback);

        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == INVALID_TRACE_HANDLE_VALUE {
            stop_session_sync();
            crate::collectors::record_warning(
                "Windows ETW OpenTraceW falló. Usando estimación NIC + I/O.",
            );
            return false;
        }

        CONSUMER_HANDLE.store(trace_handle.Value, Ordering::SeqCst);
        ETW_ACTIVE.store(true, Ordering::SeqCst);

        // Run blocking ProcessTrace on a dedicated OS thread until stop_session_sync() stops the session
        let spawned = std::thread::Builder::new()
            .name("netpulse-etw-consumer".to_string())
            .spawn(move || {
                let handles = [trace_handle];
                unsafe {
                    let _ = ProcessTrace(&handles, None, None);
                }
                ETW_ACTIVE.store(false, Ordering::SeqCst);
                let prev = CONSUMER_HANDLE.swap(INVALID_TRACE_HANDLE_VALUE, Ordering::SeqCst);
                if prev != INVALID_TRACE_HANDLE_VALUE {
                    unsafe {
                        let _ = CloseTrace(PROCESSTRACE_HANDLE { Value: prev });
                    }
                }
            });

        if spawned.is_err() {
            stop_session_sync();
            return false;
        }

        true
    }
}

#[cfg(target_os = "windows")]
pub use win_impl::{start_session_if_elevated, stop_session_sync};

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_payload(
        pid: u32,
        size: u32,
        daddr: [u8; 4],
        saddr: [u8; 4],
        dport: u16,
        sport: u16,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(20);
        buf.extend_from_slice(&pid.to_ne_bytes());
        buf.extend_from_slice(&size.to_ne_bytes());
        buf.extend_from_slice(&daddr);
        buf.extend_from_slice(&saddr);
        buf.extend_from_slice(&dport.to_be_bytes());
        buf.extend_from_slice(&sport.to_be_bytes());
        buf
    }

    fn build_ipv6_payload(
        pid: u32,
        size: u32,
        daddr: [u8; 16],
        saddr: [u8; 16],
        dport: u16,
        sport: u16,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(44);
        buf.extend_from_slice(&pid.to_ne_bytes());
        buf.extend_from_slice(&size.to_ne_bytes());
        buf.extend_from_slice(&daddr);
        buf.extend_from_slice(&saddr);
        buf.extend_from_slice(&dport.to_be_bytes());
        buf.extend_from_slice(&sport.to_be_bytes());
        buf
    }

    #[test]
    fn parses_tcp_ipv4_send_and_recv_accurately() {
        let local_hint = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)));
        let tx_buf = build_ipv4_payload(4242, 1460, [1, 1, 1, 1], [192, 168, 1, 50], 443, 55100);
        let tx = parse_etw_network_payload(false, 10, &tx_buf, local_hint).expect("valid TX");
        assert!(tx.is_tx);
        assert_eq!(tx.pid, 4242);
        assert_eq!(tx.bytes, 1460);
        assert_eq!(tx.protocol, TransportProtocol::Tcp);
        assert_eq!(tx.remote_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(tx.remote_port, 443);
        assert_eq!(tx.local_port, 55100);

        // Recv with packet-header order (saddr=remote, daddr=local)
        let rx_buf = build_ipv4_payload(4242, 8192, [192, 168, 1, 50], [1, 1, 1, 1], 55100, 443);
        let rx = parse_etw_network_payload(false, 11, &rx_buf, local_hint).expect("valid RX");
        assert!(!rx.is_tx);
        assert_eq!(rx.bytes, 8192);
        assert_eq!(rx.remote_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(rx.remote_port, 443);

        // Recv with Windows MOF order (daddr=remote, saddr=local)
        let rx_mof = build_ipv4_payload(4242, 4096, [1, 1, 1, 1], [192, 168, 1, 50], 443, 55100);
        let rx2 = parse_etw_network_payload(false, 11, &rx_mof, local_hint).expect("valid MOF RX");
        assert_eq!(rx2.remote_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(rx2.remote_port, 443);
    }

    #[test]
    fn parses_udp_quic_and_ipv6_mapped_addresses() {
        let local_hint = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
        let quic_buf = build_ipv4_payload(999, 1200, [8, 8, 8, 8], [10, 0, 0, 5], 443, 60001);
        let q = parse_etw_network_payload(true, 10, &quic_buf, local_hint).expect("valid QUIC");
        assert_eq!(q.protocol, TransportProtocol::Quic);

        let v6_remote = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let v6_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let v6_buf = build_ipv6_payload(
            777,
            2048,
            v6_remote.octets(),
            v6_local.octets(),
            53,
            51234,
        );
        let u6 = parse_etw_network_payload(true, 26, &v6_buf, None).expect("valid UDP v6");
        assert_eq!(u6.protocol, TransportProtocol::Udp);
        assert_eq!(u6.remote_ip, IpAddr::V6(v6_remote));
        assert_eq!(u6.remote_port, 53);

        // IPv4-mapped IPv6 unwraps to clean IPv4
        let mapped_remote = Ipv4Addr::new(9, 9, 9, 9).to_ipv6_mapped();
        let mapped_local = Ipv4Addr::new(10, 0, 0, 5).to_ipv6_mapped();
        let mapped_buf = build_ipv6_payload(
            888,
            512,
            mapped_remote.octets(),
            mapped_local.octets(),
            53,
            51235,
        );
        let m = parse_etw_network_payload(true, 26, &mapped_buf, local_hint).expect("mapped v4");
        assert_eq!(m.remote_ip, IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)));
    }

    #[test]
    fn rejects_truncated_loopback_zero_size_and_unknown_opcodes() {
        assert!(parse_etw_network_payload(false, 10, &[0u8; 19], None).is_none());
        assert!(parse_etw_network_payload(false, 26, &[0u8; 43], None).is_none());
        assert!(parse_etw_network_payload(false, 99, &[0u8; 64], None).is_none());

        let loopback = build_ipv4_payload(100, 500, [127, 0, 0, 1], [127, 0, 0, 1], 443, 50000);
        assert!(parse_etw_network_payload(false, 10, &loopback, None).is_none());

        let zero_size = build_ipv4_payload(100, 0, [1, 1, 1, 1], [192, 168, 1, 5], 443, 50000);
        assert!(parse_etw_network_payload(false, 10, &zero_size, None).is_none());

        let zero_port = build_ipv4_payload(100, 500, [1, 1, 1, 1], [192, 168, 1, 5], 0, 50000);
        assert!(parse_etw_network_payload(false, 10, &zero_port, None).is_none());
    }
}
