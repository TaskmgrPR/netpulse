//! Cross-platform 1 Hz Live Telemetry Engine for NetPulse (Windows & Linux).
//!
//! Combines real OS sockets, process paths, real NIC byte counters, LAN ARP table,
//! async GeoIP/rDNS enrichment, firewall state, and real-time alert generation.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use crate::collectors;
use crate::collectors::geoip;
use crate::collectors::types::{friendly_app_name, infer_app_category};
use crate::models::{
    AppNode, BandwidthTotals, ConnectionEdge, ConnectionState, EngineMode, EngineStatus,
    FirewallPolicy, LanDeviceNode, LocalHostInfo, NetworkAlert, RemoteHostNode, TelemetrySnapshot,
    TrafficPoint, TransportProtocol,
};

pub struct TelemetryEngine {
    tick_count: u64,
    elevated: bool,
    etw_started: bool,
    host_identity: collectors::types::HostIdentity,
    prev_nic_name: Option<String>,
    prev_nic_rx: Option<u64>,
    prev_nic_tx: Option<u64>,
    last_tick_instant: Option<Instant>,
    prev_pid_io: HashMap<u32, (u64, u64)>,
    /// Short TTL cache of real remote UDP/QUIC endpoints captured via ETW so active datagram flows don't flicker.
    recent_etw_udp: HashMap<(u32, String, u16, TransportProtocol), (u16, u64)>,
    session_rx: u64,
    session_tx: u64,
    app_totals: HashMap<String, (u64, u64)>,
    app_first_seen: HashMap<String, u64>,
    host_totals: HashMap<String, (u64, u64)>,
    seen_apps: HashSet<String>,
    seen_lan_macs: HashSet<String>,
    last_spike_alert_ms: u64,
    cached_lan: Vec<LanDeviceNode>,
}

impl TelemetryEngine {
    pub fn new() -> Self {
        let elevated = collectors::is_elevated();
        let host_identity = collectors::get_host_identity();
        let etw_started = if elevated {
            collectors::etw::start_session_if_elevated(&host_identity.local_ip)
        } else {
            false
        };

        Self {
            tick_count: 0,
            elevated,
            etw_started,
            host_identity,
            prev_nic_name: None,
            prev_nic_rx: None,
            prev_nic_tx: None,
            last_tick_instant: None,
            prev_pid_io: HashMap::new(),
            recent_etw_udp: HashMap::new(),
            session_rx: 0,
            session_tx: 0,
            app_totals: HashMap::new(),
            app_first_seen: HashMap::new(),
            host_totals: HashMap::new(),
            seen_apps: HashSet::new(),
            seen_lan_macs: HashSet::new(),
            last_spike_alert_ms: 0,
            cached_lan: Vec::new(),
        }
    }

    pub fn engine_status(&self) -> EngineStatus {
        let mode = if self.elevated {
            EngineMode::Live
        } else {
            EngineMode::Partial
        };
        let etw_live = self.etw_started && collectors::etw::is_active();
        EngineStatus {
            engine_mode: mode,
            elevated: self.elevated,
            etw_active: etw_live,
            ip_helper_active: true,
            lan_scanner_active: true,
            geoip_loaded: geoip::has_mmdb_loaded(),
            firewall_ready: self.elevated,
            message: Some(if etw_live {
                "Motor nativo 100% offline con ETW Kernel activo: tráfico exacto por socket (TCP/UDP/QUIC sin ruido de disco) + Firewall COM nativo."
                    .to_string()
            } else if self.elevated {
                "Motor nativo 100% offline con privilegios completos (Sockets TCP/UDP IPv4/IPv6 + Firewall nativo · consumo por app estimado vía NIC + I/O)."
                    .to_string()
            } else {
                "Modo parcial sin privilegios: conexiones activas visibles; ejecuta como Admin/sudo para ETW exacto, Firewall, Escudo DNS y procesos protegidos."
                    .to_string()
            }),
            warnings: collectors::current_warnings(),
        }
    }

    pub fn sample_tick(
        &mut self,
        now_ms: u64,
        app_policies: &HashMap<String, FirewallPolicy>,
        blocked_ips: &HashSet<String>,
    ) -> (TelemetrySnapshot, Vec<NetworkAlert>) {
        self.tick_count += 1;
        let mut alerts = Vec::new();

        // 1. Sample real NIC counters with interface-switch reset & real elapsed dt (prevents sleep/switch spikes)
        let now_instant = Instant::now();
        let nic = collectors::sample_interface_counters();
        if !nic.interface_name.is_empty() && nic.interface_name != "Network" {
            self.host_identity.interface_name = nic.interface_name.clone();
        }
        let iface_switched = self.prev_nic_name.as_deref() != Some(nic.interface_name.as_str());
        let dt_secs = self
            .last_tick_instant
            .map(|prev| now_instant.duration_since(prev).as_secs_f64())
            .unwrap_or(1.0);
        let resumed_from_sleep = dt_secs > 5.0 || dt_secs < 0.05;

        let (total_rx_bps, total_tx_bps) = if iface_switched || resumed_from_sleep {
            (0, 0)
        } else {
            match (self.prev_nic_rx, self.prev_nic_tx) {
                (Some(prx), Some(ptx)) => {
                    let drx = nic.total_rx_bytes.saturating_sub(prx);
                    let dtx = nic.total_tx_bytes.saturating_sub(ptx);
                    (
                        ((drx as f64) / dt_secs) as u64,
                        ((dtx as f64) / dt_secs) as u64,
                    )
                }
                _ => (0, 0),
            }
        };
        self.prev_nic_name = Some(nic.interface_name);
        self.prev_nic_rx = Some(nic.total_rx_bytes);
        self.prev_nic_tx = Some(nic.total_tx_bytes);
        self.last_tick_instant = Some(now_instant);
        self.session_rx = self.session_rx.saturating_add(total_rx_bps);
        self.session_tx = self.session_tx.saturating_add(total_tx_bps);

        // 2. Refresh LAN ARP devices every 5 ticks (or tick 1)
        if self.tick_count == 1 || self.tick_count % 5 == 0 {
            let lan = collectors::list_lan_devices(&self.host_identity.gateway_ip, now_ms);
            if self.tick_count == 1 {
                for d in &lan {
                    self.seen_lan_macs.insert(d.mac.clone());
                }
            } else {
                for d in &lan {
                    if self.seen_lan_macs.insert(d.mac.clone()) {
                        alerts.push(NetworkAlert {
                            id: format!("alert-lan-{}-{}", d.mac, now_ms),
                            timestamp_ms: now_ms,
                            severity: "info".to_string(),
                            kind: "new_lan_device".to_string(),
                            title: format!("Nuevo dispositivo LAN: {}", d.ip),
                            detail: format!(
                                "{} ({}) detectado en tu red local.",
                                d.vendor.as_deref().unwrap_or("Dispositivo desconocido"),
                                d.mac
                            ),
                            related_node_id: Some(d.id.clone()),
                        });
                    }
                }
            }
            self.cached_lan = lan;
        }

        // 3. Sample active OS sockets, drain real ETW per-socket flows (if active), and resolve owning processes
        let etw_live = self.etw_started && collectors::etw::is_active();
        let etw_flows = if etw_live {
            collectors::etw::drain_tick_flows()
        } else {
            HashMap::new()
        };

        // Track real UDP/QUIC endpoints seen via ETW with a 4-second TTL so active flows stay smooth
        let mut etw_udp_pids: HashSet<u32> = HashSet::new();
        if etw_live {
            for (fk, _) in &etw_flows {
                if matches!(fk.protocol, TransportProtocol::Udp | TransportProtocol::Quic) {
                    self.recent_etw_udp.insert(
                        (fk.pid, fk.remote_ip.clone(), fk.remote_port, fk.protocol.clone()),
                        (fk.local_port, now_ms),
                    );
                }
            }
            self.recent_etw_udp
                .retain(|_, (_, last_seen)| now_ms.saturating_sub(*last_seen) <= 4_000);
            for (pid, _, _, _) in self.recent_etw_udp.keys() {
                etw_udp_pids.insert(*pid);
            }
        } else {
            self.recent_etw_udp.clear();
        }

        let mut raw_sockets = collectors::sample_sockets();
        if etw_live {
            // Replace gateway-placeholder Windows UDP rows with REAL remote UDP/QUIC endpoints captured by ETW!
            let gw = self.host_identity.gateway_ip.as_str();
            raw_sockets.retain(|s| {
                !(s.protocol == TransportProtocol::Udp
                    && s.remote_ip == gw
                    && s.remote_port == s.local_port
                    && etw_udp_pids.contains(&s.pid))
            });

            let mut existing_keys: HashSet<(u32, String, u16, TransportProtocol)> = raw_sockets
                .iter()
                .map(|s| {
                    let proto = if s.protocol == TransportProtocol::Udp && s.remote_port == 443 {
                        TransportProtocol::Quic
                    } else {
                        s.protocol.clone()
                    };
                    (s.pid, s.remote_ip.clone(), s.remote_port, proto)
                })
                .collect();

            // Inject active ETW flows (both short-lived TCP bursts and real remote UDP/QUIC connections)
            for (fk, _) in &etw_flows {
                let k = (fk.pid, fk.remote_ip.clone(), fk.remote_port, fk.protocol.clone());
                if existing_keys.insert(k) {
                    raw_sockets.push(collectors::types::RawSocket {
                        pid: fk.pid,
                        protocol: fk.protocol.clone(),
                        local_ip: self.host_identity.local_ip.clone(),
                        local_port: fk.local_port,
                        remote_ip: fk.remote_ip.clone(),
                        remote_port: fk.remote_port,
                        state: if fk.protocol == TransportProtocol::Tcp {
                            ConnectionState::Established
                        } else {
                            ConnectionState::UdpActive
                        },
                    });
                }
            }
            for ((pid, remote_ip, remote_port, proto), (local_port, _)) in &self.recent_etw_udp {
                let k = (*pid, remote_ip.clone(), *remote_port, proto.clone());
                if existing_keys.insert(k) {
                    raw_sockets.push(collectors::types::RawSocket {
                        pid: *pid,
                        protocol: proto.clone(),
                        local_ip: self.host_identity.local_ip.clone(),
                        local_port: *local_port,
                        remote_ip: remote_ip.clone(),
                        remote_port: *remote_port,
                        state: ConnectionState::UdpActive,
                    });
                }
            }
        }

        let pids: HashSet<u32> = raw_sockets.iter().map(|s| s.pid).collect();
        let proc_map = collectors::sample_processes(&pids);

        // Map ETW per-socket bytes directly to canonical edge keys `(app_id->target_id:remote_port:proto)`
        let mut etw_edge_bytes: HashMap<String, (u64, u64)> = HashMap::new();
        if etw_live && !etw_flows.is_empty() {
            for (fk, bytes) in &etw_flows {
                let pinfo = proc_map.get(&fk.pid);
                let proc_name = pinfo
                    .map(|p| p.process_name.clone())
                    .unwrap_or_else(|| format!("pid-{}", fk.pid));
                let exe_path = pinfo
                    .map(|p| p.exe_path.clone())
                    .unwrap_or_else(|| proc_name.clone());
                let app_id = crate::collectors::firewall::canonical_app_id(&proc_name, &exe_path);
                let is_lan = geoip::is_private_or_local_ip(&fk.remote_ip);
                let target_id = if is_lan {
                    format!("lan:{}", fk.remote_ip)
                } else {
                    format!("host:{}", fk.remote_ip)
                };
                let edge_key = format!("{}->{}:{}:{:?}", app_id, target_id, fk.remote_port, fk.protocol);
                let entry = etw_edge_bytes.entry(edge_key).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(bytes.rx_bytes);
                entry.1 = entry.1.saturating_add(bytes.tx_bytes);
            }
        }

        // Compute per-PID IO deltas and prune exited PIDs to keep memory bounded
        let mut pid_io_delta: HashMap<u32, (u64, u64)> = HashMap::new();
        self.prev_pid_io.retain(|pid, _| pids.contains(pid));
        for (&pid, info) in &proc_map {
            let prev = self.prev_pid_io.get(&pid).copied();
            let delta = match prev {
                Some((pr, pw)) => (
                    info.io_read_bytes.saturating_sub(pr),
                    info.io_write_bytes.saturating_sub(pw),
                ),
                None => (0, 0),
            };
            pid_io_delta.insert(pid, delta);
            self.prev_pid_io
                .insert(pid, (info.io_read_bytes, info.io_write_bytes));
        }

        // 4. Group sockets by normalized appId and target (remote vs LAN)
        struct AppAccum {
            id: String,
            name: String,
            process_name: String,
            exe_path: String,
            pids: HashSet<u32>,
            category: String,
            weight_rx: f64,
            weight_tx: f64,
            conn_count: u32,
        }

        let mut app_accums: HashMap<String, AppAccum> = HashMap::new();
        let mut remote_ips_set: HashSet<String> = HashSet::new();
        let mut edge_dedup: HashMap<String, ConnectionEdge> = HashMap::new();
        let mut lan_by_ip: HashMap<String, LanDeviceNode> = self
            .cached_lan
            .iter()
            .cloned()
            .map(|d| (d.ip.clone(), d))
            .collect();

        for sock in &raw_sockets {
            let pinfo = proc_map.get(&sock.pid);
            let proc_name = pinfo
                .map(|p| p.process_name.clone())
                .unwrap_or_else(|| format!("pid-{}", sock.pid));
            let exe_path = pinfo
                .map(|p| p.exe_path.clone())
                .unwrap_or_else(|| proc_name.clone());

            let app_id = crate::collectors::firewall::canonical_app_id(&proc_name, &exe_path);
            let app_policy = app_policies
                .get(&app_id)
                .cloned()
                .unwrap_or(FirewallPolicy::Allow);

            let is_lan = geoip::is_private_or_local_ip(&sock.remote_ip);
            let target_id = if is_lan {
                if !lan_by_ip.contains_key(&sock.remote_ip) {
                    lan_by_ip.insert(
                        sock.remote_ip.clone(),
                        LanDeviceNode {
                            id: format!("lan:{}", sock.remote_ip),
                            ip: sock.remote_ip.clone(),
                            mac: "—".to_string(),
                            hostname: if sock.remote_ip == self.host_identity.gateway_ip {
                                Some("Router / Gateway".to_string())
                            } else {
                                None
                            },
                            vendor: None,
                            device_type: if sock.remote_ip == self.host_identity.gateway_ip {
                                "router".to_string()
                            } else {
                                "unknown".to_string()
                            },
                            is_gateway: sock.remote_ip == self.host_identity.gateway_ip,
                            online: true,
                            rx_bps: 0,
                            tx_bps: 0,
                            last_seen_ms: now_ms,
                        },
                    );
                }
                format!("lan:{}", sock.remote_ip)
            } else {
                remote_ips_set.insert(sock.remote_ip.clone());
                format!("host:{}", sock.remote_ip)
            };

            let host_blocked = blocked_ips.contains(&sock.remote_ip);
            let edge_blocked = app_policy == FirewallPolicy::Block || host_blocked;
            let proto = if sock.protocol == TransportProtocol::Udp && sock.remote_port == 443 {
                TransportProtocol::Quic
            } else {
                sock.protocol.clone()
            };
            let encrypted = matches!(
                sock.remote_port,
                443 | 8443 | 22 | 465 | 587 | 993 | 995 | 853 | 50000..=50100
            ) || proto == TransportProtocol::Quic;

            let edge_key = format!("{}->{}:{}:{:?}", app_id, target_id, sock.remote_port, proto);
            if !edge_dedup.contains_key(&edge_key) {
                edge_dedup.insert(
                    edge_key.clone(),
                    ConnectionEdge {
                        id: edge_key,
                        app_id: app_id.clone(),
                        target_id,
                        target_kind: if is_lan {
                            "lan".to_string()
                        } else {
                            "remote".to_string()
                        },
                        protocol: proto,
                        local_port: sock.local_port,
                        remote_port: sock.remote_port,
                        state: if edge_blocked {
                            ConnectionState::Blocked
                        } else {
                            sock.state.clone()
                        },
                        rx_bps: 0,
                        tx_bps: 0,
                        encrypted,
                        blocked: edge_blocked,
                    },
                );
            }

            let (dr, dw) = pid_io_delta.get(&sock.pid).copied().unwrap_or((0, 0));
            let state_boost = if sock.state == ConnectionState::Established {
                1.0
            } else {
                0.25
            };

            let entry = app_accums.entry(app_id.clone()).or_insert_with(|| AppAccum {
                id: app_id.clone(),
                name: friendly_app_name(&proc_name),
                process_name: proc_name.clone(),
                exe_path: exe_path.clone(),
                pids: HashSet::new(),
                category: infer_app_category(&proc_name),
                weight_rx: 0.0,
                weight_tx: 0.0,
                conn_count: 0,
            });
            let is_new_pid = entry.pids.insert(sock.pid);
            entry.conn_count += 1;
            if !edge_blocked {
                entry.weight_rx += state_boost;
                entry.weight_tx += state_boost;
                if is_new_pid {
                    entry.weight_rx += (dr as f64).ln_1p() * 0.4;
                    entry.weight_tx += (dw as f64).ln_1p() * 0.4;
                }
            }
        }

        // 5. Attribute rxBps/txBps: use exact kernel ETW per-socket accounting when active,
        // otherwise fall back to real NIC totals weighted by active sockets + process I/O.
        let mut edges: Vec<ConnectionEdge> = edge_dedup.into_values().collect();
        let active_weight_rx: f64 = app_accums.values().map(|a| a.weight_rx).sum();
        let active_weight_tx: f64 = app_accums.values().map(|a| a.weight_tx).sum();

        let mut app_rx_map: HashMap<String, u64> = HashMap::new();
        let mut app_tx_map: HashMap<String, u64> = HashMap::new();
        let mut host_rx_map: HashMap<String, u64> = HashMap::new();
        let mut host_tx_map: HashMap<String, u64> = HashMap::new();
        let mut lan_rx_map: HashMap<String, u64> = HashMap::new();
        let mut lan_tx_map: HashMap<String, u64> = HashMap::new();

        let mut blocked_count = 0u32;
        let mut etw_sum_rx = 0u64;
        let mut etw_sum_tx = 0u64;

        if etw_live && !resumed_from_sleep && !iface_switched {
            let safe_dt = dt_secs.max(0.2);
            for e in &mut edges {
                if e.blocked {
                    blocked_count += 1;
                    e.rx_bps = 0;
                    e.tx_bps = 0;
                    continue;
                }
                let (rx_b, tx_b) = etw_edge_bytes.get(&e.id).copied().unwrap_or((0, 0));
                e.rx_bps = ((rx_b as f64) / safe_dt) as u64;
                e.tx_bps = ((tx_b as f64) / safe_dt) as u64;
                etw_sum_rx = etw_sum_rx.saturating_add(e.rx_bps);
                etw_sum_tx = etw_sum_tx.saturating_add(e.tx_bps);

                *app_rx_map.entry(e.app_id.clone()).or_insert(0) += e.rx_bps;
                *app_tx_map.entry(e.app_id.clone()).or_insert(0) += e.tx_bps;

                if e.target_kind == "remote" {
                    *host_rx_map.entry(e.target_id.clone()).or_insert(0) += e.rx_bps;
                    *host_tx_map.entry(e.target_id.clone()).or_insert(0) += e.tx_bps;
                } else {
                    *lan_rx_map.entry(e.target_id.clone()).or_insert(0) += e.rx_bps;
                    *lan_tx_map.entry(e.target_id.clone()).or_insert(0) += e.tx_bps;
                }
            }
        } else {
            for (app_id, acc) in &app_accums {
                let rx = if active_weight_rx > 0.0 {
                    ((total_rx_bps as f64) * (acc.weight_rx / active_weight_rx)) as u64
                } else {
                    0
                };
                let tx = if active_weight_tx > 0.0 {
                    ((total_tx_bps as f64) * (acc.weight_tx / active_weight_tx)) as u64
                } else {
                    0
                };
                app_rx_map.insert(app_id.clone(), rx);
                app_tx_map.insert(app_id.clone(), tx);
            }

            // Count active edges per app
            let mut active_edges_per_app: HashMap<String, u64> = HashMap::new();
            for e in &edges {
                if !e.blocked {
                    *active_edges_per_app.entry(e.app_id.clone()).or_insert(0) += 1;
                }
            }

            for e in &mut edges {
                if e.blocked {
                    blocked_count += 1;
                    e.rx_bps = 0;
                    e.tx_bps = 0;
                    continue;
                }
                let div = active_edges_per_app
                    .get(&e.app_id)
                    .copied()
                    .unwrap_or(1)
                    .max(1);
                e.rx_bps = app_rx_map.get(&e.app_id).copied().unwrap_or(0) / div;
                e.tx_bps = app_tx_map.get(&e.app_id).copied().unwrap_or(0) / div;

                if e.target_kind == "remote" {
                    *host_rx_map.entry(e.target_id.clone()).or_insert(0) += e.rx_bps;
                    *host_tx_map.entry(e.target_id.clone()).or_insert(0) += e.tx_bps;
                } else {
                    *lan_rx_map.entry(e.target_id.clone()).or_insert(0) += e.rx_bps;
                    *lan_tx_map.entry(e.target_id.clone()).or_insert(0) += e.tx_bps;
                }
            }
        }

        let total_rx_bps = total_rx_bps.max(etw_sum_rx);
        let total_tx_bps = total_tx_bps.max(etw_sum_tx);

        // 6. Build AppNodes + detect brand-new apps
        let mut apps: Vec<AppNode> = Vec::new();
        for (app_id, acc) in app_accums {
            let rx_bps = app_rx_map.get(&app_id).copied().unwrap_or(0);
            let tx_bps = app_tx_map.get(&app_id).copied().unwrap_or(0);
            let tot = self.app_totals.entry(app_id.clone()).or_insert((0, 0));
            tot.0 = tot.0.saturating_add(rx_bps);
            tot.1 = tot.1.saturating_add(tx_bps);

            let first_seen = *self.app_first_seen.entry(app_id.clone()).or_insert(now_ms);
            let is_new = now_ms.saturating_sub(first_seen) < 60_000 && self.tick_count > 2;

            if self.tick_count == 1 {
                self.seen_apps.insert(app_id.clone());
            } else if self.seen_apps.insert(app_id.clone()) {
                alerts.push(NetworkAlert {
                    id: format!("alert-app-{}-{}", app_id, now_ms),
                    timestamp_ms: now_ms,
                    severity: "info".to_string(),
                    kind: "new_app".to_string(),
                    title: format!("Primera actividad de red: {}", acc.name),
                    detail: format!("{} abrió su primera conexión activa.", acc.process_name),
                    related_node_id: Some(app_id.clone()),
                });
            }

            let mut pids_vec: Vec<u32> = acc.pids.into_iter().collect();
            pids_vec.sort_unstable();

            apps.push(AppNode {
                id: app_id.clone(),
                name: acc.name,
                process_name: acc.process_name,
                exe_path: acc.exe_path,
                pids: pids_vec,
                category: acc.category,
                policy: app_policies
                    .get(&app_id)
                    .cloned()
                    .unwrap_or(FirewallPolicy::Allow),
                rx_bps,
                tx_bps,
                total_rx_bytes: tot.0,
                total_tx_bytes: tot.1,
                connection_count: acc.conn_count,
                first_seen_ms: first_seen,
                is_new: Some(is_new),
            });
        }
        apps.sort_by(|a, b| {
            (b.rx_bps + b.tx_bps)
                .cmp(&(a.rx_bps + a.tx_bps))
                .then(b.connection_count.cmp(&a.connection_count))
                .then(a.name.cmp(&b.name))
        });

        // 7. Enrich remote public IPs 100% offline (local MMDB or built-in prefix DB + local rDNS)
        let remote_ip_list: Vec<String> = remote_ips_set.into_iter().collect();
        let geo_map = geoip::lookup_ips_offline(&remote_ip_list);

        let mut remote_hosts: Vec<RemoteHostNode> = remote_ip_list
            .into_iter()
            .map(|ip| {
                let id = format!("host:{}", ip);
                let rx_bps = host_rx_map.get(&id).copied().unwrap_or(0);
                let tx_bps = host_tx_map.get(&id).copied().unwrap_or(0);
                let tot = self.host_totals.entry(id.clone()).or_insert((0, 0));
                tot.0 = tot.0.saturating_add(rx_bps);
                tot.1 = tot.1.saturating_add(tx_bps);

                let g = geo_map.get(&ip);
                let hostname = g.and_then(|v| v.hostname.clone());
                let mut reputation = g
                    .map(|v| v.reputation.clone())
                    .unwrap_or_else(|| "neutral".to_string());
                if let Some(ref hname) = hostname {
                    if crate::collectors::shield::is_hostname_suspicious_passive(hname) {
                        reputation = "suspicious".to_string();
                    }
                }
                RemoteHostNode {
                    id,
                    ip: ip.clone(),
                    hostname,
                    country_code: g
                        .map(|v| v.country_code.clone())
                        .unwrap_or_else(|| "UN".to_string()),
                    country_name: g
                        .map(|v| v.country_name.clone())
                        .unwrap_or_else(|| "Unknown".to_string()),
                    city: g.and_then(|v| v.city.clone()),
                    asn: g.and_then(|v| v.asn.clone()),
                    org: g.and_then(|v| v.org.clone()),
                    lat: g.and_then(|v| v.lat),
                    lon: g.and_then(|v| v.lon),
                    rx_bps,
                    tx_bps,
                    total_rx_bytes: tot.0,
                    total_tx_bytes: tot.1,
                    reputation,
                    blocked: blocked_ips.contains(&ip),
                }
            })
            .collect();

        remote_hosts.sort_by(|a, b| (b.rx_bps + b.tx_bps).cmp(&(a.rx_bps + a.tx_bps)));

        // 8. Finalize LAN devices
        let mut lan_devices: Vec<LanDeviceNode> = lan_by_ip
            .into_values()
            .map(|mut d| {
                let extra_rx = lan_rx_map.get(&d.id).copied().unwrap_or(0);
                let extra_tx = lan_tx_map.get(&d.id).copied().unwrap_or(0);
                d.rx_bps = if d.is_gateway {
                    total_rx_bps
                } else {
                    extra_rx
                };
                d.tx_bps = if d.is_gateway {
                    total_tx_bps
                } else {
                    extra_tx
                };
                d.last_seen_ms = now_ms;
                d
            })
            .collect();
        lan_devices.sort_by(|a, b| b.is_gateway.cmp(&a.is_gateway).then(a.ip.cmp(&b.ip)));

        // 9. Detect traffic spike (> 5 MB/s download with 20s cooldown)
        if total_rx_bps > 5_000_000 && now_ms.saturating_sub(self.last_spike_alert_ms) > 20_000 {
            self.last_spike_alert_ms = now_ms;
            let top_app = apps.first();
            alerts.push(NetworkAlert {
                id: format!("alert-spike-{}", now_ms),
                timestamp_ms: now_ms,
                severity: "warning".to_string(),
                kind: "traffic_spike".to_string(),
                title: format!(
                    "Pico de tráfico: {:.1} MB/s",
                    (total_rx_bps as f64) / 1_048_576.0
                ),
                detail: top_app
                    .map(|a| format!("Actividad concentrada en {} ({}).", a.name, a.process_name))
                    .unwrap_or_else(|| "Alto consumo de descarga detectado en la interfaz.".to_string()),
                related_node_id: top_app.map(|a| a.id.clone()),
            });
        }

        let active_connections = edges.iter().filter(|e| !e.blocked).count() as u32;
        let first_alert_id = alerts.first().map(|a| a.id.clone());

        let snapshot = TelemetrySnapshot {
            timestamp_ms: now_ms,
            engine_mode: if self.elevated {
                EngineMode::Live
            } else {
                EngineMode::Partial
            },
            elevated: self.elevated,
            local_host: LocalHostInfo {
                hostname: self.host_identity.hostname.clone(),
                local_ip: self.host_identity.local_ip.clone(),
                gateway_ip: self.host_identity.gateway_ip.clone(),
                interface_name: self.host_identity.interface_name.clone(),
                lat: None,
                lon: None,
                country_code: None,
            },
            totals: BandwidthTotals {
                rx_bps: total_rx_bps,
                tx_bps: total_tx_bps,
                total_rx_bytes: self.session_rx,
                total_tx_bytes: self.session_tx,
                active_connections,
                blocked_count,
            },
            apps,
            remote_hosts,
            lan_devices,
            connections: edges,
            history_point: TrafficPoint {
                timestamp_ms: now_ms,
                rx_bps: total_rx_bps,
                tx_bps: total_tx_bps,
                alert_id: first_alert_id,
            },
        };

        (snapshot, alerts)
    }
}
