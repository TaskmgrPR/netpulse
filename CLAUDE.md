# CLAUDE.md — Guía del Backend Nativo en Rust (LumenVein · Windows & Linux)

Guía de arquitectura y mantenimiento del backend nativo de **LumenVein** *(antes NetPulse)* en `src-tauri/` (actualizado a `v0.7.0`).

## Estructura de Módulos (`src-tauri/src/`)
Los dispatchers en `src-tauri/src/collectors/` delegan por `#[cfg(target_os = "windows")]` y `#[cfg(target_os = "linux")]`:

### 1. Windows (`collectors/windows.rs` + `collectors/etw.rs`)
- **Conexiones + Procesos (`windows.rs`):** `GetExtendedTcpTable` + `GetExtendedUdpTable` (IPv4/IPv6) con bounds checking estricto, buffers alineados `u64`, `OwnedHandle` RAII y `QueryFullProcessImageNameW`.
- **Tráfico exacto por socket (`etw.rs`):** sesión dedicada `NetPulseEtwNet` (`EVENT_TRACE_SYSTEM_LOGGER_MODE` + `EVENT_TRACE_FLAG_NETWORK_TCPIP`) para eventos kernel `TcpIp`/`UdpIp` IPv4/IPv6 cuando corre elevado (`etwActive: true`), con limpieza garantizada (`ControlTraceW(EVENT_TRACE_CONTROL_STOP)`) en todos los hooks de salida y fallback automático a NIC + I/O sin elevación.
- **LAN Discovery (`windows.rs`):** `GetIpNetTable` + `GetIpForwardTable` + barrido `/24` acotado + fabricante MAC (`oui.rs`).
- **Firewall nativo (`windows.rs`):** 100% COM API (`INetFwPolicy2` / `INetFwRule` / `INetFwRules` / `IEnumVARIANT` con `ComGuard` RAII — cero `netsh.exe` ni `powershell.exe`), prefijo `NetPulse_`, canonicalización de rutas, protección de binarios críticos y rollback atómico.

### 2. Linux (`collectors/linux.rs`)
- **Conexiones + Procesos:** `/proc/net/{tcp,tcp6,udp,udp6}` + mapeo socket inode → PID vía `/proc/<pid>/fd/*` y `/proc/<pid>/exe`.
- **Ancho de banda:** contadores reales de interfaz (`/proc/net/dev`) + ponderación por `/proc/<pid>/io` (eBPF por socket en roadmap).
- **LAN Discovery:** `/proc/net/arp` + `/proc/net/route` + barrido `/24` acotado + MAC OUI.
- **Firewall nativo:** `nftables` (`table inet netpulse`, IPv4 + IPv6, borrado exacto por handle, rollback atómico y parser `parse_nft_ruleset`) con fallback y limpieza automática de `iptables`/`ip6tables` (solo bloqueo por IP remota).

### 3. Compartido (`engine.rs`, `lib.rs`, `collectors/geoip.rs`, `collectors/shield.rs`, `collectors/blocklist_data.rs`, `collectors/storage.rs`)
- **GeoIP 100% offline (`geoip.rs`):** `maxminddb` opcional (`GeoLite2-City.mmdb` / `GeoLite2-ASN.mmdb`) + base embebida IPv4/IPv6 + worker rDNS acotado. **Prohibido** añadir llamadas HTTP externas para GeoIP.
- **LumenVein Shield (`shield.rs` + `blocklist_data.rs`):** DNS Sinkhole dual-stack UDP + TCP `:53`, cargador local `.txt`/`.hosts`/AdGuard (hasta 900,000 dominios con detección de archivos HTML), lista embebida ampliada (+150 portales adultos), canary anti-DoH, roaming de NIC/Wi-Fi y restauración crash-safe.
- **Motor 1 Hz y Tray (`engine.rs` + `lib.rs`):** emite `netpulse://snapshot`, `netpulse://alert` y `netpulse://engine-status`, con `tauri-plugin-single-instance`, bandeja del sistema opt-in y hooks de limpieza al salir.

## Reglas de Coordinación y Calidad
1. **Respeta [`CONTRACT.md`](./CONTRACT.md) y `src-tauri/src/models.rs`:** ambos sistemas operativos deben emitir exactamente el mismo JSON `camelCase`.
2. **Compilación cruzada y tests:** protege toda API específica de OS con `#[cfg(target_os = "windows")]` o `#[cfg(target_os = "linux")]` y añade tests unitarios en `#[cfg(test)]` para que **GitHub Actions CI (`cargo check` + `cargo test --lib` en `windows-latest` y `ubuntu-22.04`)** pase siempre en verde.
3. **Actualiza [`TASKS.md`](./TASKS.md) y [`README.md`](./README.md)** al completar cambios estructurales para mantener la documentación sincronizada con el código.
