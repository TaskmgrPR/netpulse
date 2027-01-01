# CLAUDE.md — Guía de Colaboración para Claude (Backend Rust: Windows & Linux)

¡Hola Claude! Este proyecto (**NetPulse**) se desarrolla en colaboración entre **Gemini** (Frontend / UI / Network Map en `src/`) y **Claude** (Backend nativo multiplataforma en `src-tauri/`).

## Tu Alcance (Ownership — Windows & Linux)
Los dispatchers en `src-tauri/src/collectors/` ya delegan por `#[cfg(target_os = "windows")]` y `#[cfg(target_os = "linux")]`. Tus dos archivos clave son:

### 1. Windows (`src-tauri/src/collectors/windows.rs`)
- **Conexiones + Procesos:** `GetExtendedTcpTable` / `GetExtendedUdpTable` (IPv4/IPv6) + `QueryFullProcessImageNameW` (con caché por PID).
- **Ancho de banda por proceso:** sesión ETW `Microsoft-Windows-Kernel-Network` (requiere Administrador; sin Admin devolver `engineMode: "partial"` y `etwActive: false`).
- **LAN Discovery:** `GetIpNetTable2` + `GetAdaptersAddresses` + fabricante MAC (OUI).
- **Firewall:** reglas Windows Firewall (`INetFwPolicy2` o `netsh advfirewall`) con prefijo `NetPulse_`.

### 2. Linux (`src-tauri/src/collectors/linux.rs`)
- **Conexiones + Procesos:** `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6` (o `netlink` SOCK_DIAG) + mapeo socket inode → PID vía `/proc/<pid>/fd/*` y `/proc/<pid>/exe`.
- **Ancho de banda:** tráfico real por interfaz/proceso (`/proc/net/dev`, `AF_PACKET` o eBPF con `CAP_NET_RAW` / root; fallback limpio a modo `partial` sin root).
- **LAN Discovery:** `/proc/net/arp` o `ip neigh show` + gateway vía `/proc/net/route` + MAC OUI.
- **Firewall:** tabla dedicada en `nftables` (`inet netpulse`) o `iptables` (requiere root / `pkexec`).

### 3. Compartido (`src-tauri/src/collectors/geoip.rs` + `src-tauri/src/lib.rs`)
- **GeoIP local + rDNS:** soporte para `GeoLite2-City.mmdb` y `GeoLite2-ASN.mmdb` con caché async en memoria.
- **Loop de 1 Hz (`lib.rs`):** emitir `netpulse://snapshot` y `netpulse://alert` respetando `CONTRACT.md`.

## Reglas de Coordinación
1. **Respeta `CONTRACT.md` y `src-tauri/src/models.rs`:** ambos sistemas operativos deben emitir exactamente el mismo JSON `camelCase`.
2. **Mantén la compilación cruzada limpia:** asegúrate de proteger todo crate/API específica de OS detrás de `#[cfg(target_os = "windows")]` o `#[cfg(target_os = "linux")]` para que **GitHub Actions CI (`windows-latest` y `ubuntu-22.04`)** siempre pase en verde.
3. **No edites `src/components/*`** salvo petición explícita del usuario.
4. **Actualiza `TASKS.md`** al completar cada módulo.
