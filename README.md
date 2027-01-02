# NetPulse — Live Desktop Network Map (Windows & Linux)

**NetPulse** es una aplicación de escritorio ligera, **100% offline** y open-source para **Windows y Linux** construida con **Tauri v2 (Rust + React 19 + TypeScript)**, inspirada en el diseño visual de **GlassWire** y **Portmaster**.

> **Estado del proyecto (Beta `v0.6.x`):** NetPulse está en desarrollo activo y auditoría continua. Te recomendamos probarlo primero **sin privilegios elevados** para explorar el mapa de red y GeoIP en modo seguro, revisar el código fuente si lo deseas, e inspeccionar las reglas creadas bajo el prefijo `NetPulse_` cuando uses el Firewall.

---

## Características

- **Network Map Interactivo (Canvas 2D High-DPI a 60fps):** topología en vivo `Tu PC → Aplicaciones → Hosts Remotos (GeoIP) + Dispositivos LAN` con posiciones angulares persistentes (sin saltos por segundo), pan, zoom, arrastre de nodos, período de gracia de 3.8s y paquetes animados.
- **Tráfico Exacto por Socket vía ETW Kernel (Windows elevado):** cuando se ejecuta como Administrador en Windows, NetPulse abre una sesión dedicada `EVENT_TRACE_SYSTEM_LOGGER_MODE` (`NetPulseEtwNet`) con `EVENT_TRACE_FLAG_NETWORK_TCPIP` para medir **`rxBps`/`txBps` reales por socket TCP/UDP/QUIC sin contaminación de I/O de disco** y resolver destinos remotos reales de UDP (QUIC, DNS, VoIP, juegos), con limpieza garantizada al salir.
- **Mapa Mundial GeoIP (100% offline · Natural Earth 1:50m):** cartografía real embebida (`world-atlas` + `d3-geo`), arcos geodésicos, zoom hasta **1200%**, separación anti-solapamiento (*spiderfy*) y selector **📍 Ubicación Local** con modo clic-en-mapa. **Cero llamadas HTTP salientes** — nunca envía tus IPs a servidores externos.
  - Base offline integrada de prefijos IPv4/IPv6 y rangos RIR.
  - **Opcional (precisión por ciudad 100% offline):** coloca `GeoLite2-City.mmdb` (o `dbip-city-lite.mmdb`) y `GeoLite2-ASN.mmdb` en:
    - **Windows:** `%APPDATA%\NetPulse\geoip\`
    - **Linux:** `~/.config/netpulse/geoip/`
- **NetPulse Shield (Escudo Web DNS Local 100% offline):** servidor DNS Sinkhole dual-stack **UDP + TCP `:53`** (`127.0.0.1:53` + `[::1]:53`) en Rust con contador exacto en tiempo real, monitor DNS en vivo (Permitidas + Bloqueadas) con botón **Bloquear en 1 clic**, listas offline por categoría + soporte para listas locales `.txt`/`.hosts`/AdGuard en `blocklists/`, canary anti-DoH (`use-application-dns.net`), soporte `resolvectl` en Linux, detección de cambio de Wi-Fi/NIC y restauración automática a prueba de cierres inesperados.
- **Apps, Firewall Nativo, Reglas del Equipo e Historial:**
  - **Windows Firewall COM API nativa (`INetFwPolicy2` / `INetFwRule` / `IEnumVARIANT`):** crea, lista y elimina reglas directamente vía COM sin ejecutar `netsh.exe` ni `powershell.exe` (con rollback atómico, canonicalización de ejecutables y protección de binarios críticos del sistema).
  - **Linux `nftables` nativo (`table inet netpulse` IPv4+IPv6):** bloqueo y lectura directa con `nft` (y fallback automático a `iptables`/`ip6tables` en sistemas heredados).
  - Historial persistente de bloqueos/desbloqueos con acción rápida de desbloqueo.
- **System Tray nativo (opt-in) e Instancia Única:** minimiza a la bandeja del sistema en Windows y escritorios Linux compatibles (verificado vía D-Bus `StatusNotifierWatcher`), con protección de instancia única.
- **Gráfico de Tráfico en Vivo (estilo GlassWire) y Alertas:** línea de tiempo colapsable con pines de nuevas apps, dispositivos LAN y picos de tráfico.

---

## Qué funciona sin privilegios vs con Admin / `sudo`

| Capacidad | Sin privilegios (Modo Estándar / Parcial) | Con Administrador (Windows) / `sudo` (Linux) |
|---|---|---|
| Network Map, World GeoIP 100% offline y gráfico de tráfico NIC | ✅ Completo | ✅ Completo |
| Sockets TCP + UDP (IPv4/IPv6) de tus propias apps | ✅ Visible | ✅ Completo (incluye procesos del sistema/otros usuarios) |
| Contabilidad exacta por socket **ETW Kernel** + destinos remotos UDP/QUIC (Windows) | ❌ Usa estimación NIC + I/O | ✅ **ETW Kernel activo** (cero ruido de disco) |
| Descubrimiento LAN (ARP + OUI + escaneo `/24`) | ✅ Disponible | ✅ Disponible |
| Leer reglas bloqueadas de Windows Defender Firewall (COM nativo) | ✅ Solo lectura | ✅ Lectura + eliminar reglas `NetPulse_*` |
| Aplicar bloqueos en Firewall (Windows COM / Linux `nftables`) | ❌ Requiere elevación | ✅ Activo (Windows: App + IP · Linux: solo IP) |
| **NetPulse Shield** (DNS Sinkhole `:53` + cambio DNS OS) | ❌ Requiere elevación *(muestra banner si quedó DNS pendiente)* | ✅ Activo |

---

## Transparencia Técnica y Limitaciones Conocidas

Queremos que sepas exactamente cómo funciona NetPulse por debajo sin prometer magia:

- **Atribución de ancho de banda por aplicación:**
  - **Windows con Administrador (`LIVE · ETW`):** usa eventos reales del kernel (`EVENT_TRACE_FLAG_NETWORK_TCPIP` para `TcpIp` y `UdpIp`) para medir bytes enviados/recibidos **exactamente por socket**, sin contaminación de I/O de disco, y capturando destinos remotos reales para tráfico UDP/QUIC.
  - **Windows sin Administrador y Linux:** los totales globales se leen directamente de la NIC (`GetIfTable2` / `/proc/net/dev`), mientras el reparto por aplicación usa una **estimación ponderada** por sockets activos e I/O del proceso (`GetProcessIoCounters` / `/proc/<pid>/io`). Contabilidad exacta por socket en Linux vía **eBPF** está planificada para una fase futura.
- **Firewall nativo y límites en Linux:** Windows usa la API **COM nativa `INetFwPolicy2`/`INetFwRule`** (cero subprocesos `netsh.exe` o `powershell.exe`); Linux usa **`nftables`** (`table inet netpulse` para IPv4 + IPv6) con fallback a `iptables`/`ip6tables`, limitado honestamente a **bloqueo por IP** para evitar bloquear todo el UID del usuario.
- **Chrome / Edge DoH:** navegadores con *DNS Seguro (DNS-over-HTTPS)* activado pueden saltarse `127.0.0.1:53`. El Monitor DNS en Vivo de *Escudo Web* te avisa si no recibe consultas del navegador para desactivarlo en `chrome://settings/security`.

---

## Desarrollo local y Tests

### Requisitos
- **Node.js 20+**
- **Rust stable** (`winget install Rustlang.Rustup` en Windows, o `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh` en Linux)
- En **Linux (Ubuntu/Debian):**
  ```bash
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libssl-dev
  ```

### Comandos principales
```bash
# 1. Solo frontend (Modo Demo en http://localhost:1420/)
npm install
npm run dev

# 2. App de escritorio nativa (Tauri v2)
npm run tauri dev

# 3. Build de producción frontend + suite de tests unitarios Rust
npm run build
cd src-tauri && cargo test --lib
```

---

## Arquitectura y Colaboración
- [`SPEC.md`](./SPEC.md) — Diseño visual y arquitectura general
- [`CONTRACT.md`](./CONTRACT.md) — Contrato compartido IPC (`netpulse://snapshot`, `netpulse://alert`, Tauri commands)
- [`CLAUDE.md`](./CLAUDE.md) — Guía del backend nativo en Rust (Windows + Linux)
- [`TASKS.md`](./TASKS.md) — Roadmap y estado actual

---

## Privacidad, Firma Digital y Licencia

- **Privacidad 100% Offline:** NetPulse no recopila telemetría ni envía tus direcciones IP a servicios externos. Consulta [`CODE_SIGNING_POLICY.md`](./CODE_SIGNING_POLICY.md).
- **Code Signing:** Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).
- **Licencia:** Distribuido bajo licencia [`MIT`](./LICENSE).
