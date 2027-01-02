# NetPulse — Live Desktop Network Map (Windows & Linux)

**NetPulse** es una aplicación de escritorio ligera, **100% offline** y open-source para **Windows y Linux** construida con **Tauri v2 (Rust + React 19 + TypeScript)**, inspirada en el diseño visual de **GlassWire** y **Portmaster**.

---

## Características

- **Network Map Interactivo (Canvas 2D High-DPI a 60fps):** topología en vivo `Tu PC → Aplicaciones → Hosts Remotos (GeoIP) + Dispositivos LAN` con posiciones angulares persistentes (sin saltos por segundo), pan, zoom, arrastre de nodos, período de gracia de 3.8s y paquetes animados.
- **Mapa Mundial GeoIP (100% offline · Natural Earth 1:50m):** cartografía real embebida (`world-atlas` + `d3-geo`), arcos geodésicos, zoom hasta **1200%**, separación anti-solapamiento (*spiderfy*) y selector **📍 Ubicación Local** con modo clic-en-mapa. **Cero llamadas HTTP salientes** — nunca envía tus IPs a servidores externos.
  - Base offline integrada de prefijos IPv4/IPv6 y rangos RIR.
  - **Opcional (precisión por ciudad 100% offline):** coloca `GeoLite2-City.mmdb` (o `dbip-city-lite.mmdb`) y `GeoLite2-ASN.mmdb` en:
    - **Windows:** `%APPDATA%\NetPulse\geoip\`
    - **Linux:** `~/.config/netpulse/geoip/`
- **NetPulse Shield (Escudo Web DNS Local 100% offline):** servidor DNS Sinkhole dual-stack **UDP + TCP `:53`** (`127.0.0.1:53` + `[::1]:53`) en Rust con contador exacto en tiempo real, monitor DNS en vivo (Permitidas + Bloqueadas) con botón **Bloquear en 1 clic**, listas offline por categoría + soporte para listas locales `.txt`/`.hosts`/AdGuard en `blocklists/`, canary anti-DoH (`use-application-dns.net`), soporte `resolvectl` en Linux, detección de cambio de Wi-Fi/NIC y restauración automática a prueba de cierres inesperados.
- **Apps, Firewall, Reglas del Equipo e Historial:**
  - Bloqueo por aplicación y por IP en Windows Firewall (con rollback atómico, canonicalización de ejecutables y protección de binarios críticos del sistema) y bloqueo por IP en Linux (`iptables`/`ip6tables`).
  - Lector en vivo de reglas bloqueadas existentes en **Windows Defender Firewall** (COM `HNetCfg.FwPolicy2`, independiente del idioma) y **Linux** (`iptables-save`/`ip6tables-save`).
  - Historial persistente de bloqueos/desbloqueos con acción rápida de desbloqueo.
- **System Tray nativo (opt-in) e Instancia Única:** minimiza a la bandeja del sistema en Windows y escritorios Linux compatibles (verificado vía D-Bus `StatusNotifierWatcher`), con protección de instancia única.
- **Gráfico de Tráfico en Vivo (estilo GlassWire) y Alertas:** línea de tiempo colapsable con pines de nuevas apps, dispositivos LAN y picos de tráfico.

---

## Qué funciona sin privilegios vs con Admin / `sudo`

| Capacidad | Sin privilegios (Modo Estándar / Parcial) | Con Administrador (Windows) / `sudo` (Linux) |
|---|---|---|
| Network Map, World GeoIP 100% offline y gráfico de tráfico NIC | ✅ Completo | ✅ Completo |
| Sockets TCP + UDP (IPv4/IPv6) de tus propias apps | ✅ Visible | ✅ Completo (incluye procesos del sistema/otros usuarios) |
| Descubrimiento LAN (ARP + OUI + escaneo `/24`) | ✅ Disponible | ✅ Disponible |
| Leer reglas bloqueadas de Windows Defender Firewall | ✅ Solo lectura | ✅ Lectura + eliminar reglas `NetPulse_*` |
| Aplicar bloqueos en Firewall (`netsh` / `iptables`) | ❌ Requiere elevación | ✅ Activo (Windows: App + IP · Linux: solo IP) |
| **NetPulse Shield** (DNS Sinkhole `:53` + cambio DNS OS) | ❌ Requiere elevación *(muestra banner si quedó DNS pendiente)* | ✅ Activo |

---

## Transparencia Técnica y Limitaciones Conocidas

Queremos que sepas exactamente cómo funciona NetPulse por debajo sin prometer magia:

- **Atribución de ancho de banda por aplicación:** los totales globales de descarga/subida (`rxBps`/`txBps`) se leen **directamente de los contadores reales de tu tarjeta de red** (`GetIfTable2` en Windows, `/proc/net/dev` en Linux). El reparto **por aplicación** es actualmente una **estimación ponderada** basada en sockets activos e I/O del proceso (`GetProcessIoCounters` / `/proc/<pid>/io`) y puede incluir I/O de disco. La contabilidad exacta por socket vía **ETW** (Windows) / **eBPF** (Linux) está en el roadmap.
- **UDP en Windows (`GetExtendedUdpTable`):** `v0.5.0` recolecta sockets UDP activos (IPv4/IPv6) por proceso. Como UDP en la tabla IP Helper de Windows no almacena destino remoto por datagrama, se muestran los endpoints UDP locales por app enrutados vía gateway (sin inventar IPs remotas falsas en el GeoIP).
- **Firewall y privilegios:** Windows utiliza `%SystemRoot%\System32\netsh.exe` con validación estricta + canonicalización y COM `HNetCfg.FwPolicy2` para lectura; Linux utiliza rutas absolutas a `iptables`/`ip6tables` **solo por IP** (evitando bloquear todo el usuario). La migración a APIs nativas (**WFP** en Windows y **`nftables`** en Linux) está planificada en fases futuras.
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
