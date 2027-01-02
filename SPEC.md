# NetPulse — Cross-Platform Desktop Network Map (GlassWire × Portmaster)

**NetPulse** es una aplicación de escritorio nativa y **100% offline** para **Windows y Linux**, construida con **Tauri v2 (Rust + React 19 / TypeScript)**, enfocada en ofrecer un **Network Map interactivo en tiempo real**, **World GeoIP offline**, **Firewall nativo** y **Escudo DNS local** con la estética limpia, oscura y de alto contraste inspirada en **GlassWire** y **Portmaster**.

---

## 1. Visión de Producto

Las herramientas open source de monitoreo de red suelen tener excelentes motores pero interfaces anticuadas o saturadas de tablas crudas. NetPulse prioriza:

1. **Claridad visual instantánea:** entender en 2 segundos qué aplicaciones están conectadas, hacia qué países/servidores envían datos, qué dispositivos hay en la red local (LAN) y cuánto ancho de banda consume cada flujo.
2. **Privacidad 100% offline:** cero telemetría, cero APIs HTTP externas para GeoIP, CSP estricto y fuentes locales.
3. **Control práctico y seguro sin subprocesos innecesarios:** inspeccionar cualquier app, dispositivo LAN o host remoto con un clic y bloquear/permitir tráfico usando **Windows Firewall COM API nativa (`INetFwPolicy2`/`INetFwRule`)** en Windows y **`nftables` (`table inet netpulse`, con fallback a `iptables`)** en Linux.
4. **Arquitectura modular y auditable:** separación estricta entre **Frontend/Visualización (`src/`)** y **Backend nativo en Rust (`src-tauri/`)** unidos por un contrato de datos explícito ([`CONTRACT.md`](./CONTRACT.md)) y validados con tests unitarios (`cargo test --lib`) en CI multiplataforma.

---

## 2. Arquitectura General (`v0.6.0`)

```
┌──────────────────────────────────────────────────────────────────────┐
│                   FRONTEND — React 19 + TypeScript                   │
│  ┌─────────────────────┐  ┌──────────────────┐  ┌─────────────────┐  │
│  │  Network Map Canvas │  │  World GeoIP Map │  │ Live Traffic    │  │
│  │ (PC → Apps → Hosts  │  │ (Natural Earth   │  │ GlassWire Strip │  │
│  │  + LAN · 60fps)     │  │  50m · Offline)  │  │ (Upload/Down)   │  │
│  └─────────────────────┘  └──────────────────┘  └─────────────────┘  │
│  ┌─────────────────────────────────────────────────────────────────┐ │
│  │  Inspector Drawer · Apps & Firewall · Escudo Web DNS · Alertas  │ │
│  └─────────────────────────────────────────────────────────────────┘ │
│                     ▲ Tauri Events & invoke()                        │
├─────────────────────┼────────────────────────────────────────────────┤
│            telemetryBridge.ts  ◄───►  CONTRACT.md                    │
├─────────────────────┼────────────────────────────────────────────────┤
│                     ▼ Rust Tauri v2 Commands & 1 Hz Engine           │
│               BACKEND — Rust (Windows & Linux Native)                │
│  ┌────────────────┐ ┌────────────────┐ ┌───────────────┐ ┌────────┐  │
│  │   windows.rs   │ │     etw.rs     │ │   linux.rs    │ │geoip.rs│  │
│  │ IP Helper TCP/ │ │ ETW Kernel Net │ │ /proc TCP/UDP │ │ MMDB + │  │
│  │ UDP + COM Fw   │ │ Bytes/s + UDP  │ │ + nftables    │ │PrefixDB│  │
│  └────────────────┘ └────────────────┘ └───────────────┘ └────────┘  │
│  ┌─────────────────────────────┐ ┌─────────────────────────────────┐ │
│  │ shield.rs + blocklist_data  │ │ engine.rs + lib.rs + storage.rs │ │
│  │ Local DNS Sinkhole :53      │ │ 1 Hz Snapshots · Tray · History │ │
│  └─────────────────────────────┘ └─────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 3. Diseño Visual (Design Language)

- **Superficie base:** Obsidian Deep (`#070A10`), Paneles Glass (`#0E1420` con bordes sutiles `rgba(148, 163, 184, 0.12)`).
- **Acentos semánticos:**
  - **Download / Tráfico entrante:** Cyan eléctrico (`#22D3EE`)
  - **Upload / Tráfico saliente:** Esmeralda (`#10B981`)
  - **Dispositivos LAN / Red local:** Índigo / Violeta (`#818CF8`)
  - **Alertas / Primera conexión / Pico:** Ámbar (`#F59E0B`)
  - **Bloqueado / Sospechoso:** Coral / Rojo (`#F43F5E`)
- **Tipografía:** pila del sistema sans-serif y monospace con `tabular-nums` (100% local, cero fuentes remotas).
- **Movimiento y micro-interacciones:**
  - Posiciones angulares persistentes, suavizado a 60fps y período de gracia de 3.8s para evitar saltos bruscos.
  - Partículas luminosas animadas a lo largo de las curvas Bézier entre nodos, cuya velocidad y grosor reflejan el ancho de banda real.
  - Pan, zoom con rueda, arrastre de nodos y resaltado de ruta completa (`PC → App → Host`).

---

## 4. Módulos Activos (`v0.6.0`)

1. **Interactive Topology Network Map (Vista Principal):**
   - Grafo radial en Canvas 2D High-DPI con 3 anillos semánticos (`Tu PC` → `Aplicaciones` → `Hosts remotos + LAN`), filtros instantáneos y búsqueda.
2. **World GeoIP Map (100% Offline · Natural Earth 1:50m):**
   - Cartografía embebida (`world-atlas` + `d3-geo`), arcos geodésicos, zoom hasta 1200%, separación *spiderfy* y fijado manual de ubicación local.
3. **Live Traffic Strip (estilo GlassWire, colapsable):**
   - Gráfico continuo con curvas de descarga/subida y marcadores de alertas sobre la línea de tiempo.
4. **Apps, Firewall Nativo e Historial:**
   - **Windows:** API COM nativa (`INetFwPolicy2`/`INetFwRule`/`IEnumVARIANT`, cero `netsh.exe` ni `powershell.exe`), canonicalización y protección de binarios críticos.
   - **Linux:** `nftables` nativo (`table inet netpulse`, IPv4+IPv6) con fallback a `iptables`/`ip6tables` (solo bloqueo por IP remota).
   - Historial persistente (`firewall_history.json`) y lectura en vivo de reglas bloqueadas del sistema.
5. **NetPulse Shield (Escudo Web DNS Local 100% Offline):**
   - DNS Sinkhole dual-stack UDP + TCP `:53` (`127.0.0.1:53` + `[::1]:53`), monitor DNS en vivo con bloqueo en 1 clic, listas locales `.txt`/`.hosts`/AdGuard, canary anti-DoH, roaming de NIC y restauración segura ante cierres inesperados.
6. **Modos del Motor (`DEMO` ↔ `PARTIAL` ↔ `LIVE` / `LIVE · ETW`):**
   - Sin privilegios opera en modo `PARTIAL` (lectura segura sin modificar reglas del sistema).
   - Con Administrador en Windows activa **`LIVE · ETW`** (contabilidad real por socket TCP/UDP/QUIC sin ruido de disco) y Firewall COM / Shield completos.
