# NetPulse — Personal Desktop Network Map (GlassWire × Portmaster)

**NetPulse** es una aplicación de escritorio nativa para Windows (uso personal), construida con **Tauri v2 (Rust + React/TypeScript)**, enfocada en ofrecer un **Network Map interactivo en tiempo real** con la estética limpia, oscura y de alto contraste inspirada en **GlassWire** y **Portmaster**.

---

## 1. Visión de Producto

Las herramientas open source de monitoreo de red suelen tener excelentes motores pero interfaces anticuadas o saturadas de tablas crudas. NetPulse prioriza:

1. **Claridad visual instantánea:** entender en 2 segundos qué aplicaciones están conectadas, hacia qué países/servidores envían datos, qué dispositivos hay en la red local (LAN) y cuánto ancho de banda consume cada flujo.
2. **Ligereza real en Windows:** gracias a **Tauri v2 + Rust**, la app apunta a ~50–90 MB de RAM y bajo uso de CPU incluso abierta todo el día.
3. **Control práctico sin fricción:** inspeccionar cualquier app, dispositivo LAN o host remoto con un clic y bloquear/permitir tráfico usando las APIs nativas de Windows Firewall.
4. **Colaboración limpia Gemini + Claude:** separación estricta entre **Frontend/Visualización (`src/`)** y **Backend/Telemetría Windows (`src-tauri/`)** unidos por un contrato de datos inmutable (`CONTRACT.md`).

---

## 2. Arquitectura General

```
┌──────────────────────────────────────────────────────────────────────┐
│                   FRONTEND — React 19 + TypeScript                   │
│                         (Owned by Gemini)                            │
│  ┌─────────────────────┐  ┌──────────────────┐  ┌─────────────────┐  │
│  │  Network Map Canvas │  │  World GeoIP Map │  │ Live Traffic    │  │
│  │ (PC → Apps → Hosts  │  │ (Curved Arcs &   │  │ GlassWire Strip │  │
│  │  + LAN Topology)    │  │  Country Nodes)  │  │ (Upload/Down)   │  │
│  └─────────────────────┘  └──────────────────┘  └─────────────────┘  │
│  ┌─────────────────────────────────────────────────────────────────┐ │
│  │  Portmaster-Style Inspector Drawer (App / Host / LAN + Block)   │ │
│  └─────────────────────────────────────────────────────────────────┘ │
│                     ▲ Tauri Events & invoke()                        │
├─────────────────────┼────────────────────────────────────────────────┤
│            telemetryBridge.ts  ◄───►  CONTRACT.md                    │
├─────────────────────┼────────────────────────────────────────────────┤
│                     ▼ Rust Tauri v2 Commands & Emitter               │
│                 BACKEND — Rust + Windows Native APIs                 │
│                         (Owned by Claude)                            │
│  ┌────────────────┐ ┌────────────────┐ ┌───────────────┐ ┌────────┐  │
│  │ connections.rs │ │  bandwidth.rs  │ │    lan.rs     │ │geoip.rs│  │
│  │ IP Helper API  │ │ ETW Kernel Net │ │ ARP/mDNS/OUI  │ │ MMDB + │  │
│  │ TCP/UDP + PID  │ │ Bytes/s x App  │ │ LAN Discovery │ │  rDNS  │  │
│  └────────────────┘ └────────────────┘ └───────────────┘ └────────┘  │
│  ┌─────────────────────────────────────────────────────────────────┐ │
│  │  firewall.rs — Windows Firewall / WFP Block & Allow Rules       │ │
│  └─────────────────────────────────────────────────────────────────┘ │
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
- **Tipografía:** `Inter` para interfaz y `JetBrains Mono` con `tabular-nums` para tasas (KB/s, MB/s), IPs, puertos y contadores.
- **Movimiento y micro-interacciones:**
  - Partículas luminosas animadas a lo largo de las curvas Bézier entre nodos, cuya velocidad y grosor reflejan el ancho de banda real.
  - Pan, zoom con rueda, arrastre de nodos, resaltado de ruta completa al pasar el cursor (`PC → App → Host`).
  - Transición fluida entre **Vista Topología (Network Map)** y **Vista Mapa Mundial (GeoIP)**.

---

## 4. Módulos de v1

1. **Interactive Topology Network Map (Vista Principal):**
   - Grafo radial/orgánico en Canvas 2D High-DPI con 3 anillos semánticos:
     - **Centro:** Tu PC (host local, IP local, totales en vivo).
     - **Anillo interior:** Aplicaciones activas (con icono/badge, estado permitido/bloqueado, throughput).
     - **Anillo exterior:** Hosts remotos (país, dominio/IP, protocolo) y dispositivos LAN descubiertos.
   - Filtros instantáneos: `Todos`, `Solo Activos`, `LAN`, `Externos`, `Bloqueados`, búsqueda por app/IP/país.
2. **World GeoIP Map (Vista Geográfica estilo Portmaster):**
   - Mapa mundial oscuro vectorial con arcos luminosos desde tu ubicación aproximada hacia cada servidor remoto activo, agrupados por país/ASN.
3. **Live Traffic Strip (estilo GlassWire, colapsable):**
   - Gráfico continuo en la parte inferior con curvas de descarga/subida y marcadores de alertas sobre la línea de tiempo.
4. **Inspector Drawer (estilo Portmaster):**
   - Al hacer clic en cualquier **App**, **Host remoto** o **Dispositivo LAN**, muestra sus conexiones detalladas, puertos, protocolos, país/ASN, consumo acumulado y botón de **Bloquear / Permitir**.
5. **Dual Engine Mode (`DEMO` ↔ `LIVE`):**
   - Si el backend real de Windows aún no está activo (o al correr `npm run dev` en navegador), el frontend funciona con un simulador realista de telemetría.
   - En cuanto el backend Rust emite `netpulse://snapshot` con `engineMode: "live"`, la UI conmuta automáticamente sin cambios en el frontend.
