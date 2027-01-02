# NetPulse — Tablero de Tareas (`TASKS.md`)

## Fase 0 — Fundación y Contrato Compartido (Gemini)
- [x] Definir arquitectura y estética en `SPEC.md`
- [x] Definir contrato IPC (Tauri Events + Commands + tipos JSON) en `CONTRACT.md`
- [x] Crear guía de colaboración `CLAUDE.md` y `AGENTS.md`
- [x] Inicializar proyecto Tauri v2 + React + TypeScript + Vite
- [x] Crear stubs Rust (`src-tauri/src/models.rs`, `commands.rs`, `collectors/*.rs`)

## Fase 1 — Frontend Visual: Network Map GlassWire × Portmaster (Gemini)
- [x] Crear `src/types/telemetry.ts` (espejo 1:1 de `CONTRACT.md`)
- [x] Crear `src/services/telemetryBridge.ts` (auto-detección Tauri Live vs Demo Simulator)
- [x] Crear `src/services/mockTelemetry.ts` (simulador realista en vivo para pruebas visuales)
- [x] Implementar **Network Map Canvas** interactivo (High-DPI pan/zoom/drag, nodos PC → Apps → LAN/Remotos, posiciones persistentes 60fps, paquetes animados en curvas Bézier, selección y resaltado de rutas)
- [x] Implementar **World GeoIP Map** estilo Portmaster (cartografía offline Natural Earth 1:50m, arcos geodésicos, zoom 1200%, spiderfy y fijado manual de ubicación local)
- [x] Implementar **Live Traffic Strip** estilo GlassWire (gráfico de área en tiempo real + pines de alertas)
- [x] Implementar **Inspector Drawer** estilo Portmaster (detalle por App / Host / LAN + botón Bloquear/Permitir)
- [x] Verificar compilación TypeScript + Vite (`npm run build`) y vista previa visual

## Fase 2 — Backend Nativo Multiplataforma en Rust (v0.2.0 → v0.3.1)
### Windows (`src-tauri/src/collectors/windows.rs`)
- [x] Conexiones TCP/UDP IPv4/IPv6 vía Windows IP Helper (`GetExtendedTcpTable` + `GetExtendedUdpTable` + `QueryFullProcessImageNameW` + RAII) *(endpoints UDP locales en `v0.5.0`; remoto por datagrama requiere ETW)*
- [x] Consumo real `rxBps` / `txBps` vía `GetIfTable2` + `GetBestInterface` + ponderación por `GetProcessIoCounters`
- [x] Escáner LAN (`GetIpNetTable` + `GetIpForwardTable` + barrido `/24` acotado + OUI vendor)
- [x] Reglas reales de bloqueo/permiso en Windows Firewall (`%SystemRoot%\System32\netsh.exe`, prefijo `NetPulse_`, rollback atómico, canonicalización)

### Linux (`src-tauri/src/collectors/linux.rs`)
- [x] Conexiones TCP/UDP IPv4/IPv6 vía `/proc/net/{tcp,tcp6,udp,udp6}` + inode→PID (`/proc/<pid>/fd` + `/proc/<pid>/exe`)
- [x] Tráfico en vivo vía `/proc/net/dev` + ponderación por `/proc/<pid>/io`
- [x] Escáner LAN (`/proc/net/arp` + `/proc/net/route` + barrido `/24` acotado + OUI vendor)
- [x] Reglas reales de bloqueo/permiso por IP en `iptables`/`ip6tables` con rutas absolutas (comentario `NetPulse_`)

### Compartido (`geoip.rs` + `oui.rs` + `engine.rs` + `lib.rs` + CI/CD)
- [x] Configurar GitHub Actions CI (`ci.yml`) y Release multiplataforma Windows + Linux (`release.yml`) + iconos nativos
- [x] Enriquecimiento GeoIP 100% offline (`maxminddb` + base embebida IPv4/IPv6 + worker rDNS acotado)
- [x] Motor real de 1 Hz + alertas en tiempo real (`engine.rs` + `lib.rs`) emitiendo `netpulse://snapshot` y `netpulse://alert`
- [x] Verificar CI verde en `windows-latest` y `ubuntu-22.04` y publicar Releases (`v0.2.0` → `v0.4.0`)

## Fase 3 — Pulido Conjunto, Escudo Web & Roadmap (v0.4.0 → v0.5.0)
- [x] **Historial de aplicaciones y hosts bloqueados en Firewall** (registro persistente `firewall_history.json` con fecha/hora, acción, IDs monotónicos y desbloqueo rápido desde la UI)
- [x] **Lectura en vivo de reglas bloqueadas existentes en el sistema** *(parcial: Windows Firewall vía COM `HNetCfg.FwPolicy2` + Linux `iptables-save`/`ip6tables-save` + sincronización de IPs bloqueadas `NetPulse_*` al arrancar; pendiente lectura de `nftables` puro)*
- [x] **NetPulse Shield — Bloqueador DNS Local 100% offline** (sinkhole dual-stack `127.0.0.1:53` + `[::1]:53`, contador exacto en vivo, listas offline ampliadas + `.txt` locales, monitor DNS en vivo con bloqueo en 1 clic, canary anti-DoH, soporte `resolvectl` y restauración segura)
- [x] **System Tray nativo** (Windows & Linux con detección segura de bandeja y opt-in `minimizeToTray: false` por defecto)
- [x] Empaquetado e instaladores automáticos Windows (`.exe` NSIS, `.msi`) y Linux (`.AppImage`, `.deb`, `.rpm`) vía GitHub Actions
- [ ] Alertas avanzadas adicionales (detección de cambio de DNS externo y primera salida a internet persistente entre sesiones; nuevas apps y nuevos dispositivos LAN ya activos)
- [x] Colector UDP nativo en Windows (`GetExtendedUdpTable` IPv4/IPv6) + suite de tests unitarios Rust (`cargo test --lib` en CI Windows & Linux) + diagnósticos visibles (`EngineStatus.warnings`) + matriz de privilegios y transparencia en `README.md` (`v0.5.0`)
- [x] **Blindaje del motor (`v0.6.0`):** API COM nativa de Windows Firewall (`INetFwPolicy2`/`INetFwRule`/`IEnumVARIANT`, cero `netsh.exe`/PowerShell) + trazador **ETW Kernel** en Windows (`EVENT_TRACE_FLAG_NETWORK_TCPIP` para bytes exactos por socket y destinos UDP/QUIC reales) + backend y lector nativo **`nftables`** en Linux (`table inet netpulse` IPv4+IPv6 con fallback a `iptables`) + tests unitarios de parsers ETW y `nftables`
- [ ] Contabilidad por socket en Linux vía eBPF / cgroup v2 (y migración opcional a WFP kernel en Windows)
- [ ] Persistencia histórica de tráfico en SQLite (`24h / 7d / 30d` para el gráfico GlassWire)
- [ ] Firma automática de instaladores Windows con SignPath Foundation al recibir aprobación
- [ ] Iconos reales de ejecutables de Windows (`.exe` → PNG base64 cacheado)

---

## Handoff Notes
- **2027-01-01 (Gemini):** Fundación, contrato IPC, colectores nativos Windows/Linux, GeoIP 100% offline, Natural Earth 1:50m y endurecimiento de seguridad (`v0.1.0` → `v0.3.1`).
- **2027-01-02 (Gemini):** Publicada `v0.4.0` (System Tray, Firewall History & OS Rules, NetPulse Shield DNS Sinkhole, fix GeoIP Puerto Rico).
- **2027-01-02 (Gemini — v0.4.1):** Resueltos los 28 issues abiertos por `frifrajr` (`#1`–`#28`), ampliada la lista offline con endpoints específicos (`acscdn.com`, `histats.com`, `cloudflareinsights.com`), cargador local `.txt`, monitor DNS en vivo con bloqueo en 1 clic, instancia única, TCP `:53` y canary anti-DoH.
- **2027-01-02 (Gemini — v0.5.0):** Añadido colector UDP en Windows (`GetExtendedUdpTable` IPv4/IPv6), suite real de tests unitarios Rust en CI (`cargo test --lib`), diagnósticos visibles (`EngineStatus.warnings`), transparencia técnica en `README.md` y resueltos los 3 issues finales (`#29`, `#30`, `#31`).
- **2027-01-02 (Gemini — v0.6.0):** Blindaje del motor central: Windows Defender Firewall migrado a COM nativo (`INetFwPolicy2`/`INetFwRule`/`IEnumVARIANT` sin `netsh.exe` ni PowerShell), trazador real **Windows ETW Kernel** (`EVENT_TRACE_FLAG_NETWORK_TCPIP` con `EVENT_TRACE_SYSTEM_LOGGER_MODE`) para `rxBps`/`txBps` exactos por socket y destinos remotos reales de UDP/QUIC, backend y lector nativo **Linux `nftables`** (`table inet netpulse`), tests unitarios cross-platform y aviso Beta honesto en `README.md`.
- **2027-01-02 (Gemini — v0.7.0 · Rebrand LumenVein):** Rebranding completo a **LumenVein** (*Private Real-Time Network Map*, 0 colisiones en GitHub), Hero Banner 3D procedural (`assets/lumenvein-hero-banner.png`) + iconos nativos 3D (`icon.ico`, `32x32`, `128x128`, `128x128@2x`), **Splash Screen 3D** no bloqueante al iniciar, interfaz **bilingüe Español / Inglés (`src/i18n.ts`)**, vista de **Configuración / Settings** debajo de Tray (idioma, Splash, info del programa, GitHub, Buy Me a Coffee), ampliación masiva del filtro adulto (+150 portales embebidos + cap de 900,000 dominios locales + detección de archivos HTML en `blocklists/`).
