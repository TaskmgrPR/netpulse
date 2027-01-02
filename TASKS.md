# NetPulse — Tablero de Tareas (`TASKS.md`)

## Fase 0 — Fundación y Contrato Compartido (Gemini)
- [x] Definir arquitectura y estética en `SPEC.md`
- [x] Definir contrato IPC (Tauri Events + Commands + tipos JSON) en `CONTRACT.md`
- [x] Crear guía de colaboración `CLAUDE.md` y `AGENTS.md`
- [x] Inicializar proyecto Tauri v2 + React + TypeScript + Vite
- [x] Crear stubs Rust (`src-tauri/src/models.rs`, `commands.rs`, `collectors/*.rs`) listos para Claude

## Fase 1 — Frontend Visual: Network Map GlassWire × Portmaster (Gemini)
- [x] Crear `src/types/telemetry.ts` (espejo 1:1 de `CONTRACT.md`)
- [x] Crear `src/services/telemetryBridge.ts` (auto-detección Tauri Live vs Demo Simulator)
- [x] Crear `src/services/mockTelemetry.ts` (simulador realista en vivo para pruebas visuales)
- [x] Implementar **Network Map Canvas** interactivo (High-DPI pan/zoom/drag, nodos PC → Apps → LAN/Remotos, paquetes animados en curvas Bézier, selección y resaltado de rutas)
- [x] Implementar **World GeoIP Map** estilo Portmaster (mapa vectorial oscuro + arcos luminosos por país/ASN)
- [x] Implementar **Live Traffic Strip** estilo GlassWire (gráfico de área en tiempo real + pines de alertas)
- [x] Implementar **Inspector Drawer** estilo Portmaster (detalle por App / Host / LAN + botón Bloquear/Permitir)
- [x] Verificar compilación TypeScript + Vite (`npm run build`) y vista previa visual

## Fase 2 — Backend Nativo Multiplataforma en Rust (Completado en v0.2.0)
### Windows (`src-tauri/src/collectors/windows.rs`)
- [x] Conexiones TCP/UDP vía Windows IP Helper (`GetExtendedTcpTable` / `GetExtendedUdpTable`) + ruta de proceso (`QueryFullProcessImageNameW`)
- [x] Consumo real `rxBps` / `txBps` vía `GetIfTable2` + `GetBestInterface` + ponderación por `GetProcessIoCounters`
- [x] Escáner LAN (`GetIpNetTable` + `GetIpForwardTable` + OUI vendor)
- [x] Reglas reales de bloqueo/permiso en Windows Firewall (`netsh advfirewall`, prefijo `NetPulse_`)

### Linux (`src-tauri/src/collectors/linux.rs`)
- [x] Conexiones TCP/UDP vía `/proc/net/{tcp,udp}` + inode→PID (`/proc/<pid>/fd` + `/proc/<pid>/exe`)
- [x] Tráfico en vivo vía `/proc/net/dev` + ponderación por `/proc/<pid>/io`
- [x] Escáner LAN (`/proc/net/arp` + `/proc/net/route` + OUI vendor)
- [x] Reglas reales de bloqueo/permiso en `iptables` (comentario `NetPulse_`)

### Compartido (`geoip.rs` + `oui.rs` + `engine.rs` + `lib.rs` + CI/CD)
- [x] Configurar GitHub Actions CI (`ci.yml`) y Release multiplataforma Windows + Linux (`release.yml`) + iconos nativos
- [x] Enriquecimiento GeoIP asíncrono con caché + prefijos offline + reverse DNS (`geoip.rs` + `oui.rs`)
- [x] Motor real de 1 Hz + alertas en tiempo real (`engine.rs` + `lib.rs`) emitiendo `netpulse://snapshot` y `netpulse://alert`
- [ ] Verificar CI verde en `windows-latest` y `ubuntu-22.04` y publicar Release `v0.2.0`

## Fase 3 — Pulido Conjunto & v0.4.0 (Gemini + Claude)
- [ ] **Historial de aplicaciones y hosts bloqueados en Firewall** (registro persistente con fecha/hora, acción y desbloqueo rápido desde la UI)
- [ ] **Lectura en vivo de reglas bloqueadas existentes en el sistema** (enumerar reglas de Windows Firewall / `iptables` / `nftables` ya activas en el equipo y sincronizarlas al arrancar NetPulse)
- [ ] Persistencia histórica de tráfico en SQLite (`24h / 7d / 30d` para el gráfico GlassWire)
- [ ] Firma automática de instaladores Windows con SignPath Foundation al recibir aprobación
- [ ] Iconos reales de ejecutables de Windows (`.exe` → PNG base64 cacheado)

---

## Handoff Notes
- **2027-01-01 (Gemini):** Creando estructura base, contrato compartido, stubs de Rust y el Frontend completo del Network Map interactivo.
