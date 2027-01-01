# AGENTS.md — Protocolo Compartido Gemini ↔ Claude

Este repositorio sigue una división limpia de responsabilidades para permitir trabajo paralelo sin conflictos:

| Área | Propietario por defecto | Directorios |
|---|---|---|
| **Frontend, Network Map, World Map, GlassWire Graph, Inspector UI** | **Gemini** | `src/`, `index.html`, `vite.config.ts`, `package.json` |
| **Backend Windows, Rust Collectors (ETW, IP Helper, LAN, GeoIP, Firewall)** | **Claude** | `src-tauri/src/collectors/`, `src-tauri/src/commands.rs`, `src-tauri/Cargo.toml` |
| **Contrato Compartido** | **Ambos (coordinado)** | `CONTRACT.md`, `src/types/telemetry.ts`, `src-tauri/src/models.rs`, `TASKS.md` |

## Reglas compartidas
1. **Un solo contrato:** `src/types/telemetry.ts` y `src-tauri/src/models.rs` deben permanecer 1:1 en nombres de campos JSON (`camelCase`).
2. **Privacidad y uso personal:** cero telemetría externa, cero llamadas a APIs de terceros sin consentimiento explícito del usuario (preferir bases GeoIP locales MMDB y rDNS del sistema).
3. **Bitácora de entrega:** antes de terminar una sesión, actualizar el estado en `TASKS.md` para que el otro agente sepa exactamente qué está listo y probado.
