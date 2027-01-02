# AGENTS.md — Protocolo de Arquitectura y Colaboración (LumenVein)

Este repositorio (**LumenVein**, Windows & Linux) sigue una división limpia de responsabilidades para facilitar mantenimiento y auditorías sin conflictos:

| Área | Directorios |
|---|---|
| **Frontend, Network Map, World GeoIP, GlassWire Graph, Settings (EN/ES), Splash 3D** | `src/`, `index.html`, `vite.config.ts`, `package.json`, `assets/` |
| **Backend Nativo Windows & Linux (ETW Kernel, IP Helper, COM Firewall, `/proc`, `nftables`, Shield DNS, GeoIP)** | `src-tauri/src/`, `src-tauri/Cargo.toml`, `src-tauri/tauri.conf.json` |
| **Contrato Compartido y Documentación** | `CONTRACT.md`, `src/types/telemetry.ts`, `src-tauri/src/models.rs`, `README.md`, `SPEC.md`, `TASKS.md`, `CODE_SIGNING_POLICY.md` |

## Reglas del proyecto
1. **Un solo contrato:** `src/types/telemetry.ts` y `src-tauri/src/models.rs` deben permanecer 1:1 en nombres de campos JSON (`camelCase`).
2. **Privacidad 100% offline:** cero telemetría externa, cero llamadas a APIs HTTP externas para GeoIP, CSP estricto y cero fuentes externas.
3. **Documentación sincronizada:** cualquier cambio estructural en capacidades, privilegios o plataformas debe actualizar `README.md`, `SPEC.md`, `CONTRACT.md`, `TASKS.md` y `CODE_SIGNING_POLICY.md` en el mismo ciclo.
4. **Tests en CI:** todo cambio en Rust debe pasar `cargo check` y `cargo test --lib` en `windows-latest` y `ubuntu-22.04` antes de etiquetar un Release.
