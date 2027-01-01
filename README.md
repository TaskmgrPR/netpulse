# NetPulse — Live Desktop Network Map (Windows & Linux)

**NetPulse** es una aplicación de escritorio ligera y open-source para **Windows y Linux** construida con **Tauri v2 (Rust + React/TypeScript)**, inspirada en el diseño visual moderno de **GlassWire** y **Portmaster**.

---

## Características

- **Network Map Interactivo (Canvas 2D High-DPI):** topología en vivo `Tu PC → Aplicaciones → Hosts Remotos (GeoIP) + Dispositivos LAN` con pan, zoom, arrastre de nodos, resaltado de rutas completas y paquetes animados por ancho de banda.
- **Mapa Mundial GeoIP (100% offline con zoom y pan):** zoom interactivo (100%–800%), arrastre, separación automática anti-solapamiento de conexiones cercanas y arcos luminosos. **Cero llamadas HTTP salientes** — nunca envía tus IPs a servidores de terceros.
  - Incluye base offline integrada de prefijos IPv4 y rangos RIR.
  - **Opcional (precisión por ciudad 100% offline):** coloca `GeoLite2-City.mmdb` (o `dbip-city-lite.mmdb`) y `GeoLite2-ASN.mmdb` en:
    - **Windows:** `%APPDATA%\NetPulse\geoip\`
    - **Linux:** `~/.config/netpulse/geoip/`
- **Gráfico de Tráfico en Vivo (estilo GlassWire):** línea de tiempo colapsable con curvas de descarga/subida y pines de alertas.
- **Inspector Lateral y Control Rápido (estilo Portmaster):** detalle por aplicación, host remoto o dispositivo LAN con botón rápido de **Bloquear / Permitir**.
- **Cross-platform:** un mismo código compilado a binarios nativos ligeros (~50–80 MB RAM) para **Windows** (`.exe` / `.msi`) y **Linux** (`.AppImage` / `.deb`).

---

## Desarrollo local

### Requisitos
- **Node.js 20+**
- **Rust** (`winget install Rustlang.Rustup` en Windows, o `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh` en Linux)
- En **Linux (Ubuntu/Debian)** instala dependencias de WebKitGTK:
  ```bash
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libssl-dev
  ```

### Correr solo la interfaz (Modo Demo instantáneo)
```bash
npm install
npm run dev
```
Abre `http://localhost:1420/`.

### Correr la app de escritorio nativa (Tauri v2)
```bash
npm run tauri dev
```

### Generar instaladores automáticamente en GitHub (Windows + Linux)
Este repo incluye `.github/workflows/release.yml`. Cuando empujes una etiqueta de versión:
```bash
git tag v0.1.0
git push origin v0.1.0
```
GitHub Actions compila automáticamente en paralelo:
- **Windows:** instaladores `.exe` (NSIS) y `.msi`
- **Linux:** `.AppImage` y `.deb`

Y los deja adjuntos en **GitHub Releases** listos para descargar y compartir.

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
