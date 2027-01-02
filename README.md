<p align="center">
  <img src="./assets/lumenvein-hero-banner.png" alt="LumenVein — Private Real-Time Network Map" width="100%" />
</p>

<h1 align="center">LumenVein — Private Real-Time Network Map</h1>

<p align="center">
  <strong>Cross-platform (Windows &amp; Linux) · 100% Offline · Open Source · Built with Tauri v2 (Rust + React 19)</strong>
</p>

<p align="center">
  <a href="https://github.com/TaskmgrPR/lumenvein/releases"><img src="https://img.shields.io/github/v/release/TaskmgrPR/lumenvein?color=22d3ee&label=Release" alt="Latest Release" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/Privacy-100%25%20Offline-0ea5e9.svg" alt="100% Offline" />
  <img src="https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux-38bdf8.svg" alt="Windows and Linux" />
</p>

**LumenVein** *(formerly NetPulse)* is a lightweight, **100% offline**, open-source desktop network monitor and real-time topology map for **Windows and Linux** built with **Tauri v2 (Rust + React 19 + TypeScript)**, inspired by the visual craft of **GlassWire** and **Portmaster**.

> **Beta Status (`v0.7.x`):** LumenVein is under active development and continuous security review. We recommend trying it first **without elevated privileges** to explore the network map and offline GeoIP safely, inspecting the source code, and reviewing firewall rules created under the `NetPulse_` / `LumenVein_` prefix when using Firewall controls.

---

## Key Features / Características

- **Linear-Inspired Bento Home & Design System (`DESIGN.md`):** calm `#08090A` / `#111317` dark charcoal hierarchy with LumenVein's reserved Electric Cyan (`#22D3EE`) brand accent, soft dark neumorphism (zero `backdrop-filter: blur` GPU overhead), Crossfade tab transitions, and mechanical **Number Odometer** counters (daily-resetting `Blocked Today` + live Shield KPIs).
- **Interactive 60fps Network Map (High-DPI Canvas 2D):** live topology `Your PC → Applications → Remote Hosts (GeoIP) + LAN Devices` with persistent angular positions (no per-second jumping), pan, zoom, node dragging, 3.8s grace period, and animated traffic packets.
- **Exact Per-Socket Accounting via Windows ETW Kernel (`LIVE · ETW`):** when running as Administrator on Windows, LumenVein opens a dedicated `EVENT_TRACE_SYSTEM_LOGGER_MODE` (`NetPulseEtwNet`) session with `EVENT_TRACE_FLAG_NETWORK_TCPIP` to measure **real per-socket TCP/UDP/QUIC `rxBps`/`txBps` without disk I/O contamination** and capture real remote destinations for UDP traffic (QUIC, DNS, VoIP, games), with guaranteed cleanup on exit.
- **100% Offline World GeoIP Map (Natural Earth 1:50m):** embedded vector cartography (`world-atlas` + `d3-geo`), geodesic arcs, up to **1200% zoom**, anti-overlap *spiderfy*, and manual **Local Pin** picker. **Zero outbound HTTP calls** — never sends your IPs to external services.
  - Built-in offline IPv4/IPv6 prefix & RIR database.
  - **Optional (city-level offline accuracy):** place `GeoLite2-City.mmdb` (or `dbip-city-lite.mmdb`) and `GeoLite2-ASN.mmdb` in:
    - **Windows:** `%APPDATA%\LumenVein\geoip\` *(auto-migrated from legacy `%APPDATA%\NetPulse\`)*
    - **Linux:** `~/.config/lumenvein/geoip/` *(auto-migrated from legacy `~/.config/netpulse/`)*
- **LumenVein Shield (100% Offline Local DNS Blocker):** dual-stack **UDP + TCP `:53`** DNS sinkhole (`127.0.0.1:53` + `[::1]:53`) in Rust with live exact hit counter, real-time DNS Query Feed (Allowed + Blocked) with 1-click blocking, built-in category filters (malware, pop-unders/IP loggers, trackers, 150+ adult portals), local `.txt`/`.hosts`/AdBlock `||domain^` loader (up to **1,500,000 domains** with HTML-file detection), anti-DoH canary (`use-application-dns.net`), Linux `resolvectl` support, Wi-Fi/NIC roaming watchdog, and crash-safe DNS restoration.
- **Native OS Firewall, Live OS Rules & History:**
  - **Windows Defender Firewall Native COM API (`INetFwPolicy2` / `INetFwRule` / `IEnumVARIANT`):** creates, lists, and deletes firewall rules directly over COM — **zero `netsh.exe` or `powershell.exe` subprocesses** — with executable path canonicalization, protected OS binary blocklist, and atomic outbound/inbound rollback.
  - **Linux `nftables` Native (`table inet netpulse` IPv4+IPv6):** unified blocking and ruleset inspection via `nft` with automatic fallback to `iptables`/`ip6tables`.
  - Persistent block/allow history (`firewall_history.json`) and live viewer for existing OS block rules.
- **Bilingual UI (English / Español), 3D Splash Screen & System Tray:** instant EN/ES language toggle in **Settings**, optional 3D startup Hero Banner splash screen, opt-in native System Tray (D-Bus `StatusNotifierWatcher` verified on Linux), and single-instance lock.

---

## Standard vs Elevated Privileges / Privilegios

| Capability | Standard Mode (`PARTIAL`) | Administrator (Windows) / `sudo` (Linux) |
|---|---|---|
| Interactive Network Map, Offline World GeoIP & NIC Traffic Graph | ✅ Full | ✅ Full |
| TCP + UDP (IPv4/IPv6) sockets of your own apps | ✅ Visible | ✅ Full (includes system/other users) |
| Exact **ETW Kernel** per-socket accounting + real UDP/QUIC hosts (Windows) | ❌ Uses NIC + I/O estimate | ✅ **`LIVE · ETW` active** (zero disk noise) |
| LAN Discovery (ARP + OUI + `/24` scan) | ✅ Available | ✅ Available |
| Read Windows Defender Firewall block rules (Native COM) | ✅ Read-only | ✅ Read + remove LumenVein/NetPulse rules |
| Apply OS Firewall rules (Windows COM / Linux `nftables`) | ❌ Requires elevation | ✅ Active (Windows: App + IP · Linux: IP only) |
| **LumenVein Shield** (Local DNS Sinkhole `:53` + OS DNS switch) | ❌ Requires elevation *(shows recovery banner if pending)* | ✅ Active |

---

## Technical Transparency / Transparencia Técnica

- **Bandwidth attribution:**
  - **Elevated Windows (`LIVE · ETW`):** uses real Windows Kernel ETW events (`EVENT_TRACE_FLAG_NETWORK_TCPIP` for `TcpIp` & `UdpIp`) for exact per-socket bytes without disk I/O noise, plus real remote UDP/QUIC hosts.
  - **Non-elevated Windows & Linux:** global totals come directly from OS NIC counters (`GetIfTable2` / `/proc/net/dev`), while per-app breakdown uses a weighted estimate based on active sockets and process I/O (`GetProcessIoCounters` / `/proc/<pid>/io`). Linux eBPF per-socket accounting is on the roadmap.
- **Native Firewall & Linux scope:** Windows uses native COM (`INetFwPolicy2`/`INetFwRule`, zero CLI spawning); Linux uses `nftables` (`table inet netpulse`) with `iptables`/`ip6tables` fallback, scoped strictly to **remote IP blocking** so we never accidentally block your entire user UID.
- **Browser DoH (DNS-over-HTTPS):** browsers with *Secure DNS* enabled may bypass `127.0.0.1:53`. The live DNS Monitor in *Web Shield* alerts you if browser traffic isn't hitting the local sinkhole so you can disable DoH in `chrome://settings/security`.

---

## Verified Windows Stress & Crash-Recovery Tests (`v0.7.1`)

Live brute-force benchmarks run on **Windows x64 (Administrator · `LIVE · ETW`)** against local `127.0.0.1:53` using [`scripts/stress-test-shield.ps1`](./scripts/stress-test-shield.ps1) (full report in [`docs/WINDOWS_STRESS_TEST.md`](./docs/WINDOWS_STRESS_TEST.md)):

| Test Scenario | Load | Throughput | Response Rate | Timeouts / `SERVFAIL` | Avg / P95 Latency |
|---|---|---:|---:|---:|---|
| **Mixed Burst** (`-Mode Mixed`) | 1,500 queries · 64 threads | **949.9 QPS** | **100%** (1,500/1,500) | `0` / `0` | `45.55 ms` / `177.35 ms` |
| **Heavy Sinkhole Burst** (`-Mode BlockedOnly`) | 5,000 queries · 128 threads | **1,925.1 QPS** | **100%** (5,000/5,000) | `0` / `0` | `53.25 ms` / `187.12 ms` |
| **Upstream Cache-Miss Flood** (`-Mode UpstreamFlood`) | 1,500 queries · 128 threads | **783.8 QPS** | **100%** (1,500/1,500) | `0` / `0` | `125.97 ms` / `243.92 ms` |
| **Sudden Kill Recovery** (`taskkill /F /IM lumenvein.exe`) | Force-kill while Shield active | — | **PASS** | — | Browsing remained functional; relaunch + **Enable Shield** self-healed cleanly |

---

## Local Development & Tests

### Requirements
- **Node.js 20+**
- **Rust stable** (`winget install Rustlang.Rustup` on Windows, or `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh` on Linux)
- **Linux (Ubuntu/Debian):**
  ```bash
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libssl-dev
  ```

### Commands
```bash
# 1. Frontend preview (Demo simulator at http://localhost:1420/)
npm install
npm run dev

# 2. Native desktop app (Tauri v2)
npm run tauri dev

# 3. Production frontend build + Rust unit test suite
npm run build
cd src-tauri && cargo test --lib
```

---

## Architecture & Docs
- [`DESIGN.md`](./DESIGN.md) — Linear-inspired dark design system, color tokens, soft neumorphism & motion rules
- [`SPEC.md`](./SPEC.md) — Visual design and architecture overview
- [`CONTRACT.md`](./CONTRACT.md) — Shared IPC contract (`netpulse://snapshot`, `netpulse://alert`, Tauri commands)
- [`CLAUDE.md`](./CLAUDE.md) — Native Rust backend guide (Windows + Linux)
- [`TASKS.md`](./TASKS.md) — Roadmap & completed milestones
- [`docs/WINDOWS_STRESS_TEST.md`](./docs/WINDOWS_STRESS_TEST.md) — Reproducible Windows DNS stress & crash-recovery report (`v0.7.1`)

---

## Privacy, Code Signing & License

- **100% Offline Privacy:** LumenVein collects zero telemetry and never sends your IP addresses to external servers. See [`CODE_SIGNING_POLICY.md`](./CODE_SIGNING_POLICY.md).
- **Code Signing:** Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).
- **License:** Released under the [`MIT`](./LICENSE) license.
