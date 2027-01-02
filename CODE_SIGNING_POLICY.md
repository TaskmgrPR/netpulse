# Code Signing Policy & Privacy Policy — LumenVein

Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

---

## 1. Code Signing Policy

### Scope of Signed Artifacts
Only official release builds of **LumenVein** *(formerly NetPulse)* for Windows produced automatically by our public GitHub Actions workflow (`.github/workflows/release.yml`) from tagged commits on `https://github.com/TaskmgrPR/lumenvein` are submitted for signing:
- Windows NSIS installer (`LumenVein_*_x64-setup.exe`)
- Windows MSI installer (`LumenVein_*_x64_en-US.msi`)
- Main Windows application binary (`lumenvein.exe`)

Local developer builds, pull request previews, and third-party forks are **never** signed.

### Build Environment
All signed artifacts are built exclusively inside clean, reproducible GitHub Actions cloud runners directly from public source code in this repository, with zero proprietary or closed-source components.

### Team Roles & Security
- **Committers / Authors:** `TaskmgrPR` (Xavier Clemente)
- **Reviewers:** `TaskmgrPR` (external pull requests require maintainer review before merge)
- **Approvers:** `TaskmgrPR` (manually authorizes release signing requests)
- Multi-Factor Authentication (MFA / 2FA) is enforced on GitHub and SignPath accounts for all maintainers and approvers.

### Publisher Identity
Official Windows releases are signed with a certificate issued to the **SignPath Foundation**, which is displayed as the publisher by Windows SmartScreen and UAC prompts.

---

## 2. Privacy Policy

**LumenVein is 100% offline by design and does not collect, transmit, or sell any user data.**

- **Zero Telemetry & Zero Analytics:** LumenVein never phones home, never collects usage analytics, crash reports, or device identifiers.
- **Zero Outbound IP Lookups:** All GeoIP classification is performed 100% locally on your device using an embedded IPv4/IPv6 prefix database and optional user-supplied offline MaxMind/DB-IP `.mmdb` files. Your connected IP addresses are never sent to external third-party HTTP/HTTPS APIs.
- **Local Reverse DNS & Local DNS Shield:** Optional hostname resolution uses only your operating system's local DNS resolver, and the opt-in local DNS sinkhole runs exclusively on `127.0.0.1:53` / `[::1]:53` with user-controlled offline blocklists.
- **Local-Only Native Firewall Rules:** Firewall block/allow toggles modify only local OS firewall rules via native Windows Defender Firewall COM API (`INetFwPolicy2`/`INetFwRule`, prefixed `NetPulse_` for backward compatibility) or Linux `nftables` (`table inet netpulse`, with `iptables`/`ip6tables` fallback), and only when explicitly requested by the user.

---

## 3. Uninstallation & Issue Reporting

- **Windows:** Uninstall cleanly via **Settings → Apps → Installed Apps → LumenVein → Uninstall** (or the standard Windows uninstaller). Any firewall rules created by LumenVein can be inspected or removed in Windows Defender Firewall under rules prefixed with `NetPulse_`.
- **Linux:** Remove with `sudo apt remove lumenvein` (`.deb`), `sudo dnf remove lumenvein` (`.rpm`), or delete the `.AppImage` file.
- **Security & Bug Reports:** Please open an issue at https://github.com/TaskmgrPR/lumenvein/issues.
