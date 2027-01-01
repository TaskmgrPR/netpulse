# Code Signing Policy & Privacy Policy

Free code signing provided by [SignPath.io](https://about.signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

---

## 1. Code Signing Policy

### Scope of Signed Artifacts
Only official release builds of **NetPulse** for Windows produced automatically by our public GitHub Actions workflow (`.github/workflows/release.yml`) from tagged commits on `https://github.com/TaskmgrPR/netpulse` are submitted for signing:
- Windows NSIS installer (`NetPulse_*_x64-setup.exe`)
- Windows MSI installer (`NetPulse_*_x64_en-US.msi`)
- Main Windows application binary (`netpulse.exe`)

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

**NetPulse is 100% offline by design and does not collect, transmit, or sell any user data.**

- **Zero Telemetry & Zero Analytics:** NetPulse never phones home, never collects usage analytics, crash reports, or device identifiers.
- **Zero Outbound IP Lookups:** All GeoIP classification is performed 100% locally on your device using an embedded IPv4 prefix database and optional user-supplied offline MaxMind/DB-IP `.mmdb` files. Your connected IP addresses are never sent to external third-party HTTP/HTTPS APIs.
- **Local Reverse DNS:** Optional hostname resolution uses only your operating system's standard local DNS resolver.
- **Local-Only Firewall Rules:** Firewall block/allow toggles modify only local OS firewall rules (`Windows Firewall` rules prefixed with `NetPulse_` on Windows, or `iptables` rules commented `NetPulse_` on Linux) and only when explicitly clicked by the user.

---

## 3. Uninstallation & Issue Reporting

- **Windows:** Uninstall cleanly via **Settings → Apps → Installed Apps → NetPulse → Uninstall** (or the standard Windows uninstaller). Any firewall rules created by NetPulse can be inspected or removed in Windows Defender Firewall under rules prefixed with `NetPulse_`.
- **Linux:** Remove with `sudo apt remove netpulse` (`.deb`), `sudo dnf remove netpulse` (`.rpm`), or delete the `.AppImage` file.
- **Security & Bug Reports:** Please open an issue at https://github.com/TaskmgrPR/netpulse/issues.
