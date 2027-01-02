# Windows Stress & Crash-Recovery Verification Report (`LumenVein v0.7.1`)

This document records the live brute-force DNS stress tests and abrupt process termination (crash-recovery) verification performed on **Windows (x64, Elevated / `LIVE · ETW`)** against **LumenVein `v0.7.1`** (`commit faee38b`).

All tests target **only local loopback (`127.0.0.1:53`)** using the reproducible script included at [`scripts/stress-test-shield.ps1`](../scripts/stress-test-shield.ps1).

---

## 1. Test Environment

| Field | Value |
|---|---|
| **Release** | `LumenVein v0.7.1` (`LumenVein_0.7.1_x64-setup.exe`) |
| **OS** | Windows x64 (Administrator / `LIVE · ETW` active) |
| **Date** | 2027-01-02 |
| **Target Endpoint** | `127.0.0.1:53` (LumenVein Shield local DNS Sinkhole) |
| **Blocklists Active** | Built-in categories + local `.txt` blocklists (`%APPDATA%\LumenVein\blocklists\`, auto-migrated from legacy `%APPDATA%\NetPulse\blocklists\`) |
| **Client Harness** | PowerShell `RunspacePool` raw RFC 1035 UDP/53 (`scripts/stress-test-shield.ps1`) |

---

## 2. DNS Burst Stress Tests (8,000 / 8,000 Queries — 0 Timeouts)

| Scenario | Queries / Threads | Elapsed | Throughput (QPS) | Answered | Blocked (`0.0.0.0`) | Resolved | `NXDOMAIN` | `SERVFAIL` | Timeouts | Avg / P95 / Max Latency | Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---|
| **1. Mixed Burst** (`-Mode Mixed`) | 1,500 / 64 | `1.58 s` | **949.9 QPS** | **100%** (1,500/1,500) | 975 | 375 | 150 | 0 | **0** | `45.55 ms` / `177.35 ms` / `258.61 ms` | ✅ PASS |
| **2. Heavy Sinkhole Burst** (`-Mode BlockedOnly`) | 5,000 / 128 | `2.60 s` | **1,925.1 QPS** | **100%** (5,000/5,000) | 4,000 | 250 | 750 | 0 | **0** | `53.25 ms` / `187.12 ms` / `378.84 ms` | ✅ PASS |
| **3. Cache-Miss Upstream Flood** (`-Mode UpstreamFlood`) | 1,500 / 128 | `1.91 s` | **783.8 QPS** | **100%** (1,500/1,500) | 375 | 0 | 1,125 | 0 | **0** | `125.97 ms` / `243.92 ms` / `302.84 ms` | ✅ PASS |

### Notes on Test 2 (`BlockedOnly`) Breakdown
- The script rotates across 20 sample base domains (`250` unique subdomains per base domain across 5,000 queries).
- 16 of 20 base domains (`4,000` queries) were sinkholed locally to `0.0.0.0`; the remaining 4 (`250` resolved + `750` `NXDOMAIN`) corresponded to optional Shield categories that were toggled off during the run (e.g., Gambling).

### Notes on Test 3 (`UpstreamFlood`)
- Uses RFC 2606 `.invalid` subdomains (`stress-NNNNN.lumenvein.invalid`) so every unblocked query forces a genuine cache miss through the `512`-permit upstream concurrency limiter without flooding real third-party sites.
- Zero timeouts, zero `SERVFAIL` saturation errors, UI remained responsive thanks to decoupled `350 ms` status emission.

---

## 3. Sudden Termination & DNS Self-Healing Test (`taskkill /F`)

To verify that an abrupt kill (simulating a hard crash or power interruption while Shield is active) cannot permanently break system internet access or leave Shield unable to restart:

1. Enabled **LumenVein Shield** as Administrator (`127.0.0.1:53` active).
2. Force-terminated the process mid-session:
   ```powershell
   taskkill /F /IM lumenvein.exe
   ```
3. **Observed result:**
   - Process terminated immediately.
   - Tested normal web browsing in the browser — connectivity continued working without getting stuck offline.
   - Relaunched **LumenVein** as Administrator and clicked **Enable Shield / Activar Escudo**.
   - **Self-healing path succeeded cleanly:** Shield re-initialized and re-enabled without manual adapter repair or errors.
   - Permanent **Restore DNS / Restaurar DNS** button also remains available at all times inside **Web Shield** to reset any adapter pointing to `127.0.0.1`/`::1` back to DHCP and flush the Windows DNS cache (`Clear-DnsClientCache`).

---

## 4. How to Reproduce on Windows

With **LumenVein (`v0.7.1`+)** running as Administrator and **LumenVein Shield** enabled:

```powershell
# 1. Mixed burst (1,500 queries, 64 concurrent threads)
powershell -ExecutionPolicy Bypass -File ".\scripts\stress-test-shield.ps1"

# 2. Heavy sinkhole burst (5,000 queries, 128 concurrent threads)
powershell -ExecutionPolicy Bypass -File ".\scripts\stress-test-shield.ps1" -TotalQueries 5000 -Threads 128 -Mode BlockedOnly

# 3. Upstream cache-miss flood (1,500 queries, 128 concurrent threads)
powershell -ExecutionPolicy Bypass -File ".\scripts\stress-test-shield.ps1" -TotalQueries 1500 -Threads 128 -Mode UpstreamFlood
```

> **Scope & Transparency:** These benchmarks were measured on the maintainer's Windows x64 machine over local loopback (`127.0.0.1:53`). Actual QPS and latency on other systems will vary depending on CPU, active local blocklists, and upstream ISP/router DNS latency. Independent Linux stress benchmarks are welcome via pull request or issue.
