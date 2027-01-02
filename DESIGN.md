# LumenVein Design System (`DESIGN.md`)

> **Aesthetic Direction:** Linear-inspired ultra-refined dark precision (`#08090A` → `#111317` layered charcoal neutrals) fused with **soft dark neumorphism** and **LumenVein's reserved Electric Cyan (`#22D3EE`) brand accent**.  
> **Engineering Principle:** Beauty without GPU waste — **zero `backdrop-filter: blur()`** over live views, pure GPU-composited transforms (`opacity`, `translateY`), and crisp `tabular-nums` hierarchy inspired by **Linear** & **Impeccable** craft standards.

---

## 1. Color Tokens

| Role | Token | Hex / Value | Usage |
|---|---|---|---|
| **Canvas Void** | `--lv-bg` | `#08090A` | Root application background (Linear deep matte charcoal) |
| **Sidebar Surface** | `--lv-sidebar` | `#0C0D10` | Left navigation rail & top bar with `1px` hairline divider |
| **Bento Card Surface** | `--lv-card` | `#111317` | Elevated soft-neumorphic cards & panels |
| **Card Hover Surface** | `--lv-card-hover` | `#16191F` | Tactile hover elevation with brighter hairline rim |
| **Recessed Well** | `--lv-well` | `#0A0B0E` | Odometer drum slots, inputs, and inset stat wells |
| **Hairline Border** | `--lv-border` | `rgba(255, 255, 255, 0.07)` | Default structural borders (never thick or noisy) |
| **Hover Border** | `--lv-border-hover` | `rgba(255, 255, 255, 0.14)` | Subtle focus/hover luminance step |
| **Text Primary** | `--lv-text-1` | `#F7F8F8` | Titles, hero KPIs, primary labels |
| **Text Secondary** | `--lv-text-2` | `#8A8F98` | Subtitles, metadata, inactive nav items |
| **Text Muted** | `--lv-text-3` | `#5E636B` | Captions, reset hints, secondary timestamps |
| **Brand Accent (Reserved)** | `--lv-cyan` | `#22D3EE` | **Reserved** for LumenVein logo, active nav bar, RX line, usage fill, odometer accents |
| **Active / TX / Safe** | `--lv-emerald` | `#10B981` | `LIVE · ETW`, Shield Active, Upload TX, `100% Offline` lock badge |
| **Blocked / Danger** | `--lv-rose` | `#F43F5E` | Firewall blocked rules, critical alerts, disable actions |
| **Warning / Partial** | `--lv-amber` | `#F59E0B` | Partial privileges, emergency DNS recovery, suspicious alerts |

---

## 2. Soft Dark Neumorphism (Zero Blur Overhead)

Cards gain physical depth through subtle dual-shadow relief rather than heavy CSS blurs:

```css
background: linear-gradient(180deg, #13151B 0%, #101216 100%);
border: 1px solid rgba(255, 255, 255, 0.07);
box-shadow:
  0 12px 28px rgba(0, 0, 0, 0.46),
  0 2px 6px rgba(0, 0, 0, 0.30),
  inset 0 1px 0 rgba(255, 255, 255, 0.065);
```

- **Hover State:** smooth `180ms cubic-bezier(0.22, 1, 0.36, 1)` lift (`translateY(-1px)`), border luminance increase (`rgba(255, 255, 255, 0.14)`), and slightly deeper ambient shadow.
- **No `backdrop-filter: blur()`** anywhere over live canvases or primary containers to keep WebView2 GPU usage at `1–3%` (`0%` when hidden).

---

## 3. Typography & Visual Hierarchy

- **UI Sans:** `"Segoe UI", system-ui, -apple-system, sans-serif` — clean tracking (`-0.015em` on headings).
- **Telemetry Mono:** `"Cascadia Mono", "JetBrains Mono", "Consolas", ui-monospace, monospace` with `font-variant-numeric: tabular-nums` mandatory on every dynamic number (speed, ports, IPs, bytes, counters) to prevent horizontal jitter.
- **3-Tier Hierarchy:**
  1. **Hero Metric (`28px–34px`, `#F7F8F8`, `font-semibold`):** Speed, Active Connections, Odometer count.
  2. **Card Label (`13px`, `#C8CDD6`, `font-medium`):** Calm sentence-case card titles (avoid shouting ALL-CAPS labels everywhere).
  3. **Supporting Metadata (`11px`, `#8A8F98` / `#5E636B`):** Protocol splits, reset time, offline status.

---

## 4. Motion & Micro-Interactions

- **Tab Crossfade:** `180ms cubic-bezier(0.22, 1, 0.36, 1)` transitioning `opacity: 0 → 1` and `translateY(4px) → 0`.
- **Number Odometer (`<NumberOdometer />`):** Vertical rolling `0–9` digit strips driven purely by `transform: translateY(-digit * 1em)` (`420ms cubic-bezier(0.22, 1, 0.36, 1)`). Consumes **0% GPU** when digits are static and respects `prefers-reduced-motion`.
- **Adaptive Canvas Rendering:** `NetworkMapCanvas` runs 60fps during drag/zoom/pan, 30fps during passive monitoring, and pauses completely when minimized (`document.hidden`).

---

## 5. Layout — `Home` Bento Grid (Default View)

Asymmetric 3-column Bento Grid designed for instant scannability with generous spacing (`gap-4`, `p-5`):
1. **Internet Speed (2 cols):** Live `RX ↓` (cyan) + `TX ↑` (emerald) + smooth dual SVG area sparkline.
2. **Web Shield Status (1 col):** Active/Inactive badge, direct tactile toggle switch, `127.0.0.1:53 · IPv4 + IPv6`, and loaded offline domains count.
3. **Blocked Today (1 col):** Mechanical `<NumberOdometer />` drum counter that resets automatically at local midnight (`00:00`).
4. **Active Connections (1 col):** Live socket total with `TCP` / `UDP·QUIC` breakdown + active apps count.
5. **Top Bandwidth App (1 col):** Highest-traffic process with live rate, percentage bar, and 1-click inspect.
6. **Local Network & Top Destination (3 cols full width — 100% Offline):** Active NIC/Gateway, local upstream DNS, and top active remote server resolved from the local offline GeoIP/ASN database (zero external HTTP requests).
