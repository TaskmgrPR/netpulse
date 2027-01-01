# NetPulse — Data & IPC Contract (`CONTRACT.md`)

Este archivo define el **contrato único de verdad** entre el Frontend (`src/types/telemetry.ts`) y el Backend Rust (`src-tauri/src/models.rs`).

> **Regla de oro:** Cualquier cambio en nombres de campos, tipos o nombres de eventos/comandos debe actualizarse en los 3 lugares: `CONTRACT.md`, `src/types/telemetry.ts` y `src-tauri/src/models.rs`.

Todas las estructuras JSON se serializan en **`camelCase`** (`#[serde(rename_all = "camelCase")]` en Rust).

---

## 1. Tauri Events (Backend → Frontend)

### `netpulse://snapshot`
Emitido por el backend cada **1000 ms** (1 Hz) con el estado completo del mapa de red y el último punto de tráfico.

**Payload:** `TelemetrySnapshot`

```ts
export type EngineMode = "live" | "partial" | "mock";
export type FirewallPolicy = "allow" | "block";
export type TransportProtocol = "TCP" | "UDP" | "ICMP" | "QUIC" | "OTHER";
export type ConnectionState =
  | "ESTABLISHED"
  | "LISTEN"
  | "SYN_SENT"
  | "TIME_WAIT"
  | "CLOSE_WAIT"
  | "UDP_ACTIVE"
  | "BLOCKED";

export interface TelemetrySnapshot {
  timestampMs: number;              // Epoch UTC en ms
  engineMode: EngineMode;           // "live" cuando ETW + IP Helper estén activos
  elevated: boolean;                // true si corre como Administrador en Windows
  localHost: LocalHostInfo;
  totals: BandwidthTotals;
  apps: AppNode[];
  remoteHosts: RemoteHostNode[];
  lanDevices: LanDeviceNode[];
  connections: ConnectionEdge[];
  historyPoint: TrafficPoint;       // Punto más reciente para el gráfico GlassWire
}

export interface LocalHostInfo {
  hostname: string;
  localIp: string;
  gatewayIp: string;
  interfaceName: string;            // Ej: "Wi-Fi" o "Ethernet"
  lat?: number;                     // Opcional: ubicación aproximada para World Map
  lon?: number;
  countryCode?: string;             // Ej: "PR", "US", "ES"
}

export interface BandwidthTotals {
  rxBps: number;                    // Bytes recibidos por segundo (descarga)
  txBps: number;                    // Bytes enviados por segundo (subida)
  totalRxBytes: number;             // Acumulado de la sesión
  totalTxBytes: number;
  activeConnections: number;
  blockedCount: number;
}

export interface AppNode {
  id: string;                       // Ej: "app:chrome.exe" (estable por ejecutable normalizado)
  name: string;                     // Ej: "Google Chrome"
  processName: string;              // Ej: "chrome.exe"
  exePath: string;                  // Ruta completa en Windows
  pids: number[];                   // PIDs agrupados bajo el mismo ejecutable
  category: "browser" | "dev" | "system" | "media" | "messaging" | "game" | "other";
  policy: FirewallPolicy;
  rxBps: number;
  txBps: number;
  totalRxBytes: number;
  totalTxBytes: number;
  connectionCount: number;
  firstSeenMs: number;
  isNew?: boolean;                  // true durante los primeros 60s desde firstSeenMs
}

export interface RemoteHostNode {
  id: string;                       // Ej: "host:142.250.190.78"
  ip: string;
  hostname?: string;                // Reverse DNS o SNI si disponible
  countryCode: string;              // ISO-2, ej: "US", "DE", "JP", "UN" si desconocido
  countryName: string;
  city?: string;
  asn?: string;                     // Ej: "AS15169 Google LLC"
  org?: string;                     // Ej: "Google LLC", "Cloudflare"
  lat?: number;
  lon?: number;
  rxBps: number;
  txBps: number;
  totalRxBytes: number;
  totalTxBytes: number;
  reputation: "trusted" | "neutral" | "suspicious";
  blocked: boolean;
}

export interface LanDeviceNode {
  id: string;                       // Ej: "lan:192.168.1.1"
  ip: string;
  mac: string;
  hostname?: string;
  vendor?: string;                  // OUI lookup, ej: "Apple, Inc.", "Ubiquiti"
  deviceType: "router" | "phone" | "pc" | "iot" | "server" | "unknown";
  isGateway: boolean;
  online: boolean;
  rxBps: number;
  txBps: number;
  lastSeenMs: number;
}

export interface ConnectionEdge {
  id: string;                       // Clave determinista: "{appId}->{targetId}:{remotePort}:{protocol}"
  appId: string;
  targetId: string;                 // Apunta a RemoteHostNode.id o LanDeviceNode.id
  targetKind: "remote" | "lan";
  protocol: TransportProtocol;
  localPort: number;
  remotePort: number;
  state: ConnectionState;
  rxBps: number;
  txBps: number;
  encrypted: boolean;               // Heurística (443, 8443, 22, 993, QUIC, etc.)
  blocked: boolean;
}

export interface TrafficPoint {
  timestampMs: number;
  rxBps: number;
  txBps: number;
  alertId?: string;                 // Si hubo una alerta exactamente en este segundo
}
```

---

### `netpulse://alert`
Emitido cuando ocurre un evento relevante (nueva app conectándose por primera vez, nuevo dispositivo en la LAN, pico anómalo o bloqueo).

**Payload:** `NetworkAlert`

```ts
export interface NetworkAlert {
  id: string;
  timestampMs: number;
  severity: "info" | "warning" | "critical";
  kind: "new_app" | "new_lan_device" | "traffic_spike" | "blocked_attempt" | "suspicious_host";
  title: string;
  detail: string;
  relatedNodeId?: string;
}
```

---

## 2. Tauri Commands (Frontend → Backend via `invoke()`)

| Command | Args (JSON) | Return Type | Descripción |
|---|---|---|---|
| `get_engine_status` | `{}` | `EngineStatus` | Devuelve estado de elevación, módulos activos (ETW, IPHelper, GeoIP, LAN, Firewall) y modo (`live`/`partial`/`mock`). |
| `get_initial_snapshot` | `{}` | `TelemetrySnapshot` | Devuelve el snapshot más reciente al abrir la app para hidratar el mapa inmediatamente. |
| `set_app_firewall_policy` | `{ appId: string, exePath: string, policy: "allow" \| "block" }` | `PolicyResult` | Crea o elimina regla de bloqueo para ese ejecutable en Windows Firewall. |
| `set_host_block` | `{ ip: string, blocked: boolean }` | `PolicyResult` | Bloquea o desbloquea tráfico hacia/desde una IP remota específica. |
| `trigger_lan_scan` | `{}` | `LanScanResult` | Fuerza un refresco inmediato de la tabla ARP y descubrimiento LAN. |

```ts
export interface EngineStatus {
  engineMode: EngineMode;
  elevated: boolean;
  etwActive: boolean;
  ipHelperActive: boolean;
  lanScannerActive: boolean;
  geoipLoaded: boolean;
  firewallReady: boolean;
  message?: string;
}

export interface PolicyResult {
  success: boolean;
  message: string;
}

export interface LanScanResult {
  discoveredCount: number;
  durationMs: number;
}
```
