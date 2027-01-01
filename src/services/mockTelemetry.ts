import {
  AppNode,
  ConnectionEdge,
  FirewallPolicy,
  LanDeviceNode,
  LocalHostInfo,
  NetworkAlert,
  RemoteHostNode,
  TelemetrySnapshot,
  TrafficPoint,
} from "../types/telemetry";

interface SeedApp {
  id: string;
  name: string;
  processName: string;
  exePath: string;
  pids: number[];
  category: AppNode["category"];
  baseRx: number;
  baseTx: number;
}

interface SeedRemote {
  id: string;
  ip: string;
  hostname: string;
  countryCode: string;
  countryName: string;
  city: string;
  asn: string;
  org: string;
  lat: number;
  lon: number;
  reputation: RemoteHostNode["reputation"];
}

interface SeedEdge {
  appId: string;
  targetId: string;
  targetKind: "remote" | "lan";
  protocol: ConnectionEdge["protocol"];
  localPort: number;
  remotePort: number;
  encrypted: boolean;
  weight: number;
}

const LOCAL_HOST: LocalHostInfo = {
  hostname: "HACKMAN-WORKSTATION",
  localIp: "192.168.1.42",
  gatewayIp: "192.168.1.1",
  interfaceName: "Wi-Fi 6E · 5 GHz",
  lat: 18.4655,
  lon: -66.1057,
  countryCode: "PR",
};

const SEED_APPS: SeedApp[] = [
  {
    id: "app:chrome.exe",
    name: "Google Chrome",
    processName: "chrome.exe",
    exePath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    pids: [14280, 14512, 18904],
    category: "browser",
    baseRx: 1_850_000,
    baseTx: 210_000,
  },
  {
    id: "app:code.exe",
    name: "VS Code",
    processName: "Code.exe",
    exePath: "C:\\Users\\HackmanPR\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
    pids: [9844, 10212],
    category: "dev",
    baseRx: 280_000,
    baseTx: 145_000,
  },
  {
    id: "app:discord.exe",
    name: "Discord",
    processName: "Discord.exe",
    exePath: "C:\\Users\\HackmanPR\\AppData\\Local\\Discord\\app-1.0.9175\\Discord.exe",
    pids: [11040, 11088],
    category: "messaging",
    baseRx: 420_000,
    baseTx: 190_000,
  },
  {
    id: "app:spotify.exe",
    name: "Spotify",
    processName: "Spotify.exe",
    exePath: "C:\\Users\\HackmanPR\\AppData\\Roaming\\Spotify\\Spotify.exe",
    pids: [16402],
    category: "media",
    baseRx: 640_000,
    baseTx: 24_000,
  },
  {
    id: "app:steam.exe",
    name: "Steam Client",
    processName: "steam.exe",
    exePath: "C:\\Program Files (x86)\\Steam\\steam.exe",
    pids: [7712],
    category: "game",
    baseRx: 1_240_000,
    baseTx: 92_000,
  },
  {
    id: "app:obsidian.exe",
    name: "Obsidian Sync",
    processName: "Obsidian.exe",
    exePath: "C:\\Users\\HackmanPR\\AppData\\Local\\Obsidian\\Obsidian.exe",
    pids: [13220],
    category: "dev",
    baseRx: 62_000,
    baseTx: 48_000,
  },
  {
    id: "app:svchost.exe",
    name: "Windows Telemetry / DNS",
    processName: "svchost.exe",
    exePath: "C:\\Windows\\System32\\svchost.exe",
    pids: [1840, 2196],
    category: "system",
    baseRx: 94_000,
    baseTx: 38_000,
  },
];

const SEED_REMOTES: SeedRemote[] = [
  {
    id: "host:142.250.190.78",
    ip: "142.250.190.78",
    hostname: "mia07s54-in-f14.1e100.net",
    countryCode: "US",
    countryName: "United States",
    city: "Miami",
    asn: "AS15169",
    org: "Google LLC",
    lat: 25.7617,
    lon: -80.1918,
    reputation: "trusted",
  },
  {
    id: "host:104.18.32.7",
    ip: "104.18.32.7",
    hostname: "edge.cloudflare.com",
    countryCode: "US",
    countryName: "United States",
    city: "Ashburn",
    asn: "AS13335",
    org: "Cloudflare, Inc.",
    lat: 39.0438,
    lon: -77.4874,
    reputation: "trusted",
  },
  {
    id: "host:140.82.114.4",
    ip: "140.82.114.4",
    hostname: "api.github.com",
    countryCode: "US",
    countryName: "United States",
    city: "Virginia",
    asn: "AS36459",
    org: "GitHub, Inc.",
    lat: 37.4316,
    lon: -78.6569,
    reputation: "trusted",
  },
  {
    id: "host:162.159.135.232",
    ip: "162.159.135.232",
    hostname: "gateway.discord.gg",
    countryCode: "NL",
    countryName: "Netherlands",
    city: "Amsterdam",
    asn: "AS13335",
    org: "Discord / Cloudflare",
    lat: 52.3676,
    lon: 4.9041,
    reputation: "trusted",
  },
  {
    id: "host:35.186.224.25",
    ip: "35.186.224.25",
    hostname: "audio-ak-spotify-com.akamaized.net",
    countryCode: "DE",
    countryName: "Germany",
    city: "Frankfurt",
    asn: "AS15169",
    org: "Spotify / GCP",
    lat: 50.1109,
    lon: 8.6821,
    reputation: "trusted",
  },
  {
    id: "host:155.133.248.36",
    ip: "155.133.248.36",
    hostname: "valve-cdn.steampowered.com",
    countryCode: "GB",
    countryName: "United Kingdom",
    city: "London",
    asn: "AS32590",
    org: "Valve Corporation",
    lat: 51.5072,
    lon: -0.1276,
    reputation: "trusted",
  },
  {
    id: "host:52.168.117.169",
    ip: "52.168.117.169",
    hostname: "v10.events.data.microsoft.com",
    countryCode: "IE",
    countryName: "Ireland",
    city: "Dublin",
    asn: "AS8075",
    org: "Microsoft Corporation",
    lat: 53.3498,
    lon: -6.2603,
    reputation: "neutral",
  },
  {
    id: "host:185.220.101.44",
    ip: "185.220.101.44",
    hostname: "unverified-relay.net",
    countryCode: "JP",
    countryName: "Japan",
    city: "Tokyo",
    asn: "AS205100",
    org: "Unknown Transit",
    lat: 35.6762,
    lon: 139.6503,
    reputation: "suspicious",
  },
];

const SEED_LAN: Omit<LanDeviceNode, "rxBps" | "txBps" | "lastSeenMs">[] = [
  {
    id: "lan:192.168.1.1",
    ip: "192.168.1.1",
    mac: "74:AC:B9:4E:12:01",
    hostname: "UniFi-Gateway.local",
    vendor: "Ubiquiti Inc.",
    deviceType: "router",
    isGateway: true,
    online: true,
  },
  {
    id: "lan:192.168.1.18",
    ip: "192.168.1.18",
    mac: "00:11:32:9A:44:C2",
    hostname: "Synology-NAS.local",
    vendor: "Synology Inc.",
    deviceType: "server",
    isGateway: false,
    online: true,
  },
  {
    id: "lan:192.168.1.64",
    ip: "192.168.1.64",
    mac: "F0:18:98:77:B1:8E",
    hostname: "iPhone-16-Pro.local",
    vendor: "Apple, Inc.",
    deviceType: "phone",
    isGateway: false,
    online: true,
  },
  {
    id: "lan:192.168.1.91",
    ip: "192.168.1.91",
    mac: "3C:71:BF:22:09:AA",
    hostname: "Studio-LED-Hub.local",
    vendor: "Espressif IoT",
    deviceType: "iot",
    isGateway: false,
    online: true,
  },
];

const SEED_EDGES: SeedEdge[] = [
  { appId: "app:chrome.exe", targetId: "host:142.250.190.78", targetKind: "remote", protocol: "QUIC", localPort: 54120, remotePort: 443, encrypted: true, weight: 0.58 },
  { appId: "app:chrome.exe", targetId: "host:104.18.32.7", targetKind: "remote", protocol: "TCP", localPort: 54188, remotePort: 443, encrypted: true, weight: 0.34 },
  { appId: "app:chrome.exe", targetId: "host:185.220.101.44", targetKind: "remote", protocol: "TCP", localPort: 54911, remotePort: 8080, encrypted: false, weight: 0.08 },
  { appId: "app:code.exe", targetId: "host:140.82.114.4", targetKind: "remote", protocol: "TCP", localPort: 51204, remotePort: 443, encrypted: true, weight: 0.72 },
  { appId: "app:code.exe", targetId: "lan:192.168.1.18", targetKind: "lan", protocol: "TCP", localPort: 51310, remotePort: 445, encrypted: true, weight: 0.28 },
  { appId: "app:discord.exe", targetId: "host:162.159.135.232", targetKind: "remote", protocol: "UDP", localPort: 50012, remotePort: 50004, encrypted: true, weight: 1.0 },
  { appId: "app:spotify.exe", targetId: "host:35.186.224.25", targetKind: "remote", protocol: "TCP", localPort: 52890, remotePort: 443, encrypted: true, weight: 1.0 },
  { appId: "app:steam.exe", targetId: "host:155.133.248.36", targetKind: "remote", protocol: "TCP", localPort: 57102, remotePort: 443, encrypted: true, weight: 1.0 },
  { appId: "app:obsidian.exe", targetId: "host:104.18.32.7", targetKind: "remote", protocol: "TCP", localPort: 58014, remotePort: 443, encrypted: true, weight: 0.6 },
  { appId: "app:obsidian.exe", targetId: "lan:192.168.1.18", targetKind: "lan", protocol: "TCP", localPort: 58044, remotePort: 443, encrypted: true, weight: 0.4 },
  { appId: "app:svchost.exe", targetId: "lan:192.168.1.1", targetKind: "lan", protocol: "UDP", localPort: 53411, remotePort: 53, encrypted: false, weight: 0.52 },
  { appId: "app:svchost.exe", targetId: "host:52.168.117.169", targetKind: "remote", protocol: "TCP", localPort: 53488, remotePort: 443, encrypted: true, weight: 0.48 },
];

export class MockTelemetryEngine {
  private tickCount = 0;
  private startMs = Date.now() - 45_000;
  private appPolicies = new Map<string, FirewallPolicy>();
  private blockedHosts = new Set<string>();
  private appTotals = new Map<string, { rx: number; tx: number }>();
  private hostTotals = new Map<string, { rx: number; tx: number }>();
  private sessionRx = 482_000_000;
  private sessionTx = 86_500_000;

  constructor() {
    for (const app of SEED_APPS) {
      this.appPolicies.set(app.id, "allow");
      this.appTotals.set(app.id, {
        rx: app.baseRx * (22 + Math.random() * 60),
        tx: app.baseTx * (22 + Math.random() * 60),
      });
    }
    for (const h of SEED_REMOTES) {
      this.hostTotals.set(h.id, {
        rx: 12_000_000 + Math.random() * 85_000_000,
        tx: 2_500_000 + Math.random() * 14_000_000,
      });
    }
  }

  public setAppPolicy(appId: string, policy: FirewallPolicy): void {
    this.appPolicies.set(appId, policy);
  }

  public setHostBlock(ip: string, blocked: boolean): void {
    const host = SEED_REMOTES.find((h) => h.ip === ip || h.id === ip);
    if (!host) return;
    if (blocked) {
      this.blockedHosts.add(host.id);
    } else {
      this.blockedHosts.delete(host.id);
    }
  }

  public generateSeedHistory(points = 60): TrafficPoint[] {
    const now = Date.now();
    const out: TrafficPoint[] = [];
    for (let i = points; i >= 1; i--) {
      const t = now - i * 1000;
      const wave = 0.65 + 0.35 * Math.sin(i * 0.24) + 0.18 * Math.cos(i * 0.61);
      const burst = i === 18 || i === 42 ? 2.2 : 1;
      out.push({
        timestampMs: t,
        rxBps: Math.round(2_400_000 * wave * burst),
        txBps: Math.round(520_000 * (0.7 + 0.3 * Math.cos(i * 0.19))),
      });
    }
    return out;
  }

  public createInitialAlerts(): NetworkAlert[] {
    const now = Date.now();
    return [
      {
        id: "alert-init-1",
        timestampMs: now - 32_000,
        severity: "warning",
        kind: "suspicious_host",
        title: "Conexión sin cifrar detectada",
        detail: "chrome.exe abrió tráfico HTTP (puerto 8080) hacia 185.220.101.44 (JP).",
        relatedNodeId: "host:185.220.101.44",
      },
      {
        id: "alert-init-2",
        timestampMs: now - 14_000,
        severity: "info",
        kind: "new_lan_device",
        title: "Dispositivo LAN identificado",
        detail: "Synology-NAS.local (192.168.1.18) activo en tu subred local.",
        relatedNodeId: "lan:192.168.1.18",
      },
    ];
  }

  public nextTick(): { snapshot: TelemetrySnapshot; alert?: NetworkAlert } {
    this.tickCount += 1;
    const now = Date.now();
    const phase = this.tickCount * 0.35;
    const isSpike = this.tickCount % 23 === 0;

    const appRxMap = new Map<string, number>();
    const appTxMap = new Map<string, number>();
    const hostRxMap = new Map<string, number>();
    const hostTxMap = new Map<string, number>();
    const lanRxMap = new Map<string, number>();
    const lanTxMap = new Map<string, number>();

    const connections: ConnectionEdge[] = [];
    let blockedCount = 0;

    for (const seed of SEED_EDGES) {
      const appSeed = SEED_APPS.find((a) => a.id === seed.appId)!;
      const appBlocked = this.appPolicies.get(seed.appId) === "block";
      const hostBlocked = this.blockedHosts.has(seed.targetId);
      const blocked = appBlocked || hostBlocked;

      const jitter = 0.72 + Math.abs(Math.sin(phase + seed.localPort * 0.01)) * 0.58;
      const spikeBoost = isSpike && seed.appId === "app:steam.exe" ? 2.6 : 1;

      const rxBps = blocked
        ? 0
        : Math.round(appSeed.baseRx * seed.weight * jitter * spikeBoost);
      const txBps = blocked ? 0 : Math.round(appSeed.baseTx * seed.weight * jitter);

      if (blocked) blockedCount += 1;

      appRxMap.set(seed.appId, (appRxMap.get(seed.appId) ?? 0) + rxBps);
      appTxMap.set(seed.appId, (appTxMap.get(seed.appId) ?? 0) + txBps);

      if (seed.targetKind === "remote") {
        hostRxMap.set(seed.targetId, (hostRxMap.get(seed.targetId) ?? 0) + rxBps);
        hostTxMap.set(seed.targetId, (hostTxMap.get(seed.targetId) ?? 0) + txBps);
      } else {
        lanRxMap.set(seed.targetId, (lanRxMap.get(seed.targetId) ?? 0) + rxBps);
        lanTxMap.set(seed.targetId, (lanTxMap.get(seed.targetId) ?? 0) + txBps);
      }

      connections.push({
        id: `${seed.appId}->${seed.targetId}:${seed.remotePort}:${seed.protocol}`,
        appId: seed.appId,
        targetId: seed.targetId,
        targetKind: seed.targetKind,
        protocol: seed.protocol,
        localPort: seed.localPort,
        remotePort: seed.remotePort,
        state: blocked
          ? "BLOCKED"
          : seed.protocol === "UDP"
            ? "UDP_ACTIVE"
            : "ESTABLISHED",
        rxBps,
        txBps,
        encrypted: seed.encrypted,
        blocked,
      });
    }

    let totalRxBps = 0;
    let totalTxBps = 0;

    const apps: AppNode[] = SEED_APPS.map((a, idx) => {
      const rxBps = appRxMap.get(a.id) ?? 0;
      const txBps = appTxMap.get(a.id) ?? 0;
      totalRxBps += rxBps;
      totalTxBps += txBps;

      const prev = this.appTotals.get(a.id) ?? { rx: 0, tx: 0 };
      prev.rx += rxBps;
      prev.tx += txBps;
      this.appTotals.set(a.id, prev);

      const policy = this.appPolicies.get(a.id) ?? "allow";
      const connectionCount = connections.filter((c) => c.appId === a.id).length;

      return {
        id: a.id,
        name: a.name,
        processName: a.processName,
        exePath: a.exePath,
        pids: a.pids,
        category: a.category,
        policy,
        rxBps,
        txBps,
        totalRxBytes: Math.round(prev.rx),
        totalTxBytes: Math.round(prev.tx),
        connectionCount,
        firstSeenMs: this.startMs + idx * 4_500,
        isNew: idx === 5 && this.tickCount < 20,
      };
    });

    const remoteHosts: RemoteHostNode[] = SEED_REMOTES.map((h) => {
      const rxBps = hostRxMap.get(h.id) ?? 0;
      const txBps = hostTxMap.get(h.id) ?? 0;
      const prev = this.hostTotals.get(h.id) ?? { rx: 0, tx: 0 };
      prev.rx += rxBps;
      prev.tx += txBps;
      this.hostTotals.set(h.id, prev);

      return {
        ...h,
        rxBps,
        txBps,
        totalRxBytes: Math.round(prev.rx),
        totalTxBytes: Math.round(prev.tx),
        blocked: this.blockedHosts.has(h.id),
      };
    });

    const lanDevices: LanDeviceNode[] = SEED_LAN.map((d) => ({
      ...d,
      rxBps: lanRxMap.get(d.id) ?? (d.isGateway ? Math.round(totalRxBps * 0.85) : 1200),
      txBps: lanTxMap.get(d.id) ?? (d.isGateway ? Math.round(totalTxBps * 0.85) : 600),
      lastSeenMs: now,
    }));

    this.sessionRx += totalRxBps;
    this.sessionTx += totalTxBps;

    let alert: NetworkAlert | undefined;
    if (isSpike) {
      alert = {
        id: `alert-spike-${now}`,
        timestampMs: now,
        severity: "warning",
        kind: "traffic_spike",
        title: "Pico de descarga en Steam Client",
        detail: `Descarga sostenida desde valve-cdn.steampowered.com (${(totalRxBps / 1_048_576).toFixed(1)} MB/s).`,
        relatedNodeId: "app:steam.exe",
      };
    }

    const snapshot: TelemetrySnapshot = {
      timestampMs: now,
      engineMode: "mock",
      elevated: false,
      localHost: LOCAL_HOST,
      totals: {
        rxBps: totalRxBps,
        txBps: totalTxBps,
        totalRxBytes: Math.round(this.sessionRx),
        totalTxBytes: Math.round(this.sessionTx),
        activeConnections: connections.filter((c) => !c.blocked).length,
        blockedCount,
      },
      apps,
      remoteHosts,
      lanDevices,
      connections,
      historyPoint: {
        timestampMs: now,
        rxBps: totalRxBps,
        txBps: totalTxBps,
        alertId: alert?.id,
      },
    };

    return { snapshot, alert };
  }
}
