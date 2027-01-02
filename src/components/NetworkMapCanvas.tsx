import React, { useEffect, useMemo, useRef, useState } from "react";
import { Minus, Plus, Crosshair, Layers } from "lucide-react";
import {
  AppNode,
  ConnectionEdge,
  LanDeviceNode,
  MapFilter,
  RemoteHostNode,
  SelectedEntity,
  TelemetrySnapshot,
} from "../types/telemetry";
import { countryCodeToFlag, formatBps, shortenHostname } from "../utils/format";

interface NetworkMapCanvasProps {
  snapshot: TelemetrySnapshot | null;
  filter: MapFilter;
  searchQuery: string;
  selected: SelectedEntity;
  onSelect: (entity: SelectedEntity) => void;
  resetSignal: number;
}

interface GraphNodeTarget {
  id: string;
  kind: "host" | "app" | "remote" | "lan";
  label: string;
  sublabel: string;
  targetX: number;
  targetY: number;
  radius: number;
  rxBps: number;
  txBps: number;
  blocked: boolean;
  suspicious?: boolean;
  badge?: string;
  accent: string;
}

interface AnimatedNode extends GraphNodeTarget {
  x: number;
  y: number;
  alpha: number;
  targetAlpha: number;
  displayBps: number;
  lastActiveMs: number;
}

interface GraphEdge {
  id: string;
  fromId: string;
  toId: string;
  rxBps: number;
  txBps: number;
  blocked: boolean;
  encrypted: boolean;
  kind: "core-app" | "remote" | "lan";
  protocol?: string;
  remotePort?: number;
}

const APP_CATEGORY_COLORS: Record<AppNode["category"], string> = {
  browser: "#38BDF8",
  dev: "#A78BFA",
  messaging: "#818CF8",
  media: "#10B981",
  game: "#F59E0B",
  system: "#64748B",
  other: "#22D3EE",
};

const TAU = Math.PI * 2;
const GRACE_MS = 3800; // Keep brief sockets gently visible for ~3.8s instead of flickering

function normalizeAngle(a: number): number {
  let r = a % TAU;
  if (r < 0) r += TAU;
  return r;
}

function angularDist(a: number, b: number): number {
  const diff = Math.abs(normalizeAngle(a) - normalizeAngle(b));
  return Math.min(diff, TAU - diff);
}

/**
 * Picks a clean, stable angle in the widest open angular gap so newly arriving apps
 * never collide with existing nodes AND existing nodes never teleport when others arrive.
 */
function pickWidestGapAngle(usedAngles: number[], preferred?: number): number {
  if (usedAngles.length === 0) {
    return preferred !== undefined ? normalizeAngle(preferred) : normalizeAngle(-Math.PI / 2);
  }

  // If a preferred angle (e.g. near a host's parent app) has comfortable clearance, use it!
  if (preferred !== undefined) {
    const pref = normalizeAngle(preferred);
    const minClearance = Math.min(0.24, TAU / (usedAngles.length + 3) * 0.72);
    // Try preferred, then small symmetric offsets around preferred
    const offsets = [0, 0.16, -0.16, 0.32, -0.32, 0.48, -0.48, 0.66, -0.66];
    for (const off of offsets) {
      const candidate = normalizeAngle(pref + off);
      const nearest = Math.min(...usedAngles.map((u) => angularDist(candidate, u)));
      if (nearest >= minClearance) {
        return candidate;
      }
    }
  }

  // Fallback: center of the largest angular gap around the orbit
  const sorted = [...usedAngles].map(normalizeAngle).sort((a, b) => a - b);
  let bestGap = -1;
  let bestAngle = 0;
  for (let i = 0; i < sorted.length; i++) {
    const a = sorted[i];
    const b = i + 1 < sorted.length ? sorted[i + 1] : sorted[0] + TAU;
    const gap = b - a;
    if (gap > bestGap) {
      bestGap = gap;
      bestAngle = normalizeAngle(a + gap * 0.5);
    }
  }
  return bestAngle;
}

export const NetworkMapCanvas: React.FC<NetworkMapCanvasProps> = ({
  snapshot,
  filter,
  searchQuery,
  selected,
  onSelect,
  resetSignal,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  // Smoothly damped camera (actual vs target)
  const cameraRef = useRef({
    x: 0,
    y: 0,
    zoom: 0.92,
    targetX: 0,
    targetY: 0,
    targetZoom: 0.92,
  });

  // Persistent stable angular slots (prevents apps/hosts from jumping every second!)
  const appAnglesRef = useRef<Map<string, number>>(new Map());
  const outerAnglesRef = useRef<Map<string, number>>(new Map());
  // Persistent user-dragged coordinates
  const customPosRef = useRef<Map<string, { x: number; y: number }>>(new Map());
  // Persistent animated node states for silky 60fps interpolation & fade-out grace
  const animNodesRef = useRef<Map<string, AnimatedNode>>(new Map());
  const activeEdgesRef = useRef<GraphEdge[]>([]);
  const orbitRadiiRef = useRef({ inner: 210, outer: 410, targetInner: 210, targetOuter: 410 });

  const dragRef = useRef<{
    mode: "none" | "pan" | "node";
    nodeId?: string;
    startScreenX: number;
    startScreenY: number;
    startCamX: number;
    startCamY: number;
    moved: boolean;
  }>({
    mode: "none",
    startScreenX: 0,
    startScreenY: 0,
    startCamX: 0,
    startCamY: 0,
    moved: false,
  });

  const [hoveredId, setHoveredId] = useState<string | null>(null);
  const [tooltipPos, setTooltipPos] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [zoomPct, setZoomPct] = useState<number>(92);
  const [showLabels, setShowLabels] = useState<boolean>(true);

  useEffect(() => {
    cameraRef.current.targetX = 0;
    cameraRef.current.targetY = 0;
    cameraRef.current.targetZoom = 0.92;
    customPosRef.current.clear();
    appAnglesRef.current.clear();
    outerAnglesRef.current.clear();
    setZoomPct(92);
  }, [resetSignal]);

  // Update target layout from snapshot WITHOUT ever scrambling existing node angles!
  useEffect(() => {
    if (!snapshot) return;

    const now = performance.now();
    const q = searchQuery.trim().toLowerCase();

    const filteredConnections = snapshot.connections.filter((c) => {
      if (filter === "active" && (c.blocked || c.rxBps + c.txBps <= 0)) return false;
      if (filter === "remote" && c.targetKind !== "remote") return false;
      if (filter === "lan" && c.targetKind !== "lan") return false;
      if (filter === "blocked" && !c.blocked) return false;
      return true;
    });

    const appMap = new Map<string, AppNode>(snapshot.apps.map((a) => [a.id, a]));
    const remoteMap = new Map<string, RemoteHostNode>(
      snapshot.remoteHosts.map((r) => [r.id, r])
    );
    const lanMap = new Map<string, LanDeviceNode>(
      snapshot.lanDevices.map((d) => [d.id, d])
    );

    const matchesSearch = (id: string): boolean => {
      if (!q) return true;
      const app = appMap.get(id);
      if (app) {
        return (
          app.name.toLowerCase().includes(q) ||
          app.processName.toLowerCase().includes(q)
        );
      }
      const r = remoteMap.get(id);
      if (r) {
        return (
          r.ip.toLowerCase().includes(q) ||
          (r.hostname ?? "").toLowerCase().includes(q) ||
          r.countryName.toLowerCase().includes(q) ||
          r.countryCode.toLowerCase().includes(q) ||
          (r.org ?? "").toLowerCase().includes(q)
        );
      }
      const l = lanMap.get(id);
      if (l) {
        return (
          l.ip.toLowerCase().includes(q) ||
          (l.hostname ?? "").toLowerCase().includes(q) ||
          (l.vendor ?? "").toLowerCase().includes(q)
        );
      }
      return false;
    };

    const visibleEdgesRaw: ConnectionEdge[] = filteredConnections.filter((c) => {
      if (!q) return true;
      return matchesSearch(c.appId) || matchesSearch(c.targetId);
    });

    const activeAppIds = new Set<string>(visibleEdgesRaw.map((c) => c.appId));
    for (const app of snapshot.apps) {
      if (filter === "blocked" && app.policy === "block") activeAppIds.add(app.id);
      if (q && matchesSearch(app.id)) activeAppIds.add(app.id);
      if (filter === "all" && !q) activeAppIds.add(app.id);
    }

    const activeRemoteIds = new Set<string>();
    const activeLanIds = new Set<string>();
    for (const c of visibleEdgesRaw) {
      if (c.targetKind === "remote") activeRemoteIds.add(c.targetId);
      else activeLanIds.add(c.targetId);
    }
    if ((filter === "all" || filter === "lan") && !q) {
      for (const d of snapshot.lanDevices) activeLanIds.add(d.id);
    }

    const targets = new Map<string, GraphNodeTarget>();
    const edges: GraphEdge[] = [];

    // 1. Center Local Host Node
    const hostCustom = customPosRef.current.get("local-host");
    targets.set("local-host", {
      id: "local-host",
      kind: "host",
      label: snapshot.localHost.hostname,
      sublabel: `${snapshot.localHost.localIp} · ${snapshot.localHost.interfaceName}`,
      targetX: hostCustom?.x ?? 0,
      targetY: hostCustom?.y ?? 0,
      radius: 34,
      rxBps: snapshot.totals.rxBps,
      txBps: snapshot.totals.txBps,
      blocked: false,
      badge: "PC",
      accent: "#22D3EE",
    });

    // 2. Inner Ring: Applications (sorted stably by ID so newly added apps get deterministic slots)
    const visibleApps = snapshot.apps
      .filter((a) => activeAppIds.has(a.id))
      .sort((a, b) => a.id.localeCompare(b.id))
      .slice(0, 22);
    const visibleAppSet = new Set(visibleApps.map((a) => a.id));

    const innerRadius = Math.max(205, Math.min(285, visibleApps.length * 22));
    orbitRadiiRef.current.targetInner = innerRadius;

    // Collect currently occupied app angles for active nodes so new apps fill empty gaps cleanly
    const usedAppAngles: number[] = [];
    for (const app of visibleApps) {
      const existing = appAnglesRef.current.get(app.id);
      if (existing !== undefined) usedAppAngles.push(existing);
    }

    for (const app of visibleApps) {
      let angle = appAnglesRef.current.get(app.id);
      if (angle === undefined) {
        angle = pickWidestGapAngle(usedAppAngles);
        appAnglesRef.current.set(app.id, angle);
        usedAppAngles.push(angle);
      }

      const custom = customPosRef.current.get(app.id);
      const tx = custom?.x ?? Math.cos(angle) * innerRadius;
      const ty = custom?.y ?? Math.sin(angle) * innerRadius;
      const blocked = app.policy === "block";

      targets.set(app.id, {
        id: app.id,
        kind: "app",
        label: app.name,
        sublabel: blocked ? "BLOQUEADA" : formatBps(app.rxBps + app.txBps),
        targetX: tx,
        targetY: ty,
        radius: 22,
        rxBps: app.rxBps,
        txBps: app.txBps,
        blocked,
        badge: app.name.slice(0, 2).toUpperCase(),
        accent: blocked ? "#F43F5E" : APP_CATEGORY_COLORS[app.category],
      });

      edges.push({
        id: `core->${app.id}`,
        fromId: "local-host",
        toId: app.id,
        rxBps: app.rxBps,
        txBps: app.txBps,
        blocked,
        encrypted: true,
        kind: "core-app",
      });
    }

    // 3. Outer Ring: Remote Hosts & LAN Devices (persistent stable slots near their primary app!)
    type OuterSeed =
      | { id: string; kind: "remote"; item: RemoteHostNode; preferredAngle?: number }
      | { id: string; kind: "lan"; item: LanDeviceNode; preferredAngle?: number };

    const outerSeeds: OuterSeed[] = [];

    for (const rid of activeRemoteIds) {
      const item = remoteMap.get(rid);
      if (!item) continue;
      const conn = visibleEdgesRaw.find((c) => c.targetId === rid);
      const preferredAngle = conn ? appAnglesRef.current.get(conn.appId) : undefined;
      outerSeeds.push({ id: item.id, kind: "remote", item, preferredAngle });
    }

    for (const lid of activeLanIds) {
      const item = lanMap.get(lid);
      if (!item) continue;
      const conn = visibleEdgesRaw.find((c) => c.targetId === lid);
      const preferredAngle = conn ? appAnglesRef.current.get(conn.appId) : Math.PI * 0.78;
      outerSeeds.push({ id: item.id, kind: "lan", item, preferredAngle });
    }

    // Stable deterministic cap (prioritize already-placed nodes so nothing flickers out!)
    outerSeeds.sort((a, b) => {
      const aKnown = outerAnglesRef.current.has(a.id) ? 0 : 1;
      const bKnown = outerAnglesRef.current.has(b.id) ? 0 : 1;
      if (aKnown !== bKnown) return aKnown - bKnown;
      return a.id.localeCompare(b.id);
    });

    const cappedOuter = outerSeeds.slice(0, 30);
    const visibleOuterIds = new Set(cappedOuter.map((s) => s.id));
    const outerRadius = Math.max(405, Math.min(540, cappedOuter.length * 22));
    orbitRadiiRef.current.targetOuter = outerRadius;

    const usedOuterAngles: number[] = [];
    for (const seed of cappedOuter) {
      const existing = outerAnglesRef.current.get(seed.id);
      if (existing !== undefined) usedOuterAngles.push(existing);
    }

    for (const seed of cappedOuter) {
      let angle = outerAnglesRef.current.get(seed.id);
      if (angle === undefined) {
        angle = pickWidestGapAngle(usedOuterAngles, seed.preferredAngle);
        outerAnglesRef.current.set(seed.id, angle);
        usedOuterAngles.push(angle);
      }

      const custom = customPosRef.current.get(seed.id);
      const tx = custom?.x ?? Math.cos(angle) * outerRadius;
      const ty = custom?.y ?? Math.sin(angle) * outerRadius;

      if (seed.kind === "remote") {
        const h = seed.item;
        const suspicious = h.reputation === "suspicious";
        targets.set(h.id, {
          id: h.id,
          kind: "remote",
          label: h.org || shortenHostname(h.hostname, h.ip),
          sublabel: `${countryCodeToFlag(h.countryCode)} ${h.countryCode} · ${h.ip}`,
          targetX: tx,
          targetY: ty,
          radius: 19,
          rxBps: h.rxBps,
          txBps: h.txBps,
          blocked: h.blocked,
          suspicious,
          badge: h.countryCode,
          accent: h.blocked ? "#F43F5E" : suspicious ? "#F59E0B" : "#38BDF8",
        });
      } else {
        const d = seed.item;
        targets.set(d.id, {
          id: d.id,
          kind: "lan",
          label: d.hostname || d.vendor || d.ip,
          sublabel: `${d.isGateway ? "Gateway" : "LAN"} · ${d.ip}`,
          targetX: tx,
          targetY: ty,
          radius: 18,
          rxBps: d.rxBps,
          txBps: d.txBps,
          blocked: false,
          badge: d.isGateway ? "GW" : "LAN",
          accent: "#818CF8",
        });

        const hasAppEdge = visibleEdgesRaw.some((c) => c.targetId === d.id);
        if (!hasAppEdge) {
          edges.push({
            id: `lan-link->${d.id}`,
            fromId: "local-host",
            toId: d.id,
            rxBps: d.rxBps,
            txBps: d.txBps,
            blocked: false,
            encrypted: true,
            kind: "lan",
          });
        }
      }
    }

    // 4. App -> Target Edges
    for (const c of visibleEdgesRaw) {
      if (!visibleAppSet.has(c.appId) || !visibleOuterIds.has(c.targetId)) continue;
      edges.push({
        id: c.id,
        fromId: c.appId,
        toId: c.targetId,
        rxBps: c.rxBps,
        txBps: c.txBps,
        blocked: c.blocked,
        encrypted: c.encrypted,
        kind: c.targetKind,
        protocol: c.protocol,
        remotePort: c.remotePort,
      });
    }

    // 5. Merge into persistent animated node registry (smooth spawn + 3.8s grace fade-out)
    const animMap = animNodesRef.current;

    for (const [id, target] of targets) {
      const prev = animMap.get(id);
      if (prev) {
        prev.label = target.label;
        prev.sublabel = target.sublabel;
        prev.targetX = target.targetX;
        prev.targetY = target.targetY;
        prev.radius = target.radius;
        prev.rxBps = target.rxBps;
        prev.txBps = target.txBps;
        prev.blocked = target.blocked;
        prev.suspicious = target.suspicious;
        prev.badge = target.badge;
        prev.accent = target.accent;
        prev.targetAlpha = 1;
        prev.lastActiveMs = now;
      } else {
        // Spawn gently inward from target radius and glide smoothly into place
        const spawnScale = target.kind === "host" ? 1 : 0.78;
        animMap.set(id, {
          ...target,
          x: target.targetX * spawnScale,
          y: target.targetY * spawnScale,
          alpha: target.kind === "host" ? 1 : 0.05,
          targetAlpha: 1,
          displayBps: target.rxBps + target.txBps,
          lastActiveMs: now,
        });
      }
    }

    // Gracefully fade out nodes no longer active instead of sudden popping
    const isFiltering = filter !== "all" || Boolean(q);
    for (const [id, node] of animMap) {
      if (!targets.has(id)) {
        node.rxBps = 0;
        node.txBps = 0;
        if (isFiltering || now - node.lastActiveMs > GRACE_MS) {
          node.targetAlpha = 0;
        } else {
          node.targetAlpha = 0.42;
        }
      }
    }

    activeEdgesRef.current = edges;
  }, [snapshot, filter, searchQuery]);

  const hoveredRef = useRef<string | null>(hoveredId);
  hoveredRef.current = hoveredId;
  const selectedId = useMemo(() => {
    if (!selected) return null;
    if (selected.kind === "host") return "local-host";
    return selected.id;
  }, [selected]);
  const selectedIdRef = useRef<string | null>(selectedId);
  selectedIdRef.current = selectedId;
  const showLabelsRef = useRef(showLabels);
  showLabelsRef.current = showLabels;

  // Adaptive High-DPI Canvas Render Loop:
  // - Pauses completely when window is hidden / minimized to tray (0% GPU)
  // - Runs 60fps during drag/pan/zoom interactions and 30fps during passive monitoring
  // - Zero shadowBlur / per-frame gradient allocations to keep WebView2 GPU & VRAM minimal
  useEffect(() => {
    let rafId = 0;
    let lastFrameMs = performance.now();
    let lastDrawMs = 0;
    let isVisible = !document.hidden;

    let cachedBgW = 0;
    let cachedBgH = 0;
    let cachedBgGrad: CanvasGradient | null = null;
    let cachedGridPattern: CanvasPattern | null = null;
    let cachedGridSpacing = 0;

    const getGridPattern = (ctx: CanvasRenderingContext2D, spacing: number) => {
      const rounded = Math.max(18, Math.min(96, Math.round(spacing)));
      if (cachedGridPattern && Math.abs(rounded - cachedGridSpacing) < 2) {
        return cachedGridPattern;
      }
      const tile = document.createElement("canvas");
      tile.width = rounded;
      tile.height = rounded;
      const tctx = tile.getContext("2d");
      if (!tctx) return null;
      tctx.fillStyle = "rgba(255, 255, 255, 0.055)";
      tctx.fillRect(0, 0, 1.4, 1.4);
      cachedGridSpacing = rounded;
      cachedGridPattern = ctx.createPattern(tile, "repeat");
      return cachedGridPattern;
    };

    const render = (timeMs: number) => {
      if (!isVisible) {
        rafId = 0;
        return;
      }

      const cam = cameraRef.current;
      const isInteracting =
        dragRef.current.mode !== "none" ||
        Math.abs(cam.targetX - cam.x) > 0.4 ||
        Math.abs(cam.targetY - cam.y) > 0.4 ||
        Math.abs(cam.targetZoom - cam.zoom) > 0.004;

      // Throttle passive monitoring to ~30fps (~33ms); full 60fps while interacting
      if (!isInteracting && timeMs - lastDrawMs < 32) {
        rafId = requestAnimationFrame(render);
        return;
      }
      lastDrawMs = timeMs;

      const dt = Math.min(0.06, Math.max(0.001, (timeMs - lastFrameMs) / 1000));
      lastFrameMs = timeMs;

      // Smooth interpolation factors (consistent across 30/60/120/144Hz)
      const posK = 1 - Math.exp(-8.5 * dt);
      const camK = 1 - Math.exp(-14 * dt);
      const alphaK = 1 - Math.exp(-6.5 * dt);
      const bpsK = 1 - Math.exp(-5 * dt);

      // Update camera damping
      cam.x += (cam.targetX - cam.x) * camK;
      cam.y += (cam.targetY - cam.y) * camK;
      cam.zoom += (cam.targetZoom - cam.zoom) * camK;

      const orb = orbitRadiiRef.current;
      orb.inner += (orb.targetInner - orb.inner) * posK;
      orb.outer += (orb.targetOuter - orb.outer) * posK;

      // Update animated nodes & prune fully faded nodes
      const animMap = animNodesRef.current;
      const draggingNodeId = dragRef.current.mode === "node" ? dragRef.current.nodeId : undefined;
      for (const [id, n] of animMap) {
        if (id !== draggingNodeId) {
          n.x += (n.targetX - n.x) * posK;
          n.y += (n.targetY - n.y) * posK;
        }
        n.alpha += (n.targetAlpha - n.alpha) * alphaK;
        n.displayBps += (n.rxBps + n.txBps - n.displayBps) * bpsK;

        if (n.targetAlpha === 0 && n.alpha < 0.02) {
          animMap.delete(id);
        }
      }

      const canvas = canvasRef.current;
      const container = containerRef.current;
      if (!canvas || !container) {
        rafId = requestAnimationFrame(render);
        return;
      }

      // Cap DPR at 1.5 to save ~44% GPU backing-store VRAM on HiDPI displays while staying crisp
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      const width = container.clientWidth;
      const height = container.clientHeight;

      if (canvas.width !== Math.floor(width * dpr) || canvas.height !== Math.floor(height * dpr)) {
        canvas.width = Math.floor(width * dpr);
        canvas.height = Math.floor(height * dpr);
      }

      const ctx = canvas.getContext("2d", { alpha: false });
      if (!ctx) {
        rafId = requestAnimationFrame(render);
        return;
      }

      ctx.save();
      ctx.scale(dpr, dpr);

      // Cached Linear matte charcoal radial backdrop (rebuilt only on resize)
      if (!cachedBgGrad || cachedBgW !== width || cachedBgH !== height) {
        cachedBgW = width;
        cachedBgH = height;
        const g = ctx.createRadialGradient(
          width * 0.5,
          height * 0.48,
          30,
          width * 0.5,
          height * 0.48,
          Math.max(width, height) * 0.72
        );
        g.addColorStop(0, "#0F1116");
        g.addColorStop(0.55, "#090A0D");
        g.addColorStop(1, "#07080A");
        cachedBgGrad = g;
      }
      ctx.fillStyle = cachedBgGrad;
      ctx.fillRect(0, 0, width, height);

      const cx = width / 2 + cam.x;
      const cy = height / 2 + cam.y;
      const zoom = cam.zoom;

      // Single-draw-call tactical dot grid via cached CanvasPattern
      const gridSpacing = 44 * zoom;
      if (gridSpacing > 16) {
        const pat = getGridPattern(ctx, gridSpacing);
        if (pat) {
          const offsetX = ((cx % cachedGridSpacing) + cachedGridSpacing) % cachedGridSpacing;
          const offsetY = ((cy % cachedGridSpacing) + cachedGridSpacing) % cachedGridSpacing;
          ctx.save();
          ctx.translate(offsetX, offsetY);
          ctx.fillStyle = pat;
          ctx.fillRect(-offsetX, -offsetY, width + cachedGridSpacing, height + cachedGridSpacing);
          ctx.restore();
        }
      }

      ctx.translate(cx, cy);
      ctx.scale(zoom, zoom);

      // Concentric orbital guide rings (smoothly sized)
      const drawOrbitRing = (r: number, label: string, color: string) => {
        ctx.save();
        ctx.beginPath();
        ctx.setLineDash([4, 8]);
        ctx.arc(0, 0, r, 0, Math.PI * 2);
        ctx.strokeStyle = color;
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.font = '500 10px "JetBrains Mono", monospace';
        ctx.fillStyle = "rgba(138, 143, 152, 0.42)";
        ctx.textAlign = "center";
        ctx.fillText(label, 0, -r - 8);
        ctx.restore();
      };

      drawOrbitRing(orb.inner, "APLICACIONES ACTIVAS", "rgba(255, 255, 255, 0.08)");
      drawOrbitRing(orb.outer, "HOSTS REMOTOS (GEOIP) & RED LOCAL (LAN)", "rgba(255, 255, 255, 0.06)");

      // Subtle radar sweep pulse from center
      const pulsePhase = (timeMs * 0.00024) % 1;
      const pulseR = 36 + pulsePhase * (orb.outer + 15);
      ctx.beginPath();
      ctx.arc(0, 0, pulseR, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(34, 211, 238, ${(1 - pulsePhase) * 0.13})`;
      ctx.lineWidth = 1.4;
      ctx.stroke();

      const edges = activeEdgesRef.current;
      const focusId = hoveredRef.current ?? selectedIdRef.current;
      const connectedIds = new Set<string>();
      const connectedEdges = new Set<string>();

      if (focusId) {
        connectedIds.add(focusId);
        for (const e of edges) {
          if (e.fromId === focusId || e.toId === focusId) {
            connectedEdges.add(e.id);
            connectedIds.add(e.fromId);
            connectedIds.add(e.toId);
          }
        }
        for (const e of edges) {
          if (e.kind === "core-app" && connectedIds.has(e.toId)) {
            connectedEdges.add(e.id);
            connectedIds.add("local-host");
          }
        }
      }

      // Draw curved Bézier edges + smooth animated data packets
      const t = timeMs * 0.001;
      for (const e of edges) {
        const from = animMap.get(e.fromId);
        const to = animMap.get(e.toId);
        if (!from || !to) continue;

        const isHighlighted = !focusId || connectedEdges.has(e.id);
        const edgeFade = Math.min(from.alpha, to.alpha);
        const alpha = (isHighlighted ? 1 : 0.12) * edgeFade;
        const totalBps = e.rxBps + e.txBps;
        const thickness = e.blocked
          ? 1.5
          : Math.min(4.2, Math.max(1.15, Math.log10(totalBps + 100) * 0.52));

        const mx = (from.x + to.x) * 0.5;
        const my = (from.y + to.y) * 0.5;
        const dx = to.x - from.x;
        const dy = to.y - from.y;
        const dist = Math.hypot(dx, dy) || 1;
        const curveAmount = e.kind === "core-app" ? 14 : 26;
        const cpx = mx - (dy / dist) * curveAmount;
        const cpy = my + (dx / dist) * curveAmount;

        ctx.save();
        ctx.globalAlpha = alpha;
        ctx.beginPath();
        ctx.moveTo(from.x, from.y);
        ctx.quadraticCurveTo(cpx, cpy, to.x, to.y);

        if (e.blocked) {
          ctx.setLineDash([6, 5]);
          ctx.strokeStyle = "rgba(244, 63, 94, 0.72)";
        } else if (e.kind === "lan") {
          ctx.strokeStyle = isHighlighted
            ? "rgba(129, 140, 248, 0.58)"
            : "rgba(129, 140, 248, 0.25)";
        } else if (e.kind === "core-app") {
          ctx.strokeStyle = isHighlighted
            ? "rgba(16, 185, 129, 0.52)"
            : "rgba(16, 185, 129, 0.22)";
        } else {
          ctx.strokeStyle = isHighlighted
            ? "rgba(34, 211, 238, 0.56)"
            : "rgba(34, 211, 238, 0.22)";
        }
        ctx.lineWidth = isHighlighted && focusId ? thickness + 0.7 : thickness;
        ctx.stroke();
        ctx.setLineDash([]);

        if (!e.blocked && totalBps > 400 && isHighlighted) {
          const speed = Math.min(1.25, 0.28 + Math.log10(totalBps + 10) * 0.13);
          const packetCount = totalBps > 800_000 ? 3 : totalBps > 120_000 ? 2 : 1;

          for (let p = 0; p < packetCount; p++) {
            const uDown = 1 - ((t * speed + p / packetCount) % 1);
            const px =
              (1 - uDown) * (1 - uDown) * from.x +
              2 * (1 - uDown) * uDown * cpx +
              uDown * uDown * to.x;
            const py =
              (1 - uDown) * (1 - uDown) * from.y +
              2 * (1 - uDown) * uDown * cpy +
              uDown * uDown * to.y;

            // Lightweight 2-pass halo (avoids expensive Skia shadowBlur GPU render targets)
            ctx.beginPath();
            ctx.arc(px, py, 6.2, 0, Math.PI * 2);
            ctx.fillStyle = e.kind === "lan" ? "rgba(165, 180, 252, 0.24)" : "rgba(34, 211, 238, 0.24)";
            ctx.fill();

            ctx.beginPath();
            ctx.arc(px, py, 2.9, 0, Math.PI * 2);
            ctx.fillStyle = e.kind === "lan" ? "#A5B4FC" : "#22D3EE";
            ctx.fill();
          }

          if (e.txBps > 6_000) {
            const uUp = (t * (speed * 0.85) + 0.37) % 1;
            const ux =
              (1 - uUp) * (1 - uUp) * from.x +
              2 * (1 - uUp) * uUp * cpx +
              uUp * uUp * to.x;
            const uy =
              (1 - uUp) * (1 - uUp) * from.y +
              2 * (1 - uUp) * uUp * cpy +
              uUp * uUp * to.y;

            ctx.beginPath();
            ctx.arc(ux, uy, 5.2, 0, Math.PI * 2);
            ctx.fillStyle = "rgba(16, 185, 129, 0.24)";
            ctx.fill();

            ctx.beginPath();
            ctx.arc(ux, uy, 2.4, 0, Math.PI * 2);
            ctx.fillStyle = "#10B981";
            ctx.fill();
          }
        }
        ctx.restore();
      }

      // Draw Nodes smoothly (zero per-node GPU gradient allocations)
      for (const n of animMap.values()) {
        const isFocused = n.id === focusId;
        const isSelected = n.id === selectedIdRef.current;
        const isRelated = !focusId || connectedIds.has(n.id);
        const alpha = (isRelated ? 1 : 0.22) * n.alpha;
        if (alpha <= 0.01) continue;

        ctx.save();
        ctx.globalAlpha = alpha;

        // Ambient glow halo using cheap concentric alpha circles
        const activityBoost = Math.min(7, Math.log10(n.displayBps + 10) * 1.0);
        const glowRadius = n.radius + (isFocused || isSelected ? 14 : 7 + activityBoost);
        ctx.beginPath();
        ctx.arc(n.x, n.y, glowRadius, 0, Math.PI * 2);
        ctx.fillStyle = `${n.accent}18`;
        ctx.fill();

        ctx.beginPath();
        if (n.kind === "lan") {
          for (let i = 0; i < 6; i++) {
            const ang = (Math.PI / 3) * i - Math.PI / 6;
            const vx = n.x + Math.cos(ang) * n.radius;
            const vy = n.y + Math.sin(ang) * n.radius;
            if (i === 0) ctx.moveTo(vx, vy);
            else ctx.lineTo(vx, vy);
          }
          ctx.closePath();
        } else {
          ctx.arc(n.x, n.y, n.radius, 0, Math.PI * 2);
        }

        ctx.fillStyle = isFocused || isSelected ? "#181B23" : "#111318";
        ctx.fill();

        ctx.lineWidth = isSelected || isFocused ? 2.6 : 1.7;
        ctx.strokeStyle = n.blocked ? "#F43F5E" : n.accent;
        ctx.stroke();

        if (n.kind === "host") {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + 6, t * 0.8, t * 0.8 + Math.PI * 1.35);
          ctx.strokeStyle = "rgba(34, 211, 238, 0.55)";
          ctx.lineWidth = 1.6;
          ctx.stroke();
        }

        if (n.suspicious && !n.blocked) {
          const warnPulse = 0.5 + 0.5 * Math.sin(t * 4);
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + 5 + warnPulse * 4, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(245, 158, 11, ${0.7 - warnPulse * 0.45})`;
          ctx.lineWidth = 1.5;
          ctx.stroke();
        }

        ctx.font =
          n.kind === "host"
            ? '700 12px "JetBrains Mono", monospace'
            : '600 10px "JetBrains Mono", monospace';
        ctx.fillStyle = n.blocked ? "#FDA4AF" : "#F8FAFC";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(n.badge ?? "", n.x, n.y + 0.5);

        if (showLabelsRef.current || isFocused || isSelected || n.kind === "host") {
          ctx.font =
            n.kind === "host"
              ? '600 12px "Inter", sans-serif'
              : '500 11px "Inter", sans-serif';
          ctx.fillStyle = isFocused || isSelected ? "#FFFFFF" : "#E2E8F0";
          ctx.textBaseline = "top";
          ctx.fillText(n.label, n.x, n.y + n.radius + 7);

          ctx.font = '500 9.5px "JetBrains Mono", monospace';
          ctx.fillStyle = n.blocked
            ? "#FB7185"
            : n.suspicious
              ? "#FBBF24"
              : "rgba(148, 163, 184, 0.82)";
          ctx.fillText(n.sublabel, n.x, n.y + n.radius + 22);
        }

        ctx.restore();
      }

      ctx.restore();
      rafId = requestAnimationFrame(render);
    };

    const handleVisibility = () => {
      isVisible = !document.hidden;
      if (isVisible && rafId === 0) {
        lastFrameMs = performance.now();
        lastDrawMs = 0;
        rafId = requestAnimationFrame(render);
      } else if (!isVisible && rafId !== 0) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
    };

    document.addEventListener("visibilitychange", handleVisibility);
    if (isVisible) {
      rafId = requestAnimationFrame(render);
    }
    return () => {
      document.removeEventListener("visibilitychange", handleVisibility);
      if (rafId !== 0) cancelAnimationFrame(rafId);
    };
  }, []);

  const screenToWorld = (clientX: number, clientY: number) => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    const sx = clientX - rect.left;
    const sy = clientY - rect.top;
    const cam = cameraRef.current;
    return {
      x: (sx - rect.width / 2 - cam.x) / cam.zoom,
      y: (sy - rect.height / 2 - cam.y) / cam.zoom,
    };
  };

  const hitTestNode = (wx: number, wy: number): AnimatedNode | null => {
    const list = Array.from(animNodesRef.current.values());
    for (let i = list.length - 1; i >= 0; i--) {
      const n = list[i];
      if (n.alpha < 0.15) continue;
      if (Math.hypot(wx - n.x, wy - n.y) <= n.radius + 9) {
        return n;
      }
    }
    return null;
  };

  const handleMouseDown = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const world = screenToWorld(e.clientX, e.clientY);
    const hit = hitTestNode(world.x, world.y);

    if (hit) {
      dragRef.current = {
        mode: "node",
        nodeId: hit.id,
        startScreenX: e.clientX,
        startScreenY: e.clientY,
        startCamX: hit.x,
        startCamY: hit.y,
        moved: false,
      };
    } else {
      dragRef.current = {
        mode: "pan",
        startScreenX: e.clientX,
        startScreenY: e.clientY,
        startCamX: cameraRef.current.targetX,
        startCamY: cameraRef.current.targetY,
        moved: false,
      };
    }
  };

  const handleMouseMove = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = canvasRef.current?.getBoundingClientRect();
    if (rect) {
      setTooltipPos({ x: e.clientX - rect.left, y: e.clientY - rect.top });
    }

    const drag = dragRef.current;
    if (drag.mode !== "none") {
      const dx = e.clientX - drag.startScreenX;
      const dy = e.clientY - drag.startScreenY;
      if (Math.hypot(dx, dy) > 4) drag.moved = true;

      if (drag.mode === "pan") {
        cameraRef.current.targetX = drag.startCamX + dx;
        cameraRef.current.targetY = drag.startCamY + dy;
      } else if (drag.mode === "node" && drag.nodeId) {
        const zoom = cameraRef.current.zoom;
        const nx = drag.startCamX + dx / zoom;
        const ny = drag.startCamY + dy / zoom;
        customPosRef.current.set(drag.nodeId, { x: nx, y: ny });
        const n = animNodesRef.current.get(drag.nodeId);
        if (n) {
          n.x = nx;
          n.y = ny;
          n.targetX = nx;
          n.targetY = ny;
        }
      }
      return;
    }

    const world = screenToWorld(e.clientX, e.clientY);
    const hit = hitTestNode(world.x, world.y);
    setHoveredId(hit ? hit.id : null);
  };

  const handleMouseUp = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const drag = dragRef.current;
    if (!drag.moved) {
      const world = screenToWorld(e.clientX, e.clientY);
      const hit = hitTestNode(world.x, world.y);
      if (!hit) {
        onSelect(null);
      } else if (hit.kind === "host") {
        onSelect({ kind: "host" });
      } else if (hit.kind === "app") {
        onSelect({ kind: "app", id: hit.id });
      } else if (hit.kind === "remote") {
        onSelect({ kind: "remote", id: hit.id });
      } else if (hit.kind === "lan") {
        onSelect({ kind: "lan", id: hit.id });
      }
    }
    dragRef.current.mode = "none";
  };

  const handleWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    e.preventDefault();
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const sx = e.clientX - rect.left - rect.width / 2;
    const sy = e.clientY - rect.top - rect.height / 2;

    const cam = cameraRef.current;
    const factor = e.deltaY < 0 ? 1.14 : 0.88;
    const nextZoom = Math.min(2.4, Math.max(0.45, cam.targetZoom * factor));
    const ratio = nextZoom / cam.targetZoom;

    // Cursor-anchored smooth zoom
    cam.targetX = sx - (sx - cam.targetX) * ratio;
    cam.targetY = sy - (sy - cam.targetY) * ratio;
    cam.targetZoom = nextZoom;
    setZoomPct(Math.round(nextZoom * 100));
  };

  const adjustZoom = (delta: number) => {
    const next = Math.min(2.4, Math.max(0.45, cameraRef.current.targetZoom + delta));
    cameraRef.current.targetZoom = next;
    setZoomPct(Math.round(next * 100));
  };

  const hoveredNode = hoveredId ? animNodesRef.current.get(hoveredId) ?? null : null;

  return (
    <div ref={containerRef} className="relative w-full h-full overflow-hidden select-none">
      <canvas
        ref={canvasRef}
        onMouseDown={handleMouseDown}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseUp}
        onMouseLeave={() => {
          dragRef.current.mode = "none";
          setHoveredId(null);
        }}
        onWheel={handleWheel}
        className={`w-full h-full block ${
          hoveredId ? "cursor-pointer" : "cursor-grab active:cursor-grabbing"
        }`}
      />

      {/* Legend HUD (Top-Left) */}
      <div className="pointer-events-none absolute top-3.5 left-4 flex flex-wrap items-center gap-3 px-3 py-1.5 rounded-xl glass-panel text-[11px] text-slate-300">
        <LegendItem color="#22D3EE" label="Descarga (RX)" />
        <LegendItem color="#10B981" label="Subida (TX)" />
        <LegendItem color="#818CF8" label="Dispositivo LAN" />
        <LegendItem color="#F59E0B" label="Alerta / Sospechoso" />
        <LegendItem color="#F43F5E" label="Bloqueado" />
      </div>

      {/* Zoom & Layer Controls (Bottom-Right) */}
      <div className="absolute bottom-4 right-4 flex items-center gap-1.5 glass-panel rounded-xl p-1.5">
        <button
          onClick={() => setShowLabels((v) => !v)}
          title="Mostrar/Ocultar etiquetas"
          className={`p-1.5 rounded-lg transition-colors cursor-pointer ${
            showLabels
              ? "bg-cyan-500/20 text-cyan-300"
              : "text-slate-400 hover:text-slate-200"
          }`}
        >
          <Layers className="w-3.5 h-3.5" />
        </button>
        <span className="w-px h-4 bg-slate-700/70" />
        <button
          onClick={() => adjustZoom(-0.14)}
          title="Alejar"
          className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800/80 cursor-pointer"
        >
          <Minus className="w-3.5 h-3.5" />
        </button>
        <span className="font-mono-num text-[11px] text-slate-300 min-w-[40px] text-center">
          {zoomPct}%
        </span>
        <button
          onClick={() => adjustZoom(0.14)}
          title="Acercar"
          className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800/80 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
        </button>
        <button
          onClick={() => {
            cameraRef.current.targetX = 0;
            cameraRef.current.targetY = 0;
            cameraRef.current.targetZoom = 0.92;
            setZoomPct(92);
          }}
          title="Recentrar cámara"
          className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800/80 cursor-pointer"
        >
          <Crosshair className="w-3.5 h-3.5" />
        </button>
      </div>

      {/* Hover Tooltip */}
      {hoveredNode && (
        <div
          className="pointer-events-none absolute z-30 glass-panel rounded-xl px-3 py-2 shadow-2xl min-w-[190px]"
          style={{
            left: Math.min(tooltipPos.x + 16, (containerRef.current?.clientWidth ?? 800) - 220),
            top: Math.max(12, tooltipPos.y - 14),
          }}
        >
          <div className="text-xs font-semibold text-white flex items-center justify-between gap-2">
            <span>{hoveredNode.label}</span>
            <span className="text-[10px] uppercase font-mono-num px-1.5 py-0.5 rounded bg-slate-800/90 text-slate-300">
              {hoveredNode.kind}
            </span>
          </div>
          <div className="text-[11px] text-slate-400 font-mono-num mt-0.5">
            {hoveredNode.sublabel}
          </div>
          <div className="flex items-center gap-3 mt-1.5 pt-1.5 border-t border-slate-800/80 text-[11px] font-mono-num">
            <span className="text-cyan-300">↓ {formatBps(hoveredNode.rxBps)}</span>
            <span className="text-emerald-300">↑ {formatBps(hoveredNode.txBps)}</span>
          </div>
          <div className="text-[10px] text-slate-500 mt-1">
            Clic para inspeccionar · Arrastra para fijar posición
          </div>
        </div>
      )}
    </div>
  );
};

const LegendItem: React.FC<{ color: string; label: string }> = ({ color, label }) => (
  <span className="flex items-center gap-1.5">
    <span
      className="w-2 h-2 rounded-full"
      style={{ backgroundColor: color, boxShadow: `0 0 8px ${color}` }}
    />
    <span>{label}</span>
  </span>
);
