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

interface GraphNode {
  id: string;
  kind: "host" | "app" | "remote" | "lan";
  label: string;
  sublabel: string;
  x: number;
  y: number;
  radius: number;
  rxBps: number;
  txBps: number;
  blocked: boolean;
  suspicious?: boolean;
  badge?: string;
  accent: string;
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

  // Camera transform (world -> screen)
  const cameraRef = useRef({ x: 0, y: 0, zoom: 0.92 });
  // Persist user-dragged node positions across 1 Hz snapshots
  const customPosRef = useRef<Map<string, { x: number; y: number }>>(new Map());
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
    cameraRef.current = { x: 0, y: 0, zoom: 0.92 };
    customPosRef.current.clear();
    setZoomPct(92);
  }, [resetSignal]);

  // Build deterministic radial graph layout from snapshot + filters
  const graph = useMemo(() => {
    if (!snapshot) return { nodes: [] as GraphNode[], edges: [] as GraphEdge[] };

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
    // Also include apps matching search directly or blocked apps when filter === "blocked"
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

    const nodes: GraphNode[] = [];
    const edges: GraphEdge[] = [];

    // 1. Center Local Host Node
    const hostPos = customPosRef.current.get("local-host") ?? { x: 0, y: 0 };
    nodes.push({
      id: "local-host",
      kind: "host",
      label: snapshot.localHost.hostname,
      sublabel: `${snapshot.localHost.localIp} · ${snapshot.localHost.interfaceName}`,
      x: hostPos.x,
      y: hostPos.y,
      radius: 34,
      rxBps: snapshot.totals.rxBps,
      txBps: snapshot.totals.txBps,
      blocked: false,
      badge: "PC",
      accent: "#22D3EE",
    });

    // 2. Inner Ring: Applications (dynamic radius for busy real machines)
    const visibleApps = snapshot.apps.filter((a) => activeAppIds.has(a.id)).slice(0, 20);
    const visibleAppSet = new Set(visibleApps.map((a) => a.id));
    const appAngleMap = new Map<string, number>();
    const innerRadius = Math.max(205, Math.min(285, visibleApps.length * 22));

    visibleApps.forEach((app, idx) => {
      const angle = (idx / Math.max(visibleApps.length, 1)) * Math.PI * 2 - Math.PI / 2;
      appAngleMap.set(app.id, angle);

      const defaultX = Math.cos(angle) * innerRadius;
      const defaultY = Math.sin(angle) * innerRadius;
      const pos = customPosRef.current.get(app.id) ?? { x: defaultX, y: defaultY };

      const blocked = app.policy === "block";
      nodes.push({
        id: app.id,
        kind: "app",
        label: app.name,
        sublabel: blocked ? "BLOQUEADA" : formatBps(app.rxBps + app.txBps),
        x: pos.x,
        y: pos.y,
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
    });

    // 3. Outer Ring: Remote Hosts & LAN Devices (ordered by connected app angle to reduce crossings)
    type OuterSeed =
      | { kind: "remote"; item: RemoteHostNode; preferredAngle: number }
      | { kind: "lan"; item: LanDeviceNode; preferredAngle: number };

    const outerSeeds: OuterSeed[] = [];

    for (const rid of activeRemoteIds) {
      const item = remoteMap.get(rid);
      if (!item) continue;
      const conn = visibleEdgesRaw.find((c) => c.targetId === rid);
      const preferredAngle = (conn && appAngleMap.get(conn.appId)) ?? 0;
      outerSeeds.push({ kind: "remote", item, preferredAngle });
    }

    for (const lid of activeLanIds) {
      const item = lanMap.get(lid);
      if (!item) continue;
      const conn = visibleEdgesRaw.find((c) => c.targetId === lid);
      const preferredAngle = (conn && appAngleMap.get(conn.appId)) ?? Math.PI * 0.75;
      outerSeeds.push({ kind: "lan", item, preferredAngle });
    }

    outerSeeds.sort((a, b) => a.preferredAngle - b.preferredAngle);
    const cappedOuter = outerSeeds.slice(0, 28);
    const visibleOuterIds = new Set(
      cappedOuter.map((s) => (s.kind === "remote" ? s.item.id : s.item.id))
    );
    const outerRadius = Math.max(405, Math.min(540, cappedOuter.length * 22));

    cappedOuter.forEach((seed, idx) => {
      const angle =
        (idx / Math.max(cappedOuter.length, 1)) * Math.PI * 2 - Math.PI / 2 + 0.14;
      const defaultX = Math.cos(angle) * outerRadius;
      const defaultY = Math.sin(angle) * outerRadius;

      if (seed.kind === "remote") {
        const h = seed.item;
        const pos = customPosRef.current.get(h.id) ?? { x: defaultX, y: defaultY };
        const suspicious = h.reputation === "suspicious";
        nodes.push({
          id: h.id,
          kind: "remote",
          label: h.org || shortenHostname(h.hostname, h.ip),
          sublabel: `${countryCodeToFlag(h.countryCode)} ${h.countryCode} · ${h.ip}`,
          x: pos.x,
          y: pos.y,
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
        const pos = customPosRef.current.get(d.id) ?? { x: defaultX, y: defaultY };
        nodes.push({
          id: d.id,
          kind: "lan",
          label: d.hostname || d.vendor || d.ip,
          sublabel: `${d.isGateway ? "Gateway" : "LAN"} · ${d.ip}`,
          x: pos.x,
          y: pos.y,
          radius: 18,
          rxBps: d.rxBps,
          txBps: d.txBps,
          blocked: false,
          badge: d.isGateway ? "GW" : "LAN",
          accent: "#818CF8",
        });

        // Connect unlinked LAN devices gently to local host so user sees their LAN neighborhood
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
    });

    // 4. App -> Target Edges (only between visible nodes)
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

    return { nodes, edges };
  }, [snapshot, filter, searchQuery]);

  // Keep latest graph/selection in refs for 60fps animation loop without recreating rAF
  const graphRef = useRef(graph);
  graphRef.current = graph;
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

  // High-DPI 60fps Canvas Render Loop
  useEffect(() => {
    let rafId = 0;

    const render = (timeMs: number) => {
      const canvas = canvasRef.current;
      const container = containerRef.current;
      if (!canvas || !container) {
        rafId = requestAnimationFrame(render);
        return;
      }

      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const width = container.clientWidth;
      const height = container.clientHeight;

      if (canvas.width !== Math.floor(width * dpr) || canvas.height !== Math.floor(height * dpr)) {
        canvas.width = Math.floor(width * dpr);
        canvas.height = Math.floor(height * dpr);
      }

      const ctx = canvas.getContext("2d");
      if (!ctx) {
        rafId = requestAnimationFrame(render);
        return;
      }

      ctx.save();
      ctx.scale(dpr, dpr);

      // Deep obsidian radial backdrop
      const bgGrad = ctx.createRadialGradient(
        width * 0.5,
        height * 0.48,
        30,
        width * 0.5,
        height * 0.48,
        Math.max(width, height) * 0.72
      );
      bgGrad.addColorStop(0, "#0C1322");
      bgGrad.addColorStop(0.55, "#080C15");
      bgGrad.addColorStop(1, "#05070C");
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, width, height);

      const cam = cameraRef.current;
      const cx = width / 2 + cam.x;
      const cy = height / 2 + cam.y;
      const zoom = cam.zoom;

      // Subtle tactical dot grid
      const gridSpacing = 44 * zoom;
      if (gridSpacing > 14) {
        const offsetX = ((cx % gridSpacing) + gridSpacing) % gridSpacing;
        const offsetY = ((cy % gridSpacing) + gridSpacing) % gridSpacing;
        ctx.fillStyle = "rgba(148, 163, 184, 0.085)";
        for (let gx = offsetX; gx < width; gx += gridSpacing) {
          for (let gy = offsetY; gy < height; gy += gridSpacing) {
            ctx.fillRect(gx, gy, 1.3, 1.3);
          }
        }
      }

      ctx.translate(cx, cy);
      ctx.scale(zoom, zoom);

      // Concentric orbital guide rings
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
        ctx.fillStyle = "rgba(148, 163, 184, 0.34)";
        ctx.textAlign = "center";
        ctx.fillText(label, 0, -r - 8);
        ctx.restore();
      };

      drawOrbitRing(205, "APLICACIONES ACTIVAS", "rgba(56, 189, 248, 0.12)");
      drawOrbitRing(405, "HOSTS REMOTOS (GEOIP) & RED LOCAL (LAN)", "rgba(129, 140, 248, 0.10)");

      // Subtle radar sweep pulse from center
      const pulsePhase = (timeMs * 0.00028) % 1;
      const pulseR = 36 + pulsePhase * 390;
      ctx.beginPath();
      ctx.arc(0, 0, pulseR, 0, Math.PI * 2);
      ctx.strokeStyle = `rgba(34, 211, 238, ${(1 - pulsePhase) * 0.14})`;
      ctx.lineWidth = 1.4;
      ctx.stroke();

      const { nodes, edges } = graphRef.current;
      const nodeById = new Map<string, GraphNode>(nodes.map((n) => [n.id, n]));

      const focusId = hoveredRef.current ?? selectedIdRef.current;
      const connectedIds = new Set<string>();
      const connectedEdges = new Set<string>();

      if (focusId) {
        connectedIds.add(focusId);
        // First hop
        for (const e of edges) {
          if (e.fromId === focusId || e.toId === focusId) {
            connectedEdges.add(e.id);
            connectedIds.add(e.fromId);
            connectedIds.add(e.toId);
          }
        }
        // Trace back to local-host if an outer node is focused
        for (const e of edges) {
          if (e.kind === "core-app" && connectedIds.has(e.toId)) {
            connectedEdges.add(e.id);
            connectedIds.add("local-host");
          }
        }
      }

      // Draw curved Bézier edges + animated data packets
      const t = timeMs * 0.001;
      for (const e of edges) {
        const from = nodeById.get(e.fromId);
        const to = nodeById.get(e.toId);
        if (!from || !to) continue;

        const isHighlighted = !focusId || connectedEdges.has(e.id);
        const alpha = isHighlighted ? 1 : 0.12;
        const totalBps = e.rxBps + e.txBps;
        const thickness = e.blocked
          ? 1.5
          : Math.min(4.2, Math.max(1.1, Math.log10(totalBps + 100) * 0.52));

        // Gentle perpendicular curve offset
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
        } else {
          const grad = ctx.createLinearGradient(from.x, from.y, to.x, to.y);
          grad.addColorStop(0, "rgba(16, 185, 129, 0.45)");
          grad.addColorStop(1, "rgba(34, 211, 238, 0.65)");
          ctx.strokeStyle = grad;
        }
        ctx.lineWidth = isHighlighted && focusId ? thickness + 0.7 : thickness;
        ctx.stroke();
        ctx.setLineDash([]);

        // Animated glowing telemetry packets flowing along active edges
        if (!e.blocked && totalBps > 500 && isHighlighted) {
          const speed = Math.min(1.35, 0.28 + Math.log10(totalBps + 10) * 0.14);
          const packetCount = totalBps > 800_000 ? 3 : totalBps > 120_000 ? 2 : 1;

          for (let p = 0; p < packetCount; p++) {
            // Download packet (target -> app -> host) in Cyan
            const uDown = 1 - ((t * speed + p / packetCount) % 1);
            const px =
              (1 - uDown) * (1 - uDown) * from.x +
              2 * (1 - uDown) * uDown * cpx +
              uDown * uDown * to.x;
            const py =
              (1 - uDown) * (1 - uDown) * from.y +
              2 * (1 - uDown) * uDown * cpy +
              uDown * uDown * to.y;

            const packetColor = e.kind === "lan" ? "#A5B4FC" : "#22D3EE";
            ctx.beginPath();
            ctx.arc(px, py, 3.1, 0, Math.PI * 2);
            ctx.fillStyle = packetColor;
            ctx.shadowColor = packetColor;
            ctx.shadowBlur = 10;
            ctx.fill();
            ctx.shadowBlur = 0;
          }

          // Upload packet (host -> app -> target) in Emerald
          if (e.txBps > 8_000) {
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
            ctx.arc(ux, uy, 2.5, 0, Math.PI * 2);
            ctx.fillStyle = "#10B981";
            ctx.shadowColor = "#10B981";
            ctx.shadowBlur = 8;
            ctx.fill();
            ctx.shadowBlur = 0;
          }
        }
        ctx.restore();
      }

      // Draw Nodes
      for (const n of nodes) {
        const isFocused = n.id === focusId;
        const isSelected = n.id === selectedIdRef.current;
        const isRelated = !focusId || connectedIds.has(n.id);
        const alpha = isRelated ? 1 : 0.22;

        ctx.save();
        ctx.globalAlpha = alpha;

        // Outer ambient glow
        const glowRadius = n.radius + (isFocused || isSelected ? 18 : 11);
        const halo = ctx.createRadialGradient(n.x, n.y, n.radius * 0.3, n.x, n.y, glowRadius);
        halo.addColorStop(0, `${n.accent}44`);
        halo.addColorStop(1, `${n.accent}00`);
        ctx.fillStyle = halo;
        ctx.beginPath();
        ctx.arc(n.x, n.y, glowRadius, 0, Math.PI * 2);
        ctx.fill();

        // Node body (Hexagon for LAN, Circle for PC/App/Remote)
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

        const fillGrad = ctx.createLinearGradient(
          n.x - n.radius,
          n.y - n.radius,
          n.x + n.radius,
          n.y + n.radius
        );
        fillGrad.addColorStop(0, "#151F33");
        fillGrad.addColorStop(1, "#090E1A");
        ctx.fillStyle = fillGrad;
        ctx.fill();

        ctx.lineWidth = isSelected || isFocused ? 2.6 : 1.7;
        ctx.strokeStyle = n.blocked ? "#F43F5E" : n.accent;
        ctx.stroke();

        // Active activity ring around PC core
        if (n.kind === "host") {
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + 6, t * 0.8, t * 0.8 + Math.PI * 1.35);
          ctx.strokeStyle = "rgba(34, 211, 238, 0.55)";
          ctx.lineWidth = 1.6;
          ctx.stroke();
        }

        // Suspicious warning ring pulse
        if (n.suspicious && !n.blocked) {
          const warnPulse = 0.5 + 0.5 * Math.sin(t * 4);
          ctx.beginPath();
          ctx.arc(n.x, n.y, n.radius + 5 + warnPulse * 4, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(245, 158, 11, ${0.7 - warnPulse * 0.45})`;
          ctx.lineWidth = 1.5;
          ctx.stroke();
        }

        // Center badge text
        ctx.font =
          n.kind === "host"
            ? '700 12px "JetBrains Mono", monospace'
            : '600 10px "JetBrains Mono", monospace';
        ctx.fillStyle = n.blocked ? "#FDA4AF" : "#F8FAFC";
        ctx.textAlign = "center";
        ctx.textBaseline = "middle";
        ctx.fillText(n.badge ?? "", n.x, n.y + 0.5);

        // Node labels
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

    rafId = requestAnimationFrame(render);
    return () => cancelAnimationFrame(rafId);
  }, []);

  // Coordinate conversions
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

  const hitTestNode = (wx: number, wy: number): GraphNode | null => {
    const nodes = graphRef.current.nodes;
    for (let i = nodes.length - 1; i >= 0; i--) {
      const n = nodes[i];
      if (Math.hypot(wx - n.x, wy - n.y) <= n.radius + 8) {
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
        startCamX: cameraRef.current.x,
        startCamY: cameraRef.current.y,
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
        cameraRef.current.x = drag.startCamX + dx;
        cameraRef.current.y = drag.startCamY + dy;
      } else if (drag.mode === "node" && drag.nodeId) {
        const zoom = cameraRef.current.zoom;
        customPosRef.current.set(drag.nodeId, {
          x: drag.startCamX + dx / zoom,
          y: drag.startCamY + dy / zoom,
        });
        // Update node position immediately for crisp dragging
        const n = graphRef.current.nodes.find((item) => item.id === drag.nodeId);
        if (n) {
          n.x = drag.startCamX + dx / zoom;
          n.y = drag.startCamY + dy / zoom;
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
    const factor = e.deltaY < 0 ? 1.1 : 0.91;
    const next = Math.min(2.1, Math.max(0.45, cameraRef.current.zoom * factor));
    cameraRef.current.zoom = next;
    setZoomPct(Math.round(next * 100));
  };

  const adjustZoom = (delta: number) => {
    const next = Math.min(2.1, Math.max(0.45, cameraRef.current.zoom + delta));
    cameraRef.current.zoom = next;
    setZoomPct(Math.round(next * 100));
  };

  const hoveredNode = useMemo(
    () => graph.nodes.find((n) => n.id === hoveredId) ?? null,
    [graph.nodes, hoveredId]
  );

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
          onClick={() => adjustZoom(-0.12)}
          title="Alejar"
          className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800/80 cursor-pointer"
        >
          <Minus className="w-3.5 h-3.5" />
        </button>
        <span className="font-mono-num text-[11px] text-slate-300 min-w-[40px] text-center">
          {zoomPct}%
        </span>
        <button
          onClick={() => adjustZoom(0.12)}
          title="Acercar"
          className="p-1.5 rounded-lg text-slate-300 hover:bg-slate-800/80 cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
        </button>
        <button
          onClick={() => {
            cameraRef.current = { x: 0, y: 0, zoom: 0.92 };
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
            Clic para inspeccionar · Arrastra para mover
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
