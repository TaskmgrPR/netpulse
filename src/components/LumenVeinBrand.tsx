import React, { useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";

/** Custom geometric commercial SVG wordmark for LumenVein (100% offline, zero external fonts). */
export const LumenVeinWordmark: React.FC<{ className?: string }> = ({
  className = "h-5 w-auto",
}) => (
  <svg viewBox="0 0 620 108" className={className} aria-label="LumenVein">
    <defs>
      <linearGradient id="lv-lumen-g" x1="0%" y1="0%" x2="0%" y2="100%">
        <stop offset="0%" stopColor="#ffffff" />
        <stop offset="56%" stopColor="#e5eef8" />
        <stop offset="100%" stopColor="#94adc6" />
      </linearGradient>
      <linearGradient id="lv-vein-g" x1="0%" y1="0%" x2="100%" y2="100%">
        <stop offset="0%" stopColor="#cffafe" />
        <stop offset="48%" stopColor="#22d3ee" />
        <stop offset="100%" stopColor="#0284c7" />
      </linearGradient>
    </defs>
    <g fill="url(#lv-lumen-g)">
      <path d="M 18 18 H 30 V 78 H 68 L 64 89 H 18 Z" />
      <path d="M 80 39 H 91.5 V 67 C 91.5 75.5 96.5 80 104.5 80 C 113 80 119 74.5 119 65.5 V 39 H 130.5 V 89 H 119.5 V 80.5 C 115.8 86.2 109.5 90.2 101.2 90.2 C 88.2 90.2 80 81.8 80 68.2 Z" />
      <path d="M 148 39 H 159 V 47.2 C 162.8 41.2 169 37.8 176.8 37.8 C 184.8 37.8 190.8 41.4 193.8 48 C 198 41.4 205 37.8 213.5 37.8 C 226.2 37.8 234 46 234 59.5 V 89 H 222.5 V 61 C 222.5 52.8 218 48 210.5 48 C 202.8 48 197.2 53.5 197.2 62.5 V 89 H 185.7 V 61 C 185.7 52.8 181.2 48 173.8 48 C 166 48 159.5 53.5 159.5 62.5 V 89 H 148 Z" />
      <path d="M 274.5 90.4 C 257.5 90.4 246 79.4 246 64 C 246 48.6 257.4 37.6 273.5 37.6 C 289.8 37.6 300 48.6 300 63.4 C 300 64.9 299.9 66.2 299.7 67.4 H 257.6 C 258.8 75.5 265.2 80.6 274.8 80.6 C 281.4 80.6 286.6 78.2 290.2 74 L 297.5 80.8 C 292 87 284.4 90.4 274.5 90.4 Z M 288.4 58.6 C 287.5 51.4 281.8 46.8 273.5 46.8 C 265.4 46.8 259.4 51.6 257.8 58.6 Z" />
      <path d="M 314 39 H 325 V 47.4 C 329 41.3 335.6 37.8 344 37.8 C 357 37.8 365.2 46.2 365.2 60 V 89 H 353.7 V 61.5 C 353.7 53 348.6 48 340.6 48 C 332 48 325.5 53.6 325.5 62.8 V 89 H 314 Z" />
    </g>
    <g fill="url(#lv-vein-g)">
      <path d="M 380 18 H 393.5 L 417.5 74.5 L 441.5 18 H 454.5 L 423.8 89 H 411 Z" />
      <path d="M 483.5 90.4 C 466.8 90.4 455.5 79.4 455.5 64 C 455.5 48.6 466.8 37.6 482.5 37.6 C 498.5 37.6 508.5 48.6 508.5 63.4 C 508.5 64.9 508.4 66.2 508.2 67.4 H 466.8 C 468 75.5 474.3 80.6 483.8 80.6 C 490.2 80.6 495.4 78.2 499 74 L 506 80.8 C 500.6 87 493.2 90.4 483.5 90.4 Z M 497.2 58.6 C 496.3 51.4 490.7 46.8 482.5 46.8 C 474.6 46.8 468.6 51.6 467 58.6 Z" />
      <path d="M 523.5 39 H 534.8 V 89 H 523.5 Z" />
      <path d="M 552 39 H 563 V 47.4 C 567 41.3 573.6 37.8 582 37.8 C 595 37.8 603.2 46.2 603.2 60 V 89 H 591.7 V 61.5 C 591.7 53 586.6 48 578.6 48 C 570 48 563.5 53.6 563.5 62.8 V 89 H 552 Z" />
    </g>
    <polygon points="529.15,16.5 535.6,23.5 529.15,30.5 522.7,23.5" fill="#ffffff" />
    <circle cx="417.5" cy="83.5" r="3.4" fill="#ffffff" />
  </svg>
);

/** Compact 3D Obsidian Hex + Open Optical Vein SVG Emblem for Sidebar & Settings. */
export const LumenVeinEmblem: React.FC<{ className?: string }> = ({
  className = "w-10 h-10",
}) => (
  <svg viewBox="0 0 64 64" className={className} aria-hidden="true">
    <defs>
      <radialGradient id="lve-bg" cx="50%" cy="40%" r="70%">
        <stop offset="0%" stopColor="#0d2647" />
        <stop offset="60%" stopColor="#050e1f" />
        <stop offset="100%" stopColor="#02050c" />
      </radialGradient>
      <linearGradient id="lve-vein" x1="0%" y1="60%" x2="100%" y2="30%">
        <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.15" />
        <stop offset="28%" stopColor="#22d3ee" />
        <stop offset="52%" stopColor="#ecfeff" />
        <stop offset="82%" stopColor="#38bdf8" />
        <stop offset="100%" stopColor="#0ea5e9" stopOpacity="0.15" />
      </linearGradient>
      <filter id="lve-glow" x="-30%" y="-30%" width="160%" height="160%">
        <feGaussianBlur stdDeviation="2.2" result="b" />
        <feMerge>
          <feMergeNode in="b" />
          <feMergeNode in="SourceGraphic" />
        </feMerge>
      </filter>
    </defs>
    <rect
      x="1.5"
      y="1.5"
      width="61"
      height="61"
      rx="14"
      fill="url(#lve-bg)"
      stroke="#67e8f9"
      strokeOpacity="0.35"
      strokeWidth="1.2"
    />
    {/* Subtle wireframe facets */}
    <g stroke="#38bdf8" strokeOpacity="0.34" strokeWidth="0.9">
      <line x1="12" y1="43" x2="21" y2="25" />
      <line x1="21" y1="25" x2="33" y2="32" />
      <line x1="12" y1="43" x2="28" y2="40" />
      <line x1="33" y1="32" x2="43" y2="21" />
      <line x1="33" y1="32" x2="45" y2="40" />
      <line x1="43" y1="21" x2="53" y2="27" />
      <line x1="45" y1="40" x2="53" y2="27" />
    </g>
    {/* Open flowing optical veins */}
    <path
      d="M 5 41 C 16 20, 26 22, 33 32 C 40 42, 48 36, 59 23"
      fill="none"
      stroke="url(#lve-vein)"
      strokeWidth="2.8"
      strokeLinecap="round"
      filter="url(#lve-glow)"
    />
    <path
      d="M 6 35 C 19 46, 29 28, 38 24 C 46 20, 52 29, 59 29"
      fill="none"
      stroke="#22d3ee"
      strokeOpacity="0.55"
      strokeWidth="1.3"
      strokeLinecap="round"
    />
    {/* Crystalline nodes */}
    <g filter="url(#lve-glow)">
      <circle cx="12" cy="43" r="2.6" fill="#ffffff" />
      <circle cx="21" cy="25" r="2.7" fill="#ffffff" />
      <circle cx="33" cy="32" r="3.2" fill="#ffffff" />
      <circle cx="43" cy="21" r="2.7" fill="#ffffff" />
      <circle cx="53" cy="27" r="2.8" fill="#ffffff" />
    </g>
  </svg>
);

const SPLASH_NODES = [
  { x: -0.94, y: 0.14, z: 0.14, r: 1.3, hero: true },
  { x: -0.78, y: -0.25, z: 0.24, r: 1.35, hero: true },
  { x: -0.66, y: 0.0, z: -0.14, r: 1.05, hero: false },
  { x: -0.5, y: -0.39, z: 0.08, r: 1.0, hero: false },
  { x: -0.67, y: 0.38, z: -0.06, r: 1.1, hero: false },
  { x: -0.53, y: 0.19, z: 0.22, r: 1.0, hero: false },
  { x: -0.11, y: 0.29, z: 0.18, r: 0.95, hero: false },
  { x: 0.0, y: -0.01, z: 0.26, r: 1.0, hero: false },
  { x: 0.32, y: -0.43, z: 0.14, r: 1.1, hero: false },
  { x: 0.42, y: -0.2, z: 0.28, r: 1.25, hero: true },
  { x: 0.64, y: -0.31, z: 0.05, r: 1.25, hero: true },
  { x: 0.46, y: 0.04, z: -0.14, r: 1.05, hero: false },
  { x: 0.43, y: 0.34, z: 0.16, r: 1.22, hero: true },
  { x: 0.7, y: -0.06, z: 0.24, r: 1.0, hero: false },
  { x: 0.95, y: -0.06, z: 0.2, r: 1.32, hero: true },
];

const SPLASH_EDGES: Array<[number, number]> = [
  [0, 1], [0, 2], [0, 4], [1, 2], [1, 3], [2, 3], [2, 5], [4, 5],
  [5, 6], [5, 7], [3, 7], [6, 7], [7, 8], [7, 9], [8, 9], [8, 10],
  [9, 10], [9, 11], [7, 11], [11, 12], [11, 13], [10, 13], [13, 14], [10, 14], [12, 13],
];

/** Non-blocking animated 3D Hero Banner Splash Screen on app startup (click/Esc to skip). */
export const LumenVeinSplash: React.FC<{
  visible: boolean;
  onFinish: () => void;
}> = ({ visible, onFinish }) => {
  const { t } = useI18n();
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [fading, setFading] = useState(false);

  useEffect(() => {
    if (!visible) return;
    setFading(false);

    const fadeTimer = window.setTimeout(() => setFading(true), 1550);
    const doneTimer = window.setTimeout(() => onFinish(), 2050);

    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" || e.key === "Enter" || e.key === " ") {
        setFading(true);
        window.setTimeout(onFinish, 180);
      }
    };
    window.addEventListener("keydown", onKey);

    let raf = 0;
    const start = performance.now();

    const draw = (now: number) => {
      const canvas = canvasRef.current;
      if (!canvas) return;
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(1, Math.round(rect.width * dpr));
      const h = Math.max(1, Math.round(rect.height * dpr));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
      const ctx = canvas.getContext("2d");
      if (!ctx) return;

      const elapsed = (now - start) * 0.001;
      const reveal = Math.min(1, elapsed / 0.85);
      const easeOut = 1 - Math.pow(1 - reveal, 3);

      ctx.clearRect(0, 0, w, h);

      // Subtle hex grid
      ctx.save();
      ctx.strokeStyle = "rgba(56, 189, 248, 0.075)";
      ctx.lineWidth = Math.max(0.8, w / 1100);
      const rHex = w * 0.036;
      const dx = rHex * 1.5;
      const dy = rHex * Math.sqrt(3);
      ctx.beginPath();
      for (let col = -1; col < w / dx + 2; col++) {
        for (let row = -1; row < h / dy + 2; row++) {
          const hx = col * dx;
          const hy = row * dy + (col % 2 === 0 ? 0 : dy / 2);
          const nx = (hx - w * 0.5) / (w * 0.54);
          const ny = (hy - h * 0.44) / (h * 0.54);
          if (nx * nx + ny * ny > 1.15) continue;
          for (let i = 0; i < 6; i++) {
            const ang = (Math.PI / 3) * i;
            const px = hx + rHex * Math.cos(ang);
            const py = hy + rHex * Math.sin(ang);
            if (i === 0) ctx.moveTo(px, py);
            else ctx.lineTo(px, py);
          }
          ctx.closePath();
        }
      }
      ctx.stroke();
      ctx.restore();

      const cx = w * 0.5;
      const cy = h * 0.42;
      const sx = w * 0.41;
      const sy = h * 0.31;
      const rotY = Math.sin(elapsed * 0.8) * 0.12 + (1 - easeOut) * 0.18;
      const rotX = -0.04;

      const project = (x: number, y: number, z: number) => {
        const cy_ = Math.cos(rotY);
        const sy_ = Math.sin(rotY);
        const cx_ = Math.cos(rotX);
        const sx_ = Math.sin(rotX);
        const x1 = x * cy_ - z * sy_;
        const z1 = x * sy_ + z * cy_;
        const y2 = y * cx_ - z1 * sx_;
        const z2 = y * sx_ + z1 * cx_;
        const persp = 2.55 / (2.55 - z2 * 0.6);
        return { sx: cx + x1 * sx * persp, sy: cy + y2 * sy * persp, z: z2, persp };
      };

      const projected = SPLASH_NODES.map((n) => ({ ...n, ...project(n.x, n.y, n.z) }));

      // Wireframe facets
      ctx.save();
      ctx.globalAlpha = easeOut * 0.85;
      for (const [ai, bi] of SPLASH_EDGES) {
        const a = projected[ai];
        const b = projected[bi];
        ctx.strokeStyle = "rgba(86, 206, 250, 0.36)";
        ctx.lineWidth = Math.max(1, w / 950);
        ctx.beginPath();
        ctx.moveTo(a.sx, a.sy);
        ctx.lineTo(b.sx, b.sy);
        ctx.stroke();
      }
      ctx.restore();

      // Open flowing optical veins sweeping left-to-right
      const uMin = -1.2;
      const uMax = -1.2 + 2.4 * Math.min(1, elapsed / 0.65);
      for (let s = 0; s < 4; s++) {
        ctx.save();
        const isPrimary = s === 0 || s === 1;
        const pts: Array<{ sx: number; sy: number }> = [];
        const steps = 80;
        for (let i = 0; i <= steps; i++) {
          const u = uMin + (i / steps) * Math.max(0.01, uMax - uMin);
          const y =
            -0.07 * u +
            Math.sin((u + 0.15) * 3.15 - elapsed * 1.1) * 0.12 +
            Math.sin(u * 2.85 + s * 0.85 - elapsed * 0.6) * (isPrimary ? 0.18 : 0.13);
          const z = Math.sin(u * 3.4 + s * 1.1) * 0.2;
          const p = project(u, y, z);
          pts.push({ sx: p.sx, sy: p.sy });
        }
        const vg = ctx.createLinearGradient(cx - sx * 1.15, cy, cx + sx * 1.15, cy);
        vg.addColorStop(0, "rgba(34,211,238,0)");
        vg.addColorStop(0.18, "#22d3ee");
        vg.addColorStop(0.5, "#ecfeff");
        vg.addColorStop(0.84, "#38bdf8");
        vg.addColorStop(1, "rgba(14,165,233,0)");

        ctx.beginPath();
        pts.forEach((p, idx) => (idx === 0 ? ctx.moveTo(p.sx, p.sy) : ctx.lineTo(p.sx, p.sy)));
        ctx.strokeStyle = vg;
        ctx.lineWidth = Math.max(1.2, (w / 460) * (isPrimary ? 1.55 : 0.75));
        ctx.globalAlpha = isPrimary ? 0.94 : 0.48;
        ctx.shadowColor = "#22d3ee";
        ctx.shadowBlur = isPrimary ? 16 : 8;
        ctx.stroke();
        ctx.restore();
      }

      // Jewel-like star nodes
      for (const n of projected) {
        const baseR = (w * 0.0058) * n.r * n.persp * easeOut;
        const haloR = baseR * (n.hero ? 4.4 : 3.2);
        const ng = ctx.createRadialGradient(n.sx, n.sy, 0, n.sx, n.sy, haloR);
        ng.addColorStop(0, "#ffffff");
        ng.addColorStop(0.28, "#67e8f9");
        ng.addColorStop(0.6, "rgba(34,211,238,0.24)");
        ng.addColorStop(1, "rgba(0,0,0,0)");
        ctx.fillStyle = ng;
        ctx.beginPath();
        ctx.arc(n.sx, n.sy, haloR, 0, Math.PI * 2);
        ctx.fill();
      }

      raf = requestAnimationFrame(draw);
    };

    raf = requestAnimationFrame(draw);

    return () => {
      cancelAnimationFrame(raf);
      clearTimeout(fadeTimer);
      clearTimeout(doneTimer);
      window.removeEventListener("keydown", onKey);
    };
  }, [visible, onFinish]);

  if (!visible) return null;

  return (
    <div
      onClick={() => {
        setFading(true);
        window.setTimeout(onFinish, 180);
      }}
      className={`fixed inset-0 z-[100] flex flex-col items-center justify-center cursor-pointer select-none transition-opacity duration-500 ${
        fading ? "opacity-0 pointer-events-none" : "opacity-100"
      }`}
      style={{
        background:
          "radial-gradient(circle at 50% 42%, #0b2242 0%, #050d1d 54%, #02050b 100%)",
      }}
    >
      <canvas ref={canvasRef} className="absolute inset-0 w-full h-full" />

      <div className="relative z-10 mt-[24vh] flex flex-col items-center px-6">
        <LumenVeinWordmark className="w-[290px] sm:w-[400px] h-auto drop-shadow-[0_12px_28px_rgba(0,0,0,0.85)]" />
        <div
          className="mt-3 h-[2px] w-48 sm:w-64 rounded-full"
          style={{
            background:
              "linear-gradient(90deg, transparent 0%, #22d3ee 35%, #ecfeff 50%, #22d3ee 65%, transparent 100%)",
            boxShadow: "0 0 18px 2px rgba(34,211,238,0.65)",
          }}
        />
        <p className="mt-4 text-xs font-mono tracking-wider text-cyan-200/70">
          {t.splashSubtitle}
        </p>
        <span className="mt-2 text-[10px] font-mono text-slate-500">
          {t.splashSkip}
        </span>
      </div>
    </div>
  );
};
