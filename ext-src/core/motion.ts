// Clean-room natural interaction physics shared by Extension & Framework SDK (Apache-2.0):
//   - Cubic Bézier mouse trajectory with minimum-jerk easing
//   - Natural keyboard timing with word-boundary & punctuation thinking pauses
//   - Realistic momentum scroll physics (accelerate -> cruise -> inertia tail)

export interface PointerStep {
  x: number;
  y: number;
  delayMs: number;
}

export interface KeystrokeStep {
  ch: string;
  delayMs: number;
}

export interface ScrollStep {
  dx: number;
  dy: number;
  delayMs: number;
}

export type RngFn = () => number;

export function createSeededRng(seed: number): RngFn {
  let s = seed >>> 0 || 0x9e3779b9;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function range(rng: RngFn, lo: number, hi: number): number {
  return lo + (hi - lo) * rng();
}

function approxNormal(rng: RngFn, mean: number, stdDev: number): number {
  const u = rng() + rng() + rng() - 1.5;
  return mean + u * stdDev * 1.15;
}

export function bezierMousePath(
  x0: number,
  y0: number,
  x1: number,
  y1: number,
  rng: RngFn = Math.random
): PointerStep[] {
  const dx = x1 - x0;
  const dy = y1 - y0;
  const dist = Math.hypot(dx, dy);
  if (dist < 2) {
    return [{ x: x1, y: y1, delayMs: 8 }];
  }

  const steps = Math.max(10, Math.min(28, Math.round(Math.sqrt(dist / 24) * 5)));
  const nx = -dy / dist;
  const ny = dx / dist;
  const arcDir = rng() < 0.5 ? -1 : 1;
  const arcMag = Math.max(8, Math.min(120, dist * range(rng, 0.08, 0.22))) * arcDir;

  const cp1x = x0 + dx * range(rng, 0.22, 0.38) + nx * arcMag * range(rng, 0.6, 1.1);
  const cp1y = y0 + dy * range(rng, 0.22, 0.38) + ny * arcMag * range(rng, 0.6, 1.1);
  const cp2x = x0 + dx * range(rng, 0.62, 0.82) + nx * arcMag * range(rng, 0.15, 0.55);
  const cp2y = y0 + dy * range(rng, 0.62, 0.82) + ny * arcMag * range(rng, 0.15, 0.55);

  const totalMs = Math.max(160, Math.min(560, 140 + Math.sqrt(dist) * 14));
  const out: PointerStep[] = [];

  for (let i = 1; i <= steps; i++) {
    const u = i / steps;
    // Minimum-jerk easing: 10u^3 - 15u^4 + 6u^5
    const t = u * u * u * (10 + u * (-15 + 6 * u));
    const inv = 1 - t;
    let x =
      inv * inv * inv * x0 +
      3 * inv * inv * t * cp1x +
      3 * inv * t * t * cp2x +
      t * t * t * x1;
    let y =
      inv * inv * inv * y0 +
      3 * inv * inv * t * cp1y +
      3 * inv * t * t * cp2y +
      t * t * t * y1;

    if (i < steps) {
      const env = Math.sin(u * Math.PI);
      x += range(rng, -1.2, 1.2) * env;
      y += range(rng, -1.2, 1.2) * env;
    } else {
      x = x1;
      y = y1;
    }

    const weight = 1.3 - 0.6 * Math.sin(u * Math.PI);
    const delayMs = Math.max(5, Math.min(42, Math.round((totalMs / steps) * weight)));
    out.push({ x, y, delayMs });
  }
  return out;
}

export function naturalKeystrokePlan(
  text: string,
  rng: RngFn = Math.random
): KeystrokeStep[] {
  const chars = Array.from(text);
  const out: KeystrokeStep[] = [];
  let sincePause = 0;

  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    const prev = i > 0 ? chars[i - 1] : "";
    let base = Math.max(26, Math.min(135, approxNormal(rng, 62, 18)));

    if ((ch >= "A" && ch <= "Z") || !/[a-zA-Z0-9]/.test(ch)) {
      base += range(rng, 14, 42);
    }
    if (prev === ch) base *= 0.72;
    if (ch === " ") base += range(rng, 18, 58);

    if (prev && /[.,!?;:\n]/.test(prev)) {
      base += range(rng, 110, 290);
      sincePause = 0;
    } else if (ch === " " && sincePause >= 18 && rng() < 0.35) {
      base += range(rng, 140, 340);
      sincePause = 0;
    } else {
      sincePause++;
    }

    out.push({ ch, delayMs: Math.max(22, Math.min(450, Math.round(base))) });
  }
  return out;
}

export function realisticScrollPlan(
  totalDx: number,
  totalDy: number,
  rng: RngFn = Math.random
): ScrollStep[] {
  const mag = Math.hypot(totalDx, totalDy);
  if (mag < 1) return [];
  const steps = Math.max(5, Math.min(18, Math.round(mag / 65)));

  const weights: number[] = [];
  let sum = 0;
  for (let i = 0; i < steps; i++) {
    const u = (i + 0.5) / steps;
    const bell = Math.max(0.02, Math.pow(u, 0.75) * Math.pow(1 - u, 1.45));
    const w = bell * range(rng, 0.88, 1.12);
    weights.push(w);
    sum += w;
  }

  const out: ScrollStep[] = [];
  let accX = 0;
  let accY = 0;
  for (let i = 0; i < steps; i++) {
    let dx: number;
    let dy: number;
    if (i + 1 === steps) {
      dx = totalDx - accX;
      dy = totalDy - accY;
    } else {
      const frac = weights[i] / sum;
      dx = Math.round(totalDx * frac);
      dy = Math.round(totalDy * frac);
      accX += dx;
      accY += dy;
    }
    const u = i / steps;
    const delayMs = Math.round(18 + u * u * 34 + range(rng, 0, 9));
    out.push({ dx, dy, delayMs });
  }
  return out;
}

export function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}
