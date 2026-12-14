//! Clean-room natural interaction physics (Apache-2.0):
//! - Cubic Bézier pointer trajectories with minimum-jerk velocity profile
//! - Natural keyboard cadence with word-boundary & punctuation thinking pauses
//! - Realistic momentum scroll physics (accelerate -> cruise -> decelerate)
//!
//! Designed for realistic UX flows, hover/dropdown menus, debounced inputs,
//! scroll-driven animations, and lifelike UI demonstrations.

/// Deterministic-seedable fast xorshift64* PRNG (zero extra crate dependencies).
pub struct FastRng {
    state: u64,
}

impl FastRng {
    pub fn from_seed(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    pub fn from_clock() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0xCAFE_BABE_1234_5678);
        let pid = std::process::id() as u64;
        Self::from_seed(nanos ^ (pid.wrapping_mul(0x517C_C1B7_2722_0A95)))
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform float in `[0.0, 1.0)`.
    pub fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }

    /// Uniform float in `[lo, hi]`.
    pub fn range_f64(&mut self, lo: f64, hi: f64) -> f64 {
        lo + (hi - lo) * self.next_f64()
    }

    /// Approximate Gaussian via Irwin-Hall (sum of 3 uniforms, zero stdlib trig).
    pub fn approx_normal(&mut self, mean: f64, std_dev: f64) -> f64 {
        let u = (self.next_f64() + self.next_f64() + self.next_f64()) - 1.5;
        mean + u * std_dev * 1.15
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PointerStep {
    pub x: f64,
    pub y: f64,
    pub delay_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct KeystrokeStep {
    pub ch: char,
    pub delay_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScrollStep {
    pub dx: f64,
    pub dy: f64,
    pub delay_ms: u64,
}

/// Generates a smooth cubic Bézier mouse path from `(x0, y0)` to `(x1, y1)`
/// using a minimum-jerk velocity profile (slow acceleration -> smooth cruise -> gentle settle).
pub fn bezier_mouse_path(
    x0: f64,
    y0: f64,
    x1: f64,
    y1: f64,
    rng: &mut FastRng,
) -> Vec<PointerStep> {
    let dx = x1 - x0;
    let dy = y1 - y0;
    let dist = (dx * dx + dy * dy).sqrt();
    if dist < 2.0 {
        return vec![PointerStep {
            x: x1,
            y: y1,
            delay_ms: 8,
        }];
    }

    // Steps scale sublinearly with distance (Fitts's law): ~10..30 steps
    let steps = ((dist / 24.0).sqrt() * 5.0).round().clamp(10.0, 28.0) as usize;

    // Perpendicular vector for organic arc curvature
    let nx = -dy / dist;
    let ny = dx / dist;
    let arc_dir = if rng.next_f64() < 0.5 { -1.0 } else { 1.0 };
    let arc_mag = (dist * rng.range_f64(0.08, 0.22)).clamp(8.0, 120.0) * arc_dir;

    let cp1x = x0 + dx * rng.range_f64(0.22, 0.38) + nx * arc_mag * rng.range_f64(0.6, 1.1);
    let cp1y = y0 + dy * rng.range_f64(0.22, 0.38) + ny * arc_mag * rng.range_f64(0.6, 1.1);
    let cp2x = x0 + dx * rng.range_f64(0.62, 0.82) + nx * arc_mag * rng.range_f64(0.15, 0.55);
    let cp2y = y0 + dy * rng.range_f64(0.62, 0.82) + ny * arc_mag * rng.range_f64(0.15, 0.55);

    let total_ms = (140.0 + dist.sqrt() * 14.0).clamp(160.0, 560.0);
    let mut out = Vec::with_capacity(steps);

    for i in 1..=steps {
        let u = (i as f64) / (steps as f64);
        // Minimum-jerk easing: 10u^3 - 15u^4 + 6u^5
        let t = u * u * u * (10.0 + u * (-15.0 + 6.0 * u));
        let inv = 1.0 - t;
        let mut x = inv * inv * inv * x0
            + 3.0 * inv * inv * t * cp1x
            + 3.0 * inv * t * t * cp2x
            + t * t * t * x1;
        let mut y = inv * inv * inv * y0
            + 3.0 * inv * inv * t * cp1y
            + 3.0 * inv * t * t * cp2y
            + t * t * t * y1;

        // Subtle micro-jitter mid-flight, landing cleanly on exact target at final step
        if i < steps {
            let envelope = (u * std::f64::consts::PI).sin();
            x += rng.range_f64(-1.2, 1.2) * envelope;
            y += rng.range_f64(-1.2, 1.2) * envelope;
        } else {
            x = x1;
            y = y1;
        }

        // Slightly slower frame spacing at start & end, brisk in middle
        let speed_weight = 1.3 - 0.6 * (u * std::f64::consts::PI).sin();
        let delay = ((total_ms / steps as f64) * speed_weight)
            .round()
            .clamp(5.0, 42.0) as u64;
        out.push(PointerStep {
            x,
            y,
            delay_ms: delay,
        });
    }
    out
}

/// Generates realistic per-character keyboard timing with natural thinking pauses
/// at word boundaries, punctuation, and sentence breaks.
pub fn natural_keystroke_plan(text: &str, rng: &mut FastRng) -> Vec<KeystrokeStep> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::with_capacity(chars.len());
    let mut chars_since_pause = 0usize;

    for (idx, &ch) in chars.iter().enumerate() {
        let prev = idx.checked_sub(1).and_then(|i| chars.get(i).copied());
        let mut base = rng.approx_normal(62.0, 18.0).clamp(26.0, 135.0);

        if ch.is_uppercase() || !ch.is_alphanumeric() {
            base += rng.range_f64(14.0, 42.0);
        }
        if prev == Some(ch) {
            // Double-letter key repeat is naturally quicker
            base *= 0.72;
        }
        if ch == ' ' {
            base += rng.range_f64(18.0, 58.0);
        }
        if matches!(prev, Some('.' | ',' | '!' | '?' | ';' | ':' | '\n')) {
            // Natural micro thinking pause after punctuation
            base += rng.range_f64(110.0, 290.0);
            chars_since_pause = 0;
        } else if ch == ' ' && chars_since_pause >= 18 && rng.next_f64() < 0.35 {
            // Occasional natural phrase thinking pause
            base += rng.range_f64(140.0, 340.0);
            chars_since_pause = 0;
        } else {
            chars_since_pause += 1;
        }

        out.push(KeystrokeStep {
            ch,
            delay_ms: base.round().clamp(22.0, 450.0) as u64,
        });
    }
    out
}

/// Generates realistic momentum scroll impulses (accelerate -> cruise -> exponential deceleration)
/// summing accurately to the requested `(total_dx, total_dy)` displacement.
pub fn realistic_scroll_plan(total_dx: f64, total_dy: f64, rng: &mut FastRng) -> Vec<ScrollStep> {
    let mag = (total_dx * total_dx + total_dy * total_dy).sqrt();
    if mag < 1.0 {
        return Vec::new();
    }
    let steps = ((mag / 65.0).round() as usize).clamp(5, 18);

    // Skewed bell-curve weights (faster ramp-up, longer smooth inertia tail)
    let mut weights = Vec::with_capacity(steps);
    let mut weight_sum = 0.0;
    for i in 0..steps {
        let u = (i as f64 + 0.5) / (steps as f64);
        let bell = (u.powf(0.75) * (1.0 - u).powf(1.45)).max(0.02);
        let jitter = rng.range_f64(0.88, 1.12);
        let w = bell * jitter;
        weights.push(w);
        weight_sum += w;
    }

    let mut out = Vec::with_capacity(steps);
    let mut acc_x = 0.0;
    let mut acc_y = 0.0;
    for (i, w) in weights.iter().enumerate() {
        let (dx, dy) = if i + 1 == steps {
            (total_dx - acc_x, total_dy - acc_y)
        } else {
            let frac = w / weight_sum;
            let sx = (total_dx * frac).round();
            let sy = (total_dy * frac).round();
            acc_x += sx;
            acc_y += sy;
            (sx, sy)
        };
        let u = (i as f64) / (steps as f64);
        // Inertia slows slightly near the end
        let delay = (18.0 + u * u * 34.0 + rng.range_f64(0.0, 9.0)).round() as u64;
        out.push(ScrollStep {
            dx,
            dy,
            delay_ms: delay,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bezier_path_starts_near_origin_curves_and_lands_exact() {
        let mut rng = FastRng::from_seed(42);
        let path = bezier_mouse_path(40.0, 50.0, 640.0, 410.0, &mut rng);
        assert!(path.len() >= 10 && path.len() <= 28);
        let last = path.last().unwrap();
        assert_eq!(last.x, 640.0);
        assert_eq!(last.y, 410.0);
        // Verify non-collinear curve (at least one midpoint deviates from straight line)
        let mid = &path[path.len() / 2];
        let straight_y = 50.0 + (410.0 - 50.0) * ((mid.x - 40.0) / (640.0 - 40.0));
        assert!((mid.y - straight_y).abs() > 2.0);
    }

    #[test]
    fn keystroke_plan_inserts_thinking_pauses_after_punctuation() {
        let mut rng = FastRng::from_seed(7);
        let plan = natural_keystroke_plan("Hello, world! Testing cadence.", &mut rng);
        assert_eq!(plan.len(), 30);
        // Character right after ',' (index 6 = ' ') and '!' (index 13 = ' ') should pause longer
        assert!(plan[6].delay_ms > 130);
        assert!(plan[13].delay_ms > 130);
    }

    #[test]
    fn scroll_plan_sums_to_requested_delta_with_inertia() {
        let mut rng = FastRng::from_seed(99);
        let plan = realistic_scroll_plan(0.0, 600.0, &mut rng);
        assert!(plan.len() >= 5);
        let sum_y: f64 = plan.iter().map(|s| s.dy).sum();
        assert!((sum_y - 600.0).abs() < 0.01);
        assert!(plan.last().unwrap().delay_ms > plan.first().unwrap().delay_ms);
    }
}
