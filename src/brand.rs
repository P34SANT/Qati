/// Procedural anti-aliased Qati `Q` emblem renderer used for the window icon,
/// taskbar icon, system tray icon, and in-app brand badge.
pub fn render_q_logo_rgba(size: u32, active_dot: bool) -> Vec<u8> {
    let s = size.max(16) as usize;
    let mut rgba = vec![0u8; s * s * 4];
    let sf = s as f32;
    let cx = (sf - 1.0) * 0.5;
    let cy = (sf - 1.0) * 0.5;
    let half = sf * 0.5;
    let corner_r = sf * 0.22;

    let ring_r = sf * 0.26;
    let ring_half_w = (sf * 0.085).max(1.25);

    for y in 0..s {
        for x in 0..s {
            let idx = (y * s + x) * 4;
            let px = x as f32 - cx;
            let py = y as f32 - cy;

            // Signed distance to rounded square badge
            let qx = px.abs() - (half - corner_r - 0.5);
            let qy = py.abs() - (half - corner_r - 0.5);
            let outside = (qx.max(0.0).hypot(qy.max(0.0))) + qx.max(qy).min(0.0) - corner_r;
            let badge_alpha = (0.5 - outside).clamp(0.0, 1.0);
            if badge_alpha <= 0.0 {
                continue;
            }

            // Base obsidian fill + subtle dark-violet rim
            let rim = ((outside + 1.6).max(0.0) / 1.6).clamp(0.0, 1.0);
            let mut r = 9.0 + rim * 52.0;
            let mut g = 9.0 + rim * 20.0;
            let mut b = 13.0 + rim * 85.0;

            // Subtle top-left purple glow inside badge
            let grad = ((1.0 - ((px + py) / sf + 0.5)).clamp(0.0, 1.0)) * 0.35;
            r += grad * 28.0;
            g += grad * 10.0;
            b += grad * 48.0;

            // Q ring SDF
            let dist_center = px.hypot(py);
            let ring_sdf = (dist_center - ring_r).abs() - ring_half_w;

            // Q diagonal tail from (0.08*sf, 0.08*sf) to (0.31*sf, 0.31*sf)
            let ax = sf * 0.06;
            let ay = sf * 0.06;
            let bx = sf * 0.29;
            let by = sf * 0.29;
            let abx = bx - ax;
            let aby = by - ay;
            let t = (((px - ax) * abx + (py - ay) * aby) / (abx * abx + aby * aby)).clamp(0.0, 1.0);
            let tail_dist = ((px - (ax + t * abx)).hypot(py - (ay + t * aby))) - (ring_half_w * 0.92);

            let q_sdf = ring_sdf.min(tail_dist);
            let q_alpha = (0.6 - q_sdf).clamp(0.0, 1.0);

            if q_alpha > 0.0 {
                // Electric purple gradient across the Q glyph (#A855F7 -> #C084FC)
                let shade = (1.0 - (py / sf + 0.35)).clamp(0.0, 1.0);
                let qr = 168.0 + shade * 24.0;
                let qg = 85.0 + shade * 47.0;
                let qb = 247.0 + shade * 5.0;
                r = r * (1.0 - q_alpha) + qr * q_alpha;
                g = g * (1.0 - q_alpha) + qg * q_alpha;
                b = b * (1.0 - q_alpha) + qb * q_alpha;
            }

            if active_dot {
                let dx = x as f32 - sf * 0.78;
                let dy = y as f32 - sf * 0.78;
                let dot_sdf = dx.hypot(dy) - (sf * 0.11).max(2.0);
                let dot_alpha = (0.6 - dot_sdf).clamp(0.0, 1.0);
                if dot_alpha > 0.0 {
                    r = r * (1.0 - dot_alpha) + 34.0 * dot_alpha;
                    g = g * (1.0 - dot_alpha) + 197.0 * dot_alpha;
                    b = b * (1.0 - dot_alpha) + 94.0 * dot_alpha;
                }
            }

            rgba[idx] = r.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 1] = g.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 2] = b.round().clamp(0.0, 255.0) as u8;
            rgba[idx + 3] = (badge_alpha * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }

    rgba
}
