use crate::config::AccentColor;

fn accent_rgb(accent: AccentColor) -> ([f32; 3], [f32; 3], [f32; 3]) {
    // Returns (main_rgb, light_rgb, rim_rgb)
    match accent {
        AccentColor::Purple => ([168.0, 85.0, 247.0], [192.0, 132.0, 252.0], [76.0, 29.0, 149.0]),
        AccentColor::Orange => ([251.0, 146.0, 60.0], [253.0, 186.0, 116.0], [154.0, 52.0, 18.0]),
        AccentColor::Emerald => ([52.0, 211.0, 153.0], [110.0, 231.0, 183.0], [6.0, 95.0, 70.0]),
        AccentColor::Crimson => ([244.0, 63.0, 94.0], [253.0, 164.0, 175.0], [136.0, 19.0, 55.0]),
        AccentColor::White => ([244.0, 244.0, 245.0], [255.0, 255.0, 255.0], [82.0, 82.0, 91.0]),
    }
}

/// Procedural anti-aliased Qati `Q` emblem renderer used for the window icon,
/// taskbar icon, and system tray icon (matching the user's selected accent & live status).
pub fn render_q_logo_rgba(size: u32, active_dot: bool) -> Vec<u8> {
    render_q_logo_rgba_accent(size, AccentColor::Purple, active_dot)
}

pub fn render_q_logo_rgba_accent(size: u32, accent: AccentColor, active_dot: bool) -> Vec<u8> {
    if size == 0 {
        return Vec::new();
    }
    let s = size as usize;
    let len = s
        .checked_mul(s)
        .and_then(|px| px.checked_mul(4))
        .expect("logo dimensions overflow");
    let mut rgba = vec![0u8; len];
    let sf = s as f32;
    let cx = (sf - 1.0) * 0.5;
    let cy = (sf - 1.0) * 0.5;
    let half = sf * 0.5;
    let corner_r = sf * 0.22;

    let ring_r = sf * 0.26;
    let ring_half_w = (sf * 0.085).max(1.25);
    let (main_c, light_c, rim_c) = accent_rgb(accent);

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

            // Base obsidian fill + subtle accent rim
            let rim = ((outside + 1.6).max(0.0) / 1.6).clamp(0.0, 1.0);
            let mut r = 9.0 + rim * (rim_c[0] * 0.68);
            let mut g = 9.0 + rim * (rim_c[1] * 0.68);
            let mut b = 13.0 + rim * (rim_c[2] * 0.68);

            // Subtle top-left accent glow inside badge
            let grad = ((1.0 - ((px + py) / sf + 0.5)).clamp(0.0, 1.0)) * 0.28;
            r += grad * (rim_c[0] * 0.45);
            g += grad * (rim_c[1] * 0.45);
            b += grad * (rim_c[2] * 0.45);

            // Q ring SDF
            let dist_center = px.hypot(py);
            let ring_sdf = (dist_center - ring_r).abs() - ring_half_w;

            // Q diagonal tail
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
                let shade = (1.0 - (py / sf + 0.35)).clamp(0.0, 1.0);
                let qr = main_c[0] + shade * (light_c[0] - main_c[0]);
                let qg = main_c[1] + shade * (light_c[1] - main_c[1]);
                let qb = main_c[2] + shade * (light_c[2] - main_c[2]);
                r = r * (1.0 - q_alpha) + qr * q_alpha;
                g = g * (1.0 - q_alpha) + qg * q_alpha;
                b = b * (1.0 - q_alpha) + qb * q_alpha;
            }

            if active_dot {
                let dx = x as f32 - sf * 0.78;
                let dy = y as f32 - sf * 0.78;
                let dot_sdf = dx.hypot(dy) - (sf * 0.12).max(2.2);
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
