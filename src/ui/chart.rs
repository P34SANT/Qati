use crate::config::AccentColor;
use crate::ui::theme::{
    accent_palette, series_color_for_name, BORDER_GRID, BORDER_SUBTLE, MONO, TEXT_MUTED,
};
use iced::alignment::Horizontal;
use iced::mouse;
use iced::widget::canvas::path::Builder;
use iced::widget::canvas::{self, Cache, Geometry, Path, Stroke, Text};
use iced::{color, Color, Point, Rectangle, Renderer, Size, Theme};

pub struct QLogoMark<'a> {
    pub accent: AccentColor,
    pub cache: &'a Cache,
}

impl<Message> canvas::Program<Message> for QLogoMark<'_> {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let geom = self.cache.draw(renderer, bounds.size(), |frame| {
            let s = bounds.width.min(bounds.height);
            if s < 8.0 {
                return;
            }
            let cx = bounds.width * 0.5;
            let cy = bounds.height * 0.5;
            let pal = accent_palette(self.accent);

            let badge = Path::rounded_rectangle(
                Point::new(0.5, 0.5),
                Size::new(s - 1.0, s - 1.0),
                (s * 0.22).into(),
            );
            frame.fill(&badge, color!(0x09090D));
            frame.stroke(
                &badge,
                Stroke::default().with_color(pal.border_dim).with_width(1.2),
            );

            let ring = Path::circle(Point::new(cx, cy), s * 0.26);
            frame.stroke(
                &ring,
                Stroke::default()
                    .with_color(pal.main)
                    .with_width((s * 0.16).max(2.2)),
            );
            let tail = Path::line(
                Point::new(cx + s * 0.06, cy + s * 0.06),
                Point::new(cx + s * 0.28, cy + s * 0.28),
            );
            frame.stroke(
                &tail,
                Stroke::default()
                    .with_color(pal.light)
                    .with_width((s * 0.15).max(2.0)),
            );
        });

        vec![geom]
    }
}

pub struct ThroughputChart<'a> {
    pub accent: AccentColor,
    pub total_rx_history: &'a [f32],
    pub adapter_series: &'a [(String, Vec<f32>)],
    pub display_peak_bps: f32,
    /// Sub-sample horizontal scroll progress `0.0..=1.0` since the latest 250ms sample arrived.
    pub scroll_phase: f32,
    pub cache: &'a Cache,
}

/// Precomputes Fritsch-Carlson `(dxs, tangents)` once per series so line & area fills
/// share identical Bezier control points without redundant recomputation.
fn compute_monotone_cubic(pts: &[Point]) -> (Vec<f32>, Vec<f32>) {
    let n = pts.len();
    if n < 2 {
        return (Vec::new(), Vec::new());
    }
    let mut dxs = vec![0.0f32; n - 1];
    let mut slopes = vec![0.0f32; n - 1];
    for i in 0..(n - 1) {
        let dx = (pts[i + 1].x - pts[i].x).max(0.001);
        dxs[i] = dx;
        let dy = pts[i + 1].y - pts[i].y;
        slopes[i] = if dy.is_finite() { dy / dx } else { 0.0 };
    }

    let mut tangents = vec![0.0f32; n];
    tangents[0] = slopes[0];
    tangents[n - 1] = slopes[n - 2];
    for i in 1..(n - 1) {
        let m0 = slopes[i - 1];
        let m1 = slopes[i];
        if !m0.is_finite() || !m1.is_finite() || m0 * m1 <= 0.0 {
            tangents[i] = 0.0;
        } else {
            let w0 = 2.0 * dxs[i] + dxs[i - 1];
            let w1 = dxs[i] + 2.0 * dxs[i - 1];
            let denom = w0 / m0 + w1 / m1;
            tangents[i] = if denom.is_finite() && denom.abs() > 1e-9 {
                (w0 + w1) / denom
            } else {
                0.0
            };
        }
    }
    (dxs, tangents)
}

fn push_monotone_cubic_with_tangents(
    b: &mut Builder,
    pts: &[Point],
    dxs: &[f32],
    tangents: &[f32],
    y_min: f32,
    y_max: f32,
) {
    let n = pts.len();
    if n < 2 {
        return;
    }
    if n == 2 {
        b.line_to(pts[1]);
        return;
    }

    for i in 0..(n - 1) {
        let dx = dxs[i];
        let third = dx / 3.0;
        let p1 = pts[i];
        let p2 = pts[i + 1];
        let c1y_raw = p1.y + tangents[i] * third;
        let c2y_raw = p2.y - tangents[i + 1] * third;
        let c1y = if c1y_raw.is_finite() {
            c1y_raw.clamp(y_min, y_max)
        } else {
            p1.y.clamp(y_min, y_max)
        };
        let c2y = if c2y_raw.is_finite() {
            c2y_raw.clamp(y_min, y_max)
        } else {
            p2.y.clamp(y_min, y_max)
        };
        let c1 = Point::new(p1.x + third, c1y);
        let c2 = Point::new(p2.x - third, c2y);
        b.bezier_curve_to(c1, c2, p2);
    }
}

/// Snaps peak ceiling to clean human-readable 1-2-5 steps so Y-axis labels stay crisp & steady.
pub fn nice_peak_bps(raw_max_bps: f32) -> f32 {
    const MB: f32 = 1024.0 * 1024.0;
    if !raw_max_bps.is_finite() || raw_max_bps <= 0.0 {
        return MB;
    }
    let mbs = ((raw_max_bps * 1.15) / MB).max(1.0);
    if !mbs.is_finite() {
        return f32::MAX;
    }
    let exp = mbs.log10().floor();
    let base = 10.0f32.powf(exp);
    let norm = mbs / base;
    let step = if norm <= 1.0 {
        1.0
    } else if norm <= 2.0 {
        2.0
    } else if norm <= 2.5 {
        2.5
    } else if norm <= 5.0 {
        5.0
    } else {
        10.0
    };
    let res = step * base * MB;
    if res.is_finite() {
        res
    } else {
        f32::MAX
    }
}

fn format_axis_mbs(bps: f32) -> String {
    let mbs = bps / (1024.0 * 1024.0);
    if mbs >= 10.0 {
        format!("{mbs:.0} MB/s")
    } else if mbs >= 0.99 {
        format!("{mbs:.1} MB/s")
    } else if bps < 512.0 {
        "0".to_string()
    } else {
        let kbs = bps / 1024.0;
        format!("{kbs:.0} KB/s")
    }
}

impl<Message> canvas::Program<Message> for ThroughputChart<'_> {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let geom = self.cache.draw(renderer, bounds.size(), |frame| {
            let w = bounds.width;
            let h = bounds.height;
            if w < 40.0 || h < 40.0 {
                return;
            }

            let pal = accent_palette(self.accent);
            let pad_left = 68.0;
            let pad_right = 10.0;
            let pad_top = 12.0;
            let pad_bottom = 14.0;
            let plot_w = (w - pad_left - pad_right).max(10.0);
            let plot_h = (h - pad_top - pad_bottom).max(10.0);
            let base_y = pad_top + plot_h;

            // iced_wgpu 0.14 Frame::paste() emits `with_clip` meshes BEFORE the outer frame's
            // own buffers are flushed into `meshes`, so any shape drawn on the outer frame
            // would render ON TOP of clipped curves! Keep only Y-axis text on the outer frame
            // and render the entire plot (backdrop -> grid -> area/lines -> baseline) inside clip.
            let min_scale_bps: f32 = 1024.0 * 1024.0;
            let peak_bps = if self.display_peak_bps.is_finite() {
                self.display_peak_bps.max(min_scale_bps)
            } else {
                min_scale_bps
            };

            let grid_steps = 4usize;
            for i in 0..=grid_steps {
                let frac = i as f32 / grid_steps as f32;
                let y = pad_top + plot_h * (1.0 - frac);
                let label = format_axis_mbs(peak_bps * frac);
                frame.fill_text(Text {
                    content: label,
                    position: Point::new(pad_left - 8.0, y - 5.5),
                    color: TEXT_MUTED,
                    size: 10.0.into(),
                    font: MONO,
                    align_x: Horizontal::Right.into(),
                    ..Default::default()
                });
            }

            let phase = if self.scroll_phase.is_finite() {
                self.scroll_phase.clamp(0.0, 1.0)
            } else {
                1.0
            };
            let map_points = |vals: &[f32]| -> Vec<Point> {
                // Horizontal phase-scroll: with N samples, draw (N - 2) intervals across plot_w
                // so sample 0 smoothly exits off the left edge while sample N-1 glides in from
                // the right edge — zero vertical "inchworm" morphing!
                let visible_spans = vals.len().saturating_sub(2).max(1) as f32;
                let step_x = plot_w / visible_spans;
                let x_shift = if vals.len() <= 2 { 0.0 } else { phase * step_x };
                let mut pts = Vec::with_capacity(vals.len());
                for (i, &val) in vals.iter().enumerate() {
                    let clean_val = if val.is_finite() { val } else { 0.0 };
                    let frac = (clean_val / peak_bps).clamp(0.0, 1.0);
                    let raw_x = pad_left + (i as f32) * step_x - x_shift;
                    let y = pad_top + plot_h * (1.0 - frac);
                    pts.push(Point::new(raw_x, y));
                }
                pts
            };

            let plot_rect = Rectangle::new(
                Point::new(pad_left, pad_top - 1.0),
                Size::new(plot_w, plot_h + 2.0),
            );
            frame.with_clip(plot_rect, |frame| {
                // 1. Matte obsidian plot backdrop
                frame.fill_rectangle(
                    Point::new(pad_left, pad_top),
                    Size::new(plot_w, plot_h),
                    color!(0x09090C),
                );

                // 2. Horizontal grid lines
                for i in 0..=grid_steps {
                    let frac = i as f32 / grid_steps as f32;
                    let y = pad_top + plot_h * (1.0 - frac);
                    let grid_line =
                        Path::line(Point::new(pad_left, y), Point::new(pad_left + plot_w, y));
                    frame.stroke(
                        &grid_line,
                        Stroke::default().with_color(BORDER_GRID).with_width(1.0),
                    );
                }

                // 3. Combined RX filled area + monotone cubic curve (tangents computed once)
                if self.total_rx_history.len() >= 2 {
                    let pts = map_points(self.total_rx_history);
                    let (dxs, tangents) = compute_monotone_cubic(&pts);
                    let line = Path::new(|b| {
                        b.move_to(pts[0]);
                        push_monotone_cubic_with_tangents(b, &pts, &dxs, &tangents, pad_top, base_y);
                    });
                    let area = Path::new(|b| {
                        b.move_to(Point::new(pts[0].x, base_y));
                        b.line_to(pts[0]);
                        push_monotone_cubic_with_tangents(b, &pts, &dxs, &tangents, pad_top, base_y);
                        b.line_to(Point::new(pts[pts.len() - 1].x, base_y));
                        b.close();
                    });
                    frame.fill(&area, Color { a: 0.14, ..pal.main });
                    frame.stroke(
                        &line,
                        Stroke::default().with_color(pal.main).with_width(2.0),
                    );
                }

                // 4. Per-adapter monotone cubic curves with stable name-keyed colors
                for (name, values) in self.adapter_series {
                    if values.len() < 2 {
                        continue;
                    }
                    let c = series_color_for_name(self.accent, name);
                    let pts = map_points(values);
                    let (dxs, tangents) = compute_monotone_cubic(&pts);
                    let line = Path::new(|b| {
                        b.move_to(pts[0]);
                        push_monotone_cubic_with_tangents(b, &pts, &dxs, &tangents, pad_top, base_y);
                    });
                    frame.stroke(&line, Stroke::default().with_color(c).with_width(1.4));
                }

                // 5. Bottom axis hairline
                frame.fill_rectangle(
                    Point::new(pad_left, base_y),
                    Size::new(plot_w, 1.0),
                    BORDER_SUBTLE,
                );
            });
        });

        vec![geom]
    }
}
