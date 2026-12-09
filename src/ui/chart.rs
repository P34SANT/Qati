use crate::config::AccentColor;
use crate::ui::theme::{
    accent_palette, series_color, BORDER_GRID, BORDER_SUBTLE, MONO, TEXT_MUTED,
};
use iced::mouse;
use iced::widget::canvas::path::Builder;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke, Text};
use iced::{color, Color, Point, Rectangle, Renderer, Size, Theme};

pub struct QLogoMark {
    pub accent: AccentColor,
}

impl<Message> canvas::Program<Message> for QLogoMark {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let s = bounds.width.min(bounds.height);
        if s < 8.0 {
            return vec![frame.into_geometry()];
        }
        let cx = bounds.width * 0.5;
        let cy = bounds.height * 0.5;
        let pal = accent_palette(self.accent);

        // Obsidian rounded badge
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

        // Dynamic-accent Q ring + tail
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

        vec![frame.into_geometry()]
    }
}

pub struct ThroughputChart {
    pub accent: AccentColor,
    pub total_rx_history: Vec<f32>,
    pub adapter_histories: Vec<Vec<f32>>,
    pub display_peak_bps: f32,
}

fn push_catmull_rom(b: &mut Builder, pts: &[Point], y_min: f32, y_max: f32) {
    let n = pts.len();
    for i in 0..(n - 1) {
        let p0 = if i == 0 { pts[0] } else { pts[i - 1] };
        let p1 = pts[i];
        let p2 = pts[i + 1];
        let p3 = if i + 2 < n { pts[i + 2] } else { pts[n - 1] };
        let c1 = Point::new(
            p1.x + (p2.x - p0.x) / 6.0,
            (p1.y + (p2.y - p0.y) / 6.0).clamp(y_min, y_max),
        );
        let c2 = Point::new(
            p2.x - (p3.x - p1.x) / 6.0,
            (p2.y - (p3.y - p1.y) / 6.0).clamp(y_min, y_max),
        );
        b.bezier_curve_to(c1, c2, p2);
    }
}

fn format_axis_mbs(bps: f32) -> String {
    let mbs = bps / (1024.0 * 1024.0);
    if mbs >= 10.0 {
        format!("{mbs:.0} MB/s")
    } else if mbs >= 1.0 {
        format!("{mbs:.1} MB/s")
    } else {
        let kbs = bps / 1024.0;
        format!("{kbs:.0} KB/s")
    }
}

impl<Message> canvas::Program<Message> for ThroughputChart {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let w = bounds.width;
        let h = bounds.height;
        if w < 40.0 || h < 40.0 {
            return vec![frame.into_geometry()];
        }

        let pal = accent_palette(self.accent);
        let pad_left = 64.0;
        let pad_right = 10.0;
        let pad_top = 12.0;
        let pad_bottom = 14.0;
        let plot_w = (w - pad_left - pad_right).max(10.0);
        let plot_h = (h - pad_top - pad_bottom).max(10.0);
        let base_y = pad_top + plot_h;

        // Matte obsidian plot backdrop
        frame.fill_rectangle(
            Point::new(pad_left, pad_top),
            Size::new(plot_w, plot_h),
            color!(0x09090C),
        );

        let raw_max = self
            .total_rx_history
            .iter()
            .copied()
            .chain(self.adapter_histories.iter().flat_map(|h| h.iter().copied()))
            .fold(0.0f32, f32::max);

        // 1.0 MB/s minimum floor so idle charts stay calm and locked to MB/s.
        let min_scale_bps: f32 = 1024.0 * 1024.0;
        let peak_bps = self.display_peak_bps.max(raw_max * 1.15).max(min_scale_bps);

        let grid_steps = 4usize;
        for i in 0..=grid_steps {
            let frac = i as f32 / grid_steps as f32;
            let y = pad_top + plot_h * (1.0 - frac);
            let grid_line = Path::line(Point::new(pad_left, y), Point::new(pad_left + plot_w, y));
            frame.stroke(
                &grid_line,
                Stroke::default().with_color(BORDER_GRID).with_width(1.0),
            );

            let label = format_axis_mbs(peak_bps * frac);
            frame.fill_text(Text {
                content: label,
                position: Point::new(2.0, y - 6.0),
                color: TEXT_MUTED,
                size: 10.0.into(),
                font: MONO,
                ..Default::default()
            });
        }

        let map_points = |vals: &[f32]| -> Vec<Point> {
            let step_x = plot_w / (vals.len() - 1) as f32;
            vals.iter()
                .enumerate()
                .map(|(i, &val)| {
                    let x = pad_left + i as f32 * step_x;
                    let y = pad_top + plot_h * (1.0 - (val / peak_bps).clamp(0.0, 1.0));
                    Point::new(x, y)
                })
                .collect()
        };

        // Combined RX filled area + smooth Bezier curve
        if self.total_rx_history.len() >= 2 {
            let pts = map_points(&self.total_rx_history);
            let area = Path::new(|b| {
                b.move_to(Point::new(pts[0].x, base_y));
                b.line_to(pts[0]);
                push_catmull_rom(b, &pts, pad_top, base_y);
                b.line_to(Point::new(pts[pts.len() - 1].x, base_y));
                b.close();
            });
            frame.fill(&area, Color { a: 0.15, ..pal.main });

            let line = Path::new(|b| {
                b.move_to(pts[0]);
                push_catmull_rom(b, &pts, pad_top, base_y);
            });
            frame.stroke(
                &line,
                Stroke::default().with_color(pal.main).with_width(2.0),
            );
        }

        // Per-adapter smooth Bezier curves
        for (idx, hist) in self.adapter_histories.iter().enumerate() {
            if hist.len() < 2 {
                continue;
            }
            let c = series_color(self.accent, idx);
            let pts = map_points(hist);
            let line = Path::new(|b| {
                b.move_to(pts[0]);
                push_catmull_rom(b, &pts, pad_top, base_y);
            });
            frame.stroke(&line, Stroke::default().with_color(c).with_width(1.4));
        }

        frame.fill_rectangle(
            Point::new(pad_left, base_y),
            Size::new(plot_w, 1.0),
            BORDER_SUBTLE,
        );

        vec![frame.into_geometry()]
    }
}
