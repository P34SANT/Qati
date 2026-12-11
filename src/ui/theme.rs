use crate::config::AccentColor;
use crate::telemetry::LinkHealth;
use iced::border;
use iced::theme::Palette;
use iced::widget::{button, container, overlay::menu, pick_list, progress_bar, scrollable, text_input, toggler};
use iced::{color, Background, Color, Font, Shadow, Theme, Vector};

pub const MONO: Font = Font::MONOSPACE;

pub const BG_BASE: Color = color!(0x070708);
pub const BG_SURFACE: Color = color!(0x0E0E11);
pub const BG_CARD: Color = color!(0x131317);
pub const BG_ELEVATED: Color = color!(0x1C1C22);
pub const BORDER_SUBTLE: Color = color!(0x25252D);
pub const BORDER_GRID: Color = color!(0x1E1E26);

pub const TEXT_PRIMARY: Color = color!(0xF4F4F5);
pub const TEXT_SECONDARY: Color = color!(0xA1A1AA);
pub const TEXT_MUTED: Color = color!(0x71717A);

pub const ACCENT_GREEN: Color = color!(0x22C55E);
pub const ACCENT_AMBER: Color = color!(0xF59E0B);
pub const ACCENT_RED: Color = color!(0xEF4444);

#[derive(Debug, Clone, Copy)]
pub struct AccentPalette {
    pub main: Color,
    pub soft: Color,
    pub light: Color,
    pub border_dim: Color,
    pub on_main: Color,
}

pub const fn accent_palette(accent: AccentColor) -> AccentPalette {
    match accent {
        AccentColor::Purple => AccentPalette {
            main: color!(0xA855F7),
            soft: Color::from_rgba8(168, 85, 247, 0.16),
            light: color!(0xC084FC),
            border_dim: color!(0x4C1D95),
            on_main: color!(0x09050E),
        },
        AccentColor::Orange => AccentPalette {
            main: color!(0xFB923C),
            soft: Color::from_rgba8(251, 146, 60, 0.16),
            light: color!(0xFDBA74),
            border_dim: color!(0x9A3412),
            on_main: color!(0x0B0704),
        },
        AccentColor::Emerald => AccentPalette {
            main: color!(0x34D399),
            soft: Color::from_rgba8(52, 211, 153, 0.16),
            light: color!(0x6EE7B7),
            border_dim: color!(0x065F46),
            on_main: color!(0x040B08),
        },
        AccentColor::Crimson => AccentPalette {
            main: color!(0xF43F5E),
            soft: Color::from_rgba8(244, 63, 94, 0.16),
            light: color!(0xFDA4AF),
            border_dim: color!(0x881337),
            on_main: color!(0x0B0406),
        },
        AccentColor::White => AccentPalette {
            main: color!(0xF4F4F5),
            soft: Color::from_rgba8(244, 244, 245, 0.16),
            light: color!(0xFFFFFF),
            border_dim: color!(0x52525B),
            on_main: color!(0x070708),
        },
    }
}

/// Deterministic series color keyed by adapter name so toggling one adapter
/// never shifts colors of other adapters on the chart or activity table.
pub fn series_color_for_name(accent: AccentColor, name: &str) -> Color {
    let mut hash: usize = 5381;
    for b in name.as_bytes() {
        hash = hash.wrapping_mul(33).wrapping_add(*b as usize);
    }
    series_color(accent, hash)
}

pub fn series_color(accent: AccentColor, adapter_idx: usize) -> Color {
    const POOL: [Color; 6] = [
        color!(0x38BDF8), // Ice Sky
        color!(0xFB923C), // Warm Orange
        color!(0x34D399), // Mint Emerald
        color!(0xE879F9), // Magenta
        color!(0xFBBF24), // Gold
        color!(0xF4F4F5), // Crisp White
    ];
    let p_main = accent_palette(accent).main;
    let mut filtered = [Color::WHITE; 6];
    let mut len = 0usize;
    for c in POOL {
        let same = (c.r - p_main.r).abs() < 0.05
            && (c.g - p_main.g).abs() < 0.05
            && (c.b - p_main.b).abs() < 0.05;
        if !same && len < filtered.len() {
            filtered[len] = c;
            len += 1;
        }
    }
    filtered[adapter_idx % len.max(1)]
}

pub fn qati_theme(accent: AccentColor) -> Theme {
    let pal = accent_palette(accent);
    Theme::custom(
        "Qati Obsidian",
        Palette {
            background: BG_BASE,
            text: TEXT_PRIMARY,
            primary: pal.main,
            success: ACCENT_GREEN,
            warning: ACCENT_AMBER,
            danger: ACCENT_RED,
        },
    )
}

pub fn surface_box(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_SURFACE)),
        border: border::rounded(8).width(1).color(BORDER_SUBTLE),
        ..Default::default()
    }
}

pub fn modal_backdrop_box(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgba8(0, 0, 0, 0.64))),
        ..Default::default()
    }
}

pub fn modal_card_box(accent: AccentColor) -> impl Fn(&Theme) -> container::Style {
    let border_col = accent_palette(accent).border_dim;
    move |_theme: &Theme| container::Style {
        background: Some(Background::Color(BG_SURFACE)),
        border: border::rounded(12).width(1).color(border_col),
        shadow: Shadow {
            color: Color::from_rgba8(0, 0, 0, 0.75),
            offset: Vector::new(0.0, 12.0),
            blur_radius: 28.0,
        },
        ..Default::default()
    }
}

pub fn card_box(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_CARD)),
        border: border::rounded(6).width(1).color(BORDER_SUBTLE),
        ..Default::default()
    }
}

pub fn adapter_card_box(
    health: LinkHealth,
    accent: AccentColor,
) -> impl Fn(&Theme) -> container::Style {
    let border_col = match health {
        LinkHealth::Healthy => accent_palette(accent).border_dim,
        LinkHealth::Cooldown => ACCENT_AMBER,
        LinkHealth::CapReached => ACCENT_RED,
        LinkHealth::Disabled => BORDER_SUBTLE,
    };
    move |_theme: &Theme| container::Style {
        background: Some(Background::Color(BG_CARD)),
        border: border::rounded(6).width(1).color(border_col),
        ..Default::default()
    }
}

pub fn badge_box(bg: Color, fg: Color) -> impl Fn(&Theme) -> container::Style {
    move |_theme: &Theme| container::Style {
        background: Some(Background::Color(bg)),
        text_color: Some(fg),
        border: border::rounded(4).width(1).color(Color { a: 0.28, ..fg }),
        ..Default::default()
    }
}

pub fn nav_button_style(
    active: bool,
    accent: AccentColor,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    let col = accent_palette(accent).main;
    move |_theme: &Theme, status: button::Status| {
        let bg = if active {
            BG_ELEVATED
        } else {
            match status {
                button::Status::Hovered => BG_CARD,
                button::Status::Pressed => BG_ELEVATED,
                _ => Color::TRANSPARENT,
            }
        };
        let border_col = if active {
            col
        } else if matches!(status, button::Status::Pressed) {
            BORDER_SUBTLE
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active { TEXT_PRIMARY } else { TEXT_MUTED },
            border: border::rounded(6).width(1).color(border_col),
            ..Default::default()
        }
    }
}

pub fn pill_button_style(
    bg: Color,
    fg: Color,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        // Soft translucent buttons (bg.a < 0.5) gently lift alpha on hover/press instead of
        // jumping to 0.86 opacity (which previously made fg == bg text invisible).
        let (eff_bg, border_col) = if bg.a < 0.5 {
            let a = match status {
                button::Status::Hovered => (bg.a * 1.75).min(0.32),
                button::Status::Pressed => (bg.a * 2.25).min(0.42),
                _ => bg.a,
            };
            (Color { a, ..bg }, Color { a: 0.35, ..fg })
        } else {
            let a = match status {
                button::Status::Hovered => (bg.a * 0.88).max(0.70),
                button::Status::Pressed => (bg.a * 0.74).max(0.58),
                _ => bg.a,
            };
            (Color { a, ..bg }, Color::TRANSPARENT)
        };
        button::Style {
            background: Some(Background::Color(eff_bg)),
            text_color: fg,
            border: border::rounded(5)
                .width(if bg.a < 0.5 { 1.0 } else { 0.0 })
                .color(border_col),
            ..Default::default()
        }
    }
}

pub fn chip_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => Color::from_rgba8(239, 68, 68, 0.20),
        button::Status::Pressed => Color::from_rgba8(239, 68, 68, 0.32),
        _ => BG_ELEVATED,
    };
    let bcol = match status {
        button::Status::Hovered | button::Status::Pressed => Color { a: 0.45, ..ACCENT_RED },
        _ => BORDER_SUBTLE,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: TEXT_PRIMARY,
        border: border::rounded(4).width(1).color(bcol),
        ..Default::default()
    }
}

pub fn share_bar_style(accent: AccentColor) -> impl Fn(&Theme) -> progress_bar::Style {
    let col = accent_palette(accent).main;
    move |_theme: &Theme| progress_bar::Style {
        background: Background::Color(BG_ELEVATED),
        bar: Background::Color(col),
        border: border::rounded(2),
    }
}

pub fn accent_swatch_style(
    dot_color: Color,
    selected: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme: &Theme, status: button::Status| {
        let border_col = if selected {
            TEXT_PRIMARY
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            TEXT_SECONDARY
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(Background::Color(dot_color)),
            text_color: Color::TRANSPARENT,
            border: border::rounded(99)
                .width(if selected { 2.0 } else { 1.0 })
                .color(border_col),
            ..Default::default()
        }
    }
}

pub fn obsidian_input_style(
    accent: AccentColor,
) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    let pal = accent_palette(accent);
    move |_theme: &Theme, status: text_input::Status| {
        let border_col = match status {
            text_input::Status::Focused { .. } => pal.main,
            text_input::Status::Hovered => TEXT_MUTED,
            _ => BORDER_SUBTLE,
        };
        text_input::Style {
            background: Background::Color(BG_SURFACE),
            border: border::rounded(5).width(1).color(border_col),
            icon: TEXT_MUTED,
            placeholder: TEXT_MUTED,
            value: TEXT_PRIMARY,
            selection: pal.soft,
        }
    }
}

pub fn obsidian_toggler_style(
    accent: AccentColor,
    muted: bool,
) -> impl Fn(&Theme, toggler::Status) -> toggler::Style {
    let pal = accent_palette(accent);
    move |_theme: &Theme, status: toggler::Status| {
        let is_toggled = match status {
            toggler::Status::Active { is_toggled }
            | toggler::Status::Hovered { is_toggled }
            | toggler::Status::Disabled { is_toggled } => is_toggled,
        };
        if muted {
            return toggler::Style {
                background: Background::Color(BG_ELEVATED),
                background_border_width: 1.0,
                background_border_color: BORDER_SUBTLE,
                foreground: Background::Color(TEXT_MUTED),
                foreground_border_width: 0.0,
                foreground_border_color: Color::TRANSPARENT,
                text_color: Some(TEXT_MUTED),
                border_radius: None,
                padding_ratio: 0.14,
            };
        }
        let (bg, fg) = if is_toggled {
            (pal.main, pal.on_main)
        } else {
            (BG_ELEVATED, TEXT_SECONDARY)
        };
        toggler::Style {
            background: Background::Color(bg),
            background_border_width: if is_toggled { 0.0 } else { 1.0 },
            background_border_color: BORDER_SUBTLE,
            foreground: Background::Color(fg),
            foreground_border_width: 0.0,
            foreground_border_color: Color::TRANSPARENT,
            text_color: Some(TEXT_PRIMARY),
            border_radius: None,
            padding_ratio: 0.14,
        }
    }
}

pub fn obsidian_pick_list_style(
    accent: AccentColor,
) -> impl Fn(&Theme, pick_list::Status) -> pick_list::Style {
    let pal = accent_palette(accent);
    move |_theme: &Theme, status: pick_list::Status| {
        let border_col = match status {
            pick_list::Status::Opened { .. } => pal.main,
            pick_list::Status::Hovered => TEXT_MUTED,
            pick_list::Status::Active => BORDER_SUBTLE,
        };
        pick_list::Style {
            text_color: TEXT_PRIMARY,
            placeholder_color: TEXT_MUTED,
            handle_color: TEXT_SECONDARY,
            background: Background::Color(BG_SURFACE),
            border: border::rounded(5).width(1).color(border_col),
        }
    }
}

pub fn obsidian_menu_style(
    accent: AccentColor,
) -> impl Fn(&Theme) -> menu::Style {
    let pal = accent_palette(accent);
    move |_theme: &Theme| menu::Style {
        background: Background::Color(BG_CARD),
        border: border::rounded(5).width(1).color(BORDER_SUBTLE),
        text_color: TEXT_PRIMARY,
        selected_text_color: pal.on_main,
        selected_background: Background::Color(pal.main),
        shadow: Shadow {
            color: Color::from_rgba8(0, 0, 0, 0.55),
            offset: Vector::new(0.0, 4.0),
            blur_radius: 12.0,
        },
    }
}

pub fn obsidian_scrollable_style(_theme: &Theme, status: scrollable::Status) -> scrollable::Style {
    let scroller_color = match status {
        scrollable::Status::Hovered { .. } | scrollable::Status::Dragged { .. } => TEXT_MUTED,
        _ => BORDER_SUBTLE,
    };
    let rail = scrollable::Rail {
        background: Some(Background::Color(Color::TRANSPARENT)),
        border: border::rounded(4),
        scroller: scrollable::Scroller {
            background: Background::Color(scroller_color),
            border: border::rounded(4),
        },
    };
    scrollable::Style {
        container: container::Style::default(),
        vertical_rail: rail,
        horizontal_rail: rail,
        gap: None,
        auto_scroll: scrollable::AutoScroll {
            background: Background::Color(BG_ELEVATED),
            border: border::rounded(6).width(1).color(BORDER_SUBTLE),
            shadow: iced::Shadow::default(),
            icon: TEXT_PRIMARY,
        },
    }
}
