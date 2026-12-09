use crate::config::AccentColor;
use iced::border;
use iced::theme::Palette;
use iced::widget::{button, container, progress_bar};
use iced::{color, Background, Color, Font, Theme};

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

pub fn series_color(accent: AccentColor, adapter_idx: usize) -> Color {
    const POOL: [Color; 6] = [
        color!(0xF4F4F5), // Crisp White
        color!(0x38BDF8), // Ice Sky
        color!(0xFB923C), // Warm Orange
        color!(0x34D399), // Mint Emerald
        color!(0xE879F9), // Magenta
        color!(0xFBBF24), // Gold
    ];
    let p_main = accent_palette(accent).main;
    let mut filtered = [Color::WHITE; 5];
    let mut len = 0usize;
    for c in POOL {
        let same = (c.r - p_main.r).abs() < 0.05
            && (c.g - p_main.g).abs() < 0.05
            && (c.b - p_main.b).abs() < 0.05;
        if !same && len < 5 {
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

pub fn card_box(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG_CARD)),
        border: border::rounded(6).width(1).color(BORDER_SUBTLE),
        ..Default::default()
    }
}

pub fn active_card_box(accent: AccentColor) -> impl Fn(&Theme) -> container::Style {
    let col = accent_palette(accent).main;
    move |_theme: &Theme| container::Style {
        background: Some(Background::Color(BG_CARD)),
        border: border::rounded(6).width(1).color(col),
        ..Default::default()
    }
}

pub fn adapter_card_box(
    enabled: bool,
    accent: AccentColor,
) -> impl Fn(&Theme) -> container::Style {
    let border_col = if enabled {
        accent_palette(accent).main
    } else {
        BORDER_SUBTLE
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
        border: border::rounded(4).width(1).color(Color { a: 0.25, ..fg }),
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
        } else if matches!(status, button::Status::Hovered) {
            BG_CARD
        } else {
            Color::TRANSPARENT
        };
        let border_col = if active { col } else { Color::TRANSPARENT };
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
        let hover_bg = match status {
            button::Status::Hovered => Color { a: 0.86, ..bg },
            button::Status::Pressed => Color { a: 0.72, ..bg },
            _ => bg,
        };
        button::Style {
            background: Some(Background::Color(hover_bg)),
            text_color: fg,
            border: border::rounded(5),
            ..Default::default()
        }
    }
}

pub fn chip_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = if matches!(status, button::Status::Hovered) {
        Color::from_rgba8(239, 68, 68, 0.20)
    } else {
        BG_ELEVATED
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: TEXT_PRIMARY,
        border: border::rounded(4).width(1).color(BORDER_SUBTLE),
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
        } else if matches!(status, button::Status::Hovered) {
            TEXT_MUTED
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
