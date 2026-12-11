use crate::config::AccentColor;
use crate::telemetry::format_mbs;
use std::time::{Duration, Instant};
use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ToggleWindow,
    ToggleEngine,
    Quit,
}

pub struct TrayController {
    tray: TrayIcon,
    show_id: MenuId,
    toggle_id: MenuId,
    quit_id: MenuId,
    last_click: Option<Instant>,
    last_accent: AccentColor,
    last_running: bool,
    last_tooltip_bucket: u64,
}

impl TrayController {
    pub fn init(accent: AccentColor) -> Option<Self> {
        let menu = Menu::new();
        let show_item = MenuItem::new("Show / Hide Qati", true, None);
        let toggle_item = MenuItem::new("Start / Stop Combiner", true, None);
        let quit_item = MenuItem::new("Quit Qati", true, None);

        let show_id = show_item.id().clone();
        let toggle_id = toggle_item.id().clone();
        let quit_id = quit_item.id().clone();

        for (label, res) in [
            ("Show / Hide", menu.append(&show_item)),
            ("Toggle", menu.append(&toggle_item)),
            ("Separator", menu.append(&PredefinedMenuItem::separator())),
            ("Quit", menu.append(&quit_item)),
        ] {
            if let Err(e) = res {
                tracing::warn!("Failed to append tray menu item ({label}): {e}");
            }
        }

        let icon = build_tray_icon(accent, false)
            .map_err(|e| tracing::warn!("Failed to build tray icon: {e}"))
            .ok()?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip("Qati — Standby")
            .with_icon(icon)
            .build()
            .map_err(|e| tracing::warn!("Failed to initialize system tray icon: {e}"))
            .ok()?;

        Some(Self {
            tray,
            show_id,
            toggle_id,
            quit_id,
            last_click: None,
            last_accent: accent,
            last_running: false,
            last_tooltip_bucket: 0,
        })
    }

    /// Updates the tray icon (accent + active green indicator) and tooltip when state changes.
    pub fn sync_visuals(&mut self, accent: AccentColor, running: bool, rx_bps: u64) {
        if accent != self.last_accent || running != self.last_running {
            match build_tray_icon(accent, running) {
                Ok(icon) => match self.tray.set_icon(Some(icon)) {
                    Ok(()) => {
                        self.last_accent = accent;
                        self.last_running = running;
                        self.last_tooltip_bucket = u64::MAX; // force tooltip refresh
                    }
                    Err(e) => tracing::warn!("Failed to update tray icon: {e}"),
                },
                Err(e) => tracing::warn!("Failed to render tray icon: {e}"),
            }
        }

        let bucket = if !running {
            u64::MAX - 1
        } else if rx_bps == 0 {
            0
        } else {
            1 + rx_bps / (128 * 1024)
        };
        if bucket != self.last_tooltip_bucket {
            let tip = if running {
                format!("Qati — Active ({} ↓)", format_mbs(rx_bps))
            } else {
                "Qati — Standby".to_string()
            };
            match self.tray.set_tooltip(Some(tip)) {
                Ok(()) => self.last_tooltip_bucket = bucket,
                Err(e) => tracing::warn!("Failed to update tray tooltip: {e}"),
            }
        }
    }

    pub fn poll_actions(&mut self) -> Vec<TrayAction> {
        let mut actions = Vec::new();
        let mut push_toggle_window = false;

        // Only handle left-button release with 260ms debounce so Windows' double-click
        // event sequence never opens and immediately re-hides the window.
        while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = ev
            {
                let now = Instant::now();
                let debounced = self
                    .last_click
                    .is_some_and(|prev| now.duration_since(prev) < Duration::from_millis(260));
                if !debounced {
                    self.last_click = Some(now);
                    push_toggle_window = true;
                }
            }
        }

        while let Ok(ev) = MenuEvent::receiver().try_recv() {
            if ev.id == self.show_id {
                push_toggle_window = true;
            } else if ev.id == self.toggle_id {
                actions.push(TrayAction::ToggleEngine);
            } else if ev.id == self.quit_id {
                actions.push(TrayAction::Quit);
            }
        }

        if push_toggle_window {
            actions.push(TrayAction::ToggleWindow);
        }

        actions
    }
}

fn build_tray_icon(accent: AccentColor, active_dot: bool) -> Result<Icon, tray_icon::BadIcon> {
    let rgba = crate::brand::render_q_logo_rgba_accent(32, accent, active_dot);
    Icon::from_rgba(rgba, 32, 32)
}
