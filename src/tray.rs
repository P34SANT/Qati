use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ToggleWindow,
    ToggleEngine,
    Quit,
}

pub struct TrayController {
    _tray: TrayIcon,
    show_id: MenuId,
    toggle_id: MenuId,
    quit_id: MenuId,
}

impl TrayController {
    pub fn init() -> Option<Self> {
        let menu = Menu::new();
        let show_item = MenuItem::new("Show / Hide Qati", true, None);
        let toggle_item = MenuItem::new("Start / Stop Combiner", true, None);
        let quit_item = MenuItem::new("Quit Qati", true, None);

        let show_id = show_item.id().clone();
        let toggle_id = toggle_item.id().clone();
        let quit_id = quit_item.id().clone();

        let _ = menu.append(&show_item);
        let _ = menu.append(&toggle_item);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&quit_item);

        let icon = build_tray_icon().ok()?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("Qati — Multi-WAN Combiner")
            .with_icon(icon)
            .build()
            .ok()?;

        Some(Self {
            _tray: tray,
            show_id,
            toggle_id,
            quit_id,
        })
    }

    pub fn poll_actions(&self) -> Vec<TrayAction> {
        let mut actions = Vec::new();

        while let Ok(ev) = TrayIconEvent::receiver().try_recv() {
            match ev {
                TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => actions.push(TrayAction::ToggleWindow),
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } => actions.push(TrayAction::ToggleWindow),
                _ => {}
            }
        }

        while let Ok(ev) = MenuEvent::receiver().try_recv() {
            if ev.id == self.show_id {
                actions.push(TrayAction::ToggleWindow);
            } else if ev.id == self.toggle_id {
                actions.push(TrayAction::ToggleEngine);
            } else if ev.id == self.quit_id {
                actions.push(TrayAction::Quit);
            }
        }

        actions
    }
}

fn build_tray_icon() -> Result<Icon, tray_icon::BadIcon> {
    let rgba = crate::brand::render_q_logo_rgba(32, false);
    Icon::from_rgba(rgba, 32, 32)
}
