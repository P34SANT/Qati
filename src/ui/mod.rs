pub mod chart;
pub mod theme;

use crate::brand::render_q_logo_rgba;
use crate::config::{AccentColor, OutputMode, QatiConfig};
use crate::engine::{EngineCommand, EngineHandle};
use crate::process::RunningProcess;
use crate::telemetry::{
    format_bytes, format_mbs, AdapterTelemetry, LinkHealth, LogLevel, TelemetrySnapshot,
};
use crate::tray::{TrayAction, TrayController};
use chart::{QLogoMark, ThroughputChart};
use iced::widget::{
    button, canvas, column, container, pick_list, progress_bar, row, scrollable, space, text,
    text_input, toggler,
};
use iced::{window, Alignment, Element, Length, Size, Subscription, Task, Theme};
use std::collections::HashMap;
use std::time::Duration;
use theme::{
    accent_palette, accent_swatch_style, adapter_card_box, badge_box, card_box, chip_button_style,
    nav_button_style, pill_button_style, qati_theme, series_color, share_bar_style, surface_box,
    ACCENT_AMBER, ACCENT_GREEN, ACCENT_RED, BG_ELEVATED, MONO, TEXT_MUTED, TEXT_PRIMARY,
    TEXT_SECONDARY,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Adapters,
    AppsAndOutput,
    Activity,
}

#[derive(Debug, Clone)]
pub enum Message {
    Tick,
    AnimFrame,
    SelectTab(Tab),
    ToggleEngine,
    RefreshAdapters,
    TestAdapters,
    SetOutputMode(OutputMode),
    SetAccent(AccentColor),
    ToggleExperimentalMaster(bool),
    ToggleTurboChunking(bool),
    ToggleCdnEdgeScoring(bool),
    ToggleTlsHelloSplit(bool),
    ToggleParallelDnsRace(bool),
    ToggleAdapter(String, bool),
    CapInputChanged(String, String),
    ApplyAdapterCap(String),
    ProxyPortChanged(String),
    ApplyProxyPort,
    ToggleProxyLan(bool),
    ToggleSystemProxy(bool),
    ToggleMinimizeToTray(bool),
    WhitelistInputChanged(String),
    AddWhitelistSubmit,
    AddWhitelistNamed(String),
    RemoveWhitelist(String),
    ApplySteamPreset,
    ApplyDownloadManagersPreset,
    ProcessFilterChanged(String),
    RefreshProcesses,
    ResetStats,
    WindowCloseRequested(window::Id),
    RestoreOrToggleWindow(Option<window::Id>),
}

pub struct QatiApp {
    engine: EngineHandle,
    tray: Option<TrayController>,
    tab: Tab,
    snapshot: TelemetrySnapshot,
    config: QatiConfig,
    cap_inputs: HashMap<String, String>,
    proxy_port_input: String,
    whitelist_input: String,
    process_filter: String,
    running_procs: Vec<RunningProcess>,
    window_hidden: bool,
    anim_sat: HashMap<String, f32>,
    anim_share: HashMap<String, f32>,
    anim_chart_peak: f32,
    anim_total_history: Vec<f32>,
    anim_adapter_histories: HashMap<String, Vec<f32>>,
}

impl QatiApp {
    pub fn run(engine: EngineHandle) -> iced::Result {
        let icon = window::icon::from_rgba(render_q_logo_rgba(64, false), 64, 64).ok();
        iced::application(
            move || Self::boot(engine.clone()),
            Self::update,
            Self::view,
        )
        .title(Self::title)
        .subscription(Self::subscription)
        .theme(Self::theme)
        .window(window::Settings {
            size: Size::new(1120.0, 760.0),
            position: window::Position::Centered,
            exit_on_close_request: false,
            icon,
            ..Default::default()
        })
        .run()
    }

    fn boot(engine: EngineHandle) -> (Self, Task<Message>) {
        let tray = TrayController::init();
        let snapshot = engine.snapshot();
        let config = engine.config();
        let mut cap_inputs = HashMap::new();
        let mut anim_sat = HashMap::new();
        let mut anim_share = HashMap::new();
        let mut anim_adapter_histories = HashMap::new();
        for a in &snapshot.adapters {
            if let Some(c) = a.data_cap_mb {
                cap_inputs.insert(a.info.friendly_name.clone(), c.to_string());
            }
            anim_sat.insert(a.info.friendly_name.clone(), a.saturation_pct);
            anim_share.insert(a.info.friendly_name.clone(), a.share_pct);
            anim_adapter_histories.insert(
                a.info.friendly_name.clone(),
                a.rx_history.iter().map(|&v| v as f32).collect(),
            );
        }
        let anim_total_history = snapshot.total_rx_history.iter().map(|&v| v as f32).collect();
        let proxy_port_input = config.proxy_port.to_string();
        let running_procs = engine.running_processes();

        let app = Self {
            engine,
            tray,
            tab: Tab::Adapters,
            snapshot,
            config,
            cap_inputs,
            proxy_port_input,
            whitelist_input: String::new(),
            process_filter: String::new(),
            running_procs,
            window_hidden: false,
            anim_sat,
            anim_share,
            anim_chart_peak: 1024.0 * 1024.0,
            anim_total_history,
            anim_adapter_histories,
        };
        (app, Task::none())
    }

    fn title(&self) -> String {
        if self.snapshot.running {
            format!(
                "QATI // {} ↓  {} ↑",
                format_mbs(self.snapshot.total_rx_bps),
                format_mbs(self.snapshot.total_tx_bps)
            )
        } else {
            "QATI — Multi-WAN Combiner".to_string()
        }
    }

    fn theme(&self) -> Theme {
        qati_theme(self.config.accent)
    }

    fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            iced::time::every(Duration::from_millis(250)).map(|_| Message::Tick),
            window::close_requests().map(Message::WindowCloseRequested),
        ];
        if !self.window_hidden {
            subs.push(iced::time::every(Duration::from_millis(33)).map(|_| Message::AnimFrame));
        }
        Subscription::batch(subs)
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        match msg {
            Message::AnimFrame => {
                let alpha = 0.24f32;
                for a in &self.snapshot.adapters {
                    let name = &a.info.friendly_name;
                    let s = self.anim_sat.entry(name.clone()).or_insert(a.saturation_pct);
                    *s += (a.saturation_pct - *s) * alpha;

                    let sh = self.anim_share.entry(name.clone()).or_insert(a.share_pct);
                    *sh += (a.share_pct - *sh) * alpha;

                    let target = &a.rx_history;
                    let anim = self
                        .anim_adapter_histories
                        .entry(name.clone())
                        .or_insert_with(|| target.iter().map(|&v| v as f32).collect());
                    if anim.len() != target.len() {
                        *anim = target.iter().map(|&v| v as f32).collect();
                    } else {
                        for (cur, &tgt) in anim.iter_mut().zip(target.iter()) {
                            *cur += (tgt as f32 - *cur) * alpha;
                        }
                    }
                }

                let target_tot = &self.snapshot.total_rx_history;
                if self.anim_total_history.len() != target_tot.len() {
                    self.anim_total_history = target_tot.iter().map(|&v| v as f32).collect();
                } else {
                    for (cur, &tgt) in self.anim_total_history.iter_mut().zip(target_tot.iter()) {
                        *cur += (tgt as f32 - *cur) * alpha;
                    }
                }

                let raw_max = self
                    .snapshot
                    .total_rx_history
                    .iter()
                    .copied()
                    .chain(
                        self.snapshot
                            .adapters
                            .iter()
                            .filter(|a| a.enabled)
                            .flat_map(|a| a.rx_history.iter().copied()),
                    )
                    .max()
                    .unwrap_or(0) as f32;
                let target_peak = (raw_max * 1.15).max(1024.0 * 1024.0);
                self.anim_chart_peak += (target_peak - self.anim_chart_peak) * 0.14;

                Task::none()
            }
            Message::Tick => {
                self.snapshot = self.engine.snapshot();
                self.config = self.engine.config();
                if let Some(tray) = &self.tray {
                    for action in tray.poll_actions() {
                        match action {
                            TrayAction::ToggleWindow => {
                                return window::oldest().map(Message::RestoreOrToggleWindow);
                            }
                            TrayAction::ToggleEngine => {
                                if self.snapshot.running {
                                    self.engine.send(EngineCommand::Stop);
                                } else {
                                    self.engine.send(EngineCommand::Start);
                                }
                            }
                            TrayAction::Quit => {
                                self.engine.shutdown_blocking();
                                return iced::exit();
                            }
                        }
                    }
                }
                Task::none()
            }
            Message::SelectTab(tab) => {
                self.tab = tab;
                if tab == Tab::AppsAndOutput {
                    self.running_procs = self.engine.running_processes();
                }
                Task::none()
            }
            Message::ToggleEngine => {
                if self.snapshot.running {
                    self.engine.send(EngineCommand::Stop);
                } else {
                    self.engine.send(EngineCommand::Start);
                }
                Task::none()
            }
            Message::RefreshAdapters => {
                self.engine.send(EngineCommand::RefreshAdapters);
                Task::none()
            }
            Message::TestAdapters => {
                self.engine.send(EngineCommand::TestAdapters);
                Task::none()
            }
            Message::SetOutputMode(mode) => {
                self.config.output_mode = mode;
                self.engine.send(EngineCommand::SetOutputMode(mode));
                Task::none()
            }
            Message::SetAccent(accent) => {
                self.config.accent = accent;
                self.engine.send(EngineCommand::SetAccent(accent));
                Task::none()
            }
            Message::ToggleExperimentalMaster(v) => {
                self.config.experimental.enabled = v;
                self.engine
                    .send(EngineCommand::SetExperimental(self.config.experimental));
                Task::none()
            }
            Message::ToggleTurboChunking(v) => {
                self.config.experimental.turbo_chunking = v;
                self.engine
                    .send(EngineCommand::SetExperimental(self.config.experimental));
                Task::none()
            }
            Message::ToggleCdnEdgeScoring(v) => {
                self.config.experimental.cdn_edge_scoring = v;
                self.engine
                    .send(EngineCommand::SetExperimental(self.config.experimental));
                Task::none()
            }
            Message::ToggleTlsHelloSplit(v) => {
                self.config.experimental.tls_hello_split = v;
                self.engine
                    .send(EngineCommand::SetExperimental(self.config.experimental));
                Task::none()
            }
            Message::ToggleParallelDnsRace(v) => {
                self.config.experimental.parallel_dns_race = v;
                self.engine
                    .send(EngineCommand::SetExperimental(self.config.experimental));
                Task::none()
            }
            Message::ToggleAdapter(name, enabled) => {
                self.engine
                    .send(EngineCommand::SetAdapterEnabled { name, enabled });
                Task::none()
            }
            Message::CapInputChanged(name, val) => {
                self.cap_inputs.insert(name, val);
                Task::none()
            }
            Message::ApplyAdapterCap(name) => {
                let raw = self.cap_inputs.get(&name).map(|s| s.trim()).unwrap_or("");
                let cap_mb = raw.parse::<u64>().ok().filter(|&v| v > 0);
                self.engine
                    .send(EngineCommand::SetAdapterCap { name, cap_mb });
                Task::none()
            }
            Message::ProxyPortChanged(val) => {
                self.proxy_port_input = val;
                Task::none()
            }
            Message::ApplyProxyPort => {
                if let Ok(port) = self.proxy_port_input.trim().parse::<u16>() {
                    if port > 0 {
                        self.engine.send(EngineCommand::SetProxyPort(port));
                    }
                }
                Task::none()
            }
            Message::ToggleProxyLan(lan) => {
                self.engine.send(EngineCommand::SetProxyLanBind(lan));
                Task::none()
            }
            Message::ToggleSystemProxy(enable) => {
                self.engine.send(EngineCommand::SetSystemProxy(enable));
                Task::none()
            }
            Message::ToggleMinimizeToTray(v) => {
                self.engine.send(EngineCommand::SetMinimizeToTray(v));
                Task::none()
            }
            Message::WhitelistInputChanged(val) => {
                self.whitelist_input = val;
                Task::none()
            }
            Message::AddWhitelistSubmit => {
                let val = std::mem::take(&mut self.whitelist_input);
                if !val.trim().is_empty() {
                    self.engine.send(EngineCommand::AddWhitelist(val));
                }
                Task::none()
            }
            Message::AddWhitelistNamed(name) => {
                self.engine.send(EngineCommand::AddWhitelist(name));
                Task::none()
            }
            Message::RemoveWhitelist(name) => {
                self.engine.send(EngineCommand::RemoveWhitelist(name));
                Task::none()
            }
            Message::ApplySteamPreset => {
                for app in ["steam.exe", "steamwebhelper.exe", "steamservice.exe"] {
                    self.engine
                        .send(EngineCommand::AddWhitelist(app.to_string()));
                }
                Task::none()
            }
            Message::ApplyDownloadManagersPreset => {
                for app in [
                    "steam.exe",
                    "steamwebhelper.exe",
                    "steamservice.exe",
                    "idman.exe",
                    "aria2c.exe",
                    "qbittorrent.exe",
                    "epicgameslauncher.exe",
                ] {
                    self.engine
                        .send(EngineCommand::AddWhitelist(app.to_string()));
                }
                Task::none()
            }
            Message::ProcessFilterChanged(val) => {
                self.process_filter = val;
                Task::none()
            }
            Message::RefreshProcesses => {
                self.running_procs = self.engine.running_processes();
                Task::none()
            }
            Message::ResetStats => {
                self.engine.send(EngineCommand::ResetStats);
                Task::none()
            }
            Message::WindowCloseRequested(id) => {
                if self.config.minimize_to_tray && self.tray.is_some() {
                    self.window_hidden = true;
                    window::set_mode(id, window::Mode::Hidden)
                } else {
                    self.engine.shutdown_blocking();
                    iced::exit()
                }
            }
            Message::RestoreOrToggleWindow(maybe_id) => {
                if let Some(id) = maybe_id {
                    if self.window_hidden {
                        self.window_hidden = false;
                        Task::batch([
                            window::set_mode(id, window::Mode::Windowed),
                            window::gain_focus(id),
                        ])
                    } else {
                        self.window_hidden = true;
                        window::set_mode(id, window::Mode::Hidden)
                    }
                } else {
                    Task::none()
                }
            }
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let header = self.view_header();
        let sidebar = self.view_sidebar();

        let body_content: Element<'_, Message> = match self.tab {
            Tab::Adapters => self.view_adapters(),
            Tab::AppsAndOutput => self.view_apps_and_output(),
            Tab::Activity => self.view_activity(),
        };

        let main_area = row![
            sidebar,
            container(body_content)
                .width(Length::Fill)
                .height(Length::Fill)
                .padding([10, 12]),
        ]
        .spacing(10)
        .height(Length::Fill);

        column![header, main_area]
            .spacing(10)
            .padding(12)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn view_header(&self) -> Element<'_, Message> {
        let admin_badge = if self.snapshot.is_elevated {
            container(text("ADMIN").font(MONO).size(10))
                .padding([3, 7])
                .style(badge_box(
                    iced::Color::from_rgba8(34, 197, 94, 0.14),
                    ACCENT_GREEN,
                ))
        } else {
            container(text("USER").font(MONO).size(10))
                .padding([3, 7])
                .style(badge_box(
                    iced::Color::from_rgba8(245, 158, 11, 0.14),
                    ACCENT_AMBER,
                ))
        };

        let pal = accent_palette(self.config.accent);

        let state_badge = if self.snapshot.running {
            container(text("ACTIVE").font(MONO).size(10))
                .padding([3, 7])
                .style(badge_box(pal.soft, pal.main))
        } else {
            container(text("STANDBY").font(MONO).size(10))
                .padding([3, 7])
                .style(badge_box(BG_ELEVATED, TEXT_MUTED))
        };

        let rx_main = format_mbs(self.snapshot.total_rx_bps);
        let peak_str = format!("Peak {}", format_mbs(self.snapshot.total_peak_rx_bps));
        let tx_str = format_mbs(self.snapshot.total_tx_bps);

        let toggle_btn = if self.snapshot.running {
            button(text("STOP").font(MONO).size(13))
                .padding([9, 20])
                .style(pill_button_style(ACCENT_RED, TEXT_PRIMARY))
                .on_press(Message::ToggleEngine)
        } else {
            button(text("START").font(MONO).size(13))
                .padding([9, 20])
                .style(pill_button_style(pal.main, pal.on_main))
                .on_press(Message::ToggleEngine)
        };

        let logo = canvas(QLogoMark {
            accent: self.config.accent,
        })
        .width(28)
        .height(28);

        let left = column![
            row![logo, text("QATI").font(MONO).size(20), state_badge, admin_badge]
                .spacing(8)
                .align_y(Alignment::Center),
            text(&self.snapshot.status_message)
                .size(11)
                .color(TEXT_MUTED),
        ]
        .spacing(3);

        let stats = row![
            column![
                text("3S AVG DOWNLOAD").size(10).color(TEXT_MUTED),
                text(rx_main).font(MONO).size(16).color(pal.main),
                text(peak_str).font(MONO).size(10).color(TEXT_MUTED),
            ]
            .spacing(1),
            column![
                text("UPLOAD").size(10).color(TEXT_MUTED),
                text(tx_str).font(MONO).size(14).color(TEXT_SECONDARY),
            ]
            .spacing(2),
            column![
                text("FLOWS").size(10).color(TEXT_MUTED),
                text(self.snapshot.total_active_conns.to_string())
                    .font(MONO)
                    .size(14),
            ]
            .spacing(2),
            column![
                text("DATA").size(10).color(TEXT_MUTED),
                text(format_bytes(
                    self.snapshot.total_rx_bytes + self.snapshot.total_tx_bytes
                ))
                .font(MONO)
                .size(14),
            ]
            .spacing(2),
        ]
        .spacing(22)
        .align_y(Alignment::Center);

        container(
            row![left, space::horizontal(), stats, toggle_btn]
                .spacing(18)
                .align_y(Alignment::Center),
        )
        .padding([10, 16])
        .width(Length::Fill)
        .style(surface_box)
        .into()
    }

    fn view_sidebar(&self) -> Element<'_, Message> {
        let accent = self.config.accent;
        let nav_btn = |label: &'static str, tab: Tab| {
            button(text(label).size(13))
                .width(Length::Fill)
                .padding([10, 12])
                .style(nav_button_style(self.tab == tab, accent))
                .on_press(Message::SelectTab(tab))
        };

        let enabled_adapters = self.snapshot.adapters.iter().filter(|a| a.enabled).count();

        let summary = container(
            column![
                text("AUTO ENGINE").size(10).color(TEXT_MUTED),
                text(self.config.output_mode.title()).size(12),
                text(format!(
                    "{} / {} adapters active",
                    enabled_adapters,
                    self.snapshot.adapters.len()
                ))
                .font(MONO)
                .size(11)
                .color(TEXT_MUTED),
                text(format!("{} apps whitelisted", self.config.whitelist.len()))
                    .font(MONO)
                    .size(11)
                    .color(TEXT_MUTED),
            ]
            .spacing(4),
        )
        .padding(10)
        .width(Length::Fill)
        .style(card_box);

        let exp_toggle = toggler(self.config.experimental.enabled)
            .label("Experimental Boost")
            .on_toggle(Message::ToggleExperimentalMaster)
            .size(17);

        let mut swatch_row = row![text("Accent").size(11).color(TEXT_MUTED)].spacing(7);
        for ac in AccentColor::all() {
            let dot = accent_palette(ac).main;
            swatch_row = swatch_row.push(
                button(space::horizontal())
                    .width(16)
                    .height(16)
                    .padding(0)
                    .style(accent_swatch_style(dot, accent == ac))
                    .on_press(Message::SetAccent(ac)),
            );
        }

        let tray_toggle = toggler(self.config.minimize_to_tray)
            .label("Close to Tray")
            .on_toggle(Message::ToggleMinimizeToTray)
            .size(17);

        container(
            column![
                nav_btn("Adapters", Tab::Adapters),
                nav_btn("Apps & Routing", Tab::AppsAndOutput),
                nav_btn("Activity & Logs", Tab::Activity),
                space::vertical(),
                summary,
                container(exp_toggle).padding([2, 2]),
                container(swatch_row.align_y(Alignment::Center)).padding([2, 2]),
                container(tray_toggle).padding([2, 2]),
            ]
            .spacing(6)
            .height(Length::Fill),
        )
        .width(205)
        .height(Length::Fill)
        .padding(10)
        .style(surface_box)
        .into()
    }

    fn view_adapters(&self) -> Element<'_, Message> {
        let pal = accent_palette(self.config.accent);
        let adapter_histories: Vec<Vec<f32>> = self
            .snapshot
            .adapters
            .iter()
            .filter(|a| a.enabled)
            .map(|a| {
                self.anim_adapter_histories
                    .get(&a.info.friendly_name)
                    .cloned()
                    .unwrap_or_else(|| a.rx_history.iter().map(|&v| v as f32).collect())
            })
            .collect();

        let chart = canvas(ThroughputChart {
            accent: self.config.accent,
            total_rx_history: if self.anim_total_history.len() >= 2 {
                self.anim_total_history.clone()
            } else {
                self.snapshot
                    .total_rx_history
                    .iter()
                    .map(|&v| v as f32)
                    .collect()
            },
            adapter_histories,
            display_peak_bps: self.anim_chart_peak,
        })
        .width(Length::Fill)
        .height(155);

        let mut legend_items = row![
            container(text("Total").font(MONO).size(10))
                .padding([2, 7])
                .style(badge_box(pal.soft, pal.main)),
        ]
        .spacing(6);

        for (idx, adapter) in self
            .snapshot
            .adapters
            .iter()
            .filter(|a| a.enabled)
            .enumerate()
        {
            let c = series_color(self.config.accent, idx);
            legend_items = legend_items.push(
                container(text(&adapter.info.friendly_name).font(MONO).size(10))
                    .padding([2, 7])
                    .style(badge_box(iced::Color { a: 0.14, ..c }, c)),
            );
        }

        let chart_card = container(
            column![
                row![
                    text("THROUGHPUT (3S WINDOWED)").size(11).color(TEXT_MUTED),
                    space::horizontal(),
                    legend_items,
                ]
                .align_y(Alignment::Center),
                chart,
            ]
            .spacing(6),
        )
        .padding(12)
        .width(Length::Fill)
        .style(card_box);

        let mode_pill = |label: &'static str, mode: OutputMode| {
            let active = self.config.output_mode == mode;
            let (bg, fg) = if active {
                (pal.main, pal.on_main)
            } else {
                (BG_ELEVATED, TEXT_MUTED)
            };
            button(text(label).size(11))
                .padding([4, 10])
                .style(pill_button_style(bg, fg))
                .on_press(Message::SetOutputMode(mode))
        };

        let quick_bar = container(
            row![
                mode_pill("VPN Whitelist", OutputMode::VpnWhitelist),
                mode_pill("Global VPN", OutputMode::VpnGlobal),
                mode_pill("Proxy Only", OutputMode::ProxyOnly),
                space::horizontal(),
                text(format!(
                    "Combined: {}  |  Bypass: {}",
                    self.snapshot.combined_flows, self.snapshot.bypassed_flows
                ))
                .font(MONO)
                .size(11)
                .color(TEXT_SECONDARY),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .padding([7, 10])
        .width(Length::Fill)
        .style(surface_box);

        let toolbar = row![
            text("ALL ADAPTERS (EQUAL MAX-DRAIN)").size(12).color(TEXT_MUTED),
            space::horizontal(),
            button(text("Test Adapters").size(12))
                .padding([6, 12])
                .style(pill_button_style(pal.soft, pal.main))
                .on_press(Message::TestAdapters),
            button(text("Refresh").size(12))
                .padding([6, 12])
                .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
                .on_press(Message::RefreshAdapters),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut list = column![].spacing(8);
        if self.snapshot.adapters.is_empty() {
            list = list.push(
                container(
                    text("No internet-routable IPv4 adapters detected. Plug in a USB phone or connect Wi-Fi, then click Refresh.")
                        .size(12)
                        .color(TEXT_MUTED),
                )
                .padding(16)
                .width(Length::Fill)
                .style(card_box),
            );
        } else {
            for adapter in &self.snapshot.adapters {
                list = list.push(self.view_adapter_card(adapter));
            }
        }

        let mut root = column![
            chart_card,
            quick_bar,
            toolbar,
            scrollable(list).height(Length::Fill),
        ]
        .spacing(9)
        .height(Length::Fill);

        if !self.snapshot.app_speeds.is_empty() {
            let mut app_chips = row![].spacing(8);
            for app in &self.snapshot.app_speeds {
                app_chips = app_chips.push(
                    container(
                        row![
                            text(&app.exe_name).font(MONO).size(11),
                            text(format_mbs(app.rx_bps))
                                .font(MONO)
                                .size(11)
                                .color(pal.main),
                            text(format!("{} NIC", app.adapter_count))
                                .font(MONO)
                                .size(10)
                                .color(TEXT_MUTED),
                            text(format_bytes(app.total_bytes))
                                .font(MONO)
                                .size(10)
                                .color(TEXT_MUTED),
                        ]
                        .spacing(7)
                        .align_y(Alignment::Center),
                    )
                    .padding([5, 9])
                    .style(surface_box),
                );
            }
            root = root.push(
                container(
                    column![
                        text("ACTIVE APPS").size(10).color(TEXT_MUTED),
                        scrollable(app_chips).direction(scrollable::Direction::Horizontal(
                            scrollable::Scrollbar::default(),
                        )),
                    ]
                    .spacing(5),
                )
                .padding([8, 10])
                .width(Length::Fill)
                .style(card_box),
            );
        }

        root.into()
    }

    fn view_adapter_card<'a>(&self, adapter: &'a AdapterTelemetry) -> Element<'a, Message> {
        let name = adapter.info.friendly_name.clone();
        let health_color = match adapter.health {
            LinkHealth::Healthy => ACCENT_GREEN,
            LinkHealth::Cooldown => ACCENT_AMBER,
            LinkHealth::CapReached => ACCENT_RED,
            LinkHealth::Disabled => TEXT_MUTED,
        };

        let kind_badge = container(text(adapter.info.kind.label()).font(MONO).size(10))
            .padding([2, 7])
            .style(badge_box(BG_ELEVATED, TEXT_SECONDARY));

        let health_badge = container(text(adapter.health.label()).font(MONO).size(10))
            .padding([2, 7])
            .style(badge_box(
                iced::Color { a: 0.14, ..health_color },
                health_color,
            ));

        let toggle_name = name.clone();
        let enable_toggle = toggler(adapter.enabled)
            .on_toggle(move |v| Message::ToggleAdapter(toggle_name.clone(), v))
            .size(17);

        let mut title_badges = row![
            text(&adapter.info.friendly_name).size(14),
            kind_badge,
            health_badge,
        ]
        .spacing(7)
        .align_y(Alignment::Center);

        if let Some(probe) = &adapter.probe_status {
            let p_col = if probe.starts_with("OK") {
                ACCENT_GREEN
            } else if probe.starts_with("FAIL") {
                ACCENT_RED
            } else {
                ACCENT_AMBER
            };
            title_badges = title_badges.push(
                container(text(probe).font(MONO).size(10))
                    .padding([2, 7])
                    .style(badge_box(iced::Color { a: 0.14, ..p_col }, p_col)),
            );
        }

        let cap_val = self
            .cap_inputs
            .get(&name)
            .cloned()
            .unwrap_or_else(|| {
                adapter
                    .data_cap_mb
                    .map(|c| c.to_string())
                    .unwrap_or_default()
            });
        let c_name1 = name.clone();
        let c_name2 = name.clone();
        let cap_input = text_input("Cap MB", &cap_val)
            .on_input(move |v| Message::CapInputChanged(c_name1.clone(), v))
            .on_submit(Message::ApplyAdapterCap(c_name2.clone()))
            .width(68)
            .size(11)
            .padding(4);

        let cap_btn = button(text("Set").font(MONO).size(10))
            .padding([4, 8])
            .style(pill_button_style(BG_ELEVATED, TEXT_SECONDARY))
            .on_press(Message::ApplyAdapterCap(name));

        let dns_label = adapter
            .info
            .dns_servers
            .first()
            .map(|d| d.to_string())
            .unwrap_or_else(|| "-".to_string());

        let top_row = row![
            enable_toggle,
            column![
                title_badges,
                text(format!(
                    "{}  |  ip {}  |  dns {}",
                    adapter.info.description, adapter.info.ipv4, dns_label,
                ))
                .font(MONO)
                .size(10)
                .color(TEXT_MUTED),
            ]
            .spacing(2),
            space::horizontal(),
            cap_input,
            cap_btn,
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let pal = accent_palette(self.config.accent);
        let sat_anim = self
            .anim_sat
            .get(&adapter.info.friendly_name)
            .copied()
            .unwrap_or(adapter.saturation_pct);
        let share_anim = self
            .anim_share
            .get(&adapter.info.friendly_name)
            .copied()
            .unwrap_or(adapter.share_pct);

        let sat_bar = row![
            progress_bar(0.0..=100.0, sat_anim)
                .length(Length::Fill)
                .girth(4)
                .style(share_bar_style(self.config.accent)),
            text(format!(
                "Sat {:>3.0}%  •  Share {:>3.0}%",
                sat_anim, share_anim
            ))
            .font(MONO)
            .size(10)
            .color(TEXT_MUTED),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let bloat_f = (adapter.bloat_ratio_x10 as f32) / 10.0;
        let bottom_row = row![
            text(format!("↓ {}", format_mbs(adapter.rx_bps)))
                .font(MONO)
                .size(12)
                .color(pal.main),
            text(format!("↑ {}", format_mbs(adapter.tx_bps)))
                .font(MONO)
                .size(11)
                .color(TEXT_SECONDARY),
            text(format!("Peak {}", format_mbs(adapter.btlbw_bps)))
                .font(MONO)
                .size(11)
                .color(TEXT_MUTED),
            text(format!("{}ms (Bloat {:.1}x)", adapter.ewma_rtt_ms, bloat_f))
                .font(MONO)
                .size(11)
                .color(TEXT_MUTED),
            text(format!("Bulk {}/{}", adapter.bulk_conns, adapter.active_conns))
                .font(MONO)
                .size(11)
                .color(TEXT_MUTED),
            space::horizontal(),
            text(format!(
                "Used {}",
                format_bytes(adapter.total_rx_bytes + adapter.total_tx_bytes)
            ))
            .font(MONO)
            .size(11)
            .color(TEXT_SECONDARY),
        ]
        .spacing(12)
        .align_y(Alignment::Center);

        container(column![top_row, sat_bar, bottom_row].spacing(7))
            .padding(11)
            .width(Length::Fill)
            .style(adapter_card_box(adapter.enabled, self.config.accent))
            .into()
    }

    fn view_apps_and_output(&self) -> Element<'_, Message> {
        let mode_picker = pick_list(
            &OutputMode::ALL[..],
            Some(self.config.output_mode),
            Message::SetOutputMode,
        )
        .width(260);

        let port_input = text_input("1080", &self.proxy_port_input)
            .on_input(Message::ProxyPortChanged)
            .on_submit(Message::ApplyProxyPort)
            .width(74)
            .size(12)
            .padding(5);

        let lan_bind = self.config.proxy_bind_addr == "0.0.0.0";
        let lan_toggle = toggler(lan_bind)
            .label("Allow LAN (0.0.0.0)")
            .on_toggle(Message::ToggleProxyLan)
            .size(17);

        let sysproxy_toggle = toggler(self.config.set_system_proxy)
            .label("Windows System Proxy")
            .on_toggle(Message::ToggleSystemProxy)
            .size(17);

        let output_card = container(
            column![
                text("OUTPUT MODE").size(12).color(TEXT_MUTED),
                row![
                    mode_picker,
                    text(self.config.output_mode.description())
                        .size(12)
                        .color(TEXT_SECONDARY),
                ]
                .spacing(16)
                .align_y(Alignment::Center),
                row![
                    text("Proxy Port:").size(12),
                    port_input,
                    button(text("Apply").size(11))
                        .padding([5, 11])
                        .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
                        .on_press(Message::ApplyProxyPort),
                    lan_toggle,
                    sysproxy_toggle,
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            ]
            .spacing(9),
        )
        .padding(12)
        .width(Length::Fill)
        .style(card_box);

        let add_input = text_input(
            "Add executable (e.g. steam.exe, idman.exe)...",
            &self.whitelist_input,
        )
        .on_input(Message::WhitelistInputChanged)
        .on_submit(Message::AddWhitelistSubmit)
        .width(Length::Fill)
        .size(12)
        .padding(6);

        let mut chips = row![].spacing(6);
        for app in &self.config.whitelist {
            let app_clone = app.clone();
            chips = chips.push(
                button(text(format!("{app}  ×")).font(MONO).size(11))
                    .padding([4, 9])
                    .style(chip_button_style)
                    .on_press(Message::RemoveWhitelist(app_clone)),
            );
        }

        let pal = accent_palette(self.config.accent);
        let whitelist_card = container(
            column![
                row![
                    text("WHITELISTED APPS (COMBINED ACROSS ALL ADAPTERS)")
                        .size(12)
                        .color(TEXT_MUTED),
                    space::horizontal(),
                    button(text("Steam Preset").size(11))
                        .padding([5, 10])
                        .style(pill_button_style(pal.soft, pal.main))
                        .on_press(Message::ApplySteamPreset),
                    button(text("Downloaders Preset").size(11))
                        .padding([5, 10])
                        .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
                        .on_press(Message::ApplyDownloadManagersPreset),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    add_input,
                    button(text("Add App").size(12))
                        .padding([6, 14])
                        .style(pill_button_style(pal.main, pal.on_main))
                        .on_press(Message::AddWhitelistSubmit),
                ]
                .spacing(8),
                scrollable(chips).direction(scrollable::Direction::Horizontal(
                    scrollable::Scrollbar::default(),
                )),
            ]
            .spacing(8),
        )
        .padding(12)
        .width(Length::Fill)
        .style(card_box);

        let filter_input = text_input("Filter running processes...", &self.process_filter)
            .on_input(Message::ProcessFilterChanged)
            .width(240)
            .size(12)
            .padding(5);

        let needle = self.process_filter.trim().to_ascii_lowercase();
        let mut proc_list = column![].spacing(5);
        for p in self
            .running_procs
            .iter()
            .filter(|p| needle.is_empty() || p.exe_name.contains(&needle))
            .take(60)
        {
            let already = self
                .config
                .whitelist
                .iter()
                .any(|w| w.eq_ignore_ascii_case(&p.exe_name));
            let name = p.exe_name.clone();
            let action_btn: Element<'_, Message> = if already {
                button(text("Whitelisted (Remove)").size(11))
                    .padding([4, 9])
                    .style(chip_button_style)
                    .on_press(Message::RemoveWhitelist(name))
                    .into()
            } else {
                button(text("+ Whitelist").size(11))
                    .padding([4, 9])
                    .style(pill_button_style(BG_ELEVATED, pal.main))
                    .on_press(Message::AddWhitelistNamed(name))
                    .into()
            };

            proc_list = proc_list.push(
                container(
                    row![
                        text(&p.exe_name).font(MONO).size(12),
                        text(format!("PID {}", p.pid))
                            .font(MONO)
                            .size(10)
                            .color(TEXT_MUTED),
                        space::horizontal(),
                        action_btn,
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding([5, 9])
                .width(Length::Fill)
                .style(surface_box),
            );
        }

        let proc_card = container(
            column![
                row![
                    text("RUNNING PROCESSES").size(12).color(TEXT_MUTED),
                    space::horizontal(),
                    filter_input,
                    button(text("Scan").size(11))
                        .padding([5, 11])
                        .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
                        .on_press(Message::RefreshProcesses),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                scrollable(proc_list).height(Length::Fill),
            ]
            .spacing(8)
            .height(Length::Fill),
        )
        .padding(12)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(card_box);

        let exp = self.config.experimental;
        let exp_card = container(
            column![
                row![
                    text("EXPERIMENTAL BOOSTS (IRANIAN OPERATORS & HIGH-LOSS 4G)")
                        .size(12)
                        .color(TEXT_MUTED),
                    space::horizontal(),
                    toggler(exp.enabled)
                        .label("Master Boost")
                        .on_toggle(Message::ToggleExperimentalMaster)
                        .size(17),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    toggler(exp.turbo_chunking)
                        .label("Turbo Chunking (256 KB + Slow-Chunk Killer)")
                        .on_toggle(Message::ToggleTurboChunking)
                        .size(16),
                    space::horizontal(),
                    toggler(exp.cdn_edge_scoring)
                        .label("Per-Operator CDN Edge Scoring")
                        .on_toggle(Message::ToggleCdnEdgeScoring)
                        .size(16),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                row![
                    toggler(exp.tls_hello_split)
                        .label("TLS ClientHello Split (Port 443)")
                        .on_toggle(Message::ToggleTlsHelloSplit)
                        .size(16),
                    space::horizontal(),
                    toggler(exp.parallel_dns_race)
                        .label("Parallel DNS Racing (Carrier vs 1.1.1.1 / 8.8.8.8)")
                        .on_toggle(Message::ToggleParallelDnsRace)
                        .size(16),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            ]
            .spacing(8),
        )
        .padding(12)
        .width(Length::Fill)
        .style(card_box);

        column![output_card, exp_card, whitelist_card, proc_card]
            .spacing(10)
            .height(Length::Fill)
            .into()
    }

    fn view_activity(&self) -> Element<'_, Message> {
        let header = row![
            text("ROUTED FLOWS & LOGS").size(12).color(TEXT_MUTED),
            space::horizontal(),
            button(text("Reset Stats & Clear").size(11))
                .padding([6, 11])
                .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
                .on_press(Message::ResetStats),
        ]
        .align_y(Alignment::Center);

        let mut flows = column![].spacing(4);
        if self.snapshot.recent_flows.is_empty() {
            flows = flows.push(
                text("No flows yet. Start the combiner and launch a download.")
                    .size(12)
                    .color(TEXT_MUTED),
            );
        } else {
            let pal = accent_palette(self.config.accent);
            for f in self.snapshot.recent_flows.iter().take(45) {
                let policy_color = if f.policy == "Combine" {
                    pal.main
                } else {
                    TEXT_MUTED
                };
                flows = flows.push(
                    row![
                        text(&f.timestamp).font(MONO).size(11).color(TEXT_MUTED).width(62),
                        text(&f.process_name).font(MONO).size(11).width(140),
                        text(f.proto).font(MONO).size(10).color(TEXT_MUTED).width(34),
                        text(f.policy)
                            .font(MONO)
                            .size(11)
                            .color(policy_color)
                            .width(64),
                        text(&f.adapter_name)
                            .font(MONO)
                            .size(11)
                            .color(ACCENT_GREEN)
                            .width(135),
                        text(&f.destination).font(MONO).size(11).width(Length::Fill),
                        text(format_bytes(f.bytes_transferred)).font(MONO).size(11),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                );
            }
        }

        let flows_card = container(
            column![
                text("RECENT FLOWS").size(11).color(TEXT_MUTED),
                scrollable(flows).height(Length::Fill),
            ]
            .spacing(6)
            .height(Length::Fill),
        )
        .padding(12)
        .width(Length::Fill)
        .height(Length::FillPortion(3))
        .style(card_box);

        let mut logs = column![].spacing(4);
        for l in self.snapshot.logs.iter().take(60) {
            let color = match l.level {
                LogLevel::Info => TEXT_MUTED,
                LogLevel::Warn => ACCENT_AMBER,
                LogLevel::Error => ACCENT_RED,
            };
            logs = logs.push(
                row![
                    text(&l.timestamp).font(MONO).size(10).color(TEXT_MUTED).width(60),
                    text(l.level.tag()).font(MONO).size(10).color(color).width(40),
                    text(&l.message).font(MONO).size(11),
                ]
                .spacing(8),
            );
        }

        let logs_card = container(
            column![
                text("EVENT LOG").size(11).color(TEXT_MUTED),
                scrollable(logs).height(Length::Fill),
            ]
            .spacing(6)
            .height(Length::Fill),
        )
        .padding(12)
        .width(Length::Fill)
        .height(Length::FillPortion(2))
        .style(card_box);

        column![header, flows_card, logs_card]
            .spacing(10)
            .height(Length::Fill)
            .into()
    }
}
