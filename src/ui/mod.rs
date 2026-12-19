pub mod chart;
pub mod theme;

use crate::brand::render_q_logo_rgba_accent;
use crate::config::{AccentColor, OutputMode, QatiConfig};
use crate::engine::{EngineCommand, EngineHandle};
use crate::process::RunningProcess;
use crate::telemetry::{
    format_bytes, format_mbs, AdapterTelemetry, LinkHealth, LogLevel, TelemetrySnapshot,
};
use crate::tray::{TrayAction, TrayController};
use crate::updater::{ReleaseInfo, UpdateCheckOutcome, CURRENT_VERSION};
use chart::{nice_peak_bps, QLogoMark, ThroughputChart};
use iced::widget::{
    button, canvas, center, column, container, mouse_area, opaque, pick_list, progress_bar, row,
    scrollable, space, stack, text, text_input, toggler,
};
use iced::{window, Alignment, Element, Length, Size, Subscription, Task, Theme};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use theme::{
    accent_palette, accent_swatch_style, adapter_card_box, badge_box, card_box, chip_button_style,
    modal_backdrop_box, modal_card_box, nav_button_style, obsidian_input_style,
    obsidian_menu_style, obsidian_pick_list_style, obsidian_scrollable_style,
    obsidian_toggler_style, pill_button_style, qati_theme, series_color_for_name, share_bar_style,
    surface_box, ACCENT_AMBER, ACCENT_GREEN, ACCENT_RED, BG_ELEVATED, MONO, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY,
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
    AnimFrame(Instant),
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
    SetPrimaryAdapter(String),
    CapInputChanged(String, String),
    ApplyAdapterCap(String),
    ProxyPortChanged(String),
    ApplyProxyPort,
    ToggleProxyLan(bool),
    ToggleSystemProxy(bool),
    ToggleBlockQuic(bool),
    ToggleMinimizeToTray(bool),
    ToggleDiagnosticLog(bool),
    OpenDiagLogFolder,
    WhitelistInputChanged(String),
    AddWhitelistSubmit,
    AddWhitelistNamed(String),
    RemoveWhitelist(String),
    ApplySteamPreset,
    ApplyDownloadManagersPreset,
    ProcessFilterChanged(String),
    RefreshProcesses,
    ProcessesLoaded(Vec<RunningProcess>),
    ResetStats,
    WindowCloseRequested(window::Id),
    RestoreOrToggleWindow(Option<window::Id>),
    WindowMinimizedCheck(window::Id, Option<bool>),
    BeginQuit(Option<window::Id>),
    ShutdownComplete,
    OpenSettings,
    CloseSettings,
    CheckForUpdates,
    UpdateCheckFinished {
        manual: bool,
        result: Result<UpdateCheckOutcome, String>,
    },
    OpenUpdateUrl(String),
}

#[derive(Debug, Clone)]
enum UpdateState {
    Idle,
    Checking,
    UpToDate(String),
    Available(ReleaseInfo),
    Failed(String),
}

pub struct QatiApp {
    engine: EngineHandle,
    tray: Option<TrayController>,
    tab: Tab,
    snapshot: TelemetrySnapshot,
    config: QatiConfig,
    /// Tracks optimistic local config edits so a 250ms Tick never snaps a toggle back
    /// before the async orchestrator commits the command.
    pending_config_ver: u64,
    cap_inputs: HashMap<String, String>,
    proxy_port_input: String,
    proxy_port_note: Option<String>,
    whitelist_input: String,
    process_filter: String,
    running_procs: Vec<RunningProcess>,
    pending_transition: Option<(bool, Instant, u64)>,
    window_hidden: bool,
    shutting_down: bool,
    settings_open: bool,
    update_state: UpdateState,
    // VSync & smooth animation state
    anim_dirty: bool,
    last_frame_at: Instant,
    last_sample_at: Instant,
    scroll_phase: f32,
    anim_sat: HashMap<String, f32>,
    anim_share: HashMap<String, f32>,
    anim_chart_peak: f32,
    chart_total_history: Vec<f32>,
    chart_adapter_histories: Vec<(String, Vec<f32>)>,
    logo_cache: canvas::Cache,
    chart_cache: canvas::Cache,
}

impl QatiApp {
    pub fn run(engine: EngineHandle) -> iced::Result {
        let initial_accent = engine.config().accent;
        let icon =
            window::icon::from_rgba(render_q_logo_rgba_accent(64, initial_accent, false), 64, 64)
                .ok();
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
            min_size: Some(Size::new(940.0, 640.0)),
            position: window::Position::Centered,
            exit_on_close_request: false,
            icon,
            ..Default::default()
        })
        .run()
    }

    fn boot(engine: EngineHandle) -> (Self, Task<Message>) {
        let config = engine.config();
        let tray = TrayController::init(config.accent);
        let snapshot = engine.snapshot_ui(false);
        let mut cap_inputs = HashMap::new();
        for a in &snapshot.adapters {
            if let Some(c) = a.data_cap_mb {
                cap_inputs.insert(a.info.friendly_name.clone(), c.to_string());
            }
        }
        let proxy_port_input = config.proxy_port.to_string();
        let now = Instant::now();
        let ver = engine.config_version();

        let mut app = Self {
            engine,
            tray,
            tab: Tab::Adapters,
            snapshot,
            config,
            pending_config_ver: ver,
            cap_inputs,
            proxy_port_input,
            proxy_port_note: None,
            whitelist_input: String::new(),
            process_filter: String::new(),
            running_procs: Vec::new(),
            pending_transition: None,
            window_hidden: false,
            shutting_down: false,
            settings_open: false,
            update_state: UpdateState::Checking,
            anim_dirty: false,
            last_frame_at: now,
            last_sample_at: now,
            scroll_phase: 1.0,
            anim_sat: HashMap::new(),
            anim_share: HashMap::new(),
            anim_chart_peak: 1024.0 * 1024.0,
            chart_total_history: Vec::new(),
            chart_adapter_histories: Vec::new(),
            logo_cache: canvas::Cache::new(),
            chart_cache: canvas::Cache::new(),
        };
        app.snap_visuals_to_snapshot();

        let scan_task = Task::perform(
            tokio::task::spawn_blocking(crate::process::list_running_processes),
            |res| match res {
                Ok(procs) => Message::ProcessesLoaded(procs),
                Err(e) => {
                    tracing::warn!("Process scan join error: {e}");
                    Message::ProcessesLoaded(Vec::new())
                }
            },
        );
        let update_task = Task::perform(
            tokio::task::spawn_blocking(crate::updater::check_latest_release),
            |res| {
                let result = match res {
                    Ok(inner) => inner,
                    Err(e) => Err(format!("Update check task failed: {e}")),
                };
                Message::UpdateCheckFinished {
                    manual: false,
                    result,
                }
            },
        );
        (app, Task::batch([scan_task, update_task]))
    }

    fn set_window_icon_task(accent: AccentColor) -> Task<Message> {
        let rgba = render_q_logo_rgba_accent(64, accent, false);
        let Ok(icon) = window::icon::from_rgba(rgba, 64, 64) else {
            return Task::none();
        };
        window::oldest().then(move |maybe_id| match maybe_id {
            Some(id) => window::set_icon(id, icon.clone()),
            None => Task::none(),
        })
    }

    /// Immediately aligns all animated bars and chart series to the current snapshot
    /// (used on startup, tab return, tray restore, and stats reset to prevent stale-data sweep flashes).
    fn snap_visuals_to_snapshot(&mut self) {
        self.anim_sat.clear();
        self.anim_share.clear();
        for a in &self.snapshot.adapters {
            self.anim_sat
                .insert(a.info.friendly_name.clone(), a.saturation_pct);
            self.anim_share
                .insert(a.info.friendly_name.clone(), a.share_pct);
        }
        self.rebuild_chart_series();
        let target_peak = self.compute_target_peak();
        self.anim_chart_peak = target_peak;
        let now = Instant::now();
        self.scroll_phase = 1.0;
        self.last_sample_at = now.checked_sub(Duration::from_millis(250)).unwrap_or(now);
        self.last_frame_at = now;
        self.anim_dirty = false;
        self.chart_cache.clear();
    }

    fn rebuild_chart_series(&mut self) -> bool {
        let mut changed = false;
        let tot = &self.snapshot.total_rx_history;
        if self.chart_total_history.len() != tot.len()
            || self
                .chart_total_history
                .iter()
                .zip(tot.iter())
                .any(|(&cur, &nxt)| (cur - nxt as f32).abs() > 1.0)
        {
            self.chart_total_history.clear();
            self.chart_total_history
                .extend(tot.iter().map(|&v| v as f32));
            changed = true;
        }

        let enabled_adapters: Vec<&AdapterTelemetry> =
            self.snapshot.adapters.iter().filter(|a| a.enabled).collect();
        let topology_changed = enabled_adapters.len() != self.chart_adapter_histories.len()
            || enabled_adapters
                .iter()
                .zip(self.chart_adapter_histories.iter())
                .any(|(a, (name, _))| a.info.friendly_name != *name);

        if topology_changed {
            self.chart_adapter_histories.clear();
            for a in enabled_adapters {
                self.chart_adapter_histories.push((
                    a.info.friendly_name.clone(),
                    a.rx_history.iter().map(|&v| v as f32).collect(),
                ));
            }
            changed = true;
        } else {
            for (a, (_, vals)) in enabled_adapters
                .iter()
                .zip(self.chart_adapter_histories.iter_mut())
            {
                if vals.len() != a.rx_history.len()
                    || vals
                        .iter()
                        .zip(a.rx_history.iter())
                        .any(|(&cur, &nxt)| (cur - nxt as f32).abs() > 1.0)
                {
                    vals.clear();
                    vals.extend(a.rx_history.iter().map(|&v| v as f32));
                    changed = true;
                }
            }
        }
        changed
    }

    fn compute_target_peak(&self) -> f32 {
        let raw_max = self
            .chart_total_history
            .iter()
            .copied()
            .chain(
                self.chart_adapter_histories
                    .iter()
                    .flat_map(|(_, vals)| vals.iter().copied()),
            )
            .fold(0.0f32, f32::max);
        nice_peak_bps(raw_max)
    }

    fn has_nonzero_chart_data(&self) -> bool {
        self.chart_total_history.iter().any(|&v| v > 1024.0)
            || self
                .chart_adapter_histories
                .iter()
                .any(|(_, vals)| vals.iter().any(|&v| v > 1024.0))
    }

    fn prune_stale_adapter_maps(&mut self) {
        let live: HashSet<&str> = self
            .snapshot
            .adapters
            .iter()
            .map(|a| a.info.friendly_name.as_str())
            .collect();
        if self.anim_sat.len() > live.len() {
            self.anim_sat.retain(|k, _| live.contains(k.as_str()));
        }
        if self.anim_share.len() > live.len() {
            self.anim_share.retain(|k, _| live.contains(k.as_str()));
        }
        if self.cap_inputs.len() > live.len() + 4 {
            self.cap_inputs.retain(|k, _| live.contains(k.as_str()));
        }
    }

    fn mark_optimistic_config_edit(&mut self) {
        self.pending_config_ver = self
            .pending_config_ver
            .max(self.engine.config_version())
            .saturating_add(1);
    }

    fn title(&self) -> String {
        if self.shutting_down {
            "QATI — Shutting down...".to_string()
        } else if self.snapshot.running {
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
        // VSync-aligned frame stream ONLY when visible on Adapters tab AND actively animating
        // (0% idle / background / off-tab redraw CPU!).
        if !self.window_hidden && !self.shutting_down && self.tab == Tab::Adapters && self.anim_dirty
        {
            subs.push(window::frames().map(Message::AnimFrame));
        }
        if self.settings_open && !self.shutting_down {
            subs.push(iced::event::listen_with(|event, _status, _window| {
                if let iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                    key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
                    ..
                }) = event
                {
                    Some(Message::CloseSettings)
                } else {
                    None
                }
            }));
        }
        Subscription::batch(subs)
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        match msg {
            Message::AnimFrame(now) => {
                let dt = now
                    .saturating_duration_since(self.last_frame_at)
                    .as_secs_f32()
                    .clamp(0.001, 0.05);
                self.last_frame_at = now;

                // Frame-rate-independent exponential easing (silky smooth at 60/120/144 Hz).
                let bar_alpha = 1.0 - (-11.0 * dt).exp();
                let peak_alpha = 1.0 - (-7.5 * dt).exp();

                let mut still_moving = false;
                let mut chart_changed = false;

                for a in &self.snapshot.adapters {
                    let name = a.info.friendly_name.as_str();
                    if let Some(s) = self.anim_sat.get_mut(name) {
                        let ds = a.saturation_pct - *s;
                        if ds.abs() > 0.12 {
                            *s += ds * bar_alpha;
                            still_moving = true;
                        } else {
                            *s = a.saturation_pct;
                        }
                    } else {
                        self.anim_sat.insert(name.to_string(), a.saturation_pct);
                    }

                    if let Some(sh) = self.anim_share.get_mut(name) {
                        let dsh = a.share_pct - *sh;
                        if dsh.abs() > 0.12 {
                            *sh += dsh * bar_alpha;
                            still_moving = true;
                        } else {
                            *sh = a.share_pct;
                        }
                    } else {
                        self.anim_share.insert(name.to_string(), a.share_pct);
                    }
                }

                // True horizontal sub-sample scrolling for live throughput waveforms.
                let has_data = self.has_nonzero_chart_data();
                if has_data {
                    let next_phase = (now
                        .saturating_duration_since(self.last_sample_at)
                        .as_secs_f32()
                        / 0.25)
                        .clamp(0.0, 1.0);
                    if (next_phase - self.scroll_phase).abs() > 0.002 {
                        self.scroll_phase = next_phase;
                        chart_changed = true;
                    }
                    if next_phase < 1.0 {
                        still_moving = true;
                    }
                } else if self.scroll_phase != 1.0 {
                    self.scroll_phase = 1.0;
                    chart_changed = true;
                }

                // Smooth Y-axis scaling toward clean 1-2-5 target step.
                let target_peak = self.compute_target_peak();
                let dp = target_peak - self.anim_chart_peak;
                if dp.abs() > 2048.0 {
                    // Fast attack when spiking upward, smooth release when dropping.
                    let k = if dp > 0.0 {
                        1.0 - (-14.0 * dt).exp()
                    } else {
                        peak_alpha
                    };
                    self.anim_chart_peak += dp * k;
                    still_moving = true;
                    chart_changed = true;
                } else if self.anim_chart_peak != target_peak {
                    self.anim_chart_peak = target_peak;
                    chart_changed = true;
                }

                if chart_changed {
                    self.chart_cache.clear();
                }
                self.anim_dirty = still_moving;
                Task::none()
            }
            Message::Tick => {
                if self.shutting_down {
                    return Task::none();
                }

                // Process ALL queued tray actions (never early-return and drop subsequent actions).
                let mut tray_tasks: Vec<Task<Message>> = Vec::new();
                if let Some(tray) = self.tray.as_mut() {
                    let running = self.engine.is_running();
                    let rx_bps = if self.window_hidden {
                        self.engine
                            .scheduler()
                            .all_links()
                            .iter()
                            .map(|l| l.rx_bps.load(std::sync::atomic::Ordering::Relaxed))
                            .sum()
                    } else {
                        self.snapshot.total_rx_bps
                    };
                    tray.sync_visuals(self.config.accent, running, rx_bps);

                    for action in tray.poll_actions() {
                        match action {
                            TrayAction::ToggleWindow => {
                                tray_tasks
                                    .push(window::oldest().map(Message::RestoreOrToggleWindow));
                            }
                            TrayAction::ToggleEngine => {
                                let target = !running;
                                self.pending_transition = Some((
                                    target,
                                    Instant::now(),
                                    self.engine.transition_seq(),
                                ));
                                if running {
                                    self.engine.send(EngineCommand::Stop);
                                } else {
                                    self.engine.send(EngineCommand::Start);
                                }
                            }
                            TrayAction::Quit => {
                                return window::oldest().map(Message::BeginQuit);
                            }
                        }
                    }
                }

                // Zero-work background mode when hidden in system tray!
                if self.window_hidden {
                    return if tray_tasks.is_empty() {
                        Task::none()
                    } else {
                        Task::batch(tray_tasks)
                    };
                }

                let prev_accent = self.config.accent;
                let keep_optimistic = self.engine.config_version() < self.pending_config_ver;
                let prev_adapters: HashMap<String, (bool, bool, Option<u64>, LinkHealth)> =
                    if keep_optimistic {
                        self.snapshot
                            .adapters
                            .iter()
                            .map(|a| {
                                (
                                    a.info.friendly_name.clone(),
                                    (a.enabled, a.is_primary, a.data_cap_mb, a.health),
                                )
                            })
                            .collect()
                    } else {
                        HashMap::new()
                    };

                self.snapshot = self.engine.snapshot_ui(self.tab == Tab::Activity);
                if keep_optimistic {
                    self.snapshot.diag_active = self.config.diagnostic_log;
                    for a in &mut self.snapshot.adapters {
                        if let Some(&(enabled, is_primary, data_cap_mb, health)) =
                            prev_adapters.get(&a.info.friendly_name)
                        {
                            a.enabled = enabled;
                            a.is_primary = is_primary;
                            a.data_cap_mb = data_cap_mb;
                            a.health = health;
                        }
                    }
                } else {
                    self.config = self.engine.config();
                    self.pending_config_ver = self.engine.config_version();
                }
                if let Some((target, started_at, start_seq)) = self.pending_transition {
                    if self.snapshot.running == target
                        || self.engine.transition_seq() > start_seq
                        || started_at.elapsed() > Duration::from_secs(12)
                    {
                        self.pending_transition = None;
                    }
                }
                if self.config.accent != prev_accent {
                    self.logo_cache.clear();
                    self.chart_cache.clear();
                    tray_tasks.push(Self::set_window_icon_task(self.config.accent));
                }

                self.prune_stale_adapter_maps();

                if self.tab == Tab::Adapters {
                    let series_changed = self.rebuild_chart_series();
                    if series_changed {
                        self.last_sample_at = Instant::now();
                        self.last_frame_at = self.last_sample_at;
                        if self.has_nonzero_chart_data() {
                            self.scroll_phase = 0.0;
                        } else {
                            self.scroll_phase = 1.0;
                        }
                        self.chart_cache.clear();
                    }

                    let mut needs_anim = series_changed && self.has_nonzero_chart_data();
                    for a in &self.snapshot.adapters {
                        let cur_sat = self
                            .anim_sat
                            .get(&a.info.friendly_name)
                            .copied()
                            .unwrap_or(-1.0);
                        let cur_sh = self
                            .anim_share
                            .get(&a.info.friendly_name)
                            .copied()
                            .unwrap_or(-1.0);
                        if (a.saturation_pct - cur_sat).abs() > 0.12
                            || (a.share_pct - cur_sh).abs() > 0.12
                        {
                            needs_anim = true;
                        }
                    }
                    let target_peak = self.compute_target_peak();
                    if (target_peak - self.anim_chart_peak).abs() > 2048.0 {
                        needs_anim = true;
                    }
                    if needs_anim {
                        self.last_frame_at = Instant::now();
                        self.anim_dirty = true;
                    }
                } else {
                    self.anim_dirty = false;
                }

                if tray_tasks.is_empty() {
                    Task::none()
                } else {
                    Task::batch(tray_tasks)
                }
            }
            Message::SelectTab(tab) => {
                self.tab = tab;
                if tab == Tab::Activity {
                    self.snapshot = self.engine.snapshot_ui(true);
                } else if tab == Tab::Adapters {
                    self.snapshot = self.engine.snapshot_ui(false);
                    self.snap_visuals_to_snapshot();
                } else if tab == Tab::AppsAndOutput {
                    return Task::perform(
                        tokio::task::spawn_blocking(crate::process::list_running_processes),
                        |res| match res {
                            Ok(procs) => Message::ProcessesLoaded(procs),
                            Err(e) => {
                                tracing::warn!("Process scan join error: {e}");
                                Message::ProcessesLoaded(Vec::new())
                            }
                        },
                    );
                }
                Task::none()
            }
            Message::ToggleEngine => {
                if self.pending_transition.is_some() {
                    return Task::none();
                }
                let target = !self.snapshot.running;
                self.pending_transition =
                    Some((target, Instant::now(), self.engine.transition_seq()));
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
                self.snapshot.status_message = format!("Output mode switched to {}", mode.title());
                self.mark_optimistic_config_edit();
                self.engine.send(EngineCommand::SetOutputMode(mode));
                Task::none()
            }
            Message::SetAccent(accent) => {
                self.config.accent = accent;
                self.mark_optimistic_config_edit();
                self.logo_cache.clear();
                self.chart_cache.clear();
                if let Some(tray) = self.tray.as_mut() {
                    tray.sync_visuals(accent, self.snapshot.running, self.snapshot.total_rx_bps);
                }
                self.engine.send(EngineCommand::SetAccent(accent));
                Self::set_window_icon_task(accent)
            }
            Message::ToggleExperimentalMaster(v) => {
                self.config.experimental.enabled = v;
                self.mark_optimistic_config_edit();
                self.engine
                    .send(EngineCommand::SetExperimental(self.config.experimental));
                Task::none()
            }
            Message::ToggleTurboChunking(v) => {
                self.config.experimental.turbo_chunking = v;
                self.mark_optimistic_config_edit();
                self.engine
                    .send(EngineCommand::SetExperimental(self.config.experimental));
                Task::none()
            }
            Message::ToggleCdnEdgeScoring(v) => {
                self.config.experimental.cdn_edge_scoring = v;
                self.mark_optimistic_config_edit();
                self.engine
                    .send(EngineCommand::SetExperimental(self.config.experimental));
                Task::none()
            }
            Message::ToggleTlsHelloSplit(v) => {
                self.config.experimental.tls_hello_split = v;
                self.mark_optimistic_config_edit();
                self.engine
                    .send(EngineCommand::SetExperimental(self.config.experimental));
                Task::none()
            }
            Message::ToggleParallelDnsRace(v) => {
                self.config.experimental.parallel_dns_race = v;
                self.mark_optimistic_config_edit();
                self.engine
                    .send(EngineCommand::SetExperimental(self.config.experimental));
                Task::none()
            }
            Message::ToggleAdapter(name, enabled) => {
                // Optimistic UI update + immediate chart rebuild so toggling while idle
                // removes/adds the adapter's curve right away with zero ghosting.
                for a in &mut self.snapshot.adapters {
                    if a.info.friendly_name == name {
                        a.enabled = enabled;
                        a.health = if enabled {
                            LinkHealth::Healthy
                        } else {
                            LinkHealth::Disabled
                        };
                    }
                }
                self.rebuild_chart_series();
                self.chart_cache.clear();
                self.mark_optimistic_config_edit();
                self.engine
                    .send(EngineCommand::SetAdapterEnabled { name, enabled });
                Task::none()
            }
            Message::SetPrimaryAdapter(name) => {
                for a in &mut self.snapshot.adapters {
                    a.is_primary = a.info.friendly_name == name;
                    if a.is_primary {
                        a.enabled = true;
                        a.health = LinkHealth::Healthy;
                    }
                }
                self.rebuild_chart_series();
                self.chart_cache.clear();
                self.mark_optimistic_config_edit();
                self.engine.send(EngineCommand::SetAdapterPrimary { name });
                Task::none()
            }
            Message::CapInputChanged(name, val) => {
                // Digits only so typos never silently wipe an existing data cap.
                let filtered: String = val.chars().filter(|c| c.is_ascii_digit()).take(7).collect();
                self.cap_inputs.insert(name, filtered);
                Task::none()
            }
            Message::ApplyAdapterCap(name) => {
                let Some(raw_owned) = self.cap_inputs.get(&name).cloned() else {
                    return Task::none();
                };
                let raw = raw_owned.trim();
                let cap_mb = raw.parse::<u64>().ok().filter(|&v| v > 0);
                if cap_mb.is_none() {
                    self.cap_inputs.insert(name.clone(), String::new());
                }
                for a in &mut self.snapshot.adapters {
                    if a.info.friendly_name == name {
                        a.data_cap_mb = cap_mb;
                    }
                }
                self.mark_optimistic_config_edit();
                self.engine
                    .send(EngineCommand::SetAdapterCap { name, cap_mb });
                Task::none()
            }
            Message::ProxyPortChanged(val) => {
                let filtered: String = val.chars().filter(|c| c.is_ascii_digit()).take(5).collect();
                self.proxy_port_input = filtered;
                self.proxy_port_note = None;
                Task::none()
            }
            Message::ApplyProxyPort => {
                match self.proxy_port_input.trim().parse::<u16>() {
                    Ok(port) if port >= 1 => {
                        self.config.proxy_port = port;
                        self.proxy_port_note = Some(format!("Port {port} applied"));
                        self.mark_optimistic_config_edit();
                        self.engine.send(EngineCommand::SetProxyPort(port));
                    }
                    _ => {
                        self.proxy_port_input = self.config.proxy_port.to_string();
                        self.proxy_port_note = Some("Enter 1–65535".to_string());
                    }
                }
                Task::none()
            }
            Message::ToggleProxyLan(lan) => {
                self.config.proxy_bind_addr = if lan {
                    "0.0.0.0".to_string()
                } else {
                    "127.0.0.1".to_string()
                };
                self.mark_optimistic_config_edit();
                self.engine.send(EngineCommand::SetProxyLanBind(lan));
                Task::none()
            }
            Message::ToggleSystemProxy(enable) => {
                self.config.set_system_proxy = enable;
                self.mark_optimistic_config_edit();
                self.engine.send(EngineCommand::SetSystemProxy(enable));
                Task::none()
            }
            Message::ToggleBlockQuic(v) => {
                self.config.block_quic_udp443 = v;
                self.mark_optimistic_config_edit();
                self.engine.send(EngineCommand::SetBlockQuicUdp443(v));
                Task::none()
            }
            Message::ToggleMinimizeToTray(v) => {
                self.config.minimize_to_tray = v;
                self.mark_optimistic_config_edit();
                self.engine.send(EngineCommand::SetMinimizeToTray(v));
                Task::none()
            }
            Message::ToggleDiagnosticLog(v) => {
                self.config.diagnostic_log = v;
                self.snapshot.diag_active = v;
                self.mark_optimistic_config_edit();
                self.engine.set_diagnostic_log(v);
                Task::none()
            }
            Message::OpenDiagLogFolder => {
                self.engine.flush_diag();
                let dir = crate::engine::diag_log_dir();
                let log_file = self
                    .engine
                    .diag_log_path()
                    .unwrap_or_else(|| dir.join("qati-diag.jsonl"));
                #[cfg(windows)]
                {
                    let res = if log_file.is_file() {
                        std::process::Command::new("explorer.exe")
                            .arg(format!("/select,{}", log_file.display()))
                            .spawn()
                    } else {
                        let _ = std::fs::create_dir_all(&dir);
                        std::process::Command::new("explorer.exe").arg(&dir).spawn()
                    };
                    if let Err(e) = res {
                        tracing::warn!("Failed to open diagnostic log folder: {e}");
                    }
                }
                #[cfg(not(windows))]
                {
                    let _ = std::fs::create_dir_all(&dir);
                    if let Err(e) = std::process::Command::new("xdg-open").arg(&dir).spawn() {
                        tracing::warn!("Failed to open diagnostic log folder: {e}");
                    }
                }
                Task::none()
            }
            Message::WhitelistInputChanged(val) => {
                self.whitelist_input = val;
                Task::none()
            }
            Message::AddWhitelistSubmit => {
                let val = std::mem::take(&mut self.whitelist_input);
                if let Some(norm) = QatiConfig::normalize_whitelist_entry(&val) {
                    if !self
                        .config
                        .whitelist
                        .iter()
                        .any(|w| w.eq_ignore_ascii_case(&norm))
                    {
                        self.config.whitelist.push(norm.clone());
                        self.mark_optimistic_config_edit();
                        self.engine.send(EngineCommand::AddWhitelist(norm));
                    }
                }
                Task::none()
            }
            Message::AddWhitelistNamed(name) => {
                if let Some(norm) = QatiConfig::normalize_whitelist_entry(&name) {
                    if !self
                        .config
                        .whitelist
                        .iter()
                        .any(|w| w.eq_ignore_ascii_case(&norm))
                    {
                        self.config.whitelist.push(norm.clone());
                        self.mark_optimistic_config_edit();
                        self.engine.send(EngineCommand::AddWhitelist(norm));
                    }
                }
                Task::none()
            }
            Message::RemoveWhitelist(name) => {
                self.config
                    .whitelist
                    .retain(|w| !w.eq_ignore_ascii_case(&name));
                self.mark_optimistic_config_edit();
                self.engine.send(EngineCommand::RemoveWhitelist(name));
                Task::none()
            }
            Message::ApplySteamPreset => {
                let mut changed = false;
                for app in ["steam.exe", "steamwebhelper.exe", "steamservice.exe"] {
                    if !self
                        .config
                        .whitelist
                        .iter()
                        .any(|w| w.eq_ignore_ascii_case(app))
                    {
                        self.config.whitelist.push(app.to_string());
                        changed = true;
                    }
                }
                if changed {
                    self.mark_optimistic_config_edit();
                    self.engine
                        .send(EngineCommand::SetWhitelist(self.config.whitelist.clone()));
                }
                Task::none()
            }
            Message::ApplyDownloadManagersPreset => {
                let mut changed = false;
                for app in [
                    "steam.exe",
                    "steamwebhelper.exe",
                    "steamservice.exe",
                    "idman.exe",
                    "aria2c.exe",
                    "qbittorrent.exe",
                    "epicgameslauncher.exe",
                ] {
                    if !self
                        .config
                        .whitelist
                        .iter()
                        .any(|w| w.eq_ignore_ascii_case(app))
                    {
                        self.config.whitelist.push(app.to_string());
                        changed = true;
                    }
                }
                if changed {
                    self.mark_optimistic_config_edit();
                    self.engine
                        .send(EngineCommand::SetWhitelist(self.config.whitelist.clone()));
                }
                Task::none()
            }
            Message::ProcessFilterChanged(val) => {
                self.process_filter = val;
                Task::none()
            }
            Message::RefreshProcesses => Task::perform(
                tokio::task::spawn_blocking(crate::process::list_running_processes),
                |res| match res {
                    Ok(procs) => Message::ProcessesLoaded(procs),
                    Err(e) => {
                        tracing::warn!("Process scan join error: {e}");
                        Message::ProcessesLoaded(Vec::new())
                    }
                },
            ),
            Message::ProcessesLoaded(procs) => {
                self.running_procs = procs;
                Task::none()
            }
            Message::ResetStats => {
                self.engine.send(EngineCommand::ResetStats);
                self.snapshot.total_rx_bps = 0;
                self.snapshot.total_tx_bps = 0;
                self.snapshot.total_peak_rx_bps = 0;
                self.snapshot.total_rx_bytes = 0;
                self.snapshot.total_tx_bytes = 0;
                self.snapshot.recent_flows.clear();
                self.snapshot.logs.clear();
                self.snapshot.app_speeds.clear();
                for v in &mut self.snapshot.total_rx_history {
                    *v = 0;
                }
                for a in &mut self.snapshot.adapters {
                    a.rx_bps = 0;
                    a.tx_bps = 0;
                    a.saturation_pct = 0.0;
                    a.share_pct = 0.0;
                    for v in &mut a.rx_history {
                        *v = 0;
                    }
                }
                self.snap_visuals_to_snapshot();
                self.anim_dirty = false;
                Task::none()
            }
            Message::WindowCloseRequested(id) => {
                if self.config.minimize_to_tray && self.tray.is_some() {
                    self.window_hidden = true;
                    self.anim_dirty = false;
                    window::set_mode(id, window::Mode::Hidden)
                } else {
                    self.update(Message::BeginQuit(Some(id)))
                }
            }
            Message::BeginQuit(maybe_id) => {
                if self.shutting_down {
                    return Task::none();
                }
                self.shutting_down = true;
                self.window_hidden = true;
                self.anim_dirty = false;
                self.tray = None;
                let eng = self.engine.clone();
                let shutdown_task = Task::perform(
                    tokio::task::spawn_blocking(move || {
                        eng.shutdown_blocking();
                    }),
                    |res| {
                        if let Err(e) = res {
                            tracing::warn!("Shutdown join error: {e}");
                        }
                        Message::ShutdownComplete
                    },
                );
                if let Some(id) = maybe_id {
                    Task::batch([window::set_mode(id, window::Mode::Hidden), shutdown_task])
                } else {
                    shutdown_task
                }
            }
            Message::ShutdownComplete => iced::exit(),
            Message::RestoreOrToggleWindow(maybe_id) => {
                if self.shutting_down {
                    return Task::none();
                }
                if let Some(id) = maybe_id {
                    if self.window_hidden {
                        self.window_hidden = false;
                        self.snapshot = self.engine.snapshot_ui(self.tab == Tab::Activity);
                        if self.tab == Tab::Adapters {
                            self.snap_visuals_to_snapshot();
                        }
                        Task::batch([
                            window::set_mode(id, window::Mode::Windowed),
                            window::minimize(id, false),
                            window::gain_focus(id),
                        ])
                    } else {
                        // Check if minimized to taskbar: restore & focus instead of hiding!
                        window::is_minimized(id)
                            .map(move |min| Message::WindowMinimizedCheck(id, min))
                    }
                } else {
                    Task::none()
                }
            }
            Message::WindowMinimizedCheck(id, minimized) => {
                if self.shutting_down {
                    return Task::none();
                }
                if minimized.unwrap_or(false) {
                    self.window_hidden = false;
                    self.snapshot = self.engine.snapshot_ui(self.tab == Tab::Activity);
                    if self.tab == Tab::Adapters {
                        self.snap_visuals_to_snapshot();
                    }
                    Task::batch([
                        window::minimize(id, false),
                        window::gain_focus(id),
                    ])
                } else {
                    self.window_hidden = true;
                    self.anim_dirty = false;
                    window::set_mode(id, window::Mode::Hidden)
                }
            }
            Message::OpenSettings => {
                self.settings_open = true;
                Task::none()
            }
            Message::CloseSettings => {
                self.settings_open = false;
                Task::none()
            }
            Message::CheckForUpdates => {
                if matches!(self.update_state, UpdateState::Checking) {
                    return Task::none();
                }
                self.update_state = UpdateState::Checking;
                Task::perform(
                    tokio::task::spawn_blocking(crate::updater::check_latest_release),
                    |res| {
                        let result = match res {
                            Ok(inner) => inner,
                            Err(e) => Err(format!("Update check task failed: {e}")),
                        };
                        Message::UpdateCheckFinished {
                            manual: true,
                            result,
                        }
                    },
                )
            }
            Message::UpdateCheckFinished { manual, result } => {
                self.update_state = match result {
                    Ok(UpdateCheckOutcome::UpdateAvailable(info)) => UpdateState::Available(info),
                    Ok(UpdateCheckOutcome::UpToDate { latest, .. }) => {
                        UpdateState::UpToDate(latest)
                    }
                    Err(e) => {
                        if manual {
                            UpdateState::Failed(e)
                        } else {
                            UpdateState::Idle
                        }
                    }
                };
                Task::none()
            }
            Message::OpenUpdateUrl(url) => {
                if let Err(e) = crate::updater::open_release_url(&url) {
                    tracing::warn!("Failed opening release URL {url}: {e}");
                }
                Task::none()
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

        let base = column![header, main_area]
            .spacing(10)
            .padding(12)
            .width(Length::Fill)
            .height(Length::Fill);

        if self.settings_open {
            stack![base, self.view_settings_modal()]
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        } else {
            base.into()
        }
    }

    fn view_header(&self) -> Element<'_, Message> {
        let pal = accent_palette(self.config.accent);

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

        let state_badge = if self.snapshot.running {
            container(text("ACTIVE").font(MONO).size(10))
                .padding([3, 7])
                .style(badge_box(pal.soft, pal.main))
        } else {
            container(text("STANDBY").font(MONO).size(10))
                .padding([3, 7])
                .style(badge_box(BG_ELEVATED, TEXT_MUTED))
        };

        let mut title_row = row![
            canvas(QLogoMark {
                accent: self.config.accent,
                cache: &self.logo_cache,
            })
            .width(28)
            .height(28),
            text("QATI").font(MONO).size(20),
            state_badge,
            admin_badge,
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if self.snapshot.running {
            if self.config.output_mode.uses_vpn() {
                let (lbl, col) = if self.snapshot.vpn_active {
                    ("VPN OK", ACCENT_GREEN)
                } else {
                    ("VPN ERR", ACCENT_RED)
                };
                title_row = title_row.push(
                    container(text(lbl).font(MONO).size(10))
                        .padding([3, 6])
                        .style(badge_box(iced::Color { a: 0.14, ..col }, col)),
                );
            }
            if self.config.output_mode.uses_proxy() {
                let (lbl, col) = if self.snapshot.proxy_active {
                    ("PROXY OK", ACCENT_GREEN)
                } else {
                    ("PROXY ERR", ACCENT_RED)
                };
                title_row = title_row.push(
                    container(text(lbl).font(MONO).size(10))
                        .padding([3, 6])
                        .style(badge_box(iced::Color { a: 0.14, ..col }, col)),
                );
            }
        }

        let rx_main = format_mbs(self.snapshot.total_rx_bps);
        let peak_str = format!("Peak {}", format_mbs(self.snapshot.total_peak_rx_bps));
        let tx_str = format_mbs(self.snapshot.total_tx_bps);

        let toggle_btn = if let Some((target, _, _)) = self.pending_transition {
            let lbl = if target { "STARTING..." } else { "STOPPING..." };
            button(text(lbl).font(MONO).size(12))
                .padding([9, 16])
                .style(pill_button_style(BG_ELEVATED, TEXT_MUTED))
        } else if self.snapshot.running {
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

        let mut left = column![
            title_row,
            container(
                text(&self.snapshot.status_message)
                    .size(11)
                    .color(TEXT_MUTED)
                    .wrapping(text::Wrapping::None),
            )
            .width(Length::Fill)
            .clip(true),
        ]
        .spacing(3)
        .width(Length::Fill);

        if self.snapshot.running {
            if let Some(diag) = &self.snapshot.bottleneck_status {
                left = left.push(
                    container(
                        text(diag)
                            .font(MONO)
                            .size(10)
                            .color(ACCENT_AMBER)
                            .wrapping(text::Wrapping::None),
                    )
                    .width(Length::Fill)
                    .clip(true),
                );
            }
        }

        // Fixed widths on numeric columns prevent horizontal digit jitter every tick.
        let stats = row![
            column![
                text("3S AVG DOWNLOAD").size(10).color(TEXT_MUTED),
                text(rx_main).font(MONO).size(16).color(pal.main),
                text(peak_str).font(MONO).size(10).color(TEXT_MUTED),
            ]
            .spacing(1)
            .width(126),
            column![
                text("UPLOAD").size(10).color(TEXT_MUTED),
                text(tx_str).font(MONO).size(14).color(TEXT_SECONDARY),
            ]
            .spacing(2)
            .width(92),
            column![
                text("FLOWS").size(10).color(TEXT_MUTED),
                text(self.snapshot.total_active_conns.to_string())
                    .font(MONO)
                    .size(14),
            ]
            .spacing(2)
            .width(54),
            column![
                text("DATA").size(10).color(TEXT_MUTED),
                text(format_bytes(
                    self.snapshot.total_rx_bytes.saturating_add(self.snapshot.total_tx_bytes)
                ))
                .font(MONO)
                .size(14),
            ]
            .spacing(2)
            .width(76),
        ]
        .spacing(14)
        .align_y(Alignment::Center);

        container(
            row![left, stats, toggle_btn]
                .spacing(16)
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

        let mut summary_col = column![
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
        .spacing(4);

        if self.config.output_mode.uses_proxy() {
            let endpoint = self
                .engine
                .actual_proxy_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|| {
                    format!("{}:{}", self.config.proxy_bind_addr, self.config.proxy_port)
                });
            summary_col = summary_col.push(
                text(format!("Proxy: {endpoint}"))
                    .font(MONO)
                    .size(10)
                    .color(if self.snapshot.proxy_active {
                        ACCENT_GREEN
                    } else {
                        TEXT_SECONDARY
                    }),
            );
        }

        let summary = container(summary_col)
            .padding(10)
            .width(Length::Fill)
            .style(card_box);

        let mut footer = column![].spacing(6).width(Length::Fill);
        if let UpdateState::Available(ref info) = self.update_state {
            let pal = accent_palette(accent);
            footer = footer.push(
                button(
                    text(format!("Update Available: v{}", info.version))
                        .font(MONO)
                        .size(11),
                )
                .width(Length::Fill)
                .padding([8, 10])
                .style(pill_button_style(pal.soft, pal.main))
                .on_press(Message::OpenSettings),
            );
        }

        let settings_btn = button(
            row![
                text("Settings").size(13),
                space::horizontal(),
                text(format!("v{CURRENT_VERSION}"))
                    .font(MONO)
                    .size(10)
                    .color(TEXT_MUTED),
            ]
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([9, 12])
        .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
        .on_press(Message::OpenSettings);

        footer = footer.push(settings_btn);

        container(
            column![
                nav_btn("Adapters", Tab::Adapters),
                nav_btn("Apps & Routing", Tab::AppsAndOutput),
                nav_btn("Activity & Logs", Tab::Activity),
                space::vertical(),
                summary,
                footer,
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

        let chart = canvas(ThroughputChart {
            accent: self.config.accent,
            total_rx_history: &self.chart_total_history,
            adapter_series: &self.chart_adapter_histories,
            display_peak_bps: self.anim_chart_peak,
            scroll_phase: self.scroll_phase,
            cache: &self.chart_cache,
        })
        .width(Length::Fill)
        .height(155);

        let mut legend_items = row![
            container(text("Total").font(MONO).size(10))
                .padding([2, 7])
                .style(badge_box(pal.soft, pal.main)),
        ]
        .spacing(6);

        for (name, _) in &self.chart_adapter_histories {
            let c = series_color_for_name(self.config.accent, name);
            legend_items = legend_items.push(
                container(text(name).font(MONO).size(10))
                    .padding([2, 7])
                    .style(badge_box(iced::Color { a: 0.14, ..c }, c)),
            );
        }

        let chart_card = container(
            column![
                row![
                    text("THROUGHPUT (3S WINDOWED)").size(11).color(TEXT_MUTED),
                    space::horizontal(),
                    scrollable(legend_items)
                        .direction(scrollable::Direction::Horizontal(
                            scrollable::Scrollbar::new().width(3).scroller_width(3),
                        ))
                        .style(obsidian_scrollable_style),
                ]
                .spacing(12)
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
                .padding([4, 9])
                .style(pill_button_style(bg, fg))
                .on_press(Message::SetOutputMode(mode))
        };

        let quick_bar = container(
            row![
                mode_pill("VPN Whitelist", OutputMode::VpnWhitelist),
                mode_pill("Global VPN", OutputMode::VpnGlobal),
                mode_pill("Proxy Only", OutputMode::ProxyOnly),
                mode_pill("VPN + Proxy", OutputMode::VpnAndProxy),
                space::horizontal(),
                text(format!(
                    "Combined: {}  |  Bypass: {}",
                    self.snapshot.combined_flows, self.snapshot.bypassed_flows
                ))
                .font(MONO)
                .size(11)
                .color(TEXT_SECONDARY),
            ]
            .spacing(7)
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
            scrollable(list)
                .height(Length::Fill)
                .style(obsidian_scrollable_style),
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
                        scrollable(app_chips)
                            .direction(scrollable::Direction::Horizontal(
                                scrollable::Scrollbar::default(),
                            ))
                            .style(obsidian_scrollable_style),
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
        let accent = self.config.accent;
        let pal = accent_palette(accent);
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
            .style(obsidian_toggler_style(accent, false))
            .size(17);

        let mut title_badges = row![
            text(&adapter.info.friendly_name)
                .size(14)
                .wrapping(text::Wrapping::None),
            kind_badge,
            health_badge,
        ]
        .spacing(7)
        .align_y(Alignment::Center);

        if adapter.is_primary {
            title_badges = title_badges.push(
                container(text("PRIMARY").font(MONO).size(10))
                    .padding([2, 6])
                    .style(badge_box(pal.soft, pal.main)),
            );
        } else if !adapter.info.kind.is_virtual() {
            let p_name = name.clone();
            title_badges = title_badges.push(
                button(text("Set Primary").font(MONO).size(9))
                    .padding([2, 6])
                    .style(pill_button_style(BG_ELEVATED, TEXT_MUTED))
                    .on_press(Message::SetPrimaryAdapter(p_name)),
            );
        }

        if let Some(probe) = &adapter.probe_status {
            let p_col = if probe.starts_with("OK") {
                ACCENT_GREEN
            } else if probe.starts_with("FAIL") {
                ACCENT_RED
            } else {
                ACCENT_AMBER
            };
            let short_probe = if probe.chars().count() > 18 {
                format!("{}…", probe.chars().take(17).collect::<String>())
            } else {
                probe.clone()
            };
            title_badges = title_badges.push(
                container(text(short_probe).font(MONO).size(10))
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
            .style(obsidian_input_style(accent))
            .width(72)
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
                container(title_badges).width(Length::Fill).clip(true),
                container(
                    text(format!(
                        "{}  |  ip {}  |  dns {}",
                        adapter.info.description, adapter.info.ipv4, dns_label,
                    ))
                    .font(MONO)
                    .size(10)
                    .color(TEXT_MUTED)
                    .wrapping(text::Wrapping::None),
                )
                .width(Length::Fill)
                .clip(true),
            ]
            .spacing(2)
            .width(Length::Fill),
            text("Cap").font(MONO).size(10).color(TEXT_MUTED),
            cap_input,
            cap_btn,
        ]
        .spacing(8)
        .align_y(Alignment::Center);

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
                .style(share_bar_style(accent)),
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

        let peak_text = if adapter.btlbw_bps > 0 {
            format!("Peak {}", format_mbs(adapter.btlbw_bps))
        } else {
            "Peak —".to_string()
        };
        let rtt_text = if adapter.ewma_rtt_ms > 0 {
            let bloat_f = (adapter.bloat_ratio_x10 as f32) / 10.0;
            format!("{}ms (Bloat {:.1}x)", adapter.ewma_rtt_ms, bloat_f)
        } else {
            "RTT —".to_string()
        };
        let used_bytes = adapter.total_rx_bytes.saturating_add(adapter.total_tx_bytes);
        let used_text = if let Some(cap_mb) = adapter.data_cap_mb {
            format!(
                "Used {} / {}",
                format_bytes(used_bytes),
                format_bytes(cap_mb.saturating_mul(1024 * 1024))
            )
        } else {
            format!("Used {}", format_bytes(used_bytes))
        };

        let bottom_row = row![
            text(format!("↓ {}", format_mbs(adapter.rx_bps)))
                .font(MONO)
                .size(12)
                .color(pal.main)
                .width(86),
            text(format!("↑ {}", format_mbs(adapter.tx_bps)))
                .font(MONO)
                .size(10)
                .color(TEXT_SECONDARY)
                .width(78),
            text(peak_text)
                .font(MONO)
                .size(10)
                .color(TEXT_MUTED),
            text(rtt_text)
                .font(MONO)
                .size(10)
                .color(TEXT_MUTED),
            text(format!("Bulk {}/{}", adapter.bulk_conns, adapter.active_conns))
                .font(MONO)
                .size(10)
                .color(TEXT_MUTED),
            space::horizontal(),
            text(used_text)
                .font(MONO)
                .size(10)
                .color(if adapter.health == LinkHealth::CapReached {
                    ACCENT_RED
                } else {
                    TEXT_SECONDARY
                }),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        container(column![top_row, sat_bar, bottom_row].spacing(7))
            .padding(11)
            .width(Length::Fill)
            .style(adapter_card_box(adapter.health, accent))
            .into()
    }

    fn view_apps_and_output(&self) -> Element<'_, Message> {
        let accent = self.config.accent;
        let pal = accent_palette(accent);

        let mode_picker = pick_list(
            &OutputMode::ALL[..],
            Some(self.config.output_mode),
            Message::SetOutputMode,
        )
        .style(obsidian_pick_list_style(accent))
        .menu_style(obsidian_menu_style(accent))
        .width(240);

        let port_input = text_input("1080", &self.proxy_port_input)
            .on_input(Message::ProxyPortChanged)
            .on_submit(Message::ApplyProxyPort)
            .style(obsidian_input_style(accent))
            .width(74)
            .size(12)
            .padding(5);

        let mut proxy_row = row![
            text("Proxy Port:").size(12),
            port_input,
            button(text("Apply").size(11))
                .padding([5, 11])
                .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
                .on_press(Message::ApplyProxyPort),
        ]
        .spacing(12)
        .align_y(Alignment::Center);

        if let Some(note) = &self.proxy_port_note {
            proxy_row = proxy_row.push(
                text(note)
                    .font(MONO)
                    .size(10)
                    .color(if note.contains("applied") {
                        ACCENT_GREEN
                    } else {
                        ACCENT_AMBER
                    }),
            );
        }

        let output_card = container(
            column![
                row![
                    text("OUTPUT MODE & ROUTING").size(12).color(TEXT_MUTED),
                    space::horizontal(),
                    text("More options in Settings").size(10).color(TEXT_MUTED),
                ]
                .align_y(Alignment::Center),
                row![
                    mode_picker,
                    text(self.config.output_mode.description())
                        .size(12)
                        .color(TEXT_SECONDARY),
                ]
                .spacing(14)
                .align_y(Alignment::Center),
                proxy_row,
            ]
            .spacing(8),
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
        .style(obsidian_input_style(accent))
        .width(Length::Fill)
        .size(12)
        .padding(6);

        let whitelist_chips: Element<'_, Message> = if self.config.whitelist.is_empty() {
            text("No whitelisted apps yet — add an executable above or apply a preset.")
                .size(11)
                .color(TEXT_MUTED)
                .into()
        } else {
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
            scrollable(chips)
                .direction(scrollable::Direction::Horizontal(
                    scrollable::Scrollbar::default(),
                ))
                .style(obsidian_scrollable_style)
                .into()
        };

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
                whitelist_chips,
            ]
            .spacing(8),
        )
        .padding(12)
        .width(Length::Fill)
        .style(card_box);

        let filter_input = text_input("Filter running processes...", &self.process_filter)
            .on_input(Message::ProcessFilterChanged)
            .style(obsidian_input_style(accent))
            .width(240)
            .size(12)
            .padding(5);

        let wl_set: HashSet<String> = self
            .config
            .whitelist
            .iter()
            .map(|w| w.to_ascii_lowercase())
            .collect();
        let needle = self.process_filter.trim().to_ascii_lowercase();
        let matching: Vec<&RunningProcess> = self
            .running_procs
            .iter()
            .filter(|p| needle.is_empty() || p.exe_name.contains(&needle))
            .collect();
        let total_matches = matching.len();

        let mut proc_list = column![].spacing(5);
        if matching.is_empty() {
            let msg = if self.running_procs.is_empty() {
                "Scanning processes — click Scan to refresh."
            } else {
                "No running processes match your filter."
            };
            proc_list = proc_list.push(text(msg).size(11).color(TEXT_MUTED));
        } else {
            for p in matching.iter().take(60) {
                let already = wl_set.contains(&p.exe_name.to_ascii_lowercase());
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
        }

        let proc_count_label = if total_matches > 60 {
            format!("RUNNING PROCESSES (showing 60 of {total_matches})")
        } else {
            format!("RUNNING PROCESSES ({total_matches})")
        };

        let proc_card = container(
            column![
                row![
                    text(proc_count_label).size(12).color(TEXT_MUTED),
                    space::horizontal(),
                    filter_input,
                    button(text("Scan").size(11))
                        .padding([5, 11])
                        .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
                        .on_press(Message::RefreshProcesses),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                scrollable(proc_list)
                    .height(Length::Fill)
                    .style(obsidian_scrollable_style),
            ]
            .spacing(8)
            .height(Length::Fill),
        )
        .padding(12)
        .width(Length::Fill)
        .height(250)
        .style(card_box);

        scrollable(
            column![output_card, whitelist_card, proc_card]
                .spacing(10)
                .width(Length::Fill),
        )
        .height(Length::Fill)
        .style(obsidian_scrollable_style)
        .into()
    }

    fn view_activity(&self) -> Element<'_, Message> {
        let mut header = row![
            text("ROUTED FLOWS & LOGS").size(12).color(TEXT_MUTED),
            space::horizontal(),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if self.snapshot.diag_active {
            let mut rec_label = format!("REC {}", format_bytes(self.snapshot.diag_bytes_written));
            if self.snapshot.diag_dropped_events > 0 {
                rec_label.push_str(&format!(" ({} drop)", self.snapshot.diag_dropped_events));
            }
            header = header.push(
                container(
                    text(rec_label)
                        .font(MONO)
                        .size(10)
                        .color(ACCENT_RED),
                )
                .padding([3, 7])
                .style(badge_box(
                    iced::Color {
                        a: 0.14,
                        ..ACCENT_RED
                    },
                    ACCENT_RED,
                )),
            );
        }

        header = header
            .push(
                button(text("Open Log").size(11))
                    .padding([6, 11])
                    .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
                    .on_press(Message::OpenDiagLogFolder),
            )
            .push(
                button(text("Reset Stats & Clear").size(11))
                    .padding([6, 11])
                    .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
                    .on_press(Message::ResetStats),
            );

        let flow_cols = row![
            text("TIME").font(MONO).size(10).color(TEXT_MUTED).width(62),
            text("APP").font(MONO).size(10).color(TEXT_MUTED).width(140),
            text("PRO").font(MONO).size(10).color(TEXT_MUTED).width(36),
            text("POLICY").font(MONO).size(10).color(TEXT_MUTED).width(64),
            text("ADAPTER").font(MONO).size(10).color(TEXT_MUTED).width(135),
            text("DESTINATION").font(MONO).size(10).color(TEXT_MUTED).width(Length::Fill),
            text("DATA").font(MONO).size(10).color(TEXT_MUTED).width(70),
        ]
        .spacing(8);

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
                let adapter_col = series_color_for_name(self.config.accent, &f.adapter_name);
                flows = flows.push(
                    row![
                        container(
                            text(&f.timestamp)
                                .font(MONO)
                                .size(11)
                                .color(TEXT_MUTED)
                                .wrapping(text::Wrapping::None),
                        )
                        .width(62)
                        .clip(true),
                        container(
                            text(&f.process_name)
                                .font(MONO)
                                .size(11)
                                .wrapping(text::Wrapping::None),
                        )
                        .width(140)
                        .clip(true),
                        container(
                            text(f.proto)
                                .font(MONO)
                                .size(10)
                                .color(TEXT_MUTED)
                                .wrapping(text::Wrapping::None),
                        )
                        .width(36)
                        .clip(true),
                        container(
                            text(f.policy)
                                .font(MONO)
                                .size(11)
                                .color(policy_color)
                                .wrapping(text::Wrapping::None),
                        )
                        .width(64)
                        .clip(true),
                        container(
                            text(&f.adapter_name)
                                .font(MONO)
                                .size(11)
                                .color(adapter_col)
                                .wrapping(text::Wrapping::None),
                        )
                        .width(135)
                        .clip(true),
                        container(
                            text(&f.destination)
                                .font(MONO)
                                .size(11)
                                .wrapping(text::Wrapping::None),
                        )
                        .width(Length::Fill)
                        .clip(true),
                        container(
                            text(format_bytes(f.bytes_transferred))
                                .font(MONO)
                                .size(11)
                                .wrapping(text::Wrapping::None),
                        )
                        .width(70)
                        .clip(true),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                );
            }
        }

        let flows_card = container(
            column![
                text("RECENT FLOWS").size(11).color(TEXT_MUTED),
                flow_cols,
                scrollable(flows)
                    .height(Length::Fill)
                    .style(obsidian_scrollable_style),
            ]
            .spacing(6)
            .height(Length::Fill),
        )
        .padding(12)
        .width(Length::Fill)
        .height(Length::FillPortion(3))
        .style(card_box);

        let mut logs = column![].spacing(4);
        if self.snapshot.logs.is_empty() {
            logs = logs.push(
                text("No events logged yet.")
                    .size(12)
                    .color(TEXT_MUTED),
            );
        } else {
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
        }

        let logs_card = container(
            column![
                text("EVENT LOG").size(11).color(TEXT_MUTED),
                scrollable(logs)
                    .height(Length::Fill)
                    .style(obsidian_scrollable_style),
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

    fn view_settings_modal(&self) -> Element<'_, Message> {
        let accent = self.config.accent;
        let pal = accent_palette(accent);
        let exp = self.config.experimental;
        let sub_muted = !exp.enabled;
        let lan_bind = self.config.proxy_bind_addr == "0.0.0.0";

        let modal_header = row![
            text("SETTINGS").size(13).color(TEXT_PRIMARY),
            container(text(format!("v{CURRENT_VERSION}")).font(MONO).size(10))
                .padding([2, 7])
                .style(badge_box(pal.soft, pal.main)),
            space::horizontal(),
            button(text("Close").size(11))
                .padding([5, 11])
                .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
                .on_press(Message::CloseSettings),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut swatch_row = row![text("Accent Color").size(12).color(TEXT_SECONDARY)]
            .spacing(10)
            .align_y(Alignment::Center);
        for ac in AccentColor::all() {
            let dot = accent_palette(ac).main;
            swatch_row = swatch_row.push(
                button(space::horizontal())
                    .width(20)
                    .height(20)
                    .padding(0)
                    .style(accent_swatch_style(dot, accent == ac))
                    .on_press(Message::SetAccent(ac)),
            );
        }
        let appearance_card = container(
            column![
                text("APPEARANCE").size(11).color(TEXT_MUTED),
                swatch_row,
            ]
            .spacing(8),
        )
        .padding(11)
        .width(Length::Fill)
        .style(card_box);

        let mut diag_row = row![
            toggler(self.config.diagnostic_log)
                .label("Thorough Diagnostic Log (JSONL metadata)")
                .on_toggle(Message::ToggleDiagnosticLog)
                .style(obsidian_toggler_style(accent, false))
                .text_size(12)
                .size(16),
            space::horizontal(),
        ]
        .spacing(8)
        .align_y(Alignment::Center);
        if self.snapshot.diag_active {
            let mut rec_label = format!("REC {}", format_bytes(self.snapshot.diag_bytes_written));
            if self.snapshot.diag_dropped_events > 0 {
                rec_label.push_str(&format!(" ({} drop)", self.snapshot.diag_dropped_events));
            }
            diag_row = diag_row.push(
                container(text(rec_label).font(MONO).size(10).color(ACCENT_RED))
                    .padding([3, 7])
                    .style(badge_box(
                        iced::Color {
                            a: 0.14,
                            ..ACCENT_RED
                        },
                        ACCENT_RED,
                    )),
            );
        }
        diag_row = diag_row.push(
            button(text("Open Log").size(11))
                .padding([5, 10])
                .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
                .on_press(Message::OpenDiagLogFolder),
        );

        let general_card = container(
            column![
                text("GENERAL & NETWORKING").size(11).color(TEXT_MUTED),
                row![
                    toggler(self.config.minimize_to_tray)
                        .label("Close to Tray")
                        .on_toggle(Message::ToggleMinimizeToTray)
                        .style(obsidian_toggler_style(accent, false))
                        .text_size(12)
                        .size(16),
                    space::horizontal(),
                    toggler(self.config.set_system_proxy)
                        .label("Windows System Proxy")
                        .on_toggle(Message::ToggleSystemProxy)
                        .style(obsidian_toggler_style(accent, false))
                        .text_size(12)
                        .size(16),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                row![
                    toggler(self.config.block_quic_udp443)
                        .label("Force QUIC -> TCP (Browsers)")
                        .on_toggle(Message::ToggleBlockQuic)
                        .style(obsidian_toggler_style(accent, false))
                        .text_size(12)
                        .size(16),
                    space::horizontal(),
                    toggler(lan_bind)
                        .label("Allow LAN (0.0.0.0)")
                        .on_toggle(Message::ToggleProxyLan)
                        .style(obsidian_toggler_style(accent, false))
                        .text_size(12)
                        .size(16),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
                diag_row,
            ]
            .spacing(9),
        )
        .padding(11)
        .width(Length::Fill)
        .style(card_box);

        let mut exp_header = row![text("EXPERIMENTAL BOOSTS").size(11).color(TEXT_MUTED)]
            .spacing(8)
            .align_y(Alignment::Center);
        if sub_muted {
            exp_header = exp_header.push(
                container(text("STANDBY").font(MONO).size(9))
                    .padding([2, 6])
                    .style(badge_box(BG_ELEVATED, TEXT_MUTED)),
            );
        }
        exp_header = exp_header.push(space::horizontal()).push(
            toggler(exp.enabled)
                .label("Master Boost")
                .on_toggle(Message::ToggleExperimentalMaster)
                .style(obsidian_toggler_style(accent, false))
                .text_size(12)
                .size(16),
        );

        let exp_card = container(
            column![
                exp_header,
                toggler(exp.turbo_chunking)
                    .label("Turbo Chunking (256 KB + Slow-Chunk Killer)")
                    .on_toggle(Message::ToggleTurboChunking)
                    .style(obsidian_toggler_style(accent, sub_muted))
                    .text_size(12)
                    .size(16),
                toggler(exp.cdn_edge_scoring)
                    .label("Per-Operator CDN Edge Scoring")
                    .on_toggle(Message::ToggleCdnEdgeScoring)
                    .style(obsidian_toggler_style(accent, sub_muted))
                    .text_size(12)
                    .size(16),
                toggler(exp.tls_hello_split)
                    .label("TLS ClientHello Split (Port 443)")
                    .on_toggle(Message::ToggleTlsHelloSplit)
                    .style(obsidian_toggler_style(accent, sub_muted))
                    .text_size(12)
                    .size(16),
                toggler(exp.parallel_dns_race)
                    .label("Parallel DNS Racing (Carrier vs 1.1.1.1 / 8.8.8.8)")
                    .on_toggle(Message::ToggleParallelDnsRace)
                    .style(obsidian_toggler_style(accent, sub_muted))
                    .text_size(12)
                    .size(16),
            ]
            .spacing(8),
        )
        .padding(11)
        .width(Length::Fill)
        .style(card_box);

        let mut updates_col = column![
            row![
                text("UPDATES").size(11).color(TEXT_MUTED),
                space::horizontal(),
                text(format!("Installed: v{CURRENT_VERSION}"))
                    .font(MONO)
                    .size(10)
                    .color(TEXT_MUTED),
            ]
            .align_y(Alignment::Center),
        ]
        .spacing(7);

        let is_checking = matches!(self.update_state, UpdateState::Checking);
        let mut update_actions = row![].spacing(8).align_y(Alignment::Center);

        match &self.update_state {
            UpdateState::Checking => {
                updates_col = updates_col.push(
                    text("Checking GitHub Releases...")
                        .size(12)
                        .color(TEXT_SECONDARY),
                );
            }
            UpdateState::UpToDate(latest) => {
                updates_col = updates_col.push(
                    text(format!("You are on the latest release (v{latest})."))
                        .size(12)
                        .color(ACCENT_GREEN),
                );
            }
            UpdateState::Available(info) => {
                let date_tag = info
                    .published_at
                    .as_deref()
                    .map(|d| format!(" • {d}"))
                    .unwrap_or_default();
                updates_col = updates_col.push(
                    text(format!("Update available: {} ({}){date_tag}", info.name, info.tag_name))
                        .size(12)
                        .color(pal.main),
                );
                if let Some(ref notes) = info.notes_summary {
                    updates_col = updates_col.push(text(notes).size(11).color(TEXT_SECONDARY));
                }
                update_actions = update_actions.push(
                    button(text("Download Update").size(11))
                        .padding([6, 12])
                        .style(pill_button_style(pal.main, pal.on_main))
                        .on_press(Message::OpenUpdateUrl(info.html_url.clone())),
                );
            }
            UpdateState::Failed(err) => {
                updates_col = updates_col.push(
                    text(format!("Update check failed: {err}"))
                        .size(11)
                        .color(ACCENT_AMBER),
                );
            }
            UpdateState::Idle => {
                updates_col = updates_col.push(
                    text("Checks GitHub Releases automatically on startup.")
                        .size(11)
                        .color(TEXT_MUTED),
                );
            }
        }

        let check_btn = button(
            text(if is_checking {
                "Checking..."
            } else {
                "Check for Updates"
            })
            .size(11),
        )
        .padding([6, 12])
        .style(pill_button_style(BG_ELEVATED, TEXT_PRIMARY))
        .on_press_maybe((!is_checking).then_some(Message::CheckForUpdates));

        update_actions = update_actions.push(check_btn);
        updates_col = updates_col.push(update_actions);

        let updates_card = container(updates_col)
            .padding(11)
            .width(Length::Fill)
            .style(card_box);

        let modal_card = container(
            column![
                modal_header,
                scrollable(
                    column![appearance_card, general_card, exp_card, updates_card]
                        .spacing(10)
                        .width(Length::Fill),
                )
                .height(Length::Shrink)
                .style(obsidian_scrollable_style),
            ]
            .spacing(12),
        )
        .width(540)
        .max_height(560)
        .padding(16)
        .style(modal_card_box(accent));

        let backdrop = mouse_area(
            container(space::horizontal())
                .width(Length::Fill)
                .height(Length::Fill)
                .style(modal_backdrop_box),
        )
        .on_press(Message::CloseSettings);

        stack![backdrop, center(opaque(modal_card)).padding(20)]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }
}
