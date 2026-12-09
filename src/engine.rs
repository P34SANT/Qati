use crate::adapter::{discover_adapters, is_elevated, AdapterInfo, NetworkWatcher};
use crate::config::{AccentColor, AdapterPref, ExperimentalConfig, OutputMode, QatiConfig, SchedulerMode};
use crate::egress::{probe_adapter_conga, PinnedDnsResolver};
use crate::process::{list_running_processes, ProcessResolver, RunningProcess};
use crate::proxy::ProxyServer;
use crate::scheduler::Scheduler;
use crate::sysproxy::SysProxyGuard;
use crate::telemetry::{LogLevel, TelemetryHub, TelemetrySnapshot};
use crate::vpn::VpnServer;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch, Notify};

#[derive(Debug, Clone)]
pub enum EngineCommand {
    Start,
    Stop,
    RefreshAdapters,
    TestAdapters,
    SetOutputMode(OutputMode),
    SetSchedulerMode(SchedulerMode),
    SetAccent(AccentColor),
    SetExperimental(ExperimentalConfig),
    SetForceIpv4Dns(bool),
    SetAdapterEnabled { name: String, enabled: bool },
    SetAdapterWeight { name: String, weight: u32 },
    SetAdapterPrimary { name: String },
    SetAdapterCap { name: String, cap_mb: Option<u64> },
    SetWhitelist(Vec<String>),
    AddWhitelist(String),
    RemoveWhitelist(String),
    SetProxyPort(u16),
    SetProxyLanBind(bool),
    SetSystemProxy(bool),
    SetMinimizeToTray(bool),
    ResetStats,
    Shutdown,
}

struct ManagedRuntime(Option<tokio::runtime::Runtime>);

impl Drop for ManagedRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                std::thread::spawn(move || rt.shutdown_background());
            } else {
                drop(rt);
            }
        }
    }
}

#[derive(Clone)]
pub struct EngineHandle {
    cmd_tx: mpsc::UnboundedSender<EngineCommand>,
    config: Arc<RwLock<QatiConfig>>,
    scheduler: Arc<Scheduler>,
    dns: Arc<PinnedDnsResolver>,
    telemetry: Arc<TelemetryHub>,
    running: Arc<AtomicBool>,
    vpn_active: Arc<AtomicBool>,
    proxy_active: Arc<AtomicBool>,
    is_elevated: bool,
    runtime: Arc<Mutex<Option<ManagedRuntime>>>,
}

impl EngineHandle {
    pub fn spawn() -> Self {
        Self::spawn_with_config(QatiConfig::load(), true)
    }

    pub fn spawn_with_config(initial_cfg: QatiConfig, persist: bool) -> Self {
        let config = Arc::new(RwLock::new(initial_cfg.clone()));
        let scheduler = Scheduler::new(initial_cfg.scheduler_mode);
        let telemetry = TelemetryHub::new();
        let resolver = Arc::new(ProcessResolver::new());
        let dns = PinnedDnsResolver::new();
        let elevated = is_elevated();

        let adapters = discover_adapters();
        scheduler.sync_adapters(&adapters, &initial_cfg.adapter_prefs);
        telemetry.push_log(
            LogLevel::Info,
            format!(
                "Qati initialized (elevated={elevated}, {} adapters detected)",
                adapters.len()
            ),
        );

        let running = Arc::new(AtomicBool::new(false));
        let vpn_active = Arc::new(AtomicBool::new(false));
        let proxy_active = Arc::new(AtomicBool::new(false));

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("qati-engine")
            .build()
            .expect("failed to build Tokio runtime");

        let cfg_clone = config.clone();
        let sched_clone = scheduler.clone();
        let dns_clone = dns.clone();
        let tel_clone = telemetry.clone();
        let run_clone = running.clone();
        let vpn_clone = vpn_active.clone();
        let proxy_clone = proxy_active.clone();

        rt.spawn(async move {
            run_orchestrator(
                cmd_rx,
                cfg_clone,
                sched_clone,
                resolver,
                dns_clone,
                tel_clone,
                run_clone,
                vpn_clone,
                proxy_clone,
                elevated,
                persist,
            )
            .await;
        });

        Self {
            cmd_tx,
            config,
            scheduler,
            dns,
            telemetry,
            running,
            vpn_active,
            proxy_active,
            is_elevated: elevated,
            runtime: Arc::new(Mutex::new(Some(ManagedRuntime(Some(rt))))),
        }
    }

    pub fn scheduler(&self) -> Arc<Scheduler> {
        self.scheduler.clone()
    }

    pub fn dns(&self) -> Arc<PinnedDnsResolver> {
        self.dns.clone()
    }

    pub fn telemetry(&self) -> Arc<TelemetryHub> {
        self.telemetry.clone()
    }

    pub fn send(&self, cmd: EngineCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn config(&self) -> QatiConfig {
        self.config.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Relaxed)
    }

    pub fn running_processes(&self) -> Vec<RunningProcess> {
        list_running_processes()
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let (
            adapters,
            total_rx_bps,
            total_tx_bps,
            total_peak_rx_bps,
            total_rx_bytes,
            total_tx_bytes,
            total_active_conns,
            total_rx_history,
            total_tx_history,
        ) = self.scheduler.snapshot_adapters();

        let (combined_flows, bypassed_flows) = self.telemetry.flow_counts();

        TelemetrySnapshot {
            running: self.running.load(Relaxed),
            vpn_active: self.vpn_active.load(Relaxed),
            proxy_active: self.proxy_active.load(Relaxed),
            is_elevated: self.is_elevated,
            status_message: self.telemetry.status(),
            total_rx_bps,
            total_tx_bps,
            total_peak_rx_bps,
            total_rx_bytes,
            total_tx_bytes,
            total_active_conns,
            total_rx_history,
            total_tx_history,
            combined_flows,
            bypassed_flows,
            adapters,
            app_speeds: self.telemetry.app_speeds(),
            recent_flows: self.telemetry.recent_flows(),
            logs: self.telemetry.logs(),
        }
    }

    pub fn shutdown_blocking(&self) {
        let _ = self.cmd_tx.send(EngineCommand::Shutdown);
        if let Ok(mut guard) = self.runtime.lock() {
            if let Some(mut managed) = guard.take() {
                if let Some(rt) = managed.0.take() {
                    if tokio::runtime::Handle::try_current().is_ok() {
                        let _ = std::thread::spawn(move || {
                            rt.shutdown_timeout(Duration::from_secs(2));
                        })
                        .join();
                    } else {
                        rt.shutdown_timeout(Duration::from_secs(2));
                    }
                }
            }
        }
    }
}

struct ActiveSession {
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    sysproxy: SysProxyGuard,
}

impl ActiveSession {
    async fn stop(mut self, telemetry: &TelemetryHub) {
        let _ = self.shutdown_tx.send(true);
        self.sysproxy.restore();
        for task in self.tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_millis(1200), task).await;
        }
        telemetry.push_log(LogLevel::Info, "Engine stopped cleanly");
    }
}

async fn run_orchestrator(
    mut cmd_rx: mpsc::UnboundedReceiver<EngineCommand>,
    config: Arc<RwLock<QatiConfig>>,
    scheduler: Arc<Scheduler>,
    resolver: Arc<ProcessResolver>,
    dns: Arc<PinnedDnsResolver>,
    telemetry: Arc<TelemetryHub>,
    running: Arc<AtomicBool>,
    vpn_active: Arc<AtomicBool>,
    proxy_active: Arc<AtomicBool>,
    elevated: bool,
    persist: bool,
) {
    let notify = Arc::new(Notify::new());
    let _watcher = NetworkWatcher::start(notify.clone());

    let mut active: Option<ActiveSession> = None;
    let mut metrics_tick = tokio::time::interval(Duration::from_millis(250));
    let mut last_tick = Instant::now();

    loop {
        tokio::select! {
            _ = metrics_tick.tick() => {
                let now = Instant::now();
                let elapsed = (now - last_tick).as_secs_f64();
                last_tick = now;
                scheduler.tick_metrics(elapsed);
                telemetry.tick_app_metrics(elapsed);
            }
            _ = _watcher.wait_change() => {
                let adapters = discover_adapters();
                let prefs = config.read().map(|g| g.adapter_prefs.clone()).unwrap_or_default();
                scheduler.sync_adapters(&adapters, &prefs);
                telemetry.push_log(
                    LogLevel::Info,
                    format!("Network change detected: {} active adapters", adapters.len()),
                );
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                match cmd {
                    EngineCommand::Start => {
                        if active.is_some() {
                            continue;
                        }
                        let adapters = discover_adapters();
                        let cfg_snap = config.read().map(|g| g.clone()).unwrap_or_default();
                        scheduler.sync_adapters(&adapters, &cfg_snap.adapter_prefs);

                        let enabled_count = scheduler
                            .all_links()
                            .iter()
                            .filter(|l| l.enabled.load(Relaxed))
                            .count();
                        if enabled_count == 0 {
                            telemetry.push_log(LogLevel::Warn, "Cannot start: no enabled internet adapters");
                            telemetry.set_status("No enabled adapters — enable at least one adapter");
                            continue;
                        }

                        if cfg_snap.output_mode.uses_vpn() && !elevated {
                            telemetry.push_log(
                                LogLevel::Error,
                                "Wintun VPN requires Administrator privileges (relaunch as Admin or use Proxy Only)",
                            );
                            telemetry.set_status("VPN requires Administrator privileges");
                            continue;
                        }

                        active = Some(
                            start_session(
                                &cfg_snap,
                                &config,
                                &scheduler,
                                &resolver,
                                &dns,
                                &telemetry,
                                &running,
                                &vpn_active,
                                &proxy_active,
                            )
                            .await,
                        );
                    }
                    EngineCommand::Stop => {
                        if let Some(sess) = active.take() {
                            sess.stop(&telemetry).await;
                        }
                        running.store(false, Relaxed);
                        vpn_active.store(false, Relaxed);
                        proxy_active.store(false, Relaxed);
                        telemetry.set_status("Stopped — normal Windows routing restored");
                    }
                    EngineCommand::RefreshAdapters => {
                        let adapters = discover_adapters();
                        let prefs = config.read().map(|g| g.adapter_prefs.clone()).unwrap_or_default();
                        scheduler.sync_adapters(&adapters, &prefs);
                        telemetry.push_log(
                            LogLevel::Info,
                            format!("Refreshed adapters: {} detected", adapters.len()),
                        );
                    }
                    EngineCommand::TestAdapters => {
                        let links = scheduler.all_links();
                        telemetry.push_log(
                            LogLevel::Info,
                            format!("Probing {} adapter(s)...", links.len()),
                        );
                        for link in links {
                            let tel = telemetry.clone();
                            let sched = scheduler.clone();
                            link.set_probe_status(Some("Testing...".to_string()));
                            tokio::spawn(async move {
                                match crate::egress::probe_adapter(
                                    &link.info,
                                    Duration::from_secs(4),
                                )
                                .await
                                {
                                    Ok(rtt) => {
                                        sched.record_connect_success(&link, rtt);
                                        let msg = format!("OK ({rtt} ms)");
                                        link.set_probe_status(Some(msg.clone()));
                                        tel.push_log(
                                            LogLevel::Info,
                                            format!(
                                                "Probe [{} {}]: {msg}",
                                                link.info.friendly_name, link.info.ipv4
                                            ),
                                        );
                                    }
                                    Err(err) => {
                                        let msg = format!("FAIL: {err}");
                                        link.set_probe_status(Some(msg.clone()));
                                        tel.push_log(
                                            LogLevel::Warn,
                                            format!(
                                                "Probe [{} {}]: {msg}",
                                                link.info.friendly_name, link.info.ipv4
                                            ),
                                        );
                                    }
                                }
                            });
                        }
                    }
                    EngineCommand::SetOutputMode(mode) => {
                        let prev_mode = config.read().map(|g| g.output_mode).unwrap_or_default();
                        let same_transports = prev_mode.uses_vpn() == mode.uses_vpn()
                            && prev_mode.uses_proxy() == mode.uses_proxy();
                        let was_running = active.is_some();

                        if !same_transports {
                            if let Some(sess) = active.take() {
                                sess.stop(&telemetry).await;
                                running.store(false, Relaxed);
                                vpn_active.store(false, Relaxed);
                                proxy_active.store(false, Relaxed);
                            }
                        }

                        if let Ok(mut g) = config.write() {
                            g.output_mode = mode;
                            if persist {
                                let _ = g.save();
                            }
                        }
                        telemetry.push_log(LogLevel::Info, format!("Output mode set to {}", mode.title()));
                        if was_running {
                            if same_transports {
                                telemetry.set_status(format!("Running — {}", mode.title()));
                            } else {
                                let cfg_snap = config.read().map(|g| g.clone()).unwrap_or_default();
                                if !(cfg_snap.output_mode.uses_vpn() && !elevated) {
                                    active = Some(
                                        start_session(
                                            &cfg_snap,
                                            &config,
                                            &scheduler,
                                            &resolver,
                                            &dns,
                                            &telemetry,
                                            &running,
                                            &vpn_active,
                                            &proxy_active,
                                        )
                                        .await,
                                    );
                                }
                            }
                        }
                    }
                    EngineCommand::SetSchedulerMode(mode) => {
                        scheduler.set_mode(mode);
                        if let Ok(mut g) = config.write() {
                            g.scheduler_mode = mode;
                            if persist {
                                let _ = g.save();
                            }
                        }
                        telemetry.push_log(LogLevel::Info, format!("Scheduler set to {}", mode.title()));
                    }
                    EngineCommand::SetAccent(accent) => {
                        if let Ok(mut g) = config.write() {
                            g.accent = accent;
                            if persist {
                                let _ = g.save();
                            }
                        }
                    }
                    EngineCommand::SetExperimental(exp) => {
                        let prev_enabled = config
                            .read()
                            .map(|g| g.experimental.enabled)
                            .unwrap_or(false);
                        if let Ok(mut g) = config.write() {
                            g.experimental = exp;
                            if persist {
                                let _ = g.save();
                            }
                        }
                        if prev_enabled != exp.enabled {
                            telemetry.push_log(
                                LogLevel::Info,
                                format!(
                                    "Experimental Boosts {}",
                                    if exp.enabled { "ENABLED" } else { "DISABLED" }
                                ),
                            );
                        }
                    }
                    EngineCommand::SetForceIpv4Dns(v) => {
                        if let Ok(mut g) = config.write() {
                            g.force_ipv4_dns = v;
                            if persist {
                                let _ = g.save();
                            }
                        }
                        telemetry.push_log(
                            LogLevel::Info,
                            format!("Force IPv4 DNS (block IPv6 bypass) = {v}"),
                        );
                    }
                    EngineCommand::SetAdapterEnabled { name, enabled } => {
                        update_adapter_pref(&config, &scheduler, &name, persist, |p| p.enabled = enabled);
                    }
                    EngineCommand::SetAdapterWeight { name, weight } => {
                        update_adapter_pref(&config, &scheduler, &name, persist, |p| {
                            p.weight = weight.clamp(1, 10);
                        });
                    }
                    EngineCommand::SetAdapterPrimary { name } => {
                        if let Ok(mut g) = config.write() {
                            let adapters = scheduler
                                .all_links()
                                .into_iter()
                                .map(|l| l.info.clone())
                                .collect::<Vec<_>>();
                            for a in &adapters {
                                let entry = g
                                    .adapter_prefs
                                    .entry(a.friendly_name.clone())
                                    .or_insert_with(|| AdapterPref {
                                        enabled: !a.kind.is_virtual(),
                                        weight: 5,
                                        is_primary: false,
                                        data_cap_mb: None,
                                    });
                                entry.is_primary = a.friendly_name == name;
                                if entry.is_primary {
                                    entry.enabled = true;
                                }
                            }
                            if persist {
                                let _ = g.save();
                            }
                            scheduler.sync_adapters(&adapters, &g.adapter_prefs);
                        }
                        telemetry.push_log(LogLevel::Info, format!("Primary adapter set to {name}"));
                    }
                    EngineCommand::SetAdapterCap { name, cap_mb } => {
                        update_adapter_pref(&config, &scheduler, &name, persist, |p| {
                            p.data_cap_mb = cap_mb.filter(|&c| c > 0);
                        });
                    }
                    EngineCommand::SetWhitelist(list) => {
                        if let Ok(mut g) = config.write() {
                            g.whitelist = list;
                            if persist {
                                let _ = g.save();
                            }
                        }
                    }
                    EngineCommand::AddWhitelist(entry) => {
                        if let Some(norm) = QatiConfig::normalize_whitelist_entry(&entry) {
                            if let Ok(mut g) = config.write() {
                                if !g.whitelist.iter().any(|w| w.eq_ignore_ascii_case(&norm)) {
                                    g.whitelist.push(norm.clone());
                                    if persist {
                                        let _ = g.save();
                                    }
                                    telemetry.push_log(LogLevel::Info, format!("Whitelisted {norm}"));
                                }
                            }
                        }
                    }
                    EngineCommand::RemoveWhitelist(entry) => {
                        if let Ok(mut g) = config.write() {
                            g.whitelist.retain(|w| !w.eq_ignore_ascii_case(&entry));
                            if persist {
                                let _ = g.save();
                            }
                        }
                    }
                    EngineCommand::SetProxyPort(port) => {
                        if let Ok(mut g) = config.write() {
                            g.proxy_port = port.max(1);
                            if persist {
                                let _ = g.save();
                            }
                        }
                    }
                    EngineCommand::SetProxyLanBind(lan) => {
                        if let Ok(mut g) = config.write() {
                            g.proxy_bind_addr = if lan {
                                "0.0.0.0".to_string()
                            } else {
                                "127.0.0.1".to_string()
                            };
                            if persist {
                                let _ = g.save();
                            }
                        }
                    }
                    EngineCommand::SetSystemProxy(enable) => {
                        if let Ok(mut g) = config.write() {
                            g.set_system_proxy = enable;
                            if persist {
                                let _ = g.save();
                            }
                        }
                        if let Some(sess) = active.as_mut() {
                            if enable && proxy_active.load(Relaxed) {
                                let port = config.read().map(|g| g.proxy_port).unwrap_or(1080);
                                let _ = sess.sysproxy.enable("127.0.0.1", port);
                            } else {
                                sess.sysproxy.restore();
                            }
                        }
                    }
                    EngineCommand::SetMinimizeToTray(v) => {
                        if let Ok(mut g) = config.write() {
                            g.minimize_to_tray = v;
                            if persist {
                                let _ = g.save();
                            }
                        }
                    }
                    EngineCommand::ResetStats => {
                        scheduler.reset_stats();
                        telemetry.clear_activity();
                    }
                    EngineCommand::Shutdown => {
                        if let Some(sess) = active.take() {
                            sess.stop(&telemetry).await;
                        }
                        running.store(false, Relaxed);
                        vpn_active.store(false, Relaxed);
                        proxy_active.store(false, Relaxed);
                        break;
                    }
                }
            }
        }
    }
}

fn update_adapter_pref(
    config: &Arc<RwLock<QatiConfig>>,
    scheduler: &Arc<Scheduler>,
    name: &str,
    persist: bool,
    mutate: impl FnOnce(&mut AdapterPref),
) {
    if let Ok(mut g) = config.write() {
        let adapters = scheduler
            .all_links()
            .into_iter()
            .map(|l| l.info.clone())
            .collect::<Vec<_>>();
        let default_enabled = adapters
            .iter()
            .find(|a| a.friendly_name == name)
            .map(|a| !a.kind.is_virtual())
            .unwrap_or(true);
        let entry = g
            .adapter_prefs
            .entry(name.to_string())
            .or_insert_with(|| AdapterPref {
                enabled: default_enabled,
                weight: 5,
                is_primary: false,
                data_cap_mb: None,
            });
        mutate(entry);
        if persist {
            let _ = g.save();
        }
        scheduler.sync_adapters(&adapters, &g.adapter_prefs);
    }
}

async fn start_session(
    cfg: &QatiConfig,
    config_arc: &Arc<RwLock<QatiConfig>>,
    scheduler: &Arc<Scheduler>,
    resolver: &Arc<ProcessResolver>,
    dns: &Arc<PinnedDnsResolver>,
    telemetry: &Arc<TelemetryHub>,
    running: &Arc<AtomicBool>,
    vpn_active: &Arc<AtomicBool>,
    proxy_active: &Arc<AtomicBool>,
) -> ActiveSession {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::new();
    let mut sysproxy = SysProxyGuard::new();

    running.store(true, Relaxed);
    vpn_active.store(false, Relaxed);
    proxy_active.store(false, Relaxed);

    if cfg.output_mode.uses_vpn() {
        vpn_active.store(true, Relaxed);
        let c = config_arc.clone();
        let s = scheduler.clone();
        let r = resolver.clone();
        let d = dns.clone();
        let t = telemetry.clone();
        let rx = shutdown_rx.clone();
        let vpn_flag = vpn_active.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(e) = VpnServer::run(c, s, r, d, t.clone(), rx).await {
                vpn_flag.store(false, Relaxed);
                t.push_log(LogLevel::Error, format!("VPN exited with error: {e}"));
                t.set_status(format!("VPN error: {e}"));
            }
        }));
    }

    if cfg.output_mode.uses_proxy() {
        proxy_active.store(true, Relaxed);
        let bind = cfg.proxy_bind_addr.clone();
        let port = cfg.proxy_port;
        let c = config_arc.clone();
        let s = scheduler.clone();
        let d = dns.clone();
        let t = telemetry.clone();
        let rx = shutdown_rx.clone();
        let race = Duration::from_millis(cfg.race_delay_ms);
        let conn_to = Duration::from_millis(cfg.connect_timeout_ms);
        let proxy_flag = proxy_active.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(e) = ProxyServer::run(bind, port, c, s, d, t.clone(), race, conn_to, rx).await
            {
                proxy_flag.store(false, Relaxed);
                t.push_log(LogLevel::Error, format!("Proxy error: {e}"));
            }
        }));

        if cfg.set_system_proxy {
            if let Err(e) = sysproxy.enable("127.0.0.1", cfg.proxy_port) {
                telemetry.push_log(LogLevel::Warn, format!("Failed to set Windows System Proxy: {e}"));
            } else {
                telemetry.push_log(
                    LogLevel::Info,
                    format!("Windows System Proxy set to 127.0.0.1:{}", cfg.proxy_port),
                );
            }
        }
    }

    // CONGA 1.5s live queue-pressure probe: continuously detects 4G tower bufferbloat.
    let conga_sched = scheduler.clone();
    let mut conga_rx = shutdown_rx.clone();
    tasks.push(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(1500));
        loop {
            tokio::select! {
                _ = conga_rx.changed() => {
                    if *conga_rx.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => {
                    let links = conga_sched.all_links();
                    for link in links {
                        if !link.enabled.load(Relaxed) || link.is_cap_reached() {
                            continue;
                        }
                        let sched = conga_sched.clone();
                        tokio::spawn(async move {
                            if let Some(rtt) = probe_adapter_conga(&link.info, Duration::from_millis(1200)).await {
                                sched.record_connect_success(&link, rtt);
                            }
                        });
                    }
                }
            }
        }
    }));

    telemetry.set_status(format!("Running — {}", cfg.output_mode.title()));
    ActiveSession {
        shutdown_tx,
        tasks,
        sysproxy,
    }
}

pub fn print_diagnostics_and_exit() -> Vec<AdapterInfo> {
    let adapters = discover_adapters();
    println!("Qati Diagnostics (elevated={}):", is_elevated());
    println!("Detected {} routable IPv4 adapters:", adapters.len());
    for a in &adapters {
        println!(
            "  [{}] {} | ip={} | gw={} | metric={} | speed={} Mbps | if_index={} | {}",
            a.kind.label(),
            a.friendly_name,
            a.ipv4,
            a.gateway
                .map(|g| g.to_string())
                .unwrap_or_else(|| "-".to_string()),
            a.metric,
            a.link_speed_mbps,
            a.if_index,
            a.description
        );
    }
    let procs = list_running_processes();
    println!("Running unique processes: {}", procs.len());
    for p in procs.iter().take(15) {
        println!("  {} (pid {})", p.exe_name, p.pid);
    }
    adapters
}
