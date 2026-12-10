use crate::adapter::{discover_adapters, is_elevated, AdapterInfo, NetworkWatcher};
use crate::config::{AccentColor, AdapterPref, ExperimentalConfig, OutputMode, QatiConfig, SchedulerMode};
use crate::egress::{probe_adapter_conga, PinnedDnsResolver};
use crate::process::{list_running_processes, ProcessResolver, RunningProcess};
use crate::proxy::ProxyServer;
use crate::scheduler::Scheduler;
use crate::sysproxy::{cleanup_orphan_sysproxy, SysProxyGuard};
use crate::telemetry::{LogLevel, TelemetryHub, TelemetrySnapshot};
use crate::vpn::VpnServer;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch, Notify};

#[derive(Debug)]
pub enum EngineCommand {
    Start,
    StartReady(oneshot::Sender<io::Result<Option<SocketAddr>>>),
    Stop,
    RefreshAdapters,
    TestAdapters,
    SetOutputMode(OutputMode),
    SetSchedulerMode(SchedulerMode),
    SetAccent(AccentColor),
    SetExperimental(ExperimentalConfig),
    SetForceIpv4Dns(bool),
    SetBlockQuicUdp443(bool),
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
                std::thread::spawn(move || rt.shutdown_timeout(Duration::from_millis(1500)));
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
    config_version: Arc<AtomicU64>,
    actual_proxy_addr: Arc<RwLock<Option<SocketAddr>>>,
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
        let config_version = Arc::new(AtomicU64::new(1));
        let actual_proxy_addr = Arc::new(RwLock::new(None));
        let scheduler = Scheduler::new(initial_cfg.scheduler_mode);
        let telemetry = TelemetryHub::new();
        if persist {
            if let Some(dir) = QatiConfig::config_path().parent() {
                telemetry.enable_file_log(dir.join("qati-last.log"));
            }
        }
        let resolver = Arc::new(ProcessResolver::new());
        let dns = PinnedDnsResolver::new();
        let elevated = is_elevated();

        if cleanup_orphan_sysproxy() {
            telemetry.push_log(
                LogLevel::Warn,
                "Restored orphaned Windows System Proxy settings from previous unclean exit",
            );
        }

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
        let cfg_ver_clone = config_version.clone();
        let proxy_addr_clone = actual_proxy_addr.clone();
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
                cfg_ver_clone,
                proxy_addr_clone,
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
            config_version,
            actual_proxy_addr,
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

    pub fn config_version(&self) -> u64 {
        self.config_version.load(Relaxed)
    }

    pub fn actual_proxy_addr(&self) -> Option<SocketAddr> {
        self.actual_proxy_addr.read().ok().and_then(|g| *g)
    }

    /// Reads the hot-path dial parameters without cloning the full `QatiConfig` HashMap/Vecs.
    pub fn dial_params(&self) -> (Duration, Duration, bool, bool) {
        self.config
            .read()
            .map(|g| {
                (
                    Duration::from_millis(g.race_delay_ms),
                    Duration::from_millis(g.connect_timeout_ms),
                    g.experimental.use_parallel_dns_race(),
                    g.experimental.use_cdn_edge_scoring(),
                )
            })
            .unwrap_or((Duration::from_millis(300), Duration::from_secs(4), false, false))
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
        self.snapshot_ui(true)
    }

    /// Lightweight UI snapshot that skips cloning 100 flows + 200 log entries when the
    /// user is not viewing the Activity & Logs tab.
    pub fn snapshot_ui(&self, include_activity: bool) -> TelemetrySnapshot {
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
        let bottleneck_status = self.scheduler.autopilot().diagnosis();

        TelemetrySnapshot {
            running: self.running.load(Relaxed),
            vpn_active: self.vpn_active.load(Relaxed),
            proxy_active: self.proxy_active.load(Relaxed),
            is_elevated: self.is_elevated,
            status_message: self.telemetry.status(),
            bottleneck_status,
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
            recent_flows: if include_activity {
                self.telemetry.recent_flows_limited(45)
            } else {
                Vec::new()
            },
            logs: if include_activity {
                self.telemetry.logs_limited(60)
            } else {
                Vec::new()
            },
        }
    }

    pub fn shutdown_blocking(&self) {
        let _ = self.cmd_tx.send(EngineCommand::Shutdown);
        if let Ok(mut guard) = self.runtime.lock() {
            if let Some(mut managed) = guard.take() {
                if let Some(rt) = managed.0.take() {
                    if tokio::runtime::Handle::try_current().is_ok() {
                        let _ = std::thread::spawn(move || {
                            rt.shutdown_timeout(Duration::from_millis(2500));
                        })
                        .join();
                    } else {
                        rt.shutdown_timeout(Duration::from_millis(2500));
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
    async fn stop(mut self, telemetry: &TelemetryHub, actual_proxy_addr: &Arc<RwLock<Option<SocketAddr>>>) {
        let _ = self.shutdown_tx.send(true);
        self.sysproxy.restore();
        if let Ok(mut g) = actual_proxy_addr.write() {
            *g = None;
        }
        // Await all session tasks concurrently under a single shared 1.2s deadline, then abort stragglers.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
        for mut task in self.tasks.drain(..) {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                task.abort();
            } else if tokio::time::timeout(rem, &mut task).await.is_err() {
                task.abort();
            }
        }
        telemetry.push_log(LogLevel::Info, "Engine stopped cleanly");
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_orchestrator(
    mut cmd_rx: mpsc::UnboundedReceiver<EngineCommand>,
    config: Arc<RwLock<QatiConfig>>,
    config_version: Arc<AtomicU64>,
    actual_proxy_addr: Arc<RwLock<Option<SocketAddr>>>,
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
    let mut conga_tick = tokio::time::interval(Duration::from_millis(1500));
    conga_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_tick = Instant::now();

    loop {
        tokio::select! {
            _ = metrics_tick.tick() => {
                let now = Instant::now();
                let elapsed = (now - last_tick).as_secs_f64();
                last_tick = now;
                scheduler.tick_metrics(elapsed);
                telemetry.tick_app_metrics(elapsed);
                if active.as_ref().is_some_and(|s| s.tasks.iter().all(|t| t.is_finished())) {
                    if let Some(sess) = active.take() {
                        sess.stop(&telemetry, &actual_proxy_addr).await;
                    }
                    running.store(false, Relaxed);
                    vpn_active.store(false, Relaxed);
                    proxy_active.store(false, Relaxed);
                }
            }
            _ = conga_tick.tick() => {
                // Run CONGA probes whenever the engine is started OR an embedded caller
                // has active direct `dial_tcp` connections.
                let links = scheduler.all_links();
                let should_probe = active.is_some()
                    || links.iter().any(|l| l.active_conns.load(Relaxed) > 0);
                if should_probe {
                    for link in links {
                        if !link.enabled.load(Relaxed) || link.is_cap_reached() || link.info.if_index == 0 {
                            continue;
                        }
                        let sched = scheduler.clone();
                        tokio::spawn(async move {
                            if let Some(rtt) = probe_adapter_conga(&link.info, Duration::from_millis(1200)).await {
                                sched.record_probe_rtt(&link, rtt);
                            } else {
                                sched.autopilot().record_probe_failure(&link);
                            }
                        });
                    }
                }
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
                        if active.as_ref().is_some_and(|s| s.tasks.iter().all(|t| t.is_finished())) {
                            if let Some(sess) = active.take() {
                                sess.stop(&telemetry, &actual_proxy_addr).await;
                            }
                            running.store(false, Relaxed);
                            vpn_active.store(false, Relaxed);
                            proxy_active.store(false, Relaxed);
                        }
                        if active.is_some() {
                            continue;
                        }
                        match try_start_session(
                            &config,
                            &actual_proxy_addr,
                            &scheduler,
                            &resolver,
                            &dns,
                            &telemetry,
                            &running,
                            &vpn_active,
                            &proxy_active,
                            elevated,
                        )
                        .await
                        {
                            Ok((sess, _)) => active = Some(sess),
                            Err(_) => {}
                        }
                    }
                    EngineCommand::StartReady(reply) => {
                        if active.as_ref().is_some_and(|s| s.tasks.iter().all(|t| t.is_finished())) {
                            if let Some(sess) = active.take() {
                                sess.stop(&telemetry, &actual_proxy_addr).await;
                            }
                            running.store(false, Relaxed);
                            vpn_active.store(false, Relaxed);
                            proxy_active.store(false, Relaxed);
                        }
                        if active.is_some() {
                            let _ = reply.send(Ok(actual_proxy_addr.read().ok().and_then(|g| *g)));
                            continue;
                        }
                        match try_start_session(
                            &config,
                            &actual_proxy_addr,
                            &scheduler,
                            &resolver,
                            &dns,
                            &telemetry,
                            &running,
                            &vpn_active,
                            &proxy_active,
                            elevated,
                        )
                        .await
                        {
                            Ok((sess, bound)) => {
                                active = Some(sess);
                                let _ = reply.send(Ok(bound));
                            }
                            Err(e) => {
                                let _ = reply.send(Err(e));
                            }
                        }
                    }
                    EngineCommand::Stop => {
                        if let Some(sess) = active.take() {
                            sess.stop(&telemetry, &actual_proxy_addr).await;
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
                                sess.stop(&telemetry, &actual_proxy_addr).await;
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
                        config_version.fetch_add(1, Relaxed);
                        telemetry.push_log(LogLevel::Info, format!("Output mode set to {}", mode.title()));
                        if was_running {
                            if same_transports {
                                telemetry.set_status(format!("Running — {}", mode.title()));
                            } else if let Ok((sess, _)) = try_start_session(
                                &config,
                                &actual_proxy_addr,
                                &scheduler,
                                &resolver,
                                &dns,
                                &telemetry,
                                &running,
                                &vpn_active,
                                &proxy_active,
                                elevated,
                            )
                            .await
                            {
                                active = Some(sess);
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
                        config_version.fetch_add(1, Relaxed);
                        telemetry.push_log(LogLevel::Info, format!("Scheduler set to {}", mode.title()));
                    }
                    EngineCommand::SetAccent(accent) => {
                        if let Ok(mut g) = config.write() {
                            g.accent = accent;
                            if persist {
                                let _ = g.save();
                            }
                        }
                        config_version.fetch_add(1, Relaxed);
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
                        config_version.fetch_add(1, Relaxed);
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
                        config_version.fetch_add(1, Relaxed);
                        telemetry.push_log(
                            LogLevel::Info,
                            format!("Force IPv4 DNS (block IPv6 bypass) = {v}"),
                        );
                    }
                    EngineCommand::SetBlockQuicUdp443(v) => {
                        if let Ok(mut g) = config.write() {
                            g.block_quic_udp443 = v;
                            if persist {
                                let _ = g.save();
                            }
                        }
                        config_version.fetch_add(1, Relaxed);
                        telemetry.push_log(
                            LogLevel::Info,
                            format!("Force HTTP/3 (QUIC UDP/443) -> TCP = {v}"),
                        );
                    }
                    EngineCommand::SetAdapterEnabled { name, enabled } => {
                        update_adapter_pref(&config, &config_version, &scheduler, &name, persist, |p| p.enabled = enabled);
                    }
                    EngineCommand::SetAdapterWeight { name, weight } => {
                        update_adapter_pref(&config, &config_version, &scheduler, &name, persist, |p| {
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
                        config_version.fetch_add(1, Relaxed);
                        telemetry.push_log(LogLevel::Info, format!("Primary adapter set to {name}"));
                    }
                    EngineCommand::SetAdapterCap { name, cap_mb } => {
                        update_adapter_pref(&config, &config_version, &scheduler, &name, persist, |p| {
                            p.data_cap_mb = cap_mb.filter(|&c| c > 0);
                        });
                    }
                    EngineCommand::SetWhitelist(list) => {
                        let normalized: Vec<String> = list
                            .into_iter()
                            .filter_map(|e| QatiConfig::normalize_whitelist_entry(&e))
                            .collect();
                        if let Ok(mut g) = config.write() {
                            g.whitelist = normalized;
                            if persist {
                                let _ = g.save();
                            }
                        }
                        config_version.fetch_add(1, Relaxed);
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
                            config_version.fetch_add(1, Relaxed);
                        }
                    }
                    EngineCommand::RemoveWhitelist(entry) => {
                        if let Ok(mut g) = config.write() {
                            g.whitelist.retain(|w| !w.eq_ignore_ascii_case(&entry));
                            if persist {
                                let _ = g.save();
                            }
                        }
                        config_version.fetch_add(1, Relaxed);
                    }
                    EngineCommand::SetProxyPort(port) => {
                        let new_port = port.max(1);
                        let changed = if let Ok(mut g) = config.write() {
                            let diff = g.proxy_port != new_port;
                            g.proxy_port = new_port;
                            if persist {
                                let _ = g.save();
                            }
                            diff
                        } else {
                            false
                        };
                        config_version.fetch_add(1, Relaxed);
                        if changed && active.is_some() && config.read().map(|g| g.output_mode.uses_proxy()).unwrap_or(false) {
                            if let Some(sess) = active.take() {
                                sess.stop(&telemetry, &actual_proxy_addr).await;
                                running.store(false, Relaxed);
                                vpn_active.store(false, Relaxed);
                                proxy_active.store(false, Relaxed);
                            }
                            if let Ok((sess, _)) = try_start_session(
                                &config,
                                &actual_proxy_addr,
                                &scheduler,
                                &resolver,
                                &dns,
                                &telemetry,
                                &running,
                                &vpn_active,
                                &proxy_active,
                                elevated,
                            )
                            .await
                            {
                                active = Some(sess);
                            }
                        }
                    }
                    EngineCommand::SetProxyLanBind(lan) => {
                        let new_bind = if lan { "0.0.0.0" } else { "127.0.0.1" };
                        let changed = if let Ok(mut g) = config.write() {
                            let diff = g.proxy_bind_addr != new_bind;
                            g.proxy_bind_addr = new_bind.to_string();
                            if persist {
                                let _ = g.save();
                            }
                            diff
                        } else {
                            false
                        };
                        config_version.fetch_add(1, Relaxed);
                        if changed && active.is_some() && config.read().map(|g| g.output_mode.uses_proxy()).unwrap_or(false) {
                            if let Some(sess) = active.take() {
                                sess.stop(&telemetry, &actual_proxy_addr).await;
                                running.store(false, Relaxed);
                                vpn_active.store(false, Relaxed);
                                proxy_active.store(false, Relaxed);
                            }
                            if let Ok((sess, _)) = try_start_session(
                                &config,
                                &actual_proxy_addr,
                                &scheduler,
                                &resolver,
                                &dns,
                                &telemetry,
                                &running,
                                &vpn_active,
                                &proxy_active,
                                elevated,
                            )
                            .await
                            {
                                active = Some(sess);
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
                        config_version.fetch_add(1, Relaxed);
                        if let Some(sess) = active.as_mut() {
                            if enable && proxy_active.load(Relaxed) {
                                let port = actual_proxy_addr
                                    .read()
                                    .ok()
                                    .and_then(|g| *g)
                                    .map(|a| a.port())
                                    .unwrap_or_else(|| config.read().map(|g| g.proxy_port).unwrap_or(1080));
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
                        config_version.fetch_add(1, Relaxed);
                    }
                    EngineCommand::ResetStats => {
                        scheduler.reset_stats();
                        telemetry.clear_activity();
                    }
                    EngineCommand::Shutdown => {
                        break;
                    }
                }
            }
        }
    }

    // Unconditional cleanup on BOTH `EngineCommand::Shutdown` AND dropped `EngineHandle`
    // so Wintun routes and Windows System Proxy are ALWAYS restored cleanly.
    if let Some(sess) = active.take() {
        sess.stop(&telemetry, &actual_proxy_addr).await;
    }
    running.store(false, Relaxed);
    vpn_active.store(false, Relaxed);
    proxy_active.store(false, Relaxed);
}

fn update_adapter_pref(
    config: &Arc<RwLock<QatiConfig>>,
    config_version: &Arc<AtomicU64>,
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
    config_version.fetch_add(1, Relaxed);
}

#[allow(clippy::too_many_arguments)]
async fn try_start_session(
    config_arc: &Arc<RwLock<QatiConfig>>,
    actual_proxy_addr: &Arc<RwLock<Option<SocketAddr>>>,
    scheduler: &Arc<Scheduler>,
    resolver: &Arc<ProcessResolver>,
    dns: &Arc<PinnedDnsResolver>,
    telemetry: &Arc<TelemetryHub>,
    running: &Arc<AtomicBool>,
    vpn_active: &Arc<AtomicBool>,
    proxy_active: &Arc<AtomicBool>,
    elevated: bool,
) -> io::Result<(ActiveSession, Option<SocketAddr>)> {
    let adapters = discover_adapters();
    let cfg = config_arc.read().map(|g| g.clone()).unwrap_or_default();
    // Only resync if physical adapters exist (allows synthetic test adapters in embedded mode).
    if !adapters.is_empty() {
        scheduler.sync_adapters(&adapters, &cfg.adapter_prefs);
    }

    let enabled_count = scheduler
        .all_links()
        .iter()
        .filter(|l| l.enabled.load(Relaxed))
        .count();
    if enabled_count == 0 {
        telemetry.push_log(LogLevel::Warn, "Cannot start: no enabled internet adapters");
        telemetry.set_status("No enabled adapters — enable at least one adapter");
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no enabled internet adapters",
        ));
    }

    if cfg.output_mode.uses_vpn() && !elevated {
        telemetry.push_log(
            LogLevel::Error,
            "Wintun VPN requires Administrator privileges (relaunch as Admin or use Proxy Only)",
        );
        telemetry.set_status("VPN requires Administrator privileges");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VPN requires Administrator privileges",
        ));
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::new();
    let mut sysproxy = SysProxyGuard::new();
    let mut bound_proxy_addr: Option<SocketAddr> = None;

    vpn_active.store(false, Relaxed);
    proxy_active.store(false, Relaxed);

    // Bind proxy TCP listener BEFORE marking proxy_active or enabling Windows System Proxy
    // so port conflicts (AddrInUse) never leave Windows System Proxy pointing at a dead port.
    if cfg.output_mode.uses_proxy() {
        let bind_str = format!("{}:{}", cfg.proxy_bind_addr, cfg.proxy_port);
        match TcpListener::bind(&bind_str).await {
            Ok(listener) => {
                let local_addr = listener.local_addr()?;
                bound_proxy_addr = Some(local_addr);
                if let Ok(mut g) = actual_proxy_addr.write() {
                    *g = Some(local_addr);
                }
                proxy_active.store(true, Relaxed);
                telemetry.push_log(
                    LogLevel::Info,
                    format!("Unified SOCKS5 + HTTP proxy listening on {local_addr}"),
                );
                let c = config_arc.clone();
                let s = scheduler.clone();
                let d = dns.clone();
                let t = telemetry.clone();
                let mut rx = shutdown_rx.clone();
                let race = Duration::from_millis(cfg.race_delay_ms);
                let conn_to = Duration::from_millis(cfg.connect_timeout_ms);
                let proxy_flag = proxy_active.clone();
                let addr_arc = actual_proxy_addr.clone();
                tasks.push(tokio::spawn(async move {
                    if let Err(e) = ProxyServer::serve_listener(
                        listener, c, s, d, t.clone(), race, conn_to, &mut rx,
                    )
                    .await
                    {
                        t.push_log(LogLevel::Error, format!("Proxy error: {e}"));
                    }
                    proxy_flag.store(false, Relaxed);
                    if let Ok(mut g) = addr_arc.write() {
                        *g = None;
                    }
                }));

                if cfg.set_system_proxy {
                    if let Err(e) = sysproxy.enable("127.0.0.1", local_addr.port()) {
                        telemetry.push_log(
                            LogLevel::Warn,
                            format!("Failed to set Windows System Proxy: {e}"),
                        );
                    } else {
                        telemetry.push_log(
                            LogLevel::Info,
                            format!("Windows System Proxy set to 127.0.0.1:{}", local_addr.port()),
                        );
                    }
                }
            }
            Err(e) => {
                telemetry.push_log(
                    LogLevel::Error,
                    format!("Failed to bind proxy on {bind_str}: {e}"),
                );
                telemetry.set_status(format!("Proxy bind failed ({bind_str}): {e}"));
                if !cfg.output_mode.uses_vpn() {
                    return Err(e);
                }
            }
        }
    }

    if cfg.output_mode.uses_vpn() {
        let (ready_tx, ready_rx) = oneshot::channel::<io::Result<()>>();
        vpn_active.store(true, Relaxed);
        let c = config_arc.clone();
        let s = scheduler.clone();
        let r = resolver.clone();
        let d = dns.clone();
        let t = telemetry.clone();
        let rx = shutdown_rx.clone();
        let vpn_flag = vpn_active.clone();
        let run_flag = running.clone();
        let proxy_flag = proxy_active.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(e) = VpnServer::run_with_ready(c, s, r, d, t.clone(), rx, Some(ready_tx)).await {
                vpn_flag.store(false, Relaxed);
                if !proxy_flag.load(Relaxed) {
                    run_flag.store(false, Relaxed);
                }
                t.push_log(LogLevel::Error, format!("VPN exited with error: {e}"));
                t.set_status(format!("VPN error: {e}"));
            }
        }));

        let vpn_init_res = match tokio::time::timeout(Duration::from_secs(10), ready_rx).await {
            Ok(Ok(Ok(()))) => Ok(()),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(io::Error::other("VPN startup task exited unexpectedly")),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Wintun VPN initialization timed out",
            )),
        };
        if let Err(e) = vpn_init_res {
            vpn_active.store(false, Relaxed);
            if !cfg.output_mode.uses_proxy() || !proxy_active.load(Relaxed) {
                let partial = ActiveSession {
                    shutdown_tx,
                    tasks,
                    sysproxy,
                };
                partial.stop(telemetry, actual_proxy_addr).await;
                running.store(false, Relaxed);
                proxy_active.store(false, Relaxed);
                telemetry.push_log(LogLevel::Error, format!("VPN startup failed: {e}"));
                telemetry.set_status(format!("VPN error: {e}"));
                return Err(e);
            }
            telemetry.push_log(
                LogLevel::Warn,
                format!("VPN unavailable ({e}); continuing with local proxy"),
            );
        }
    }

    running.store(true, Relaxed);
    telemetry.set_status(format!("Running — {}", cfg.output_mode.title()));
    Ok((
        ActiveSession {
            shutdown_tx,
            tasks,
            sysproxy,
        },
        bound_proxy_addr,
    ))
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
