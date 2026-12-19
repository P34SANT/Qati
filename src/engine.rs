use crate::adapter::{discover_adapters_checked, is_elevated, AdapterInfo, NetworkWatcher};
use crate::config::{AccentColor, AdapterPref, ExperimentalConfig, OutputMode, QatiConfig, SchedulerMode};
use crate::egress::{probe_adapter_conga, PinnedDnsResolver};
use crate::process::{list_running_processes, ProcessResolver, RunningProcess};
use crate::proxy::{ProxyCtx, ProxyServer};
use crate::scheduler::{AdapterSnapshotSummary, Scheduler};
use crate::sysproxy::{cleanup_orphan_sysproxy, SysProxyGuard};
use crate::telemetry::{LogLevel, TelemetryHub, TelemetrySnapshot};
use crate::vpn::VpnServer;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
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
    SetDiagnosticLog(bool),
    ResetStats,
    Shutdown,
}

pub fn diag_log_dir() -> PathBuf {
    if let Some(dir) = QatiConfig::config_path().parent() {
        return dir.join("logs");
    }
    PathBuf::from("logs")
}

pub fn log_file_path() -> PathBuf {
    if let Some(dir) = QatiConfig::config_path().parent() {
        return dir.join("qati-last.log");
    }
    PathBuf::from("qati-last.log")
}

fn emit_session_header(
    telemetry: &TelemetryHub,
    scheduler: &Scheduler,
    cfg: &QatiConfig,
    elevated: bool,
) {
    if !telemetry.is_diag_enabled() {
        return;
    }
    let adapters: Vec<serde_json::Value> = scheduler
        .all_links()
        .into_iter()
        .map(|l| {
            let info = l.current_info();
            serde_json::json!({
                "name": info.friendly_name,
                "if_idx": info.if_index,
                "ip": info.ipv4.to_string(),
                "gw": info.gateway.map(|g| g.to_string()),
                "kind": info.kind.label(),
                "metric": info.metric,
                "enabled": l.enabled.load(Relaxed),
            })
        })
        .collect();
    telemetry.record_diag(
        "session_header",
        serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "elevated": elevated,
            "output_mode": cfg.output_mode.title(),
            "scheduler_mode": format!("{:?}", cfg.scheduler_mode),
            "experimental": {
                "enabled": cfg.experimental.enabled,
                "turbo_chunking": cfg.experimental.use_turbo_chunking(),
                "cdn_edge_scoring": cfg.experimental.use_cdn_edge_scoring(),
                "tls_hello_split": cfg.experimental.use_tls_hello_split(),
                "parallel_dns_race": cfg.experimental.use_parallel_dns_race(),
            },
            "adapters": adapters,
        }),
    );
}

fn adapter_fingerprint(
    list: &[AdapterInfo],
) -> Vec<(u64, u32, Ipv4Addr, Option<Ipv4Addr>, String)> {
    let mut fp: Vec<_> = list
        .iter()
        .map(|a| (a.luid, a.if_index, a.ipv4, a.gateway, a.friendly_name.clone()))
        .collect();
    fp.sort();
    fp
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
    transition_seq: Arc<AtomicU64>,
    is_elevated: bool,
    runtime: Arc<Mutex<Option<ManagedRuntime>>>,
}

impl EngineHandle {
    pub fn spawn() -> Self {
        Self::spawn_with_options(QatiConfig::load(), true, true)
    }

    pub fn spawn_with_config(initial_cfg: QatiConfig, persist: bool) -> Self {
        Self::spawn_with_options(initial_cfg, persist, persist)
    }

    pub fn spawn_with_options(
        initial_cfg: QatiConfig,
        persist_config: bool,
        enable_file_log: bool,
    ) -> Self {
        let config = Arc::new(RwLock::new(initial_cfg.clone()));
        let config_version = Arc::new(AtomicU64::new(1));
        let actual_proxy_addr = Arc::new(RwLock::new(None));
        let scheduler = Scheduler::new(initial_cfg.scheduler_mode);
        let telemetry = TelemetryHub::new();
        if enable_file_log {
            telemetry.enable_file_log(log_file_path());
        }
        if initial_cfg.diagnostic_log {
            let _ = telemetry.set_diagnostic_logging(true, diag_log_dir());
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

        match discover_adapters_checked() {
            Ok(adapters) => {
                scheduler.sync_adapters(&adapters, &initial_cfg.adapter_prefs);
                emit_session_header(&telemetry, &scheduler, &initial_cfg, elevated);
                telemetry.push_log(
                    LogLevel::Info,
                    format!(
                        "Qati initialized (elevated={elevated}, {} adapters detected)",
                        adapters.len()
                    ),
                );
            }
            Err(e) => {
                emit_session_header(&telemetry, &scheduler, &initial_cfg, elevated);
                telemetry.push_log(
                    LogLevel::Warn,
                    format!("Initial adapter scan failed (elevated={elevated}): {e}"),
                );
            }
        }

        let running = Arc::new(AtomicBool::new(false));
        let vpn_active = Arc::new(AtomicBool::new(false));
        let proxy_active = Arc::new(AtomicBool::new(false));
        let active_session_id = Arc::new(AtomicU64::new(0));
        let session_seq = Arc::new(AtomicU64::new(0));
        let transition_seq = Arc::new(AtomicU64::new(0));

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("qati-engine")
            .build()
            .expect("failed to build Tokio runtime");

        let orch = OrchestratorCtx {
            cmd_rx,
            config: config.clone(),
            config_version: config_version.clone(),
            actual_proxy_addr: actual_proxy_addr.clone(),
            scheduler: scheduler.clone(),
            resolver,
            dns: dns.clone(),
            telemetry: telemetry.clone(),
            running: running.clone(),
            vpn_active: vpn_active.clone(),
            proxy_active: proxy_active.clone(),
            active_session_id,
            session_seq,
            transition_seq: transition_seq.clone(),
            elevated,
            persist: persist_config,
        };

        rt.spawn(run_orchestrator(orch));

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
            transition_seq,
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

    pub fn transition_seq(&self) -> u64 {
        self.transition_seq.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn set_diagnostic_log(&self, enabled: bool) {
        self.send(EngineCommand::SetDiagnosticLog(enabled));
    }

    pub fn diag_log_path(&self) -> Option<PathBuf> {
        self.telemetry.diag_log_path()
    }

    pub fn flush_diag(&self) {
        self.telemetry.flush_diag();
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
        let AdapterSnapshotSummary {
            adapters,
            total_rx_bps,
            total_tx_bps,
            total_peak_rx_bps,
            total_rx_bytes,
            total_tx_bytes,
            total_active_conns,
            total_rx_history,
            total_tx_history,
        } = self.scheduler.snapshot_adapters();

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
            diag_active: self.telemetry.is_diag_enabled(),
            diag_log_path: self
                .telemetry
                .diag_log_path()
                .map(|p| p.display().to_string()),
            diag_bytes_written: self.telemetry.diag_bytes_written(),
            diag_dropped_events: self.telemetry.diag_dropped_events(),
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
    id: u64,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    sysproxy: SysProxyGuard,
}

impl ActiveSession {
    async fn stop(
        mut self,
        telemetry: &TelemetryHub,
        actual_proxy_addr: &Arc<RwLock<Option<SocketAddr>>>,
        active_session_id: &AtomicU64,
    ) {
        let _ = active_session_id.compare_exchange(self.id, 0, Relaxed, Relaxed);
        let _ = self.shutdown_tx.send(true);
        self.sysproxy.restore();
        if let Ok(mut g) = actual_proxy_addr.write() {
            *g = None;
        }
        // Await all session tasks concurrently under a single shared 1.2s deadline, then abort
        // stragglers and wait briefly for handle drops before returning.
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1200);
        let mut aborted = Vec::new();
        for mut task in self.tasks.drain(..) {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() || tokio::time::timeout(rem, &mut task).await.is_err() {
                task.abort();
                aborted.push(task);
            }
        }
        for mut task in aborted {
            let _ = tokio::time::timeout(Duration::from_millis(200), &mut task).await;
        }
        telemetry.push_log(LogLevel::Info, "Engine stopped cleanly");
        telemetry.record_diag("session_stop", serde_json::json!({}));
        telemetry.flush_diag();
    }
}

struct OrchestratorCtx {
    cmd_rx: mpsc::UnboundedReceiver<EngineCommand>,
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
    active_session_id: Arc<AtomicU64>,
    session_seq: Arc<AtomicU64>,
    transition_seq: Arc<AtomicU64>,
    elevated: bool,
    persist: bool,
}

impl OrchestratorCtx {
    fn session_start_ctx(&self) -> SessionStartCtx<'_> {
        SessionStartCtx {
            config_arc: &self.config,
            actual_proxy_addr: &self.actual_proxy_addr,
            scheduler: &self.scheduler,
            resolver: &self.resolver,
            dns: &self.dns,
            telemetry: &self.telemetry,
            running: &self.running,
            vpn_active: &self.vpn_active,
            proxy_active: &self.proxy_active,
            active_session_id: &self.active_session_id,
            session_seq: &self.session_seq,
            elevated: self.elevated,
        }
    }
}

fn save_cfg_if_persist(to_save: Option<QatiConfig>, telemetry: &TelemetryHub) {
    if let Some(cfg) = to_save {
        if let Err(e) = cfg.save() {
            telemetry.push_log(LogLevel::Warn, format!("Failed to save config: {e}"));
        }
    }
}

async fn run_orchestrator(mut ctx: OrchestratorCtx) {
    let notify = Arc::new(Notify::new());
    let _watcher = NetworkWatcher::start(notify.clone());

    let mut active: Option<ActiveSession> = None;
    let mut metrics_tick = tokio::time::interval(Duration::from_millis(250));
    let mut conga_tick = tokio::time::interval(Duration::from_millis(2500));
    conga_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_tick = Instant::now();
    let mut tick_count: u64 = 0;
    let mut diag_tail_ticks: u8 = 0;

    loop {
        tokio::select! {
            _ = metrics_tick.tick() => {
                let now = Instant::now();
                let elapsed = (now - last_tick).as_secs_f64();
                last_tick = now;
                ctx.scheduler.tick_metrics(elapsed);
                ctx.telemetry.tick_app_metrics(elapsed);
                tick_count = tick_count.wrapping_add(1);
                if tick_count.is_multiple_of(4) && ctx.telemetry.is_diag_enabled() {
                    let is_active = active.is_some()
                        || ctx
                            .scheduler
                            .all_links()
                            .iter()
                            .any(|l| l.active_conns.load(Relaxed) > 0);
                    if is_active {
                        diag_tail_ticks = 3;
                    }
                    if is_active || diag_tail_ticks > 0 {
                        if !is_active {
                            diag_tail_ticks = diag_tail_ticks.saturating_sub(1);
                        }
                        let summary = ctx.scheduler.snapshot_adapters();
                        let diag_msg = ctx.scheduler.autopilot().diagnosis();
                        let ipstack_tcp = ipstack::active_tcp_sessions();
                        let now_u64 = crate::scheduler::now_ms();
                        let adapters_json: Vec<serde_json::Value> = ctx
                            .scheduler
                            .all_links()
                            .iter()
                            .map(|l| {
                                let info = l.current_info();
                                serde_json::json!({
                                    "name": info.friendly_name,
                                    "if_idx": info.if_index,
                                    "ip": info.ipv4.to_string(),
                                    "health": l.health(now_u64).label(),
                                    "rx_bps": l.rx_bps.load(Relaxed),
                                    "tx_bps": l.tx_bps.load(Relaxed),
                                    "conns": l.active_conns.load(Relaxed),
                                    "bulk": l.active_bulk_conns.load(Relaxed),
                                    "rtt_ms": if l.has_rtt_sample.load(Relaxed) { l.ewma_rtt_ms.load(Relaxed) } else { 0 },
                                    "probe_rtt_ms": l.probe_ewma_rtt_ms.load(Relaxed),
                                    "btlbw_bps": l.btlbw_bps.load(Relaxed),
                                    "bloat_x10": if l.has_rtt_sample.load(Relaxed) { (l.bloat_ratio() * 10.0).round() as u32 } else { 0 },
                                    "cap": l.target_bulk_cap.load(Relaxed),
                                    "ramping": l.ramping_up.load(Relaxed),
                                    "sbd": l.shared_bottleneck.load(Relaxed),
                                    "cooldown_ms": l.cooldown_until_ms.load(Relaxed).saturating_sub(now_u64),
                                    "soft_drain_ms": l.soft_drain_until_ms.load(Relaxed).saturating_sub(now_u64),
                                })
                            })
                            .collect();
                        ctx.telemetry.record_diag(
                            "tick_1s",
                            serde_json::json!({
                                "rx_bps": summary.total_rx_bps,
                                "tx_bps": summary.total_tx_bps,
                                "conns": summary.total_active_conns,
                                "ipstack_tcp": ipstack_tcp,
                                "diag": diag_msg,
                                "adapters": adapters_json,
                            }),
                        );
                    }
                }
                if active.as_ref().is_some_and(|s| s.tasks.iter().all(|t| t.is_finished())) {
                    if let Some(sess) = active.take() {
                        sess.stop(&ctx.telemetry, &ctx.actual_proxy_addr, &ctx.active_session_id).await;
                    }
                    ctx.running.store(false, Relaxed);
                    ctx.vpn_active.store(false, Relaxed);
                    ctx.proxy_active.store(false, Relaxed);
                }
            }
            _ = conga_tick.tick() => {
                // Run CONGA probes whenever the engine is started OR an embedded caller
                // has active direct `dial_tcp` connections.
                let links = ctx.scheduler.all_links();
                let should_probe = active.is_some()
                    || links.iter().any(|l| l.active_conns.load(Relaxed) > 0);
                if should_probe {
                    for link in links {
                        if !link.enabled.load(Relaxed) || link.is_cap_reached() || link.info.if_index == 0 {
                            continue;
                        }
                        let sched = ctx.scheduler.clone();
                        let tel = ctx.telemetry.clone();
                        let prev_failed = link.consecutive_fails.load(Relaxed) > 0;
                        let baseline_rtt = link.probe_rtprop_ms.load(Relaxed);
                        tokio::spawn(async move {
                            if let Some(rtt) = probe_adapter_conga(&link.info, Duration::from_millis(2400)).await {
                                sched.record_probe_rtt(&link, rtt);
                                if tel.is_diag_enabled()
                                    && (prev_failed
                                        || (baseline_rtt > 0
                                            && rtt > baseline_rtt.saturating_mul(2)))
                                {
                                    tel.record_diag(
                                        "conga_probe",
                                        serde_json::json!({
                                            "ok": true,
                                            "recovered": prev_failed,
                                            "adapter": link.info.friendly_name,
                                            "if_idx": link.info.if_index,
                                            "rtt_ms": rtt,
                                            "base_rtt_ms": baseline_rtt,
                                        }),
                                    );
                                }
                            } else {
                                sched.autopilot().record_probe_failure(&link);
                                if tel.is_diag_enabled() && !prev_failed {
                                    tel.record_diag(
                                        "conga_probe",
                                        serde_json::json!({
                                            "ok": false,
                                            "adapter": link.info.friendly_name,
                                            "if_idx": link.info.if_index,
                                            "fails": link.consecutive_fails.load(Relaxed),
                                        }),
                                    );
                                }
                            }
                        });
                    }
                }
            }
            _ = _watcher.wait_change() => {
                let prev_infos: Vec<AdapterInfo> = ctx
                    .scheduler
                    .all_links()
                    .into_iter()
                    .map(|l| l.current_info())
                    .collect();
                if !prev_infos.is_empty() && prev_infos.iter().all(|a| a.if_index == 0) {
                    continue;
                }
                match tokio::task::spawn_blocking(discover_adapters_checked).await {
                    Ok(Ok(adapters)) => {
                        if adapter_fingerprint(&prev_infos) == adapter_fingerprint(&adapters) {
                            continue;
                        }
                        let old_map: HashMap<u32, (Ipv4Addr, Option<Ipv4Addr>)> = prev_infos
                            .iter()
                            .filter(|a| a.if_index != 0)
                            .map(|a| (a.if_index, (a.ipv4, a.gateway)))
                            .collect();
                        let new_map: HashMap<u32, (Ipv4Addr, Option<Ipv4Addr>)> = adapters
                            .iter()
                            .filter(|a| a.if_index != 0)
                            .map(|a| (a.if_index, (a.ipv4, a.gateway)))
                            .collect();
                        let mut affected: HashSet<u32> = HashSet::new();
                        for (&idx, &vals) in &old_map {
                            if new_map.get(&idx).copied() != Some(vals) {
                                affected.insert(idx);
                            }
                        }
                        for (&idx, &vals) in &new_map {
                            if old_map.get(&idx).copied() != Some(vals) {
                                affected.insert(idx);
                            }
                        }

                        let prefs = ctx.config.read().map(|g| g.adapter_prefs.clone()).unwrap_or_default();
                        ctx.scheduler.sync_adapters(&adapters, &prefs);
                        for &idx in &affected {
                            ctx.dns.clear_adapter(idx);
                            ctx.scheduler.autopilot().clear_adapter(idx);
                        }
                        ctx.telemetry.push_log(
                            LogLevel::Info,
                            format!("Network change detected: {} active adapters", adapters.len()),
                        );
                        if ctx.telemetry.is_diag_enabled() {
                            let mut affected_vec: Vec<u32> = affected.into_iter().collect();
                            affected_vec.sort_unstable();
                            let active_summary: Vec<serde_json::Value> = adapters
                                .iter()
                                .map(|a| {
                                    serde_json::json!({
                                        "name": a.friendly_name,
                                        "if_idx": a.if_index,
                                        "ip": a.ipv4.to_string(),
                                        "gw": a.gateway.map(|g| g.to_string()),
                                    })
                                })
                                .collect();
                            ctx.telemetry.record_diag(
                                "net_change",
                                serde_json::json!({
                                    "prev_count": prev_infos.len(),
                                    "new_count": adapters.len(),
                                    "affected_if_indices": affected_vec,
                                    "adapters": active_summary,
                                }),
                            );
                        }
                    }
                    Ok(Err(e)) => {
                        ctx.telemetry.push_log(
                            LogLevel::Warn,
                            format!("Adapter refresh error on network change: {e}"),
                        );
                    }
                    Err(e) => {
                        ctx.telemetry.push_log(
                            LogLevel::Warn,
                            format!("Adapter refresh task join error: {e}"),
                        );
                    }
                }
            }
            maybe_cmd = ctx.cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                match cmd {
                    EngineCommand::Start => {
                        if active.as_ref().is_some_and(|s| s.tasks.iter().all(|t| t.is_finished())) {
                            if let Some(sess) = active.take() {
                                sess.stop(&ctx.telemetry, &ctx.actual_proxy_addr, &ctx.active_session_id).await;
                            }
                            ctx.running.store(false, Relaxed);
                            ctx.vpn_active.store(false, Relaxed);
                            ctx.proxy_active.store(false, Relaxed);
                        }
                        if active.is_some() {
                            ctx.transition_seq.fetch_add(1, std::sync::atomic::Ordering::Release);
                            continue;
                        }
                        if let Ok((sess, _)) = try_start_session(ctx.session_start_ctx()).await {
                            active = Some(sess);
                        }
                        ctx.transition_seq.fetch_add(1, std::sync::atomic::Ordering::Release);
                    }
                    EngineCommand::StartReady(reply) => {
                        if active.as_ref().is_some_and(|s| s.tasks.iter().all(|t| t.is_finished())) {
                            if let Some(sess) = active.take() {
                                sess.stop(&ctx.telemetry, &ctx.actual_proxy_addr, &ctx.active_session_id).await;
                            }
                            ctx.running.store(false, Relaxed);
                            ctx.vpn_active.store(false, Relaxed);
                            ctx.proxy_active.store(false, Relaxed);
                        }
                        if active.is_some() {
                            ctx.transition_seq.fetch_add(1, std::sync::atomic::Ordering::Release);
                            let _ = reply.send(Ok(ctx.actual_proxy_addr.read().ok().and_then(|g| *g)));
                            continue;
                        }
                        let res = match try_start_session(ctx.session_start_ctx()).await {
                            Ok((sess, bound)) => {
                                active = Some(sess);
                                Ok(bound)
                            }
                            Err(e) => Err(e),
                        };
                        ctx.transition_seq.fetch_add(1, std::sync::atomic::Ordering::Release);
                        let _ = reply.send(res);
                    }
                    EngineCommand::Stop => {
                        if let Some(sess) = active.take() {
                            sess.stop(&ctx.telemetry, &ctx.actual_proxy_addr, &ctx.active_session_id).await;
                        }
                        diag_tail_ticks = 3;
                        ctx.running.store(false, Relaxed);
                        ctx.vpn_active.store(false, Relaxed);
                        ctx.proxy_active.store(false, Relaxed);
                        ctx.telemetry.set_status("Stopped — normal Windows routing restored");
                        ctx.transition_seq.fetch_add(1, std::sync::atomic::Ordering::Release);
                    }
                    EngineCommand::RefreshAdapters => {
                        match tokio::task::spawn_blocking(discover_adapters_checked).await {
                            Ok(Ok(adapters)) => {
                                let prefs = ctx.config.read().map(|g| g.adapter_prefs.clone()).unwrap_or_default();
                                ctx.scheduler.sync_adapters(&adapters, &prefs);
                                ctx.telemetry.push_log(
                                    LogLevel::Info,
                                    format!("Refreshed adapters: {} detected", adapters.len()),
                                );
                            }
                            Ok(Err(e)) => {
                                ctx.telemetry.push_log(
                                    LogLevel::Warn,
                                    format!("Failed to refresh adapters: {e}"),
                                );
                            }
                            Err(e) => {
                                ctx.telemetry.push_log(
                                    LogLevel::Warn,
                                    format!("Adapter refresh join error: {e}"),
                                );
                            }
                        }
                    }
                    EngineCommand::TestAdapters => {
                        let links = ctx.scheduler.all_links();
                        ctx.telemetry.push_log(
                            LogLevel::Info,
                            format!("Probing {} adapter(s)...", links.len()),
                        );
                        for link in links {
                            let tel = ctx.telemetry.clone();
                            let sched = ctx.scheduler.clone();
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
                        let prev_mode = ctx.config.read().map(|g| g.output_mode).unwrap_or_default();
                        let same_transports = prev_mode.uses_vpn() == mode.uses_vpn()
                            && prev_mode.uses_proxy() == mode.uses_proxy();
                        let was_running = active.is_some();

                        if !same_transports {
                            if let Some(sess) = active.take() {
                                sess.stop(&ctx.telemetry, &ctx.actual_proxy_addr, &ctx.active_session_id).await;
                                ctx.running.store(false, Relaxed);
                                ctx.vpn_active.store(false, Relaxed);
                                ctx.proxy_active.store(false, Relaxed);
                            }
                        }

                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            g.output_mode = mode;
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                        ctx.telemetry.push_log(LogLevel::Info, format!("Output mode set to {}", mode.title()));
                        if was_running {
                            if same_transports {
                                ctx.telemetry.set_status(format!("Running — {}", mode.title()));
                            } else if let Ok((sess, _)) = try_start_session(ctx.session_start_ctx()).await {
                                active = Some(sess);
                            }
                        }
                    }
                    EngineCommand::SetSchedulerMode(mode) => {
                        ctx.scheduler.set_mode(mode);
                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            g.scheduler_mode = mode;
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                        ctx.telemetry.push_log(LogLevel::Info, format!("Scheduler set to {}", mode.title()));
                    }
                    EngineCommand::SetAccent(accent) => {
                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            g.accent = accent;
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                    }
                    EngineCommand::SetExperimental(exp) => {
                        let prev_enabled = ctx
                            .config
                            .read()
                            .map(|g| g.experimental.enabled)
                            .unwrap_or(false);
                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            g.experimental = exp;
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                        if prev_enabled != exp.enabled {
                            ctx.telemetry.push_log(
                                LogLevel::Info,
                                format!(
                                    "Experimental Boosts {}",
                                    if exp.enabled { "ENABLED" } else { "DISABLED" }
                                ),
                            );
                        }
                    }
                    EngineCommand::SetForceIpv4Dns(v) => {
                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            g.force_ipv4_dns = v;
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                        ctx.telemetry.push_log(
                            LogLevel::Info,
                            format!("Force IPv4 DNS (block IPv6 bypass) = {v}"),
                        );
                    }
                    EngineCommand::SetBlockQuicUdp443(v) => {
                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            g.block_quic_udp443 = v;
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                        ctx.telemetry.push_log(
                            LogLevel::Info,
                            format!("Force HTTP/3 (QUIC UDP/443) -> TCP = {v}"),
                        );
                    }
                    EngineCommand::SetAdapterEnabled { name, enabled } => {
                        update_adapter_pref(
                            &ctx.config,
                            &ctx.config_version,
                            &ctx.scheduler,
                            &ctx.telemetry,
                            &name,
                            ctx.persist,
                            |p| p.enabled = enabled,
                        );
                    }
                    EngineCommand::SetAdapterWeight { name, weight } => {
                        update_adapter_pref(
                            &ctx.config,
                            &ctx.config_version,
                            &ctx.scheduler,
                            &ctx.telemetry,
                            &name,
                            ctx.persist,
                            |p| p.weight = weight.clamp(1, 10),
                        );
                    }
                    EngineCommand::SetAdapterPrimary { name } => {
                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            // Clear stale `is_primary` on offline adapters before assigning the new primary.
                            for pref in g.adapter_prefs.values_mut() {
                                pref.is_primary = false;
                            }
                            let adapters = ctx
                                .scheduler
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
                            ctx.scheduler.sync_adapters(&adapters, &g.adapter_prefs);
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                        ctx.telemetry.push_log(LogLevel::Info, format!("Primary adapter set to {name}"));
                    }
                    EngineCommand::SetAdapterCap { name, cap_mb } => {
                        update_adapter_pref(
                            &ctx.config,
                            &ctx.config_version,
                            &ctx.scheduler,
                            &ctx.telemetry,
                            &name,
                            ctx.persist,
                            |p| p.data_cap_mb = cap_mb.filter(|&c| c > 0),
                        );
                    }
                    EngineCommand::SetWhitelist(list) => {
                        let normalized: Vec<String> = list
                            .into_iter()
                            .filter_map(|e| QatiConfig::normalize_whitelist_entry(&e))
                            .collect();
                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            g.whitelist = normalized;
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                    }
                    EngineCommand::AddWhitelist(entry) => {
                        if let Some(norm) = QatiConfig::normalize_whitelist_entry(&entry) {
                            let (to_save, added) = if let Ok(mut g) = ctx.config.write() {
                                if !g.whitelist.iter().any(|w| w.eq_ignore_ascii_case(&norm)) {
                                    g.whitelist.push(norm.clone());
                                    (ctx.persist.then(|| g.clone()), true)
                                } else {
                                    (None, false)
                                }
                            } else {
                                (None, false)
                            };
                            if added {
                                ctx.telemetry.push_log(LogLevel::Info, format!("Whitelisted {norm}"));
                            }
                            save_cfg_if_persist(to_save, &ctx.telemetry);
                            ctx.config_version.fetch_add(1, Relaxed);
                        }
                    }
                    EngineCommand::RemoveWhitelist(entry) => {
                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            g.whitelist.retain(|w| !w.eq_ignore_ascii_case(&entry));
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                    }
                    EngineCommand::SetProxyPort(port) => {
                        let new_port = if port == 0 { 1080 } else { port };
                        let (changed, to_save) = if let Ok(mut g) = ctx.config.write() {
                            let diff = g.proxy_port != new_port;
                            g.proxy_port = new_port;
                            (diff, ctx.persist.then(|| g.clone()))
                        } else {
                            (false, None)
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                        if changed && active.is_some() && ctx.config.read().map(|g| g.output_mode.uses_proxy()).unwrap_or(false) {
                            if let Some(sess) = active.take() {
                                sess.stop(&ctx.telemetry, &ctx.actual_proxy_addr, &ctx.active_session_id).await;
                                ctx.running.store(false, Relaxed);
                                ctx.vpn_active.store(false, Relaxed);
                                ctx.proxy_active.store(false, Relaxed);
                            }
                            if let Ok((sess, _)) = try_start_session(ctx.session_start_ctx()).await {
                                active = Some(sess);
                            }
                        }
                    }
                    EngineCommand::SetProxyLanBind(lan) => {
                        let new_bind = if lan { "0.0.0.0" } else { "127.0.0.1" };
                        let (changed, to_save) = if let Ok(mut g) = ctx.config.write() {
                            let diff = g.proxy_bind_addr != new_bind;
                            g.proxy_bind_addr = new_bind.to_string();
                            (diff, ctx.persist.then(|| g.clone()))
                        } else {
                            (false, None)
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                        if changed && active.is_some() && ctx.config.read().map(|g| g.output_mode.uses_proxy()).unwrap_or(false) {
                            if let Some(sess) = active.take() {
                                sess.stop(&ctx.telemetry, &ctx.actual_proxy_addr, &ctx.active_session_id).await;
                                ctx.running.store(false, Relaxed);
                                ctx.vpn_active.store(false, Relaxed);
                                ctx.proxy_active.store(false, Relaxed);
                            }
                            if let Ok((sess, _)) = try_start_session(ctx.session_start_ctx()).await {
                                active = Some(sess);
                            }
                        }
                    }
                    EngineCommand::SetSystemProxy(enable) => {
                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            g.set_system_proxy = enable;
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                        if let Some(sess) = active.as_mut() {
                            if enable && ctx.proxy_active.load(Relaxed) {
                                let port = ctx
                                    .actual_proxy_addr
                                    .read()
                                    .ok()
                                    .and_then(|g| *g)
                                    .map(|a| a.port())
                                    .unwrap_or_else(|| ctx.config.read().map(|g| g.proxy_port).unwrap_or(1080));
                                if let Err(e) = sess.sysproxy.enable("127.0.0.1", port) {
                                    ctx.telemetry.push_log(
                                        LogLevel::Warn,
                                        format!("Failed to set Windows System Proxy: {e}"),
                                    );
                                }
                            } else {
                                sess.sysproxy.restore();
                            }
                        }
                    }
                    EngineCommand::SetMinimizeToTray(v) => {
                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            g.minimize_to_tray = v;
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                    }
                    EngineCommand::SetDiagnosticLog(enable) => {
                        let to_save = if let Ok(mut g) = ctx.config.write() {
                            g.diagnostic_log = enable;
                            ctx.persist.then(|| g.clone())
                        } else {
                            None
                        };
                        save_cfg_if_persist(to_save, &ctx.telemetry);
                        ctx.config_version.fetch_add(1, Relaxed);
                        if enable {
                            if let Some(path) =
                                ctx.telemetry.set_diagnostic_logging(true, diag_log_dir())
                            {
                                if let Ok(cfg) = ctx.config.read() {
                                    emit_session_header(
                                        &ctx.telemetry,
                                        &ctx.scheduler,
                                        &cfg,
                                        ctx.elevated,
                                    );
                                }
                                ctx.telemetry.push_log(
                                    LogLevel::Info,
                                    format!("Thorough diagnostic log enabled: {}", path.display()),
                                );
                            }
                        } else {
                            ctx.telemetry.record_diag("diag_stop", serde_json::json!({}));
                            ctx.telemetry.set_diagnostic_logging(false, diag_log_dir());
                            ctx.telemetry
                                .push_log(LogLevel::Info, "Thorough diagnostic log disabled");
                        }
                    }
                    EngineCommand::ResetStats => {
                        ctx.scheduler.reset_stats();
                        ctx.telemetry.clear_activity();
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
        sess.stop(&ctx.telemetry, &ctx.actual_proxy_addr, &ctx.active_session_id).await;
    }
    ctx.running.store(false, Relaxed);
    ctx.vpn_active.store(false, Relaxed);
    ctx.proxy_active.store(false, Relaxed);
    ctx.telemetry.flush_diag();
}

fn update_adapter_pref(
    config: &Arc<RwLock<QatiConfig>>,
    config_version: &Arc<AtomicU64>,
    scheduler: &Arc<Scheduler>,
    telemetry: &TelemetryHub,
    name: &str,
    persist: bool,
    mutate: impl FnOnce(&mut AdapterPref),
) {
    let to_save = if let Ok(mut g) = config.write() {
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
        scheduler.sync_adapters(&adapters, &g.adapter_prefs);
        persist.then(|| g.clone())
    } else {
        None
    };
    save_cfg_if_persist(to_save, telemetry);
    config_version.fetch_add(1, Relaxed);
}

struct SessionStartCtx<'a> {
    config_arc: &'a Arc<RwLock<QatiConfig>>,
    actual_proxy_addr: &'a Arc<RwLock<Option<SocketAddr>>>,
    scheduler: &'a Arc<Scheduler>,
    resolver: &'a Arc<ProcessResolver>,
    dns: &'a Arc<PinnedDnsResolver>,
    telemetry: &'a Arc<TelemetryHub>,
    running: &'a Arc<AtomicBool>,
    vpn_active: &'a Arc<AtomicBool>,
    proxy_active: &'a Arc<AtomicBool>,
    active_session_id: &'a Arc<AtomicU64>,
    session_seq: &'a Arc<AtomicU64>,
    elevated: bool,
}

async fn try_start_session(ctx: SessionStartCtx<'_>) -> io::Result<(ActiveSession, Option<SocketAddr>)> {
    let adapters = match tokio::task::spawn_blocking(discover_adapters_checked).await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            ctx.telemetry.push_log(
                LogLevel::Warn,
                format!("Adapter enumeration warning before start: {e}"),
            );
            Vec::new()
        }
        Err(e) => {
            ctx.telemetry.push_log(
                LogLevel::Warn,
                format!("Adapter enumeration task error before start: {e}"),
            );
            Vec::new()
        }
    };
    let cfg = ctx.config_arc.read().map(|g| g.clone()).unwrap_or_default();
    // Only resync if physical adapters exist (allows synthetic test adapters in embedded mode).
    if !adapters.is_empty() {
        ctx.scheduler.sync_adapters(&adapters, &cfg.adapter_prefs);
    }

    let enabled_count = ctx
        .scheduler
        .all_links()
        .iter()
        .filter(|l| l.enabled.load(Relaxed))
        .count();
    if enabled_count == 0 {
        ctx.telemetry.push_log(LogLevel::Warn, "Cannot start: no enabled internet adapters");
        ctx.telemetry.set_status("No enabled adapters — enable at least one adapter");
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no enabled internet adapters",
        ));
    }

    if cfg.output_mode.uses_vpn() && !ctx.elevated {
        ctx.telemetry.push_log(
            LogLevel::Error,
            "Wintun VPN requires Administrator privileges (relaunch as Admin or use Proxy Only)",
        );
        ctx.telemetry.set_status("VPN requires Administrator privileges");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VPN requires Administrator privileges",
        ));
    }

    let sess_id = ctx.session_seq.fetch_add(1, Relaxed) + 1;
    ctx.active_session_id.store(sess_id, Relaxed);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks = Vec::new();
    let mut sysproxy = SysProxyGuard::new();
    let mut bound_proxy_addr: Option<SocketAddr> = None;

    ctx.vpn_active.store(false, Relaxed);
    ctx.proxy_active.store(false, Relaxed);

    // Bind proxy TCP listener BEFORE marking proxy_active or enabling Windows System Proxy
    // so port conflicts (AddrInUse) never leave Windows System Proxy pointing at a dead port.
    if cfg.output_mode.uses_proxy() {
        let bind_str = format!("{}:{}", cfg.proxy_bind_addr, cfg.proxy_port);
        match TcpListener::bind(&bind_str).await {
            Ok(listener) => {
                let local_addr = listener.local_addr()?;
                bound_proxy_addr = Some(local_addr);
                if let Ok(mut g) = ctx.actual_proxy_addr.write() {
                    *g = Some(local_addr);
                }
                ctx.proxy_active.store(true, Relaxed);
                ctx.telemetry.push_log(
                    LogLevel::Info,
                    format!("Unified SOCKS5 + HTTP proxy listening on {local_addr}"),
                );
                let proxy_ctx = ProxyCtx {
                    config_state: ctx.config_arc.clone(),
                    scheduler: ctx.scheduler.clone(),
                    dns: ctx.dns.clone(),
                    telemetry: ctx.telemetry.clone(),
                    race_delay: Duration::from_millis(cfg.race_delay_ms),
                    connect_timeout: Duration::from_millis(cfg.connect_timeout_ms),
                };
                let t = ctx.telemetry.clone();
                let mut rx = shutdown_rx.clone();
                let proxy_flag = ctx.proxy_active.clone();
                let addr_arc = ctx.actual_proxy_addr.clone();
                let active_id_arc = ctx.active_session_id.clone();
                tasks.push(tokio::spawn(async move {
                    if let Err(e) = ProxyServer::serve_listener(listener, proxy_ctx, &mut rx).await {
                        t.push_log(LogLevel::Error, format!("Proxy error: {e}"));
                    }
                    if active_id_arc.load(Relaxed) == sess_id {
                        proxy_flag.store(false, Relaxed);
                        if let Ok(mut g) = addr_arc.write() {
                            *g = None;
                        }
                    }
                }));

                if cfg.set_system_proxy {
                    if let Err(e) = sysproxy.enable("127.0.0.1", local_addr.port()) {
                        ctx.telemetry.push_log(
                            LogLevel::Warn,
                            format!("Failed to set Windows System Proxy: {e}"),
                        );
                    } else {
                        ctx.telemetry.push_log(
                            LogLevel::Info,
                            format!("Windows System Proxy set to 127.0.0.1:{}", local_addr.port()),
                        );
                    }
                }
            }
            Err(e) => {
                ctx.telemetry.push_log(
                    LogLevel::Error,
                    format!("Failed to bind proxy on {bind_str}: {e}"),
                );
                ctx.telemetry.set_status(format!("Proxy bind failed ({bind_str}): {e}"));
                if !cfg.output_mode.uses_vpn() {
                    let _ = ctx.active_session_id.compare_exchange(sess_id, 0, Relaxed, Relaxed);
                    return Err(e);
                }
            }
        }
    }

    if cfg.output_mode.uses_vpn() {
        let (ready_tx, ready_rx) = oneshot::channel::<io::Result<()>>();
        ctx.vpn_active.store(true, Relaxed);
        let c = ctx.config_arc.clone();
        let s = ctx.scheduler.clone();
        let r = ctx.resolver.clone();
        let d = ctx.dns.clone();
        let t = ctx.telemetry.clone();
        let rx = shutdown_rx.clone();
        let vpn_flag = ctx.vpn_active.clone();
        let run_flag = ctx.running.clone();
        let proxy_flag = ctx.proxy_active.clone();
        let active_id_arc = ctx.active_session_id.clone();
        tasks.push(tokio::spawn(async move {
            if let Err(e) = VpnServer::run_with_ready(c, s, r, d, t.clone(), rx, Some(ready_tx)).await {
                if active_id_arc.load(Relaxed) == sess_id {
                    vpn_flag.store(false, Relaxed);
                    if !proxy_flag.load(Relaxed) {
                        run_flag.store(false, Relaxed);
                    }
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
            ctx.vpn_active.store(false, Relaxed);
            if !cfg.output_mode.uses_proxy() || !ctx.proxy_active.load(Relaxed) {
                let partial = ActiveSession {
                    id: sess_id,
                    shutdown_tx,
                    tasks,
                    sysproxy,
                };
                partial
                    .stop(ctx.telemetry, ctx.actual_proxy_addr, ctx.active_session_id)
                    .await;
                ctx.running.store(false, Relaxed);
                ctx.proxy_active.store(false, Relaxed);
                ctx.telemetry.push_log(LogLevel::Error, format!("VPN startup failed: {e}"));
                ctx.telemetry.set_status(format!("VPN error: {e}"));
                return Err(e);
            }
            ctx.telemetry.push_log(
                LogLevel::Warn,
                format!("VPN unavailable ({e}); continuing with local proxy"),
            );
        }
    }

    ctx.running.store(true, Relaxed);
    ctx.telemetry.set_status(format!("Running — {}", cfg.output_mode.title()));
    ctx.telemetry
        .push_log(LogLevel::Info, format!("Engine running — {}", cfg.output_mode.title()));
    if ctx.telemetry.is_diag_enabled() {
        let active_adapters: Vec<serde_json::Value> = ctx
            .scheduler
            .all_links()
            .into_iter()
            .map(|l| {
                let info = l.current_info();
                serde_json::json!({
                    "name": info.friendly_name,
                    "if_idx": info.if_index,
                    "ip": info.ipv4.to_string(),
                    "enabled": l.enabled.load(Relaxed),
                    "weight": l.weight.load(Relaxed),
                })
            })
            .collect();
        ctx.telemetry.record_diag(
            "session_start",
            serde_json::json!({
                "session_id": sess_id,
                "output_mode": cfg.output_mode.title(),
                "scheduler_mode": format!("{:?}", cfg.scheduler_mode),
                "experimental": cfg.experimental.enabled,
                "proxy_addr": bound_proxy_addr.map(|a| a.to_string()),
                "adapters": active_adapters,
            }),
        );
    }
    Ok((
        ActiveSession {
            id: sess_id,
            shutdown_tx,
            tasks,
            sysproxy,
        },
        bound_proxy_addr,
    ))
}

pub fn print_diagnostics_and_exit() -> Vec<AdapterInfo> {
    let adapters = discover_adapters_checked().unwrap_or_default();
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
