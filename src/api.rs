use crate::adapter::AdapterInfo;
use crate::config::{ExperimentalConfig, OutputMode, QatiConfig, SchedulerMode};
use crate::egress::{dial_tcp_with_racing_reserved, DialParams, DialTarget, PinnedDnsResolver};
use crate::engine::{EngineCommand, EngineHandle};
use crate::process::RoutePolicy;
use crate::scheduler::{now_ms, ConnGuard, DialGuard, LinkState, Scheduler};
use crate::telemetry::{AdapterTelemetry, TelemetrySnapshot};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// Fluent builder for embedding [`QatiEngine`] into external Rust applications
/// or download managers without overwriting the standalone app's `qati.toml`.
#[derive(Debug, Clone)]
pub struct QatiEngineBuilder {
    config: QatiConfig,
    persist: bool,
    ephemeral_port: bool,
}

impl Default for QatiEngineBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl QatiEngineBuilder {
    /// Creates a new builder with sensible defaults and persistence disabled.
    pub fn new() -> Self {
        Self {
            config: QatiConfig::default(),
            persist: false,
            ephemeral_port: false,
        }
    }

    pub fn output_mode(mut self, mode: OutputMode) -> Self {
        self.config.output_mode = mode;
        self
    }

    pub fn scheduler_mode(mut self, mode: SchedulerMode) -> Self {
        self.config.scheduler_mode = mode;
        self
    }

    /// Sets the local SOCKS5/HTTP proxy port. Passing `0` lets the OS pick an ephemeral free port
    /// (retrievable via [`QatiEngine::start_ready`] or [`QatiEngine::proxy_addr`]).
    pub fn proxy_port(mut self, port: u16) -> Self {
        self.ephemeral_port = port == 0;
        self.config.proxy_port = port;
        self
    }

    pub fn proxy_lan_bind(mut self, lan: bool) -> Self {
        self.config.proxy_bind_addr = if lan {
            "0.0.0.0".to_string()
        } else {
            "127.0.0.1".to_string()
        };
        self
    }

    pub fn block_quic_udp443(mut self, block: bool) -> Self {
        self.config.block_quic_udp443 = block;
        self
    }

    pub fn whitelist(mut self, exes: Vec<String>) -> Self {
        self.config.whitelist = exes
            .into_iter()
            .filter_map(|e| QatiConfig::normalize_whitelist_entry(&e))
            .collect();
        self
    }

    pub fn experimental(mut self, exp: ExperimentalConfig) -> Self {
        self.config.experimental = exp;
        self
    }

    pub fn race_delay_ms(mut self, ms: u64) -> Self {
        self.config.race_delay_ms = ms;
        self
    }

    pub fn connect_timeout_ms(mut self, ms: u64) -> Self {
        self.config.connect_timeout_ms = ms;
        self
    }

    /// Controls whether runtime commands are saved to `qati.toml`.
    /// Disabled (`false`) by default for embedded integrations.
    pub fn persist_config(mut self, persist: bool) -> Self {
        self.persist = persist;
        self
    }

    pub fn build(mut self) -> QatiEngine {
        self.config.sanitize();
        if self.ephemeral_port {
            self.config.proxy_port = 0;
        }
        QatiEngine {
            handle: EngineHandle::spawn_with_config(self.config, self.persist),
        }
    }
}

/// High-level multi-WAN engine API for embedding Qati inside download managers,
/// launchers, or custom tools.
#[derive(Clone)]
pub struct QatiEngine {
    handle: EngineHandle,
}

impl Default for QatiEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl QatiEngine {
    /// Starts a non-persisted engine with default settings.
    pub fn new() -> Self {
        Self::builder().build()
    }

    /// Starts a non-persisted engine initialized with a custom [`QatiConfig`].
    pub fn with_config(cfg: QatiConfig) -> Self {
        Self {
            handle: EngineHandle::spawn_with_config(cfg, false),
        }
    }

    pub fn builder() -> QatiEngineBuilder {
        QatiEngineBuilder::new()
    }

    pub fn from_handle(handle: EngineHandle) -> Self {
        Self { handle }
    }

    pub fn handle(&self) -> &EngineHandle {
        &self.handle
    }

    /// Starts the configured VPN and/or local SOCKS5+HTTP proxy services asynchronously.
    pub fn start(&self) {
        self.handle.send(EngineCommand::Start);
    }

    /// Starts services and awaits proxy bind readiness, returning the actual bound proxy
    /// `SocketAddr` (including OS-assigned ephemeral ports when `proxy_port(0)` was configured).
    pub async fn start_ready(&self) -> io::Result<Option<SocketAddr>> {
        let (tx, rx) = oneshot::channel();
        self.handle.send(EngineCommand::StartReady(tx));
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "engine orchestrator stopped"))?
    }

    /// Stops active VPN/proxy services while keeping the engine runtime alive.
    pub fn stop(&self) {
        self.handle.send(EngineCommand::Stop);
    }

    /// Stops all services and shuts down the background Tokio runtime cleanly.
    pub fn shutdown(&self) {
        self.handle.shutdown_blocking();
    }

    pub fn is_running(&self) -> bool {
        self.handle.is_running()
    }

    /// Returns the live bound `ip:port` of Qati's unified SOCKS5 + HTTP proxy (or configured address).
    pub fn proxy_addr(&self) -> String {
        if let Some(bound) = self.handle.actual_proxy_addr() {
            return bound.to_string();
        }
        let cfg = self.handle.config();
        format!("{}:{}", cfg.proxy_bind_addr, cfg.proxy_port)
    }

    pub fn config(&self) -> QatiConfig {
        self.handle.config()
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        self.handle.snapshot()
    }

    pub fn adapters(&self) -> Vec<AdapterTelemetry> {
        self.handle.snapshot().adapters
    }

    pub fn refresh_adapters(&self) {
        self.handle.send(EngineCommand::RefreshAdapters);
    }

    pub fn test_adapters(&self) {
        self.handle.send(EngineCommand::TestAdapters);
    }

    pub fn set_output_mode(&self, mode: OutputMode) {
        self.handle.send(EngineCommand::SetOutputMode(mode));
    }

    pub fn set_scheduler_mode(&self, mode: SchedulerMode) {
        self.handle.send(EngineCommand::SetSchedulerMode(mode));
    }

    pub fn set_adapter_enabled(&self, name: impl Into<String>, enabled: bool) {
        self.handle.send(EngineCommand::SetAdapterEnabled {
            name: name.into(),
            enabled,
        });
    }

    pub fn set_adapter_weight(&self, name: impl Into<String>, weight: u32) {
        self.handle.send(EngineCommand::SetAdapterWeight {
            name: name.into(),
            weight,
        });
    }

    pub fn set_adapter_primary(&self, name: impl Into<String>) {
        self.handle.send(EngineCommand::SetAdapterPrimary {
            name: name.into(),
        });
    }

    pub fn set_adapter_cap(&self, name: impl Into<String>, cap_mb: Option<u64>) {
        self.handle.send(EngineCommand::SetAdapterCap {
            name: name.into(),
            cap_mb,
        });
    }

    pub fn reset_stats(&self) {
        self.handle.send(EngineCommand::ResetStats);
    }

    pub fn set_experimental(&self, exp: ExperimentalConfig) {
        self.handle.send(EngineCommand::SetExperimental(exp));
    }

    pub fn add_whitelist(&self, exe: impl Into<String>) {
        self.handle.send(EngineCommand::AddWhitelist(exe.into()));
    }

    pub fn remove_whitelist(&self, exe: impl Into<String>) {
        self.handle.send(EngineCommand::RemoveWhitelist(exe.into()));
    }

    /// Dials a hostname directly across all active adapters using Qati's scheduler,
    /// per-adapter GeoDNS/edge scoring, and staggered happy-eyeballs racing.
    /// Does not require Administrator rights, Wintun, or starting the local proxy.
    pub async fn dial_tcp(&self, host: &str, port: u16) -> io::Result<ConnectedStream> {
        self.dial_target(DialTarget::HostPort(host.to_string(), port), Some(host), &[], None)
            .await
    }

    /// Dials a hostname while excluding specific `if_index` adapters (useful for download
    /// managers hedging/retrying a slow chunk on a *different* network adapter).
    pub async fn dial_tcp_excluding(
        &self,
        host: &str,
        port: u16,
        exclude_if_indices: &[u32],
    ) -> io::Result<ConnectedStream> {
        self.dial_target(
            DialTarget::HostPort(host.to_string(), port),
            Some(host),
            exclude_if_indices,
            None,
        )
        .await
    }

    /// Dials a hostname pinned explicitly to a named adapter.
    pub async fn dial_tcp_on_adapter(
        &self,
        adapter_name: &str,
        host: &str,
        port: u16,
    ) -> io::Result<ConnectedStream> {
        self.dial_target(
            DialTarget::HostPort(host.to_string(), port),
            Some(host),
            &[],
            Some(adapter_name),
        )
        .await
    }

    /// Dials a socket address directly across all active adapters. Pass `sni_host`
    /// when known so per-adapter GeoDNS and CDN edge scoring can optimize the peer IP.
    pub async fn dial_addr(
        &self,
        addr: SocketAddr,
        sni_host: Option<&str>,
    ) -> io::Result<ConnectedStream> {
        self.dial_target(DialTarget::Addr(addr), sni_host, &[], None)
            .await
    }

    async fn dial_target(
        &self,
        target: DialTarget,
        sni_host: Option<&str>,
        exclude_if_indices: &[u32],
        pin_adapter_name: Option<&str>,
    ) -> io::Result<ConnectedStream> {
        let (race_delay, connect_timeout, parallel_dns, edge_scoring) = self.handle.dial_params();
        let scheduler = self.handle.scheduler();
        let dns = self.handle.dns();
        let telemetry = self.handle.telemetry();

        let candidates = if let Some(pin) = pin_adapter_name {
            let now = now_ms();
            let matched: Vec<_> = scheduler
                .all_links()
                .into_iter()
                .filter(|l| l.info.friendly_name.eq_ignore_ascii_case(pin))
                .collect();
            if matched.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("adapter '{pin}' not found"),
                ));
            }
            let healthy: Vec<_> = matched
                .iter()
                .filter(|l| {
                    l.enabled.load(Relaxed) && !l.is_cap_reached() && !l.is_in_cooldown(now)
                })
                .cloned()
                .collect();
            if healthy.is_empty() {
                let reason = if matched.iter().all(|l| !l.enabled.load(Relaxed)) {
                    "disabled"
                } else if matched.iter().all(|l| l.is_cap_reached()) {
                    "data cap reached"
                } else {
                    "in temporary cooldown"
                };
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("adapter '{pin}' is unavailable ({reason})"),
                ));
            }
            healthy
        } else {
            let mut cands = scheduler.select_candidates(RoutePolicy::Combine);
            if !exclude_if_indices.is_empty() && cands.len() > 1 {
                let filtered: Vec<Arc<LinkState>> = cands
                    .iter()
                    .filter(|l| !exclude_if_indices.contains(&l.info.if_index))
                    .cloned()
                    .collect();
                if !filtered.is_empty() {
                    cands = filtered;
                }
            }
            cands
        };

        if candidates.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no healthy adapters available",
            ));
        }

        let dial_guard = candidates.first().cloned().map(DialGuard::acquire);
        let reserved_ptr = dial_guard.as_ref().map(|g| g.link().clone());

        let target_label = target.to_string();
        let mut dial_params = DialParams::new(race_delay, connect_timeout);
        dial_params.sni_host = sni_host;
        dial_params.dns = Some(&dns);
        dial_params.parallel_dns_race = parallel_dns;
        dial_params.cdn_edge_scoring = edge_scoring;
        dial_params.pre_reserved = reserved_ptr.as_ref();
        let dial_res =
            dial_tcp_with_racing_reserved(&target, candidates, &scheduler, dial_params).await;
        let (stream, link) = match dial_res {
            Ok(v) => v,
            Err(e) => {
                drop(dial_guard);
                return Err(e);
            }
        };

        let edge_ip = if edge_scoring {
            stream.peer_addr().ok().and_then(|a| match a {
                SocketAddr::V4(v4) => Some(*v4.ip()),
                _ => None,
            })
        } else {
            None
        };

        telemetry.record_policy(RoutePolicy::Combine);
        let guard = ConnGuard::acquire(link.clone());
        drop(dial_guard);
        let shared = Arc::new(StreamAccounting {
            link,
            scheduler,
            guard,
            dns,
            telemetry,
            target_label,
            edge_ip,
            started_at: Instant::now(),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            marked_bulk: AtomicBool::new(false),
            recorded: AtomicBool::new(false),
        });

        Ok(ConnectedStream { stream, shared })
    }
}

struct StreamAccounting {
    link: Arc<LinkState>,
    scheduler: Arc<Scheduler>,
    guard: ConnGuard,
    dns: Arc<PinnedDnsResolver>,
    telemetry: Arc<crate::telemetry::TelemetryHub>,
    target_label: String,
    edge_ip: Option<Ipv4Addr>,
    started_at: Instant,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    marked_bulk: AtomicBool,
    recorded: AtomicBool,
}

impl StreamAccounting {
    fn on_rx(&self, n: u64) {
        if n > 0 {
            let rx = self.rx_bytes.fetch_add(n, Relaxed) + n;
            self.link.add_rx_bytes(n);
            if !self.marked_bulk.load(Relaxed)
                && rx + self.tx_bytes.load(Relaxed) >= 64 * 1024
                && !self.marked_bulk.swap(true, Relaxed)
            {
                self.guard.mark_bulk();
            }
        }
    }

    fn on_tx(&self, n: u64) {
        if n > 0 {
            let tx = self.tx_bytes.fetch_add(n, Relaxed) + n;
            self.link.add_tx_bytes(n);
            if !self.marked_bulk.load(Relaxed)
                && self.rx_bytes.load(Relaxed) + tx >= 64 * 1024
                && !self.marked_bulk.swap(true, Relaxed)
            {
                self.guard.mark_bulk();
            }
        }
    }

    fn record_rewards_once(&self) {
        if self.recorded.swap(true, Relaxed) {
            return;
        }
        let sum = self.rx_bytes.load(Relaxed) + self.tx_bytes.load(Relaxed);
        let secs = self.started_at.elapsed().as_secs_f64();
        if sum > 0 {
            self.telemetry.push_flow(
                "QatiEngine".to_string(),
                self.target_label.clone(),
                "TCP",
                "Combine",
                self.link.info.friendly_name.clone(),
                sum,
            );
        }
        // Cellular ramp-up protection: match egress.rs so slow-start never poisons Bandit/Edge scores.
        let steady_sample =
            (sum >= 512 * 1024 || secs >= 1.5) && !self.link.ramping_up.load(Relaxed);
        if steady_sample && sum >= 64 * 1024 && secs >= 0.15 {
            let achieved_bps = (sum as f64 / secs) as u64;
            self.link.record_bandit_reward(achieved_bps, 1.0);
            if let Some(ip) = self.edge_ip {
                self.dns
                    .record_edge_throughput(self.link.info.if_index, ip, achieved_bps);
            }
        }
    }
}

impl Drop for StreamAccounting {
    fn drop(&mut self) {
        self.record_rewards_once();
    }
}

/// A live TCP connection opened through [`QatiEngine::dial_tcp`] or [`QatiEngine::dial_addr`].
/// Implements `AsyncRead` and `AsyncWrite`, automatically updates adapter telemetry and
/// bulk-connection saturation, and records bandit/edge throughput when dropped.
pub struct ConnectedStream {
    stream: TcpStream,
    shared: Arc<StreamAccounting>,
}

/// Lock-free counted read half returned by [`ConnectedStream::into_split`].
pub struct ConnectedReadHalf {
    half: OwnedReadHalf,
    shared: Arc<StreamAccounting>,
}

/// Lock-free counted write half returned by [`ConnectedStream::into_split`].
pub struct ConnectedWriteHalf {
    half: OwnedWriteHalf,
    shared: Arc<StreamAccounting>,
}

impl ConnectedStream {
    pub fn adapter_name(&self) -> &str {
        &self.shared.link.info.friendly_name
    }

    pub fn adapter_info(&self) -> &AdapterInfo {
        &self.shared.link.info
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }

    pub fn stream_mut(&mut self) -> &mut TcpStream {
        &mut self.stream
    }

    pub fn rx_bytes(&self) -> u64 {
        self.shared.rx_bytes.load(Relaxed)
    }

    pub fn tx_bytes(&self) -> u64 {
        self.shared.tx_bytes.load(Relaxed)
    }

    /// Returns true if Autopilot has currently soft-drained this stream's underlying adapter
    /// (signal for download managers to hedge or re-fetch a stalled chunk on another NIC).
    pub fn is_soft_drained(&self) -> bool {
        self.shared.link.is_soft_drained(now_ms())
    }

    /// Returns true if the underlying adapter is still enabled, uncapped, and not in cooldown/drain.
    pub fn is_link_healthy(&self) -> bool {
        let now = now_ms();
        self.shared.link.enabled.load(Relaxed)
            && !self.shared.link.is_cap_reached()
            && !self.shared.link.is_in_cooldown(now)
            && !self.shared.link.is_soft_drained(now)
    }

    /// Returns Autopilot's BDP-calibrated chunk size for this stream's adapter.
    pub fn recommended_chunk_size(&self, turbo: bool) -> usize {
        self.shared
            .scheduler
            .autopilot()
            .recommended_chunk_size(&self.shared.link, turbo)
    }

    /// Splits into independent, lock-free counted read and write halves (zero `BiLock` contention).
    pub fn into_split(self) -> (ConnectedReadHalf, ConnectedWriteHalf) {
        let (r, w) = self.stream.into_split();
        let shared = self.shared;
        (
            ConnectedReadHalf {
                half: r,
                shared: shared.clone(),
            },
            ConnectedWriteHalf { half: w, shared },
        )
    }

    pub fn into_inner(self) -> TcpStream {
        self.shared.record_rewards_once();
        self.stream
    }
}

impl ConnectedReadHalf {
    pub fn adapter_name(&self) -> &str {
        &self.shared.link.info.friendly_name
    }

    pub fn rx_bytes(&self) -> u64 {
        self.shared.rx_bytes.load(Relaxed)
    }
}

impl ConnectedWriteHalf {
    pub fn adapter_name(&self) -> &str {
        &self.shared.link.info.friendly_name
    }

    pub fn tx_bytes(&self) -> u64 {
        self.shared.tx_bytes.load(Relaxed)
    }
}

impl AsyncRead for ConnectedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.stream).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before) as u64;
            self.shared.on_rx(delta);
        }
        res
    }
}

impl AsyncWrite for ConnectedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            self.shared.on_tx(*n as u64);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncRead for ConnectedReadHalf {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.half).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let delta = buf.filled().len().saturating_sub(before) as u64;
            self.shared.on_rx(delta);
        }
        res
    }
}

impl AsyncWrite for ConnectedWriteHalf {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.half).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            self.shared.on_tx(*n as u64);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.half).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.half).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::AdapterKind;
    use crate::config::AdapterPref;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn builder_configures_engine_without_persisting() {
        let engine = QatiEngine::builder()
            .output_mode(OutputMode::ProxyOnly)
            .scheduler_mode(SchedulerMode::BanditUcb1)
            .proxy_port(19080)
            .proxy_lan_bind(true)
            .whitelist(vec!["aria2c".to_string()])
            .experimental(ExperimentalConfig {
                enabled: true,
                ..Default::default()
            })
            .build();

        let cfg = engine.config();
        assert_eq!(cfg.output_mode, OutputMode::ProxyOnly);
        assert_eq!(cfg.scheduler_mode, SchedulerMode::BanditUcb1);
        assert_eq!(cfg.proxy_port, 19080);
        assert_eq!(cfg.proxy_bind_addr, "0.0.0.0");
        assert_eq!(engine.proxy_addr(), "0.0.0.0:19080");
        assert_eq!(cfg.whitelist, vec!["aria2c.exe".to_string()]);
        assert!(cfg.experimental.enabled);

        engine.shutdown();
    }

    #[tokio::test]
    async fn dial_addr_returns_counted_connected_stream_over_loopback() {
        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = srv.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let engine = QatiEngine::builder()
            .output_mode(OutputMode::ProxyOnly)
            .build();

        let mut prefs = HashMap::new();
        prefs.insert(
            "LoopbackEmbed".to_string(),
            AdapterPref {
                enabled: true,
                weight: 5,
                is_primary: false,
                data_cap_mb: None,
            },
        );
        engine.handle().scheduler().sync_adapters(
            &[AdapterInfo {
                luid: 99,
                if_index: 0,
                friendly_name: "LoopbackEmbed".to_string(),
                description: "Synthetic loopback".to_string(),
                ipv4: Ipv4Addr::LOCALHOST,
                gateway: None,
                dns_servers: Vec::new(),
                link_speed_mbps: 1000,
                metric: 5,
                kind: AdapterKind::Ethernet,
            }],
            &prefs,
        );

        let conn = engine.dial_addr(addr, None).await.unwrap();
        assert_eq!(conn.adapter_name(), "LoopbackEmbed");
        assert!(conn.is_link_healthy());
        let (mut r, mut w) = conn.into_split();
        w.write_all(b"hello-qati-engine").await.unwrap();

        let mut echo = [0u8; 17];
        r.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello-qati-engine");
        assert_eq!(w.tx_bytes(), 17);
        assert_eq!(r.rx_bytes(), 17);

        let link = engine
            .handle()
            .scheduler()
            .all_links()
            .into_iter()
            .find(|l| l.info.friendly_name == "LoopbackEmbed")
            .unwrap();
        assert_eq!(link.tx_bytes_total.load(Relaxed), 17);
        assert_eq!(link.rx_bytes_total.load(Relaxed), 17);

        engine.shutdown();
    }
}
