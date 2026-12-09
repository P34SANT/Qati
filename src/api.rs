use crate::adapter::AdapterInfo;
use crate::config::{ExperimentalConfig, OutputMode, QatiConfig};
use crate::egress::{dial_tcp_with_racing, DialTarget, PinnedDnsResolver};
use crate::engine::{EngineCommand, EngineHandle};
use crate::process::RoutePolicy;
use crate::scheduler::{ConnGuard, LinkState};
use crate::telemetry::{AdapterTelemetry, TelemetrySnapshot};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// Fluent builder for embedding [`QatiEngine`] into external Rust applications
/// or download managers without overwriting the standalone app's `qati.toml`.
#[derive(Debug, Clone)]
pub struct QatiEngineBuilder {
    config: QatiConfig,
    persist: bool,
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
        }
    }

    pub fn output_mode(mut self, mode: OutputMode) -> Self {
        self.config.output_mode = mode;
        self
    }

    pub fn proxy_port(mut self, port: u16) -> Self {
        self.config.proxy_port = port.max(1);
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

    pub fn build(self) -> QatiEngine {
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

    /// Starts the configured VPN and/or local SOCKS5+HTTP proxy services.
    pub fn start(&self) {
        self.handle.send(EngineCommand::Start);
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

    /// Returns the local `ip:port` bind address of Qati's unified SOCKS5 + HTTP proxy.
    pub fn proxy_addr(&self) -> String {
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

    pub fn set_adapter_enabled(&self, name: impl Into<String>, enabled: bool) {
        self.handle.send(EngineCommand::SetAdapterEnabled {
            name: name.into(),
            enabled,
        });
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
        self.dial_target(DialTarget::HostPort(host.to_string(), port), Some(host))
            .await
    }

    /// Dials a socket address directly across all active adapters. Pass `sni_host`
    /// when known so per-adapter GeoDNS and CDN edge scoring can optimize the peer IP.
    pub async fn dial_addr(
        &self,
        addr: SocketAddr,
        sni_host: Option<&str>,
    ) -> io::Result<ConnectedStream> {
        self.dial_target(DialTarget::Addr(addr), sni_host).await
    }

    async fn dial_target(
        &self,
        target: DialTarget,
        sni_host: Option<&str>,
    ) -> io::Result<ConnectedStream> {
        let cfg = self.handle.config();
        let scheduler = self.handle.scheduler();
        let dns = self.handle.dns();
        let (candidates, dial_guard) = scheduler.select_candidates_reserved(RoutePolicy::Combine);

        let dialed = dial_tcp_with_racing(
            &target,
            candidates,
            &scheduler,
            Duration::from_millis(cfg.race_delay_ms),
            Duration::from_millis(cfg.connect_timeout_ms),
            sni_host,
            Some(&dns),
            cfg.experimental.use_parallel_dns_race(),
            cfg.experimental.use_cdn_edge_scoring(),
        )
        .await;

        let (stream, link) = match dialed {
            Ok(ok) => ok,
            Err(e) => {
                drop(dial_guard);
                return Err(e);
            }
        };

        let edge_ip = if cfg.experimental.use_cdn_edge_scoring() {
            stream.peer_addr().ok().and_then(|a| match a {
                SocketAddr::V4(v4) => Some(*v4.ip()),
                _ => None,
            })
        } else {
            None
        };

        let guard = ConnGuard::acquire(link.clone());
        drop(dial_guard);

        Ok(ConnectedStream {
            stream,
            link,
            guard,
            dns,
            edge_ip,
            started_at: Instant::now(),
            rx_bytes: 0,
            tx_bytes: 0,
            marked_bulk: false,
        })
    }
}

/// A live TCP connection opened through [`QatiEngine::dial_tcp`] or [`QatiEngine::dial_addr`].
/// Implements `AsyncRead` and `AsyncWrite`, automatically updates adapter telemetry and
/// bulk-connection saturation, and records bandit/edge throughput when dropped.
pub struct ConnectedStream {
    stream: TcpStream,
    link: Arc<LinkState>,
    guard: ConnGuard,
    dns: Arc<PinnedDnsResolver>,
    edge_ip: Option<Ipv4Addr>,
    started_at: Instant,
    rx_bytes: u64,
    tx_bytes: u64,
    marked_bulk: bool,
}

impl ConnectedStream {
    pub fn adapter_name(&self) -> &str {
        &self.link.info.friendly_name
    }

    pub fn adapter_info(&self) -> &AdapterInfo {
        &self.link.info
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }

    pub fn stream_mut(&mut self) -> &mut TcpStream {
        &mut self.stream
    }

    pub fn rx_bytes(&self) -> u64 {
        self.rx_bytes
    }

    pub fn tx_bytes(&self) -> u64 {
        self.tx_bytes
    }

    pub fn into_inner(self) -> TcpStream {
        // Clone fields out via Drop safety? Move stream directly by suppressing Drop telemetry?
        // Instead record telemetry now before moving stream out.
        let mut me = std::mem::ManuallyDrop::new(self);
        me.record_rewards();
        // SAFETY: `me` is wrapped in `ManuallyDrop`; `stream`, `link`, `guard`, and `dns`
        // must still be cleanly handled. Drop `guard`, `link`, `dns`, and read `stream`.
        unsafe {
            std::ptr::drop_in_place(&mut me.guard);
            std::ptr::drop_in_place(&mut me.link);
            std::ptr::drop_in_place(&mut me.dns);
            std::ptr::read(&me.stream)
        }
    }

    fn maybe_mark_bulk(&mut self) {
        if !self.marked_bulk && self.rx_bytes + self.tx_bytes >= 64 * 1024 {
            self.marked_bulk = true;
            self.guard.mark_bulk();
        }
    }

    fn record_rewards(&self) {
        let sum = self.rx_bytes + self.tx_bytes;
        let secs = self.started_at.elapsed().as_secs_f64();
        if sum >= 64 * 1024 && secs >= 0.10 {
            let achieved_bps = (sum as f64 / secs) as u64;
            self.link.record_bandit_reward(achieved_bps, 1.0);
            if let Some(ip) = self.edge_ip {
                self.dns
                    .record_edge_throughput(self.link.info.if_index, ip, achieved_bps);
            }
        }
    }
}

impl Drop for ConnectedStream {
    fn drop(&mut self) {
        self.record_rewards();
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
            if delta > 0 {
                self.rx_bytes += delta;
                self.link.add_rx_bytes(delta);
                self.maybe_mark_bulk();
            }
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
            if *n > 0 {
                let n64 = *n as u64;
                self.tx_bytes += n64;
                self.link.add_tx_bytes(n64);
                self.maybe_mark_bulk();
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::AdapterKind;
    use crate::config::AdapterPref;
    use std::collections::HashMap;
    use std::sync::atomic::Ordering::Relaxed;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn builder_configures_engine_without_persisting() {
        let engine = QatiEngine::builder()
            .output_mode(OutputMode::ProxyOnly)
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

        let mut conn = engine.dial_addr(addr, None).await.unwrap();
        assert_eq!(conn.adapter_name(), "LoopbackEmbed");
        conn.write_all(b"hello-qati-engine").await.unwrap();

        let mut echo = [0u8; 17];
        conn.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello-qati-engine");
        assert_eq!(conn.tx_bytes(), 17);
        assert_eq!(conn.rx_bytes(), 17);

        let link = engine
            .handle()
            .scheduler()
            .all_links()
            .into_iter()
            .find(|l| l.info.friendly_name == "LoopbackEmbed")
            .unwrap();
        assert_eq!(link.tx_bytes_total.load(Relaxed), 17);
        assert_eq!(link.rx_bytes_total.load(Relaxed), 17);

        drop(conn);
        engine.shutdown();
    }
}
