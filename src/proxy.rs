use crate::config::QatiConfig;
use crate::egress::{
    copy_split_counted, create_pinned_udp_socket, dial_tcp_with_racing_reserved, CopyContext,
    DialParams, DialTarget, PinnedDnsResolver,
};
use crate::process::RoutePolicy;
use crate::scheduler::{now_ms, ConnGuard, Scheduler};
use crate::telemetry::{LogLevel, TelemetryHub};
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const UDP_SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_UDP_SESSIONS: usize = 256;
const MAX_UDP_DNS_SPAWNS: usize = 32;

#[derive(Clone)]
pub struct ProxyCtx {
    pub config_state: Arc<RwLock<QatiConfig>>,
    pub scheduler: Arc<Scheduler>,
    pub dns: Arc<PinnedDnsResolver>,
    pub telemetry: Arc<TelemetryHub>,
    pub race_delay: Duration,
    pub connect_timeout: Duration,
}

pub struct ProxyServer;

impl ProxyServer {
    pub async fn run(
        bind_addr: String,
        port: u16,
        ctx: ProxyCtx,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let listener = TcpListener::bind(format!("{bind_addr}:{port}")).await?;
        let local_addr = listener.local_addr()?;
        ctx.telemetry.push_log(
            LogLevel::Info,
            format!("Unified SOCKS5 + HTTP proxy listening on {local_addr}"),
        );

        Self::serve_listener(listener, ctx, &mut shutdown_rx).await
    }

    pub async fn serve_listener(
        listener: TcpListener,
        ctx: ProxyCtx,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        loop {
            while tasks.try_join_next().is_some() {}
            tokio::select! {
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let c = ctx.clone();
                            let sd = shutdown_rx.clone();
                            tasks.spawn(async move {
                                let _ = handle_client(stream, c, sd).await;
                            });
                        }
                        Err(e) => {
                            ctx.telemetry.push_log(LogLevel::Warn, format!("Proxy accept error: {e}"));
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        Ok(())
    }
}

async fn handle_client(
    stream: TcpStream,
    ctx: ProxyCtx,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut first = [0u8; 1];
    let n = timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy peek timeout"))??;
    if n == 0 {
        return Ok(());
    }

    if first[0] == 0x05 {
        handle_socks5(stream, ctx, shutdown_rx).await
    } else {
        handle_http(stream, ctx, shutdown_rx).await
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    ctx: ProxyCtx,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    // 1. Greeting
    let mut head = [0u8; 2];
    timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut head))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 greeting timeout"))??;

    if head[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid socks version"));
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut methods))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 methods timeout"))??;

    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "no supported socks5 auth"));
    }
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request
    let mut req = [0u8; 4];
    timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut req))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 request timeout"))??;

    if req[0] != 0x05 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad socks5 req ver"));
    }
    let cmd = req[1];
    let atyp = req[3];

    // For UDP ASSOCIATE (0x03), dual-stack clients often send IPv6 `[::]:0` as the dummy
    // client address hint; allow reading & ignoring IPv6 on CMD 0x03.
    let target = read_socks5_addr(&mut client, atyp, cmd == 0x03).await?;

    match cmd {
        0x01 => {
            let invalid_target = match &target {
                DialTarget::Addr(a) => a.port() == 0,
                DialTarget::HostPort(h, p) => h.is_empty() || *p == 0,
            };
            if invalid_target {
                let _ = client
                    .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid socks5 target"));
            }
            // CONNECT
            let exp = ctx
                .config_state
                .read()
                .map(|g| g.experimental)
                .unwrap_or_default();
            let (candidates, dial_guard) = ctx.scheduler.select_candidates_reserved(RoutePolicy::Combine);
            let reserved_ptr = dial_guard.as_ref().map(|g| g.link().clone());
            let target_str = target.to_string();
            let mut dial_params = DialParams::new(ctx.race_delay, ctx.connect_timeout);
            dial_params.dns = Some(&ctx.dns);
            dial_params.parallel_dns_race = exp.use_parallel_dns_race();
            dial_params.cdn_edge_scoring = exp.use_cdn_edge_scoring();
            dial_params.pre_reserved = reserved_ptr.as_ref();
            let dial_start = Instant::now();

            match dial_tcp_with_racing_reserved(&target, candidates, &ctx.scheduler, dial_params).await {
                Ok((remote, link)) => {
                    let dial_guard = dial_guard.filter(|g| Arc::ptr_eq(g.link(), &link));
                    let if_idx = link.info.if_index;
                    let adapter_name = link.info.friendly_name.clone();
                    if ctx.telemetry.is_diag_enabled() {
                        ctx.telemetry.record_diag(
                            "proxy_dial",
                            serde_json::json!({
                                "proto": "SOCKS5",
                                "target": &target_str,
                                "ok": true,
                                "adapter": &adapter_name,
                                "if_idx": if_idx,
                                "dial_ms": dial_start.elapsed().as_millis() as u64,
                            }),
                        );
                    }
                    let reply = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
                    if let Err(e) = client.write_all(&reply).await {
                        drop(dial_guard);
                        return Err(e);
                    }
                    ctx.telemetry.record_policy(RoutePolicy::Combine);
                    let edge_fb = if exp.use_cdn_edge_scoring() {
                        remote.peer_addr().ok().and_then(|a| match a {
                            SocketAddr::V4(v4) => Some((ctx.dns.clone(), *v4.ip())),
                            _ => None,
                        })
                    } else {
                        None
                    };
                    let (lr, lw) = client.into_split();
                    let (rr, rw) = remote.into_split();
                    let mut copy_ctx = CopyContext::new(link);
                    copy_ctx.dial_guard = dial_guard;
                    copy_ctx.edge_feedback = edge_fb;
                    let flow_start = Instant::now();
                    let res = copy_with_shutdown(
                        copy_split_counted(lr, lw, rr, rw, copy_ctx),
                        &mut shutdown_rx,
                    )
                    .await;
                    let (tx_b, rx_b, err_str) = match &res {
                        Ok((t, r)) => (*t, *r, None),
                        Err(e) => (0, 0, Some(e.to_string())),
                    };
                    if ctx.telemetry.is_diag_enabled() {
                        ctx.telemetry.record_diag(
                            "proxy_flow_end",
                            serde_json::json!({
                                "proto": "SOCKS5",
                                "target": &target_str,
                                "adapter": &adapter_name,
                                "if_idx": if_idx,
                                "tx": tx_b,
                                "rx": rx_b,
                                "dur_ms": flow_start.elapsed().as_millis() as u64,
                                "err": err_str,
                            }),
                        );
                    }
                    let total = tx_b + rx_b;
                    ctx.telemetry.push_flow(
                        "SOCKS5".to_string(),
                        target_str,
                        "TCP",
                        "Combine",
                        adapter_name,
                        total,
                    );
                    res.map(|_| ())
                }
                Err(e) => {
                    drop(dial_guard);
                    if ctx.telemetry.is_diag_enabled() {
                        ctx.telemetry.record_diag(
                            "proxy_dial",
                            serde_json::json!({
                                "proto": "SOCKS5",
                                "target": &target_str,
                                "ok": false,
                                "dial_ms": dial_start.elapsed().as_millis() as u64,
                                "err": e.to_string(),
                            }),
                        );
                    }
                    ctx.telemetry.push_log(
                        LogLevel::Warn,
                        format!("SOCKS5 dial failed ({target_str}): {e}"),
                    );
                    let code = match e.kind() {
                        io::ErrorKind::ConnectionRefused => 0x05,
                        io::ErrorKind::TimedOut => 0x06,
                        io::ErrorKind::NetworkUnreachable => 0x03,
                        _ => 0x04,
                    };
                    let _ = client
                        .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    Err(e)
                }
            }
        }
        0x03 => {
            // UDP ASSOCIATE
            let ctrl_peer_ip = client.peer_addr()?.ip();
            let relay_ip = match client.local_addr()?.ip() {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
            };
            let relay = Arc::new(UdpSocket::bind(SocketAddrV4::new(relay_ip, 0)).await?);
            let relay_addr = match relay.local_addr()? {
                SocketAddr::V4(v4) => v4,
                SocketAddr::V6(_) => SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            };
            let ip_b = relay_addr.ip().octets();
            let port_b = relay_addr.port().to_be_bytes();
            client
                .write_all(&[
                    0x05, 0x00, 0x00, 0x01, ip_b[0], ip_b[1], ip_b[2], ip_b[3], port_b[0],
                    port_b[1],
                ])
                .await?;

            run_socks5_udp_associate(
                client,
                ctrl_peer_ip,
                relay,
                ctx.scheduler,
                ctx.dns,
                ctx.telemetry,
                &mut shutdown_rx,
            )
            .await
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported socks5 command"))
        }
    }
}

async fn read_socks5_addr(
    client: &mut TcpStream,
    atyp: u8,
    allow_ipv6_dummy: bool,
) -> io::Result<DialTarget> {
    match atyp {
        0x01 => {
            let mut buf = [0u8; 6];
            timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 ipv4 timeout"))??;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(DialTarget::Addr(SocketAddr::V4(SocketAddrV4::new(ip, port))))
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut len_b))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 domain len timeout"))??;
            let dlen = len_b[0] as usize;
            if dlen == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty socks5 domain"));
            }
            let mut buf = vec![0u8; dlen + 2];
            timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 domain timeout"))??;
            let host = String::from_utf8(buf[..dlen].to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain utf8"))?;
            let port = u16::from_be_bytes([buf[dlen], buf[dlen + 1]]);
            Ok(DialTarget::HostPort(host, port))
        }
        0x04 => {
            let mut buf = [0u8; 18];
            timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 ipv6 timeout"))??;
            if allow_ipv6_dummy {
                return Ok(DialTarget::Addr(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::UNSPECIFIED,
                    0,
                ))));
            }
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(io::Error::new(io::ErrorKind::Unsupported, "IPv6 not supported"))
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(io::Error::new(io::ErrorKind::InvalidData, "unknown socks5 atyp"))
        }
    }
}

struct UdpAssocSession {
    wan: Arc<UdpSocket>,
    link: Arc<crate::scheduler::LinkState>,
    _conn_guard: ConnGuard,
    reader_task: tokio::task::JoinHandle<()>,
    last_active: Instant,
}

fn normalize_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn is_authorized_udp_peer(ctrl_peer_ip: IpAddr, udp_peer_ip: IpAddr) -> bool {
    let a = normalize_peer_ip(ctrl_peer_ip);
    let b = normalize_peer_ip(udp_peer_ip);
    a == b || (a.is_loopback() && b.is_loopback())
}

async fn run_socks5_udp_associate(
    mut tcp_ctrl: TcpStream,
    ctrl_peer_ip: IpAddr,
    relay: Arc<UdpSocket>,
    scheduler: Arc<Scheduler>,
    dns: Arc<PinnedDnsResolver>,
    telemetry: Arc<TelemetryHub>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    let mut sessions: HashMap<SocketAddr, UdpAssocSession> = HashMap::new();
    let (wan_tx, mut wan_rx) = tokio::sync::mpsc::channel::<(SocketAddr, SocketAddr, Vec<u8>)>(256);
    let dns_sem = Arc::new(Semaphore::new(MAX_UDP_DNS_SPAWNS));

    let mut ctrl_buf = [0u8; 64];
    let mut udp_buf = vec![0u8; 65535];
    let mut sweep_tick = tokio::time::interval(Duration::from_secs(15));
    sweep_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = sweep_tick.tick() => {
                let now = Instant::now();
                let stale: Vec<SocketAddr> = sessions
                    .iter()
                    .filter(|(_, s)| now.duration_since(s.last_active) > UDP_SESSION_IDLE_TIMEOUT)
                    .map(|(k, _)| *k)
                    .collect();
                for key in stale {
                    if let Some(s) = sessions.remove(&key) {
                        s.reader_task.abort();
                    }
                }
            }
            r = tcp_ctrl.read(&mut ctrl_buf) => {
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            recv = relay.recv_from(&mut udp_buf) => {
                let (n, client_udp_addr) = match recv {
                    Ok(v) => v,
                    Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::WouldBlock) => continue,
                    Err(_) => break,
                };
                if !is_authorized_udp_peer(ctrl_peer_ip, client_udp_addr.ip()) {
                    continue;
                }
                if let Some((dst_target, payload)) = parse_socks5_udp_packet(&udp_buf[..n]) {
                    let now_ms_val = now_ms();
                    let need_replace = sessions.get(&client_udp_addr).is_some_and(|s| {
                        !s.link.enabled.load(Relaxed)
                            || s.link.is_cap_reached()
                            || s.link.is_soft_drained(now_ms_val)
                    });
                    if need_replace {
                        if let Some(old) = sessions.remove(&client_udp_addr) {
                            old.reader_task.abort();
                        }
                    }

                    let session_count = sessions.len();
                    let sess_opt = match sessions.entry(client_udp_addr) {
                        Entry::Occupied(e) => Some(e.into_mut()),
                        Entry::Vacant(v) => {
                            if session_count >= MAX_UDP_SESSIONS {
                                None
                            } else {
                                let cands = scheduler.select_candidates(RoutePolicy::Combine);
                                if let Some(link) = cands
                                    .into_iter()
                                    .find(|l| l.enabled.load(Relaxed) && !l.is_cap_reached())
                                {
                                    if let Ok(wan) = create_pinned_udp_socket(&link.info) {
                                        let wan = Arc::new(wan);
                                        let wan_clone = wan.clone();
                                        let link_clone = link.clone();
                                        let tx = wan_tx.clone();
                                        let reader_task = tokio::spawn(async move {
                                            let mut rbuf = vec![0u8; 65535];
                                            loop {
                                                match wan_clone.recv_from(&mut rbuf).await {
                                                    Ok((rn, from)) => {
                                                        link_clone.add_rx_bytes(rn as u64);
                                                        if tx.send((client_udp_addr, from, rbuf[..rn].to_vec())).await.is_err() {
                                                            break;
                                                        }
                                                    }
                                                    Err(e)
                                                        if matches!(
                                                            e.kind(),
                                                            io::ErrorKind::ConnectionReset
                                                                | io::ErrorKind::WouldBlock
                                                        ) =>
                                                    {
                                                        continue;
                                                    }
                                                    Err(_) => break,
                                                }
                                            }
                                        });
                                        telemetry.push_flow(
                                            "SOCKS5-UDP".to_string(),
                                            dst_target.to_string(),
                                            "UDP",
                                            "Combine",
                                            link.info.friendly_name.clone(),
                                            0,
                                        );
                                        let conn_guard = ConnGuard::acquire(link.clone());
                                        Some(v.insert(UdpAssocSession {
                                            wan,
                                            link,
                                            _conn_guard: conn_guard,
                                            reader_task,
                                            last_active: Instant::now(),
                                        }))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            }
                        }
                    };
                    if let Some(sess) = sess_opt {
                        sess.last_active = Instant::now();
                        match dst_target {
                            DialTarget::Addr(dst_addr) => {
                                if let Ok(sent) = sess.wan.send_to(payload, dst_addr).await {
                                    sess.link.add_tx_bytes(sent as u64);
                                }
                            }
                            DialTarget::HostPort(h, p) => {
                                let Ok(permit) = dns_sem.clone().try_acquire_owned() else {
                                    continue;
                                };
                                // Offload domain resolution so slow DNS never stalls the UDP relay loop.
                                let wan = sess.wan.clone();
                                let link = sess.link.clone();
                                let dns_c = dns.clone();
                                let data = payload.to_vec();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let target = DialTarget::HostPort(h.clone(), p);
                                    let resolved = if let Some(ip) =
                                        dns_c.resolve_for_adapter(&h, &link.info).await
                                    {
                                        Ok(SocketAddr::V4(SocketAddrV4::new(ip, p)))
                                    } else {
                                        crate::egress::resolve_ipv4_target(&target).await
                                    };
                                    if let Ok(dst_addr) = resolved {
                                        if let Ok(sent) = wan.send_to(&data, dst_addr).await {
                                            link.add_tx_bytes(sent as u64);
                                        }
                                    }
                                });
                            }
                        }
                    }
                }
            }
            Some((client_addr, from_addr, data)) = wan_rx.recv() => {
                if let Some(sess) = sessions.get_mut(&client_addr) {
                    sess.last_active = Instant::now();
                }
                if let SocketAddr::V4(v4) = from_addr {
                    let mut pkt = Vec::with_capacity(10 + data.len());
                    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                    pkt.extend_from_slice(&v4.ip().octets());
                    pkt.extend_from_slice(&v4.port().to_be_bytes());
                    pkt.extend_from_slice(&data);
                    let _ = relay.send_to(&pkt, client_addr).await;
                }
            }
        }
    }
    for (_, sess) in sessions.drain() {
        sess.reader_task.abort();
    }
    Ok(())
}

pub fn parse_socks5_udp_packet(pkt: &[u8]) -> Option<(DialTarget, &[u8])> {
    if pkt.len() < 4 || pkt[2] != 0x00 {
        return None;
    }
    match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            if port == 0 {
                return None;
            }
            Some((
                DialTarget::Addr(SocketAddr::V4(SocketAddrV4::new(ip, port))),
                &pkt[10..],
            ))
        }
        0x03 => {
            if pkt.len() < 5 {
                return None;
            }
            let dlen = pkt[4] as usize;
            if dlen == 0 || pkt.len() < 5 + dlen + 2 {
                return None;
            }
            let host = String::from_utf8(pkt[5..5 + dlen].to_vec()).ok()?;
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            if port == 0 {
                return None;
            }
            Some((DialTarget::HostPort(host, port), &pkt[7 + dlen..]))
        }
        _ => None,
    }
}

async fn handle_http(
    client: TcpStream,
    ctx: ProxyCtx,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut reader = BufReader::new(client);
    let mut header_bytes = 0usize;
    let mut req_line = String::new();
    let n = timeout(
        HANDSHAKE_TIMEOUT,
        (&mut reader)
            .take(MAX_HTTP_HEADER_BYTES as u64)
            .read_line(&mut req_line),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http request line timeout"))??;
    if n == 0 {
        return Ok(());
    }
    header_bytes += n;
    if header_bytes >= MAX_HTTP_HEADER_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "http request line too large"));
    }

    let mut headers = Vec::new();
    loop {
        let rem = MAX_HTTP_HEADER_BYTES.saturating_sub(header_bytes);
        if rem == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "http headers too large"));
        }
        let mut line = String::new();
        let ln = timeout(HANDSHAKE_TIMEOUT, (&mut reader).take(rem as u64).read_line(&mut line))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http headers timeout"))??;
        header_bytes += ln;
        if ln == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading http headers",
            ));
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        headers.push(line);
        if headers.len() > 128 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "too many headers"));
        }
    }

    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed http request"));
    }
    let method = parts[0];
    let uri = parts[1];
    let version = parts[2];

    let exp = ctx
        .config_state
        .read()
        .map(|g| g.experimental)
        .unwrap_or_default();

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(uri, 443)?;
        let target = DialTarget::HostPort(host.clone(), port);
        let target_str = format!("{host}:{port}");
        let (candidates, dial_guard) = ctx.scheduler.select_candidates_reserved(RoutePolicy::Combine);
        let reserved_ptr = dial_guard.as_ref().map(|g| g.link().clone());

        let leftover = reader.buffer().to_vec();
        let mut client_stream = reader.into_inner();
        let mut dial_params = DialParams::new(ctx.race_delay, ctx.connect_timeout);
        dial_params.dns = Some(&ctx.dns);
        dial_params.parallel_dns_race = exp.use_parallel_dns_race();
        dial_params.cdn_edge_scoring = exp.use_cdn_edge_scoring();
        dial_params.pre_reserved = reserved_ptr.as_ref();
        let dial_start = Instant::now();

        match dial_tcp_with_racing_reserved(&target, candidates, &ctx.scheduler, dial_params).await {
            Ok((mut remote, link)) => {
                let dial_guard = dial_guard.filter(|g| Arc::ptr_eq(g.link(), &link));
                let if_idx = link.info.if_index;
                let adapter_name = link.info.friendly_name.clone();
                if ctx.telemetry.is_diag_enabled() {
                    ctx.telemetry.record_diag(
                        "proxy_dial",
                        serde_json::json!({
                            "proto": "HTTP-CONNECT",
                            "target": &target_str,
                            "sni": &host,
                            "ok": true,
                            "adapter": &adapter_name,
                            "if_idx": if_idx,
                            "dial_ms": dial_start.elapsed().as_millis() as u64,
                        }),
                    );
                }
                if let Err(e) = client_stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                {
                    drop(dial_guard);
                    return Err(e);
                }
                if !leftover.is_empty() {
                    if let Err(e) = remote.write_all(&leftover).await {
                        drop(dial_guard);
                        return Err(e);
                    }
                    link.add_tx_bytes(leftover.len() as u64);
                }
                ctx.telemetry.record_policy(RoutePolicy::Combine);
                let edge_fb = if exp.use_cdn_edge_scoring() {
                    remote.peer_addr().ok().and_then(|a| match a {
                        SocketAddr::V4(v4) => Some((ctx.dns.clone(), *v4.ip())),
                        _ => None,
                    })
                } else {
                    None
                };
                let (lr, lw) = client_stream.into_split();
                let (rr, rw) = remote.into_split();
                let mut copy_ctx = CopyContext::new(link);
                copy_ctx.dial_guard = dial_guard;
                copy_ctx.edge_feedback = edge_fb;
                let flow_start = Instant::now();
                let res = copy_with_shutdown(
                    copy_split_counted(lr, lw, rr, rw, copy_ctx),
                    &mut shutdown_rx,
                )
                .await;
                let (tx_b, rx_b, err_str) = match &res {
                    Ok((t, r)) => (*t, *r, None),
                    Err(e) => (0, 0, Some(e.to_string())),
                };
                if ctx.telemetry.is_diag_enabled() {
                    ctx.telemetry.record_diag(
                        "proxy_flow_end",
                        serde_json::json!({
                            "proto": "HTTP-CONNECT",
                            "target": &target_str,
                            "adapter": &adapter_name,
                            "if_idx": if_idx,
                            "tx": tx_b,
                            "rx": rx_b,
                            "dur_ms": flow_start.elapsed().as_millis() as u64,
                            "err": err_str,
                        }),
                    );
                }
                let total = tx_b + rx_b;
                ctx.telemetry.push_flow(
                    "HTTP-CONNECT".to_string(),
                    target_str,
                    "TCP",
                    "Combine",
                    adapter_name,
                    total,
                );
                res.map(|_| ())
            }
            Err(e) => {
                drop(dial_guard);
                if ctx.telemetry.is_diag_enabled() {
                    ctx.telemetry.record_diag(
                        "proxy_dial",
                        serde_json::json!({
                            "proto": "HTTP-CONNECT",
                            "target": &target_str,
                            "sni": &host,
                            "ok": false,
                            "dial_ms": dial_start.elapsed().as_millis() as u64,
                            "err": e.to_string(),
                        }),
                    );
                }
                ctx.telemetry.push_log(
                    LogLevel::Warn,
                    format!("HTTP CONNECT dial failed ({target_str}): {e}"),
                );
                let _ = client_stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .await;
                Err(e)
            }
        }
    } else {
        // Plain HTTP proxy forwarding: handle http:// / HTTP://, query-only URIs (`http://h?q`),
        // and origin-form URIs (`/path` with `Host:` header).
        let (authority, path_owned): (String, String) =
            if uri.len() >= 7 && uri[..7].eq_ignore_ascii_case("http://") {
                let rest = &uri[7..];
                match rest.find(['/', '?', '#']) {
                    Some(idx) if rest.as_bytes()[idx] == b'/' => {
                        (rest[..idx].to_string(), rest[idx..].to_string())
                    }
                    Some(idx) => (rest[..idx].to_string(), format!("/{}", &rest[idx..])),
                    None => (rest.to_string(), "/".to_string()),
                }
            } else if uri.starts_with('/') {
                let host_hdr = headers
                    .iter()
                    .find_map(|h| {
                        let (k, v) = h.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("host")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();
                (host_hdr, uri.to_string())
            } else {
                match uri.find(['/', '?', '#']) {
                    Some(idx) if uri.as_bytes()[idx] == b'/' => {
                        (uri[..idx].to_string(), uri[idx..].to_string())
                    }
                    Some(idx) => (uri[..idx].to_string(), format!("/{}", &uri[idx..])),
                    None => (uri.to_string(), "/".to_string()),
                }
            };
        let (host, port) = parse_host_port(&authority, 80)?;
        let target = DialTarget::HostPort(host.clone(), port);
        let target_str = format!("{host}:{port}");
        let (candidates, dial_guard) = ctx.scheduler.select_candidates_reserved(RoutePolicy::Combine);
        let reserved_ptr = dial_guard.as_ref().map(|g| g.link().clone());

        let leftover = reader.buffer().to_vec();
        let mut client_stream = reader.into_inner();
        let mut dial_params = DialParams::new(ctx.race_delay, ctx.connect_timeout);
        dial_params.dns = Some(&ctx.dns);
        dial_params.parallel_dns_race = exp.use_parallel_dns_race();
        dial_params.cdn_edge_scoring = exp.use_cdn_edge_scoring();
        dial_params.pre_reserved = reserved_ptr.as_ref();
        let dial_start = Instant::now();

        match dial_tcp_with_racing_reserved(&target, candidates, &ctx.scheduler, dial_params).await {
            Ok((mut remote, link)) => {
                let dial_guard = dial_guard.filter(|g| Arc::ptr_eq(g.link(), &link));
                let if_idx = link.info.if_index;
                let adapter_name = link.info.friendly_name.clone();
                if ctx.telemetry.is_diag_enabled() {
                    ctx.telemetry.record_diag(
                        "proxy_dial",
                        serde_json::json!({
                            "proto": "HTTP",
                            "target": &target_str,
                            "sni": &host,
                            "ok": true,
                            "adapter": &adapter_name,
                            "if_idx": if_idx,
                            "dial_ms": dial_start.elapsed().as_millis() as u64,
                        }),
                    );
                }
                let mut conn_tokens: Vec<String> = Vec::new();
                for h in &headers {
                    if let Some((k, v)) = h.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("connection") {
                            for tok in v.split(',') {
                                let t = tok.trim().to_ascii_lowercase();
                                if !t.is_empty() {
                                    conn_tokens.push(t);
                                }
                            }
                        }
                    }
                }
                let mut rebuilt = format!("{method} {path_owned} {version}\r\n");
                for h in &headers {
                    if let Some((name, _)) = h.split_once(':') {
                        let lower_name = name.trim().to_ascii_lowercase();
                        if matches!(
                            lower_name.as_str(),
                            "proxy-connection"
                                | "proxy-authorization"
                                | "connection"
                                | "keep-alive"
                                | "te"
                                | "trailers"
                                | "upgrade"
                        ) || conn_tokens.iter().any(|t| t == &lower_name)
                        {
                            continue;
                        }
                    }
                    let line_clean = h.trim_end_matches(['\r', '\n']);
                    rebuilt.push_str(line_clean);
                    rebuilt.push_str("\r\n");
                }
                // Force Connection: close so persistent HTTP/1.1 clients open a fresh proxy
                // request for any different origin instead of leaking requests onto host A.
                rebuilt.push_str("Connection: close\r\n\r\n");
                if let Err(e) = remote.write_all(rebuilt.as_bytes()).await {
                    drop(dial_guard);
                    return Err(e);
                }
                link.add_tx_bytes(rebuilt.len() as u64);
                if !leftover.is_empty() {
                    if let Err(e) = remote.write_all(&leftover).await {
                        drop(dial_guard);
                        return Err(e);
                    }
                    link.add_tx_bytes(leftover.len() as u64);
                }
                ctx.telemetry.record_policy(RoutePolicy::Combine);

                let edge_fb = if exp.use_cdn_edge_scoring() {
                    remote.peer_addr().ok().and_then(|a| match a {
                        SocketAddr::V4(v4) => Some((ctx.dns.clone(), *v4.ip())),
                        _ => None,
                    })
                } else {
                    None
                };
                let (lr, lw) = client_stream.into_split();
                let (rr, rw) = remote.into_split();
                let mut copy_ctx = CopyContext::new(link);
                copy_ctx.dial_guard = dial_guard;
                copy_ctx.edge_feedback = edge_fb;
                let flow_start = Instant::now();
                let res = copy_with_shutdown(
                    relay_plain_http_streams(lr, lw, rr, rw, copy_ctx),
                    &mut shutdown_rx,
                )
                .await;
                let (tx_b, rx_b, err_str) = match &res {
                    Ok((t, r)) => (*t, *r, None),
                    Err(e) => (0, 0, Some(e.to_string())),
                };
                if ctx.telemetry.is_diag_enabled() {
                    ctx.telemetry.record_diag(
                        "proxy_flow_end",
                        serde_json::json!({
                            "proto": "HTTP",
                            "target": &target_str,
                            "adapter": &adapter_name,
                            "if_idx": if_idx,
                            "tx": tx_b,
                            "rx": rx_b,
                            "dur_ms": flow_start.elapsed().as_millis() as u64,
                            "err": err_str,
                        }),
                    );
                }
                let total = tx_b + rx_b;
                ctx.telemetry.push_flow(
                    "HTTP".to_string(),
                    target_str,
                    "TCP",
                    "Combine",
                    adapter_name,
                    total,
                );
                res.map(|_| ())
            }
            Err(e) => {
                drop(dial_guard);
                if ctx.telemetry.is_diag_enabled() {
                    ctx.telemetry.record_diag(
                        "proxy_dial",
                        serde_json::json!({
                            "proto": "HTTP",
                            "target": &target_str,
                            "sni": &host,
                            "ok": false,
                            "dial_ms": dial_start.elapsed().as_millis() as u64,
                            "err": e.to_string(),
                        }),
                    );
                }
                ctx.telemetry.push_log(
                    LogLevel::Warn,
                    format!("HTTP proxy dial failed ({target_str}): {e}"),
                );
                let _ = client_stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .await;
                Err(e)
            }
        }
    }
}

async fn copy_with_shutdown<F>(fut: F, shutdown_rx: &mut watch::Receiver<bool>) -> io::Result<(u64, u64)>
where
    F: std::future::Future<Output = io::Result<(u64, u64)>>,
{
    tokio::pin!(fut);
    loop {
        if *shutdown_rx.borrow() {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "proxy shutdown"));
        }
        tokio::select! {
            res = &mut fut => return res,
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "proxy shutdown"));
                }
            }
        }
    }
}

async fn relay_plain_http_streams<LR, LW, RR, RW>(
    lr: LR,
    lw: LW,
    rr: RR,
    rw: RW,
    ctx: CopyContext,
) -> io::Result<(u64, u64)>
where
    LR: AsyncRead + Unpin,
    LW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    copy_split_counted(lr, HttpCloseResponseWriter::new(lw), rr, rw, ctx).await
}

enum RespHeaderState {
    Buffering(Vec<u8>),
    Flushing { buf: Vec<u8>, pos: usize },
    PassThrough,
}

struct HttpCloseResponseWriter<W> {
    inner: W,
    state: RespHeaderState,
}

impl<W> HttpCloseResponseWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            state: RespHeaderState::Buffering(Vec::with_capacity(2048)),
        }
    }
}

impl<W: AsyncWrite + Unpin> HttpCloseResponseWriter<W> {
    fn rewrite_headers_close(head_bytes: &[u8], tail: &[u8]) -> Vec<u8> {
        let head_str = String::from_utf8_lossy(head_bytes);
        let mut lines = head_str.split('\n').map(|s| s.trim_end_matches('\r'));
        let status_line = lines.next().unwrap_or("");
        let mut rewritten = Vec::with_capacity(head_bytes.len() + tail.len() + 32);
        rewritten.extend_from_slice(status_line.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
        for line in lines {
            if let Some((name, _)) = line.split_once(':') {
                let name = name.trim();
                if name.eq_ignore_ascii_case("connection")
                    || name.eq_ignore_ascii_case("proxy-connection")
                {
                    continue;
                }
            }
            rewritten.extend_from_slice(line.as_bytes());
            rewritten.extend_from_slice(b"\r\n");
        }
        rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
        rewritten.extend_from_slice(tail);
        rewritten
    }

    fn flush_pending(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::pin::Pin;
        use std::task::Poll;
        match &mut self.state {
            RespHeaderState::Buffering(_) | RespHeaderState::PassThrough => Poll::Ready(Ok(())),
            RespHeaderState::Flushing { buf, pos } => {
                while *pos < buf.len() {
                    match Pin::new(&mut self.inner).poll_write(cx, &buf[*pos..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "failed to flush HTTP response header",
                            )));
                        }
                        Poll::Ready(Ok(n)) => *pos += n,
                    }
                }
                self.state = RespHeaderState::PassThrough;
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for HttpCloseResponseWriter<W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::pin::Pin;
        use std::task::Poll;
        loop {
            match &mut self.state {
                RespHeaderState::PassThrough => {
                    return Pin::new(&mut self.inner).poll_write(cx, data);
                }
                RespHeaderState::Flushing { .. } => {
                    match self.flush_pending(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => continue,
                    }
                }
                RespHeaderState::Buffering(buf) => {
                    buf.extend_from_slice(data);
                    let len = buf.len();
                    let matches_http_prefix = if len < 5 {
                        b"HTTP/".starts_with(buf)
                    } else {
                        buf.starts_with(b"HTTP/")
                    };
                    if !matches_http_prefix || len >= 16 * 1024 {
                        let raw = std::mem::take(buf);
                        self.state = RespHeaderState::Flushing { buf: raw, pos: 0 };
                        if let Poll::Ready(Err(e)) = self.flush_pending(cx) {
                            return Poll::Ready(Err(e));
                        }
                    } else if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let rewritten = Self::rewrite_headers_close(&buf[..pos], &buf[pos + 4..]);
                        self.state = RespHeaderState::Flushing {
                            buf: rewritten,
                            pos: 0,
                        };
                        if let Poll::Ready(Err(e)) = self.flush_pending(cx) {
                            return Poll::Ready(Err(e));
                        }
                    } else if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
                        let rewritten = Self::rewrite_headers_close(&buf[..pos], &buf[pos + 2..]);
                        self.state = RespHeaderState::Flushing {
                            buf: rewritten,
                            pos: 0,
                        };
                        if let Poll::Ready(Err(e)) = self.flush_pending(cx) {
                            return Poll::Ready(Err(e));
                        }
                    }
                    return Poll::Ready(Ok(data.len()));
                }
            }
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::pin::Pin;
        use std::task::Poll;
        if let RespHeaderState::Buffering(buf) = &mut self.state {
            let raw = std::mem::take(buf);
            self.state = RespHeaderState::Flushing { buf: raw, pos: 0 };
        }
        match self.flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::pin::Pin;
        use std::task::Poll;
        if let RespHeaderState::Buffering(buf) = &mut self.state {
            let raw = std::mem::take(buf);
            self.state = RespHeaderState::Flushing { buf: raw, pos: 0 };
        }
        match self.flush_pending(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
        }
    }
}

pub fn parse_host_port(authority: &str, default_port: u16) -> io::Result<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() || default_port == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty host"));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unclosed ipv6 host"));
        };
        let host = &rest[..end];
        if host.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty ipv6 host"));
        }
        let tail = &rest[end + 1..];
        if tail.is_empty() {
            return Ok((host.to_string(), default_port));
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid ipv6 authority"));
        };
        let port: u16 = port_str
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid port"))?;
        if port == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "port zero invalid"));
        }
        return Ok((host.to_string(), port));
    }
    if trimmed.contains(']') || trimmed.matches(':').count() > 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid host:port"));
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if h.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty host"));
        }
        let port: u16 = p
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid port"))?;
        if port == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "port zero invalid"));
        }
        return Ok((h.to_string(), port));
    }
    Ok((trimmed.to_string(), default_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::{AdapterInfo, AdapterKind};
    use crate::config::{AdapterPref, SchedulerMode};

    #[tokio::test]
    async fn loopback_socks5_and_http_connect_echo() {
        // 1. Spin up a local TCP echo server
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = echo_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        // 2. Configure Scheduler with synthetic loopback adapter (if_index == 0)
        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let mut prefs = HashMap::new();
        prefs.insert(
            "LoopbackTest".to_string(),
            AdapterPref {
                enabled: true,
                weight: 5,
                is_primary: true,
                data_cap_mb: None,
            },
        );
        sched.sync_adapters(
            &[AdapterInfo {
                luid: 1,
                if_index: 0,
                friendly_name: "LoopbackTest".to_string(),
                description: "Test".to_string(),
                ipv4: Ipv4Addr::LOCALHOST,
                gateway: None,
                dns_servers: Vec::new(),
                link_speed_mbps: 1000,
                metric: 1,
                kind: AdapterKind::Ethernet,
            }],
            &prefs,
        );

        let telemetry = TelemetryHub::new();
        let dns = PinnedDnsResolver::new();
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (tx, mut rx) = watch::channel(false);

        let srv_sched = sched.clone();
        let srv_tel = telemetry.clone();
        tokio::spawn(async move {
            let cfg_state = Arc::new(RwLock::new(QatiConfig::default()));
            let ctx = ProxyCtx {
                config_state: cfg_state,
                scheduler: srv_sched,
                dns,
                telemetry: srv_tel,
                race_delay: Duration::from_millis(200),
                connect_timeout: Duration::from_secs(2),
            };
            let _ = ProxyServer::serve_listener(proxy_listener, ctx, &mut rx).await;
        });

        // 3. Test SOCKS5 CONNECT end-to-end
        let mut s5 = TcpStream::connect(proxy_addr).await.unwrap();
        s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut resp = [0u8; 2];
        s5.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [0x05, 0x00]);

        let echo_port = echo_addr.port().to_be_bytes();
        s5.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, echo_port[0], echo_port[1]])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        s5.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        s5.write_all(b"hello-qati-socks5").await.unwrap();
        let mut back = [0u8; 17];
        s5.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"hello-qati-socks5");
        drop(s5);

        // 4. Test HTTP CONNECT end-to-end
        let mut hc = TcpStream::connect(proxy_addr).await.unwrap();
        let connect_req = format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", echo_addr.port(), echo_addr.port());
        hc.write_all(connect_req.as_bytes()).await.unwrap();
        let mut hc_reader = BufReader::new(hc);
        let mut status_line = String::new();
        hc_reader.read_line(&mut status_line).await.unwrap();
        assert!(status_line.contains("200"), "unexpected status: {status_line}");
        let mut empty = String::new();
        hc_reader.read_line(&mut empty).await.unwrap();

        let mut hc_stream = hc_reader.into_inner();
        hc_stream.write_all(b"hello-qati-http").await.unwrap();
        let mut back_http = [0u8; 15];
        hc_stream.read_exact(&mut back_http).await.unwrap();
        assert_eq!(&back_http, b"hello-qati-http");
        drop(hc_stream);

        // 5. Test plain HTTP POST preserves body bytes buffered alongside headers
        let mut hp = TcpStream::connect(proxy_addr).await.unwrap();
        let post_req = format!(
            "POST http://127.0.0.1:{}/upload HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Length: 14\r\n\r\nBODY_PRESERVED",
            echo_addr.port(),
            echo_addr.port()
        );
        hp.write_all(post_req.as_bytes()).await.unwrap();
        let _ = hp.shutdown().await;
        let mut echoed_post = Vec::new();
        hp.read_to_end(&mut echoed_post).await.unwrap();
        let echoed_str = String::from_utf8_lossy(&echoed_post);
        assert!(
            echoed_str.contains("BODY_PRESERVED"),
            "HTTP proxy dropped buffered POST body: {echoed_str:?}"
        );

        let _ = tx.send(true);
    }
}
