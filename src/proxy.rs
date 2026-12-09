use crate::config::QatiConfig;
use crate::egress::{
    copy_bidirectional_counted, create_pinned_udp_socket, dial_tcp_with_racing, DialTarget,
    PinnedDnsResolver,
};
use crate::process::RoutePolicy;
use crate::scheduler::Scheduler;
use crate::telemetry::{LogLevel, TelemetryHub};
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub struct ProxyServer;

impl ProxyServer {
    pub async fn run(
        bind_addr: String,
        port: u16,
        config_state: Arc<RwLock<QatiConfig>>,
        scheduler: Arc<Scheduler>,
        dns: Arc<PinnedDnsResolver>,
        telemetry: Arc<TelemetryHub>,
        race_delay: Duration,
        connect_timeout: Duration,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let listener = TcpListener::bind(format!("{bind_addr}:{port}")).await?;
        let local_addr = listener.local_addr()?;
        telemetry.push_log(
            LogLevel::Info,
            format!("Unified SOCKS5 + HTTP proxy listening on {local_addr}"),
        );

        Self::serve_listener(
            listener,
            config_state,
            scheduler,
            dns,
            telemetry,
            race_delay,
            connect_timeout,
            &mut shutdown_rx,
        )
        .await
    }

    pub async fn serve_listener(
        listener: TcpListener,
        config_state: Arc<RwLock<QatiConfig>>,
        scheduler: Arc<Scheduler>,
        dns: Arc<PinnedDnsResolver>,
        telemetry: Arc<TelemetryHub>,
        race_delay: Duration,
        connect_timeout: Duration,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> io::Result<()> {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            let cfg = config_state.clone();
                            let sched = scheduler.clone();
                            let dns_c = dns.clone();
                            let telem = telemetry.clone();
                            let sd = shutdown_rx.clone();
                            tokio::spawn(async move {
                                let _ = handle_client(
                                    stream,
                                    cfg,
                                    sched,
                                    dns_c,
                                    telem,
                                    race_delay,
                                    connect_timeout,
                                    sd,
                                )
                                .await;
                            });
                        }
                        Err(e) => {
                            telemetry.push_log(LogLevel::Warn, format!("Proxy accept error: {e}"));
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

async fn handle_client(
    stream: TcpStream,
    config_state: Arc<RwLock<QatiConfig>>,
    scheduler: Arc<Scheduler>,
    dns: Arc<PinnedDnsResolver>,
    telemetry: Arc<TelemetryHub>,
    race_delay: Duration,
    connect_timeout: Duration,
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
        handle_socks5(
            stream,
            config_state,
            scheduler,
            dns,
            telemetry,
            race_delay,
            connect_timeout,
            shutdown_rx,
        )
        .await
    } else {
        handle_http(
            stream,
            config_state,
            scheduler,
            dns,
            telemetry,
            race_delay,
            connect_timeout,
        )
        .await
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    config_state: Arc<RwLock<QatiConfig>>,
    scheduler: Arc<Scheduler>,
    dns: Arc<PinnedDnsResolver>,
    telemetry: Arc<TelemetryHub>,
    race_delay: Duration,
    connect_timeout: Duration,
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

    let target = read_socks5_addr(&mut client, atyp).await?;

    match cmd {
        0x01 => {
            // CONNECT
            let exp = config_state
                .read()
                .map(|g| g.experimental)
                .unwrap_or_default();
            let (candidates, dial_guard) = scheduler.select_candidates_reserved(RoutePolicy::Combine);
            let target_str = target.to_string();
            match dial_tcp_with_racing(
                &target,
                candidates,
                &scheduler,
                race_delay,
                connect_timeout,
                None,
                Some(&dns),
                exp.use_parallel_dns_race(),
                exp.use_cdn_edge_scoring(),
            )
            .await
            {
                Ok((remote, link)) => {
                    let reply = [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
                    client.write_all(&reply).await?;
                    telemetry.record_policy(RoutePolicy::Combine);
                    let adapter_name = link.info.friendly_name.clone();
                    let edge_fb = if exp.use_cdn_edge_scoring() {
                        remote.peer_addr().ok().and_then(|a| match a {
                            SocketAddr::V4(v4) => Some((dns.clone(), *v4.ip())),
                            _ => None,
                        })
                    } else {
                        None
                    };
                    let res =
                        copy_bidirectional_counted(client, remote, link, dial_guard, None, edge_fb)
                            .await;
                    let total = res.as_ref().map(|(t, r)| t + r).unwrap_or(0);
                    telemetry.push_flow(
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
            let relay_ip = match client.local_addr()?.ip() {
                std::net::IpAddr::V4(ip) => ip,
                std::net::IpAddr::V6(_) => Ipv4Addr::LOCALHOST,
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
                relay,
                scheduler,
                telemetry,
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

async fn read_socks5_addr(client: &mut TcpStream, atyp: u8) -> io::Result<DialTarget> {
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

async fn run_socks5_udp_associate(
    mut tcp_ctrl: TcpStream,
    relay: Arc<UdpSocket>,
    scheduler: Arc<Scheduler>,
    telemetry: Arc<TelemetryHub>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    let mut sessions: HashMap<SocketAddr, (Arc<UdpSocket>, Arc<crate::scheduler::LinkState>)> =
        HashMap::new();
    let (wan_tx, mut wan_rx) = tokio::sync::mpsc::channel::<(SocketAddr, SocketAddr, Vec<u8>)>(256);

    let mut ctrl_buf = [0u8; 64];
    let mut udp_buf = vec![0u8; 65535];

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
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
                    Err(_) => break,
                };
                if let Some((dst_target, payload)) = parse_socks5_udp_packet(&udp_buf[..n]) {
                    if let Ok(dst_addr) = crate::egress::resolve_ipv4_target(&dst_target).await {
                        if !sessions.contains_key(&client_udp_addr) {
                            let cands = scheduler.select_candidates(RoutePolicy::Combine);
                            if let Some(link) = cands.into_iter().next() {
                                if let Ok(wan) = create_pinned_udp_socket(&link.info) {
                                    let wan = Arc::new(wan);
                                    let wan_clone = wan.clone();
                                    let link_clone = link.clone();
                                    let tx = wan_tx.clone();
                                    tokio::spawn(async move {
                                        let mut rbuf = vec![0u8; 65535];
                                        while let Ok((rn, from)) = wan_clone.recv_from(&mut rbuf).await {
                                            link_clone.add_rx_bytes(rn as u64);
                                            if tx.send((client_udp_addr, from, rbuf[..rn].to_vec())).await.is_err() {
                                                break;
                                            }
                                        }
                                    });
                                    telemetry.push_flow(
                                        "SOCKS5-UDP".to_string(),
                                        dst_addr.to_string(),
                                        "UDP",
                                        "Combine",
                                        link.info.friendly_name.clone(),
                                        0,
                                    );
                                    sessions.insert(client_udp_addr, (wan, link));
                                }
                            }
                        }
                        if let Some((wan, link)) = sessions.get(&client_udp_addr) {
                            if let Ok(sent) = wan.send_to(payload, dst_addr).await {
                                link.add_tx_bytes(sent as u64);
                            }
                        }
                    }
                }
            }
            Some((client_addr, from_addr, data)) = wan_rx.recv() => {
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
    Ok(())
}

fn parse_socks5_udp_packet(pkt: &[u8]) -> Option<(DialTarget, &[u8])> {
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
            if pkt.len() < 5 + dlen + 2 {
                return None;
            }
            let host = String::from_utf8(pkt[5..5 + dlen].to_vec()).ok()?;
            let port = u16::from_be_bytes([pkt[5 + dlen], pkt[6 + dlen]]);
            Some((DialTarget::HostPort(host, port), &pkt[7 + dlen..]))
        }
        _ => None,
    }
}

async fn handle_http(
    client: TcpStream,
    config_state: Arc<RwLock<QatiConfig>>,
    scheduler: Arc<Scheduler>,
    dns: Arc<PinnedDnsResolver>,
    telemetry: Arc<TelemetryHub>,
    race_delay: Duration,
    connect_timeout: Duration,
) -> io::Result<()> {
    let mut reader = BufReader::new(client);
    let mut req_line = String::new();
    let n = timeout(HANDSHAKE_TIMEOUT, reader.read_line(&mut req_line))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http request line timeout"))??;
    if n == 0 {
        return Ok(());
    }

    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let ln = timeout(HANDSHAKE_TIMEOUT, reader.read_line(&mut line))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http headers timeout"))??;
        if ln == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        headers.push(line);
        if headers.len() > 128 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "too many headers"));
        }
    }

    let parts: Vec<&str> = req_line.trim_end().split_whitespace().collect();
    if parts.len() < 3 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed http request"));
    }
    let method = parts[0];
    let uri = parts[1];
    let version = parts[2];

    let exp = config_state
        .read()
        .map(|g| g.experimental)
        .unwrap_or_default();

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_host_port(uri, 443)?;
        let target = DialTarget::HostPort(host.clone(), port);
        let target_str = format!("{host}:{port}");
        let (candidates, dial_guard) = scheduler.select_candidates_reserved(RoutePolicy::Combine);

        let mut client_stream = reader.into_inner();
        match dial_tcp_with_racing(
            &target,
            candidates,
            &scheduler,
            race_delay,
            connect_timeout,
            None,
            Some(&dns),
            exp.use_parallel_dns_race(),
            exp.use_cdn_edge_scoring(),
        )
        .await
        {
            Ok((remote, link)) => {
                client_stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                telemetry.record_policy(RoutePolicy::Combine);
                let adapter_name = link.info.friendly_name.clone();
                let edge_fb = if exp.use_cdn_edge_scoring() {
                    remote.peer_addr().ok().and_then(|a| match a {
                        SocketAddr::V4(v4) => Some((dns.clone(), *v4.ip())),
                        _ => None,
                    })
                } else {
                    None
                };
                let res = copy_bidirectional_counted(
                    client_stream,
                    remote,
                    link,
                    dial_guard,
                    None,
                    edge_fb,
                )
                .await;
                let total = res.as_ref().map(|(t, r)| t + r).unwrap_or(0);
                telemetry.push_flow(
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
                let _ = client_stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .await;
                Err(e)
            }
        }
    } else {
        // Plain HTTP proxy forwarding: http://host[:port]/path -> /path
        let without_scheme = uri.strip_prefix("http://").unwrap_or(uri);
        let (authority, path) = match without_scheme.find('/') {
            Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
            None => (without_scheme, "/"),
        };
        let (host, port) = parse_host_port(authority, 80)?;
        let target = DialTarget::HostPort(host.clone(), port);
        let target_str = format!("{host}:{port}");
        let (candidates, dial_guard) = scheduler.select_candidates_reserved(RoutePolicy::Combine);

        let mut client_stream = reader.into_inner();
        match dial_tcp_with_racing(
            &target,
            candidates,
            &scheduler,
            race_delay,
            connect_timeout,
            None,
            Some(&dns),
            exp.use_parallel_dns_race(),
            exp.use_cdn_edge_scoring(),
        )
        .await
        {
            Ok((mut remote, link)) => {
                let mut rebuilt = format!("{method} {path} {version}\r\n");
                for h in &headers {
                    if !h.to_ascii_lowercase().starts_with("proxy-connection:") {
                        rebuilt.push_str(h);
                    }
                }
                rebuilt.push_str("\r\n");
                remote.write_all(rebuilt.as_bytes()).await?;
                link.add_tx_bytes(rebuilt.len() as u64);
                telemetry.record_policy(RoutePolicy::Combine);

                let adapter_name = link.info.friendly_name.clone();
                let edge_fb = if exp.use_cdn_edge_scoring() {
                    remote.peer_addr().ok().and_then(|a| match a {
                        SocketAddr::V4(v4) => Some((dns.clone(), *v4.ip())),
                        _ => None,
                    })
                } else {
                    None
                };
                let res = copy_bidirectional_counted(
                    client_stream,
                    remote,
                    link,
                    dial_guard,
                    None,
                    edge_fb,
                )
                .await;
                let total = res.as_ref().map(|(t, r)| t + r).unwrap_or(0);
                telemetry.push_flow(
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
                let _ = client_stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .await;
                Err(e)
            }
        }
    }
}

fn parse_host_port(authority: &str, default_port: u16) -> io::Result<(String, u16)> {
    if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Ok((h.trim_matches(|c| c == '[' || c == ']').to_string(), port));
        }
    }
    if authority.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty host"));
    }
    Ok((authority.to_string(), default_port))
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
            let _ = ProxyServer::serve_listener(
                proxy_listener,
                cfg_state,
                srv_sched,
                dns,
                srv_tel,
                Duration::from_millis(200),
                Duration::from_secs(2),
                &mut rx,
            )
            .await;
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

        let _ = tx.send(true);
    }
}
