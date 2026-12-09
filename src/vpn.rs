use crate::adapter::{QATI_TUN_ADDR, QATI_TUN_NAME};
use crate::config::QatiConfig;
use crate::egress::{
    copy_bidirectional_counted, create_pinned_udp_socket, dial_tcp_with_racing,
    extract_http_host, extract_tls_sni, is_public_ipv4, is_routable_ipv4, parse_all_a_responses,
    AppByteTracker, DialTarget, PinnedDnsResolver,
};
use crate::process::{PolicyRouter, ProcessResolver, RoutePolicy};
use crate::range_split::{handle_http_with_range_split, parse_splittable_http_get};
use crate::scheduler::{LinkState, Scheduler};
use crate::telemetry::{LogLevel, TelemetryHub};
use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream, TcpConfig, TcpOptions};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;

const TUN_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);
const MTU: u16 = 9000;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(windows)]
const ADAPTER_GUID: u128 = 0x7161_7469_5650_4e31_a5e2_7f0c_3d91_b864;

pub fn locate_wintun_dll() -> io::Result<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let direct = dir.join("wintun.dll");
            if direct.is_file() {
                return Ok(direct);
            }
            let nested = dir.join("assets").join("wintun.dll");
            if nested.is_file() {
                return Ok(nested);
            }
            if let Some(parent2) = dir.parent().and_then(|p| p.parent()) {
                let asset = parent2.join("assets").join("wintun.dll");
                if asset.is_file() {
                    return Ok(asset);
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let local = cwd.join("wintun.dll");
        if local.is_file() {
            return Ok(local);
        }
        let asset = cwd.join("assets").join("wintun.dll");
        if asset.is_file() {
            return Ok(asset);
        }
    }
    let manifest_asset = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("assets")
        .join("wintun.dll");
    if manifest_asset.is_file() {
        return Ok(manifest_asset);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "wintun.dll not found next to qati.exe or in assets/wintun.dll",
    ))
}

#[cfg(windows)]
struct RouteGuard {
    routes: Vec<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2>,
}

#[cfg(windows)]
impl RouteGuard {
    fn install(luid: u64) -> io::Result<Self> {
        let mut routes = Vec::with_capacity(2);
        let r1 = add_route(luid, Ipv4Addr::new(0, 0, 0, 0), 1)?;
        routes.push(r1);
        match add_route(luid, Ipv4Addr::new(128, 0, 0, 0), 1) {
            Ok(r2) => routes.push(r2),
            Err(e) => {
                let guard = Self { routes };
                drop(guard);
                return Err(e);
            }
        }
        Ok(Self { routes })
    }
}

#[cfg(windows)]
impl Drop for RouteGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::NetworkManagement::IpHelper::DeleteIpForwardEntry2;
        for row in &self.routes {
            unsafe {
                let _ = DeleteIpForwardEntry2(row as *const _);
            }
        }
    }
}

#[cfg(windows)]
fn add_route(
    luid: u64,
    dest: Ipv4Addr,
    prefix_len: u8,
) -> io::Result<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CreateIpForwardEntry2, DeleteIpForwardEntry2, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe {
        InitializeIpForwardEntry(&mut row);
    }
    row.InterfaceLuid.Value = luid;
    row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(dest.octets());
    row.DestinationPrefix.PrefixLength = prefix_len;
    row.NextHop.Ipv4.sin_family = AF_INET;
    row.NextHop.Ipv4.sin_addr.S_un.S_addr = 0;
    row.Metric = 1;

    let mut err = unsafe { CreateIpForwardEntry2(&row) };
    if err == 5010 {
        // Recover cleanly from stale routes left behind by an unclean exit.
        unsafe {
            let _ = DeleteIpForwardEntry2(&row as *const _);
        }
        err = unsafe { CreateIpForwardEntry2(&row) };
    }
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err as i32));
    }
    Ok(row)
}

#[cfg(not(windows))]
struct RouteGuard;

#[cfg(not(windows))]
impl RouteGuard {
    fn install(_luid: u64) -> io::Result<Self> {
        Ok(Self)
    }
}

pub struct VpnServer;

impl VpnServer {
    pub async fn run(
        config_state: Arc<RwLock<QatiConfig>>,
        scheduler: Arc<Scheduler>,
        resolver: Arc<ProcessResolver>,
        dns: Arc<PinnedDnsResolver>,
        telemetry: Arc<TelemetryHub>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<()> {
        let mut tun_cfg = tun::Configuration::default();
        tun_cfg
            .tun_name(QATI_TUN_NAME)
            .address(QATI_TUN_ADDR)
            .netmask(TUN_MASK)
            .mtu(MTU)
            .up();

        #[cfg(windows)]
        {
            let dll = locate_wintun_dll()?;
            tun_cfg.metric(1);
            tun_cfg.platform_config(|p| {
                p.device_guid(ADAPTER_GUID);
                p.wintun_file(dll.as_os_str().to_owned());
                p.dns_servers(&[
                    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                ]);
            });
        }

        let device = tun::create_as_async(&tun_cfg).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("denied") || msg.contains("Access") || msg.contains("privilege") {
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("{msg} (Wintun VPN requires Administrator privileges)"),
                )
            } else {
                io::Error::other(msg)
            }
        })?;

        #[cfg(windows)]
        let _route_guard = {
            use tun::AbstractDeviceExt;
            let luid = device.tun_luid();
            RouteGuard::install(luid)?
        };
        #[cfg(not(windows))]
        let _route_guard = RouteGuard::install(0)?;

        telemetry.push_log(
            LogLevel::Info,
            format!("Wintun VPN '{QATI_TUN_NAME}' active (MTU {MTU})"),
        );

        let mut stack_config = IpStackConfig::default();
        stack_config
            .mtu(MTU)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut tcp = TcpConfig::default();
        tcp.timeout = TCP_IDLE_TIMEOUT;
        tcp.max_unacked_bytes = 2 * 1024 * 1024;
        tcp.read_buffer_size = 128 * 1024;
        tcp.options = Some(vec![TcpOptions::MaximumSegmentSize(MTU - 40)]);
        stack_config.with_tcp_config(tcp);
        stack_config.udp_timeout(UDP_IDLE_TIMEOUT);

        let mut stack = IpStack::new(stack_config, device);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        telemetry.push_log(LogLevel::Info, "Shutting down Wintun VPN and cleaning routes");
                        break;
                    }
                }
                accepted = stack.accept() => {
                    match accepted {
                        Ok(IpStackStream::Tcp(flow)) => {
                            let cfg = config_state.clone();
                            let sched = scheduler.clone();
                            let res = resolver.clone();
                            let dns_c = dns.clone();
                            let tel = telemetry.clone();
                            tokio::spawn(async move {
                                handle_vpn_tcp(flow, cfg, sched, res, dns_c, tel).await;
                            });
                        }
                        Ok(IpStackStream::Udp(flow)) => {
                            let cfg = config_state.clone();
                            let sched = scheduler.clone();
                            let res = resolver.clone();
                            let tel = telemetry.clone();
                            tokio::spawn(async move {
                                handle_vpn_udp(flow, cfg, sched, res, tel).await;
                            });
                        }
                        Ok(IpStackStream::UnknownTransport(_)) | Ok(IpStackStream::UnknownNetwork(_)) => {}
                        Err(e) => {
                            telemetry.push_log(LogLevel::Error, format!("IpStack accept error: {e}"));
                            break;
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

async fn handle_vpn_tcp(
    mut flow: IpStackTcpStream,
    config_state: Arc<RwLock<QatiConfig>>,
    scheduler: Arc<Scheduler>,
    resolver: Arc<ProcessResolver>,
    dns: Arc<PinnedDnsResolver>,
    telemetry: Arc<TelemetryHub>,
) {
    let dst = flow.peer_addr();
    if !is_routable_ipv4(dst.ip()) {
        return;
    }
    let (dst_ip, dst_port) = match dst {
        SocketAddr::V4(v4) => (*v4.ip(), v4.port()),
        SocketAddr::V6(_) => return,
    };
    let src = flow.local_addr();
    let mut proc_info = match src {
        SocketAddr::V4(v4) => resolver.lookup_tcp(*v4.ip(), v4.port(), dst_ip, dst_port),
        SocketAddr::V6(_) => None,
    };
    if proc_info.is_none() {
        tokio::time::sleep(Duration::from_millis(2)).await;
        proc_info = match src {
            SocketAddr::V4(v4) => resolver.lookup_tcp(*v4.ip(), v4.port(), dst_ip, dst_port),
            SocketAddr::V6(_) => None,
        };
    }

    let (output_mode, whitelist, sticky_ports, race_delay, connect_timeout, experimental) = {
        let g = config_state.read().expect("config lock");
        (
            g.output_mode,
            g.whitelist.clone(),
            g.sticky_ports.clone(),
            Duration::from_millis(g.race_delay_ms),
            Duration::from_millis(g.connect_timeout_ms),
            g.experimental,
        )
    };

    let policy = PolicyRouter::decide(
        output_mode,
        &whitelist,
        &sticky_ports,
        proc_info.as_ref(),
        dst.port(),
    );
    if policy == RoutePolicy::DropLoop {
        return;
    }

    let proc_name = proc_info
        .as_ref()
        .map(|p| p.exe_name.clone())
        .unwrap_or_else(|| "unknown".to_string());

    // Only sniff initial bytes when HTTP Range-Splitting or experimental features need L7 metadata.
    // When Experimental is off, port-443 flows dial immediately with zero sniff delay.
    let enabled_count = scheduler
        .all_links()
        .iter()
        .filter(|l| l.enabled.load(std::sync::atomic::Ordering::Relaxed) && !l.is_cap_reached())
        .count();
    let need_http_split = policy == RoutePolicy::Combine && dst_port == 80 && enabled_count >= 2;
    let need_http_exp = policy == RoutePolicy::Combine
        && dst_port == 80
        && (experimental.use_cdn_edge_scoring() || experimental.use_parallel_dns_race());
    let need_https_sniff = policy == RoutePolicy::Combine
        && dst_port == 443
        && (experimental.use_tls_hello_split()
            || experimental.use_cdn_edge_scoring()
            || experimental.use_parallel_dns_race());

    let mut initial_buf = Vec::new();
    if need_http_split || need_http_exp || need_https_sniff {
        let mut buf = vec![0u8; 4096];
        if let Ok(Ok(n)) = timeout(Duration::from_millis(120), flow.read(&mut buf)).await {
            if n == 0 {
                return;
            }
            initial_buf.extend_from_slice(&buf[..n]);
        }
    }

    if need_http_split && !initial_buf.is_empty() {
        if let Some(http_head) = parse_splittable_http_get(&initial_buf) {
            if let Err(e) = handle_http_with_range_split(
                flow,
                http_head,
                dst,
                proc_name.clone(),
                scheduler,
                dns,
                telemetry.clone(),
                race_delay,
                connect_timeout,
                experimental,
            )
            .await
            {
                telemetry.push_log(
                    LogLevel::Warn,
                    format!("HTTP Range-Split ({proc_name} -> {dst}): {e}"),
                );
            }
            return;
        }
    }

    let sni_host = if dst_port == 443 && !initial_buf.is_empty() {
        extract_tls_sni(&initial_buf)
    } else if dst_port == 80 && !initial_buf.is_empty() {
        extract_http_host(&initial_buf)
    } else {
        None
    };

    let (candidates, dial_guard) = scheduler.select_candidates_reserved(policy);
    match dial_tcp_with_racing(
        &DialTarget::Addr(dst),
        candidates,
        &scheduler,
        race_delay,
        connect_timeout,
        sni_host.as_deref(),
        Some(&dns),
        experimental.use_parallel_dns_race(),
        experimental.use_cdn_edge_scoring(),
    )
    .await
    {
        Ok((mut remote, link)) => {
            let edge_fb = if experimental.use_cdn_edge_scoring() {
                remote.peer_addr().ok().and_then(|a| match a {
                    SocketAddr::V4(v4) => Some((dns.clone(), *v4.ip())),
                    _ => None,
                })
            } else {
                None
            };

            if !initial_buf.is_empty() {
                let write_res = if experimental.use_tls_hello_split() && dst_port == 443 {
                    if let Some((part1, part2)) = split_tls_client_hello(&initial_buf) {
                        match remote.write_all(part1).await {
                            Ok(()) => {
                                let _ = remote.flush().await;
                                tokio::time::sleep(Duration::from_millis(1)).await;
                                remote.write_all(part2).await
                            }
                            Err(e) => Err(e),
                        }
                    } else {
                        remote.write_all(&initial_buf).await
                    }
                } else {
                    remote.write_all(&initial_buf).await
                };

                if let Err(e) = write_res {
                    drop(dial_guard);
                    telemetry.push_log(
                        LogLevel::Warn,
                        format!("Initial write failed ({proc_name} -> {dst}): {e}"),
                    );
                    return;
                }
                let n64 = initial_buf.len() as u64;
                link.add_tx_bytes(n64);
                telemetry.record_app_bytes(&proc_name, &link.info.friendly_name, 0, n64);
            }
            telemetry.record_policy(policy);
            let adapter_name = link.info.friendly_name.clone();
            telemetry.push_flow(
                proc_name.clone(),
                dst.to_string(),
                "TCP",
                policy.label(),
                adapter_name.clone(),
                0,
            );
            let tracker = AppByteTracker {
                telemetry: telemetry.clone(),
                process_name: proc_name.clone(),
                adapter_name: adapter_name.clone(),
            };
            let res = copy_bidirectional_counted(
                flow,
                remote,
                link,
                dial_guard,
                Some(tracker),
                edge_fb,
            )
            .await;
            let bytes = res.map(|(t, r)| t + r).unwrap_or(0);
            if bytes > 0 {
                telemetry.push_flow(
                    proc_name,
                    dst.to_string(),
                    "TCP",
                    policy.label(),
                    adapter_name,
                    bytes,
                );
            }
        }
        Err(e) => {
            drop(dial_guard);
            telemetry.push_log(
                LogLevel::Warn,
                format!("TCP dial failed ({proc_name} -> {dst}): {e}"),
            );
        }
    }
}

async fn handle_vpn_udp(
    flow: IpStackUdpStream,
    config_state: Arc<RwLock<QatiConfig>>,
    scheduler: Arc<Scheduler>,
    resolver: Arc<ProcessResolver>,
    telemetry: Arc<TelemetryHub>,
) {
    let dst = flow.peer_addr();
    if !is_routable_ipv4(dst.ip()) {
        return;
    }
    let src = flow.local_addr();
    let proc_info = match src {
        SocketAddr::V4(v4) => resolver.lookup_udp(*v4.ip(), v4.port()),
        SocketAddr::V6(_) => None,
    };

    let (output_mode, whitelist, sticky_ports, force_ipv4_dns) = {
        let g = config_state.read().expect("config lock");
        (
            g.output_mode,
            g.whitelist.clone(),
            g.sticky_ports.clone(),
            g.force_ipv4_dns,
        )
    };

    let policy = PolicyRouter::decide(
        output_mode,
        &whitelist,
        &sticky_ports,
        proc_info.as_ref(),
        dst.port(),
    );
    if policy == RoutePolicy::DropLoop {
        return;
    }

    let proc_name = proc_info
        .as_ref()
        .map(|p| p.exe_name.clone())
        .unwrap_or_else(|| "unknown".to_string());

    let candidates = scheduler.select_candidates(policy);
    let Some(link) = candidates.first().cloned() else {
        return;
    };

    telemetry.record_policy(policy);
    let (mut lr, mut lw) = tokio::io::split(flow);
    let mut up_buf = vec![0u8; 65535];
    let mut total_bytes = 0u64;
    let mut last_adapter_name = link.info.friendly_name.clone();

    if dst.port() == 53 {
        loop {
            match timeout(DNS_IDLE_TIMEOUT, lr.read(&mut up_buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    if force_ipv4_dns {
                        if let Some(empty_aaaa) = synthesize_empty_aaaa_reply(&up_buf[..n]) {
                            let _ = lw.write_all(&empty_aaaa).await;
                            continue;
                        }
                    }
                    if let Some((resp, used_link)) = forward_dns_query_resilient(
                        &up_buf[..n],
                        dst,
                        &candidates,
                        Duration::from_millis(600),
                    )
                    .await
                    {
                        last_adapter_name = used_link.info.friendly_name.clone();
                        let s64 = n as u64;
                        let r64 = resp.len() as u64;
                        used_link.add_tx_bytes(s64);
                        used_link.add_rx_bytes(r64);
                        total_bytes += s64 + r64;
                        if lw.write_all(&resp).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    } else {
        let Ok(wan_sock) = create_pinned_udp_socket(&link.info) else {
            return;
        };
        if wan_sock.connect(dst).await.is_err() {
            return;
        }
        let mut down_buf = vec![0u8; 65535];

        loop {
            tokio::select! {
                r = timeout(UDP_IDLE_TIMEOUT, lr.read(&mut up_buf)) => {
                    match r {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            if let Ok(sent) = wan_sock.send(&up_buf[..n]).await {
                                let s64 = sent as u64;
                                total_bytes += s64;
                                link.add_tx_bytes(s64);
                            }
                        }
                    }
                }
                r = timeout(UDP_IDLE_TIMEOUT, wan_sock.recv(&mut down_buf)) => {
                    match r {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => {
                            if lw.write_all(&down_buf[..n]).await.is_err() {
                                break;
                            }
                            let n64 = n as u64;
                            total_bytes += n64;
                            link.add_rx_bytes(n64);
                        }
                    }
                }
            }
        }
    }

    telemetry.push_flow(
        proc_name,
        dst.to_string(),
        "UDP",
        policy.label(),
        last_adapter_name,
        total_bytes,
    );
}

/// Splits a TLS `ClientHello` after the 5-byte TLS record header (preferring inside
/// the SNI hostname) so DPI inspection on the first TCP segment stays intact without
/// splitting the TLS record header itself.
pub fn split_tls_client_hello(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    if buf.len() < 16 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let split_at = find_tls_sni_midpoint(buf).unwrap_or_else(|| (5 + 16).min(buf.len() - 4));
    if split_at >= 6 && split_at < buf.len() {
        Some(buf.split_at(split_at))
    } else {
        None
    }
}

fn find_tls_sni_midpoint(buf: &[u8]) -> Option<usize> {
    if buf.len() < 48 || buf[5] != 0x01 {
        return None;
    }
    let hs = &buf[5..];
    let mut pos = 4 + 2 + 32; // handshake header + version + random
    if pos >= hs.len() {
        return None;
    }
    let sid_len = hs[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= hs.len() {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hs.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
            let mut s_pos = pos + 2;
            let list_end = (s_pos + list_len).min(pos + ext_len);
            while s_pos + 3 <= list_end {
                let name_type = hs[s_pos];
                let name_len = u16::from_be_bytes([hs[s_pos + 1], hs[s_pos + 2]]) as usize;
                s_pos += 3;
                if s_pos + name_len > list_end {
                    break;
                }
                if name_type == 0 && name_len >= 2 {
                    return Some(5 + s_pos + (name_len / 2));
                }
                s_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

async fn query_udp_dns_once(
    link: Arc<LinkState>,
    query: &[u8],
    txid: u16,
    target: SocketAddr,
    wait_dur: Duration,
) -> Option<(Vec<u8>, Arc<LinkState>)> {
    let sock = create_pinned_udp_socket(&link.info).ok()?;
    sock.send_to(query, target).await.ok()?;
    let mut buf = [0u8; 4096];
    let (n, _) = timeout(wait_dur, sock.recv_from(&mut buf)).await.ok()?.ok()?;
    let resp = buf[..n].to_vec();
    if resp.len() < 12 || u16::from_be_bytes([resp[0], resp[1]]) != txid {
        return None;
    }
    let a_ips = parse_all_a_responses(&resp, txid);
    // Reject DNS responses poisoned with only private/filter sinkhole IPs (e.g. 10.10.34.x).
    if !a_ips.is_empty() && a_ips.iter().all(|ip| !is_public_ipv4(*ip)) {
        return None;
    }
    Some((resp, link))
}

/// Forwards a DNS query with automatic failover across adapters and alternate public resolvers
/// if the primary path times out or returns poisoned private-IP answers.
pub async fn forward_dns_query_resilient(
    query: &[u8],
    dst: SocketAddr,
    candidates: &[Arc<LinkState>],
    timeout_primary: Duration,
) -> Option<(Vec<u8>, Arc<LinkState>)> {
    if query.len() < 12 || candidates.is_empty() {
        return None;
    }
    let txid = u16::from_be_bytes([query[0], query[1]]);

    if let Some(ok) =
        query_udp_dns_once(candidates[0].clone(), query, txid, dst, timeout_primary).await
    {
        return Some(ok);
    }

    let alt_dst = match dst {
        SocketAddr::V4(v4) if *v4.ip() == Ipv4Addr::new(1, 1, 1, 1) => {
            Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), dst.port())))
        }
        SocketAddr::V4(v4) if *v4.ip() == Ipv4Addr::new(8, 8, 8, 8) => {
            Some(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), dst.port())))
        }
        _ => None,
    };

    let mut set = JoinSet::new();
    let q_arc: Arc<[u8]> = Arc::from(query);
    let race_timeout = Duration::from_millis(1500);

    for link in candidates.iter().skip(1) {
        let q = q_arc.clone();
        let l = link.clone();
        set.spawn(async move { query_udp_dns_once(l, &q, txid, dst, race_timeout).await });
    }
    if let Some(alt) = alt_dst {
        for link in candidates {
            let q = q_arc.clone();
            let l = link.clone();
            set.spawn(async move { query_udp_dns_once(l, &q, txid, alt, race_timeout).await });
        }
    }

    while let Some(res) = set.join_next().await {
        if let Ok(Some(hit)) = res {
            set.abort_all();
            return Some(hit);
        }
    }
    None
}

/// If `query` is a standard DNS AAAA (type 28, class IN) query with QDCOUNT == 1,
/// synthesizes a minimal empty NOERROR DNS response so Windows uses IPv4 A records
/// instead of bypassing Qati's IPv4 TUN adapter over IPv6.
pub fn synthesize_empty_aaaa_reply(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if (flags & 0x8000) != 0 {
        return None; // Not a query
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount != 1 {
        return None;
    }

    let mut pos = 12usize;
    while pos < query.len() {
        let len = query[pos];
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) != 0 {
            return None; // Unexpected compression pointer in query
        }
        pos += 1 + (len as usize);
        if pos > query.len() {
            return None;
        }
    }

    if pos + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[pos], query[pos + 1]]);
    let qclass = u16::from_be_bytes([query[pos + 2], query[pos + 3]]);
    if qtype != 28 || qclass != 1 {
        return None;
    }
    let q_end = pos + 4;

    let mut resp = Vec::with_capacity(q_end);
    resp.extend_from_slice(&query[0..2]); // TxID
    let rd = flags & 0x0100;
    let resp_flags = 0x8080 | rd; // QR=1, RA=1, RCODE=0 (NOERROR)
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    resp.extend_from_slice(&query[12..q_end]);
    Some(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_dns_query(qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x1234u16.to_be_bytes()); // TxID
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        // steamcontent.com
        pkt.push(12);
        pkt.extend_from_slice(b"steamcontent");
        pkt.push(3);
        pkt.extend_from_slice(b"com");
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt
    }

    #[test]
    fn dns_aaaa_filter_synthesizes_empty_noerror_and_ignores_a_query() {
        let a_query = build_dns_query(1);
        assert!(synthesize_empty_aaaa_reply(&a_query).is_none());

        let aaaa_query = build_dns_query(28);
        let reply = synthesize_empty_aaaa_reply(&aaaa_query).expect("expected synthetic AAAA reply");
        assert_eq!(&reply[0..2], &0x1234u16.to_be_bytes());
        assert_eq!(&reply[2..4], &0x8180u16.to_be_bytes());
        assert_eq!(&reply[4..6], &1u16.to_be_bytes());
        assert_eq!(&reply[6..8], &0u16.to_be_bytes());
        assert_eq!(&reply[12..], &aaaa_query[12..]);
    }

    #[test]
    fn tls_client_hello_split_preserves_header_and_bytes() {
        let sni_name = b"cdn.cloudflare.steamstatic.com";
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        let sni_entry_len = 3 + sni_name.len();
        let sni_ext_len = 2 + sni_entry_len;
        ext.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        ext.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(sni_name.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni_name);

        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&[0x03, 0x03]);
        hs_body.extend_from_slice(&[0u8; 32]);
        hs_body.push(0);
        hs_body.extend_from_slice(&2u16.to_be_bytes());
        hs_body.extend_from_slice(&[0x13, 0x01]);
        hs_body.push(1);
        hs_body.push(0);
        hs_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(&ext);

        let mut pkt = Vec::new();
        pkt.push(0x16);
        pkt.extend_from_slice(&[0x03, 0x01]);
        pkt.extend_from_slice(&((4 + hs_body.len()) as u16).to_be_bytes());
        pkt.push(0x01);
        let l = hs_body.len() as u32;
        pkt.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        pkt.extend_from_slice(&hs_body);

        let (p1, p2) = split_tls_client_hello(&pkt).expect("valid ClientHello must split");
        assert!(p1.len() >= 6, "5-byte TLS record header must stay intact");
        assert!(!p2.is_empty());
        let mut combined = Vec::with_capacity(pkt.len());
        combined.extend_from_slice(p1);
        combined.extend_from_slice(p2);
        assert_eq!(combined, pkt);
    }

    #[tokio::test]
    async fn dns_resilient_failover_recovers_from_blackholed_resolver() {
        use crate::adapter::{AdapterInfo, AdapterKind};
        use crate::config::{AdapterPref, SchedulerMode};
        use tokio::net::UdpSocket;

        // Primary mock socket that drops queries (silent blackhole) while mock backup responds,
        // or test single-port blackhole? Wait: forward_dns_query_resilient races candidates[1..]
        // to `dst` OR alternate 1.1.1.1/8.8.8.8; to test failover purely offline over loopback,
        // let's have `dst` respond ONLY on the 2nd request (simulating 1st SIM timing out -> 2nd SIM succeeds)!
        let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = dns_sock.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            // 1st query dropped (blackholed primary SIM)
            let _ = dns_sock.recv_from(&mut buf).await;
            // 2nd query answered (backup SIM) with a valid public A record 155.133.248.36
            if let Ok((n, peer)) = dns_sock.recv_from(&mut buf).await {
                let mut resp = buf[..n].to_vec();
                resp[2] = 0x81;
                resp[3] = 0x80;
                resp[6] = 0x00;
                resp[7] = 0x01;
                resp.extend_from_slice(&[0xC0, 0x0C]);
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&60u32.to_be_bytes());
                resp.extend_from_slice(&4u16.to_be_bytes());
                resp.extend_from_slice(&[155, 133, 248, 36]);
                let _ = dns_sock.send_to(&resp, peer).await;
            }
        });

        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let mut prefs = std::collections::HashMap::new();
        for name in ["Sim1", "Sim2"] {
            prefs.insert(
                name.to_string(),
                AdapterPref { enabled: true, weight: 5, is_primary: false, data_cap_mb: None },
            );
        }
        sched.sync_adapters(
            &[
                AdapterInfo {
                    luid: 1, if_index: 0, friendly_name: "Sim1".into(), description: "Sim1".into(),
                    ipv4: Ipv4Addr::LOCALHOST, gateway: None, dns_servers: Vec::new(),
                    link_speed_mbps: 100, metric: 10, kind: AdapterKind::Cellular,
                },
                AdapterInfo {
                    luid: 2, if_index: 0, friendly_name: "Sim2".into(), description: "Sim2".into(),
                    ipv4: Ipv4Addr::LOCALHOST, gateway: None, dns_servers: Vec::new(),
                    link_speed_mbps: 100, metric: 20, kind: AdapterKind::Cellular,
                },
            ],
            &prefs,
        );

        let candidates = sched.select_candidates(RoutePolicy::Combine);
        let query = build_dns_query(1);
        let (resp, used_link) =
            forward_dns_query_resilient(&query, dst, &candidates, Duration::from_millis(120))
                .await
                .expect("expected backup adapter to recover blackholed DNS");
        let parsed = parse_all_a_responses(&resp, 0x1234);
        assert_eq!(parsed, vec![Ipv4Addr::new(155, 133, 248, 36)]);
        assert_ne!(
            used_link.info.friendly_name,
            candidates[0].info.friendly_name
        );
    }
}
