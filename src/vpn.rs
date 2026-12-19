use crate::adapter::{QATI_TUN_ADDR, QATI_TUN_NAME};
use crate::config::QatiConfig;
use crate::egress::{
    copy_split_counted, create_pinned_udp_socket, dial_tcp_with_racing_reserved, extract_http_host,
    extract_tls_sni, is_public_ipv4, is_routable_ipv4, parse_all_a_responses, AppByteTracker,
    CopyContext, DialParams, DialTarget, PinnedDnsResolver,
};
use crate::process::{PolicyRouter, ProcessResolver, RoutePolicy};
use crate::range_split::{handle_http_with_range_split, parse_splittable_http_get, RangeSplitCtx};
use crate::scheduler::{ConnGuard, LinkState, Scheduler};
use crate::telemetry::{LogLevel, TelemetryHub};
use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream, TcpConfig, TcpOptions};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::timeout;

const TUN_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);
const MTU: u16 = 4096;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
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
    #[cfg(debug_assertions)]
    {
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

#[cfg(windows)]
fn cleanup_orphan_qati_routes() -> usize {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        DeleteIpForwardEntry2, FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2,
        IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    // Locate only interface LUIDs belonging to our QatiVPN adapter so third-party VPN routes
    // (WireGuard, OpenVPN, etc.) are never touched.
    let mut qati_luids: Vec<u64> = Vec::new();
    let mut words: Vec<u64> = vec![0u64; (32 * 1024) / 8];
    let mut buf_len: u32 = (words.len() * 8) as u32;
    let mut status = ERROR_BUFFER_OVERFLOW;
    for _ in 0..5 {
        status = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                0,
                std::ptr::null(),
                words.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        };
        if status != ERROR_BUFFER_OVERFLOW {
            break;
        }
        let target = (buf_len as usize)
            .saturating_add((buf_len as usize) / 4)
            .saturating_add(4096);
        words.resize(target.div_ceil(8), 0u64);
        buf_len = (words.len() * 8) as u32;
    }
    if status == 0 && buf_len > 0 {
        unsafe {
            let mut ptr = words.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !ptr.is_null() {
                let aa = &*ptr;
                if !aa.FriendlyName.is_null() {
                    let mut len = 0usize;
                    while *aa.FriendlyName.add(len) != 0 {
                        len += 1;
                    }
                    let name = String::from_utf16_lossy(std::slice::from_raw_parts(
                        aa.FriendlyName,
                        len,
                    ));
                    if name
                        .to_ascii_lowercase()
                        .starts_with(&QATI_TUN_NAME.to_ascii_lowercase())
                    {
                        qati_luids.push(aa.Luid.Value);
                    }
                }
                ptr = aa.Next;
            }
        }
    }
    if qati_luids.is_empty() {
        return 0;
    }

    let mut removed = 0usize;
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) == 0 && !table.is_null() {
            let count = std::ptr::addr_of!((*table).NumEntries).read() as usize;
            if count > 0 {
                let first = std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>();
                let rows = std::slice::from_raw_parts(first, count);
                for row in rows {
                    if !qati_luids.contains(&row.InterfaceLuid.Value)
                        || row.DestinationPrefix.Prefix.si_family != AF_INET
                    {
                        continue;
                    }
                    let prefix_len = row.DestinationPrefix.PrefixLength;
                    let dest = Ipv4Addr::from(
                        row.DestinationPrefix
                            .Prefix
                            .Ipv4
                            .sin_addr
                            .S_un
                            .S_addr
                            .to_ne_bytes(),
                    );
                    let is_qati_split_route = prefix_len == 1
                        && (dest == Ipv4Addr::new(0, 0, 0, 0)
                            || dest == Ipv4Addr::new(128, 0, 0, 0));
                    if is_qati_split_route && DeleteIpForwardEntry2(row as *const _) == 0 {
                        removed += 1;
                    }
                }
            }
            FreeMibTable(table as *const _);
        }
    }
    removed
}

#[cfg(not(windows))]
fn cleanup_orphan_qati_routes() -> usize {
    0
}

pub struct VpnServer;

impl VpnServer {
    pub async fn run(
        config_state: Arc<RwLock<QatiConfig>>,
        scheduler: Arc<Scheduler>,
        resolver: Arc<ProcessResolver>,
        dns: Arc<PinnedDnsResolver>,
        telemetry: Arc<TelemetryHub>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> io::Result<()> {
        Self::run_with_ready(
            config_state,
            scheduler,
            resolver,
            dns,
            telemetry,
            shutdown_rx,
            None,
        )
        .await
    }

    pub async fn run_with_ready(
        config_state: Arc<RwLock<QatiConfig>>,
        scheduler: Arc<Scheduler>,
        resolver: Arc<ProcessResolver>,
        dns: Arc<PinnedDnsResolver>,
        telemetry: Arc<TelemetryHub>,
        mut shutdown_rx: watch::Receiver<bool>,
        mut ready_tx: Option<tokio::sync::oneshot::Sender<io::Result<()>>>,
    ) -> io::Result<()> {
        let cleaned = cleanup_orphan_qati_routes();
        if cleaned > 0 {
            telemetry.push_log(
                LogLevel::Warn,
                format!("Cleaned {cleaned} stale VPN route(s) from a previous unclean exit"),
            );
        }
        let mut tun_cfg = tun::Configuration::default();
        tun_cfg
            .tun_name(QATI_TUN_NAME)
            .address(QATI_TUN_ADDR)
            .netmask(TUN_MASK)
            .mtu(MTU)
            .up();

        #[cfg(windows)]
        {
            let dll = match locate_wintun_dll() {
                Ok(d) => d,
                Err(e) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(io::Error::new(e.kind(), e.to_string())));
                    }
                    return Err(e);
                }
            };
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

        let device = match tun::create_as_async(&tun_cfg) {
            Ok(d) => d,
            Err(e) => {
                let msg = e.to_string();
                let is_access = matches!(
                    &e,
                    tun::Error::Io(ioe)
                        if ioe.raw_os_error() == Some(5)
                            || ioe.kind() == io::ErrorKind::PermissionDenied
                ) || msg.contains("denied")
                    || msg.contains("Access")
                    || msg.contains("privilege");
                let mapped = if is_access {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("{msg} (Wintun VPN requires Administrator privileges)"),
                    )
                } else {
                    io::Error::other(msg)
                };
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(io::Error::new(mapped.kind(), mapped.to_string())));
                }
                return Err(mapped);
            }
        };

        #[cfg(windows)]
        let _route_guard = {
            use tun::AbstractDeviceExt;
            let luid = device.tun_luid();
            match RouteGuard::install(luid) {
                Ok(rg) => rg,
                Err(e) => {
                    if let Some(tx) = ready_tx.take() {
                        let _ = tx.send(Err(io::Error::new(e.kind(), e.to_string())));
                    }
                    return Err(e);
                }
            }
        };
        #[cfg(not(windows))]
        let _route_guard = match RouteGuard::install(0) {
            Ok(rg) => rg,
            Err(e) => {
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(io::Error::new(e.kind(), e.to_string())));
                }
                return Err(e);
            }
        };

        telemetry.push_log(
            LogLevel::Info,
            format!("Wintun VPN '{QATI_TUN_NAME}' active (MTU {MTU})"),
        );

        let mut stack_config = IpStackConfig::default();
        if let Err(e) = stack_config.mtu(MTU) {
            let err = io::Error::other(e.to_string());
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(Err(io::Error::new(err.kind(), err.to_string())));
            }
            return Err(err);
        }
        let mut tcp = TcpConfig::default();
        tcp.timeout = TCP_IDLE_TIMEOUT;
        tcp.max_unacked_bytes = 4 * 1024 * 1024;
        tcp.read_buffer_size = 4 * 1024 * 1024;
        // Fast local Wintun RTO (60ms base; <1ms kernel RTT) so any dropped local packet
        // recovers ~4x faster instead of waiting 250ms.
        tcp.rto = Duration::from_millis(60);
        tcp.max_retransmit_count = 10;
        tcp.options = Some(vec![TcpOptions::MaximumSegmentSize(MTU - 40)]);
        stack_config.with_tcp_config(tcp);
        stack_config.udp_timeout(UDP_IDLE_TIMEOUT);

        #[cfg(windows)]
        let mut stack = match device.split() {
            Ok((writer, reader)) => IpStack::new_split(stack_config, reader, writer),
            Err(e) => {
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(Err(io::Error::new(e.kind(), e.to_string())));
                }
                return Err(e);
            }
        };
        #[cfg(not(windows))]
        let mut stack = IpStack::new(stack_config, device);

        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(Ok(()));
        }

        let mut flow_tasks: JoinSet<()> = JoinSet::new();
        loop {
            while flow_tasks.try_join_next().is_some() {}
            tokio::select! {
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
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
                            flow_tasks.spawn(async move {
                                handle_vpn_tcp(flow, cfg, sched, res, dns_c, tel).await;
                            });
                        }
                        Ok(IpStackStream::Udp(flow)) => {
                            let cfg = config_state.clone();
                            let sched = scheduler.clone();
                            let res = resolver.clone();
                            let tel = telemetry.clone();
                            flow_tasks.spawn(async move {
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
        flow_tasks.abort_all();
        while flow_tasks.join_next().await.is_some() {}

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
        let g = config_state.read().unwrap_or_else(|e| e.into_inner());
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
        // Loop-read up to 8 KiB within a short deadline so split HTTP headers and
        // Post-Quantum TLS 1.3 ClientHellos (X25519MLKEM768 ~1600+ B) are captured intact.
        let mut buf = [0u8; 4096];
        let total_deadline = tokio::time::Instant::now() + Duration::from_millis(90);
        while initial_buf.len() < 8192 {
            let step_wait = if initial_buf.is_empty() {
                total_deadline.saturating_duration_since(tokio::time::Instant::now())
            } else {
                total_deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .min(Duration::from_millis(25))
            };
            if step_wait.is_zero() {
                break;
            }
            match timeout(step_wait, flow.read(&mut buf)).await {
                Ok(Ok(0)) => {
                    if initial_buf.is_empty() {
                        return;
                    }
                    break;
                }
                Ok(Err(_)) => return,
                Ok(Ok(n)) => {
                    initial_buf.extend_from_slice(&buf[..n]);
                    if dst_port == 80 && initial_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if dst_port == 443 && initial_buf.len() >= 5 && initial_buf[0] == 0x16 {
                        let rec_len = u16::from_be_bytes([initial_buf[3], initial_buf[4]]) as usize;
                        if initial_buf.len() >= 5 + rec_len {
                            break;
                        }
                    } else if dst_port == 443 && !initial_buf.is_empty() && initial_buf[0] != 0x16 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }

    if need_http_split && !initial_buf.is_empty() {
        if let Some(http_head) = parse_splittable_http_get(&initial_buf) {
            if let Err(e) = handle_http_with_range_split(
                flow,
                http_head,
                dst,
                RangeSplitCtx {
                    proc_name: proc_name.clone(),
                    scheduler,
                    dns,
                    telemetry: telemetry.clone(),
                    race_delay,
                    connect_timeout,
                    experimental,
                },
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
    let reserved_ptr = dial_guard.as_ref().map(|g| g.link().clone());
    let dial_params = DialParams {
        race_delay,
        connect_timeout,
        sni_host: sni_host.as_deref(),
        dns: Some(&dns),
        parallel_dns_race: experimental.use_parallel_dns_race(),
        cdn_edge_scoring: experimental.use_cdn_edge_scoring(),
        pre_reserved: reserved_ptr.as_ref(),
        sequential_failover: policy == RoutePolicy::BypassPrimary,
    };
    let dial_start = Instant::now();
    match dial_tcp_with_racing_reserved(&DialTarget::Addr(dst), candidates, &scheduler, dial_params).await
    {
        Ok((mut remote, link)) => {
            if telemetry.is_diag_enabled() {
                let info = link.current_info();
                telemetry.record_diag(
                    "tcp_dial",
                    serde_json::json!({
                        "ok": true,
                        "proc": &proc_name,
                        "dst": dst.to_string(),
                        "sni": sni_host.as_deref(),
                        "adapter": info.friendly_name,
                        "if_idx": info.if_index,
                        "dial_ms": dial_start.elapsed().as_millis() as u64,
                    }),
                );
            }
            // Release reservation early if racing picked a different adapter.
            let dial_guard = if dial_guard
                .as_ref()
                .is_some_and(|g| Arc::ptr_eq(g.link(), &link))
            {
                dial_guard
            } else {
                drop(dial_guard);
                None
            };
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
                                // TCP_NODELAY is already enabled; yield without incurring Windows'
                                // 15.6 ms timer sleep granularity per TLS handshake.
                                tokio::task::yield_now().await;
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
            let if_idx = link.info.if_index;
            telemetry.push_flow(
                proc_name.clone(),
                dst.to_string(),
                "TCP",
                policy.label(),
                adapter_name.clone(),
                0,
            );
            let tracker = AppByteTracker::new(&telemetry, &proc_name, &adapter_name);
            let (lr, lw) = flow.into_split();
            let (rr, rw) = remote.into_split();
            let flow_start = Instant::now();
            let res = copy_split_counted(
                lr,
                lw,
                rr,
                rw,
                CopyContext {
                    link,
                    dial_guard,
                    app_tracker: Some(tracker),
                    edge_feedback: edge_fb,
                    timeouts: crate::egress::CopyTimeouts::default(),
                },
            )
            .await;
            let (tx_b, rx_b, err_str) = match res {
                Ok((t, r)) => (t, r, None),
                Err(e) => {
                    let es = e.to_string();
                    telemetry.push_log(
                        LogLevel::Warn,
                        format!("TCP stream ended with error ({proc_name} -> {dst}): {es}"),
                    );
                    (0, 0, Some(es))
                }
            };
            if telemetry.is_diag_enabled() {
                telemetry.record_diag(
                    "tcp_flow_end",
                    serde_json::json!({
                        "proc": &proc_name,
                        "dst": dst.to_string(),
                        "sni": sni_host.as_deref(),
                        "adapter": &adapter_name,
                        "if_idx": if_idx,
                        "tx": tx_b,
                        "rx": rx_b,
                        "dur_ms": flow_start.elapsed().as_millis() as u64,
                        "err": err_str,
                    }),
                );
            }
            let bytes = tx_b + rx_b;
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
            if telemetry.is_diag_enabled() {
                telemetry.record_diag(
                    "tcp_dial",
                    serde_json::json!({
                        "ok": false,
                        "proc": &proc_name,
                        "dst": dst.to_string(),
                        "sni": sni_host.as_deref(),
                        "dial_ms": dial_start.elapsed().as_millis() as u64,
                        "err": e.to_string(),
                    }),
                );
            }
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
    let (output_mode, whitelist, sticky_ports, force_ipv4_dns, block_quic_udp443) = {
        let g = config_state.read().unwrap_or_else(|e| e.into_inner());
        (
            g.output_mode,
            g.whitelist.clone(),
            g.sticky_ports.clone(),
            g.force_ipv4_dns,
            g.block_quic_udp443,
        )
    };

    // Fast-path QUIC/HTTP3 drop in Global mode before touching Win32 UDP tables (unless sticky).
    if block_quic_udp443
        && dst.port() == 443
        && output_mode == crate::config::OutputMode::VpnGlobal
        && !sticky_ports.contains(&443)
    {
        return;
    }

    let src = flow.local_addr();
    let mut proc_info = match src {
        SocketAddr::V4(v4) => resolver.lookup_udp(*v4.ip(), v4.port()),
        SocketAddr::V6(_) => None,
    };
    if proc_info.is_none() {
        tokio::time::sleep(Duration::from_millis(2)).await;
        proc_info = match src {
            SocketAddr::V4(v4) => resolver.lookup_udp(*v4.ip(), v4.port()),
            SocketAddr::V6(_) => None,
        };
    }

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
    if block_quic_udp443 && dst.port() == 443 && policy == RoutePolicy::Combine {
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
    let mut total_bytes = 0u64;
    let mut last_adapter_name = link.info.friendly_name.clone();

    if dst.port() == 53 {
        let (mut lr, mut lw) = tokio::io::split(flow);
        type DnsTaskResult = Result<(Vec<u8>, Arc<LinkState>, u64), ()>;
        let mut dns_tasks: JoinSet<DnsTaskResult> = JoinSet::new();
        let mut up_buf = [0u8; 4096];
        let idle = tokio::time::sleep(DNS_IDLE_TIMEOUT);
        tokio::pin!(idle);
        let cands_arc = Arc::new(candidates);

        loop {
            tokio::select! {
                _ = &mut idle => break,
                r = lr.read(&mut up_buf) => {
                    match r {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            idle.as_mut().reset(tokio::time::Instant::now() + DNS_IDLE_TIMEOUT);
                            if force_ipv4_dns {
                                if let Some(empty_aaaa) = synthesize_empty_aaaa_reply(&up_buf[..n]) {
                                    let _ = lw.write_all(&empty_aaaa).await;
                                    continue;
                                }
                            }
                            if dns_tasks.len() < 32 {
                                let q = up_buf[..n].to_vec();
                                let cands = cands_arc.clone();
                                dns_tasks.spawn(async move {
                                    let qlen = q.len() as u64;
                                    forward_dns_query_resilient(&q, dst, &cands, Duration::from_millis(600))
                                        .await
                                        .map(|(resp, used)| (resp, used, qlen))
                                        .ok_or(())
                                });
                            }
                        }
                    }
                }
                Some(task_res) = dns_tasks.join_next(), if !dns_tasks.is_empty() => {
                    match task_res {
                        Ok(Ok((resp, used_link, qlen))) => {
                            idle.as_mut().reset(tokio::time::Instant::now() + DNS_IDLE_TIMEOUT);
                            last_adapter_name = used_link.info.friendly_name.clone();
                            let r64 = resp.len() as u64;
                            used_link.add_tx_bytes(qlen);
                            used_link.add_rx_bytes(r64);
                            telemetry.record_app_bytes(&proc_name, &last_adapter_name, r64, qlen);
                            total_bytes += qlen + r64;
                            if lw.write_all(&resp).await.is_err() {
                                break;
                            }
                        }
                        Ok(Err(())) => {
                            if telemetry.is_diag_enabled() {
                                telemetry.record_diag(
                                    "dns_fail",
                                    serde_json::json!({
                                        "proc": &proc_name,
                                        "dst": dst.to_string(),
                                    }),
                                );
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
        }
        dns_tasks.abort_all();
    } else {
        let udp_start = Instant::now();
        let mut connected = None;
        for cand in &candidates {
            if let Ok(sock) = create_pinned_udp_socket(&cand.info) {
                if sock.connect(dst).await.is_ok() {
                    connected = Some((cand.clone(), sock));
                    break;
                }
            }
        }
        let Some((link, wan_sock)) = connected else {
            if telemetry.is_diag_enabled() {
                telemetry.record_diag(
                    "udp_flow_end",
                    serde_json::json!({
                        "proc": &proc_name,
                        "dst": dst.to_string(),
                        "adapter": serde_json::Value::Null,
                        "bytes": 0,
                        "dur_ms": udp_start.elapsed().as_millis() as u64,
                        "err": "UDP socket connect failed across all adapters",
                    }),
                );
            }
            telemetry.push_log(
                LogLevel::Warn,
                format!("UDP socket connect failed across all adapters ({proc_name} -> {dst})"),
            );
            return;
        };
        last_adapter_name = link.info.friendly_name.clone();
        // Track non-DNS UDP flows (QUIC / HTTP3 / games) so heavy UDP downloads are
        // visible to the scheduler & Auto-Behavioral Engine.
        let udp_guard = ConnGuard::acquire(link.clone());
        let app_counter = telemetry.register_app_counter(&proc_name, &link.info.friendly_name);
        let mut flow = flow;
        let mut up_buf = vec![0u8; 8192];
        let mut down_buf = vec![0u8; 8192];
        let idle = tokio::time::sleep(UDP_IDLE_TIMEOUT);
        tokio::pin!(idle);
        let mut udp_err: Option<String> = None;

        loop {
            tokio::select! {
                _ = &mut idle => break,
                r = flow.read(&mut up_buf) => {
                    match r {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            idle.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                            match wan_sock.send(&up_buf[..n]).await {
                                Ok(sent) => {
                                    let s64 = sent as u64;
                                    total_bytes += s64;
                                    link.add_tx_bytes(s64);
                                    app_counter.add_tx(s64);
                                    if total_bytes >= 64 * 1024 {
                                        udp_guard.mark_bulk();
                                    }
                                }
                                Err(e)
                                    if e.kind() != io::ErrorKind::WouldBlock
                                        && e.kind() != io::ErrorKind::InvalidInput
                                        && e.raw_os_error() != Some(10022) =>
                                {
                                    let es = e.to_string();
                                    udp_err = Some(es.clone());
                                    telemetry.push_log(
                                        LogLevel::Warn,
                                        format!("UDP send error ({proc_name} -> {dst}): {es}"),
                                    );
                                }
                                Err(_) => {}
                            }
                        }
                    }
                }
                r = wan_sock.recv(&mut down_buf) => {
                    match r {
                        Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::WouldBlock) => continue,
                        Err(e) => {
                            udp_err = Some(e.to_string());
                            break;
                        }
                        Ok(n) => {
                            idle.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                            if flow.write(&down_buf[..n]).await.is_err() {
                                break;
                            }
                            let n64 = n as u64;
                            total_bytes += n64;
                            link.add_rx_bytes(n64);
                            app_counter.add_rx(n64);
                            if total_bytes >= 64 * 1024 {
                                udp_guard.mark_bulk();
                            }
                        }
                    }
                }
            }
        }
        let dur_ms = udp_start.elapsed().as_millis() as u64;
        if telemetry.is_diag_enabled() && (udp_err.is_some() || dur_ms >= 5_000) {
            telemetry.record_diag(
                "udp_flow_end",
                serde_json::json!({
                    "proc": &proc_name,
                    "dst": dst.to_string(),
                    "adapter": &last_adapter_name,
                    "bytes": total_bytes,
                    "dur_ms": dur_ms,
                    "err": udp_err,
                }),
            );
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
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let rec_end = (5 + rec_len).min(buf.len());
    let hs = &buf[5..rec_end];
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

fn is_known_dns_sinkhole(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    (o[0] == 10 && o[1] == 10 && o[2] == 34) || ip.is_unspecified() || ip.is_loopback()
}

async fn query_udp_dns_once(
    link: Arc<LinkState>,
    query: &[u8],
    txid: u16,
    target: SocketAddr,
    wait_dur: Duration,
    allow_private_lan: bool,
) -> Option<(Vec<u8>, Arc<LinkState>)> {
    let sock = create_pinned_udp_socket(&link.info).ok()?;
    sock.send_to(query, target).await.ok()?;
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + wait_dur;
    while let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) {
        let Ok(Ok((n, from))) = timeout(rem, sock.recv_from(&mut buf)).await else {
            break;
        };
        if from != target || n < 12 || u16::from_be_bytes([buf[0], buf[1]]) != txid {
            continue;
        }
        let dns_flags = u16::from_be_bytes([buf[2], buf[3]]);
        let is_resp = (dns_flags & 0x8000) != 0;
        let rcode = dns_flags & 0x000F;
        if !is_resp || matches!(rcode, 1 | 2 | 5) {
            return None; // Resolver failed/refused/reflected -> fail over to next adapter/resolver
        }
        let resp = buf[..n].to_vec();
        let a_ips = parse_all_a_responses(&resp, txid);
        if !a_ips.is_empty() {
            // Forged DPI sinkhole reply (e.g. 10.10.34.x, 0.0.0.0, 127.0.0.1) arrives fast on
            // Iranian networks; keep listening on this socket until `deadline` for the real reply!
            if a_ips.iter().any(|ip| is_known_dns_sinkhole(*ip)) {
                continue;
            }
            if !allow_private_lan && a_ips.iter().all(|ip| !is_public_ipv4(*ip)) {
                continue;
            }
        }
        return Some((resp, link));
    }
    None
}

/// Forwards a DNS query with automatic failover across adapters and alternate resolvers
/// if the primary path times out or returns poisoned sinkhole answers.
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
        query_udp_dns_once(candidates[0].clone(), query, txid, dst, timeout_primary, false).await
    {
        return Some(ok);
    }

    let mut alt_dsts: Vec<SocketAddr> = Vec::new();
    for fallback_ip in [
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(9, 9, 9, 9),
    ] {
        let fb = SocketAddr::V4(SocketAddrV4::new(fallback_ip, dst.port()));
        if fb != dst {
            alt_dsts.push(fb);
        }
    }

    let mut set = JoinSet::new();
    let q_arc: Arc<[u8]> = Arc::from(query);
    let race_timeout = Duration::from_millis(1500);

    for link in candidates.iter().skip(1) {
        let q = q_arc.clone();
        let l = link.clone();
        set.spawn(async move { query_udp_dns_once(l, &q, txid, dst, race_timeout, false).await });
    }
    for &alt in &alt_dsts {
        for link in candidates {
            let q = q_arc.clone();
            let l = link.clone();
            set.spawn(
                async move { query_udp_dns_once(l, &q, txid, alt, race_timeout, false).await },
            );
        }
    }
    // Race each adapter's own ISP/router DNS server too (some ISPs block UDP/53 to public resolvers
    // while answering on router/carrier DNS). Sinkhole answers are still filtered inside `query_udp_dns_once`.
    for link in candidates {
        if let Some(&adapter_dns) = link.info.dns_servers.first() {
            let carrier_dst = SocketAddr::V4(SocketAddrV4::new(adapter_dns, 53));
            if carrier_dst != dst && !alt_dsts.contains(&carrier_dst) {
                let q = q_arc.clone();
                let l = link.clone();
                set.spawn(async move {
                    query_udp_dns_once(l, &q, txid, carrier_dst, race_timeout, false).await
                });
            }
        }
    }

    while let Some(res) = set.join_next().await {
        if let Ok(Some(hit)) = res {
            set.abort_all();
            return Some(hit);
        }
    }

    // Last resort for legitimate LAN/intranet hostnames (e.g. router.local -> 192.168.1.1):
    // accept non-sinkhole private A records from the original resolver.
    query_udp_dns_once(
        candidates[0].clone(),
        query,
        txid,
        dst,
        Duration::from_millis(500),
        true,
    )
    .await
}

/// If `query` is a standard DNS AAAA (type 28, class IN) query with QDCOUNT == 1,
/// synthesizes a minimal empty NOERROR DNS response so Windows uses IPv4 A records
/// instead of bypassing Qati's IPv4 TUN adapter over IPv6.
pub fn synthesize_empty_aaaa_reply(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if (flags & 0xF800) != 0 {
        return None; // Not a standard query (QR != 0 or Opcode != 0)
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

    fn ipv4_checksum(hdr: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for chunk in hdr.chunks(2) {
            let v = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]]) as u32
            } else {
                (chunk[0] as u32) << 8
            };
            sum += v;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp_and_payload: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for b in [src.octets(), dst.octets()] {
            sum += u16::from_be_bytes([b[0], b[1]]) as u32;
            sum += u16::from_be_bytes([b[2], b[3]]) as u32;
        }
        sum += 6u32; // TCP proto
        sum += tcp_and_payload.len() as u32;
        for chunk in tcp_and_payload.chunks(2) {
            let v = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]]) as u32
            } else {
                (chunk[0] as u32) << 8
            };
            sum += v;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    struct TcpTestSpec<'a> {
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        options: &'a [u8],
    }

    fn build_tcp_ip_packet(spec: TcpTestSpec<'_>) -> Vec<u8> {
        let TcpTestSpec {
            src,
            src_port,
            dst,
            dst_port,
            seq,
            ack,
            flags,
            window,
            options,
        } = spec;
        let padded_opt_len = (options.len() + 3) & !3;
        let tcp_hdr_len = 20 + padded_opt_len;
        let total_len = 20 + tcp_hdr_len;
        let mut pkt = vec![0u8; total_len];

        // IPv4 header
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[6] = 0x40; // DF
        pkt[8] = 64; // TTL
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_csum = ipv4_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        // TCP header
        let t = &mut pkt[20..];
        t[0..2].copy_from_slice(&src_port.to_be_bytes());
        t[2..4].copy_from_slice(&dst_port.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = ((tcp_hdr_len / 4) as u8) << 4;
        t[13] = flags;
        t[14..16].copy_from_slice(&window.to_be_bytes());
        if !options.is_empty() {
            t[20..20 + options.len()].copy_from_slice(options);
        }
        let t_csum = tcp_checksum(src, dst, t);
        t[16..18].copy_from_slice(&t_csum.to_be_bytes());
        pkt
    }

    async fn read_ipv4_packet<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
        let mut hdr = [0u8; 20];
        r.read_exact(&mut hdr).await?;
        let total_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let mut pkt = vec![0u8; total_len];
        pkt[..20].copy_from_slice(&hdr);
        if total_len > 20 {
            r.read_exact(&mut pkt[20..]).await?;
        }
        Ok(pkt)
    }

    fn tcp_has_window_scale(pkt: &[u8]) -> Option<u8> {
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let tcp_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
        let opts = &pkt[ihl + 20..ihl + tcp_off];
        let mut i = 0usize;
        while i < opts.len() {
            match opts[i] {
                0 => break,
                1 => i += 1,
                3 if i + 2 < opts.len() && opts[i + 1] == 3 => return Some(opts[i + 2]),
                _ => {
                    if i + 1 >= opts.len() || opts[i + 1] < 2 {
                        break;
                    }
                    i += opts[i + 1] as usize;
                }
            }
        }
        None
    }

    #[tokio::test]
    async fn vpn_ipstack_window_scaling_and_high_throughput() {
        const TOTAL_BYTES: usize = 16 * 1024 * 1024;
        let (mut app_tun, stack_tun) = tokio::io::duplex(4 * 1024 * 1024);

        let mut stack_cfg = IpStackConfig::default();
        stack_cfg.mtu(MTU).unwrap();
        let mut tcp = TcpConfig::default();
        tcp.max_unacked_bytes = 4 * 1024 * 1024;
        tcp.read_buffer_size = 4 * 1024 * 1024;
        tcp.rto = Duration::from_millis(250);
        tcp.max_retransmit_count = 8;
        tcp.options = Some(vec![TcpOptions::MaximumSegmentSize(MTU - 40)]);
        stack_cfg.with_tcp_config(tcp);

        let mut stack = IpStack::new(stack_cfg, stack_tun);

        let client_ip = Ipv4Addr::new(198, 18, 0, 1);
        let server_ip = Ipv4Addr::new(1, 2, 3, 4);
        let client_port = 40001u16;
        let server_port = 443u16;
        let client_isn = 0x1000_0000u32;

        // SYN with MSS=4056 + WindowScale(8)
        let mss_u16 = (MTU - 40).to_be_bytes();
        let syn_opts = [2u8, 4, mss_u16[0], mss_u16[1], 3, 3, 8, 1];
        let syn = build_tcp_ip_packet(TcpTestSpec {
            src: client_ip,
            src_port: client_port,
            dst: server_ip,
            dst_port: server_port,
            seq: client_isn,
            ack: 0,
            flags: 0x02,
            window: 65535,
            options: &syn_opts,
        });
        app_tun.write_all(&syn).await.unwrap();

        let IpStackStream::Tcp(mut flow) = stack.accept().await.unwrap() else {
            panic!("expected tcp stream");
        };

        // Verify SYN-ACK includes RFC 7323 WindowScale
        let syn_ack = read_ipv4_packet(&mut app_tun).await.unwrap();
        let ws = tcp_has_window_scale(&syn_ack);
        assert!(ws.is_some(), "SYN-ACK must negotiate RFC 7323 WindowScale");
        let server_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

        // Complete 3-way handshake with scaled window = 16384 << 8 = 4 MB
        let ack_hs = build_tcp_ip_packet(TcpTestSpec {
            src: client_ip,
            src_port: client_port,
            dst: server_ip,
            dst_port: server_port,
            seq: client_isn + 1,
            ack: server_isn + 1,
            flags: 0x10,
            window: 16384,
            options: &[],
        });
        app_tun.write_all(&ack_hs).await.unwrap();

        let payload: Vec<u8> = (0..TOTAL_BYTES).map(|i| ((i * 17) & 0xFF) as u8).collect();
        let payload_expected = payload.clone();

        let start = std::time::Instant::now();
        let sender_task = tokio::spawn(async move {
            flow.write_all(&payload).await.unwrap();
            flow
        });

        let mut received = vec![0u8; TOTAL_BYTES];
        let mut recvd = 0usize;
        let mut last_acked = 0usize;
        while recvd < TOTAL_BYTES {
            let pkt = read_ipv4_packet(&mut app_tun).await.unwrap();
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            let tcp_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
            let data = &pkt[ihl + tcp_off..];
            if data.is_empty() {
                continue;
            }
            let pkt_seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
            let rel = pkt_seq.wrapping_sub(server_isn + 1) as usize;
            if rel + data.len() <= TOTAL_BYTES && rel == recvd {
                received[rel..rel + data.len()].copy_from_slice(data);
                recvd += data.len();
            }
            if recvd - last_acked >= 128 * 1024 || recvd == TOTAL_BYTES {
                let ack_pkt = build_tcp_ip_packet(TcpTestSpec {
                    src: client_ip,
                    src_port: client_port,
                    dst: server_ip,
                    dst_port: server_port,
                    seq: client_isn + 1,
                    ack: server_isn + 1 + recvd as u32,
                    flags: 0x10,
                    window: 16384,
                    options: &[],
                });
                app_tun.write_all(&ack_pkt).await.unwrap();
                last_acked = recvd;
            }
        }
        let elapsed = start.elapsed().as_secs_f64();
        let _flow = sender_task.await.unwrap();
        assert_eq!(received, payload_expected);
        let mb_s = (TOTAL_BYTES as f64 / (1024.0 * 1024.0)) / elapsed.max(0.0001);
        println!("Simulated ipstack 16 MB WindowScale throughput: {mb_s:.1} MB/s ({elapsed:.3}s)");
        assert!(mb_s > 15.0, "expected >15 MB/s with RFC 7323 window scaling, got {mb_s:.1} MB/s");
    }

    #[tokio::test]
    async fn vpn_ipstack_rto_recovers_dropped_packet_without_stalling() {
        const TOTAL_BYTES: usize = 512 * 1024;
        let (mut app_tun, stack_tun) = tokio::io::duplex(2 * 1024 * 1024);

        let mut stack_cfg = IpStackConfig::default();
        stack_cfg.mtu(MTU).unwrap();
        let mut tcp = TcpConfig::default();
        tcp.max_unacked_bytes = 4 * 1024 * 1024;
        tcp.read_buffer_size = 4 * 1024 * 1024;
        tcp.rto = Duration::from_millis(250);
        tcp.max_retransmit_count = 8;
        tcp.options = Some(vec![TcpOptions::MaximumSegmentSize(MTU - 40)]);
        stack_cfg.with_tcp_config(tcp);

        let mut stack = IpStack::new(stack_cfg, stack_tun);

        let client_ip = Ipv4Addr::new(198, 18, 0, 1);
        let server_ip = Ipv4Addr::new(1, 2, 3, 5);
        let client_port = 40002u16;
        let server_port = 443u16;
        let client_isn = 0x2000_0000u32;

        let syn = build_tcp_ip_packet(TcpTestSpec {
            src: client_ip,
            src_port: client_port,
            dst: server_ip,
            dst_port: server_port,
            seq: client_isn,
            ack: 0,
            flags: 0x02,
            window: 65535,
            options: &[3, 3, 8, 1],
        });
        app_tun.write_all(&syn).await.unwrap();

        let IpStackStream::Tcp(mut flow) = stack.accept().await.unwrap() else {
            panic!("expected tcp stream");
        };
        let syn_ack = read_ipv4_packet(&mut app_tun).await.unwrap();
        let server_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

        let ack_hs = build_tcp_ip_packet(TcpTestSpec {
            src: client_ip,
            src_port: client_port,
            dst: server_ip,
            dst_port: server_port,
            seq: client_isn + 1,
            ack: server_isn + 1,
            flags: 0x10,
            window: 16384,
            options: &[],
        });
        app_tun.write_all(&ack_hs).await.unwrap();

        let payload: Vec<u8> = (0..TOTAL_BYTES).map(|i| ((i * 13) & 0xFF) as u8).collect();
        let payload_expected = payload.clone();
        let sender_task = tokio::spawn(async move {
            flow.write_all(&payload).await.unwrap();
            flow
        });

        let mut buf_map = std::collections::BTreeMap::<usize, Vec<u8>>::new();
        let mut dropped_once = false;
        let mut contiguous = 0usize;

        while contiguous < TOTAL_BYTES {
            let pkt = tokio::time::timeout(Duration::from_secs(4), read_ipv4_packet(&mut app_tun))
                .await
                .expect("timed out waiting for RTO recovery — stalled!")
                .unwrap();
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            let tcp_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
            let data = &pkt[ihl + tcp_off..];
            if data.is_empty() {
                continue;
            }
            let pkt_seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
            let rel = pkt_seq.wrapping_sub(server_isn + 1) as usize;

            // Intentionally drop packet #3 once and do NOT ACK anything past it, proving the
            // 200ms RTO timer retransmits it cleanly without needing a client dup-ACK!
            if !dropped_once && rel > 8000 {
                dropped_once = true;
                continue;
            }

            buf_map.entry(rel).or_insert_with(|| data.to_vec());
            while let Some(seg) = buf_map.get(&contiguous) {
                contiguous += seg.len();
            }
        }

        assert!(dropped_once);
        let mut reassembled = Vec::with_capacity(TOTAL_BYTES);
        let mut cur = 0usize;
        while cur < TOTAL_BYTES {
            let seg = buf_map.get(&cur).unwrap();
            reassembled.extend_from_slice(seg);
            cur += seg.len();
        }
        let _flow = sender_task.await.unwrap();
        assert_eq!(reassembled, payload_expected);
    }
}
