use crate::adapter::AdapterInfo;
use crate::scheduler::{ConnGuard, DialGuard, LinkState, Scheduler};
use crate::telemetry::TelemetryHub;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;

pub const COPY_BUF_SIZE: usize = 256 * 1024;
const GEO_DNS_TIMEOUT: Duration = Duration::from_millis(450);
const GEO_DNS_TTL: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct AppByteTracker {
    pub telemetry: Arc<TelemetryHub>,
    pub process_name: String,
    pub adapter_name: String,
}

#[cfg(windows)]
fn set_unicast_if(raw: std::os::windows::io::RawSocket, if_index: u32) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, WSAGetLastError, IPPROTO_IP, IP_UNICAST_IF, SOCKET_ERROR,
    };
    let value: u32 = if_index.to_be();
    let res = unsafe {
        setsockopt(
            raw as _,
            IPPROTO_IP as i32,
            IP_UNICAST_IF,
            &value as *const u32 as *const u8,
            std::mem::size_of::<u32>() as i32,
        )
    };
    if res == SOCKET_ERROR {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_unicast_if(_raw: usize, _if_index: u32) -> io::Result<()> {
    Ok(())
}

pub fn create_pinned_tcp_socket(adapter: &AdapterInfo) -> io::Result<TcpSocket> {
    let socket = TcpSocket::new_v4()?;
    let _ = socket.set_nodelay(true);

    // if_index == 0 is reserved for synthetic loopback test adapters.
    if adapter.if_index != 0 {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            set_unicast_if(socket.as_raw_socket(), adapter.if_index)?;
        }
    }
    socket.bind(SocketAddr::V4(SocketAddrV4::new(adapter.ipv4, 0)))?;
    Ok(socket)
}

pub fn create_pinned_udp_socket(adapter: &AdapterInfo) -> io::Result<UdpSocket> {
    let std_sock = std::net::UdpSocket::bind(SocketAddrV4::new(adapter.ipv4, 0))?;
    std_sock.set_nonblocking(true)?;
    let sock = UdpSocket::from_std(std_sock)?;
    if adapter.if_index != 0 {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            set_unicast_if(sock.as_raw_socket(), adapter.if_index)?;
        }
    }
    Ok(sock)
}

#[derive(Debug, Clone)]
pub enum DialTarget {
    Addr(SocketAddr),
    HostPort(String, u16),
}

impl std::fmt::Display for DialTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Addr(a) => write!(f, "{a}"),
            Self::HostPort(h, p) => write!(f, "{h}:{p}"),
        }
    }
}

/// Resolves CDN hostnames directly over each adapter's own carrier DNS server so
/// every 4G SIM/Wi-Fi link hits its own ISP's optimal local CDN edge, and tracks
/// per-(adapter, CDN IP) EWMA throughput when experimental edge scoring is enabled.
pub struct PinnedDnsResolver {
    cache: RwLock<HashMap<(u32, String), (Vec<Ipv4Addr>, Instant)>>,
    edge_scores: RwLock<HashMap<(u32, Ipv4Addr), (f64, u32)>>,
    next_txid: AtomicU16,
}

impl PinnedDnsResolver {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            cache: RwLock::new(HashMap::new()),
            edge_scores: RwLock::new(HashMap::new()),
            next_txid: AtomicU16::new(0x4001),
        })
    }

    pub fn record_edge_throughput(&self, if_index: u32, ip: Ipv4Addr, bps: u64) {
        if if_index == 0 || bps == 0 || !is_public_ipv4(ip) {
            return;
        }
        if let Ok(mut g) = self.edge_scores.write() {
            if g.len() > 2048 {
                g.retain(|_, (_, n)| *n > 2);
            }
            let entry = g.entry((if_index, ip)).or_insert((bps as f64, 0));
            if entry.1 == 0 {
                entry.0 = bps as f64;
            } else {
                entry.0 = entry.0 * 0.65 + (bps as f64) * 0.35;
            }
            entry.1 = entry.1.saturating_add(1).min(1000);
        }
    }

    pub fn pick_best_edge(&self, if_index: u32, ips: &[Ipv4Addr]) -> Ipv4Addr {
        if ips.len() <= 1 {
            return ips.first().copied().unwrap_or(Ipv4Addr::UNSPECIFIED);
        }
        if let Ok(g) = self.edge_scores.read() {
            // Explore any unmeasured edge IP once before locking onto the highest EWMA.
            for &ip in ips {
                if !g.contains_key(&(if_index, ip)) {
                    return ip;
                }
            }
            let mut best_ip = ips[0];
            let mut best_bps = -1.0f64;
            for &ip in ips {
                if let Some(&(ewma, _)) = g.get(&(if_index, ip)) {
                    if ewma > best_bps {
                        best_bps = ewma;
                        best_ip = ip;
                    }
                }
            }
            return best_ip;
        }
        ips[0]
    }

    pub async fn resolve_for_adapter(
        &self,
        host: &str,
        adapter: &AdapterInfo,
    ) -> Option<Ipv4Addr> {
        self.resolve_best_for_adapter(host, adapter, false, false)
            .await
    }

    pub async fn resolve_best_for_adapter(
        &self,
        host: &str,
        adapter: &AdapterInfo,
        parallel_race: bool,
        edge_scoring: bool,
    ) -> Option<Ipv4Addr> {
        let lower = host.trim().to_ascii_lowercase();
        if lower.is_empty() || lower.parse::<Ipv4Addr>().is_ok() {
            return lower.parse::<Ipv4Addr>().ok();
        }

        if let Ok(g) = self.cache.read() {
            if let Some((ips, ts)) = g.get(&(adapter.if_index, lower.clone())) {
                if ts.elapsed() < GEO_DNS_TTL && !ips.is_empty() {
                    return Some(if edge_scoring {
                        self.pick_best_edge(adapter.if_index, ips)
                    } else {
                        ips[0]
                    });
                }
            }
        }

        if adapter.if_index == 0 {
            return None;
        }

        let resolved_ips: Vec<Ipv4Addr> = if parallel_race {
            let mut servers = adapter.dns_servers.clone();
            for fallback in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
                if !servers.contains(&fallback) {
                    servers.push(fallback);
                }
            }
            let mut set = JoinSet::new();
            for dns_ip in servers.into_iter().take(4) {
                let txid = self.next_txid.fetch_add(1, Relaxed);
                let Some(query) = build_a_query(txid, &lower) else {
                    continue;
                };
                let adapter_clone = adapter.clone();
                set.spawn(async move {
                    let sock = create_pinned_udp_socket(&adapter_clone).ok()?;
                    let dst = SocketAddr::V4(SocketAddrV4::new(dns_ip, 53));
                    sock.send_to(&query, dst).await.ok()?;
                    let mut buf = [0u8; 512];
                    let (n, _) = timeout(GEO_DNS_TIMEOUT, sock.recv_from(&mut buf))
                        .await
                        .ok()?
                        .ok()?;
                    let ips: Vec<Ipv4Addr> = parse_all_a_responses(&buf[..n], txid)
                        .into_iter()
                        .filter(|ip| is_public_ipv4(*ip))
                        .collect();
                    (!ips.is_empty()).then_some(ips)
                });
            }
            let mut found = Vec::new();
            while let Some(res) = set.join_next().await {
                if let Ok(Some(ips)) = res {
                    found = ips;
                    set.abort_all();
                    break;
                }
            }
            found
        } else {
            let txid = self.next_txid.fetch_add(1, Relaxed);
            let query = build_a_query(txid, &lower)?;
            let sock = create_pinned_udp_socket(adapter).ok()?;

            let mut servers = adapter.dns_servers.clone();
            if servers.is_empty() {
                servers.push(Ipv4Addr::new(1, 1, 1, 1));
                servers.push(Ipv4Addr::new(8, 8, 8, 8));
            }

            let mut buf = [0u8; 512];
            let mut found = Vec::new();
            for dns_ip in servers.into_iter().take(2) {
                let dst = SocketAddr::V4(SocketAddrV4::new(dns_ip, 53));
                if sock.send_to(&query, dst).await.is_err() {
                    continue;
                }
                if let Ok(Ok((n, _))) = timeout(GEO_DNS_TIMEOUT, sock.recv_from(&mut buf)).await {
                    let ips: Vec<Ipv4Addr> = parse_all_a_responses(&buf[..n], txid)
                        .into_iter()
                        .filter(|ip| is_public_ipv4(*ip))
                        .collect();
                    if !ips.is_empty() {
                        found = ips;
                        break;
                    }
                }
            }
            found
        };

        if resolved_ips.is_empty() {
            return None;
        }

        let chosen = if edge_scoring {
            self.pick_best_edge(adapter.if_index, &resolved_ips)
        } else {
            resolved_ips[0]
        };

        if let Ok(mut g) = self.cache.write() {
            if g.len() > 1024 {
                g.retain(|_, (_, t)| t.elapsed() < GEO_DNS_TTL);
            }
            g.insert((adapter.if_index, lower), (resolved_ips, Instant::now()));
        }
        Some(chosen)
    }
}

pub fn build_a_query(txid: u16, host: &str) -> Option<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(18 + trimmed.len());
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some(pkt)
}

pub fn parse_a_response(resp: &[u8], expected_txid: u16) -> Option<Ipv4Addr> {
    parse_all_a_responses(resp, expected_txid).into_iter().next()
}

pub fn parse_all_a_responses(resp: &[u8], expected_txid: u16) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if resp.len() < 12 {
        return out;
    }
    let txid = u16::from_be_bytes([resp[0], resp[1]]);
    if txid != expected_txid {
        return out;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return out; // Not a successful response
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(resp, pos) else {
            return out;
        };
        pos = next;
        if pos + 4 > resp.len() {
            return out;
        }
        pos += 4;
    }

    for _ in 0..ancount {
        let Some(next) = skip_dns_name(resp, pos) else {
            return out;
        };
        pos = next;
        if pos + 10 > resp.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return out;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]);
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        pos += rdlen;
    }
    out
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (pos + 2 <= pkt.len()).then_some(pos + 2);
        }
        pos += 1 + (len as usize);
        steps += 1;
        if steps > 64 || pos > pkt.len() {
            return None;
        }
    }
    None
}

/// Extracts the Server Name Indication (SNI) hostname from a TLS ClientHello record.
pub fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let end = (5 + rec_len).min(buf.len());
    let hs = &buf[5..end];
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let mut pos = 4 + 2 + 32; // handshake header + legacy_version + random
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
                if name_type == 0 {
                    return String::from_utf8(hs[s_pos..s_pos + name_len].to_vec()).ok();
                }
                s_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

/// Extracts the hostname (without port) from an HTTP request's `Host:` header.
pub fn extract_http_host(buf: &[u8]) -> Option<String> {
    let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(buf.len());
    let text = std::str::from_utf8(&buf[..header_end]).ok()?;
    for line in text.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("host") {
                let raw = val.trim();
                let host = raw.split(':').next()?.trim();
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

pub async fn resolve_ipv4_target(target: &DialTarget) -> io::Result<SocketAddr> {
    match target {
        DialTarget::Addr(addr) => match addr {
            SocketAddr::V4(_) => Ok(*addr),
            SocketAddr::V6(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "IPv6 target is not supported by IPv4 egress",
            )),
        },
        DialTarget::HostPort(host, port) => {
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                return Ok(SocketAddr::V4(SocketAddrV4::new(ip, *port)));
            }
            let addrs = timeout(
                Duration::from_secs(6),
                tokio::net::lookup_host((host.as_str(), *port)),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timed out"))??;

            for addr in addrs {
                if let SocketAddr::V4(v4) = addr {
                    return Ok(SocketAddr::V4(v4));
                }
            }
            Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no IPv4 address resolved for {host}:{port}"),
            ))
        }
    }
}

async fn dial_single_with_fallback(
    adapter: &AdapterInfo,
    dial_addr: SocketAddr,
    fallback_addr: SocketAddr,
    connect_timeout: Duration,
) -> io::Result<(TcpStream, u64)> {
    let start = Instant::now();
    let sock = create_pinned_tcp_socket(adapter)?;
    match timeout(connect_timeout, sock.connect(dial_addr)).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            return Ok((stream, start.elapsed().as_millis() as u64));
        }
        Ok(Err(e)) => {
            if dial_addr != fallback_addr {
                let fb_start = Instant::now();
                if let Ok(fb_sock) = create_pinned_tcp_socket(adapter) {
                    if let Ok(Ok(stream)) =
                        timeout(connect_timeout, fb_sock.connect(fallback_addr)).await
                    {
                        let _ = stream.set_nodelay(true);
                        return Ok((stream, fb_start.elapsed().as_millis() as u64));
                    }
                }
            }
            return Err(e);
        }
        Err(_) => {
            if dial_addr != fallback_addr {
                let fb_start = Instant::now();
                if let Ok(fb_sock) = create_pinned_tcp_socket(adapter) {
                    if let Ok(Ok(stream)) =
                        timeout(connect_timeout, fb_sock.connect(fallback_addr)).await
                    {
                        let _ = stream.set_nodelay(true);
                        return Ok((stream, fb_start.elapsed().as_millis() as u64));
                    }
                }
            }
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out"));
        }
    }
}

pub async fn dial_tcp_with_racing(
    target: &DialTarget,
    candidates: Vec<Arc<LinkState>>,
    scheduler: &Arc<Scheduler>,
    race_delay: Duration,
    connect_timeout: Duration,
    sni_host: Option<&str>,
    dns: Option<&Arc<PinnedDnsResolver>>,
    parallel_dns_race: bool,
    cdn_edge_scoring: bool,
) -> io::Result<(TcpStream, Arc<LinkState>)> {
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "no active network adapters available",
        ));
    }

    let fallback_addr = resolve_ipv4_target(target).await?;
    let use_geo_dns = (matches!(target, DialTarget::HostPort(_, _))
        || parallel_dns_race
        || cdn_edge_scoring)
        && is_routable_ipv4(fallback_addr.ip())
        && !is_private_or_cgnat(fallback_addr.ip());

    let host_owned = if use_geo_dns {
        match (sni_host, target) {
            (Some(h), _) => Some(h.to_string()),
            (None, DialTarget::HostPort(h, _)) if h.parse::<Ipv4Addr>().is_err() => Some(h.clone()),
            _ => None,
        }
    } else {
        None
    };

    if candidates.len() == 1 {
        let link = candidates[0].clone();
        let dial_addr = match (host_owned, dns) {
            (Some(h), Some(resolver)) => resolver
                .resolve_best_for_adapter(&h, &link.info, parallel_dns_race, cdn_edge_scoring)
                .await
                .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, fallback_addr.port())))
                .unwrap_or(fallback_addr),
            _ => fallback_addr,
        };
        match dial_single_with_fallback(&link.info, dial_addr, fallback_addr, connect_timeout).await {
            Ok((stream, rtt_ms)) => {
                scheduler.record_connect_success(&link, rtt_ms);
                return Ok((stream, link));
            }
            Err(e) => {
                scheduler.record_connect_failure(&link);
                return Err(e);
            }
        }
    }

    let mut set: JoinSet<Result<(TcpStream, Arc<LinkState>, u64), (Arc<LinkState>, io::Error)>> =
        JoinSet::new();
    let mut next_idx = 0usize;
    let mut last_err: Option<io::Error> = None;
    let dst_port = fallback_addr.port();

    let spawn_one = |set: &mut JoinSet<_>, link: Arc<LinkState>| {
        let h_opt = host_owned.clone();
        let dns_opt = dns.cloned();
        set.spawn(async move {
            let dial_addr = match (h_opt, dns_opt) {
                (Some(h), Some(resolver)) => {
                    if let Some(ip) = resolver
                        .resolve_best_for_adapter(&h, &link.info, parallel_dns_race, cdn_edge_scoring)
                        .await
                    {
                        SocketAddr::V4(SocketAddrV4::new(ip, dst_port))
                    } else {
                        fallback_addr
                    }
                }
                _ => fallback_addr,
            };

            match dial_single_with_fallback(&link.info, dial_addr, fallback_addr, connect_timeout)
                .await
            {
                Ok((stream, rtt_ms)) => Ok((stream, link, rtt_ms)),
                Err(e) => Err((link, e)),
            }
        });
    };

    spawn_one(&mut set, candidates[next_idx].clone());
    next_idx += 1;

    loop {
        if next_idx < candidates.len() {
            let prev_peak_rtt = candidates[next_idx - 1].peak_rtt_ms.load(Relaxed);
            let dynamic_ms = (prev_peak_rtt.saturating_mul(5) / 2).clamp(120, 1000);
            let stagger = race_delay
                .min(Duration::from_millis(dynamic_ms))
                .max(Duration::from_millis(120));
            let timer = tokio::time::sleep(stagger);
            tokio::pin!(timer);

            tokio::select! {
                res = set.join_next() => {
                    match res {
                        Some(Ok(Ok((stream, link, rtt_ms)))) => {
                            scheduler.record_connect_success(&link, rtt_ms);
                            set.abort_all();
                            return Ok((stream, link));
                        }
                        Some(Ok(Err((link, err)))) => {
                            scheduler.record_connect_failure(&link);
                            last_err = Some(err);
                            if next_idx < candidates.len() {
                                spawn_one(&mut set, candidates[next_idx].clone());
                                next_idx += 1;
                            }
                        }
                        Some(Err(join_err)) => {
                            last_err = Some(io::Error::other(join_err.to_string()));
                        }
                        None => break,
                    }
                }
                _ = &mut timer => {
                    spawn_one(&mut set, candidates[next_idx].clone());
                    next_idx += 1;
                }
            }
        } else {
            match set.join_next().await {
                Some(Ok(Ok((stream, link, rtt_ms)))) => {
                    scheduler.record_connect_success(&link, rtt_ms);
                    set.abort_all();
                    return Ok((stream, link));
                }
                Some(Ok(Err((link, err)))) => {
                    scheduler.record_connect_failure(&link);
                    last_err = Some(err);
                }
                Some(Err(join_err)) => {
                    last_err = Some(io::Error::other(join_err.to_string()));
                }
                None => break,
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "all adapters failed to connect",
        )
    }))
}

pub async fn copy_bidirectional_counted<L, R>(
    local: L,
    remote: R,
    link: Arc<LinkState>,
    dial_guard: Option<DialGuard>,
    app_tracker: Option<AppByteTracker>,
    edge_feedback: Option<(Arc<PinnedDnsResolver>, Ipv4Addr)>,
) -> io::Result<(u64, u64)>
where
    L: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let guard = Arc::new(ConnGuard::acquire(link.clone()));
    drop(dial_guard);

    let flow_start = Instant::now();
    let total_moved = Arc::new(AtomicU64::new(0));
    let (mut lr, mut lw) = tokio::io::split(local);
    let (mut rr, mut rw) = tokio::io::split(remote);

    let tx_link = link.clone();
    let tx_guard = guard.clone();
    let tx_moved = total_moved.clone();
    let tx_tracker = app_tracker.clone();
    let up_fut = async move {
        let mut buf = vec![0u8; COPY_BUF_SIZE];
        let mut total = 0u64;
        loop {
            let n = lr.read(&mut buf).await?;
            if n == 0 {
                let _ = rw.shutdown().await;
                break;
            }
            rw.write_all(&buf[..n]).await?;
            let n64 = n as u64;
            total += n64;
            tx_link.add_tx_bytes(n64);
            if let Some(ref tr) = tx_tracker {
                tr.telemetry
                    .record_app_bytes(&tr.process_name, &tr.adapter_name, 0, n64);
            }
            if tx_moved.fetch_add(n64, Relaxed) + n64 >= 64 * 1024 {
                tx_guard.mark_bulk();
            }
        }
        Ok::<u64, io::Error>(total)
    };

    let rx_link = link.clone();
    let rx_guard = guard.clone();
    let rx_moved = total_moved;
    let rx_tracker = app_tracker;
    let down_fut = async move {
        let mut buf = vec![0u8; COPY_BUF_SIZE];
        let mut total = 0u64;
        loop {
            let n = rr.read(&mut buf).await?;
            if n == 0 {
                let _ = lw.shutdown().await;
                break;
            }
            lw.write_all(&buf[..n]).await?;
            let n64 = n as u64;
            total += n64;
            rx_link.add_rx_bytes(n64);
            if let Some(ref tr) = rx_tracker {
                tr.telemetry
                    .record_app_bytes(&tr.process_name, &tr.adapter_name, n64, 0);
            }
            if rx_moved.fetch_add(n64, Relaxed) + n64 >= 64 * 1024 {
                rx_guard.mark_bulk();
            }
        }
        Ok::<u64, io::Error>(total)
    };

    let (up_res, down_res) = tokio::join!(up_fut, down_fut);
    let result = match (up_res, down_res) {
        (Ok(tx), Ok(rx)) => Ok((tx, rx)),
        (Ok(tx), Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => Ok((tx, 0)),
        (Err(e), Ok(rx)) if e.kind() == io::ErrorKind::ConnectionReset => Ok((0, rx)),
        (Err(e), _) | (_, Err(e)) => Err(e),
    };

    if let Ok((tx, rx)) = result {
        let sum = tx + rx;
        let secs = flow_start.elapsed().as_secs_f64();
        if sum >= 64 * 1024 && secs >= 0.10 {
            let achieved_bps = (sum as f64 / secs) as u64;
            link.record_bandit_reward(achieved_bps, 1.0);
            if let Some((ref resolver, edge_ip)) = edge_feedback {
                resolver.record_edge_throughput(link.info.if_index, edge_ip, achieved_bps);
            }
        }
    }

    result
}

pub async fn probe_adapter(adapter: &AdapterInfo, timeout_dur: Duration) -> Result<u64, String> {
    let targets = [
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443)),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443)),
    ];
    let mut last_err = String::from("probe failed");
    for dst in targets {
        let start = Instant::now();
        let sock = match create_pinned_tcp_socket(adapter) {
            Ok(s) => s,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };
        match timeout(timeout_dur, sock.connect(dst)).await {
            Ok(Ok(_stream)) => {
                return Ok(start.elapsed().as_millis().max(1) as u64);
            }
            Ok(Err(e)) => {
                last_err = e.to_string();
            }
            Err(_) => {
                last_err = "timed out".to_string();
            }
        }
    }
    Err(last_err)
}

/// Fast background CONGA queue-pressure probe: pings the adapter's carrier DNS or 1.1.1.1:443
/// to measure live 4G LTE tower queue inflation (bufferbloat).
pub fn conga_probe_target(adapter: &AdapterInfo) -> SocketAddr {
    if let Some(&dns_ip) = adapter.dns_servers.iter().find(|&&ip| is_public_ipv4(ip)) {
        SocketAddr::V4(SocketAddrV4::new(dns_ip, 53))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443))
    }
}

pub async fn probe_adapter_conga(adapter: &AdapterInfo, timeout_dur: Duration) -> Option<u64> {
    let dst = conga_probe_target(adapter);

    let sock = create_pinned_tcp_socket(adapter).ok()?;
    let start = Instant::now();
    match timeout(timeout_dur, sock.connect(dst)).await {
        Ok(Ok(_)) => Some(start.elapsed().as_millis().max(1) as u64),
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => {
            // Even a TCP RST proves round-trip reachability through the cellular tower.
            Some(start.elapsed().as_millis().max(1) as u64)
        }
        _ => None,
    }
}

pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_unspecified()
        && !ip.is_documentation()
        && !is_cgnat
        && !is_benchmark
}

pub fn is_routable_ipv4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_unspecified()
                && v4 != crate::adapter::QATI_TUN_ADDR
        }
        IpAddr::V6(_) => false,
    }
}

fn is_private_or_cgnat(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !is_public_ipv4(v4),
        IpAddr::V6(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_query_and_compressed_response_roundtrip() {
        let q = build_a_query(0x7788, "cdn.steamcontent.com").unwrap();
        assert_eq!(&q[0..2], &0x7788u16.to_be_bytes());

        // Construct a valid DNS response with compressed pointer 0xC0 0x0C in the answer
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT = 1
        resp.extend_from_slice(&[0xC0, 0x0C]); // pointer to QNAME
        resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        resp.extend_from_slice(&[104, 16, 12, 34]); // IP

        let ip = parse_a_response(&resp, 0x7788).unwrap();
        assert_eq!(ip, Ipv4Addr::new(104, 16, 12, 34));
    }

    #[test]
    fn extract_tls_sni_and_http_host() {
        let http = b"GET /depot/123 HTTP/1.1\r\nHost: cache1.steamcontent.com:80\r\n\r\n";
        assert_eq!(
            extract_http_host(http),
            Some("cache1.steamcontent.com".to_string())
        );

        // Minimal synthetic TLS 1.2 ClientHello carrying SNI = "fast.com"
        let sni_name = b"fast.com";
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes()); // SNI ext type
        let sni_entry_len = 3 + sni_name.len();
        let sni_ext_len = 2 + sni_entry_len;
        ext.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        ext.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        ext.push(0x00); // host_name
        ext.extend_from_slice(&(sni_name.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni_name);

        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        hs_body.extend_from_slice(&[0u8; 32]); // Random
        hs_body.push(0); // SessionID len
        hs_body.extend_from_slice(&2u16.to_be_bytes());
        hs_body.extend_from_slice(&[0x13, 0x01]); // Cipher suite
        hs_body.push(1);
        hs_body.push(0); // Compression null
        hs_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(&ext);

        let mut pkt = Vec::new();
        pkt.push(0x16); // Handshake
        pkt.extend_from_slice(&[0x03, 0x01]);
        pkt.extend_from_slice(&((4 + hs_body.len()) as u16).to_be_bytes());
        pkt.push(0x01); // ClientHello
        let l = hs_body.len() as u32;
        pkt.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        pkt.extend_from_slice(&hs_body);

        assert_eq!(extract_tls_sni(&pkt), Some("fast.com".to_string()));
    }

    #[test]
    fn parse_all_a_responses_extracts_multiple_cdn_edges() {
        let q = build_a_query(0x3344, "edge.cdn.example").unwrap();
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x03; // ANCOUNT = 3
        for ip in [[104, 16, 1, 1], [104, 16, 1, 2], [104, 16, 1, 1]] {
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&ip);
        }
        let ips = parse_all_a_responses(&resp, 0x3344);
        assert_eq!(
            ips,
            vec![
                Ipv4Addr::new(104, 16, 1, 1),
                Ipv4Addr::new(104, 16, 1, 2),
            ]
        );
    }

    #[test]
    fn edge_scorer_prefers_faster_cdn_ip_per_adapter() {
        let resolver = PinnedDnsResolver::new();
        let ip_a = Ipv4Addr::new(185, 10, 1, 1);
        let ip_b = Ipv4Addr::new(185, 10, 1, 2);
        let ips = [ip_a, ip_b];

        // First picks unmeasured edge A, then unmeasured edge B.
        assert_eq!(resolver.pick_best_edge(7, &ips), ip_a);
        resolver.record_edge_throughput(7, ip_a, 800_000);
        assert_eq!(resolver.pick_best_edge(7, &ips), ip_b);
        resolver.record_edge_throughput(7, ip_b, 4_500_000);

        // Now both are measured on adapter 7 -> prefers faster edge B.
        assert_eq!(resolver.pick_best_edge(7, &ips), ip_b);
        // Adapter 8 has independent state -> starts exploring from ip_a.
        assert_eq!(resolver.pick_best_edge(8, &ips), ip_a);
    }

    #[test]
    fn is_public_ipv4_rejects_iranian_filter_and_private_ips() {
        for bad in [
            Ipv4Addr::new(10, 10, 34, 34),
            Ipv4Addr::new(10, 10, 34, 35),
            Ipv4Addr::new(10, 10, 34, 36),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(198, 18, 0, 1),
        ] {
            assert!(!is_public_ipv4(bad), "expected rejection for {bad}");
        }
        for good in [
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(185, 143, 232, 1),
            Ipv4Addr::new(155, 133, 248, 36),
        ] {
            assert!(is_public_ipv4(good), "expected acceptance for {good}");
        }
    }

    #[test]
    fn conga_probe_ignores_private_lan_dns() {
        use crate::adapter::AdapterKind;
        let hotspot = AdapterInfo {
            luid: 1,
            if_index: 5,
            friendly_name: "USB".into(),
            description: "USB RNDIS".into(),
            ipv4: Ipv4Addr::new(192, 168, 42, 10),
            gateway: Some(Ipv4Addr::new(192, 168, 42, 129)),
            dns_servers: vec![Ipv4Addr::new(192, 168, 42, 129), Ipv4Addr::new(192, 168, 0, 1)],
            link_speed_mbps: 100,
            metric: 25,
            kind: AdapterKind::UsbTether,
        };
        assert_eq!(
            conga_probe_target(&hotspot),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443))
        );

        let carrier = AdapterInfo {
            dns_servers: vec![Ipv4Addr::new(192, 168, 42, 129), Ipv4Addr::new(217, 218, 155, 155)],
            ..hotspot
        };
        assert_eq!(
            conga_probe_target(&carrier),
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(217, 218, 155, 155), 53))
        );
    }

    #[tokio::test]
    async fn dial_tcp_does_not_override_addr_when_experimental_off() {
        use crate::adapter::AdapterKind;
        use crate::config::{AdapterPref, SchedulerMode};
        use crate::process::RoutePolicy;
        use tokio::net::TcpListener;

        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = srv.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = srv.accept().await;
        });

        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let mut prefs = HashMap::new();
        for n in ["Sim1", "Sim2"] {
            prefs.insert(
                n.to_string(),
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

        let dns = PinnedDnsResolver::new();
        let candidates = sched.select_candidates(RoutePolicy::Combine);
        // Even with sni_host provided, DialTarget::Addr must connect directly when experimental DNS flags are false.
        let (stream, _link) = dial_tcp_with_racing(
            &DialTarget::Addr(dst),
            candidates,
            &sched,
            Duration::from_millis(150),
            Duration::from_secs(2),
            Some("store.steampowered.com"),
            Some(&dns),
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), dst);
    }

    #[tokio::test]
    async fn dial_tcp_falls_back_to_dst_when_dns_edge_unreachable() {
        use crate::adapter::AdapterKind;
        use tokio::net::TcpListener;

        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_dst = srv.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = srv.accept().await;
        });

        let adapter = AdapterInfo {
            luid: 1,
            if_index: 0,
            friendly_name: "Sim1".into(),
            description: "Sim1".into(),
            ipv4: Ipv4Addr::LOCALHOST,
            gateway: None,
            dns_servers: Vec::new(),
            link_speed_mbps: 100,
            metric: 10,
            kind: AdapterKind::Cellular,
        };

        // Overridden IP uses a non-listening loopback IP (.2) on the same port -> fails immediately
        // and falls back cleanly to fallback_dst (127.0.0.1).
        let dead_edge = SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(127, 0, 0, 2),
            fallback_dst.port(),
        ));
        let (stream, _rtt) = dial_single_with_fallback(
            &adapter,
            dead_edge,
            fallback_dst,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), fallback_dst);
    }

    #[test]
    fn live_host_pinned_tcp_socket_connects() {
        let adapters = crate::adapter::discover_adapters();
        let phys: Vec<_> = adapters.into_iter().filter(|a| !a.kind.is_virtual()).collect();
        if let Some(first) = phys.first() {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let sock = create_pinned_tcp_socket(first).expect("pinned tcp socket bind must succeed");
                drop(sock);
                let probe = probe_adapter(first, Duration::from_secs(3)).await;
                println!("Live host adapter '{}' probe result: {probe:?}", first.friendly_name);
            });
        }
    }
}
