use crate::adapter::AdapterInfo;
use crate::scheduler::{ConnGuard, DialGuard, LinkState, Scheduler};
use crate::telemetry::{AppCounter, TelemetryHub};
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
const INITIAL_COPY_BUF_SIZE: usize = 16 * 1024;
const HALF_CLOSE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const RESET_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
const GEO_DNS_TIMEOUT: Duration = Duration::from_millis(450);
const GEO_DNS_TTL: Duration = Duration::from_secs(60);
const EDGE_SCORE_TTL: Duration = Duration::from_secs(300);
const WRITE_STALL_TIMEOUT: Duration = Duration::from_secs(45);
const FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(75);
const BIDI_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const IDLE_BULK_RELEASE: Duration = Duration::from_secs(4);
const RETIRED_LINK_IDLE_GRACE: Duration = Duration::from_secs(2);
const WATCHDOG_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub struct AppByteTracker {
    pub counter: Arc<AppCounter>,
}

impl AppByteTracker {
    pub fn new(telemetry: &TelemetryHub, process_name: &str, adapter_name: &str) -> Self {
        Self {
            counter: telemetry.register_app_counter(process_name, adapter_name),
        }
    }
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
            IPPROTO_IP,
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
    // Enable TCP Keepalive (20s idle, 5s interval) so silent 4G/CGNAT drops
    // terminate cleanly instead of hanging flows at 0 B/s indefinitely.
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(20))
        .with_interval(Duration::from_secs(5));
    let _ = socket2::SockRef::from(&socket).set_tcp_keepalive(&ka);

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

#[cfg(windows)]
fn disable_udp_connreset(raw: std::os::windows::io::RawSocket) {
    use windows_sys::Win32::Networking::WinSock::{WSAIoctl, SIO_UDP_CONNRESET};
    let mut disable: u32 = 0; // FALSE
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = WSAIoctl(
            raw as _,
            SIO_UDP_CONNRESET,
            &mut disable as *mut u32 as *const core::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            None,
        );
    }
}

pub fn create_pinned_udp_socket(adapter: &AdapterInfo) -> io::Result<UdpSocket> {
    let std_sock = std::net::UdpSocket::bind(SocketAddrV4::new(adapter.ipv4, 0))?;
    std_sock.set_nonblocking(true)?;
    let sock = UdpSocket::from_std(std_sock)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        // Prevent ICMP Port Unreachable from turning recv_from() into WSAECONNRESET (10054)
        // and killing UDP ASSOCIATE / DNS reader tasks.
        disable_udp_connreset(sock.as_raw_socket());
        if adapter.if_index != 0 {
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

type DnsCacheMap = HashMap<(u32, String), (Vec<Ipv4Addr>, Instant)>;
type EdgeScoreMap = HashMap<(u32, Ipv4Addr), (f64, u32, Instant)>;
type RaceOutcome =
    Result<(TcpStream, Arc<LinkState>, u64, Ipv4Addr), (Arc<LinkState>, io::Error, Option<Ipv4Addr>)>;

/// Resolves CDN hostnames directly over each adapter's own carrier DNS server so
/// every 4G SIM/Wi-Fi link hits its own ISP's optimal local CDN edge, and tracks
/// per-(adapter, CDN IP) EWMA throughput when experimental edge scoring is enabled.
pub struct PinnedDnsResolver {
    cache: RwLock<DnsCacheMap>,
    edge_scores: RwLock<EdgeScoreMap>,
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
        let now = Instant::now();
        if let Ok(mut g) = self.edge_scores.write() {
            if g.len() >= 2048 {
                g.retain(|_, (_, _, seen)| now.saturating_duration_since(*seen) < EDGE_SCORE_TTL);
            }
            if g.len() >= 2048 {
                g.retain(|_, (_, n, _)| *n > 2);
            }
            if g.len() >= 2048 {
                // Evict oldest quarter by timestamp so the map never grows unbounded.
                let mut times: Vec<Instant> = g.values().map(|(_, _, seen)| *seen).collect();
                times.sort_unstable();
                if let Some(&cutoff) = times.get(times.len() / 4) {
                    g.retain(|_, (_, _, seen)| *seen > cutoff);
                }
            }
            let entry = g.entry((if_index, ip)).or_insert((bps as f64, 0, now));
            if entry.1 == 0 {
                entry.0 = bps as f64;
            } else {
                entry.0 = entry.0 * 0.65 + (bps as f64) * 0.35;
            }
            entry.1 = entry.1.saturating_add(1).min(1000);
            entry.2 = now;
        }
    }

    pub fn pick_best_edge(&self, if_index: u32, ips: &[Ipv4Addr]) -> Ipv4Addr {
        if ips.len() <= 1 {
            return ips.first().copied().unwrap_or(Ipv4Addr::UNSPECIFIED);
        }
        let now = Instant::now();
        if let Ok(g) = self.edge_scores.read() {
            for &ip in ips {
                match g.get(&(if_index, ip)) {
                    None => return ip,
                    Some(&(_, _, seen)) if now.saturating_duration_since(seen) >= EDGE_SCORE_TTL => {
                        return ip;
                    }
                    _ => {}
                }
            }
            let mut best_ip = ips[0];
            let mut best_bps = -1.0f64;
            for &ip in ips {
                if let Some(&(ewma, _, seen)) = g.get(&(if_index, ip)) {
                    if now.saturating_duration_since(seen) < EDGE_SCORE_TTL && ewma > best_bps {
                        best_bps = ewma;
                        best_ip = ip;
                    }
                }
            }
            return best_ip;
        }
        ips[0]
    }

    pub fn record_edge_failure(&self, if_index: u32, ip: Ipv4Addr) {
        if if_index == 0 || !is_public_ipv4(ip) {
            return;
        }
        let now = Instant::now();
        if let Ok(mut g) = self.edge_scores.write() {
            if let Some(entry) = g.get_mut(&(if_index, ip)) {
                if now.saturating_duration_since(entry.2) < EDGE_SCORE_TTL {
                    entry.0 = (entry.0 * 0.25).max(1.0);
                    entry.1 = entry.1.saturating_add(1).min(1000);
                    entry.2 = now;
                    return;
                }
            }
            if g.len() < 2048 {
                g.insert((if_index, ip), (1.0, 1, now));
            }
        }
    }

    pub fn clear_adapter(&self, if_index: u32) {
        if if_index == 0 {
            return;
        }
        if let Ok(mut g) = self.cache.write() {
            g.retain(|&(idx, _), _| idx != if_index);
        }
        if let Ok(mut g) = self.edge_scores.write() {
            g.retain(|&(idx, _), _| idx != if_index);
        }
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
                    let mut buf = [0u8; 4096];
                    let deadline = Instant::now() + GEO_DNS_TIMEOUT;
                    while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                        let Ok(Ok((n, from))) = timeout(rem, sock.recv_from(&mut buf)).await else {
                            break;
                        };
                        if from != dst || n < 12 || u16::from_be_bytes([buf[0], buf[1]]) != txid {
                            continue;
                        }
                        let raw_ips = parse_all_a_responses(&buf[..n], txid);
                        let ips: Vec<Ipv4Addr> =
                            raw_ips.iter().copied().filter(|ip| is_public_ipv4(*ip)).collect();
                        if !ips.is_empty() {
                            return Some(ips);
                        }
                        // If DPI injected a forged private/sinkhole IP (e.g. 10.10.34.x), keep
                        // listening on the same socket until `deadline` for the real response.
                        if !raw_ips.is_empty() {
                            continue;
                        }
                        break;
                    }
                    None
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
            let sock = create_pinned_udp_socket(adapter).ok()?;

            let mut servers = adapter.dns_servers.clone();
            for fallback in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
                if !servers.contains(&fallback) {
                    servers.push(fallback);
                }
            }

            let mut buf = [0u8; 4096];
            let mut found = Vec::new();
            for dns_ip in servers.into_iter().take(4) {
                let txid = self.next_txid.fetch_add(1, Relaxed);
                let Some(query) = build_a_query(txid, &lower) else {
                    break;
                };
                let dst = SocketAddr::V4(SocketAddrV4::new(dns_ip, 53));
                if sock.send_to(&query, dst).await.is_err() {
                    continue;
                }
                let deadline = Instant::now() + GEO_DNS_TIMEOUT;
                while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                    let Ok(Ok((n, from))) = timeout(rem, sock.recv_from(&mut buf)).await else {
                        break;
                    };
                    if from != dst || n < 12 || u16::from_be_bytes([buf[0], buf[1]]) != txid {
                        continue;
                    }
                    let raw_ips = parse_all_a_responses(&buf[..n], txid);
                    let ips: Vec<Ipv4Addr> =
                        raw_ips.iter().copied().filter(|ip| is_public_ipv4(*ip)).collect();
                    if !ips.is_empty() {
                        found = ips;
                        break;
                    }
                    if !raw_ips.is_empty() {
                        continue;
                    }
                    break;
                }
                if !found.is_empty() {
                    break;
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
            if g.len() >= 1024 {
                g.retain(|_, (_, t)| t.elapsed() < GEO_DNS_TTL);
            }
            if g.len() >= 1024 {
                g.clear();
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
        if (len & 0xC0) != 0 {
            return None;
        }
        pos += 1 + (len as usize);
        steps += 1;
        if steps > 128 || pos > pkt.len() {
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
                if name_type == 0 && name_len > 0 {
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
    for line in buf[..header_end].split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = line[..colon].trim_ascii();
        if !name.eq_ignore_ascii_case(b"host") {
            continue;
        }
        let val = std::str::from_utf8(line[colon + 1..].trim_ascii()).ok()?;
        let host = if val.starts_with('[') {
            let end_bracket = val.find(']')?;
            &val[1..end_bracket]
        } else {
            val.split(':').next()?.trim()
        };
        if !host.is_empty() {
            return Some(host.to_string());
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
    fallback_addr: Option<SocketAddr>,
    connect_timeout: Duration,
) -> io::Result<(TcpStream, u64)> {
    let has_fallback = fallback_addr.is_some_and(|fb| fb != dial_addr);
    let primary_timeout = if has_fallback {
        connect_timeout
            .mul_f32(0.65)
            .max(Duration::from_millis(800))
            .min(connect_timeout)
    } else {
        connect_timeout
    };
    let start = Instant::now();
    let sock = create_pinned_tcp_socket(adapter)?;
    let primary_err = match timeout(primary_timeout, sock.connect(dial_addr)).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            return Ok((stream, start.elapsed().as_millis().max(1) as u64));
        }
        Ok(Err(e)) => e,
        Err(_) => io::Error::new(io::ErrorKind::TimedOut, "connect timed out"),
    };

    if let Some(fb_addr) = fallback_addr {
        if fb_addr != dial_addr {
            let rem = connect_timeout
                .saturating_sub(start.elapsed())
                .max(Duration::from_millis(600));
            let fb_start = Instant::now();
            if let Ok(fb_sock) = create_pinned_tcp_socket(adapter) {
                if let Ok(Ok(stream)) = timeout(rem, fb_sock.connect(fb_addr)).await {
                    let _ = stream.set_nodelay(true);
                    return Ok((stream, fb_start.elapsed().as_millis().max(1) as u64));
                }
            }
        }
    }
    Err(primary_err)
}

#[derive(Clone, Copy)]
pub struct DialParams<'a> {
    pub race_delay: Duration,
    pub connect_timeout: Duration,
    pub sni_host: Option<&'a str>,
    pub dns: Option<&'a Arc<PinnedDnsResolver>>,
    pub parallel_dns_race: bool,
    pub cdn_edge_scoring: bool,
    pub pre_reserved: Option<&'a Arc<LinkState>>,
    pub sequential_failover: bool,
}

impl<'a> DialParams<'a> {
    pub fn new(race_delay: Duration, connect_timeout: Duration) -> Self {
        Self {
            race_delay,
            connect_timeout,
            sni_host: None,
            dns: None,
            parallel_dns_race: false,
            cdn_edge_scoring: false,
            pre_reserved: None,
            sequential_failover: false,
        }
    }
}

pub async fn dial_tcp_with_racing(
    target: &DialTarget,
    candidates: Vec<Arc<LinkState>>,
    scheduler: &Arc<Scheduler>,
    params: DialParams<'_>,
) -> io::Result<(TcpStream, Arc<LinkState>)> {
    dial_tcp_with_racing_reserved(target, candidates, scheduler, params).await
}

pub async fn dial_tcp_with_racing_reserved(
    target: &DialTarget,
    candidates: Vec<Arc<LinkState>>,
    scheduler: &Arc<Scheduler>,
    params: DialParams<'_>,
) -> io::Result<(TcpStream, Arc<LinkState>)> {
    let DialParams {
        race_delay,
        connect_timeout,
        sni_host,
        dns,
        parallel_dns_race,
        cdn_edge_scoring,
        pre_reserved,
        sequential_failover,
    } = params;
    if candidates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "no active network adapters available",
        ));
    }

    // Ensure burst callers see an active reservation immediately even before async DNS runs.
    let _entry_guard = if pre_reserved.is_none() {
        candidates.first().cloned().map(DialGuard::acquire)
    } else {
        None
    };

    // For HostPort targets (SOCKS5/HTTP proxy), do NOT block 6s on OS DNS before racing:
    // if the primary OS interface is down or returns a poisoned private IP (10.10.34.x),
    // each adapter resolves independently via PinnedDnsResolver.
    let (dst_port, mut fallback_addr, host_owned): (u16, Option<SocketAddr>, Option<String>) =
        match target {
            DialTarget::Addr(addr) => {
                let use_geo_dns = (parallel_dns_race || cdn_edge_scoring)
                    && is_routable_ipv4(addr.ip())
                    && !is_private_or_cgnat(addr.ip());
                let host = if use_geo_dns {
                    sni_host.map(|h| h.to_string())
                } else {
                    None
                };
                (addr.port(), Some(*addr), host)
            }
            DialTarget::HostPort(host, port) => {
                if let Ok(ip) = host.parse::<Ipv4Addr>() {
                    let addr = SocketAddr::V4(SocketAddrV4::new(ip, *port));
                    let use_geo_dns = (parallel_dns_race || cdn_edge_scoring)
                        && is_routable_ipv4(addr.ip())
                        && !is_private_or_cgnat(addr.ip());
                    (
                        *port,
                        Some(addr),
                        if use_geo_dns {
                            sni_host.map(|h| h.to_string())
                        } else {
                            None
                        },
                    )
                } else {
                    // Quick non-blocking peek at OS cache/hosts for local/loopback names,
                    // without stalling failover when primary DNS is down.
                    let quick_os = timeout(
                        Duration::from_millis(200),
                        resolve_ipv4_target(target),
                    )
                    .await
                    .ok()
                    .and_then(|r| r.ok());
                    let use_pinned = dns.is_some()
                        && candidates.iter().any(|c| c.info.if_index != 0);
                    if !use_pinned && quick_os.is_none() {
                        let resolved = resolve_ipv4_target(target).await?;
                        (*port, Some(resolved), None)
                    } else {
                        let h = sni_host
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| host.clone());
                        (*port, quick_os, Some(h))
                    }
                }
            }
        };

    // If OS DNS returned a poisoned sinkhole IP (e.g. 10.10.34.35), don't treat it as a valid fallback
    // when we have a hostname we can resolve via PinnedDnsResolver.
    if host_owned.is_some() && dns.is_some() {
        if let Some(SocketAddr::V4(v4)) = fallback_addr {
            let o = v4.ip().octets();
            if o[0] == 10 && o[1] == 10 && o[2] == 34 {
                fallback_addr = None;
            }
        }
    }

    let dst_ipv4 = match fallback_addr {
        Some(SocketAddr::V4(v4)) => *v4.ip(),
        _ => Ipv4Addr::UNSPECIFIED,
    };
    let candidates = if sequential_failover {
        candidates
    } else {
        scheduler
            .autopilot()
            .prioritize_for_destination(candidates, dst_ipv4)
    };

    let reserved_ptr = pre_reserved.or_else(|| _entry_guard.as_ref().map(|g| g.link()));

    if candidates.len() == 1 {
        let link = candidates[0].clone();
        let _dial_guard = if reserved_ptr.is_some_and(|r| Arc::ptr_eq(r, &link)) {
            None
        } else {
            Some(DialGuard::acquire(link.clone()))
        };
        let resolved_ip = match (host_owned.as_deref(), dns) {
            (Some(h), Some(resolver)) => {
                resolver
                    .resolve_best_for_adapter(h, &link.info, parallel_dns_race, cdn_edge_scoring)
                    .await
            }
            _ => None,
        };
        let dial_addr = match (resolved_ip, fallback_addr) {
            (Some(ip), _) => SocketAddr::V4(SocketAddrV4::new(ip, dst_port)),
            (None, Some(fb)) => fb,
            (None, None) => resolve_ipv4_target(target).await?,
        };
        let eff_dst_ip = match dial_addr {
            SocketAddr::V4(v4) => *v4.ip(),
            SocketAddr::V6(_) => dst_ipv4,
        };
        match dial_single_with_fallback(&link.info, dial_addr, fallback_addr, connect_timeout).await
        {
            Ok((stream, rtt_ms)) => {
                scheduler.record_connect_success(&link, rtt_ms);
                scheduler.autopilot().record_dest_success(&link, eff_dst_ip);
                return Ok((stream, link));
            }
            Err(e) => {
                if cdn_edge_scoring {
                    if let Some(resolver) = dns {
                        resolver.record_edge_failure(link.info.if_index, eff_dst_ip);
                    }
                }
                scheduler
                    .autopilot()
                    .record_dial_failure(&link, eff_dst_ip, false, false);
                return Err(e);
            }
        }
    }

    let mut set: JoinSet<RaceOutcome> = JoinSet::new();
    let mut next_idx = 0usize;
    let mut last_err: Option<io::Error> = None;
    let mut failed_links: Vec<Arc<LinkState>> = Vec::new();
    let target_cloned = target.clone();

    let spawn_one = |set: &mut JoinSet<_>, link: Arc<LinkState>| {
        let h_opt = host_owned.clone();
        let dns_opt = dns.cloned();
        let t_clone = target_cloned.clone();
        let already_guarded = reserved_ptr.is_some_and(|r| Arc::ptr_eq(r, &link));
        set.spawn(async move {
            let _dial_guard = if already_guarded {
                None
            } else {
                Some(DialGuard::acquire(link.clone()))
            };
            let resolved_ip = match (h_opt, dns_opt) {
                (Some(h), Some(resolver)) => {
                    resolver
                        .resolve_best_for_adapter(&h, &link.info, parallel_dns_race, cdn_edge_scoring)
                        .await
                }
                _ => None,
            };
            let dial_addr = match (resolved_ip, fallback_addr) {
                (Some(ip), _) => SocketAddr::V4(SocketAddrV4::new(ip, dst_port)),
                (None, Some(fb)) => fb,
                (None, None) => match resolve_ipv4_target(&t_clone).await {
                    Ok(a) => a,
                    Err(e) => return Err((link, e, None)),
                },
            };
            let eff_ip = match dial_addr {
                SocketAddr::V4(v4) => *v4.ip(),
                SocketAddr::V6(_) => dst_ipv4,
            };

            match dial_single_with_fallback(&link.info, dial_addr, fallback_addr, connect_timeout)
                .await
            {
                Ok((stream, rtt_ms)) => Ok((stream, link, rtt_ms, eff_ip)),
                Err(e) => Err((link, e, cdn_edge_scoring.then_some(eff_ip))),
            }
        });
    };

    spawn_one(&mut set, candidates[next_idx].clone());
    next_idx += 1;

    loop {
        if next_idx < candidates.len() && !sequential_failover {
            let stagger = scheduler
                .autopilot()
                .recommended_stagger(&candidates[next_idx - 1], race_delay);
            let timer = tokio::time::sleep(stagger);
            tokio::pin!(timer);

            tokio::select! {
                res = set.join_next() => {
                    match res {
                        Some(Ok(Ok((stream, link, rtt_ms, eff_ip)))) => {
                            scheduler.record_connect_success(&link, rtt_ms);
                            scheduler.autopilot().record_dest_success(&link, eff_ip);
                            for loser in &failed_links {
                                scheduler
                                    .autopilot()
                                    .record_dial_failure(loser, eff_ip, true, false);
                            }
                            set.abort_all();
                            return Ok((stream, link));
                        }
                        Some(Ok(Err((link, err, failed_ip)))) => {
                            if let (Some(resolver), Some(ip)) = (dns, failed_ip) {
                                resolver.record_edge_failure(link.info.if_index, ip);
                            }
                            failed_links.push(link);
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
                Some(Ok(Ok((stream, link, rtt_ms, eff_ip)))) => {
                    scheduler.record_connect_success(&link, rtt_ms);
                    scheduler.autopilot().record_dest_success(&link, eff_ip);
                    for loser in &failed_links {
                        scheduler
                            .autopilot()
                            .record_dial_failure(loser, eff_ip, true, false);
                    }
                    set.abort_all();
                    return Ok((stream, link));
                }
                Some(Ok(Err((link, err, failed_ip)))) => {
                    if let (Some(resolver), Some(ip)) = (dns, failed_ip) {
                        resolver.record_edge_failure(link.info.if_index, ip);
                    }
                    failed_links.push(link);
                    last_err = Some(err);
                    if next_idx < candidates.len() {
                        spawn_one(&mut set, candidates[next_idx].clone());
                        next_idx += 1;
                    }
                }
                Some(Err(join_err)) => {
                    last_err = Some(io::Error::other(join_err.to_string()));
                    if next_idx < candidates.len() {
                        spawn_one(&mut set, candidates[next_idx].clone());
                        next_idx += 1;
                    }
                }
                None => break,
            }
        }
    }

    // All adapters failed the exact same destination IP -> destination fault, NOT an adapter outage.
    for loser in &failed_links {
        scheduler
            .autopilot()
            .record_dial_failure(loser, dst_ipv4, false, true);
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "all adapters failed to connect",
        )
    }))
}

#[derive(Debug, Clone, Copy)]
pub struct CopyTimeouts {
    pub write_stall: Duration,
    pub first_byte_timeout: Duration,
    pub bidi_idle_timeout: Duration,
    pub idle_bulk_release: Duration,
    pub retired_link_grace: Duration,
    pub watchdog_interval: Duration,
}

impl Default for CopyTimeouts {
    fn default() -> Self {
        Self {
            write_stall: WRITE_STALL_TIMEOUT,
            first_byte_timeout: FIRST_BYTE_TIMEOUT,
            bidi_idle_timeout: BIDI_IDLE_TIMEOUT,
            idle_bulk_release: IDLE_BULK_RELEASE,
            retired_link_grace: RETIRED_LINK_IDLE_GRACE,
            watchdog_interval: WATCHDOG_INTERVAL,
        }
    }
}

pub struct CopyContext {
    pub link: Arc<LinkState>,
    pub dial_guard: Option<DialGuard>,
    pub app_tracker: Option<AppByteTracker>,
    pub edge_feedback: Option<(Arc<PinnedDnsResolver>, Ipv4Addr)>,
    pub timeouts: CopyTimeouts,
}

impl CopyContext {
    pub fn new(link: Arc<LinkState>) -> Self {
        Self {
            link,
            dial_guard: None,
            app_tracker: None,
            edge_feedback: None,
            timeouts: CopyTimeouts::default(),
        }
    }
}

pub async fn copy_bidirectional_counted<L, R>(
    local: L,
    remote: R,
    ctx: CopyContext,
) -> io::Result<(u64, u64)>
where
    L: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let (lr, lw) = tokio::io::split(local);
    let (rr, rw) = tokio::io::split(remote);
    copy_split_counted(lr, lw, rr, rw, ctx).await
}

/// Lock-free bidirectional copy over independently split read/write halves
/// (avoids `tokio::io::BiLock` mutex contention on hot TUN and TCP streams).
pub async fn copy_split_counted<LR, LW, RR, RW>(
    mut lr: LR,
    mut lw: LW,
    mut rr: RR,
    mut rw: RW,
    ctx: CopyContext,
) -> io::Result<(u64, u64)>
where
    LR: AsyncRead + Unpin,
    LW: AsyncWrite + Unpin,
    RR: AsyncRead + Unpin,
    RW: AsyncWrite + Unpin,
{
    let CopyContext {
        link,
        dial_guard,
        app_tracker,
        edge_feedback,
        timeouts,
    } = ctx;
    let guard = Arc::new(ConnGuard::acquire(link.clone()));
    drop(dial_guard);

    let flow_start = Instant::now();
    let total_moved = Arc::new(AtomicU64::new(0));
    let tx_total = Arc::new(AtomicU64::new(0));
    let rx_total = Arc::new(AtomicU64::new(0));
    let last_activity_ms = Arc::new(AtomicU64::new(crate::scheduler::now_ms()));
    let tx_half_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rx_half_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tx_hc_notify = Arc::new(tokio::sync::Notify::new());
    let rx_hc_notify = Arc::new(tokio::sync::Notify::new());

    let tx_link = link.clone();
    let tx_guard = guard.clone();
    let tx_moved = total_moved.clone();
    let tx_tracker = app_tracker.clone();
    let tx_bytes_out = tx_total.clone();
    let tx_activity = last_activity_ms.clone();
    let tx_hc = rx_half_closed.clone();
    let tx_hc_wait = rx_hc_notify.clone();
    let write_stall = timeouts.write_stall;
    let up_fut = async move {
        let mut buf = vec![0u8; INITIAL_COPY_BUF_SIZE];
        loop {
            let n = if tx_hc.load(Relaxed) {
                match timeout(HALF_CLOSE_IDLE_TIMEOUT, lr.read(&mut buf)).await {
                    Ok(res) => res?,
                    Err(_) => break,
                }
            } else {
                tokio::select! {
                    res = lr.read(&mut buf) => res?,
                    _ = tx_hc_wait.notified() => continue,
                }
            };
            if n == 0 {
                let _ = rw.shutdown().await;
                break;
            }
            match timeout(write_stall, rw.write_all(&buf[..n])).await {
                Ok(res) => res?,
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "TCP write stalled")),
            }
            tx_activity.store(crate::scheduler::now_ms(), Relaxed);
            let n64 = n as u64;
            tx_bytes_out.fetch_add(n64, Relaxed);
            tx_link.add_tx_bytes(n64);
            if let Some(ref tr) = tx_tracker {
                tr.counter.add_tx(n64);
            }
            if tx_moved.fetch_add(n64, Relaxed) + n64 >= 64 * 1024 {
                tx_guard.mark_bulk();
            }
            if n == buf.len() && buf.len() < COPY_BUF_SIZE {
                let next_len = (buf.len() * 2).min(COPY_BUF_SIZE);
                buf.resize(next_len, 0);
            }
        }
        Ok::<(), io::Error>(())
    };

    let rx_link = link.clone();
    let rx_guard = guard.clone();
    let rx_moved = total_moved;
    let rx_tracker = app_tracker;
    let rx_bytes_out = rx_total.clone();
    let rx_activity = last_activity_ms.clone();
    let rx_hc = tx_half_closed.clone();
    let rx_hc_wait = tx_hc_notify.clone();
    let down_fut = async move {
        let mut buf = vec![0u8; INITIAL_COPY_BUF_SIZE];
        loop {
            let n = if rx_hc.load(Relaxed) {
                match timeout(HALF_CLOSE_IDLE_TIMEOUT, rr.read(&mut buf)).await {
                    Ok(res) => res?,
                    Err(_) => break,
                }
            } else {
                tokio::select! {
                    res = rr.read(&mut buf) => res?,
                    _ = rx_hc_wait.notified() => continue,
                }
            };
            if n == 0 {
                let _ = lw.shutdown().await;
                break;
            }
            match timeout(write_stall, lw.write_all(&buf[..n])).await {
                Ok(res) => res?,
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "TCP write stalled")),
            }
            rx_activity.store(crate::scheduler::now_ms(), Relaxed);
            let n64 = n as u64;
            rx_bytes_out.fetch_add(n64, Relaxed);
            rx_link.add_rx_bytes(n64);
            if let Some(ref tr) = rx_tracker {
                tr.counter.add_rx(n64);
            }
            if rx_moved.fetch_add(n64, Relaxed) + n64 >= 64 * 1024 {
                rx_guard.mark_bulk();
            }
            if n == buf.len() && buf.len() < COPY_BUF_SIZE {
                let next_len = (buf.len() * 2).min(COPY_BUF_SIZE);
                buf.resize(next_len, 0);
            }
        }
        Ok::<(), io::Error>(())
    };

    let wd_link = link.clone();
    let wd_guard = guard.clone();
    let wd_tx = tx_total.clone();
    let wd_rx = rx_total.clone();
    let wd_activity = last_activity_ms;
    let watchdog_fut = async move {
        loop {
            tokio::time::sleep(timeouts.watchdog_interval).await;
            let idle = Duration::from_millis(
                crate::scheduler::now_ms().saturating_sub(wd_activity.load(Relaxed)),
            );
            if wd_link.soft_drain_until_ms.load(Relaxed) == u64::MAX
                && idle >= timeouts.retired_link_grace
            {
                return io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "adapter IP changed or removed",
                );
            }
            if wd_tx.load(Relaxed) > 0
                && wd_rx.load(Relaxed) == 0
                && idle >= timeouts.first_byte_timeout
            {
                return io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TCP response stalled (no bytes received)",
                );
            }
            if idle >= timeouts.bidi_idle_timeout {
                return io::Error::new(io::ErrorKind::TimedOut, "TCP stream idle timeout");
            }
            if idle >= timeouts.idle_bulk_release {
                wd_guard.unmark_bulk();
            }
        }
    };

    // Propagate errors immediately across directions so a 4G CGNAT drop / server RST never
    // leaves the peer direction parked forever at 0 B/s. On clean EOF, use per-read idle drain;
    // on ConnectionReset, give opposite direction 250ms to flush kernel-buffered bytes.
    tokio::pin!(up_fut);
    tokio::pin!(down_fut);
    tokio::pin!(watchdog_fut);
    let io_res: io::Result<()> = tokio::select! {
        res = &mut up_fut => {
            tx_half_closed.store(true, Relaxed);
            tx_hc_notify.notify_waiters();
            match res {
                Ok(()) => match (&mut down_fut).await {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(()),
                    Err(e) => Err(e),
                },
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                    let _ = timeout(RESET_DRAIN_TIMEOUT, &mut down_fut).await;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        res = &mut down_fut => {
            rx_half_closed.store(true, Relaxed);
            rx_hc_notify.notify_waiters();
            match res {
                Ok(()) => match (&mut up_fut).await {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok(()),
                    Err(e) => Err(e),
                },
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                    let _ = timeout(RESET_DRAIN_TIMEOUT, &mut up_fut).await;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
        wd_err = &mut watchdog_fut => Err(wd_err),
    };

    let tx = tx_total.load(Relaxed);
    let rx = rx_total.load(Relaxed);
    let result = match io_res {
        Ok(()) => Ok((tx, rx)),
        Err(ref e)
            if e.kind() == io::ErrorKind::TimedOut
                && tx == 0
                && rx == 0
                && e.to_string() != "TCP write stalled" =>
        {
            Ok((0, 0))
        }
        Err(e) => Err(e),
    };

    let sum = tx + rx;
    let secs = flow_start.elapsed().as_secs_f64();
    // Cellular ramp-up protection: only feed steady-state flows into Bandit & CDN edge
    // scoring so TCP slow-start / 4G RRC ramp-up never poisons learned link speeds.
    let steady_sample =
        (sum >= 512 * 1024 || secs >= 1.5) && !link.ramping_up.load(Relaxed);
    if result.is_err() {
        if let Some((ref resolver, edge_ip)) = edge_feedback {
            resolver.record_edge_failure(link.info.if_index, edge_ip);
        }
    } else if steady_sample && sum >= 64 * 1024 && secs >= 0.15 {
        let achieved_bps = (sum as f64 / secs) as u64;
        link.record_bandit_reward(achieved_bps, 1.0);
        if let Some((ref resolver, edge_ip)) = edge_feedback {
            resolver.record_edge_throughput(link.info.if_index, edge_ip, achieved_bps);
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
    let deadline = Instant::now() + timeout_dur;
    let per_step = ((timeout_dur * 2) / 3).max(Duration::from_millis(250));

    // 1. Prefer lightweight UDP/53 query to carrier public DNS if present: many mobile carriers
    //    drop TCP/53 while always answering UDP/53 on their own DNS server.
    if let Some(&dns_ip) = adapter.dns_servers.iter().find(|&&ip| is_public_ipv4(ip)) {
        if let Some(rem) = deadline.checked_duration_since(Instant::now()) {
            let wait = rem.min(per_step);
            if let (Ok(sock), Some(query)) = (
                create_pinned_udp_socket(adapter),
                build_a_query(0xC06A, "one.one.one.one"),
            ) {
                let dst = SocketAddr::V4(SocketAddrV4::new(dns_ip, 53));
                let start = Instant::now();
                if sock.send_to(&query, dst).await.is_ok() {
                    let mut buf = [0u8; 512];
                    if let Ok(Ok((n, from))) = timeout(wait, sock.recv_from(&mut buf)).await {
                        if from == dst
                            && n >= 12
                            && u16::from_be_bytes([buf[0], buf[1]]) == 0xC06A
                        {
                            return Some(start.elapsed().as_millis().max(1) as u64);
                        }
                    }
                }
            }
        }
    }

    // 2. Fallback TCP probe ladder against PUBLIC internet endpoints ONLY:
    //    1.1.1.1:443 -> 8.8.8.8:443 -> carrier public DNS:53.
    //    Never probe local gateway (192.168.x.1) — an offline router/phone with no WAN
    //    would answer in 1ms and mask a dead internet connection!
    let mut targets: Vec<SocketAddr> = vec![
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 443)),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 443)),
    ];
    let primary = conga_probe_target(adapter);
    if !targets.contains(&primary) {
        targets.push(primary);
    }

    for dst in targets {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        let wait = rem.min(per_step);
        let Ok(sock) = create_pinned_tcp_socket(adapter) else {
            continue;
        };
        let start = Instant::now();
        match timeout(wait, sock.connect(dst)).await {
            Ok(Ok(_)) => return Some(start.elapsed().as_millis().max(1) as u64),
            Ok(Err(e)) if dst.port() != 443 && e.kind() == io::ErrorKind::ConnectionRefused => {
                // Carrier DNS :53 returning TCP RST proves reachability past the cellular tower;
                // do not accept :443 ConnectionRefused since captive portals/firewalls RST :443 locally.
                return Some(start.elapsed().as_millis().max(1) as u64);
            }
            _ => continue,
        }
    }
    None
}

pub fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0xC0) == 64;
    let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
    let is_ietf_proto = o[0] == 192 && o[1] == 0 && o[2] == 0;
    let is_reserved_high = o[0] >= 240;
    let is_this_network = o[0] == 0;
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_unspecified()
        && !ip.is_documentation()
        && !is_cgnat
        && !is_benchmark
        && !is_ietf_proto
        && !is_reserved_high
        && !is_this_network
}

pub fn is_routable_ipv4(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let in_tun_subnet = o[0] == 198 && o[1] == 18 && o[2] == 0 && o[3] <= 3;
            !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_unspecified()
                && o[0] != 0
                && o[0] < 240
                && !in_tun_subnet
                && v4 != Ipv4Addr::new(128, 0, 0, 0)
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
        let mut params = DialParams::new(Duration::from_millis(150), Duration::from_secs(2));
        params.sni_host = Some("store.steampowered.com");
        params.dns = Some(&dns);
        let (stream, _link) = dial_tcp_with_racing(&DialTarget::Addr(dst), candidates, &sched, params)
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
            Some(fallback_dst),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), fallback_dst);
    }

    #[test]
    #[ignore = "online test — skipped during offline verification"]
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

    fn mock_link_for_copy_test(if_index: u32) -> Arc<LinkState> {
        use crate::adapter::AdapterKind;
        use crate::config::AdapterPref;
        let info = AdapterInfo {
            luid: u64::from(if_index.max(1)),
            if_index,
            friendly_name: "SimTest".into(),
            description: "SimTest".into(),
            ipv4: Ipv4Addr::LOCALHOST,
            gateway: None,
            dns_servers: Vec::new(),
            link_speed_mbps: 100,
            metric: 10,
            kind: AdapterKind::Cellular,
        };
        Arc::new(LinkState::new(info, &AdapterPref::default()))
    }

    #[tokio::test]
    async fn copy_split_aborts_on_write_stall() {
        use tokio::io::AsyncWriteExt;

        let link = mock_link_for_copy_test(0);
        let (mut l_peer, l_side) = tokio::io::duplex(256 * 1024);
        // Tiny remote buffer and never read from `r_peer` so `rw.write_all` fills and blocks.
        let (_r_peer, r_side) = tokio::io::duplex(64);
        let (lr, lw) = tokio::io::split(l_side);
        let (rr, rw) = tokio::io::split(r_side);

        let mut ctx = CopyContext::new(link.clone());
        ctx.timeouts.write_stall = Duration::from_millis(50);

        let writer = tokio::spawn(async move {
            let chunk = vec![0xAB; 4096];
            for _ in 0..8 {
                if l_peer.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            std::future::pending::<()>().await;
        });

        let res = timeout(
            Duration::from_secs(2),
            copy_split_counted(lr, lw, rr, rw, ctx),
        )
        .await
        .expect("must not hang");
        writer.abort();
        let err = res.expect_err("stalled write must abort copy");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(link.active_conns.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn copy_split_aborts_on_zero_response_blackhole() {
        use tokio::io::AsyncWriteExt;

        let link = mock_link_for_copy_test(0);
        let (mut l_peer, l_side) = tokio::io::duplex(4096);
        let (_r_peer, r_side) = tokio::io::duplex(4096);
        let (lr, lw) = tokio::io::split(l_side);
        let (rr, rw) = tokio::io::split(r_side);

        let mut ctx = CopyContext::new(link.clone());
        ctx.timeouts.first_byte_timeout = Duration::from_millis(60);
        ctx.timeouts.watchdog_interval = Duration::from_millis(15);

        l_peer.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let res = timeout(
            Duration::from_secs(2),
            copy_split_counted(lr, lw, rr, rw, ctx),
        )
        .await
        .expect("must not hang");
        let err = res.expect_err("blackholed zero-response stream must abort");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(link.active_conns.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn copy_split_aborts_when_adapter_retired() {
        let link = mock_link_for_copy_test(0);
        let (_l_peer, l_side) = tokio::io::duplex(4096);
        let (_r_peer, r_side) = tokio::io::duplex(4096);
        let (lr, lw) = tokio::io::split(l_side);
        let (rr, rw) = tokio::io::split(r_side);

        let mut ctx = CopyContext::new(link.clone());
        ctx.timeouts.retired_link_grace = Duration::from_millis(40);
        ctx.timeouts.watchdog_interval = Duration::from_millis(15);

        link.soft_drain_until_ms.store(u64::MAX, Relaxed);
        let res = timeout(
            Duration::from_secs(2),
            copy_split_counted(lr, lw, rr, rw, ctx),
        )
        .await
        .expect("must not hang");
        let err = res.expect_err("retired adapter flow must close cleanly");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    #[tokio::test]
    async fn copy_split_releases_and_reacquires_idle_bulk_slot() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let link = mock_link_for_copy_test(0);
        let (mut l_peer, l_side) = tokio::io::duplex(256 * 1024);
        let (mut r_peer, r_side) = tokio::io::duplex(256 * 1024);
        let (lr, lw) = tokio::io::split(l_side);
        let (rr, rw) = tokio::io::split(r_side);

        let mut ctx = CopyContext::new(link.clone());
        ctx.timeouts.idle_bulk_release = Duration::from_millis(60);
        ctx.timeouts.watchdog_interval = Duration::from_millis(15);
        ctx.timeouts.first_byte_timeout = Duration::from_secs(10);
        ctx.timeouts.bidi_idle_timeout = Duration::from_secs(10);

        let copy_handle = tokio::spawn(copy_split_counted(lr, lw, rr, rw, ctx));

        let drain_r = tokio::spawn(async move {
            let mut buf = [0u8; 8192];
            while let Ok(n) = r_peer.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        });

        // Push >= 64 KB -> promotes to bulk.
        let payload = vec![0x5Au8; 70 * 1024];
        l_peer.write_all(&payload).await.unwrap();
        let start = Instant::now();
        while link.active_bulk_conns.load(Relaxed) == 0 {
            assert!(start.elapsed() < Duration::from_secs(1), "bulk never promoted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Wait idle -> watchdog demotes bulk back to 0.
        let start_idle = Instant::now();
        while link.active_bulk_conns.load(Relaxed) > 0 {
            assert!(
                start_idle.elapsed() < Duration::from_secs(1),
                "idle bulk never released"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Resume traffic -> re-acquires bulk.
        l_peer.write_all(&payload[..16 * 1024]).await.unwrap();
        let start_re = Instant::now();
        while link.active_bulk_conns.load(Relaxed) == 0 {
            assert!(
                start_re.elapsed() < Duration::from_secs(1),
                "bulk never reacquired on resumed traffic"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        drop(l_peer);
        let _ = copy_handle.await;
        drain_r.abort();
        assert_eq!(link.active_conns.load(Relaxed), 0);
        assert_eq!(link.active_bulk_conns.load(Relaxed), 0);
    }

    #[test]
    fn pinned_dns_edge_failure_demotes_edge_and_clear_adapter_purges() {
        let resolver = PinnedDnsResolver::new();
        let ip_a = Ipv4Addr::new(104, 16, 1, 10);
        let ip_b = Ipv4Addr::new(104, 16, 1, 20);

        resolver.record_edge_throughput(10, ip_a, 8_000_000);
        resolver.record_edge_throughput(10, ip_b, 3_000_000);
        assert_eq!(resolver.pick_best_edge(10, &[ip_a, ip_b]), ip_a);

        // Two failures demote ip_a (8M -> 2M -> 500K) well below ip_b (3M).
        resolver.record_edge_failure(10, ip_a);
        resolver.record_edge_failure(10, ip_a);
        assert_eq!(resolver.pick_best_edge(10, &[ip_a, ip_b]), ip_b);

        resolver.clear_adapter(10);
        // After clear_adapter, entries are gone so exploration picks the first candidate again.
        assert_eq!(resolver.pick_best_edge(10, &[ip_a, ip_b]), ip_a);
    }

    #[test]
    fn pinned_dns_expired_edge_score_is_reexplored() {
        let resolver = PinnedDnsResolver::new();
        let ip_a = Ipv4Addr::new(104, 16, 1, 10);
        let ip_b = Ipv4Addr::new(104, 16, 1, 20);

        resolver.record_edge_throughput(10, ip_b, 8_000_000);
        {
            let mut g = resolver.edge_scores.write().unwrap();
            let old = Instant::now() - Duration::from_secs(360);
            g.insert((10, ip_a), (100.0, 2, old));
        }
        // ip_a's score is older than EDGE_SCORE_TTL (300s), so it should be re-explored first.
        assert_eq!(resolver.pick_best_edge(10, &[ip_a, ip_b]), ip_a);
    }

    #[test]
    fn routable_ipv4_rejects_steam_128_0_0_0_and_private_specials() {
        assert!(!is_routable_ipv4(IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0))));
        assert!(!is_routable_ipv4(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_routable_ipv4(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }

    #[tokio::test]
    async fn sequential_failover_preserves_primary_order_and_fails_over_on_error() {
        use crate::adapter::AdapterKind;
        use crate::config::{AdapterPref, SchedulerMode};
        use crate::process::RoutePolicy;
        use tokio::net::TcpListener;

        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = srv.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            for _ in 0..2 {
                let _ = srv.accept().await;
            }
        });

        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let mut prefs = HashMap::new();
        prefs.insert(
            "Primary".to_string(),
            AdapterPref {
                enabled: true,
                weight: 5,
                is_primary: true,
                data_cap_mb: None,
            },
        );
        prefs.insert(
            "Secondary".to_string(),
            AdapterPref {
                enabled: true,
                weight: 5,
                is_primary: false,
                data_cap_mb: None,
            },
        );
        sched.sync_adapters(
            &[
                AdapterInfo {
                    luid: 1,
                    if_index: 0,
                    friendly_name: "Primary".into(),
                    description: "Primary".into(),
                    ipv4: Ipv4Addr::LOCALHOST,
                    gateway: None,
                    dns_servers: Vec::new(),
                    link_speed_mbps: 100,
                    metric: 10,
                    kind: AdapterKind::Ethernet,
                },
                AdapterInfo {
                    luid: 2,
                    if_index: 0,
                    friendly_name: "Secondary".into(),
                    description: "Secondary".into(),
                    ipv4: Ipv4Addr::LOCALHOST,
                    gateway: None,
                    dns_servers: Vec::new(),
                    link_speed_mbps: 100,
                    metric: 20,
                    kind: AdapterKind::Cellular,
                },
            ],
            &prefs,
        );

        let candidates = sched.select_candidates(RoutePolicy::BypassPrimary);
        assert_eq!(candidates[0].info.friendly_name, "Primary");

        // Mark Primary as having prior destination failure so prioritize_for_destination would reorder it.
        sched
            .autopilot()
            .record_dial_failure(&candidates[0], Ipv4Addr::LOCALHOST, true, false);
        sched
            .autopilot()
            .record_dial_failure(&candidates[0], Ipv4Addr::LOCALHOST, true, false);

        let mut params = DialParams::new(Duration::from_millis(5), Duration::from_secs(2));
        params.sequential_failover = true;
        let (_stream, chosen) =
            dial_tcp_with_racing(&DialTarget::Addr(dst), candidates, &sched, params)
                .await
                .unwrap();
        assert_eq!(chosen.info.friendly_name, "Primary");

        // Now place a non-routable/unusable local IP first to verify sequential failover still falls back.
        let bad_primary = Arc::new(LinkState::new(
            AdapterInfo {
                luid: 3,
                if_index: 0,
                friendly_name: "DeadPrimary".into(),
                description: "DeadPrimary".into(),
                ipv4: Ipv4Addr::new(192, 0, 2, 1),
                gateway: None,
                dns_servers: Vec::new(),
                link_speed_mbps: 100,
                metric: 5,
                kind: AdapterKind::Ethernet,
            },
            &AdapterPref {
                enabled: true,
                weight: 5,
                is_primary: true,
                data_cap_mb: None,
            },
        ));
        let good_secondary = sched
            .all_links()
            .into_iter()
            .find(|l| l.info.friendly_name == "Secondary")
            .unwrap();
        let (_stream2, chosen2) = dial_tcp_with_racing(
            &DialTarget::Addr(dst),
            vec![bad_primary, good_secondary],
            &sched,
            params,
        )
        .await
        .unwrap();
        assert_eq!(chosen2.info.friendly_name, "Secondary");
        accept_task.abort();
    }

    #[tokio::test]
    async fn copy_split_treats_zero_byte_idle_timeout_cleanly_but_reports_first_byte_stall() {
        use tokio::io::AsyncWriteExt;

        // Case 1: 0 B sent and 0 B received hits bidi_idle_timeout -> closes cleanly as Ok((0, 0)).
        let link1 = mock_link_for_copy_test(0);
        let (_l_peer1, l_side1) = tokio::io::duplex(16 * 1024);
        let (_r_peer1, r_side1) = tokio::io::duplex(16 * 1024);
        let (lr1, lw1) = tokio::io::split(l_side1);
        let (rr1, rw1) = tokio::io::split(r_side1);

        let mut ctx1 = CopyContext::new(link1);
        ctx1.timeouts.bidi_idle_timeout = Duration::from_millis(50);
        ctx1.timeouts.first_byte_timeout = Duration::from_secs(5);
        ctx1.timeouts.watchdog_interval = Duration::from_millis(15);

        let res1 = copy_split_counted(lr1, lw1, rr1, rw1, ctx1).await;
        assert_eq!(res1.unwrap(), (0, 0));

        // Case 2: bytes sent with no response hits first_byte_timeout -> Err(TimedOut).
        let link2 = mock_link_for_copy_test(0);
        let (mut l_peer2, l_side2) = tokio::io::duplex(16 * 1024);
        let (_r_peer2, r_side2) = tokio::io::duplex(16 * 1024);
        let (lr2, lw2) = tokio::io::split(l_side2);
        let (rr2, rw2) = tokio::io::split(r_side2);

        let mut ctx2 = CopyContext::new(link2);
        ctx2.timeouts.first_byte_timeout = Duration::from_millis(50);
        ctx2.timeouts.bidi_idle_timeout = Duration::from_secs(5);
        ctx2.timeouts.watchdog_interval = Duration::from_millis(15);

        l_peer2.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let res2 = copy_split_counted(lr2, lw2, rr2, rw2, ctx2).await;
        let err = res2.expect_err("expected first-byte stall timeout");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
