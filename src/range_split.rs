use crate::config::ExperimentalConfig;
use crate::egress::{
    copy_bidirectional_counted, dial_tcp_with_racing, AppByteTracker, DialTarget, PinnedDnsResolver,
};
use crate::process::RoutePolicy;
use crate::scheduler::{ConnGuard, Scheduler};
use crate::telemetry::{LogLevel, TelemetryHub};
use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

const CHUNK_SIZE: usize = 512 * 1024;
const TURBO_CHUNK_SIZE: usize = 256 * 1024;
const MIN_SPLIT_LEN: u64 = 2 * 1024 * 1024;
const STRAGGLER_READ_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_INFLIGHT_CHUNKS: usize = 12;
const TURBO_MAX_INFLIGHT_CHUNKS: usize = 20;
const SLOW_CHUNK_ELAPSED: Duration = Duration::from_millis(2000);
const SLOW_CHUNK_FLOOR_BPS: u64 = 120_000;
const SLOW_CHUNK_ADAPTER_ACTIVE_BPS: u64 = 600_000;

#[derive(Debug, Clone)]
pub struct HttpGetHead {
    pub path: String,
    pub version: String,
    pub host: String,
    pub headers: Vec<(String, String)>,
    pub raw_request: Vec<u8>,
}

pub fn parse_splittable_http_get(buf: &[u8]) -> Option<HttpGetHead> {
    let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    // Only split if there is no trailing pipelined body after the GET header.
    if header_end != buf.len() {
        return None;
    }
    let text = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = text.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?.to_string();
    let version = parts.next()?.to_string();
    if parts.next().is_some()
        || !method.eq_ignore_ascii_case("GET")
        || (!version.eq_ignore_ascii_case("HTTP/1.1") && !version.eq_ignore_ascii_case("HTTP/1.0"))
    {
        return None;
    }

    let mut host = String::new();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (k, v) = line.split_once(':')?;
        let key = k.trim();
        let val = v.trim();
        if key.eq_ignore_ascii_case("range") || key.eq_ignore_ascii_case("upgrade") {
            return None;
        }
        if key.eq_ignore_ascii_case("host") {
            host = val.split(':').next()?.trim().to_string();
        }
        headers.push((key.to_string(), val.to_string()));
    }

    if host.is_empty() {
        return None;
    }

    Some(HttpGetHead {
        path,
        version,
        host,
        headers,
        raw_request: buf.to_vec(),
    })
}

impl HttpGetHead {
    fn build_range_request(&self, start: u64, end: u64) -> Vec<u8> {
        let mut req = format!("GET {} {}\r\n", self.path, self.version);
        for (k, v) in &self.headers {
            if !k.eq_ignore_ascii_case("range")
                && !k.eq_ignore_ascii_case("connection")
                && !k.eq_ignore_ascii_case("if-range")
            {
                req.push_str(k);
                req.push_str(": ");
                req.push_str(v);
                req.push_str("\r\n");
            }
        }
        req.push_str(&format!("Range: bytes={start}-{end}\r\n"));
        req.push_str("Connection: close\r\n\r\n");
        req.into_bytes()
    }
}

struct ParsedRespHead {
    header_len: usize,
    status_code: u16,
    content_length: Option<u64>,
    accept_ranges_bytes: bool,
    is_chunked: bool,
    has_content_encoding: bool,
}

fn parse_http_resp_head(buf: &[u8]) -> Option<ParsedRespHead> {
    let header_end = buf.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let text = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;

    let mut content_length = None;
    let mut accept_ranges_bytes = false;
    let mut is_chunked = false;
    let mut has_content_encoding = false;

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<u64>().ok();
            } else if key.eq_ignore_ascii_case("accept-ranges")
                && val.to_ascii_lowercase().contains("bytes")
            {
                accept_ranges_bytes = true;
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("content-encoding")
                && !val.is_empty()
                && !val.eq_ignore_ascii_case("identity")
            {
                has_content_encoding = true;
            }
        }
    }

    Some(ParsedRespHead {
        header_len: header_end,
        status_code,
        content_length,
        accept_ranges_bytes,
        is_chunked,
        has_content_encoding,
    })
}

pub async fn handle_http_with_range_split<S>(
    mut client: S,
    head: HttpGetHead,
    dst: SocketAddr,
    proc_name: String,
    scheduler: Arc<Scheduler>,
    dns: Arc<PinnedDnsResolver>,
    telemetry: Arc<TelemetryHub>,
    race_delay: Duration,
    connect_timeout: Duration,
    experimental: ExperimentalConfig,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let parallel_dns = experimental.use_parallel_dns_race();
    let edge_scoring = experimental.use_cdn_edge_scoring();
    let (candidates, dial_guard) = scheduler.select_candidates_reserved(RoutePolicy::Combine);
    let (mut remote0, link0) = match dial_tcp_with_racing(
        &DialTarget::Addr(dst),
        candidates,
        &scheduler,
        race_delay,
        connect_timeout,
        Some(&head.host),
        Some(&dns),
        parallel_dns,
        edge_scoring,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            drop(dial_guard);
            return Err(e);
        }
    };

    let edge0_ip = if edge_scoring {
        match remote0.peer_addr() {
            Ok(SocketAddr::V4(v4)) => Some(*v4.ip()),
            _ => None,
        }
    } else {
        None
    };

    telemetry.record_policy(RoutePolicy::Combine);
    let guard0 = ConnGuard::acquire(link0.clone());
    drop(dial_guard);

    remote0.write_all(&head.raw_request).await?;
    link0.add_tx_bytes(head.raw_request.len() as u64);

    let mut resp_buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    let parsed = loop {
        let n = timeout(connect_timeout, remote0.read(&mut tmp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "http header timeout"))??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream closed before response header",
            ));
        }
        link0.add_rx_bytes(n as u64);
        telemetry.record_app_bytes(&proc_name, &link0.info.friendly_name, n as u64, 0);
        resp_buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = parse_http_resp_head(&resp_buf) {
            break p;
        }
        if resp_buf.len() > 32 * 1024 {
            // Unusually huge header -> fall back immediately to normal bidirectional copy.
            client.write_all(&resp_buf).await?;
            let tracker = AppByteTracker {
                telemetry: telemetry.clone(),
                process_name: proc_name.clone(),
                adapter_name: link0.info.friendly_name.clone(),
            };
            drop(guard0);
            let edge_fb = edge0_ip.map(|ip| (dns.clone(), ip));
            let _ =
                copy_bidirectional_counted(client, remote0, link0, None, Some(tracker), edge_fb)
                    .await?;
            return Ok(());
        }
    };

    let enabled_adapters = scheduler
        .all_links()
        .into_iter()
        .filter(|l| l.enabled.load(Relaxed) && !l.is_cap_reached())
        .count();

    let total_len = match parsed.content_length {
        Some(len)
            if parsed.status_code == 200
                && parsed.accept_ranges_bytes
                && !parsed.is_chunked
                && !parsed.has_content_encoding
                && len >= MIN_SPLIT_LEN
                && enabled_adapters >= 2 =>
        {
            len
        }
        _ => {
            client.write_all(&resp_buf).await?;
            let adapter_name = link0.info.friendly_name.clone();
            telemetry.push_flow(
                proc_name.clone(),
                dst.to_string(),
                "TCP",
                "Combine",
                adapter_name.clone(),
                resp_buf.len() as u64,
            );
            let tracker = AppByteTracker {
                telemetry,
                process_name: proc_name,
                adapter_name,
            };
            drop(guard0);
            let edge_fb = edge0_ip.map(|ip| (dns.clone(), ip));
            let _ =
                copy_bidirectional_counted(client, remote0, link0, None, Some(tracker), edge_fb)
                    .await?;
            return Ok(());
        }
    };

    telemetry.push_log(
        LogLevel::Info,
        format!(
            "HTTP Range-Split active for {proc_name} ({} @ {:.1} MB across {enabled_adapters} adapters)",
            head.host,
            total_len as f64 / (1024.0 * 1024.0)
        ),
    );
    telemetry.push_flow(
        proc_name.clone(),
        format!("{} (split)", head.host),
        "HTTP",
        "Combine",
        format!("{enabled_adapters} adapters"),
        total_len,
    );

    let turbo = experimental.use_turbo_chunking();
    let chunk_size = if turbo { TURBO_CHUNK_SIZE } else { CHUNK_SIZE };
    let max_inflight = if turbo {
        TURBO_MAX_INFLIGHT_CHUNKS
    } else {
        MAX_INFLIGHT_CHUNKS
    };

    // 1. Write the 200 OK header to the client.
    client.write_all(&resp_buf[..parsed.header_len]).await?;

    // 2. Stream chunk 0 (0 .. chunk_size) straight from Connection 0, then close Connection 0.
    guard0.mark_bulk();
    let chunk0_target = (chunk_size as u64).min(total_len);
    let already_body = &resp_buf[parsed.header_len..];
    let take_prefix = (already_body.len() as u64).min(chunk0_target) as usize;
    if take_prefix > 0 {
        client.write_all(&already_body[..take_prefix]).await?;
    }
    let mut chunk0_sent = take_prefix as u64;
    let mut buf0 = vec![0u8; 64 * 1024];
    while chunk0_sent < chunk0_target {
        let want = ((chunk0_target - chunk0_sent) as usize).min(buf0.len());
        let n = timeout(STRAGGLER_READ_TIMEOUT, remote0.read(&mut buf0[..want]))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "chunk 0 stalled"))??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "chunk 0 truncated",
            ));
        }
        client.write_all(&buf0[..n]).await?;
        let n64 = n as u64;
        chunk0_sent += n64;
        link0.add_rx_bytes(n64);
        telemetry.record_app_bytes(&proc_name, &link0.info.friendly_name, n64, 0);
    }
    drop(remote0);
    drop(guard0);

    if chunk0_sent >= total_len {
        let _ = client.shutdown().await;
        return Ok(());
    }

    // 3. Build remaining range chunks [chunk0_sent .. total_len)
    let mut ranges = Vec::new();
    let mut offset = chunk0_sent;
    while offset < total_len {
        let end = (offset + chunk_size as u64 - 1).min(total_len - 1);
        ranges.push((offset, end));
        offset = end + 1;
    }

    let total_chunks = ranges.len();
    let ranges = Arc::new(ranges);
    let next_idx = Arc::new(AtomicUsize::new(0));
    let sem = Arc::new(Semaphore::new(max_inflight));
    let (tx, mut rx) = mpsc::channel::<(usize, Vec<u8>, OwnedSemaphorePermit)>(max_inflight);

    let worker_count = if turbo {
        (enabled_adapters * 4).clamp(4, 12).min(total_chunks)
    } else {
        (enabled_adapters * 2).clamp(2, 8).min(total_chunks)
    };
    let head = Arc::new(head);
    let mut workers = Vec::with_capacity(worker_count);

    for _ in 0..worker_count {
        let ranges = ranges.clone();
        let next_idx = next_idx.clone();
        let sem = sem.clone();
        let tx = tx.clone();
        let head = head.clone();
        let scheduler = scheduler.clone();
        let dns = dns.clone();
        let telemetry = telemetry.clone();
        let proc_name = proc_name.clone();

        workers.push(tokio::spawn(async move {
            loop {
                let idx = next_idx.fetch_add(1, Relaxed);
                if idx >= ranges.len() {
                    break;
                }
                let Ok(permit) = sem.clone().acquire_owned().await else {
                    break;
                };
                let (start, end) = ranges[idx];
                let expected = (end - start + 1) as usize;

                let mut fetched = None;
                for attempt in 0..3 {
                    if let Ok(data) = fetch_range_chunk(
                        &head,
                        dst,
                        start,
                        end,
                        expected,
                        &proc_name,
                        &scheduler,
                        &dns,
                        &telemetry,
                        race_delay,
                        connect_timeout,
                        experimental,
                    )
                    .await
                    {
                        fetched = Some(data);
                        break;
                    }
                    if attempt == 2 {
                        break;
                    }
                }

                let Some(data) = fetched else {
                    return Err::<(), io::Error>(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("range chunk {start}-{end} failed after 3 attempts"),
                    ));
                };

                if tx.send((idx, data, permit)).await.is_err() {
                    break;
                }
            }
            Ok(())
        }));
    }
    drop(tx);

    // 4. Reorder and write chunks sequentially to client.
    let mut pending: BTreeMap<usize, (Vec<u8>, OwnedSemaphorePermit)> = BTreeMap::new();
    let mut expect_idx = 0usize;

    while expect_idx < total_chunks {
        let Some((idx, data, permit)) = rx.recv().await else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "range workers ended early",
            ));
        };
        pending.insert(idx, (data, permit));
        while let Some((chunk_data, chunk_permit)) = pending.remove(&expect_idx) {
            client.write_all(&chunk_data).await?;
            drop(chunk_permit);
            expect_idx += 1;
        }
    }

    for w in workers {
        let _ = w.await?;
    }
    let _ = client.shutdown().await;
    Ok(())
}

async fn fetch_range_chunk(
    head: &HttpGetHead,
    dst: SocketAddr,
    start: u64,
    end: u64,
    expected: usize,
    proc_name: &str,
    scheduler: &Arc<Scheduler>,
    dns: &Arc<PinnedDnsResolver>,
    telemetry: &Arc<TelemetryHub>,
    race_delay: Duration,
    connect_timeout: Duration,
    experimental: ExperimentalConfig,
) -> io::Result<Vec<u8>> {
    let parallel_dns = experimental.use_parallel_dns_race();
    let edge_scoring = experimental.use_cdn_edge_scoring();
    let turbo = experimental.use_turbo_chunking();
    let (candidates, dial_guard) = scheduler.select_candidates_reserved(RoutePolicy::Combine);
    let (mut remote, link) = match dial_tcp_with_racing(
        &DialTarget::Addr(dst),
        candidates,
        scheduler,
        race_delay,
        connect_timeout,
        Some(&head.host),
        Some(dns),
        parallel_dns,
        edge_scoring,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            drop(dial_guard);
            return Err(e);
        }
    };

    let edge_ip: Option<Ipv4Addr> = if edge_scoring {
        match remote.peer_addr() {
            Ok(SocketAddr::V4(v4)) => Some(*v4.ip()),
            _ => None,
        }
    } else {
        None
    };

    let guard = ConnGuard::acquire(link.clone());
    guard.mark_bulk();
    drop(dial_guard);

    let req = head.build_range_request(start, end);
    remote.write_all(&req).await?;
    link.add_tx_bytes(req.len() as u64);

    let chunk_start = Instant::now();
    let mut body_start: Option<Instant> = None;
    let mut raw = Vec::with_capacity(expected + 1024);
    let mut tmp = [0u8; 32 * 1024];
    let mut header_len: Option<usize> = None;

    loop {
        let n = timeout(STRAGGLER_READ_TIMEOUT, remote.read(&mut tmp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "chunk read stalled"))??;
        if n == 0 {
            break;
        }
        let n64 = n as u64;
        link.add_rx_bytes(n64);
        telemetry.record_app_bytes(proc_name, &link.info.friendly_name, n64, 0);
        raw.extend_from_slice(&tmp[..n]);

        if header_len.is_none() {
            if let Some(p) = parse_http_resp_head(&raw) {
                if p.status_code != 206 && p.status_code != 200 {
                    return Err(io::Error::other(format!(
                        "unexpected range status {}",
                        p.status_code
                    )));
                }
                header_len = Some(p.header_len);
                body_start = Some(Instant::now());
            } else if raw.len() > 32 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "range response header too big",
                ));
            }
        }

        if let Some(hlen) = header_len {
            let body_len = raw.len() - hlen;
            if body_len >= expected {
                break;
            }
            if turbo {
                if let Some(b_start) = body_start {
                    let elapsed = b_start.elapsed();
                    if elapsed >= SLOW_CHUNK_ELAPSED {
                        let adapter_rx_bps = link.rx_bps.load(Relaxed);
                        let chunk_bps = (body_len as f64 / elapsed.as_secs_f64()) as u64;
                        let min_bps = (adapter_rx_bps / 4).max(SLOW_CHUNK_FLOOR_BPS);
                        if adapter_rx_bps >= SLOW_CHUNK_ADAPTER_ACTIVE_BPS && chunk_bps < min_bps {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "slow chunk killed for retry",
                            ));
                        }
                    }
                }
            }
        }
    }

    let hlen = header_len.ok_or_else(|| {
        io::Error::new(io::ErrorKind::UnexpectedEof, "missing range response header")
    })?;
    if raw.len() - hlen < expected {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "incomplete range chunk",
        ));
    }
    let secs = chunk_start.elapsed().as_secs_f64();
    if secs >= 0.05 {
        let achieved_bps = (expected as f64 / secs) as u64;
        link.record_bandit_reward(achieved_bps, 1.0);
        if let Some(ip) = edge_ip {
            dns.record_edge_throughput(link.info.if_index, ip, achieved_bps);
        }
    }
    Ok(raw[hlen..hlen + expected].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::{AdapterInfo, AdapterKind};
    use crate::config::{AdapterPref, SchedulerMode};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn splits_4mb_http_download_across_two_adapters_byte_exact() {
        const TOTAL_SIZE: usize = 4 * 1024 * 1024;
        let payload: Arc<Vec<u8>> = Arc::new(
            (0..TOTAL_SIZE)
                .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
                .collect(),
        );

        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let payload_srv = payload.clone();

        tokio::spawn(async move {
            while let Ok((mut s, _)) = srv.accept().await {
                let data = payload_srv.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        let Ok(n) = s.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req.extend_from_slice(&tmp[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req_str = String::from_utf8_lossy(&req);
                    let range = req_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.trim().eq_ignore_ascii_case("range") {
                                let r = v.trim().strip_prefix("bytes=")?;
                                let (a, b) = r.split_once('-')?;
                                Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?))
                            } else {
                                None
                            }
                        });

                    match range {
                        Some((start, end)) => {
                            let end = end.min(data.len() - 1);
                            let slice = &data[start..=end];
                            let hdr = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n\r\n",
                                start,
                                end,
                                data.len(),
                                slice.len()
                            );
                            let _ = s.write_all(hdr.as_bytes()).await;
                            let _ = s.write_all(slice).await;
                        }
                        None => {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\n\r\n",
                                data.len()
                            );
                            let _ = s.write_all(hdr.as_bytes()).await;
                            let _ = s.write_all(&data).await;
                        }
                    }
                });
            }
        });

        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let mut prefs = HashMap::new();
        prefs.insert("Phone1".into(), AdapterPref { enabled: true, weight: 5, is_primary: false, data_cap_mb: None });
        prefs.insert("Phone2".into(), AdapterPref { enabled: true, weight: 5, is_primary: false, data_cap_mb: None });
        sched.sync_adapters(
            &[
                AdapterInfo {
                    luid: 1,
                    if_index: 0,
                    friendly_name: "Phone1".into(),
                    description: "Phone1".into(),
                    ipv4: Ipv4Addr::LOCALHOST,
                    gateway: None,
                    dns_servers: Vec::new(),
                    link_speed_mbps: 100,
                    metric: 10,
                    kind: AdapterKind::UsbTether,
                },
                AdapterInfo {
                    luid: 2,
                    if_index: 0,
                    friendly_name: "Phone2".into(),
                    description: "Phone2".into(),
                    ipv4: Ipv4Addr::LOCALHOST,
                    gateway: None,
                    dns_servers: Vec::new(),
                    link_speed_mbps: 100,
                    metric: 20,
                    kind: AdapterKind::Wifi,
                },
            ],
            &prefs,
        );

        let dns = PinnedDnsResolver::new();
        let telemetry = TelemetryHub::new();

        // Client pipe simulating the app connected to Qati's TUN
        let (mut app_side, vpn_side) = tokio::io::duplex(256 * 1024);
        let raw_get = format!("GET /big.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", srv_addr.port());
        let head = parse_splittable_http_get(raw_get.as_bytes()).unwrap();

        let sched_c = sched.clone();
        let worker = tokio::spawn(async move {
            handle_http_with_range_split(
                vpn_side,
                head,
                srv_addr,
                "test.exe".into(),
                sched_c,
                dns,
                telemetry,
                Duration::from_millis(200),
                Duration::from_secs(3),
                ExperimentalConfig::default(),
            )
            .await
            .unwrap();
        });

        let mut received = Vec::with_capacity(TOTAL_SIZE + 512);
        app_side.read_to_end(&mut received).await.unwrap();
        worker.await.unwrap();

        let hdr_end = received.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let body = &received[hdr_end..];
        assert_eq!(body.len(), payload.len());
        assert_eq!(body, &payload[..]);

        let links = sched.all_links();
        let b1 = links[0].rx_bytes_total.load(Relaxed);
        let b2 = links[1].rx_bytes_total.load(Relaxed);
        assert!(b1 > 0 && b2 > 0, "expected both adapters to carry chunks: b1={b1}, b2={b2}");
    }

    #[tokio::test]
    async fn turbo_chunking_splits_4mb_byte_exact() {
        const TOTAL_SIZE: usize = 3 * 1024 * 1024;
        let payload: Arc<Vec<u8>> = Arc::new((0..TOTAL_SIZE).map(|i| (i % 251) as u8).collect());

        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let payload_srv = payload.clone();

        tokio::spawn(async move {
            while let Ok((mut s, _)) = srv.accept().await {
                let data = payload_srv.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        let Ok(n) = s.read(&mut tmp).await else { return };
                        if n == 0 { return }
                        req.extend_from_slice(&tmp[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") { break; }
                    }
                    let req_str = String::from_utf8_lossy(&req);
                    let range = req_str.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("range") {
                            let r = v.trim().strip_prefix("bytes=")?;
                            let (a, b) = r.split_once('-')?;
                            Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?))
                        } else {
                            None
                        }
                    });
                    if let Some((start, end)) = range {
                        let end = end.min(data.len() - 1);
                        let slice = &data[start..=end];
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\n\r\n",
                            data.len(),
                            slice.len()
                        );
                        let _ = s.write_all(hdr.as_bytes()).await;
                        let _ = s.write_all(slice).await;
                    } else {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\n\r\n",
                            data.len()
                        );
                        let _ = s.write_all(hdr.as_bytes()).await;
                        let _ = s.write_all(&data).await;
                    }
                });
            }
        });

        let mut prefs = HashMap::new();
        for n in ["Sim1", "Sim2"] {
            prefs.insert(
                n.to_string(),
                AdapterPref { enabled: true, weight: 5, is_primary: false, data_cap_mb: None },
            );
        }
        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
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
        let telemetry = TelemetryHub::new();
        let (mut app_side, vpn_side) = tokio::io::duplex(256 * 1024);
        let raw_get = format!("GET /turbo.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", srv_addr.port());
        let head = parse_splittable_http_get(raw_get.as_bytes()).unwrap();

        let exp = ExperimentalConfig {
            enabled: true,
            turbo_chunking: true,
            cdn_edge_scoring: false,
            tls_hello_split: false,
            parallel_dns_race: false,
        };
        let worker = tokio::spawn(async move {
            handle_http_with_range_split(
                vpn_side,
                head,
                srv_addr,
                "test.exe".into(),
                sched,
                dns,
                telemetry,
                Duration::from_millis(200),
                Duration::from_secs(3),
                exp,
            )
            .await
            .unwrap();
        });

        let mut received = Vec::with_capacity(TOTAL_SIZE + 512);
        app_side.read_to_end(&mut received).await.unwrap();
        worker.await.unwrap();
        let hdr_end = received.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(&received[hdr_end..], &payload[..]);
    }

    #[tokio::test]
    async fn turbo_slow_chunk_killer_recovers_from_stalled_chunk() {
        use std::sync::atomic::AtomicBool;
        const TOTAL_SIZE: usize = 3 * 1024 * 1024;
        let payload: Arc<Vec<u8>> = Arc::new((0..TOTAL_SIZE).map(|i| ((i * 7) % 251) as u8).collect());
        let stalled_once = Arc::new(AtomicBool::new(false));

        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let payload_srv = payload.clone();
        let stalled_srv = stalled_once.clone();

        tokio::spawn(async move {
            while let Ok((mut s, _)) = srv.accept().await {
                let data = payload_srv.clone();
                let stalled_flag = stalled_srv.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut tmp = [0u8; 2048];
                    loop {
                        let Ok(n) = s.read(&mut tmp).await else { return };
                        if n == 0 { return }
                        req.extend_from_slice(&tmp[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") { break; }
                    }
                    let req_str = String::from_utf8_lossy(&req);
                    let range = req_str.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("range") {
                            let r = v.trim().strip_prefix("bytes=")?;
                            let (a, b) = r.split_once('-')?;
                            Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?))
                        } else {
                            None
                        }
                    });
                    if let Some((start, end)) = range {
                        let end = end.min(data.len() - 1);
                        let slice = &data[start..=end];
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\n\r\n",
                            data.len(),
                            slice.len()
                        );
                        let _ = s.write_all(hdr.as_bytes()).await;

                        // Artificially drip-throttle the very first range request so the turbo
                        // slow-chunk killer (>2s & <25% adapter rate) triggers and retries cleanly.
                        if !stalled_flag.swap(true, Relaxed) {
                            let mut pos = 0usize;
                            for _ in 0..10 {
                                let next = (pos + 2048).min(slice.len());
                                if s.write_all(&slice[pos..next]).await.is_err() {
                                    return;
                                }
                                pos = next;
                                tokio::time::sleep(Duration::from_millis(300)).await;
                            }
                            return;
                        }
                        let _ = s.write_all(slice).await;
                    } else {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: {}\r\n\r\n",
                            data.len()
                        );
                        let _ = s.write_all(hdr.as_bytes()).await;
                        let _ = s.write_all(&data).await;
                    }
                });
            }
        });

        let mut prefs = HashMap::new();
        for n in ["Sim1", "Sim2"] {
            prefs.insert(
                n.to_string(),
                AdapterPref { enabled: true, weight: 5, is_primary: false, data_cap_mb: None },
            );
        }
        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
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
        for l in sched.all_links() {
            l.rx_bps.store(2_000_000, Relaxed);
        }

        let dns = PinnedDnsResolver::new();
        let telemetry = TelemetryHub::new();
        let (mut app_side, vpn_side) = tokio::io::duplex(256 * 1024);
        let raw_get = format!("GET /stalled.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", srv_addr.port());
        let head = parse_splittable_http_get(raw_get.as_bytes()).unwrap();

        let exp = ExperimentalConfig {
            enabled: true,
            turbo_chunking: true,
            cdn_edge_scoring: false,
            tls_hello_split: false,
            parallel_dns_race: false,
        };
        let worker = tokio::spawn(async move {
            handle_http_with_range_split(
                vpn_side,
                head,
                srv_addr,
                "test.exe".into(),
                sched,
                dns,
                telemetry,
                Duration::from_millis(200),
                Duration::from_secs(3),
                exp,
            )
            .await
            .unwrap();
        });

        let mut received = Vec::with_capacity(TOTAL_SIZE + 512);
        app_side.read_to_end(&mut received).await.unwrap();
        worker.await.unwrap();
        assert!(stalled_once.load(Relaxed));
        let hdr_end = received.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(&received[hdr_end..], &payload[..]);
    }
}
