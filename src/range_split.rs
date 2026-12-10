use crate::config::ExperimentalConfig;
use crate::egress::{
    copy_bidirectional_counted, dial_tcp_with_racing_reserved, AppByteTracker, DialTarget,
    PinnedDnsResolver,
};
use crate::process::RoutePolicy;
use crate::scheduler::{now_ms, ConnGuard, DialGuard, LinkState, Scheduler};
use crate::telemetry::{AppCounter, LogLevel, TelemetryHub};
use std::collections::{BTreeMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

const CHUNK_SIZE: usize = 512 * 1024;
const TURBO_CHUNK_SIZE: usize = 256 * 1024;
const MIN_SPLIT_LEN: u64 = 2 * 1024 * 1024;
const STRAGGLER_READ_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_INFLIGHT_CHUNKS: usize = 12;
const TURBO_MAX_INFLIGHT_CHUNKS: usize = 20;
const SLOW_CHUNK_ELAPSED: Duration = Duration::from_millis(2500);
const SLOW_CHUNK_FLOOR_BPS: u64 = 120_000;
const SLOW_CHUNK_ADAPTER_ACTIVE_BPS: u64 = 600_000;

struct PooledConn {
    stream: TcpStream,
    link: Arc<LinkState>,
    edge_ip: Option<Ipv4Addr>,
    app_counter: Arc<AppCounter>,
}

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
    fn build_range_request(&self, start: u64, end: u64, if_range: Option<&str>) -> Vec<u8> {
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
        if let Some(validator) = if_range {
            req.push_str("If-Range: ");
            req.push_str(validator);
            req.push_str("\r\n");
        }
        req.push_str("Connection: keep-alive\r\n\r\n");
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
    connection_close: bool,
    content_range: Option<(u64, u64, u64)>,
    if_range_validator: Option<String>,
}

fn parse_content_range_bytes(val: &str) -> Option<(u64, u64, u64)> {
    let rest = val.trim().strip_prefix("bytes ")?;
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_s, end_s) = range_part.split_once('-')?;
    let start = start_s.trim().parse::<u64>().ok()?;
    let end = end_s.trim().parse::<u64>().ok()?;
    let total = total_part.trim().parse::<u64>().ok()?;
    Some((start, end, total))
}

fn rewrite_response_header_connection_close(raw_header: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(raw_header) else {
        return raw_header.to_vec();
    };
    let mut out = String::with_capacity(raw_header.len() + 24);
    let mut lines = text.split("\r\n");
    if let Some(status_line) = lines.next() {
        out.push_str(status_line);
        out.push_str("\r\n");
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, _)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("connection")
                || k.trim().eq_ignore_ascii_case("keep-alive")
            {
                continue;
            }
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    out.into_bytes()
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
    let mut connection_close = false;
    let mut content_range = None;
    let mut strong_etag: Option<String> = None;
    let mut last_modified: Option<String> = None;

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
            } else if key.eq_ignore_ascii_case("connection")
                && val.to_ascii_lowercase().contains("close")
            {
                connection_close = true;
            } else if key.eq_ignore_ascii_case("content-range") {
                content_range = parse_content_range_bytes(val);
            } else if key.eq_ignore_ascii_case("etag") && !val.starts_with("W/") && !val.is_empty()
            {
                strong_etag = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("last-modified") && !val.is_empty() {
                last_modified = Some(val.to_string());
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
        connection_close,
        content_range,
        if_range_validator: strong_etag.or(last_modified),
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
    let (candidates, dial_guard0) = scheduler.select_candidates_reserved(RoutePolicy::Combine);
    let reserved0 = dial_guard0.as_ref().map(|g| g.link().clone());
    let dial_res = dial_tcp_with_racing_reserved(
        &DialTarget::Addr(dst),
        candidates,
        &scheduler,
        race_delay,
        connect_timeout,
        Some(&head.host),
        Some(&dns),
        parallel_dns,
        edge_scoring,
        reserved0.as_ref(),
    )
    .await;
    drop(dial_guard0);
    let (mut remote0, link0) = dial_res?;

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
            let tracker = AppByteTracker::new(&telemetry, &proc_name, &link0.info.friendly_name);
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
            let tracker = AppByteTracker::new(&telemetry, &proc_name, &adapter_name);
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
    let enabled_links: Vec<Arc<LinkState>> = scheduler
        .all_links()
        .into_iter()
        .filter(|l| l.enabled.load(Relaxed) && !l.is_cap_reached())
        .collect();
    // Auto-size chunks to the slowest active adapter's ~0.75s BDP so slow 4G links never
    // stall the reorder buffer while fast Wi-Fi still pipelines cleanly over Keep-Alive.
    let adaptive_chunk = enabled_links
        .iter()
        .map(|l| scheduler.autopilot().recommended_chunk_size(l, turbo))
        .min()
        .unwrap_or(if turbo { TURBO_CHUNK_SIZE } else { CHUNK_SIZE });
    let chunk_size = if turbo {
        adaptive_chunk.min(CHUNK_SIZE)
    } else {
        adaptive_chunk.clamp(TURBO_CHUNK_SIZE, 1024 * 1024)
    };
    let max_inflight = if turbo {
        TURBO_MAX_INFLIGHT_CHUNKS
    } else {
        MAX_INFLIGHT_CHUNKS
    };

    let if_range_validator = Arc::new(parsed.if_range_validator.clone());

    // 1. Write the 200 OK header to the client with `Connection: close` so persistent
    //    HTTP/1.1 clients don't pipeline a second request onto a closing split socket.
    let client_header = rewrite_response_header_connection_close(&resp_buf[..parsed.header_len]);
    client.write_all(&client_header).await?;

    // 2. Stream chunk 0 (0 .. chunk_size) straight from Connection 0, then close Connection 0.
    guard0.mark_bulk();
    let app_counter0 = telemetry.register_app_counter(&proc_name, &link0.info.friendly_name);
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
        app_counter0.add_rx(n64);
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
    let delivered_up_to = Arc::new(AtomicUsize::new(0));
    type ChunkMsg = Result<(usize, Vec<u8>, Option<OwnedSemaphorePermit>), (usize, io::Error)>;
    let (tx, mut rx) = mpsc::channel::<ChunkMsg>(max_inflight + 4);

    let worker_count = if turbo {
        (enabled_adapters * 4).clamp(4, 12).min(total_chunks)
    } else {
        (enabled_adapters * 2).clamp(2, 8).min(total_chunks)
    };
    let head = Arc::new(head);
    let mut workers: JoinSet<()> = JoinSet::new();
    let mut hedges: JoinSet<()> = JoinSet::new();

    for _ in 0..worker_count {
        let ranges = ranges.clone();
        let next_idx = next_idx.clone();
        let sem = sem.clone();
        let delivered_up_to = delivered_up_to.clone();
        let tx = tx.clone();
        let head = head.clone();
        let validator = if_range_validator.clone();
        let scheduler = scheduler.clone();
        let dns = dns.clone();
        let telemetry = telemetry.clone();
        let proc_name = proc_name.clone();

        workers.spawn(async move {
            let mut pooled: Option<PooledConn> = None;
            loop {
                let idx = next_idx.fetch_add(1, Relaxed);
                if idx >= ranges.len() {
                    break;
                }
                let Ok(permit) = sem.clone().acquire_owned().await else {
                    break;
                };
                if idx < delivered_up_to.load(Relaxed) {
                    drop(permit);
                    continue;
                }
                let (start, end) = ranges[idx];
                let expected = (end - start + 1) as usize;

                let mut fetched = None;
                let mut exclude_if_indices: Vec<u32> = Vec::new();
                for attempt in 0..3 {
                    if idx < delivered_up_to.load(Relaxed) {
                        break;
                    }
                    match fetch_range_chunk(
                        &mut pooled,
                        &head,
                        validator.as_deref(),
                        dst,
                        start,
                        end,
                        total_len,
                        expected,
                        &proc_name,
                        &scheduler,
                        &dns,
                        &telemetry,
                        race_delay,
                        connect_timeout,
                        experimental,
                        &exclude_if_indices,
                    )
                    .await
                    {
                        Ok(data) => {
                            fetched = Some(data);
                            break;
                        }
                        Err((failed_if, _err)) => {
                            if let Some(if_idx) = failed_if {
                                if if_idx != 0 && !exclude_if_indices.contains(&if_idx) {
                                    exclude_if_indices.push(if_idx);
                                }
                            }
                            if attempt == 2 {
                                break;
                            }
                        }
                    }
                }

                if idx < delivered_up_to.load(Relaxed) {
                    drop(permit);
                    continue;
                }

                let Some(data) = fetched else {
                    let _ = tx
                        .send(Err((
                            idx,
                            io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                format!("range chunk {start}-{end} failed after 3 attempts"),
                            ),
                        )))
                        .await;
                    return;
                };

                if tx.send(Ok((idx, data, Some(permit)))).await.is_err() {
                    break;
                }
            }
        });
    }

    // 4. Reorder and write chunks sequentially to client, with Tail-at-Scale speculative
    //    hedging. Downgrade `tx` to a WeakSender so `rx.recv()` cleanly returns `None`
    //    if all workers exit instead of deadlocking forever.
    let hedge_tx = tx.downgrade();
    drop(tx);
    let mut pending: BTreeMap<usize, (Vec<u8>, Option<OwnedSemaphorePermit>)> = BTreeMap::new();
    let mut hedged_indices: HashSet<usize> = HashSet::new();
    let mut expect_idx = 0usize;
    let mut expect_wait_start = Instant::now();
    let hedge_after = if turbo {
        Duration::from_millis(1400)
    } else {
        Duration::from_millis(2200)
    };

    while expect_idx < total_chunks {
        let should_arm_hedge =
            (!pending.is_empty() || expect_idx > 0) && !hedged_indices.contains(&expect_idx);
        let msg = if should_arm_hedge {
            let eff_delay = if pending.is_empty() {
                hedge_after.saturating_mul(2)
            } else {
                hedge_after
            };
            let remaining = eff_delay.saturating_sub(expect_wait_start.elapsed());
            if remaining.is_zero() {
                None
            } else {
                match timeout(remaining, rx.recv()).await {
                    Ok(Some(v)) => Some(v),
                    Ok(None) => {
                        workers.abort_all();
                        hedges.abort_all();
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "range workers ended early",
                        ));
                    }
                    Err(_) => None,
                }
            }
        } else {
            match rx.recv().await {
                Some(v) => Some(v),
                None => {
                    workers.abort_all();
                    hedges.abort_all();
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "range workers ended early",
                    ));
                }
            }
        };

        if let Some(chunk_res) = msg {
            let (idx, data, permit) = match chunk_res {
                Ok(v) => v,
                Err((err_idx, e)) => {
                    if err_idx < expect_idx || pending.contains_key(&err_idx) {
                        continue;
                    }
                    workers.abort_all();
                    hedges.abort_all();
                    return Err(e);
                }
            };
            if idx < expect_idx || pending.contains_key(&idx) {
                // Already delivered (e.g. hedge won first) -> drop duplicate & release permit.
                drop(permit);
                continue;
            }
            pending.insert(idx, (data, permit));
            while let Some((chunk_data, chunk_permit)) = pending.remove(&expect_idx) {
                if let Err(e) = client.write_all(&chunk_data).await {
                    workers.abort_all();
                    hedges.abort_all();
                    return Err(e);
                }
                drop(chunk_permit);
                expect_idx += 1;
                delivered_up_to.store(expect_idx, Relaxed);
                expect_wait_start = Instant::now();
            }
        } else if hedged_indices.insert(expect_idx) {
            if let Some(h_tx) = hedge_tx.upgrade() {
                let idx = expect_idx;
                let (start, end) = ranges[idx];
                let expected = (end - start + 1) as usize;
                let h_head = head.clone();
                let h_val = if_range_validator.clone();
                let h_sched = scheduler.clone();
                let h_dns = dns.clone();
                let h_tel = telemetry.clone();
                let h_proc = proc_name.clone();
                hedges.spawn(async move {
                    let mut temp_pool: Option<PooledConn> = None;
                    if let Ok(data) = fetch_range_chunk(
                        &mut temp_pool,
                        &h_head,
                        h_val.as_deref(),
                        dst,
                        start,
                        end,
                        total_len,
                        expected,
                        &h_proc,
                        &h_sched,
                        &h_dns,
                        &h_tel,
                        race_delay,
                        connect_timeout,
                        experimental,
                        &[],
                    )
                    .await
                    {
                        let _ = h_tx.send(Ok((idx, data, None))).await;
                    }
                });
            }
        }
    }

    workers.abort_all();
    hedges.abort_all();
    let _ = client.shutdown().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn fetch_range_chunk(
    pooled: &mut Option<PooledConn>,
    head: &HttpGetHead,
    if_range_validator: Option<&str>,
    dst: SocketAddr,
    start: u64,
    end: u64,
    total_len: u64,
    expected: usize,
    proc_name: &str,
    scheduler: &Arc<Scheduler>,
    dns: &Arc<PinnedDnsResolver>,
    telemetry: &Arc<TelemetryHub>,
    race_delay: Duration,
    connect_timeout: Duration,
    experimental: ExperimentalConfig,
    exclude_if_indices: &[u32],
) -> Result<Vec<u8>, (Option<u32>, io::Error)> {
    let parallel_dns = experimental.use_parallel_dns_race();
    let edge_scoring = experimental.use_cdn_edge_scoring();
    let turbo = experimental.use_turbo_chunking();
    let req = head.build_range_request(start, end, if_range_validator);

    // 1. Try reusing the worker's warm HTTP/1.1 Keep-Alive connection if its adapter is healthy.
    let mut reused = false;
    let (mut remote, link, edge_ip, app_counter) = if let Some(conn) = pooled.take() {
        let now = now_ms();
        let healthy = conn.link.enabled.load(Relaxed)
            && !conn.link.is_cap_reached()
            && !conn.link.is_in_cooldown(now)
            && conn.link.soft_drain_until_ms.load(Relaxed) <= now
            && !exclude_if_indices.contains(&conn.link.info.if_index);
        if healthy {
            reused = true;
            (conn.stream, conn.link, conn.edge_ip, conn.app_counter)
        } else {
            drop(conn);
            dial_fresh_range_conn(
                head,
                dst,
                proc_name,
                scheduler,
                dns,
                telemetry,
                race_delay,
                connect_timeout,
                parallel_dns,
                edge_scoring,
                exclude_if_indices,
            )
            .await?
        }
    } else {
        dial_fresh_range_conn(
            head,
            dst,
            proc_name,
            scheduler,
            dns,
            telemetry,
            race_delay,
            connect_timeout,
            parallel_dns,
            edge_scoring,
            exclude_if_indices,
        )
        .await?
    };

    let guard = ConnGuard::acquire(link.clone());
    guard.mark_bulk();

    // If a pooled Keep-Alive socket closed server-side before or right after our request,
    // transparently redial once without penalizing the adapter or burning a retry attempt.
    let write_ok = remote.write_all(&req).await.is_ok();
    if write_ok {
        link.add_tx_bytes(req.len() as u64);
        match read_range_response(
            pooled,
            remote,
            link.clone(),
            edge_ip,
            app_counter,
            start,
            end,
            total_len,
            expected,
            dns,
            turbo,
        )
        .await
        {
            Ok(data) => return Ok(data),
            Err(e) if !reused => return Err(e),
            Err(_) => {
                // Reused keep-alive socket died (e.g. server closed after 1 response) -> fall through to fresh dial.
            }
        }
    } else if !reused {
        return Err((
            Some(link.info.if_index),
            io::Error::new(io::ErrorKind::BrokenPipe, "range request write failed"),
        ));
    }

    drop(guard);
    let (mut fresh_stream, fresh_link, fresh_edge, fresh_counter) = dial_fresh_range_conn(
        head,
        dst,
        proc_name,
        scheduler,
        dns,
        telemetry,
        race_delay,
        connect_timeout,
        parallel_dns,
        edge_scoring,
        exclude_if_indices,
    )
    .await?;
    let fresh_guard = ConnGuard::acquire(fresh_link.clone());
    fresh_guard.mark_bulk();
    fresh_stream
        .write_all(&req)
        .await
        .map_err(|e| (Some(fresh_link.info.if_index), e))?;
    fresh_link.add_tx_bytes(req.len() as u64);
    read_range_response(
        pooled,
        fresh_stream,
        fresh_link,
        fresh_edge,
        fresh_counter,
        start,
        end,
        total_len,
        expected,
        dns,
        turbo,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn dial_fresh_range_conn(
    head: &HttpGetHead,
    dst: SocketAddr,
    proc_name: &str,
    scheduler: &Arc<Scheduler>,
    dns: &Arc<PinnedDnsResolver>,
    telemetry: &Arc<TelemetryHub>,
    race_delay: Duration,
    connect_timeout: Duration,
    parallel_dns: bool,
    edge_scoring: bool,
    exclude_if_indices: &[u32],
) -> Result<(TcpStream, Arc<LinkState>, Option<Ipv4Addr>, Arc<AppCounter>), (Option<u32>, io::Error)>
{
    let mut candidates = scheduler.select_candidates(RoutePolicy::Combine);
    if !exclude_if_indices.is_empty() && candidates.len() > 1 {
        let filtered: Vec<Arc<LinkState>> = candidates
            .iter()
            .filter(|l| !exclude_if_indices.contains(&l.info.if_index))
            .cloned()
            .collect();
        if !filtered.is_empty() {
            candidates = filtered;
        }
    }
    let dial_guard = candidates.first().cloned().map(DialGuard::acquire);
    let reserved_ptr = dial_guard.as_ref().map(|g| g.link().clone());

    let (remote, link) = dial_tcp_with_racing_reserved(
        &DialTarget::Addr(dst),
        candidates,
        scheduler,
        race_delay,
        connect_timeout,
        Some(&head.host),
        Some(dns),
        parallel_dns,
        edge_scoring,
        reserved_ptr.as_ref(),
    )
    .await
    .map_err(|e| (None, e))?;
    drop(dial_guard);

    let edge_ip = if edge_scoring {
        match remote.peer_addr() {
            Ok(SocketAddr::V4(v4)) => Some(*v4.ip()),
            _ => None,
        }
    } else {
        None
    };
    let app_counter = telemetry.register_app_counter(proc_name, &link.info.friendly_name);
    Ok((remote, link, edge_ip, app_counter))
}

#[allow(clippy::too_many_arguments)]
async fn read_range_response(
    pooled: &mut Option<PooledConn>,
    mut remote: TcpStream,
    link: Arc<LinkState>,
    edge_ip: Option<Ipv4Addr>,
    app_counter: Arc<AppCounter>,
    start: u64,
    end: u64,
    total_len: u64,
    expected: usize,
    dns: &Arc<PinnedDnsResolver>,
    turbo: bool,
) -> Result<Vec<u8>, (Option<u32>, io::Error)> {
    let if_idx = link.info.if_index;
    let chunk_start = Instant::now();
    let mut hdr_buf = Vec::with_capacity(2048);
    let mut tmp = vec![0u8; 64 * 1024];

    // 1. Read HTTP response header and validate 206 Partial Content strictly.
    let (parsed, initial_body) = loop {
        let n = timeout(STRAGGLER_READ_TIMEOUT, remote.read(&mut tmp))
            .await
            .map_err(|_| {
                (
                    Some(if_idx),
                    io::Error::new(io::ErrorKind::TimedOut, "chunk header read stalled"),
                )
            })?
            .map_err(|e| (Some(if_idx), e))?;
        if n == 0 {
            return Err((
                Some(if_idx),
                io::Error::new(io::ErrorKind::UnexpectedEof, "missing range response header"),
            ));
        }
        let n64 = n as u64;
        link.add_rx_bytes(n64);
        app_counter.add_rx(n64);
        hdr_buf.extend_from_slice(&tmp[..n]);

        if let Some(p) = parse_http_resp_head(&hdr_buf) {
            if p.status_code != 206 {
                return Err((
                    Some(if_idx),
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("range request returned HTTP {} instead of 206", p.status_code),
                    ),
                ));
            }
            if p.is_chunked || p.has_content_encoding {
                return Err((
                    Some(if_idx),
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "range response unexpectedly chunked or encoded",
                    ),
                ));
            }
            if let Some(cl) = p.content_length {
                if cl != expected as u64 {
                    return Err((
                        Some(if_idx),
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("range Content-Length mismatch: got {cl}, expected {expected}"),
                        ),
                    ));
                }
            }
            if let Some((cr_start, cr_end, cr_total)) = p.content_range {
                if cr_start != start || cr_end != end || cr_total != total_len {
                    return Err((
                        Some(if_idx),
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "Content-Range mismatch: got {cr_start}-{cr_end}/{cr_total}, expected {start}-{end}/{total_len}"
                            ),
                        ),
                    ));
                }
            }
            let leftover = hdr_buf[p.header_len..].to_vec();
            break (p, leftover);
        }
        if hdr_buf.len() > 32 * 1024 {
            return Err((
                Some(if_idx),
                io::Error::new(io::ErrorKind::InvalidData, "range response header too big"),
            ));
        }
    };

    if initial_body.len() > expected {
        return Err((
            Some(if_idx),
            io::Error::new(io::ErrorKind::InvalidData, "range response exceeded expected size"),
        ));
    }

    // 2. Read remaining chunk body directly into exact-sized output Vec (no second 512 KB copy!).
    let mut body = vec![0u8; expected];
    let mut filled = initial_body.len();
    if filled > 0 {
        body[..filled].copy_from_slice(&initial_body);
    }
    let body_start = Instant::now();
    let mut last_window_ts = Instant::now();
    let mut last_window_bytes = filled;
    let mut server_wants_close = parsed.connection_close;

    while filled < expected {
        let want = (expected - filled).min(64 * 1024);
        let n = timeout(STRAGGLER_READ_TIMEOUT, remote.read(&mut body[filled..filled + want]))
            .await
            .map_err(|_| {
                (
                    Some(if_idx),
                    io::Error::new(io::ErrorKind::TimedOut, "chunk read stalled"),
                )
            })?
            .map_err(|e| (Some(if_idx), e))?;
        if n == 0 {
            server_wants_close = true;
            break;
        }
        let n64 = n as u64;
        link.add_rx_bytes(n64);
        app_counter.add_rx(n64);
        filled += n;

        // Cellular ramp-up safe slow-chunk killer: never kill while adapter is ramping up,
        // and check *recent* window throughput rather than penalizing TCP slow-start.
        if turbo && !link.ramping_up.load(Relaxed) {
            if body_start.elapsed() >= SLOW_CHUNK_ELAPSED
                && last_window_ts.elapsed() >= Duration::from_millis(1200)
            {
                let dt = last_window_ts.elapsed().as_secs_f64().max(0.1);
                let recent_bps =
                    ((filled.saturating_sub(last_window_bytes)) as f64 / dt) as u64;
                last_window_ts = Instant::now();
                last_window_bytes = filled;

                let adapter_rx_bps = link.rx_bps.load(Relaxed);
                let min_bps = (adapter_rx_bps / 4).max(SLOW_CHUNK_FLOOR_BPS);
                if adapter_rx_bps >= SLOW_CHUNK_ADAPTER_ACTIVE_BPS && recent_bps < min_bps {
                    return Err((
                        Some(if_idx),
                        io::Error::new(io::ErrorKind::TimedOut, "slow chunk killed for retry"),
                    ));
                }
            }
        }
    }

    if filled < expected {
        return Err((
            Some(if_idx),
            io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete range chunk"),
        ));
    }

    // Return the warmed-up TCP socket to the worker's Keep-Alive pool if clean & exact.
    if !server_wants_close {
        *pooled = Some(PooledConn {
            stream: remote,
            link: link.clone(),
            edge_ip,
            app_counter,
        });
    }

    let secs = chunk_start.elapsed().as_secs_f64();
    if secs >= 0.08 && !link.ramping_up.load(Relaxed) {
        let achieved_bps = (expected as f64 / secs) as u64;
        link.record_bandit_reward(achieved_bps, 1.0);
        if let Some(ip) = edge_ip {
            dns.record_edge_throughput(if_idx, ip, achieved_bps);
        }
    }
    Ok(body)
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
