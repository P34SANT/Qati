//! Built-in A/B Real-Device Benchmark (`qati --benchmark <http://url>` and `--benchmark-local`).
//!
//! Measures raw per-adapter throughput vs. Qati single-adapter parity (Zero-Drawback check)
//! vs. Qati multi-adapter combined throughput, including per-second stall detection.

use crate::adapter::{discover_adapters, AdapterInfo, AdapterKind};
use crate::config::{AdapterPref, QatiConfig, SchedulerMode};
use crate::egress::{create_pinned_tcp_socket, PinnedDnsResolver};
use crate::proxy::{ProxyCtx, ProxyServer};
use crate::scheduler::Scheduler;
use crate::telemetry::TelemetryHub;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

#[derive(Debug, Clone)]
pub struct BenchmarkRunStats {
    pub bytes: u64,
    pub elapsed_secs: f64,
    pub avg_mbs: f64,
    pub min_sec_mbs: f64,
    pub zero_sec_stalls: usize,
}

#[derive(Debug, Clone)]
pub struct HttpUrlParts {
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_http_url(url: &str) -> io::Result<HttpUrlParts> {
    let rest = url
        .trim()
        .strip_prefix("http://")
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "benchmark URL must start with http:// (plain HTTP Range-capable endpoint)",
            )
        })?;
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_string()),
        Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
        None => (rest, "/".to_string()),
    };
    let authority = authority.trim();
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let end = inner.find(']').ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "unclosed IPv6 host")
        })?;
        let h = &inner[..end];
        let tail = &inner[end + 1..];
        let p = if tail.is_empty() {
            80
        } else if let Some(ps) = tail.strip_prefix(':') {
            let parsed = ps.parse::<u16>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid benchmark port")
            })?;
            if parsed == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "benchmark port 0"));
            }
            parsed
        } else {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid benchmark authority"));
        };
        (h.to_string(), p)
    } else if authority.matches(':').count() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unbracketed IPv6 benchmark host",
        ));
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let parsed = p.parse::<u16>().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid benchmark port")
        })?;
        if parsed == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "benchmark port 0"));
        }
        (h.to_string(), parsed)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty benchmark host"));
    }
    Ok(HttpUrlParts { host, port, path })
}

async fn run_monitored_download<F, Fut>(
    total_bytes: u64,
    streams: usize,
    worker_fn: F,
) -> io::Result<BenchmarkRunStats>
where
    F: Fn(u64, u64, Arc<AtomicU64>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = io::Result<u64>> + Send + 'static,
{
    let moved = Arc::new(AtomicU64::new(0));
    let (done_tx, mut done_rx) = watch::channel(false);

    let mon_moved = moved.clone();
    let monitor = tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_secs(1));
        iv.tick().await; // skip t=0
        let mut prev = 0u64;
        let mut samples = Vec::new();
        loop {
            tokio::select! {
                res = done_rx.changed() => {
                    if res.is_err() || *done_rx.borrow() {
                        break;
                    }
                }
                _ = iv.tick() => {
                    let now = mon_moved.load(Relaxed);
                    let delta = now.saturating_sub(prev);
                    prev = now;
                    samples.push(delta);
                }
            }
        }
        samples
    });

    let start = Instant::now();
    let eff_streams = streams.max(1).min(total_bytes.max(1) as usize);
    let part = total_bytes / (eff_streams as u64);
    let mut handles = Vec::with_capacity(eff_streams);
    for i in 0..eff_streams {
        let s = (i as u64) * part;
        let e = if i + 1 == eff_streams {
            total_bytes.saturating_sub(1)
        } else {
            ((i + 1) as u64) * part - 1
        };
        let fut = worker_fn(s, e, moved.clone());
        handles.push(tokio::spawn(fut));
    }

    let mut total_got = 0u64;
    for h in handles {
        total_got += h
            .await
            .map_err(|e| io::Error::other(e.to_string()))??;
    }
    let elapsed_secs = start.elapsed().as_secs_f64().max(0.001);
    let _ = done_tx.send(true);
    let samples = monitor.await.unwrap_or_default();

    let zero_sec_stalls = samples.iter().filter(|&&b| b < 16 * 1024).count();
    let min_sec_mbs = samples
        .iter()
        .copied()
        .min()
        .map(|b| b as f64 / (1024.0 * 1024.0))
        .unwrap_or_else(|| (total_got as f64 / (1024.0 * 1024.0)) / elapsed_secs);

    Ok(BenchmarkRunStats {
        bytes: total_got,
        elapsed_secs,
        avg_mbs: (total_got as f64 / (1024.0 * 1024.0)) / elapsed_secs,
        min_sec_mbs,
        zero_sec_stalls,
    })
}

async fn fetch_range_direct(
    adapter: &AdapterInfo,
    dst: SocketAddr,
    url: &HttpUrlParts,
    start: u64,
    end: u64,
    counter: Arc<AtomicU64>,
) -> io::Result<u64> {
    let sock = create_pinned_tcp_socket(adapter)?;
    let mut stream = tokio::time::timeout(Duration::from_secs(6), sock.connect(dst))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct connect timeout"))??;
    let _ = stream.set_nodelay(true);
    read_http_range_stream(&mut stream, url, start, end, counter).await
}

async fn fetch_range_via_socks5(
    proxy_addr: SocketAddr,
    dst: SocketAddr,
    url: &HttpUrlParts,
    start: u64,
    end: u64,
    counter: Arc<AtomicU64>,
) -> io::Result<u64> {
    let mut stream = TcpStream::connect(proxy_addr).await?;
    let _ = stream.set_nodelay(true);
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut g = [0u8; 2];
    stream.read_exact(&mut g).await?;
    if g != [0x05, 0x00] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "socks5 auth failed"));
    }
    // Send SOCKS5 domain (ATYP=0x03) for hostnames so per-adapter GeoDNS & edge scoring
    // are exercised in the live benchmark just like real browsers/downloaders.
    if url.host.parse::<Ipv4Addr>().is_err() && url.host.len() <= 255 {
        let hb = url.host.as_bytes();
        let port = url.port.to_be_bytes();
        let mut req = Vec::with_capacity(7 + hb.len());
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hb.len() as u8]);
        req.extend_from_slice(hb);
        req.extend_from_slice(&port);
        stream.write_all(&req).await?;
    } else {
        let SocketAddr::V4(v4) = dst else {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "IPv4 only"));
        };
        let ip = v4.ip().octets();
        let port = v4.port().to_be_bytes();
        stream
            .write_all(&[0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], port[0], port[1]])
            .await?;
    }
    let mut rep = [0u8; 10];
    stream.read_exact(&mut rep).await?;
    if rep[1] != 0x00 {
        return Err(io::Error::other(format!("socks5 connect err 0x{:02x}", rep[1])));
    }
    read_http_range_stream(&mut stream, url, start, end, counter).await
}

async fn read_http_range_stream(
    stream: &mut TcpStream,
    url: &HttpUrlParts,
    start: u64,
    end: u64,
    counter: Arc<AtomicU64>,
) -> io::Result<u64> {
    let expected = end - start + 1;
    let host_hdr = if url.port == 80 {
        url.host.clone()
    } else {
        format!("{}:{}", url.host, url.port)
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nRange: bytes={start}-{end}\r\nConnection: close\r\n\r\n",
        url.path
    );
    stream.write_all(req.as_bytes()).await?;

    let mut hdr_buf = Vec::with_capacity(1024);
    let mut tmp = vec![0u8; 64 * 1024];
    let mut body_got = 0u64;
    let mut hdr_done = false;

    while body_got < expected {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut tmp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "benchmark read timeout"))??;
        if n == 0 {
            break;
        }
        if !hdr_done {
            hdr_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = hdr_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let hdr_text = std::str::from_utf8(&hdr_buf[..pos]).unwrap_or("");
                let status = hdr_text
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|c| c.parse::<u16>().ok())
                    .unwrap_or(0);
                if status != 206 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("endpoint returned HTTP {status} instead of 206 Partial Content"),
                    ));
                }
                let extra = (hdr_buf.len() - (pos + 4)) as u64;
                hdr_done = true;
                let count = extra.min(expected);
                body_got += count;
                counter.fetch_add(count, Relaxed);
            } else if hdr_buf.len() > 32 * 1024 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "header too large"));
            }
        } else {
            let take = (n as u64).min(expected - body_got);
            body_got += take;
            counter.fetch_add(take, Relaxed);
        }
    }
    if body_got < expected {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("truncated range response ({body_got}/{expected} bytes)"),
        ));
    }
    Ok(body_got)
}

/// Runs a 100% offline A/B self-test against a local loopback server with 2 synthetic adapters.
pub async fn run_local_offline_benchmark() -> io::Result<()> {
    const TOTAL_BYTES: u64 = 12 * 1024 * 1024;
    let srv = TcpListener::bind("127.0.0.1:0").await?;
    let srv_addr = srv.local_addr()?;

    tokio::spawn(async move {
        let chunk = vec![0xA5u8; 64 * 1024];
        while let Ok((mut s, _)) = srv.accept().await {
            let chunk_c = chunk.clone();
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                loop {
                    let Ok(n) = s.read(&mut buf).await else { return };
                    if n == 0 { return }
                    req.extend_from_slice(&buf[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") { break; }
                }
                let text = String::from_utf8_lossy(&req);
                let (start, end) = text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        if k.trim().eq_ignore_ascii_case("range") {
                            let r = v.trim().strip_prefix("bytes=")?;
                            let (a, b) = r.split_once('-')?;
                            Some((a.parse::<u64>().ok()?, b.parse::<u64>().ok()?))
                        } else {
                            None
                        }
                    })
                    .unwrap_or((0, TOTAL_BYTES - 1));
                let len = end.saturating_sub(start) + 1;
                let hdr = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {len}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n"
                );
                if s.write_all(hdr.as_bytes()).await.is_err() {
                    return;
                }
                let mut left = len;
                while left > 0 {
                    let take = (left as usize).min(chunk_c.len());
                    if s.write_all(&chunk_c[..take]).await.is_err() {
                        return;
                    }
                    left -= take as u64;
                }
            });
        }
    });

    let url = HttpUrlParts {
        host: "127.0.0.1".to_string(),
        port: srv_addr.port(),
        path: "/bench.bin".to_string(),
    };
    let a1 = AdapterInfo {
        luid: 1,
        if_index: 0,
        friendly_name: "Loopback-A".to_string(),
        description: "Local Benchmark Adapter A".to_string(),
        ipv4: Ipv4Addr::new(127, 0, 0, 1),
        gateway: None,
        dns_servers: Vec::new(),
        link_speed_mbps: 1000,
        metric: 10,
        kind: AdapterKind::Wifi,
    };
    let a2 = AdapterInfo {
        luid: 2,
        if_index: 0,
        friendly_name: "Loopback-B".to_string(),
        description: "Local Benchmark Adapter B".to_string(),
        ipv4: Ipv4Addr::new(127, 0, 0, 2),
        gateway: None,
        dns_servers: Vec::new(),
        link_speed_mbps: 1000,
        metric: 20,
        kind: AdapterKind::UsbTether,
    };

    run_ab_benchmark_suite(&[a1, a2], srv_addr, &url, TOTAL_BYTES, 4).await
}

/// Runs a live real-device A/B benchmark across all detected physical adapters against `url_str`.
pub async fn run_live_benchmark(url_str: &str, size_mb: u64, streams: usize) -> io::Result<()> {
    let url = parse_http_url(url_str)?;
    let adapters: Vec<AdapterInfo> = discover_adapters()
        .into_iter()
        .filter(|a| !a.kind.is_virtual())
        .collect();
    if adapters.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no active physical IPv4 adapters detected",
        ));
    }
    let dst = crate::egress::resolve_ipv4_target(&crate::egress::DialTarget::HostPort(
        url.host.clone(),
        url.port,
    ))
    .await?;
    let total_bytes = size_mb.clamp(2, 64) * 1024 * 1024;
    run_ab_benchmark_suite(&adapters, dst, &url, total_bytes, streams.clamp(2, 12)).await
}

async fn run_ab_benchmark_suite(
    adapters: &[AdapterInfo],
    dst: SocketAddr,
    url: &HttpUrlParts,
    total_bytes: u64,
    streams: usize,
) -> io::Result<()> {
    if adapters.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no adapters provided for benchmark",
        ));
    }
    println!("============================================================");
    println!(
        " QATI A/B BENCHMARK  |  target=http://{}:{}{}  |  {:.1} MB x {streams} streams",
        url.host,
        url.port,
        url.path,
        total_bytes as f64 / (1024.0 * 1024.0)
    );
    println!("============================================================");

    // Phase A: Raw per-adapter baseline
    let mut best_raw_idx = 0usize;
    let mut best_raw_mbs = 0.0f64;
    let mut sum_raw_mbs = 0.0f64;

    for (i, adapter) in adapters.iter().enumerate() {
        let a_clone = adapter.clone();
        let u_clone = url.clone();
        match run_monitored_download(total_bytes, streams, move |s, e, c| {
            let a = a_clone.clone();
            let u = u_clone.clone();
            async move { fetch_range_direct(&a, dst, &u, s, e, c).await }
        })
        .await
        {
            Ok(st) => {
                println!(
                    " [RAW]  {:<18} {:>6.2} MB/s  (min1s={:.2} MB/s, stalls={})",
                    adapter.friendly_name, st.avg_mbs, st.min_sec_mbs, st.zero_sec_stalls
                );
                sum_raw_mbs += st.avg_mbs;
                if st.avg_mbs > best_raw_mbs {
                    best_raw_mbs = st.avg_mbs;
                    best_raw_idx = i;
                }
            }
            Err(e) => {
                println!(" [RAW]  {:<18} FAILED: {e}", adapter.friendly_name);
            }
        }
    }

    // Phase B: Qati 1-Adapter Parity Check (Zero-Drawback Gate)
    {
        let best = adapters[best_raw_idx].clone();
        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let mut prefs = HashMap::new();
        prefs.insert(best.friendly_name.clone(), AdapterPref::default());
        sched.sync_adapters(std::slice::from_ref(&best), &prefs);

        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
        let proxy_addr = listener.local_addr()?;
        let (tx, mut rx) = watch::channel(false);
        let cfg = Arc::new(RwLock::new(QatiConfig::default()));
        let dns = PinnedDnsResolver::new();
        let tel = TelemetryHub::new();
        let s_c = sched.clone();
        tokio::spawn(async move {
            let ctx = ProxyCtx {
                config_state: cfg,
                scheduler: s_c,
                dns,
                telemetry: tel,
                race_delay: Duration::from_millis(150),
                connect_timeout: Duration::from_secs(5),
            };
            let _ = ProxyServer::serve_listener(listener, ctx, &mut rx).await;
        });

        let tick_sched_b = sched.clone();
        let mut tick_rx_b = tx.subscribe();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_millis(250));
            loop {
                tokio::select! {
                    res = tick_rx_b.changed() => { if res.is_err() || *tick_rx_b.borrow() { break; } }
                    _ = iv.tick() => { tick_sched_b.tick_metrics(0.25); }
                }
            }
        });

        let u_clone = url.clone();
        let st = run_monitored_download(total_bytes, streams, move |s, e, c| {
            let u = u_clone.clone();
            async move { fetch_range_via_socks5(proxy_addr, dst, &u, s, e, c).await }
        })
        .await?;
        let _ = tx.send(true);

        let eff = if best_raw_mbs > 0.01 {
            (st.avg_mbs / best_raw_mbs) * 100.0
        } else {
            100.0
        };
        println!(
            " [QATI 1-NIC] {:<12} {:>6.2} MB/s  ({eff:.1}% of raw, min1s={:.2} MB/s, stalls={})",
            best.friendly_name, st.avg_mbs, st.min_sec_mbs, st.zero_sec_stalls
        );
    }

    // Phase C: Qati Multi-Adapter Combined
    if adapters.len() >= 2 {
        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let mut prefs = HashMap::new();
        for a in adapters {
            prefs.insert(a.friendly_name.clone(), AdapterPref::default());
        }
        sched.sync_adapters(adapters, &prefs);

        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).await?;
        let proxy_addr = listener.local_addr()?;
        let (tx, mut rx) = watch::channel(false);
        let cfg = Arc::new(RwLock::new(QatiConfig::default()));
        let dns = PinnedDnsResolver::new();
        let tel = TelemetryHub::new();
        let s_c = sched.clone();
        tokio::spawn(async move {
            let ctx = ProxyCtx {
                config_state: cfg,
                scheduler: s_c,
                dns,
                telemetry: tel,
                race_delay: Duration::from_millis(150),
                connect_timeout: Duration::from_secs(5),
            };
            let _ = ProxyServer::serve_listener(listener, ctx, &mut rx).await;
        });

        let tick_sched = sched.clone();
        let mut tick_rx = tx.subscribe();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_millis(250));
            loop {
                tokio::select! {
                    res = tick_rx.changed() => { if res.is_err() || *tick_rx.borrow() { break; } }
                    _ = iv.tick() => { tick_sched.tick_metrics(0.25); }
                }
            }
        });

        // Use exact same `streams` count for apples-to-apples A/B comparison against Phase A/B.
        let u_clone = url.clone();
        let st = run_monitored_download(total_bytes, streams, move |s, e, c| {
            let u = u_clone.clone();
            async move { fetch_range_via_socks5(proxy_addr, dst, &u, s, e, c).await }
        })
        .await?;
        let _ = tx.send(true);

        let boost = if best_raw_mbs > 0.01 {
            st.avg_mbs / best_raw_mbs
        } else {
            1.0
        };
        println!(
            " [QATI COMBINED ({} NICs)] {:>6.2} MB/s  ({boost:.2}x vs best NIC, theoretical sum={sum_raw_mbs:.2} MB/s, stalls={})",
            adapters.len(),
            st.avg_mbs,
            st.zero_sec_stalls
        );
        for link in sched.all_links() {
            let mb = link.rx_bytes_total.load(Relaxed) as f64 / (1024.0 * 1024.0);
            println!("    -> {:<18} carried {:.2} MB", link.info.friendly_name, mb);
        }
    }
    println!("============================================================");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_benchmark_urls() {
        let u = parse_http_url("http://speedtest.example.ir:8080/100MB.bin").unwrap();
        assert_eq!(u.host, "speedtest.example.ir");
        assert_eq!(u.port, 8080);
        assert_eq!(u.path, "/100MB.bin");
        assert!(parse_http_url("https://not-plain-http.example/a.bin").is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn local_offline_benchmark_runs_cleanly() {
        run_local_offline_benchmark().await.unwrap();
    }
}
