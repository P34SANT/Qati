//! Offline "No-Fluke" Network Impairment & Stress Verification Suite.
//!
//! Simulates real-world multi-WAN conditions (per-adapter bandwidth caps, RTT latency,
//! gradual 4G cellular ramp-up, mid-download stalls, destination filter storms, high
//! connection churn, and UI frame budget) 100% offline using distinct loopback source IPs
//! (`127.0.0.1`, `127.0.0.2`, `127.0.0.3`).

use ipstack::{IpStack, IpStackConfig, IpStackStream, TcpConfig, TcpOptions};
use qati::adapter::{AdapterInfo, AdapterKind};
use qati::config::{AdapterPref, ExperimentalConfig, QatiConfig, SchedulerMode};
use qati::egress::{dial_tcp_with_racing, CopyContext, DialParams, DialTarget, PinnedDnsResolver};
use qati::process::RoutePolicy;
use qati::proxy::{ProxyCtx, ProxyServer};
use qati::range_split::{handle_http_with_range_split, parse_splittable_http_get, RangeSplitCtx};
use qati::scheduler::{now_ms, Scheduler};
use qati::telemetry::{LinkHealth, TelemetryHub};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Shared per-adapter token-bucket bandwidth shaper supporting optional gradual cellular ramp-up.
struct LinkShaper {
    base_bps: u64,
    peak_bps: u64,
    ramp_secs: f64,
    rtt: Duration,
    stalled: AtomicBool,
    stall_after_bytes: u64,
    bytes_served: AtomicU64,
    state: Mutex<ShaperState>,
}

struct ShaperState {
    started_at: Option<Instant>,
    last_refill: Instant,
    tokens: f64,
}

impl LinkShaper {
    fn steady(bps: u64, rtt_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            base_bps: bps,
            peak_bps: bps,
            ramp_secs: 0.0,
            rtt: Duration::from_millis(rtt_ms),
            stalled: AtomicBool::new(false),
            stall_after_bytes: 0,
            bytes_served: AtomicU64::new(0),
            state: Mutex::new(ShaperState {
                started_at: None,
                last_refill: Instant::now(),
                tokens: 64.0 * 1024.0,
            }),
        })
    }

    fn cellular_ramping(start_bps: u64, peak_bps: u64, ramp_secs: f64, rtt_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            base_bps: start_bps,
            peak_bps,
            ramp_secs,
            rtt: Duration::from_millis(rtt_ms),
            stalled: AtomicBool::new(false),
            stall_after_bytes: 0,
            bytes_served: AtomicU64::new(0),
            state: Mutex::new(ShaperState {
                started_at: None,
                last_refill: Instant::now(),
                tokens: 32.0 * 1024.0,
            }),
        })
    }

    fn flaky(bps: u64, rtt_ms: u64, stall_after_bytes: u64) -> Arc<Self> {
        Arc::new(Self {
            base_bps: bps,
            peak_bps: bps,
            ramp_secs: 0.0,
            rtt: Duration::from_millis(rtt_ms),
            stalled: AtomicBool::new(false),
            stall_after_bytes,
            bytes_served: AtomicU64::new(0),
            state: Mutex::new(ShaperState {
                started_at: None,
                last_refill: Instant::now(),
                tokens: 64.0 * 1024.0,
            }),
        })
    }

    async fn pace(&self, nbytes: usize) -> bool {
        if self.stalled.load(Relaxed) {
            tokio::time::sleep(Duration::from_secs(6)).await;
            return false;
        }
        let prev = self.bytes_served.fetch_add(nbytes as u64, Relaxed);
        if self.stall_after_bytes > 0 && prev >= self.stall_after_bytes {
            self.stalled.store(true, Relaxed);
            tokio::time::sleep(Duration::from_secs(6)).await;
            return false;
        }

        loop {
            let sleep_dur = {
                let mut st = self.state.lock().unwrap();
                let now = Instant::now();
                let started = *st.started_at.get_or_insert(now);
                let rate = if self.ramp_secs > 0.0 {
                    let frac = (started.elapsed().as_secs_f64() / self.ramp_secs).clamp(0.0, 1.0);
                    self.base_bps as f64 + (self.peak_bps - self.base_bps) as f64 * frac
                } else {
                    self.peak_bps as f64
                };
                let dt = now.duration_since(st.last_refill).as_secs_f64();
                st.last_refill = now;
                let burst_cap = (rate * 0.12).max(32.0 * 1024.0);
                st.tokens = (st.tokens + dt * rate).min(burst_cap);
                let need = nbytes as f64;
                if st.tokens >= need {
                    st.tokens -= need;
                    None
                } else {
                    let deficit = need - st.tokens;
                    Some(Duration::from_secs_f64((deficit / rate.max(1.0)).clamp(0.002, 0.05)))
                }
            };
            match sleep_dur {
                None => return true,
                Some(d) => tokio::time::sleep(d).await,
            }
        }
    }
}

fn mock_loopback_adapter(name: &str, luid: u64, ip_last: u8, kind: AdapterKind) -> AdapterInfo {
    AdapterInfo {
        luid,
        if_index: 0, // loopback test mode
        friendly_name: name.to_string(),
        description: name.to_string(),
        ipv4: Ipv4Addr::new(127, 0, 0, ip_last),
        gateway: None,
        dns_servers: Vec::new(),
        link_speed_mbps: 100,
        metric: luid as u32 * 10,
        kind,
    }
}

fn mk_adapter(name: &str, if_index: u32, ipv4: Ipv4Addr, metric: u32) -> AdapterInfo {
    AdapterInfo {
        luid: ((if_index as u64) << 32) | (u32::from(ipv4) as u64),
        if_index,
        friendly_name: name.to_string(),
        description: name.to_string(),
        ipv4,
        gateway: None,
        dns_servers: Vec::new(),
        link_speed_mbps: 100,
        metric,
        kind: AdapterKind::Wifi,
    }
}

fn deterministic_payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 6) ^ 0x5A) & 0xFF) as u8)
        .collect()
}

/// Spawns an impaired mock HTTP/1.1 Keep-Alive + Range server whose bandwidth & latency
/// are governed strictly by the client's source IP (`127.0.0.1`, `127.0.0.2`, etc.).
async fn spawn_impaired_http_server(
    payload: Arc<Vec<u8>>,
    shapers: Arc<HashMap<Ipv4Addr, Arc<LinkShaper>>>,
) -> SocketAddr {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.local_addr().unwrap().port());

    tokio::spawn(async move {
        while let Ok((mut sock, peer)) = listener.accept().await {
            let _ = sock.set_nodelay(true);
            let data = payload.clone();
            let shaper = match peer.ip() {
                IpAddr::V4(v4) => shapers.get(&v4).cloned(),
                _ => None,
            }
            .unwrap_or_else(|| LinkShaper::steady(10 * 1024 * 1024, 5));

            tokio::spawn(async move {
                // Handshake RTT simulation
                if !shaper.rtt.is_zero() {
                    tokio::time::sleep(shaper.rtt).await;
                }
                let mut req_buf = Vec::with_capacity(1024);
                let mut tmp = [0u8; 2048];
                loop {
                    req_buf.clear();
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let req_str = String::from_utf8_lossy(&req_buf[..header_end]);
                    let wants_close = req_str.lines().any(|l| {
                        l.split_once(':').is_some_and(|(k, v)| {
                            k.trim().eq_ignore_ascii_case("connection")
                                && v.to_ascii_lowercase().contains("close")
                        })
                    });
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

                    let (hdr, slice) = match range {
                        Some((start, end)) => {
                            let end = end.min(data.len() - 1);
                            let sl = &data[start..=end];
                            let h = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: {}\r\n\r\n",
                                start,
                                end,
                                data.len(),
                                sl.len(),
                                if wants_close { "close" } else { "keep-alive" }
                            );
                            (h, sl)
                        }
                        None => {
                            let h = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: {}\r\n\r\n",
                                data.len(),
                                if wants_close { "close" } else { "keep-alive" }
                            );
                            (h, &data[..])
                        }
                    };
                    if sock.write_all(hdr.as_bytes()).await.is_err() {
                        return;
                    }
                    for chunk in slice.chunks(32 * 1024) {
                        if !shaper.pace(chunk.len()).await {
                            return;
                        }
                        if sock.write_all(chunk).await.is_err() {
                            return;
                        }
                    }
                    if wants_close {
                        return;
                    }
                }
            });
        }
    });
    addr
}

async fn socks5_fetch_range(
    proxy_addr: SocketAddr,
    dst: SocketAddr,
    start: usize,
    end: usize,
) -> Vec<u8> {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    let _ = s.set_nodelay(true);
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut g = [0u8; 2];
    s.read_exact(&mut g).await.unwrap();
    assert_eq!(g, [0x05, 0x00]);

    let SocketAddr::V4(v4) = dst else { panic!("v4 only") };
    let ip = v4.ip().octets();
    let port = v4.port().to_be_bytes();
    s.write_all(&[0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], port[0], port[1]])
        .await
        .unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0x00);

    let req = format!(
        "GET /file.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nRange: bytes={start}-{end}\r\nConnection: close\r\n\r\n",
        v4.port()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::with_capacity(end - start + 512);
    s.read_to_end(&mut raw).await.unwrap();
    let hend = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    raw[hend..].to_vec()
}

/// Gate 1: Single-adapter Qati must preserve >= 88% of raw link speed (no hidden bottleneck).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zero_drawback_single_adapter_parity() {
    const TOTAL: usize = 6 * 1024 * 1024;
    let payload = Arc::new(deterministic_payload(TOTAL));

    let mut shapers = HashMap::new();
    shapers.insert(Ipv4Addr::new(127, 0, 0, 1), LinkShaper::steady(4 * 1024 * 1024, 15));
    let srv_addr = spawn_impaired_http_server(payload.clone(), Arc::new(shapers)).await;

    // 1. Raw direct download (baseline)
    let raw_start = Instant::now();
    {
        let mut s = TcpStream::connect(srv_addr).await.unwrap();
        let req = format!("GET /file.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", srv_addr.port());
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::with_capacity(TOTAL + 512);
        s.read_to_end(&mut raw).await.unwrap();
        let hend = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(&raw[hend..], &payload[..]);
    }
    let raw_mbs = (TOTAL as f64 / (1024.0 * 1024.0)) / raw_start.elapsed().as_secs_f64();

    // 2. Through Qati SOCKS5 Proxy (1 adapter)
    let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
    let mut prefs = HashMap::new();
    prefs.insert("WiFi".into(), AdapterPref::default());
    sched.sync_adapters(&[mock_loopback_adapter("WiFi", 1, 1, AdapterKind::Wifi)], &prefs);

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);
    let cfg = Arc::new(RwLock::new(QatiConfig::default()));
    let dns = PinnedDnsResolver::new();
    let tel = TelemetryHub::new();
    let s_clone = sched.clone();
    tokio::spawn(async move {
        let ctx = ProxyCtx {
            config_state: cfg,
            scheduler: s_clone,
            dns,
            telemetry: tel,
            race_delay: Duration::from_millis(150),
            connect_timeout: Duration::from_secs(3),
        };
        let _ = ProxyServer::serve_listener(proxy_listener, ctx, &mut rx).await;
    });

    let qati_start = Instant::now();
    let got = socks5_fetch_range(proxy_addr, srv_addr, 0, TOTAL - 1).await;
    let qati_mbs = (TOTAL as f64 / (1024.0 * 1024.0)) / qati_start.elapsed().as_secs_f64();
    let _ = tx.send(true);

    assert_eq!(got, *payload, "byte-exact integrity failed");
    let efficiency = qati_mbs / raw_mbs;
    println!(
        "[Gate 1] Single-adapter parity: raw={raw_mbs:.2} MB/s, qati={qati_mbs:.2} MB/s ({:.1}% efficiency)",
        efficiency * 100.0
    );
    assert!(
        efficiency >= 0.88,
        "Qati imposed unacceptable drawback: raw={raw_mbs:.2} MB/s vs qati={qati_mbs:.2} MB/s"
    );
}

/// Gate 2: Asymmetric Wi-Fi (3 MB/s) + Gradual Cellular Ramp-Up (0.5 -> 2.5 MB/s) must combine
/// cleanly above the single-adapter cap without false ramp-up penalties.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn asymmetric_wifi_plus_ramping_cellular_combines_and_scales() {
    const TOTAL: usize = 12 * 1024 * 1024;
    const STREAMS: usize = 6;
    let payload = Arc::new(deterministic_payload(TOTAL));

    let mut shapers = HashMap::new();
    shapers.insert(Ipv4Addr::new(127, 0, 0, 1), LinkShaper::steady(3 * 1024 * 1024, 15));
    shapers.insert(
        Ipv4Addr::new(127, 0, 0, 2),
        LinkShaper::cellular_ramping(600 * 1024, 2500 * 1024, 1.5, 40),
    );
    let srv_addr = spawn_impaired_http_server(payload.clone(), Arc::new(shapers)).await;

    let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
    let mut prefs = HashMap::new();
    prefs.insert("WiFi".into(), AdapterPref::default());
    prefs.insert("Cell4G".into(), AdapterPref::default());
    sched.sync_adapters(
        &[
            mock_loopback_adapter("WiFi", 1, 1, AdapterKind::Wifi),
            mock_loopback_adapter("Cell4G", 2, 2, AdapterKind::UsbTether),
        ],
        &prefs,
    );

    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);
    let cfg = Arc::new(RwLock::new(QatiConfig::default()));
    let dns = PinnedDnsResolver::new();
    let tel = TelemetryHub::new();
    let s_clone = sched.clone();
    tokio::spawn(async move {
        let ctx = ProxyCtx {
            config_state: cfg,
            scheduler: s_clone,
            dns,
            telemetry: tel,
            race_delay: Duration::from_millis(150),
            connect_timeout: Duration::from_secs(3),
        };
        let _ = ProxyServer::serve_listener(proxy_listener, ctx, &mut rx).await;
    });

    // Run background 250ms metrics + Autopilot tick while downloading.
    let tick_sched = sched.clone();
    let mut tick_rx = tx.subscribe();
    let ticker = tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                _ = tick_rx.changed() => { if *tick_rx.borrow() { break; } }
                _ = iv.tick() => { tick_sched.tick_metrics(0.25); }
            }
        }
    });

    let start = Instant::now();
    let part_len = TOTAL / STREAMS;
    let mut handles = Vec::new();
    for i in 0..STREAMS {
        let s_off = i * part_len;
        let e_off = if i == STREAMS - 1 { TOTAL - 1 } else { (i + 1) * part_len - 1 };
        handles.push(tokio::spawn(async move {
            (s_off, socks5_fetch_range(proxy_addr, srv_addr, s_off, e_off).await)
        }));
    }

    let mut reassembled = vec![0u8; TOTAL];
    for h in handles {
        let (off, bytes) = h.await.unwrap();
        reassembled[off..off + bytes.len()].copy_from_slice(&bytes);
    }
    let elapsed = start.elapsed().as_secs_f64();
    let combined_mbs = (TOTAL as f64 / (1024.0 * 1024.0)) / elapsed;
    let _ = tx.send(true);
    let _ = ticker.await;

    assert_eq!(reassembled, *payload, "multi-stream byte integrity mismatch");
    let links = sched.all_links();
    let wifi_bytes = links[0].rx_bytes_total.load(Relaxed);
    let cell_bytes = links[1].rx_bytes_total.load(Relaxed);
    println!(
        "[Gate 2] Asymmetric Wi-Fi (3 MB/s) + Ramping 4G (0.6->2.5 MB/s): combined={combined_mbs:.2} MB/s (wifi={:.1} MB, 4G={:.1} MB)",
        wifi_bytes as f64 / (1024.0 * 1024.0),
        cell_bytes as f64 / (1024.0 * 1024.0),
    );
    assert!(wifi_bytes > 2 * 1024 * 1024, "Wi-Fi underused: {wifi_bytes}");
    assert!(cell_bytes > 2 * 1024 * 1024, "4G underused: {cell_bytes}");
    assert!(
        combined_mbs > 3.6,
        "Expected true aggregation above 3.0 MB/s single-adapter cap, got {combined_mbs:.2} MB/s"
    );
    assert_eq!(links[0].health(now_ms()), LinkHealth::Healthy);
    assert_eq!(links[1].health(now_ms()), LinkHealth::Healthy);
}

/// Gate 3: HTTP Range-Split with Keep-Alive + Tail-at-Scale hedging must survive a complete
/// mid-download stall on one SIM and still finish 100% byte-exact without stalling forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_range_split_survives_mid_download_sim_stall_byte_exact() {
    const TOTAL: usize = 5 * 1024 * 1024;
    let payload = Arc::new(deterministic_payload(TOTAL));

    let mut shapers = HashMap::new();
    shapers.insert(Ipv4Addr::new(127, 0, 0, 1), LinkShaper::steady(4 * 1024 * 1024, 10));
    // Flaky SIM serves 700 KB then freezes to 0 B/s permanently!
    shapers.insert(
        Ipv4Addr::new(127, 0, 0, 2),
        LinkShaper::flaky(2 * 1024 * 1024, 25, 700 * 1024),
    );
    let srv_addr = spawn_impaired_http_server(payload.clone(), Arc::new(shapers)).await;

    let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
    let mut prefs = HashMap::new();
    prefs.insert("WiFi".into(), AdapterPref::default());
    prefs.insert("FlakySIM".into(), AdapterPref::default());
    sched.sync_adapters(
        &[
            mock_loopback_adapter("WiFi", 1, 1, AdapterKind::Wifi),
            mock_loopback_adapter("FlakySIM", 2, 2, AdapterKind::UsbTether),
        ],
        &prefs,
    );

    let dns = PinnedDnsResolver::new();
    let tel = TelemetryHub::new();
    let (mut app_side, vpn_side) = tokio::io::duplex(512 * 1024);
    let raw_get = format!("GET /big.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", srv_addr.port());
    let head = parse_splittable_http_get(raw_get.as_bytes()).unwrap();

    let sched_c = sched.clone();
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
            RangeSplitCtx {
                proc_name: "steam.exe".into(),
                scheduler: sched_c,
                dns,
                telemetry: tel,
                race_delay: Duration::from_millis(150),
                connect_timeout: Duration::from_secs(2),
                experimental: exp,
            },
        )
        .await
        .unwrap();
    });

    let mut received = Vec::with_capacity(TOTAL + 512);
    tokio::time::timeout(Duration::from_secs(20), app_side.read_to_end(&mut received))
        .await
        .expect("download wedged instead of recovering from stalled SIM!")
        .unwrap();
    worker.await.unwrap();

    let hend = received.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(&received[hend..], &payload[..], "byte corruption after SIM stall recovery");
    println!("[Gate 3] Range-Split survived permanent mid-download SIM stall 100% byte-exact");
}

/// Gate 4: Destination filter / dead-port storm must NEVER trigger false adapter cooldowns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn destination_filter_storm_causes_zero_adapter_cooldown() {
    let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
    let mut prefs = HashMap::new();
    prefs.insert("WiFi".into(), AdapterPref::default());
    prefs.insert("Phone".into(), AdapterPref::default());
    sched.sync_adapters(
        &[
            mock_loopback_adapter("WiFi", 1, 1, AdapterKind::Wifi),
            mock_loopback_adapter("Phone", 2, 2, AdapterKind::UsbTether),
        ],
        &prefs,
    );

    // Bind & immediately drop 10 ephemeral ports to guarantee ConnectionRefused destinations.
    let mut dead_addrs = Vec::new();
    for _ in 0..10 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        dead_addrs.push(l.local_addr().unwrap());
    }

    let dns = PinnedDnsResolver::new();
    for addr in dead_addrs {
        let cands = sched.select_candidates(RoutePolicy::Combine);
        let mut params = DialParams::new(Duration::from_millis(60), Duration::from_millis(400));
        params.dns = Some(&dns);
        let res = dial_tcp_with_racing(&DialTarget::Addr(addr), cands, &sched, params).await;
        assert!(res.is_err());
    }

    let now = now_ms();
    for link in sched.all_links() {
        assert_eq!(
            link.health(now),
            LinkHealth::Healthy,
            "Healthy adapter '{}' was falsely put in cooldown by destination failures!",
            link.info.friendly_name
        );
    }
    println!("[Gate 4] 10 consecutive dead destinations -> 0 false adapter cooldowns");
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
    sum += 6u32 + tcp_and_payload.len() as u32;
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

fn build_syn_pkt(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, seq: u32) -> Vec<u8> {
    let opts = [3u8, 3, 7, 1]; // WindowScale(7)
    let total_len = 20 + 24;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    let t = &mut pkt[20..];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[12] = (24 / 4) << 4;
    t[13] = 0x02; // SYN
    t[14..16].copy_from_slice(&65535u16.to_be_bytes());
    t[20..24].copy_from_slice(&opts);
    let tc = tcp_checksum(src, dst, t);
    t[16..18].copy_from_slice(&tc.to_be_bytes());
    pkt
}

fn ipstack_session_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Packet-framed mock TUN reader (matches real Wintun's 1-IP-packet-per-read contract,
/// unlike `tokio::io::duplex` which coalesces back-to-back writes into a byte stream).
struct MockPacketReader {
    rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

impl tokio::io::AsyncRead for MockPacketReader {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(pkt)) => {
                let n = pkt.len().min(buf.remaining());
                buf.put_slice(&pkt[..n]);
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Ok(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// Gate 5: Rapid churn of 120 concurrent TCP streams through `IpStack::new_split` + `into_split()`
/// must finish with zero panics and zero leaked sessions (`active_tcp_sessions() == 0`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipstack_high_churn_zero_session_leak() {
    let _session_guard = ipstack_session_lock().lock().await;
    const FLOWS: usize = 120;
    let before = ipstack::active_tcp_sessions();
    let (pkt_tx, pkt_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let reader = MockPacketReader { rx: pkt_rx };
    let writer = tokio::io::sink();

    let mut cfg = IpStackConfig::default();
    cfg.mtu(4096).unwrap();
    let mut tcp = TcpConfig::default();
    tcp.rto = Duration::from_millis(60);
    tcp.options = Some(vec![TcpOptions::MaximumSegmentSize(4056)]);
    cfg.with_tcp_config(tcp);

    let mut stack = IpStack::new_split(cfg, reader, writer);

    // Blast all 120 SYNs concurrently in one burst (matching real packet-framed Wintun).
    for i in 0..FLOWS {
        let syn = build_syn_pkt(
            Ipv4Addr::new(198, 18, 0, 1),
            30000 + i as u16,
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            0x1000 + i as u32,
        );
        pkt_tx.send(syn).unwrap();
    }

    for _ in 0..FLOWS {
        let IpStackStream::Tcp(stream) =
            tokio::time::timeout(Duration::from_secs(5), stack.accept())
                .await
                .expect("accept timed out")
                .unwrap()
        else {
            panic!("expected tcp");
        };
        let (rh, wh) = stream.into_split();
        drop(rh);
        drop(wh);
    }

    drop(stack);
    drop(pkt_tx);
    tokio::time::sleep(Duration::from_millis(120)).await;

    let after = ipstack::active_tcp_sessions();
    println!("[Gate 5] 120 split TCP streams churned cleanly (sessions before={before}, after={after})");
    assert_eq!(after, before, "TCP session leak detected!");
}

fn build_ack_pkt(
    src: Ipv4Addr,
    sport: u16,
    dst: Ipv4Addr,
    dport: u16,
    seq: u32,
    ack: u32,
) -> Vec<u8> {
    let total_len = 40usize;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    let t = &mut pkt[20..];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = (20 / 4) << 4;
    t[13] = 0x10; // ACK
    t[14..16].copy_from_slice(&16384u16.to_be_bytes());
    let tc = tcp_checksum(src, dst, t);
    t[16..18].copy_from_slice(&tc.to_be_bytes());
    pkt
}

/// Gate 7: Calling `poll_shutdown()` on `IpStackTcpWriteHalf` while data is still unacked
/// in-flight must wait for ACKs, then immediately send `ACK|FIN` and complete without hanging!
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipstack_poll_shutdown_with_inflight_data_completes_with_fin() {
    let _session_guard = ipstack_session_lock().lock().await;
    let (mut app_tun, stack_tun) = tokio::io::duplex(2 * 1024 * 1024);
    let mut cfg = IpStackConfig::default();
    cfg.mtu(4096).unwrap();
    let mut tcp = TcpConfig::default();
    tcp.max_unacked_bytes = 4 * 1024 * 1024;
    tcp.read_buffer_size = 4 * 1024 * 1024;
    tcp.rto = Duration::from_millis(60);
    tcp.options = Some(vec![TcpOptions::MaximumSegmentSize(4056)]);
    cfg.with_tcp_config(tcp);

    let mut stack = IpStack::new(cfg, stack_tun);
    let src = Ipv4Addr::new(198, 18, 0, 1);
    let dst = Ipv4Addr::new(1, 1, 1, 1);
    let sport = 45001u16;
    let dport = 443u16;
    let client_isn = 0x3000_0000u32;

    app_tun
        .write_all(&build_syn_pkt(src, sport, dst, dport, client_isn))
        .await
        .unwrap();

    let IpStackStream::Tcp(stream) = stack.accept().await.unwrap() else {
        panic!("expected tcp");
    };
    let (_rh, mut wh) = stream.into_split();

    // Read SYN|ACK
    let mut hdr = [0u8; 4];
    app_tun.read_exact(&mut hdr).await.unwrap();
    let syn_ack_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    let mut syn_ack = vec![0u8; syn_ack_len];
    syn_ack[..4].copy_from_slice(&hdr);
    app_tun.read_exact(&mut syn_ack[4..]).await.unwrap();
    let server_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

    // Complete 3-way handshake
    app_tun
        .write_all(&build_ack_pkt(src, sport, dst, dport, client_isn + 1, server_isn + 1))
        .await
        .unwrap();

    // Write 128 KB and IMMEDIATELY call shutdown() while packets are still in-flight!
    let data = vec![0x5Au8; 128 * 1024];
    let write_and_shutdown = tokio::spawn(async move {
        wh.write_all(&data).await.unwrap();
        wh.shutdown().await.unwrap();
    });

    // Read all data segments, ACK them, and verify a FIN arrives promptly.
    let mut recvd = 0usize;
    let mut saw_fin = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !saw_fin {
        let mut h = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), app_tun.read_exact(&mut h))
            .await
            .expect("timed out waiting for data/FIN")
            .unwrap();
        let len = u16::from_be_bytes([h[2], h[3]]) as usize;
        let mut pkt = vec![0u8; len];
        pkt[..4].copy_from_slice(&h);
        app_tun.read_exact(&mut pkt[4..]).await.unwrap();
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let tcp_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
        let flags = pkt[ihl + 13];
        let payload_len = len - ihl - tcp_off;
        recvd += payload_len;
        if flags & 0x01 != 0 {
            saw_fin = true;
            break;
        }
        if recvd >= 128 * 1024 {
            app_tun
                .write_all(&build_ack_pkt(
                    src,
                    sport,
                    dst,
                    dport,
                    client_isn + 1,
                    server_isn + 1 + recvd as u32,
                ))
                .await
                .unwrap();
        }
    }

    assert!(saw_fin, "expected FIN after inflight data drained");
    tokio::time::timeout(Duration::from_secs(2), write_and_shutdown)
        .await
        .expect("poll_shutdown hung with inflight data!")
        .unwrap();
    drop(_rh);
    drop(stack);
    tokio::time::sleep(Duration::from_millis(120)).await;
    println!("[Gate 7] ipstack poll_shutdown with 128 KB inflight completed with FIN cleanly");
}

/// Gate 8: `copy_split_counted` must never hang when one direction dies with an error
/// (simulating a sudden 4G CGNAT RST while local client is parked waiting to read),
/// and must preserve exact `tx`/`rx` byte totals on reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copy_split_propagates_remote_error_without_hanging() {
    use qati::egress::copy_split_counted;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};

    struct PayloadThenReset {
        remaining: usize,
    }
    impl AsyncRead for PayloadThenReset {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.remaining > 0 {
                let n = self.remaining.min(buf.remaining()).min(8192);
                buf.put_slice(&vec![2u8; n]);
                self.remaining -= n;
                Poll::Ready(Ok(()))
            } else {
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "simulated 4G CGNAT RST",
                )))
            }
        }
    }

    let (mut local_app, local_side) = tokio::io::duplex(64 * 1024);
    let (mut remote_rx_sink, remote_rw) = tokio::io::duplex(64 * 1024);

    let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
    let a = mk_adapter("Cell1", 21, Ipv4Addr::LOCALHOST, 10);
    let mut prefs = HashMap::new();
    prefs.insert("Cell1".into(), AdapterPref::default());
    sched.sync_adapters(&[a], &prefs);
    let link = sched.all_links()[0].clone();

    let (lr, lw) = tokio::io::split(local_side);
    let rr = PayloadThenReset {
        remaining: 32 * 1024,
    };

    // Local app sends 16 KB, reads all 32 KB, then stays open & parked (never closes write side).
    let client_task = tokio::spawn(async move {
        local_app.write_all(&vec![1u8; 16 * 1024]).await.unwrap();
        let mut got = vec![0u8; 32 * 1024];
        local_app.read_exact(&mut got).await.unwrap();
        // Deliberately keep `local_app` alive and parked!
        tokio::time::sleep(Duration::from_secs(60)).await;
    });

    // Drain the 16 KB upload on the remote sink so `up_fut` finishes sending it.
    let srv_task = tokio::spawn(async move {
        let mut req = vec![0u8; 16 * 1024];
        let _ = remote_rx_sink.read_exact(&mut req).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    });

    // Give `up_fut` a tiny head start to deliver the 16 KB upload before RST kills the select.
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        copy_split_counted(lr, lw, rr, remote_rw, CopyContext::new(link)),
    )
    .await
    .expect("copy_split_counted hung after remote RST!");

    let (tx, rx) = res.unwrap();
    assert_eq!(rx, 32 * 1024, "rx bytes must be preserved on ConnectionReset");
    assert!(tx <= 16 * 1024);
    srv_task.abort();
    client_task.abort();
    println!("[Gate 8] copy_split_counted exited cleanly without hang on remote RST (tx={tx}, rx={rx})");
}

/// Gate 9: `range_split` must (a) exit cleanly with Err if all range requests fail (no `hedge_tx`
/// deadlock) and (b) reject a lying server that answers `Range:` with `200 OK` instead of `206`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn range_split_rejects_200_ok_corruption_and_never_deadlocks_on_worker_failure() {
    use qati::range_split::{handle_http_with_range_split, parse_splittable_http_get};

    let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv.local_addr().unwrap();

    // Server sends 200 OK on initial GET (claiming Accept-Ranges: bytes, 4 MB),
    // then LIES and sends 200 OK (starting at byte 0!) on every Range request.
    tokio::spawn(async move {
        while let Ok((mut s, _)) = srv.accept().await {
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut tmp = [0u8; 2048];
                loop {
                    let Ok(n) = s.read(&mut tmp).await else { return };
                    if n == 0 { return }
                    req.extend_from_slice(&tmp[..n]);
                    if req.windows(4).any(|w| w == b"\r\n\r\n") { break }
                }
                let hdr = "HTTP/1.1 200 OK\r\nContent-Length: 4194304\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n";
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(&vec![0xBBu8; 600 * 1024]).await;
            });
        }
    });

    let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
    let a1 = mk_adapter("SimA", 0, Ipv4Addr::new(127, 0, 0, 1), 10);
    let a2 = mk_adapter("SimB", 0, Ipv4Addr::new(127, 0, 0, 2), 20);
    let mut prefs = HashMap::new();
    prefs.insert("SimA".into(), AdapterPref::default());
    prefs.insert("SimB".into(), AdapterPref::default());
    sched.sync_adapters(&[a1, a2], &prefs);

    let (mut client_app, client_side) = tokio::io::duplex(2 * 1024 * 1024);
    let drain = tokio::spawn(async move {
        let mut sink = Vec::new();
        let _ = client_app.read_to_end(&mut sink).await;
    });

    let req = format!("GET /corrupt.bin HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", srv_addr.port());
    let head = parse_splittable_http_get(req.as_bytes()).unwrap();

    let res = tokio::time::timeout(
        Duration::from_secs(6),
        handle_http_with_range_split(
            client_side,
            head,
            srv_addr,
            RangeSplitCtx {
                proc_name: "test.exe".into(),
                scheduler: sched,
                dns: PinnedDnsResolver::new(),
                telemetry: TelemetryHub::new(),
                race_delay: Duration::from_millis(80),
                connect_timeout: Duration::from_secs(2),
                experimental: ExperimentalConfig::default(),
            },
        ),
    )
    .await
    .expect("range_split DEADLOCKED instead of returning error!");

    assert!(res.is_err(), "range_split MUST reject 200 OK range response instead of corrupting file!");
    drain.abort();
    println!("[Gate 9] range_split rejected 200 OK corruption & exited cleanly without deadlock");
}

/// Gate 10: Autopilot `decay_btlbw` persists across `tick_metrics`, active uploaders are never
/// falsely flagged as stalled, and `QatiEngine::start_ready` binds ephemeral port `0` & drops cleanly.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn autopilot_decay_upload_safety_and_ephemeral_engine_drop() {
    use qati::{OutputMode, QatiEngine};

    let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
    let a1 = mk_adapter("Upload4G", 30, Ipv4Addr::new(192, 168, 10, 2), 10);
    let a2 = mk_adapter("IdleWiFi", 31, Ipv4Addr::new(192, 168, 10, 3), 20);
    let mut prefs = HashMap::new();
    prefs.insert("Upload4G".into(), AdapterPref::default());
    prefs.insert("IdleWiFi".into(), AdapterPref::default());
    sched.sync_adapters(&[a1, a2], &prefs);
    let links = sched.all_links();

    // 1. Seed a 10 MB/s peak in btlbw_window, then call decay_btlbw and verify tick_metrics doesn't revert it.
    links[0].add_rx_bytes(2_500_000);
    sched.tick_metrics(0.25);
    let before_decay = links[0].btlbw_bps.load(Relaxed);
    assert!(before_decay >= 4_000_000, "before_decay={before_decay}");
    links[0].decay_btlbw(0.50, 512 * 1024);
    let after_decay = links[0].btlbw_bps.load(Relaxed);
    sched.tick_metrics(0.25);
    let after_next_tick = links[0].btlbw_bps.load(Relaxed);
    assert!(
        after_next_tick <= after_decay,
        "tick_metrics overwrote decay_btlbw! after_decay={after_decay}, after_next_tick={after_next_tick}"
    );

    // 2. Active uploader (rx=0, tx=2 MB/s) must NEVER be soft-drained as stalled!
    links[0].active_bulk_conns.store(2, Relaxed);
    links[0].rx_bps.store(0, Relaxed);
    links[0].tx_bps.store(2_000_000, Relaxed);
    links[1].rx_bps.store(2_000_000, Relaxed);
    links[0].recent_delta_bps.store(2_000_000, Relaxed);
    links[1].recent_delta_bps.store(2_000_000, Relaxed);
    for i in 0..40u64 {
        sched
            .autopilot()
            .tick_at(&links, 0.25, 20_000 + i * 250);
    }
    assert!(
        !links[0].is_soft_drained(30_000),
        "Active uploader was falsely flagged as stalled!"
    );

    // 3. QatiEngine::start_ready with ephemeral port 0 binds cleanly and drops cleanly WITHOUT calling .shutdown().
    let engine = QatiEngine::builder()
        .output_mode(OutputMode::ProxyOnly)
        .proxy_port(0)
        .build();
    let mut p = HashMap::new();
    p.insert("LoopEmbed".into(), AdapterPref::default());
    engine.handle().scheduler().sync_adapters(
        &[mk_adapter("LoopEmbed", 0, Ipv4Addr::LOCALHOST, 5)],
        &p,
    );
    let bound = engine
        .start_ready()
        .await
        .expect("start_ready failed")
        .expect("expected bound proxy addr");
    assert_ne!(bound.port(), 0, "OS must assign a non-zero ephemeral port");
    assert_eq!(engine.proxy_addr(), bound.to_string());
    // Intentionally drop WITHOUT calling engine.shutdown() to prove zero spin-loop / hang!
    drop(engine);
    println!("[Gate 10] decay_btlbw persistence, upload safety, and ephemeral QatiEngine drop verified (port={})", bound.port());
}

/// Gate 6: UI snapshot + Autopilot + atomic telemetry tick under 20 active streams must stay
/// well under 2 ms so the GUI remains butter-smooth and lag-free.
#[test]
fn ui_snapshot_and_autopilot_tick_stay_under_frame_budget() {
    let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
    let mut prefs = HashMap::new();
    prefs.insert("WiFi".into(), AdapterPref::default());
    prefs.insert("Phone1".into(), AdapterPref::default());
    prefs.insert("Phone2".into(), AdapterPref::default());
    sched.sync_adapters(
        &[
            mock_loopback_adapter("WiFi", 1, 1, AdapterKind::Wifi),
            mock_loopback_adapter("Phone1", 2, 2, AdapterKind::UsbTether),
            mock_loopback_adapter("Phone2", 3, 3, AdapterKind::UsbTether),
        ],
        &prefs,
    );

    let tel = TelemetryHub::new();
    let counters: Vec<_> = (0..20)
        .map(|i| tel.register_app_counter(&format!("app{}.exe", i % 5), "WiFi"))
        .collect();

    let start = Instant::now();
    for _ in 0..50 {
        for c in &counters {
            c.add_rx(64 * 1024);
        }
        sched.tick_metrics(0.25);
        tel.tick_app_metrics(0.25);
        let _ = sched.snapshot_adapters();
        let _ = tel.app_speeds();
    }
    let avg_ms = start.elapsed().as_secs_f64() * 1000.0 / 50.0;
    println!("[Gate 6] Avg telemetry + Autopilot + snapshot tick: {avg_ms:.3} ms");
    assert!(
        avg_ms < 2.0,
        "Telemetry/UI snapshot tick exceeded 2 ms frame budget: {avg_ms:.3} ms"
    );
}

/// Gate 11: Real host physical NICs discovered by `discover_adapters()` must cleanly bind and
/// round-trip both TCP (`create_pinned_tcp_socket` + `set_unicast_if` + `TCP_KEEPALIVE`) and
/// UDP (`create_pinned_udp_socket` + `SIO_UDP_CONNRESET`) locally (100% offline).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_nic_pinned_tcp_and_udp_local_roundtrip() {
    use qati::adapter::discover_adapters;
    use qati::egress::{create_pinned_tcp_socket, create_pinned_udp_socket};

    let adapters = discover_adapters();
    let physical: Vec<AdapterInfo> = adapters
        .into_iter()
        .filter(|a| !a.kind.is_virtual() && !a.ipv4.is_unspecified() && !a.ipv4.is_loopback())
        .collect();

    if physical.is_empty() {
        println!("[Gate 11] No active physical NICs on host — skipping hardware bind test");
        return;
    }

    for adapter in &physical {
        // Local TCP listener bound on the exact adapter IP (100% offline, never leaves NIC).
        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(adapter.ipv4), 0))
            .await
            .unwrap_or_else(|e| panic!("TCP listener bind failed on {} ({}): {e}", adapter.friendly_name, adapter.ipv4));
        let tcp_dst = listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"PING");
            s.write_all(b"PONG").await.unwrap();
        });

        let sock = create_pinned_tcp_socket(adapter).unwrap_or_else(|e| {
            panic!(
                "create_pinned_tcp_socket failed on {} (if_index={}, ip={}): {e}",
                adapter.friendly_name, adapter.if_index, adapter.ipv4
            )
        });
        let mut client = sock.connect(tcp_dst).await.unwrap_or_else(|e| {
            panic!(
                "pinned TCP local connect failed on {} (if_index={}, dst={tcp_dst}): {e}",
                adapter.friendly_name, adapter.if_index
            )
        });
        client.write_all(b"PING").await.unwrap();
        let mut rep = [0u8; 4];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(&rep, b"PONG");
        accept_task.await.unwrap();

        // Local UDP socket bound on exact adapter IP (100% offline).
        let udp_srv = tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(adapter.ipv4), 0))
            .await
            .unwrap();
        let udp_dst = udp_srv.local_addr().unwrap();
        let udp_client = create_pinned_udp_socket(adapter).unwrap_or_else(|e| {
            panic!(
                "create_pinned_udp_socket failed on {} (if_index={}, ip={}): {e}",
                adapter.friendly_name, adapter.if_index, adapter.ipv4
            )
        });
        udp_client.send_to(b"UDPOK", udp_dst).await.unwrap();
        let mut ubuf = [0u8; 16];
        let (un, _) = tokio::time::timeout(Duration::from_secs(1), udp_srv.recv_from(&mut ubuf))
            .await
            .expect("UDP recv timed out")
            .unwrap();
        assert_eq!(&ubuf[..un], b"UDPOK");

        println!(
            "[Gate 11] Host NIC verified offline: [{}] {} (if_index={}, ip={})",
            adapter.kind.label(),
            adapter.friendly_name,
            adapter.if_index,
            adapter.ipv4
        );
    }
}

fn verify_ipv4_tcp_checksums(pkt: &[u8]) {
    assert!(pkt.len() >= 40, "packet shorter than IPv4+TCP min header: {}", pkt.len());
    assert_eq!(pkt[0] >> 4, 4, "expected IPv4 packet");
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    assert_eq!(total_len, pkt.len(), "IPv4 total_len mismatch");
    assert_eq!(pkt[9], 6, "expected TCP protocol");

    let mut hdr_copy = pkt[..ihl].to_vec();
    let got_ip_csum = u16::from_be_bytes([hdr_copy[10], hdr_copy[11]]);
    hdr_copy[10] = 0;
    hdr_copy[11] = 0;
    let exp_ip_csum = ipv4_checksum(&hdr_copy);
    assert_eq!(got_ip_csum, exp_ip_csum, "invalid IPv4 header checksum");

    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let mut tcp_copy = pkt[ihl..total_len].to_vec();
    let got_tcp_csum = u16::from_be_bytes([tcp_copy[16], tcp_copy[17]]);
    tcp_copy[16] = 0;
    tcp_copy[17] = 0;
    let exp_tcp_csum = tcp_checksum(src, dst, &tcp_copy);
    assert_eq!(got_tcp_csum, exp_tcp_csum, "invalid TCP checksum");
}

fn build_win_syn_pkt(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, seq: u32) -> Vec<u8> {
    // Realistic Windows SYN options: MSS(1460) + NOP + WS(8) + NOP + NOP + SACKPermitted (12 bytes)
    let opts = [2u8, 4, 0x05, 0xB4, 1, 3, 3, 8, 1, 1, 4, 2];
    let total_len = 20 + 20 + opts.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 128;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());

    let t = &mut pkt[20..];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[12] = (((20 + opts.len()) / 4) as u8) << 4;
    t[13] = 0x02; // SYN
    t[14..16].copy_from_slice(&64240u16.to_be_bytes());
    t[20..20 + opts.len()].copy_from_slice(&opts);
    let tc = tcp_checksum(src, dst, t);
    t[16..18].copy_from_slice(&tc.to_be_bytes());
    pkt
}

/// Gate 12: Verifies every `ipstack` packet has valid IPv4 & TCP checksums with Windows-style
/// SYN options, dropping right after `shutdown()` in `FinWait1` completes 4-way FIN without RST,
/// and rapid 4-tuple reuse never loses its live session to a stale `session_remove_rx`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipstack_checksums_windows_syn_graceful_drop_and_ack_guard() {
    let _session_guard = ipstack_session_lock().lock().await;
    let (pkt_tx, pkt_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (mut app_rx, stack_tx) = tokio::io::duplex(512 * 1024);
    let mut cfg = IpStackConfig::default();
    cfg.mtu(4096).unwrap();
    let mut tcp = TcpConfig::default();
    tcp.rto = Duration::from_millis(80);
    tcp.two_msl = Duration::from_millis(120);
    tcp.last_ack_timeout = Duration::from_millis(100);
    tcp.last_ack_max_retries = 3;
    tcp.options = Some(vec![TcpOptions::MaximumSegmentSize(4056)]);
    cfg.with_tcp_config(tcp);

    let mut stack = IpStack::new_split(cfg, MockPacketReader { rx: pkt_rx }, stack_tx);
    let src = Ipv4Addr::new(198, 18, 0, 1);
    let dst = Ipv4Addr::new(93, 184, 216, 34);
    let sport = 52110u16;
    let dport = 443u16;
    let client_isn = 0x5500_0000u32;

    pkt_tx
        .send(build_win_syn_pkt(src, sport, dst, dport, client_isn))
        .unwrap();

    let IpStackStream::Tcp(mut flow) = stack.accept().await.unwrap() else {
        panic!("expected tcp");
    };

    // Read SYN|ACK and verify checksums
    let mut h = [0u8; 4];
    app_rx.read_exact(&mut h).await.unwrap();
    let len = u16::from_be_bytes([h[2], h[3]]) as usize;
    let mut syn_ack = vec![0u8; len];
    syn_ack[..4].copy_from_slice(&h);
    app_rx.read_exact(&mut syn_ack[4..]).await.unwrap();
    verify_ipv4_tcp_checksums(&syn_ack);
    let server_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

    // Complete handshake
    pkt_tx
        .send(build_ack_pkt(src, sport, dst, dport, client_isn + 1, server_isn + 1))
        .unwrap();

    // Send 8 KB from server -> client, gracefully shutdown() and drop immediately in background
    // so the peer's ACKs can drain in this task without waiting synchronously.
    let srv_task = tokio::spawn(async move {
        flow.write_all(&vec![0x77u8; 8192]).await.unwrap();
        flow.shutdown().await.unwrap();
        drop(flow); // Drops while in FinWait1 — must NOT emit RST!
    });

    let mut recvd = 0usize;
    let mut saw_fin = false;
    let mut sent_bogus = false;
    let mut acked_8192 = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !saw_fin {
        let mut ph = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), app_rx.read_exact(&mut ph))
            .await
            .expect("timed out reading ipstack packets")
            .unwrap();
        let plen = u16::from_be_bytes([ph[2], ph[3]]) as usize;
        let mut pkt = vec![0u8; plen];
        pkt[..4].copy_from_slice(&ph);
        app_rx.read_exact(&mut pkt[4..]).await.unwrap();
        verify_ipv4_tcp_checksums(&pkt);

        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let tcp_off = ((pkt[ihl + 12] >> 4) as usize) * 4;
        let flags = pkt[ihl + 13];
        assert_eq!(flags & 0x04, 0, "spurious RST emitted during graceful close! flags=0x{flags:02x}");
        let payload_len = plen - ihl - tcp_off;
        let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
        let seg_end = seq.wrapping_sub(server_isn + 1) as usize + payload_len;
        if payload_len > 0 {
            recvd = recvd.max(seg_end);
        }

        if !sent_bogus {
            sent_bogus = true;
            // Non-ACK segment with ack=0 (must not clear inflight)
            let mut non_ack = build_ack_pkt(src, sport, dst, dport, client_isn + 1, 0);
            non_ack[33] = 0x08; // PSH only, ACK=0
            let tc = tcp_checksum(src, dst, &non_ack[20..]);
            non_ack[36..38].copy_from_slice(&tc.to_be_bytes());
            pkt_tx.send(non_ack).unwrap();
        }
        if flags & 0x01 != 0 {
            saw_fin = true;
            // Send final ACK|FIN from peer -> transitions cleanly to TimeWait -> Closed.
            let mut fin_ack = build_ack_pkt(
                src,
                sport,
                dst,
                dport,
                client_isn + 1,
                server_isn + 1 + recvd as u32 + 1,
            );
            fin_ack[33] = 0x11; // ACK|FIN
            let tc = tcp_checksum(src, dst, &fin_ack[20..]);
            fin_ack[36..38].copy_from_slice(&tc.to_be_bytes());
            pkt_tx.send(fin_ack).unwrap();
            break;
        }
        if recvd >= 8192 && !acked_8192 {
            acked_8192 = true;
            pkt_tx
                .send(build_ack_pkt(
                    src,
                    sport,
                    dst,
                    dport,
                    client_isn + 1,
                    server_isn + 1 + recvd as u32,
                ))
                .unwrap();
        }
    }
    assert!(saw_fin, "expected graceful FIN without spurious RST");
    assert_eq!(recvd, 8192);
    srv_task.await.unwrap();
    // Wait past two_msl and immediately reuse the same 4-tuple to confirm clean recreation
    tokio::time::sleep(Duration::from_millis(160)).await;
    pkt_tx
        .send(build_win_syn_pkt(src, sport, dst, dport, client_isn + 10_000))
        .unwrap();
    let IpStackStream::Tcp(_reused) =
        tokio::time::timeout(Duration::from_secs(2), stack.accept())
            .await
            .expect("reused 4-tuple accept timed out")
            .unwrap()
    else {
        panic!("expected tcp on reused tuple");
    };
    drop(_reused);
    drop(stack);
    drop(pkt_tx);
    tokio::time::sleep(Duration::from_millis(120)).await;
    println!("[Gate 12] ipstack checksums, Windows SYN, ACK guard, and graceful FinWait1 drop verified");
}

/// Gate 13: DPI forged `10.10.34.35` DNS injection must NOT abort waiting for the real DNS reply
/// on the same socket, and `probe_adapter_conga` must never probe gateway (no 1ms fake healthy).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dpi_dns_injection_waits_for_real_reply_and_conga_no_gateway() {
    use qati::egress::probe_adapter_conga;
    use qati::vpn::forward_dns_query_resilient;

    let dns_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_addr = dns_srv.local_addr().unwrap();

    // Mock DNS server: sends poisoned `10.10.34.35` in 2ms, then authentic `93.184.216.34` in 25ms.
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let Ok((n, peer)) = dns_srv.recv_from(&mut buf).await else {
            return;
        };
        let q = &buf[..n];
        let build_resp = |ip: [u8; 4]| {
            let mut resp = q.to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80;
            resp[6] = 0x00;
            resp[7] = 0x01; // ANCOUNT = 1
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&ip);
            resp
        };
        let _ = dns_srv.send_to(&build_resp([10, 10, 34, 35]), peer).await;
        tokio::time::sleep(Duration::from_millis(25)).await;
        let _ = dns_srv.send_to(&build_resp([93, 184, 216, 34]), peer).await;
    });

    // Build standard A query for example.com
    let mut query = vec![0xAB, 0xCD, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.push(7);
    query.extend_from_slice(b"example");
    query.push(3);
    query.extend_from_slice(b"com");
    query.push(0);
    query.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    query.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN

    let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
    let mut prefs = HashMap::new();
    prefs.insert("LoopDNS".into(), AdapterPref::default());
    sched.sync_adapters(&[mk_adapter("LoopDNS", 0, Ipv4Addr::LOCALHOST, 10)], &prefs);
    let cands = sched.all_links();

    let (resp, _) = tokio::time::timeout(
        Duration::from_secs(2),
        forward_dns_query_resilient(&query, dns_addr, &cands, Duration::from_millis(400)),
    )
    .await
    .expect("DNS forward timed out")
    .expect("forward_dns_query_resilient dropped after DPI sinkhole instead of waiting for real reply!");

    let ips = qati::egress::parse_all_a_responses(&resp, 0xABCD);
    assert_eq!(ips, vec![Ipv4Addr::new(93, 184, 216, 34)]);

    // Also verify dead loopback adapter with gateway = 127.0.0.1 does not fake CONGA health.
    let mut dead_info = mk_adapter("DeadLoop", 0, Ipv4Addr::LOCALHOST, 10);
    dead_info.gateway = Some(Ipv4Addr::LOCALHOST);
    let probe_res = probe_adapter_conga(&dead_info, Duration::from_millis(350)).await;
    assert!(probe_res.is_none(), "offline loopback must return None, got {probe_res:?}");

    println!("[Gate 13] DPI 10.10.34.35 bypassed cleanly; offline CONGA probe returned None");
}

/// Gate 14: Autopilot triggers fast zero-stall `soft_drain` in ~2.0s when raw delta drops to 0
/// (even while 3s EWMA `rx_bps` hasn't decayed yet) & recovers cleanly.
#[test]
fn autopilot_fast_zero_stall_triggers_before_ewma_decays() {
    let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
    let a1 = mk_adapter("WiFi", 40, Ipv4Addr::new(192, 168, 50, 2), 10);
    let a2 = mk_adapter("Phone4G", 41, Ipv4Addr::new(192, 168, 50, 3), 20);
    let mut prefs = HashMap::new();
    prefs.insert("WiFi".into(), AdapterPref::default());
    prefs.insert("Phone4G".into(), AdapterPref::default());
    sched.sync_adapters(&[a1, a2], &prefs);
    let links = sched.all_links();

    // Both adapters start steady beyond the 6s ramp-up window.
    links[0].active_bulk_conns.store(2, Relaxed);
    links[1].active_bulk_conns.store(2, Relaxed);
    for i in 0..28u64 {
        links[0].add_rx_bytes(500_000);
        links[1].add_rx_bytes(500_000);
        sched.tick_metrics(0.25);
        sched.autopilot().tick_at(&links, 0.25, 10_000 + i * 250);
    }
    assert!(!links[1].is_soft_drained(17_000));

    // Phone4G suddenly stalls to 0 bytes/sec for 2.0s (8 ticks); WiFi keeps flowing.
    // Even before the 3s EWMA decays all the way to <16 KB/s, `recent_delta_bps == 0`
    // must trigger soft-drain within 8 ticks (2.0s)!
    for i in 0..8u64 {
        links[0].add_rx_bytes(500_000);
        // Push only 1 tick of zero delta without emptying entire 3s EWMA yet.
        links[1].recent_delta_bps.store(0, Relaxed);
        links[1].rx_bps.store(250_000, Relaxed);
        sched.autopilot().tick_at(&links, 0.25, 20_000 + i * 250);
    }
    assert!(
        links[1].is_soft_drained(22_000),
        "Phone4G raw_delta==0 for 2.0s should soft-drain immediately even with lagging 3s EWMA"
    );
    println!("[Gate 14] Fast 2.0s raw-delta stall detection verified while 3s EWMA was non-zero");
}

/// Gate 15: EngineHandle processes Start -> Stop transitions promptly and increments `transition_seq`
/// without wedging or hanging.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_start_and_stop_transitions_remain_responsive() {
    let cfg = QatiConfig {
        output_mode: qati::config::OutputMode::ProxyOnly,
        proxy_port: 0,
        set_system_proxy: false,
        diagnostic_log: false,
        ..QatiConfig::default()
    };

    let handle = qati::engine::EngineHandle::spawn_with_options(cfg, false, false);
    let mut prefs = HashMap::new();
    prefs.insert("LoopStopTest".into(), AdapterPref::default());
    handle.scheduler().sync_adapters(
        &[mk_adapter("LoopStopTest", 0, Ipv4Addr::LOCALHOST, 5)],
        &prefs,
    );

    let seq0 = handle.transition_seq();
    let (tx, rx) = tokio::sync::oneshot::channel();
    handle.send(qati::engine::EngineCommand::StartReady(tx));
    let start_res = tokio::time::timeout(Duration::from_secs(3), rx)
        .await
        .expect("StartReady timed out")
        .expect("StartReady channel dropped")
        .expect("StartReady failed");
    assert!(start_res.is_some(), "expected bound proxy address");
    assert!(handle.is_running(), "engine must report running=true after StartReady");
    let seq1 = handle.transition_seq();
    assert!(seq1 > seq0, "expected transition_seq to increment on Start");

    handle.send(qati::engine::EngineCommand::Stop);
    let deadline = Instant::now() + Duration::from_secs(2);
    while handle.is_running() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!handle.is_running(), "engine failed to stop within 2s!");
    assert!(
        handle.transition_seq() > seq1,
        "expected transition_seq to increment on Stop"
    );

    handle.shutdown_blocking();
}
