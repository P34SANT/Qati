use qati::adapter::{AdapterInfo, AdapterKind};
use qati::config::{AdapterPref, OutputMode, SchedulerMode};
use qati::egress::PinnedDnsResolver;
use qati::process::{PolicyRouter, ProcessInfo, RoutePolicy};
use qati::scheduler::{ConnGuard, DialGuard, Scheduler};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::thread;

fn mock_adapter(name: &str, if_index: u32, last_octet: u8) -> AdapterInfo {
    AdapterInfo {
        luid: if_index as u64,
        if_index,
        friendly_name: name.to_string(),
        description: name.to_string(),
        ipv4: Ipv4Addr::new(192, 168, 1, last_octet),
        gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
        dns_servers: vec![Ipv4Addr::new(1, 1, 1, 1)],
        link_speed_mbps: 100,
        metric: if_index * 10,
        kind: AdapterKind::UsbTether,
    }
}

#[test]
fn guards_concurrent_acquire_drop_soundness() {
    let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
    let mut prefs = HashMap::new();
    prefs.insert("Sim1".to_string(), AdapterPref::default());
    prefs.insert("Sim2".to_string(), AdapterPref::default());
    sched.sync_adapters(
        &[mock_adapter("Sim1", 10, 10), mock_adapter("Sim2", 11, 11)],
        &prefs,
    );

    let mut handles = Vec::new();
    for _ in 0..4 {
        let s = sched.clone();
        handles.push(thread::spawn(move || {
            for i in 0..8 {
                let (cands, dg) = s.select_candidates_reserved(RoutePolicy::Combine);
                if let Some(link) = cands.first().cloned() {
                    let cg = ConnGuard::acquire(link.clone());
                    if i % 2 == 0 {
                        cg.mark_bulk();
                    }
                    link.add_rx_bytes(1024);
                    drop(cg);
                }
                drop(dg);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    for link in sched.all_links() {
        assert_eq!(link.inflight_dials.load(Relaxed), 0);
        assert_eq!(link.active_conns.load(Relaxed), 0);
        assert_eq!(link.active_bulk_conns.load(Relaxed), 0);
    }
}

#[test]
fn scheduler_and_autopilot_concurrent_release_acquire() {
    let sched = Scheduler::new(SchedulerMode::DeficitByteFair);
    let mut prefs = HashMap::new();
    prefs.insert("SimA".to_string(), AdapterPref::default());
    prefs.insert("SimB".to_string(), AdapterPref::default());
    sched.sync_adapters(
        &[mock_adapter("SimA", 1, 10), mock_adapter("SimB", 2, 11)],
        &prefs,
    );

    let links = sched.all_links();
    let s1 = sched.clone();
    let l1 = links[0].clone();
    let p1 = thread::spawn(move || {
        for rtt in 20u64..40 {
            s1.record_probe_rtt(&l1, rtt);
        }
    });

    let s2 = sched.clone();
    let p2 = thread::spawn(move || {
        let all = s2.all_links();
        for i in 0..16u64 {
            s2.tick_metrics(0.25);
            s2.autopilot().tick_at(&all, 0.25, 20_000 + i * 250);
            let _ = s2.snapshot_adapters();
        }
    });

    p1.join().unwrap();
    p2.join().unwrap();
    let _ = DialGuard::acquire(links[0].clone());
}

#[test]
fn pinned_dns_edge_scores_concurrent_and_bounded() {
    let resolver: Arc<PinnedDnsResolver> = PinnedDnsResolver::new();
    let mut handles = Vec::new();
    for t in 0..4u8 {
        let r = resolver.clone();
        handles.push(thread::spawn(move || {
            for j in 0..64u16 {
                let ip = Ipv4Addr::new(104, 16, t, j as u8);
                r.record_edge_throughput(10, ip, 1_000_000 + (j as u64) * 10_000);
            }
            let _best = r.pick_best_edge(
                10,
                &[Ipv4Addr::new(104, 16, t, 1), Ipv4Addr::new(104, 16, t, 2)],
            );
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn policy_router_decisions() {
    let wl = vec!["steam.exe".to_string(), "aria2c.exe".to_string()];
    let steam = ProcessInfo {
        pid: 100,
        exe_name: "STEAM.EXE".to_string(),
        exe_path: String::new(),
    };
    let chrome = ProcessInfo {
        pid: 101,
        exe_name: "chrome.exe".to_string(),
        exe_path: String::new(),
    };
    let qati_proc = ProcessInfo {
        pid: 102,
        exe_name: "qati.exe".to_string(),
        exe_path: String::new(),
    };
    assert_eq!(
        PolicyRouter::decide(OutputMode::VpnWhitelist, &wl, &[], Some(&steam), 443),
        RoutePolicy::Combine
    );
    assert_eq!(
        PolicyRouter::decide(OutputMode::VpnWhitelist, &wl, &[], Some(&chrome), 443),
        RoutePolicy::BypassPrimary
    );
    assert_eq!(
        PolicyRouter::decide(OutputMode::VpnGlobal, &wl, &[], Some(&chrome), 443),
        RoutePolicy::Combine
    );
    assert_eq!(
        PolicyRouter::decide(OutputMode::VpnGlobal, &wl, &[27015], Some(&steam), 27015),
        RoutePolicy::BypassPrimary
    );
    assert_eq!(
        PolicyRouter::decide(OutputMode::VpnGlobal, &wl, &[], Some(&qati_proc), 443),
        RoutePolicy::DropLoop
    );
}

#[cfg(windows)]
#[test]
fn aligned_mib_parsers_safe_against_malformed_and_valid_buffers() {
    use qati::process::{
        parse_tcp4_table_words, parse_tcp6_table_words, parse_udp4_table_words,
        parse_udp6_table_words,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
        MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    };

    // Empty / undersized buffers never read out of bounds.
    assert!(parse_tcp4_table_words(&[], 0).is_empty());
    assert!(parse_tcp4_table_words(&[u32::MAX as u64], 4).is_empty());
    assert!(parse_tcp6_table_words(&[u32::MAX as u64], 8).is_empty());
    assert!(parse_udp4_table_words(&[u32::MAX as u64], 8).is_empty());
    assert!(parse_udp6_table_words(&[u32::MAX as u64], 8).is_empty());

    // Valid aligned TCP4 buffer with 1 entry + bogus count clamped by valid_bytes.
    let tcp4_off = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let tcp4_bytes = tcp4_off + std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let mut words = vec![0u64; tcp4_bytes.div_ceil(8)];
    unsafe {
        let base = words.as_mut_ptr() as *mut u8;
        std::ptr::write(base.cast::<u32>(), 99u32); // claims 99 rows, buffer only holds 1
        let row = &mut *(base.add(tcp4_off) as *mut MIB_TCPROW_OWNER_PID);
        row.dwState = 5;
        row.dwLocalAddr = u32::from_ne_bytes([127, 0, 0, 1]);
        row.dwLocalPort = 8080u16.to_be() as u32;
        row.dwRemoteAddr = u32::from_ne_bytes([93, 184, 216, 34]);
        row.dwRemotePort = 443u16.to_be() as u32;
        row.dwOwningPid = 4242;
    }
    let parsed_tcp4 = parse_tcp4_table_words(&words, tcp4_bytes);
    assert_eq!(parsed_tcp4.len(), 1);
    assert_eq!(parsed_tcp4[0].0, 8080);
    assert_eq!(parsed_tcp4[0].1, Ipv4Addr::new(127, 0, 0, 1));
    assert_eq!(parsed_tcp4[0].2, Ipv4Addr::new(93, 184, 216, 34));
    assert_eq!(parsed_tcp4[0].3, 443);
    assert_eq!(parsed_tcp4[0].5, 4242);

    // Valid aligned UDP4 buffer.
    let udp4_off = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
    let udp4_bytes = udp4_off + std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    let mut udp4_words = vec![0u64; udp4_bytes.div_ceil(8)];
    unsafe {
        let base = udp4_words.as_mut_ptr() as *mut u8;
        std::ptr::write(base.cast::<u32>(), 1u32);
        let row = &mut *(base.add(udp4_off) as *mut MIB_UDPROW_OWNER_PID);
        row.dwLocalAddr = u32::from_ne_bytes([10, 0, 0, 2]);
        row.dwLocalPort = 5353u16.to_be() as u32;
        row.dwOwningPid = 777;
    }
    let parsed_udp4 = parse_udp4_table_words(&udp4_words, udp4_bytes);
    assert_eq!(parsed_udp4, vec![(5353, Ipv4Addr::new(10, 0, 0, 2), 777)]);

    // Valid aligned TCP6 and UDP6 buffers with IPv4-mapped IPv6 addresses.
    let tcp6_off = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    let tcp6_bytes = tcp6_off + std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    let mut tcp6_words = vec![0u64; tcp6_bytes.div_ceil(8)];
    unsafe {
        let base = tcp6_words.as_mut_ptr() as *mut u8;
        std::ptr::write(base.cast::<u32>(), 1u32);
        let row = &mut *(base.add(tcp6_off) as *mut MIB_TCP6ROW_OWNER_PID);
        row.ucLocalAddr = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 5];
        row.dwLocalPort = 5000u16.to_be() as u32;
        row.ucRemoteAddr = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 1, 1, 1, 1];
        row.dwRemotePort = 443u16.to_be() as u32;
        row.dwState = 5;
        row.dwOwningPid = 9001;
    }
    let parsed_tcp6 = parse_tcp6_table_words(&tcp6_words, tcp6_bytes);
    assert_eq!(parsed_tcp6.len(), 1);
    assert_eq!(parsed_tcp6[0].0, 5000);
    assert_eq!(parsed_tcp6[0].1, Ipv4Addr::new(192, 168, 1, 5));
    assert_eq!(parsed_tcp6[0].5, 9001);

    let udp6_off = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
    let udp6_bytes = udp6_off + std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
    let mut udp6_words = vec![0u64; udp6_bytes.div_ceil(8)];
    unsafe {
        let base = udp6_words.as_mut_ptr() as *mut u8;
        std::ptr::write(base.cast::<u32>(), 1u32);
        let row = &mut *(base.add(udp6_off) as *mut MIB_UDP6ROW_OWNER_PID);
        row.ucLocalAddr = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
        row.dwLocalPort = 9999u16.to_be() as u32;
        row.dwOwningPid = 333;
    }
    let parsed_udp6 = parse_udp6_table_words(&udp6_words, udp6_bytes);
    assert_eq!(parsed_udp6, vec![(9999, Ipv4Addr::LOCALHOST, 333)]);
}
