use proptest::prelude::*;
use qati::autopilot::pearson_correlation;
use qati::config::QatiConfig;
use qati::egress::{build_a_query, extract_http_host, extract_tls_sni, parse_all_a_responses};
use qati::proxy::{parse_host_port, parse_socks5_udp_packet};
use qati::range_split::{
    compute_chunk_range, compute_total_chunks, parse_content_range_bytes, parse_http_resp_head,
    parse_splittable_http_get, rewrite_response_header_connection_close,
};
use qati::vpn::{split_tls_client_hello, synthesize_empty_aaaa_reply};
use std::collections::VecDeque;

#[cfg(feature = "gui")]
#[test]
fn nice_peak_bps_handles_non_finite_and_extremes() {
    use qati::ui::chart::nice_peak_bps;
    for v in [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        -1.0,
        0.0,
        1.0,
        f32::MAX,
    ] {
        let p = nice_peak_bps(v);
        assert!(p.is_finite(), "non-finite peak for input {v}: {p}");
        assert!(p >= 1024.0 * 1024.0, "below floor for {v}: {p}");
    }
}

proptest! {
    #[test]
    fn compute_chunk_range_exact_partition_and_u64_max_safety(
        chunk0 in 0u64..=1_000_000,
        extra in 1u64..=2_000_000,
        chunk_size in 1usize..=65_536,
    ) {
        let total = chunk0 + extra;
        let count = compute_total_chunks(chunk0, total, chunk_size).unwrap();
        prop_assert!(count >= 1);

        let mut covered = chunk0;
        for idx in 0..count {
            let (start, end) = compute_chunk_range(chunk0, total, chunk_size, idx).unwrap();
            prop_assert_eq!(start, covered);
            prop_assert!(start <= end);
            prop_assert!(end < total);
            covered = end + 1;
        }
        prop_assert_eq!(covered, total);
        prop_assert!(compute_chunk_range(chunk0, total, chunk_size, count).is_none());
    }

    #[test]
    fn compute_chunk_range_near_u64_max_no_overflow(
        rem in 1u64..=100_000,
        chunk_size in 64usize..=65_536,
    ) {
        let total = u64::MAX;
        let chunk0 = total - rem;
        let count = compute_total_chunks(chunk0, total, chunk_size).unwrap();
        let last = compute_chunk_range(chunk0, total, chunk_size, count - 1).unwrap();
        prop_assert_eq!(last.1, total - 1);
    }

    #[test]
    fn dns_aaaa_synthesis_and_wire_parsers_safe(raw in proptest::collection::vec(any::<u8>(), 0..=300)) {
        if let Some(reply) = synthesize_empty_aaaa_reply(&raw) {
            prop_assert!(reply.len() >= 12);
            prop_assert_eq!(&reply[0..2], &raw[0..2]); // TxID echoed
            prop_assert_eq!(reply[2] & 0x80, 0x80); // QR=1
            prop_assert_eq!(reply[3] & 0x0F, 0); // NOERROR
            prop_assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 0); // ANCOUNT=0
        }
        let _ = parse_all_a_responses(&raw, 0x1234);
    }

    #[test]
    fn build_a_query_valid_labels_only(txid in any::<u16>(), label in "[a-z0-9]{1,12}") {
        let host = format!("{label}.example.com");
        let q = build_a_query(txid, &host).expect("valid hostname");
        prop_assert_eq!(u16::from_be_bytes([q[0], q[1]]), txid);
        prop_assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1);
    }

    #[test]
    fn tls_sni_split_and_http_host_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..=400)) {
        if let Some((a, b)) = split_tls_client_hello(&raw) {
            let mut joined = Vec::with_capacity(a.len() + b.len());
            joined.extend_from_slice(a);
            joined.extend_from_slice(b);
            prop_assert!(a.len() >= 6);
            prop_assert_eq!(joined.as_slice(), raw.as_slice());
        }
        let _ = extract_tls_sni(&raw);
        let _ = extract_http_host(&raw);
    }

    #[test]
    fn range_split_http_parsers_safe(raw in proptest::collection::vec(any::<u8>(), 0..=512)) {
        let _ = parse_splittable_http_get(&raw);
        let _ = parse_http_resp_head(&raw);
        let _ = rewrite_response_header_connection_close(&raw);
        if let Ok(s) = std::str::from_utf8(&raw) {
            let _ = parse_content_range_bytes(s);
        }
    }

    #[test]
    fn socks5_udp_and_host_port_invariants(raw in proptest::collection::vec(any::<u8>(), 0..=300)) {
        if let Some((_dst, payload)) = parse_socks5_udp_packet(&raw) {
            prop_assert!(payload.len() <= raw.len());
        }
        if let Ok(s) = std::str::from_utf8(&raw) {
            if let Ok((h, p)) = parse_host_port(s, 443) {
                prop_assert!(!h.is_empty());
                prop_assert!(p >= 1);
            }
        }
    }

    #[test]
    fn config_sanitize_and_whitelist_invariants(
        raw in "\\PC{0,64}",
        port in any::<u16>(),
        race in any::<u64>(),
        conn in any::<u64>(),
        weight in any::<u32>(),
    ) {
        if let Some(norm) = QatiConfig::normalize_whitelist_entry(&raw) {
            prop_assert!(!norm.is_empty());
            prop_assert_ne!(norm.as_str(), ".");
            prop_assert_ne!(norm.as_str(), "..");
            prop_assert!(norm.ends_with(".exe"));
        }
        let mut cfg = QatiConfig {
            proxy_port: port,
            race_delay_ms: race,
            connect_timeout_ms: conn,
            ..Default::default()
        };
        cfg.adapter_prefs.insert(
            "Eth".to_string(),
            qati::config::AdapterPref {
                enabled: true,
                weight,
                is_primary: false,
                data_cap_mb: None,
            },
        );
        cfg.sanitize();
        let once = cfg.clone();
        cfg.sanitize();
        prop_assert_eq!(&cfg, &once);
        prop_assert!(once.proxy_port >= 1);
        prop_assert!((50..=5000).contains(&once.race_delay_ms));
        prop_assert!((500..=30_000).contains(&once.connect_timeout_ms));
        prop_assert!((1..=10).contains(&once.adapter_prefs["Eth"].weight));
    }

    #[test]
    fn pearson_correlation_bounded_and_finite(
        xs in proptest::collection::vec(-1e4f64..1e4f64, 0..=40),
        ys in proptest::collection::vec(-1e4f64..1e4f64, 0..=40),
    ) {
        let a: VecDeque<f64> = xs.into();
        let b: VecDeque<f64> = ys.into();
        let r = pearson_correlation(&a, &b);
        prop_assert!(r.is_finite());
        prop_assert!((-1.0 - 1e-12..=1.0 + 1e-12).contains(&r));
    }
}

#[cfg(feature = "gui")]
proptest! {
    #[test]
    fn nice_peak_bps_always_finite_and_bounded(val in any::<f32>()) {
        use qati::ui::chart::nice_peak_bps;
        let peak = nice_peak_bps(val);
        prop_assert!(peak.is_finite());
        prop_assert!(peak >= 1024.0 * 1024.0);
    }
}

#[test]
fn config_whitelist_edges_and_experimental_flags() {
    use qati::config::{ExperimentalConfig, OutputMode};

    for bad in ["", "   ", ".", "..", ".exe", "foo/", "C:\\dir\\", "/usr/bin/.."] {
        assert_eq!(
            QatiConfig::normalize_whitelist_entry(bad),
            None,
            "expected None for {bad:?}"
        );
    }
    assert_eq!(
        QatiConfig::normalize_whitelist_entry("C:/Apps/Game"),
        Some("game.exe".to_string())
    );

    assert!(OutputMode::VpnWhitelist.uses_vpn() && !OutputMode::VpnWhitelist.uses_proxy());
    assert!(OutputMode::VpnGlobal.uses_vpn() && !OutputMode::VpnGlobal.uses_proxy());
    assert!(!OutputMode::ProxyOnly.uses_vpn() && OutputMode::ProxyOnly.uses_proxy());
    assert!(OutputMode::VpnAndProxy.uses_vpn() && OutputMode::VpnAndProxy.uses_proxy());

    let mut exp = ExperimentalConfig {
        enabled: false,
        turbo_chunking: true,
        cdn_edge_scoring: true,
        tls_hello_split: true,
        parallel_dns_race: true,
    };
    assert!(!exp.use_turbo_chunking());
    assert!(!exp.use_cdn_edge_scoring());
    assert!(!exp.use_tls_hello_split());
    assert!(!exp.use_parallel_dns_race());

    exp.enabled = true;
    assert!(exp.use_turbo_chunking());
    assert!(exp.use_cdn_edge_scoring());
    assert!(exp.use_tls_hello_split());
    assert!(exp.use_parallel_dns_race());

    exp.cdn_edge_scoring = false;
    exp.parallel_dns_race = false;
    assert!(!exp.use_cdn_edge_scoring());
    assert!(!exp.use_parallel_dns_race());
}
