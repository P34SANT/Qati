use crate::proxy::{parse_host_port, parse_socks5_udp_packet};
use crate::range_split::{compute_chunk_range, compute_total_chunks};

#[kani::proof]
fn proof_compute_chunk_range_bounds() {
    let chunk0: u64 = kani::any();
    let total_len: u64 = kani::any();
    let chunk_size: usize = kani::any();
    let idx: usize = kani::any();
    if let Some((start, end)) = compute_chunk_range(chunk0, total_len, chunk_size, idx) {
        assert!(chunk_size > 0);
        assert!(chunk0 < total_len);
        assert!(start >= chunk0);
        assert!(start <= end);
        assert!(end < total_len);
        assert!(end - start < chunk_size as u64);
    }
    if let Some(total) = compute_total_chunks(chunk0, total_len, chunk_size) {
        if total > 0 && idx < total && (chunk_size as u64).checked_mul(idx as u64).is_some() {
            assert!(compute_chunk_range(chunk0, total_len, chunk_size, idx).is_some());
        }
    }
}

#[kani::proof]
#[kani::unwind(18)]
fn proof_parse_host_port_nonzero_and_bounded() {
    let raw: [u8; 16] = kani::any();
    let default_port: u16 = kani::any();
    if let Ok(s) = std::str::from_utf8(&raw) {
        if let Ok((host, port)) = parse_host_port(s, default_port) {
            assert!(!host.trim().is_empty());
            assert!(port >= 1);
            assert!(default_port >= 1);
        }
    }
}

#[kani::proof]
#[kani::unwind(24)]
fn proof_socks5_udp_packet_bounds() {
    let pkt: [u8; 20] = kani::any();
    if let Some((_target, payload)) = parse_socks5_udp_packet(&pkt) {
        assert!(payload.len() <= pkt.len());
    }
}

#[cfg(windows)]
#[kani::proof]
#[kani::unwind(10)]
fn proof_process_mib_table_bounds() {
    let words: [u64; 8] = kani::any();
    let valid_bytes: usize = kani::any();
    let rows_tcp = crate::process::parse_tcp4_table_words(&words, valid_bytes);
    let rows_udp = crate::process::parse_udp4_table_words(&words, valid_bytes);
    assert!(rows_tcp.len() <= 8);
    assert!(rows_udp.len() <= 8);
}
