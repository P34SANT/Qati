use ipstack::qa::{NetworkPacket, SeqNum, SharedPayload, Tcb, TcbParams};
use ipstack::IpStackError;
use std::sync::{atomic::AtomicUsize, Arc};
use std::thread;
use std::time::Duration;

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn error_is_send_sync_under_miri() {
    assert_send_sync::<IpStackError>();
    let e = IpStackError::SendError("test channel closed".to_string());
    let _msg = e.to_string();
}

#[test]
fn shared_payload_concurrent_clones_and_slicing() {
    let original: Vec<u8> = (0..256u16).map(|i| (i & 0xFF) as u8).collect();
    let root = SharedPayload::from_vec(original.clone());

    let mut handles = Vec::new();
    for tid in 0..4usize {
        let mut slice = root.clone();
        let expected_src = original.clone();
        handles.push(thread::spawn(move || {
            let offset = tid * 16;
            slice.advance(offset);
            slice.truncate(64);
            assert_eq!(slice.len(), 64);
            assert_eq!(slice.as_slice(), &expected_src[offset..offset + 64]);
            slice.advance(1000);
            assert!(slice.is_empty());
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(root.as_slice(), original.as_slice());
}

#[test]
fn seqnum_edge_values() {
    let a = SeqNum(0x7FFF_FFFF);
    let b = SeqNum(0x8000_0000);
    assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
    assert_eq!(a.distance(b), 1);

    let antipode = SeqNum(0);
    let opposite = SeqNum(0x8000_0000);
    assert_eq!(antipode.cmp(&opposite), opposite.cmp(&antipode).reverse());
    assert_eq!(antipode.distance(opposite), 0x8000_0000);

    let wrap = SeqNum(u32::MAX - 4);
    assert!(wrap.wrapping_lt(wrap + 8));
    assert!((wrap + 3).in_window(wrap, 8));
}

#[test]
fn tcb_ooo_and_inflight_state_machine_under_miri() {
    let ack0 = u32::MAX - 10;
    let isn0 = u32::MAX - 12;
    let mut tcb = Tcb::new_with_isn(
        TcbParams {
            ack: SeqNum(ack0),
            mtu: 1500,
            peer_mss: 1460,
            max_unacked_bytes: 8192,
            read_buffer_size: 4096,
            max_count_for_dup_ack: 3,
            rto: Duration::from_millis(250),
            max_retransmit_count: 3,
            queued_read_bytes: Arc::new(AtomicUsize::new(0)),
        },
        isn0,
    );

    // Out-of-order segments wrapping past u32::MAX with overlaps.
    tcb.add_unordered_packet(SeqNum(ack0) + 6, b"ghijkl".to_vec());
    tcb.add_unordered_packet(SeqNum(ack0) + 2, b"cdefgh".to_vec());
    tcb.add_unordered_packet(SeqNum(ack0), b"abc".to_vec());
    tcb.check_invariants();

    let first = tcb.consume_unordered_packets(5).unwrap();
    assert_eq!(first, b"abcde");
    let second = tcb.consume_unordered_packets(32).unwrap();
    assert_eq!(second, b"fghijkl");
    assert_eq!(tcb.get_ack(), SeqNum(ack0) + 12);
    tcb.check_invariants();

    // Inflight partial + cumulative ACKs wrapping across u32::MAX.
    tcb.add_inflight_packet(SharedPayload::from_slice(b"01234567")).unwrap();
    tcb.add_inflight_packet(SharedPayload::from_slice(b"89ABCDEF")).unwrap();
    tcb.check_invariants();
    assert_eq!(tcb.inflight_bytes(), 16);

    let ack1 = SeqNum(isn0) + 10;
    tcb.update_last_received_ack(ack1);
    tcb.update_inflight_packet_queue(ack1);
    tcb.check_invariants();
    assert_eq!(tcb.inflight_bytes(), 6);

    let ack2 = SeqNum(isn0) + 16;
    tcb.update_last_received_ack(ack2);
    tcb.update_inflight_packet_queue(ack2);
    tcb.check_invariants();
    assert!(!tcb.has_inflight_packets());
    assert_eq!(tcb.inflight_bytes(), 0);
}

#[test]
fn network_packet_malformed_inputs() {
    assert!(NetworkPacket::parse(&[]).is_err());
    assert!(NetworkPacket::parse(&[0x45, 0x00, 0x00, 0x14]).is_err());
    assert!(NetworkPacket::parse(&[0x60; 24]).is_err());
    assert!(NetworkPacket::parse(&[0xFF; 64]).is_err());
}
