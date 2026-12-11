use ipstack::qa::{NetworkPacket, SeqNum, SharedPayload, Tcb, TcbParams};
use proptest::prelude::*;
use std::sync::{atomic::AtomicUsize, Arc};
use std::time::Duration;

fn mk_tcb(ack: u32, isn: u32, read_buf: usize) -> Tcb {
    Tcb::new_with_isn(
        TcbParams {
            ack: SeqNum(ack),
            mtu: 1500,
            peer_mss: 1460,
            max_unacked_bytes: 64 * 1024,
            read_buffer_size: read_buf,
            max_count_for_dup_ack: 3,
            rto: Duration::from_millis(500),
            max_retransmit_count: 3,
            queued_read_bytes: Arc::new(AtomicUsize::new(0)),
        },
        isn,
    )
}

#[inline]
fn stream_byte(seq: SeqNum) -> u8 {
    (seq.0.wrapping_mul(2_654_435_761) >> 24) as u8
}

proptest! {
    #[test]
    fn seqnum_ord_antisymmetry_and_distance(a in any::<u32>(), b in any::<u32>()) {
        let sa = SeqNum(a);
        let sb = SeqNum(b);
        prop_assert_eq!(sa.cmp(&sb), sb.cmp(&sa).reverse());
        prop_assert_eq!(sa.distance(sb), sb.distance(sa));
        prop_assert!(sa.distance(sb) <= 0x8000_0000);
        prop_assert!(!sa.wrapping_lt(sa));
        prop_assert!(!sa.wrapping_gt(sa));
        prop_assert!(sa.wrapping_le(sa));
        prop_assert!(sa.wrapping_ge(sa));
        if a != b {
            let diff = a.wrapping_sub(b);
            if diff != 0x8000_0000 {
                prop_assert_eq!(sa.wrapping_lt(sb), !sa.wrapping_gt(sb));
                prop_assert_eq!(sa.wrapping_lt(sb), sa < sb);
            }
        }
    }

    #[test]
    fn seqnum_arithmetic_and_conversions(a in any::<u32>(), b in any::<u32>()) {
        let mut sa = SeqNum(a);
        let sb = SeqNum(b);
        prop_assert_eq!(u32::from(sa), a);
        prop_assert_eq!(usize::from(sa), a as usize);
        prop_assert_eq!(format!("{sa}"), a.to_string());
        prop_assert!(sa == a);
        if a != b {
            prop_assert!(sa != b);
            prop_assert_eq!(sa.partial_cmp(&b), Some(sa.cmp(&sb)));
        }
        prop_assert_eq!(sa + sb, SeqNum(a.wrapping_add(b)));
        prop_assert_eq!(sa - sb, SeqNum(a.wrapping_sub(b)));
        prop_assert_eq!(sa - b, SeqNum(a.wrapping_sub(b)));
        sa += sb;
        prop_assert_eq!(sa, SeqNum(a.wrapping_add(b)));
        sa -= sb;
        prop_assert_eq!(sa, SeqNum(a));
        sa -= b;
        prop_assert_eq!(sa, SeqNum(a.wrapping_sub(b)));

        prop_assert_eq!(SeqNum::try_from(a as usize).ok(), Some(SeqNum(a)));
        prop_assert_eq!(
            SeqNum::try_from(u32::MAX as usize).ok(),
            Some(SeqNum(u32::MAX))
        );
        prop_assert!(SeqNum::try_from(u32::MAX as usize + 1).is_err());
    }

    #[test]
    fn seqnum_wraparound_window_invariants(
        base in (u32::MAX - 512)..=u32::MAX,
        offset in 0u32..1024,
        win in 0u32..1024,
    ) {
        let seq = SeqNum(base) + offset;
        prop_assert_eq!(seq.in_window(SeqNum(base), win), offset < win);
        if offset > 0 && offset < 0x8000_0000 {
            prop_assert!(SeqNum(base).wrapping_lt(seq));
            prop_assert!(seq.wrapping_gt(SeqNum(base)));
        }
    }

    #[test]
    fn shared_payload_advance_truncate_oracle(
        data in proptest::collection::vec(any::<u8>(), 0..=256),
        adv1 in 0usize..=300,
        trunc in 0usize..=300,
        adv2 in 0usize..=300,
    ) {
        let mut sp = SharedPayload::from_slice(&data);
        sp.advance(adv1);
        let s1 = adv1.min(data.len());
        prop_assert_eq!(sp.as_slice(), &data[s1..]);

        sp.truncate(trunc);
        let e1 = (s1 + trunc).min(data.len());
        prop_assert_eq!(sp.as_slice(), &data[s1..e1]);

        sp.advance(adv2);
        let s2 = (s1 + adv2).min(e1);
        prop_assert_eq!(sp.as_slice(), &data[s2..e1]);
        prop_assert_eq!(sp.is_empty(), s2 == e1);
    }

    #[test]
    fn tcb_ooo_reassembly_wraparound_oracle(
        base_ack in (u32::MAX - 400)..=u32::MAX,
        ops in proptest::collection::vec((0u16..1500, 0usize..128, 1usize..512), 1..40),
    ) {
        const READ_CAP: usize = 2048;
        let mut tcb = mk_tcb(base_ack, 1000, READ_CAP);
        let mut delivered = Vec::new();
        let start_ack = SeqNum(base_ack);

        for (rel_off, len, consume_cap) in ops {
            let seg_seq = start_ack + rel_off as u32;
            let payload: Vec<u8> = (0..len).map(|i| stream_byte(seg_seq + i as u32)).collect();
            tcb.add_unordered_packet(seg_seq, payload);
            tcb.check_invariants();

            if let Some(chunk) = tcb.consume_unordered_packets(consume_cap) {
                delivered.extend_from_slice(&chunk);
            }
            tcb.check_invariants();
        }

        // Drain any contiguous prefix remaining at start_ack + delivered.len()
        while let Some(chunk) = tcb.consume_unordered_packets(READ_CAP) {
            delivered.extend_from_slice(&chunk);
            tcb.check_invariants();
        }

        prop_assert_eq!(tcb.get_ack(), start_ack + delivered.len() as u32);
        for (i, &b) in delivered.iter().enumerate() {
            prop_assert_eq!(b, stream_byte(start_ack + i as u32));
        }
    }

    #[test]
    fn tcb_inflight_partial_cumulative_ack_oracle(
        isn in (u32::MAX - 200)..=u32::MAX,
        segs in proptest::collection::vec(1usize..128, 1..20),
        acks in proptest::collection::vec(0u16..2048, 1..20),
    ) {
        let mut tcb = mk_tcb(5000, isn, 4096);
        let mut total_sent = 0usize;
        for len in segs {
            let seq = tcb.get_seq();
            let payload: Vec<u8> = (0..len).map(|i| stream_byte(seq + i as u32)).collect();
            tcb.add_inflight_packet(SharedPayload::from_vec(payload)).unwrap();
            total_sent += len;
            tcb.check_invariants();
        }

        let mut max_acked = 0usize;
        for rel_ack in acks {
            let clamped = (rel_ack as usize).min(total_sent);
            if clamped > max_acked {
                max_acked = clamped;
                let ack_seq = SeqNum(isn) + (max_acked as u32);
                tcb.update_last_received_ack(ack_seq);
                tcb.update_inflight_packet_queue(ack_seq);
                tcb.check_invariants();
            }
            prop_assert_eq!(tcb.inflight_bytes(), total_sent - max_acked);
        }
    }

    #[test]
    fn network_packet_parse_never_panics(raw in proptest::collection::vec(any::<u8>(), 0..=512)) {
        let _ = NetworkPacket::parse(&raw);
    }
}
