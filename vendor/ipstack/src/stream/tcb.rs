use super::seqnum::SeqNum;
use crate::packet::SharedPayload;
use etherparse::TcpHeader;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

pub(super) const MAX_UNACK: u32 = 1024 * 16; // 16KB
pub(super) const READ_BUFFER_SIZE: usize = 1024 * 16; // 16KB
pub(super) const MAX_COUNT_FOR_DUP_ACK: usize = 3; // Maximum number of duplicate ACKs before retransmission

/// Retransmission timeout
pub(super) const RTO: std::time::Duration = std::time::Duration::from_secs(1);

/// Maximum count of retransmissions before dropping the packet
pub(super) const MAX_RETRANSMIT_COUNT: usize = 3;

#[derive(Debug, PartialEq, Clone, Copy)]
pub(crate) enum TcpState {
    // Init, /* Since we always act as a server, it starts from `Listen`, so we don't use states Init & SynSent. */
    // SynSent,
    Listen,
    SynReceived,
    Established,
    FinWait1, // act as a client, actively send a farewell packet to the other side, followed with FinWait2, TimeWait, Closed
    FinWait2,
    TimeWait,
    CloseWait, // act as a server, followed with LastAck, Closed
    LastAck,
    Closed,
}

#[derive(Debug, PartialEq, Clone, Copy)]
pub(super) enum PacketType {
    WindowUpdate,
    Invalid,
    RetransmissionRequest,
    NewPacket,
    Ack,
    KeepAlive,
}

/// TCP Control Block
/// - `inflight_packets` is prerepresented bytes stream from upstream application,
///   which have been sent to the lower device but not yet acknowledged.
/// - `unordered_packets` is the bytes stream received from the lower device,
///   which can be acknowledged and extracted by `consume_unordered_packets` method
///   then can be read by upstream application via `Tcp::poll_read` method.
#[derive(Debug, Clone)]
pub(crate) struct Tcb {
    seq: SeqNum,
    ack: SeqNum,
    mtu: u16,
    last_received_ack: SeqNum,
    send_window: u32,
    peer_window_scale: u8,
    local_window_scale: u8,
    state: TcpState,
    inflight_packets: BTreeMap<SeqNum, InflightPacket>,
    inflight_bytes: usize,
    unordered_packets: BTreeMap<SeqNum, Vec<u8>>,
    unordered_bytes: usize,
    queued_read_bytes: Arc<AtomicUsize>,
    low_window_advertised: bool,
    duplicate_ack_count: usize,
    duplicate_ack_count_helper: SeqNum,
    max_unacked_bytes: u32,
    read_buffer_size: usize,
    max_count_for_dup_ack: usize,
    rto: std::time::Duration,
    max_retransmit_count: usize,
    last_fast_retransmit: Option<(SeqNum, std::time::Instant)>,
    fin_pending: bool,
    fin_seq: Option<SeqNum>,
}

impl Tcb {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        ack: SeqNum,
        mtu: u16,
        max_unacked_bytes: u32,
        read_buffer_size: usize,
        max_count_for_dup_ack: usize,
        rto: std::time::Duration,
        max_retransmit_count: usize,
        queued_read_bytes: Arc<AtomicUsize>,
    ) -> Tcb {
        #[cfg(debug_assertions)]
        let seq = 100;
        #[cfg(not(debug_assertions))]
        let seq = rand::RngExt::random::<u32>(&mut rand::rng());
        Tcb {
            seq: seq.into(),
            ack,
            mtu,
            last_received_ack: seq.into(),
            send_window: u16::MAX as u32,
            peer_window_scale: 0,
            local_window_scale: 0,
            state: TcpState::Listen,
            inflight_packets: BTreeMap::new(),
            inflight_bytes: 0,
            unordered_packets: BTreeMap::new(),
            unordered_bytes: 0,
            queued_read_bytes,
            low_window_advertised: false,
            duplicate_ack_count: 0,
            duplicate_ack_count_helper: seq.into(),
            max_unacked_bytes,
            read_buffer_size,
            max_count_for_dup_ack,
            rto,
            max_retransmit_count,
            last_fast_retransmit: None,
            fin_pending: false,
            fin_seq: None,
        }
    }

    pub fn calculate_payload_max_len(&self, ip_header_size: usize, tcp_header_size: usize) -> usize {
        let send_window = self.get_send_window() as usize;
        let mtu = self.get_mtu() as usize;
        std::cmp::min(send_window, mtu.saturating_sub(ip_header_size + tcp_header_size))
    }

    /// Maximum payload size bounded only by MTU (used for retransmissions / probes so
    /// a transient zero send window never truncates an already-committed segment to 0 bytes).
    pub fn calculate_mtu_payload_max_len(&self, ip_header_size: usize, tcp_header_size: usize) -> usize {
        (self.get_mtu() as usize).saturating_sub(ip_header_size + tcp_header_size)
    }

    pub(super) fn set_fin_pending(&mut self, pending: bool) {
        self.fin_pending = pending;
    }

    pub(super) fn is_fin_pending(&self) -> bool {
        self.fin_pending
    }

    pub(super) fn set_fin_seq(&mut self, seq: SeqNum) {
        self.fin_seq = Some(seq);
    }

    #[allow(dead_code)]
    pub(super) fn get_fin_seq(&self) -> Option<SeqNum> {
        self.fin_seq
    }

    pub(super) fn mark_advertised_window(&mut self, avail_bytes: usize) {
        if avail_bytes < (self.read_buffer_size / 8).max(self.mtu as usize * 2) {
            self.low_window_advertised = true;
        } else if avail_bytes >= self.read_buffer_size / 2 {
            self.low_window_advertised = false;
        }
    }

    pub(super) fn should_send_window_update(&mut self) -> bool {
        if !self.low_window_advertised {
            return false;
        }
        let avail = self.get_available_read_buffer_size();
        if avail >= (self.read_buffer_size / 4).max(self.mtu as usize * 4) {
            self.low_window_advertised = false;
            true
        } else {
            false
        }
    }

    pub(super) fn set_window_scales(&mut self, peer_scale: u8, local_scale: u8) {
        self.peer_window_scale = peer_scale.min(14);
        self.local_window_scale = local_scale.min(14);
    }

    pub(super) fn peer_window_scale(&self) -> u8 {
        self.peer_window_scale
    }

    pub(super) fn local_window_scale(&self) -> u8 {
        self.local_window_scale
    }

    pub fn update_duplicate_ack_count(&mut self, rcvd_ack: SeqNum) {
        // If the received rcvd_ack is the same as duplicate_ack_count_helper and not all data has been acknowledged (rcvd_ack < self.seq), increment the count.
        if rcvd_ack == self.duplicate_ack_count_helper && rcvd_ack < self.seq {
            self.duplicate_ack_count = self.duplicate_ack_count.saturating_add(1);
        } else {
            self.duplicate_ack_count_helper = rcvd_ack;
            self.duplicate_ack_count = 0; // reset duplicate ACK count
        }
    }

    pub fn is_duplicate_ack_count_exceeded(&self) -> bool {
        self.duplicate_ack_count >= self.max_count_for_dup_ack
    }

    pub(super) fn add_unordered_packet(&mut self, mut seq: SeqNum, mut buf: Vec<u8>) {
        if buf.is_empty() {
            return;
        }
        // Trim any already-acknowledged prefix (handles partial-overlap retransmits).
        if seq < self.ack {
            let overlap = self.ack.distance(seq) as usize;
            if overlap >= buf.len() {
                return;
            }
            buf.drain(..overlap);
            seq = self.ack;
        }
        if let Some(existing) = self.unordered_packets.get(&seq) {
            if existing.len() >= buf.len() {
                return;
            }
            self.unordered_bytes = self.unordered_bytes.saturating_sub(existing.len());
        }
        self.unordered_bytes = self.unordered_bytes.saturating_add(buf.len());
        self.unordered_packets.insert(seq, buf);
    }
    pub(super) fn get_available_read_buffer_size(&self) -> usize {
        let queued = self.queued_read_bytes.load(Ordering::Relaxed);
        let used = self.unordered_bytes.saturating_add(queued);
        self.read_buffer_size.saturating_sub(used)
    }
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn get_unordered_packets_total_len(&self) -> usize {
        self.unordered_bytes
    }

    pub(super) fn consume_unordered_packets(&mut self, max_bytes: usize) -> Option<Vec<u8>> {
        let mut data = Vec::new();
        let mut remaining_bytes = max_bytes;

        while remaining_bytes > 0 {
            let Some((&seq, _)) = self.unordered_packets.first_key_value() else {
                break;
            };
            if seq > self.ack {
                break; // gap before next segment
            }

            let mut payload = self.unordered_packets.remove(&seq).unwrap();
            self.unordered_bytes = self.unordered_bytes.saturating_sub(payload.len());

            // Trim overlap if a coalesced retransmission already advanced `self.ack` past `seq`.
            if seq < self.ack {
                let overlap = self.ack.distance(seq) as usize;
                if overlap >= payload.len() {
                    continue;
                }
                payload.drain(..overlap);
            }

            let payload_len = payload.len();
            if payload_len <= remaining_bytes {
                if data.is_empty() {
                    data = payload;
                } else {
                    data.extend_from_slice(&payload);
                }
                self.ack += payload_len as u32;
                remaining_bytes -= payload_len;
            } else {
                let remaining_payload = payload.split_off(remaining_bytes);
                if data.is_empty() {
                    data = payload;
                } else {
                    data.extend_from_slice(&payload);
                }
                self.ack += remaining_bytes as u32;
                self.add_unordered_packet(self.ack, remaining_payload);
                break;
            }
        }

        if data.is_empty() { None } else { Some(data) }
    }

    pub(super) fn increase_seq(&mut self) {
        self.seq += 1;
    }
    pub(super) fn get_seq(&self) -> SeqNum {
        self.seq
    }
    pub(super) fn increase_ack(&mut self) {
        self.ack += 1;
    }
    pub(super) fn get_ack(&self) -> SeqNum {
        self.ack
    }
    pub(super) fn get_mtu(&self) -> u16 {
        self.mtu
    }
    pub(super) fn get_last_received_ack(&self) -> SeqNum {
        self.last_received_ack
    }
    pub(super) fn change_state(&mut self, state: TcpState) {
        self.state = state;
    }
    pub(super) fn get_state(&self) -> TcpState {
        self.state
    }
    pub(super) fn update_send_window(&mut self, window: u32) {
        self.send_window = window;
    }
    pub(super) fn get_send_window(&self) -> u32 {
        self.send_window
    }
    pub(super) fn get_recv_window_scaled(&self) -> u16 {
        let scaled = self.get_available_read_buffer_size() >> self.local_window_scale;
        scaled.min(u16::MAX as usize) as u16
    }
    // #[inline(always)]
    // pub(super) fn buffer_size(&self, payload_len: u16) -> u16 {
    //     match MAX_UNACK - self.inflight_packets.len() as u32 {
    //         // b if b.saturating_sub(payload_len as u32 + 64) != 0 => payload_len,
    //         // b if b < 128 && b >= 4 => (b / 2) as u16,
    //         // b if b < 4 => b as u16,
    //         // b => (b - 64) as u16,
    //         b if b >= payload_len as u32 * 2 && b > 0 => payload_len,
    //         b if b < 4 => b as u16,
    //         b => (b / 2) as u16,
    //     }
    // }

    pub(super) fn check_pkt_type(
        &self,
        tcp_header: &TcpHeader,
        payload: &[u8],
        scaled_win: u32,
    ) -> PacketType {
        let rcvd_ack = SeqNum(tcp_header.acknowledgment_number);
        let rcvd_seq = SeqNum(tcp_header.sequence_number);
        let len = payload.len();
        let res = if rcvd_ack > self.seq {
            PacketType::Invalid
        } else {
            match rcvd_ack.cmp(&self.get_last_received_ack()) {
                std::cmp::Ordering::Less => PacketType::Invalid,
                std::cmp::Ordering::Equal => {
                    if self.ack - 1 == rcvd_seq && payload.len() <= 1 {
                        PacketType::KeepAlive
                    } else if !payload.is_empty() {
                        PacketType::NewPacket
                    } else if scaled_win <= self.get_send_window()
                        && self.seq != rcvd_ack
                        && self.is_duplicate_ack_count_exceeded()
                    {
                        PacketType::RetransmissionRequest
                    } else {
                        PacketType::WindowUpdate
                    }
                }
                std::cmp::Ordering::Greater => {
                    if payload.is_empty() {
                        PacketType::Ack
                    } else {
                        PacketType::NewPacket
                    }
                }
            }
        };
        #[rustfmt::skip]
        log::trace!("received {{ ack = {:08X?}, seq = {:08X?}, window = {scaled_win} }}, self {{ ack = {:08X?}, seq = {:08X?}, send_window = {} }}, len = {len}, {res:?}", rcvd_ack.0, rcvd_seq.0, self.ack.0, self.seq.0, self.get_send_window());
        res
    }

    pub(super) fn add_inflight_packet(&mut self, buf: SharedPayload) -> std::io::Result<()> {
        if buf.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Empty payload"));
        }
        let buf_len = buf.len();
        self.inflight_bytes = self.inflight_bytes.saturating_add(buf_len);
        self.inflight_packets.insert(self.seq, InflightPacket::new(self.seq, buf, self.rto));
        self.seq += buf_len as u32;
        Ok(())
    }

    pub(super) fn update_last_received_ack(&mut self, ack: SeqNum) {
        if ack > self.last_received_ack {
            self.last_fast_retransmit = None;
        }
        self.last_received_ack = ack;
    }

    pub(crate) fn should_fast_retransmit(&mut self, seq: SeqNum) -> bool {
        let now = std::time::Instant::now();
        if let Some((prev_seq, prev_ts)) = self.last_fast_retransmit {
            if prev_seq == seq && now.duration_since(prev_ts) < Duration::from_millis(80) {
                return false;
            }
        }
        self.last_fast_retransmit = Some((seq, now));
        true
    }

    /// O(1) amortized cumulative/partial ACK removal from the front of `inflight_packets`.
    pub(crate) fn update_inflight_packet_queue(&mut self, ack: SeqNum) {
        while let Some((&seq, _)) = self.inflight_packets.first_key_value() {
            if ack <= seq {
                break;
            }
            let mut pkt = self.inflight_packets.remove(&seq).unwrap();
            let pkt_len = pkt.payload.len();
            let end_seq = pkt.seq + pkt_len as u32;
            if ack >= end_seq {
                self.inflight_bytes = self.inflight_bytes.saturating_sub(pkt_len);
            } else {
                let distance = ack.distance(pkt.seq) as usize;
                pkt.payload.advance(distance);
                pkt.seq = ack;
                self.inflight_bytes = self.inflight_bytes.saturating_sub(distance);
                self.inflight_packets.insert(ack, pkt);
                break;
            }
        }
    }

    pub(crate) fn find_inflight_packet(&self, seq: SeqNum) -> Option<&InflightPacket> {
        self.inflight_packets.get(&seq)
    }

    /// Bounded RTO retransmit: retransmits at most 4 oldest timed-out segments per tick
    /// (preventing a 4 MB retransmission flood while still recovering multi-packet drops
    /// promptly). Never kills the connection while `send_window == 0` (handled by ZWP).
    #[must_use]
    pub(crate) fn collect_timed_out_inflight_packets(&mut self) -> (Vec<InflightPacket>, bool) {
        const MAX_RTO_BURST: usize = 4;
        if self.send_window == 0 || self.inflight_packets.is_empty() {
            return (Vec::new(), false);
        }
        let mut out = Vec::with_capacity(MAX_RTO_BURST);
        for packet in self.inflight_packets.values_mut() {
            if !packet.is_timed_out() {
                continue;
            }
            if packet.retransmit_count >= self.max_retransmit_count {
                log::warn!("Packet with seq {:?} reached max retransmit count, aborting connection", packet.seq);
                self.inflight_packets.clear();
                self.inflight_bytes = 0;
                return (Vec::new(), true);
            }
            packet.retransmit_count += 1;
            packet.retransmit_timeout = (packet.retransmit_timeout * 2).min(Duration::from_secs(1));
            packet.send_time = std::time::Instant::now();
            out.push(packet.clone());
            if out.len() >= MAX_RTO_BURST {
                break;
            }
        }
        (out, false)
    }

    pub(crate) fn has_inflight_packets(&self) -> bool {
        !self.inflight_packets.is_empty()
    }

    #[allow(dead_code)]
    pub(crate) fn get_inflight_packets_total_len(&self) -> usize {
        self.inflight_bytes
    }

    #[allow(dead_code)]
    pub(crate) fn get_all_inflight_packets(&self) -> Vec<&InflightPacket> {
        self.inflight_packets.values().collect::<Vec<_>>()
    }

    pub fn get_available_send_window(&self) -> usize {
        let inflight = self.seq.distance(self.get_last_received_ack());
        let limit = self.max_unacked_bytes.min(self.get_send_window());
        limit.saturating_sub(inflight) as usize
    }

    #[allow(dead_code)]
    pub fn is_send_buffer_full(&self) -> bool {
        self.seq.distance(self.get_last_received_ack()) >= self.max_unacked_bytes.min(self.get_send_window())
    }
}

#[derive(Debug, Clone)]
pub struct InflightPacket {
    pub seq: SeqNum,
    pub payload: SharedPayload,
    pub send_time: std::time::Instant,
    pub retransmit_count: usize,
    pub retransmit_timeout: std::time::Duration, // current retransmission timeout
}

impl InflightPacket {
    fn new(seq: SeqNum, payload: SharedPayload, rto: Duration) -> Self {
        Self {
            seq,
            payload,
            send_time: std::time::Instant::now(),
            retransmit_count: 0,
            retransmit_timeout: rto,
        }
    }
    #[allow(dead_code)]
    pub(crate) fn contains_seq_num(&self, seq: SeqNum) -> bool {
        self.seq <= seq && seq < self.seq + self.payload.len() as u32
    }
    pub(crate) fn is_timed_out(&self) -> bool {
        self.send_time.elapsed() >= self.retransmit_timeout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tcb(ack: u32) -> Tcb {
        Tcb::new(
            SeqNum(ack),
            1500,
            MAX_UNACK,
            READ_BUFFER_SIZE,
            MAX_COUNT_FOR_DUP_ACK,
            RTO,
            MAX_RETRANSMIT_COUNT,
            Arc::new(AtomicUsize::new(0)),
        )
    }

    #[test]
    fn test_in_flight_packet() {
        let p = InflightPacket::new((u32::MAX - 1).into(), SharedPayload::from_vec(vec![10, 20, 30, 40, 50]), RTO);

        assert!(p.contains_seq_num((u32::MAX - 1).into()));
        assert!(p.contains_seq_num(u32::MAX.into()));
        assert!(p.contains_seq_num(0.into()));
        assert!(p.contains_seq_num(1.into()));
        assert!(p.contains_seq_num(2.into()));

        assert!(!p.contains_seq_num(3.into()));
    }

    #[test]
    fn test_get_unordered_packets_with_max_bytes() {
        let mut tcb = mk_tcb(1000);

        // insert 3 consecutive packets
        tcb.add_unordered_packet(SeqNum(1000), vec![1; 500]); // seq=1000, len=500
        tcb.add_unordered_packet(SeqNum(1500), vec![2; 500]); // seq=1500, len=500
        tcb.add_unordered_packet(SeqNum(2000), vec![3; 500]); // seq=2000, len=500

        // test 1: extract up to 700 bytes
        let data = tcb.consume_unordered_packets(700).unwrap();
        assert_eq!(data.len(), 700); // extract 500 + 200
        assert_eq!(data[..500], vec![1; 500]); // the first packet
        assert_eq!(data[500..700], vec![2; 200]); // the first 200 bytes of the second packet
        assert_eq!(tcb.ack, SeqNum(1700)); // ack increased by 700
        assert_eq!(tcb.unordered_packets.len(), 2); // remaining two packets
        assert_eq!(tcb.unordered_packets.get(&SeqNum(1700)).unwrap().len(), 300);
        assert_eq!(tcb.unordered_packets.get(&SeqNum(2000)).unwrap().len(), 500);

        // test 2: extract up to 800 bytes
        let data = tcb.consume_unordered_packets(800).unwrap();
        assert_eq!(data.len(), 800);
        assert_eq!(data[..300], vec![2; 300]);
        assert_eq!(data[300..800], vec![3; 500]);
        assert_eq!(tcb.ack, SeqNum(2500));
        assert_eq!(tcb.unordered_packets.len(), 0);
        assert_eq!(tcb.unordered_bytes, 0);

        // test 3: no data to extract
        let data = tcb.consume_unordered_packets(1000);
        assert!(data.is_none());
    }

    #[test]
    fn test_overlapping_coalesced_retransmit_does_not_deadlock() {
        let mut tcb = mk_tcb(1000);
        tcb.add_unordered_packet(SeqNum(1500), vec![2; 500]); // out-of-order
        tcb.add_unordered_packet(SeqNum(1000), vec![1; 1000]); // coalesced overlap covering 1000..2000
        tcb.add_unordered_packet(SeqNum(2000), vec![3; 500]); // next contiguous segment
        let data = tcb.consume_unordered_packets(4096).unwrap();
        assert_eq!(data.len(), 1500);
        assert_eq!(tcb.ack, SeqNum(2500));
        assert!(tcb.unordered_packets.is_empty());
        assert_eq!(tcb.unordered_bytes, 0);
    }

    #[test]
    fn test_update_inflight_packet_queue() {
        let mut tcb = mk_tcb(1000);
        tcb.seq = SeqNum(100);

        tcb.add_inflight_packet(SharedPayload::from_vec(vec![1; 500])).unwrap();
        tcb.add_inflight_packet(SharedPayload::from_vec(vec![2; 500])).unwrap();
        tcb.add_inflight_packet(SharedPayload::from_vec(vec![3; 500])).unwrap();

        tcb.update_inflight_packet_queue(SeqNum(800));
        assert_eq!(tcb.inflight_packets.len(), 2);
        let first_packet = tcb.inflight_packets.first_key_value().unwrap().1;
        assert_eq!(first_packet.seq, SeqNum(800));
        assert_eq!(first_packet.payload.len(), 300);
        assert_eq!(tcb.inflight_bytes, 800);

        tcb.update_inflight_packet_queue(SeqNum(2000));
        assert_eq!(tcb.inflight_packets.len(), 0);
        assert_eq!(tcb.inflight_bytes, 0);
    }

    #[test]
    fn test_update_inflight_packet_queue_cumulative_ack() {
        let mut tcb = mk_tcb(1000);
        tcb.seq = SeqNum(1000);

        tcb.add_inflight_packet(SharedPayload::from_vec(vec![1; 500])).unwrap();
        tcb.add_inflight_packet(SharedPayload::from_vec(vec![2; 500])).unwrap();
        tcb.add_inflight_packet(SharedPayload::from_vec(vec![3; 500])).unwrap();

        tcb.update_inflight_packet_queue(SeqNum(2500));
        assert_eq!(tcb.inflight_packets.len(), 0);
        assert_eq!(tcb.inflight_bytes, 0);
    }
}
