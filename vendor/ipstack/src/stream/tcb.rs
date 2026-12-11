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
const MAX_OOO_SEGMENTS: usize = 512;

/// Retransmission timeout
pub(super) const RTO: std::time::Duration = std::time::Duration::from_secs(1);

/// Maximum count of retransmissions before dropping the packet
pub(super) const MAX_RETRANSMIT_COUNT: usize = 3;

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum TcpState {
    Listen,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    TimeWait,
    CloseWait,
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

pub struct TcbParams {
    pub ack: SeqNum,
    pub mtu: u16,
    pub peer_mss: usize,
    pub max_unacked_bytes: u32,
    pub read_buffer_size: usize,
    pub max_count_for_dup_ack: usize,
    pub rto: Duration,
    pub max_retransmit_count: usize,
    pub queued_read_bytes: Arc<AtomicUsize>,
}

/// TCP Control Block
#[derive(Debug, Clone)]
pub struct Tcb {
    seq: SeqNum,
    ack: SeqNum,
    mtu: u16,
    peer_mss: usize,
    last_received_ack: SeqNum,
    send_window: u32,
    snd_wl1: SeqNum,
    snd_wl2: SeqNum,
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
    peer_fin_seq: Option<SeqNum>,
    zwp_probes: usize,
    zwp_next_at: Option<std::time::Instant>,
}

impl Tcb {
    pub(super) fn new(params: TcbParams) -> Tcb {
        let seq = rand::RngExt::random::<u32>(&mut rand::rng());
        Self::new_with_isn(params, seq)
    }

    pub fn new_with_isn(params: TcbParams, isn: u32) -> Tcb {
        Tcb {
            seq: isn.into(),
            ack: params.ack,
            mtu: params.mtu,
            peer_mss: params.peer_mss.max(64),
            last_received_ack: isn.into(),
            send_window: u16::MAX as u32,
            snd_wl1: params.ack,
            snd_wl2: isn.into(),
            peer_window_scale: 0,
            local_window_scale: 0,
            state: TcpState::Listen,
            inflight_packets: BTreeMap::new(),
            inflight_bytes: 0,
            unordered_packets: BTreeMap::new(),
            unordered_bytes: 0,
            queued_read_bytes: params.queued_read_bytes,
            low_window_advertised: false,
            duplicate_ack_count: 0,
            duplicate_ack_count_helper: isn.into(),
            max_unacked_bytes: params.max_unacked_bytes,
            read_buffer_size: params.read_buffer_size,
            max_count_for_dup_ack: params.max_count_for_dup_ack,
            rto: params.rto,
            max_retransmit_count: params.max_retransmit_count,
            last_fast_retransmit: None,
            fin_pending: false,
            peer_fin_seq: None,
            zwp_probes: 0,
            zwp_next_at: None,
        }
    }

    pub fn calculate_payload_max_len(&self, ip_header_size: usize, tcp_header_size: usize) -> usize {
        let send_window = self.get_send_window() as usize;
        let mtu_cap = (self.mtu as usize).saturating_sub(ip_header_size + tcp_header_size);
        let mss_cap = mtu_cap.min(self.peer_mss);
        send_window.min(mss_cap)
    }

    /// Maximum payload size bounded by MTU and peer MSS (used for retransmissions / probes).
    pub fn calculate_mtu_payload_max_len(&self, ip_header_size: usize, tcp_header_size: usize) -> usize {
        let mtu_cap = (self.mtu as usize).saturating_sub(ip_header_size + tcp_header_size);
        mtu_cap.min(self.peer_mss)
    }

    pub(super) fn set_fin_pending(&mut self, pending: bool) {
        self.fin_pending = pending;
    }

    pub(super) fn is_fin_pending(&self) -> bool {
        self.fin_pending
    }

    pub(super) fn record_peer_fin_seq(&mut self, end_seq: SeqNum) {
        self.peer_fin_seq = Some(end_seq);
    }

    pub(super) fn peer_fin_reached(&self) -> bool {
        self.peer_fin_seq == Some(self.ack)
    }

    pub(super) fn clear_peer_fin_seq(&mut self) {
        self.peer_fin_seq = None;
    }

    pub(super) fn mark_advertised_window(&mut self, avail_bytes: usize) {
        let low_thresh = (self.read_buffer_size / 8)
            .max(self.mtu as usize * 2)
            .min(self.read_buffer_size / 2);
        if avail_bytes < low_thresh {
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
        let target = (self.read_buffer_size / 4)
            .max(self.mtu as usize * 4)
            .min(self.read_buffer_size / 2)
            .max(1);
        if avail >= target {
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

    pub fn update_duplicate_ack_count(&mut self, rcvd_ack: SeqNum, is_pure_dup_ack: bool) {
        if !is_pure_dup_ack {
            if rcvd_ack.wrapping_gt(self.duplicate_ack_count_helper) {
                self.duplicate_ack_count_helper = rcvd_ack;
                self.duplicate_ack_count = 0;
            }
            return;
        }
        if rcvd_ack == self.duplicate_ack_count_helper && rcvd_ack.wrapping_lt(self.seq) {
            self.duplicate_ack_count = self.duplicate_ack_count.saturating_add(1);
        } else {
            self.duplicate_ack_count_helper = rcvd_ack;
            self.duplicate_ack_count = 0;
        }
    }

    pub fn is_duplicate_ack_count_exceeded(&self) -> bool {
        self.duplicate_ack_count >= self.max_count_for_dup_ack
    }

    pub fn add_unordered_packet(&mut self, mut seq: SeqNum, mut buf: Vec<u8>) {
        if buf.is_empty() {
            return;
        }
        // Trim any already-acknowledged prefix.
        if seq.wrapping_lt(self.ack) {
            let overlap = self.ack.0.wrapping_sub(seq.0) as usize;
            if overlap >= buf.len() {
                return;
            }
            buf.drain(..overlap);
            seq = self.ack;
        }

        // Enforce receive window upper bound so OOO segments never exceed `read_buffer_size`.
        let rcv_cap = self.read_buffer_size.min((1usize << 30) - 1);
        let rel_start = seq.0.wrapping_sub(self.ack.0) as usize;
        if rel_start >= rcv_cap {
            return;
        }
        let max_keep = rcv_cap - rel_start;
        if buf.len() > max_keep {
            buf.truncate(max_keep);
        }
        if buf.is_empty() {
            return;
        }

        // Prevent micro-segment metadata exhaustion from out-of-order 1-byte probes.
        if self.unordered_packets.len() >= MAX_OOO_SEGMENTS && rel_start > 0 {
            return;
        }

        // Maintain pairwise disjoint [start, end) ranges so `unordered_bytes` never double-counts overlaps.
        if let Some((&prev_seq, prev_buf)) = self.unordered_packets.range(..=seq).next_back() {
            let prev_start = prev_seq.0.wrapping_sub(self.ack.0) as usize;
            let prev_end = prev_start + prev_buf.len();
            if prev_end > rel_start {
                let trim_prefix = prev_end - rel_start;
                if trim_prefix >= buf.len() {
                    return;
                }
                buf.drain(..trim_prefix);
                seq += trim_prefix as u32;
            }
        }

        let new_start = seq.0.wrapping_sub(self.ack.0) as usize;
        let new_end = new_start + buf.len();
        let mut to_remove = Vec::new();
        for (&next_seq, next_buf) in self.unordered_packets.range(seq..) {
            let next_start = next_seq.0.wrapping_sub(self.ack.0) as usize;
            if next_start >= new_end {
                break;
            }
            let next_end = next_start + next_buf.len();
            if next_end <= new_end {
                to_remove.push(next_seq);
            } else {
                buf.truncate(next_start - new_start);
                break;
            }
        }
        for k in to_remove {
            if let Some(old) = self.unordered_packets.remove(&k) {
                self.unordered_bytes = self.unordered_bytes.saturating_sub(old.len());
            }
        }
        if buf.is_empty() {
            return;
        }

        self.unordered_bytes = self.unordered_bytes.saturating_add(buf.len());
        self.unordered_packets.insert(seq, buf);
    }

    pub fn get_available_read_buffer_size(&self) -> usize {
        let queued = self.queued_read_bytes.load(Ordering::Relaxed);
        let used = self.unordered_bytes.saturating_add(queued);
        self.read_buffer_size.saturating_sub(used)
    }

    pub fn consume_unordered_packets(&mut self, max_bytes: usize) -> Option<Vec<u8>> {
        let mut data = Vec::new();
        let mut remaining_bytes = max_bytes;

        while remaining_bytes > 0 {
            let Some((&seq, _)) = self.unordered_packets.first_key_value() else {
                break;
            };
            if seq.wrapping_gt(self.ack) {
                break; // gap before next segment
            }

            let Some((_, mut payload)) = self.unordered_packets.pop_first() else {
                break;
            };
            self.unordered_bytes = self.unordered_bytes.saturating_sub(payload.len());

            if seq.wrapping_lt(self.ack) {
                let overlap = self.ack.0.wrapping_sub(seq.0) as usize;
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

    pub fn increase_seq(&mut self) {
        self.seq += 1;
    }
    pub fn get_seq(&self) -> SeqNum {
        self.seq
    }
    pub fn increase_ack(&mut self) {
        self.ack += 1;
    }
    pub fn get_ack(&self) -> SeqNum {
        self.ack
    }
    pub fn get_last_received_ack(&self) -> SeqNum {
        self.last_received_ack
    }
    pub fn unordered_bytes(&self) -> usize {
        self.unordered_bytes
    }
    pub fn inflight_bytes(&self) -> usize {
        self.inflight_bytes
    }
    pub(super) fn change_state(&mut self, state: TcpState) {
        self.state = state;
    }
    pub(super) fn get_state(&self) -> TcpState {
        self.state
    }
    pub(super) fn update_initial_send_window(&mut self, window: u32) {
        self.send_window = window;
        if window > 0 {
            self.zwp_probes = 0;
            self.zwp_next_at = None;
        }
    }
    pub(super) fn update_send_window_checked(&mut self, incoming_seq: SeqNum, incoming_ack: SeqNum, window: u32) {
        if incoming_seq.wrapping_gt(self.snd_wl1)
            || (incoming_seq == self.snd_wl1 && incoming_ack.wrapping_ge(self.snd_wl2))
        {
            self.send_window = window;
            self.snd_wl1 = incoming_seq;
            self.snd_wl2 = incoming_ack;
            if window > 0 {
                self.zwp_probes = 0;
                self.zwp_next_at = None;
            }
        }
    }
    pub(super) fn get_send_window(&self) -> u32 {
        self.send_window
    }
    pub(super) fn get_recv_window_scaled(&self) -> u16 {
        let scaled = self.get_available_read_buffer_size() >> self.local_window_scale;
        scaled.min(u16::MAX as usize) as u16
    }

    pub(super) fn check_pkt_type(
        &self,
        tcp_header: &TcpHeader,
        payload: &[u8],
        scaled_win: u32,
    ) -> PacketType {
        let rcvd_ack = SeqNum(tcp_header.acknowledgment_number);
        let rcvd_seq = SeqNum(tcp_header.sequence_number);
        let len = payload.len();
        let res = if rcvd_ack.wrapping_gt(self.seq) {
            PacketType::Invalid
        } else if rcvd_ack.wrapping_lt(self.get_last_received_ack()) {
            // Stale/reordered ACK: ignore ACK progression in caller, but still deliver payload/FIN.
            if !payload.is_empty() {
                PacketType::NewPacket
            } else {
                PacketType::WindowUpdate
            }
        } else if rcvd_ack == self.get_last_received_ack() {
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
        } else if payload.is_empty() {
            PacketType::Ack
        } else {
            PacketType::NewPacket
        };
        #[rustfmt::skip]
        log::trace!("received {{ ack = {:08X?}, seq = {:08X?}, window = {scaled_win} }}, self {{ ack = {:08X?}, seq = {:08X?}, send_window = {} }}, len = {len}, {res:?}", rcvd_ack.0, rcvd_seq.0, self.ack.0, self.seq.0, self.get_send_window());
        res
    }

    pub fn add_inflight_packet(&mut self, buf: SharedPayload) -> std::io::Result<()> {
        if buf.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Empty payload"));
        }
        let buf_len = buf.len();
        self.inflight_bytes = self.inflight_bytes.saturating_add(buf_len);
        self.inflight_packets.insert(self.seq, InflightPacket::new(self.seq, buf, self.rto));
        self.seq += buf_len as u32;
        Ok(())
    }

    pub fn update_last_received_ack(&mut self, ack: SeqNum) {
        if ack.wrapping_gt(self.last_received_ack) {
            self.last_fast_retransmit = None;
            self.last_received_ack = ack;
        }
    }

    pub(crate) fn should_fast_retransmit(&mut self, seq: SeqNum) -> bool {
        let now = std::time::Instant::now();
        if let Some((prev_seq, prev_ts)) = self.last_fast_retransmit
            && prev_seq == seq
            && now.duration_since(prev_ts) < Duration::from_millis(80)
        {
            return false;
        }
        self.last_fast_retransmit = Some((seq, now));
        true
    }

    pub(crate) fn take_fast_retransmit_packet(&mut self, seq: SeqNum) -> Option<(SeqNum, SharedPayload)> {
        if let Some(packet) = self.inflight_packets.get_mut(&seq) {
            packet.send_time = std::time::Instant::now();
            self.duplicate_ack_count = 0;
            Some((packet.seq, packet.payload.clone()))
        } else {
            None
        }
    }

    /// O(1) amortized cumulative/partial ACK removal from the front of `inflight_packets`.
    pub fn update_inflight_packet_queue(&mut self, ack: SeqNum) {
        let now = std::time::Instant::now();
        while let Some((&seq, _)) = self.inflight_packets.first_key_value() {
            if ack.wrapping_le(seq) {
                break;
            }
            let Some((_, mut pkt)) = self.inflight_packets.pop_first() else {
                break;
            };
            let pkt_len = pkt.payload.len();
            let end_seq = pkt.seq + pkt_len as u32;
            if ack.wrapping_ge(end_seq) {
                self.inflight_bytes = self.inflight_bytes.saturating_sub(pkt_len);
            } else {
                let distance = ack.0.wrapping_sub(pkt.seq.0) as usize;
                pkt.payload.advance(distance);
                pkt.seq = ack;
                pkt.send_time = now;
                pkt.retransmit_count = 0;
                self.inflight_bytes = self.inflight_bytes.saturating_sub(distance);
                self.inflight_packets.insert(ack, pkt);
                break;
            }
        }
    }

    /// Returns a 1-byte zero-window probe `(seq, Option<byte>)` when the persist timer expires,
    /// or `Ok(None)` if not yet due, or `Err(())` if persist retries are exhausted.
    pub(crate) fn poll_zero_window_probe(&mut self, has_blocked_writer: bool) -> Result<Option<(SeqNum, Option<u8>)>, ()> {
        if self.send_window != 0 || (!self.has_inflight_packets() && !has_blocked_writer) {
            self.zwp_probes = 0;
            self.zwp_next_at = None;
            return Ok(None);
        }
        let now = std::time::Instant::now();
        let due = match self.zwp_next_at {
            None => {
                let first_delay = self.rto.max(Duration::from_millis(100));
                self.zwp_next_at = Some(now + first_delay);
                return Ok(None);
            }
            Some(t) => now >= t,
        };
        if !due {
            return Ok(None);
        }
        if self.zwp_probes >= 12 {
            return Err(());
        }
        self.zwp_probes += 1;
        let shift = (self.zwp_probes as u32).min(6);
        let backoff = self
            .rto
            .saturating_mul(1u32 << shift)
            .min(Duration::from_secs(30).max(self.rto));
        self.zwp_next_at = Some(now + backoff);

        if let Some((&seq, pkt)) = self.inflight_packets.first_key_value() {
            let b = pkt.payload.as_slice().first().copied();
            Ok(Some((seq, b)))
        } else {
            Ok(Some((self.last_received_ack - 1, None)))
        }
    }

    /// Bounded RTO retransmit: retransmits at most 4 oldest timed-out segments per tick
    /// while `send_window > 0`. Never kills connection while `send_window == 0` (handled by ZWP).
    #[must_use]
    pub(crate) fn collect_timed_out_inflight_packets(&mut self) -> (Vec<InflightPacket>, bool) {
        const MAX_RTO_BURST: usize = 4;
        if self.send_window == 0 || self.inflight_packets.is_empty() {
            return (Vec::new(), false);
        }
        let max_backoff = Duration::from_secs(60).max(self.rto);
        let now = std::time::Instant::now();
        let mut out = Vec::with_capacity(MAX_RTO_BURST);
        for packet in self.inflight_packets.values_mut() {
            if now.saturating_duration_since(packet.send_time) < packet.retransmit_timeout {
                continue;
            }
            if packet.retransmit_count >= self.max_retransmit_count {
                log::warn!("Packet with seq {:?} reached max retransmit count, aborting connection", packet.seq);
                self.inflight_packets.clear();
                self.inflight_bytes = 0;
                return (Vec::new(), true);
            }
            packet.retransmit_count += 1;
            packet.retransmit_timeout = packet.retransmit_timeout.saturating_mul(2).min(max_backoff);
            packet.send_time = now;
            out.push(packet.clone());
            if out.len() >= MAX_RTO_BURST {
                break;
            }
        }
        (out, false)
    }

    pub fn has_inflight_packets(&self) -> bool {
        !self.inflight_packets.is_empty()
    }

    pub fn get_available_send_window(&self) -> usize {
        let inflight = self.seq.0.wrapping_sub(self.get_last_received_ack().0);
        let limit = self.max_unacked_bytes.min(self.get_send_window());
        limit.saturating_sub(inflight) as usize
    }

    pub fn check_invariants(&self) {
        let sum_ooo: usize = self.unordered_packets.values().map(Vec::len).sum();
        assert_eq!(self.unordered_bytes, sum_ooo);
        assert!(self.unordered_bytes <= self.read_buffer_size);
        let sum_inflight: usize = self.inflight_packets.values().map(|p| p.payload.len()).sum();
        assert_eq!(self.inflight_bytes, sum_inflight);
    }
}

#[derive(Debug, Clone)]
pub struct InflightPacket {
    pub seq: SeqNum,
    pub payload: SharedPayload,
    pub send_time: std::time::Instant,
    pub retransmit_count: usize,
    pub retransmit_timeout: std::time::Duration,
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

    #[cfg(test)]
    pub(crate) fn contains_seq_num(&self, seq: SeqNum) -> bool {
        let len = self.payload.len() as u32;
        seq.in_window(self.seq, len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tcb(ack: u32) -> Tcb {
        Tcb::new_with_isn(
            TcbParams {
                ack: SeqNum(ack),
                mtu: 1500,
                peer_mss: 1460,
                max_unacked_bytes: MAX_UNACK,
                read_buffer_size: READ_BUFFER_SIZE,
                max_count_for_dup_ack: MAX_COUNT_FOR_DUP_ACK,
                rto: RTO,
                max_retransmit_count: MAX_RETRANSMIT_COUNT,
                queued_read_bytes: Arc::new(AtomicUsize::new(0)),
            },
            100,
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

        tcb.add_unordered_packet(SeqNum(1000), vec![1; 500]);
        tcb.add_unordered_packet(SeqNum(1500), vec![2; 500]);
        tcb.add_unordered_packet(SeqNum(2000), vec![3; 500]);

        let data = tcb.consume_unordered_packets(700).unwrap();
        assert_eq!(data.len(), 700);
        assert_eq!(data[..500], vec![1; 500]);
        assert_eq!(data[500..700], vec![2; 200]);
        assert_eq!(tcb.ack, SeqNum(1700));
        assert_eq!(tcb.unordered_packets.len(), 2);
        assert_eq!(tcb.unordered_packets.get(&SeqNum(1700)).unwrap().len(), 300);
        assert_eq!(tcb.unordered_packets.get(&SeqNum(2000)).unwrap().len(), 500);

        let data = tcb.consume_unordered_packets(800).unwrap();
        assert_eq!(data.len(), 800);
        assert_eq!(data[..300], vec![2; 300]);
        assert_eq!(data[300..800], vec![3; 500]);
        assert_eq!(tcb.ack, SeqNum(2500));
        assert_eq!(tcb.unordered_packets.len(), 0);
        assert_eq!(tcb.unordered_bytes, 0);

        let data = tcb.consume_unordered_packets(1000);
        assert!(data.is_none());
    }

    #[test]
    fn test_overlapping_coalesced_retransmit_does_not_deadlock() {
        let mut tcb = mk_tcb(1000);
        tcb.add_unordered_packet(SeqNum(1500), vec![2; 500]);
        tcb.add_unordered_packet(SeqNum(1000), vec![1; 1000]);
        tcb.add_unordered_packet(SeqNum(2000), vec![3; 500]);
        assert_eq!(tcb.unordered_bytes, 1500);
        let data = tcb.consume_unordered_packets(4096).unwrap();
        assert_eq!(data.len(), 1500);
        assert_eq!(tcb.ack, SeqNum(2500));
        assert!(tcb.unordered_packets.is_empty());
        assert_eq!(tcb.unordered_bytes, 0);
    }

    #[test]
    fn test_out_of_window_ooo_is_dropped_and_overlap_deduplicated() {
        let mut tcb = mk_tcb(1000);
        tcb.add_unordered_packet(SeqNum(1000 + READ_BUFFER_SIZE as u32 + 100), vec![9; 500]);
        assert_eq!(tcb.unordered_bytes, 0);

        tcb.add_unordered_packet(SeqNum(1200), vec![1; 400]); // [1200, 1600)
        tcb.add_unordered_packet(SeqNum(1400), vec![2; 400]); // partial tail overlap -> [1600, 1800)
        tcb.check_invariants();
        assert_eq!(tcb.unordered_bytes, 600);
        assert_eq!(tcb.get_available_read_buffer_size(), READ_BUFFER_SIZE - 600);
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

    #[test]
    fn test_window_update_threshold_never_deadlocks_on_small_buffer() {
        let mut tcb = mk_tcb(1000); // default READ_BUFFER_SIZE == 16384, mtu*4 == 6000; test even smaller buffer!
        tcb.read_buffer_size = 2048;
        tcb.mtu = 1500;
        tcb.mark_advertised_window(0);
        assert!(tcb.low_window_advertised);
        assert!(tcb.should_send_window_update());
    }
}
