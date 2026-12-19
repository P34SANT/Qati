use crate::scheduler::{now_ms, LinkState};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering::{Acquire, Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const ISP_BLOCK_TTL: Duration = Duration::from_secs(90);
const DEST_OK_TTL: Duration = Duration::from_secs(120);
const RAMP_UP_GRACE_MS: u64 = 6_000;
const SBD_WINDOW_SAMPLES: usize = 40;
const SBD_MIN_SAMPLES: usize = 12;
const SBD_CORR_THRESHOLD: f64 = 0.72;
const STALL_TRIGGER_TICKS: u32 = 8; // 2.0s @ 250ms (using raw delta so stalls catch fast)
const DECAY_TRIGGER_TICKS: u32 = 32; // 8s @ 250ms sustained below 45% of stale peak
const SINGLE_STREAM_HINT_TICKS: u32 = 16; // 4s @ 250ms
const MIN_BULK_CAP: usize = 4;
const DEFAULT_BULK_CAP: usize = 6;
const MAX_BULK_CAP: usize = 16;
const SOFT_DRAIN_MS: u64 = 4_000;
const MAX_CACHE_ENTRIES: usize = 2048;

type TrackKey = (u64, String);

fn track_key(link: &LinkState) -> TrackKey {
    (link.info.luid, link.info.friendly_name.clone())
}

#[derive(Debug)]
struct AdapterTrack {
    if_index: u32,
    burst_started_ms: Option<u64>,
    bps_samples: VecDeque<u64>,
    last_probe_seq: u64,
    last_probe_rtt: u64,
    probe_rtt_deltas: VecDeque<(u64, f64)>,
    stall_ticks: u32,
    zero_delta_ticks: u32,
    low_util_ticks: u32,
    eval_ticks: u32,
    bloat_backoff_cooldown: u32,
    last_eval_bps: u64,
    backoff_level: u32,
    distinct_fail_ips: HashSet<Ipv4Addr>,
    distinct_fail_window_start: Instant,
    is_ramping: bool,
    shared_bottleneck: bool,
}

impl Default for AdapterTrack {
    fn default() -> Self {
        Self {
            if_index: 0,
            burst_started_ms: None,
            bps_samples: VecDeque::with_capacity(16),
            last_probe_seq: 0,
            last_probe_rtt: 0,
            probe_rtt_deltas: VecDeque::with_capacity(SBD_WINDOW_SAMPLES),
            stall_ticks: 0,
            zero_delta_ticks: 0,
            low_util_ticks: 0,
            eval_ticks: 0,
            bloat_backoff_cooldown: 0,
            last_eval_bps: 0,
            backoff_level: 0,
            distinct_fail_ips: HashSet::new(),
            distinct_fail_window_start: Instant::now(),
            is_ramping: false,
            shared_bottleneck: false,
        }
    }
}

/// Closed-loop Auto-Behavioral Bottleneck Engine ("Qati Autopilot").
pub struct Autopilot {
    /// `(if_index, dst_ip) -> blocked_at` when an adapter failed a destination that
    /// another adapter successfully reached (ISP/carrier-specific block).
    isp_blocks: RwLock<HashMap<(u32, Ipv4Addr), Instant>>,
    /// `dst_ip -> (winning_if_index, ts)` proving destination reachability.
    dest_reachable: RwLock<HashMap<Ipv4Addr, (u32, Instant)>>,
    /// Per-adapter `(luid, friendly_name)` behavioral state updated on the 250ms telemetry tick.
    tracks: Mutex<HashMap<TrackKey, AdapterTrack>>,
    /// Consecutive ticks where 2+ enabled adapters exist but only 1 bulk stream is active.
    single_stream_ticks: Mutex<u32>,
    /// Latest concise 1-line diagnosis for the UI (`None` when healthy/idle).
    diagnosis: RwLock<Option<String>>,
}

impl Default for Autopilot {
    fn default() -> Self {
        Self {
            isp_blocks: RwLock::new(HashMap::new()),
            dest_reachable: RwLock::new(HashMap::new()),
            tracks: Mutex::new(HashMap::new()),
            single_stream_ticks: Mutex::new(0),
            diagnosis: RwLock::new(None),
        }
    }
}

impl Autopilot {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn diagnosis(&self) -> Option<String> {
        self.diagnosis.read().ok().and_then(|g| g.clone())
    }

    pub fn reset(&self) {
        if let Ok(mut g) = self.isp_blocks.write() {
            g.clear();
        }
        if let Ok(mut g) = self.dest_reachable.write() {
            g.clear();
        }
        if let Ok(mut g) = self.tracks.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.single_stream_ticks.lock() {
            *g = 0;
        }
        if let Ok(mut g) = self.diagnosis.write() {
            *g = None;
        }
    }

    /// Returns true if `(if_index, dst_ip)` is currently remembered as ISP-blocked on this adapter.
    pub fn is_dest_blocked_on_adapter(&self, if_index: u32, dst_ip: Ipv4Addr) -> bool {
        if if_index == 0 {
            return false;
        }
        if let Ok(g) = self.isp_blocks.read() {
            if let Some(&ts) = g.get(&(if_index, dst_ip)) {
                return ts.elapsed() < ISP_BLOCK_TTL;
            }
        }
        false
    }

    /// Purges cached ISP-block entries and stale backoff state when an adapter's IP/route changes.
    pub fn clear_adapter(&self, if_index: u32) {
        if if_index == 0 {
            return;
        }
        if let Ok(mut g) = self.isp_blocks.write() {
            g.retain(|&(idx, _), _| idx != if_index);
        }
        if let Ok(mut g) = self.tracks.lock() {
            for tr in g.values_mut() {
                if tr.if_index == if_index {
                    tr.backoff_level = 0;
                    tr.distinct_fail_ips.clear();
                    tr.stall_ticks = 0;
                    tr.zero_delta_ticks = 0;
                    tr.low_util_ticks = 0;
                }
            }
        }
    }

    /// Reorders `candidates` so adapters known to be ISP-blocked for `dst_ip` move to the back
    /// (preserving fallback if all adapters are blocked, while eliminating stagger delay).
    pub fn prioritize_for_destination(
        &self,
        mut candidates: Vec<Arc<LinkState>>,
        dst_ip: Ipv4Addr,
    ) -> Vec<Arc<LinkState>> {
        if candidates.len() <= 1 {
            return candidates;
        }
        let Ok(g) = self.isp_blocks.read() else {
            return candidates;
        };
        if g.is_empty() {
            return candidates;
        }
        let mut clean = Vec::with_capacity(candidates.len());
        let mut blocked = Vec::new();
        for c in candidates.drain(..) {
            let is_blocked = c.info.if_index != 0
                && g.get(&(c.info.if_index, dst_ip))
                    .is_some_and(|ts| ts.elapsed() < ISP_BLOCK_TTL);
            if is_blocked {
                blocked.push(c);
            } else {
                clean.push(c);
            }
        }
        clean.extend(blocked);
        clean
    }

    /// Records a successful TCP connection to `dst_ip` over `link`.
    /// Resets adapter backoff and clears any stale ISP-block entry for `(link, dst_ip)`.
    pub fn record_dest_success(&self, link: &LinkState, dst_ip: Ipv4Addr) {
        let if_idx = link.info.if_index;
        let key = track_key(link);
        link.consecutive_fails.store(0, Relaxed);
        link.cooldown_until_ms.store(0, Relaxed);
        if let Ok(mut g) = self.tracks.lock() {
            let tr = g.entry(key).or_default();
            tr.if_index = if_idx;
            tr.backoff_level = 0;
            tr.distinct_fail_ips.clear();
        }
        if if_idx != 0 {
            if let Ok(mut g) = self.isp_blocks.write() {
                g.remove(&(if_idx, dst_ip));
            }
            if let Ok(mut g) = self.dest_reachable.write() {
                if g.len() >= MAX_CACHE_ENTRIES {
                    g.retain(|_, (_, ts)| ts.elapsed() < DEST_OK_TTL);
                    if g.len() >= MAX_CACHE_ENTRIES {
                        g.clear();
                    }
                }
                g.insert(dst_ip, (if_idx, Instant::now()));
            }
        }
    }

    pub fn record_dial_failure(
        &self,
        link: &LinkState,
        dst_ip: Ipv4Addr,
        proven_reachable_elsewhere: bool,
        all_adapters_failed: bool,
    ) {
        if all_adapters_failed && !proven_reachable_elsewhere {
            // Destination fault: do NOT bench healthy adapters.
            return;
        }

        let if_idx = link.info.if_index;
        let now = now_ms();
        let sibling_reached = proven_reachable_elsewhere
            || (if_idx != 0
                && self.dest_reachable.read().ok().is_some_and(|g| {
                    g.get(&dst_ip)
                        .is_some_and(|&(other_if, ts)| other_if != if_idx && ts.elapsed() < DEST_OK_TTL)
                }));

        if sibling_reached && if_idx != 0 {
            if let Ok(mut g) = self.isp_blocks.write() {
                if g.len() >= MAX_CACHE_ENTRIES {
                    g.retain(|_, ts| ts.elapsed() < ISP_BLOCK_TTL);
                    if g.len() >= MAX_CACHE_ENTRIES {
                        g.clear();
                    }
                }
                g.insert((if_idx, dst_ip), Instant::now());
            }
            // If CONGA probe succeeded recently (< 10s), this SIM is healthy and the destination
            // is simply ISP-filtered — remember the per-destination block without globally benching the SIM!
            let last_probe = link.last_probe_ok_ms.load(Relaxed);
            if last_probe > 0 && now.saturating_sub(last_probe) < 10_000 {
                return;
            }
        }

        // Only bench an adapter if it fails multiple *distinct* destinations within 20s.
        let key = track_key(link);
        let should_cooldown = if let Ok(mut g) = self.tracks.lock() {
            let tr = g.entry(key).or_default();
            tr.if_index = if_idx;
            if tr.distinct_fail_window_start.elapsed() > Duration::from_secs(20) {
                tr.distinct_fail_ips.clear();
                tr.distinct_fail_window_start = Instant::now();
            }
            tr.distinct_fail_ips.insert(dst_ip);
            let threshold = 3;
            if tr.distinct_fail_ips.len() >= threshold {
                tr.backoff_level = (tr.backoff_level + 1).min(3);
                let cooldown_ms = match tr.backoff_level {
                    1 => 2_000,
                    2 => 4_000,
                    _ => 8_000,
                };
                tr.distinct_fail_ips.clear();
                Some(cooldown_ms)
            } else {
                None
            }
        } else {
            None
        };

        if let Some(ms) = should_cooldown {
            link.consecutive_fails.fetch_add(1, Relaxed);
            link.cooldown_until_ms.store(now + ms, Relaxed);
        }
    }

    /// Records a failed background health probe. Never benches an adapter that is actively
    /// moving >16 KB/s of live user traffic (proving the link is up even if probes are filtered).
    pub fn record_probe_failure(&self, link: &LinkState) {
        let live_bps = link.rx_bps.load(Relaxed) + link.tx_bps.load(Relaxed);
        if live_bps > 16 * 1024 {
            return;
        }
        let fails = link.consecutive_fails.fetch_add(1, Relaxed) + 1;
        if fails >= 2 {
            let key = track_key(link);
            let cooldown_ms = if let Ok(mut g) = self.tracks.lock() {
                let tr = g.entry(key).or_default();
                tr.if_index = link.info.if_index;
                tr.backoff_level = (tr.backoff_level + 1).min(3);
                match tr.backoff_level {
                    1 => 2_000,
                    2 => 4_000,
                    _ => 8_000,
                }
            } else {
                4_000
            };
            link.cooldown_until_ms.store(now_ms() + cooldown_ms, Relaxed);
        }
    }

    /// Returns true while the adapter is inside its gradual cellular ramp-up window
    /// (first 6s of a burst, or throughput actively climbing >15% over 2 seconds).
    pub fn is_ramping_up(&self, if_index: u32) -> bool {
        self.tracks
            .lock()
            .ok()
            .map(|g| g.values().any(|t| t.if_index == if_index && t.is_ramping))
            .unwrap_or(false)
    }

    /// Dynamic Happy Eyeballs stagger delay calibrated from the candidate's live RTT.
    pub fn recommended_stagger(&self, link: &LinkState, max_race_delay: Duration) -> Duration {
        let rtt = link.probe_ewma_rtt_ms.load(Relaxed);
        let base_rtt = if rtt > 0 {
            rtt
        } else {
            link.ewma_rtt_ms.load(Relaxed).max(40)
        };
        let target_ms = ((base_rtt as f64) * 1.45).round() as u64;
        let max_ms = max_race_delay.as_millis().max(60) as u64;
        Duration::from_millis(target_ms.clamp(55, max_ms))
    }

    /// Adaptive HTTP Range-Split chunk size sized to ~0.75s of the adapter's live capacity
    /// so slow 4G links pull smaller chunks while fast Wi-Fi pulls larger chunks.
    pub fn recommended_chunk_size(&self, link: &LinkState, turbo: bool) -> usize {
        let bw = link.btlbw_bps.load(Relaxed).max(link.rx_bps.load(Relaxed));
        let secs = if turbo { 0.45 } else { 0.75 };
        let raw = ((bw as f64) * secs) as usize;
        // Round to 64 KB increments for clean alignment.
        let aligned = (raw / (64 * 1024)) * (64 * 1024);
        if turbo {
            aligned.clamp(256 * 1024, 1024 * 1024)
        } else {
            aligned.clamp(256 * 1024, 2 * 1024 * 1024)
        }
    }

    /// 250 ms closed-loop behavioral tick:
    /// 1. Tracks cellular ramp-up state (burst grace + positive slope detection).
    /// 2. Decays stale `btlbw_bps` peaks ONLY after ramp-up completes.
    /// 3. Hill-climbs `target_bulk_cap` (AIMD) per adapter.
    /// 4. Detects stalls and applies soft-drain when sibling adapters are flowing.
    /// 5. Runs RFC 8382-style Shared-Bottleneck Detection (SBD) across active adapters.
    /// 6. Updates the concise 1-line UI bottleneck diagnosis.
    pub fn tick(&self, links: &[Arc<LinkState>], elapsed_secs: f64) {
        self.tick_at(links, elapsed_secs, now_ms());
    }

    pub fn tick_at(&self, links: &[Arc<LinkState>], _elapsed_secs: f64, now: u64) {
        let Ok(mut tracks) = self.tracks.lock() else {
            return;
        };

        // Prune tracks for adapters that are no longer present (avoid unbounded HashMap growth).
        if tracks.len() > links.len() + 8 {
            let live_keys: HashSet<TrackKey> = links.iter().map(|l| track_key(l)).collect();
            tracks.retain(|k, _| live_keys.contains(k));
        }

        let enabled_healthy: Vec<&Arc<LinkState>> = links
            .iter()
            .filter(|l| l.enabled.load(Relaxed) && !l.is_cap_reached())
            .collect();

        let is_live_flowing = |l: &&Arc<LinkState>| -> bool {
            let smooth = l.rx_bps.load(Relaxed).saturating_add(l.tx_bps.load(Relaxed));
            let raw = l.recent_delta_bps.load(Relaxed);
            if raw != u64::MAX {
                raw >= 128 * 1024 && smooth >= 256 * 1024
            } else {
                smooth >= 256 * 1024
            }
        };

        let mut any_ramping = false;
        let mut congested_name: Option<String> = None;
        let mut stalled_name: Option<String> = None;

        for link in &enabled_healthy {
            let sibling_flowing = enabled_healthy
                .iter()
                .any(|other| !Arc::ptr_eq(other, link) && is_live_flowing(other));
            let min_other_bloat = enabled_healthy
                .iter()
                .filter(|other| !Arc::ptr_eq(other, link))
                .map(|other| other.bloat_ratio())
                .reduce(f64::min);
            let key = track_key(link);
            let tr = tracks.entry(key).or_default();
            tr.if_index = link.info.if_index;

            let rx_bps = link.rx_bps.load(Relaxed);
            let tx_bps = link.tx_bps.load(Relaxed);
            let total_bps = rx_bps.saturating_add(tx_bps);
            let raw_delta = link.recent_delta_bps.load(Relaxed);
            let bulk = link.active_bulk_conns.load(Relaxed);
            let bloat = link.bloat_ratio();
            let probe_seq = link.probe_seq.load(Acquire);
            let probe_rtt = link.probe_ewma_rtt_ms.load(Relaxed);

            // 1. Update rolling 4s total_bps samples (16 x 250ms) and burst timer.
            if tr.bps_samples.len() >= 16 {
                tr.bps_samples.pop_front();
            }
            tr.bps_samples.push_back(total_bps);

            if bulk > 0 || total_bps >= 32 * 1024 {
                if tr.burst_started_ms.is_none() {
                    tr.burst_started_ms = Some(now);
                }
            } else {
                tr.burst_started_ms = None;
                tr.stall_ticks = 0;
                tr.zero_delta_ticks = 0;
                tr.low_util_ticks = 0;
                tr.eval_ticks = 0;
                tr.bloat_backoff_cooldown = 0;
                tr.is_ramping = false;
                tr.shared_bottleneck = false;
                tr.probe_rtt_deltas.clear();
                tr.last_probe_rtt = probe_rtt;
                tr.last_probe_seq = probe_seq;
                link.target_bulk_cap.store(DEFAULT_BULK_CAP, Relaxed);
                link.shared_bottleneck.store(false, Relaxed);
                link.ramping_up.store(false, Relaxed);
                continue;
            }

            // Record probe RTT *first-difference* ONLY when a new probe arrives (prevents 6x
            // oversampling of 1.5s probes and avoids false SBD on simultaneous download starts).
            if probe_rtt > 0 && (probe_seq != tr.last_probe_seq || probe_rtt != tr.last_probe_rtt) {
                if tr.last_probe_rtt > 0 {
                    let delta = (probe_rtt as f64) - (tr.last_probe_rtt as f64);
                    if tr.probe_rtt_deltas.len() >= SBD_WINDOW_SAMPLES {
                        tr.probe_rtt_deltas.pop_front();
                    }
                    tr.probe_rtt_deltas.push_back((now, delta));
                }
                tr.last_probe_rtt = probe_rtt;
                tr.last_probe_seq = probe_seq;
            }

            // Track consecutive dead-zero ticks even during burst grace so a hard SIM drop
            // inside the first 6s isn't masked by `ramping = true`.
            // Note: `u64::MAX` is the pre-first-tick sentinel used in unit tests without `tick_metrics`.
            let effective_instant_bps = if raw_delta != u64::MAX { raw_delta } else { total_bps };
            if bulk > 0 && effective_instant_bps < 8 * 1024 {
                tr.zero_delta_ticks = tr.zero_delta_ticks.saturating_add(1);
            } else {
                tr.zero_delta_ticks = 0;
            }

            // 2. Cellular gradual ramp-up detection (both download and upload):
            //    Protected if burst age < 6s OR throughput climbed >= 15% over the last 2s,
            //    UNLESS the link has been completely dead (<8 KB/s) for 2s straight.
            let burst_age = now.saturating_sub(tr.burst_started_ms.unwrap_or(now));
            let positive_slope = if tr.bps_samples.len() >= 12 {
                let len = tr.bps_samples.len();
                let older_avg: u64 = tr.bps_samples.iter().skip(len - 12).take(4).sum::<u64>() / 4;
                let recent_avg: u64 = tr.bps_samples.iter().skip(len - 4).take(4).sum::<u64>() / 4;
                recent_avg > 32 * 1024
                    && recent_avg > (older_avg.saturating_mul(115) / 100) + 24 * 1024
            } else {
                burst_age < RAMP_UP_GRACE_MS
            };

            let dead_stall = tr.zero_delta_ticks >= STALL_TRIGGER_TICKS;
            let ramping = !dead_stall && (burst_age < RAMP_UP_GRACE_MS || positive_slope);
            tr.is_ramping = ramping;
            link.ramping_up.store(ramping, Relaxed);
            if ramping && total_bps >= 32 * 1024 {
                any_ramping = true;
            }

            // 3. Fast Stall Watchdog (~2.0s via raw_delta / total_bps).
            if bulk > 0 && effective_instant_bps < 16 * 1024 && !ramping {
                tr.stall_ticks = tr.stall_ticks.saturating_add(1);
                if (dead_stall || tr.stall_ticks >= STALL_TRIGGER_TICKS) && sibling_flowing {
                    link.soft_drain_until_ms.store(now + SOFT_DRAIN_MS, Relaxed);
                    tr.stall_ticks = 0;
                    tr.zero_delta_ticks = 0;
                    if stalled_name.is_none() {
                        stalled_name = Some(link.info.friendly_name.clone());
                    }
                }
            } else {
                tr.stall_ticks = 0;
                if total_bps >= 64 * 1024 {
                    link.soft_drain_until_ms.store(0, Relaxed);
                }
            }

            // 4. Stale BtlBw peak fast-decay (NEVER during cellular ramp-up!).
            //    Calls `link.decay_btlbw` so `btlbw_window` decays alongside `btlbw_bps`.
            let btlbw = link.btlbw_bps.load(Relaxed);
            if !ramping && bulk > 0 && btlbw > 512 * 1024 && total_bps < (btlbw * 45) / 100 {
                tr.low_util_ticks = tr.low_util_ticks.saturating_add(1);
                if tr.low_util_ticks >= DECAY_TRIGGER_TICKS {
                    let floor = total_bps.max(128 * 1024);
                    link.decay_btlbw(0.96, floor);
                }
            } else {
                tr.low_util_ticks = 0;
            }

            // 5. AIMD Concurrency Hill-Climbing (every 2.0s = 8 ticks, ONLY when steady).
            let throughput_dropping = tr.last_eval_bps >= 256 * 1024
                && total_bps < (tr.last_eval_bps.saturating_mul(85)) / 100;
            let severe_bloat = bloat >= 9.0 || (bloat >= 4.5 && throughput_dropping);
            let relative_congestion = (bloat >= 5.5
                && throughput_dropping
                && min_other_bloat.unwrap_or(bloat) + 2.0 < bloat)
                || (bloat >= 9.5 && min_other_bloat.unwrap_or(bloat) + 3.0 < bloat);
            tr.eval_ticks = tr.eval_ticks.saturating_add(1);
            if tr.eval_ticks >= 8 {
                tr.eval_ticks = 0;
                if tr.bloat_backoff_cooldown > 0 {
                    tr.bloat_backoff_cooldown -= 1;
                }
                let cur_cap = link.target_bulk_cap.load(Relaxed).clamp(MIN_BULK_CAP, MAX_BULK_CAP);
                if !ramping && severe_bloat {
                    // Severe tower/router bufferbloat -> shed concurrency once, then wait 1 cycle
                    // so a single slow-decaying RTT spike doesn't collapse cap to MIN_BULK_CAP.
                    if tr.bloat_backoff_cooldown == 0 {
                        let next_cap = cur_cap.saturating_sub(1).max(MIN_BULK_CAP);
                        link.target_bulk_cap.store(next_cap, Relaxed);
                        tr.bloat_backoff_cooldown = 2;
                    }
                    if relative_congestion && congested_name.is_none() {
                        congested_name = Some(link.info.friendly_name.clone());
                    }
                } else if !ramping && bulk >= cur_cap && bloat < 3.0 {
                    let grew = tr.last_eval_bps == 0
                        || total_bps >= (tr.last_eval_bps.saturating_mul(105) / 100);
                    let per_flow_bps = total_bps / bulk.max(1) as u64;
                    let carrier_stream_cap = per_flow_bps > 40 * 1024 && per_flow_bps < 800 * 1024;
                    let not_shrunk = total_bps >= (tr.last_eval_bps.saturating_mul(95) / 100);
                    if grew || (carrier_stream_cap && not_shrunk) {
                        let next_cap = (cur_cap + 1).min(MAX_BULK_CAP);
                        link.target_bulk_cap.store(next_cap, Relaxed);
                    }
                } else if !ramping
                    && !throughput_dropping
                    && bloat < 5.0
                    && cur_cap < DEFAULT_BULK_CAP
                {
                    link.target_bulk_cap.store(cur_cap + 1, Relaxed);
                }
                tr.last_eval_bps = total_bps;
            } else if !ramping && relative_congestion && congested_name.is_none() {
                congested_name = Some(link.info.friendly_name.clone());
            }
        }

        // 6. RFC 8382-style Shared-Bottleneck Detection (SBD) via probe RTT first-differences.
        let mut shared_detected = false;
        let active_indices: Vec<usize> = enabled_healthy
            .iter()
            .enumerate()
            .filter_map(|(i, l)| {
                let tr = tracks.get(&track_key(l))?;
                if !tr.is_ramping
                    && l.rx_bps.load(Relaxed) + l.tx_bps.load(Relaxed) >= 64 * 1024
                    && tr.probe_rtt_deltas.len() >= SBD_MIN_SAMPLES
                    && l.bloat_ratio() >= 1.45
                {
                    Some(i)
                } else {
                    None
                }
            })
            .collect();

        for l in &enabled_healthy {
            if let Some(tr) = tracks.get_mut(&track_key(l)) {
                tr.shared_bottleneck = false;
            }
            l.shared_bottleneck.store(false, Relaxed);
        }

        for a_pos in 0..active_indices.len() {
            for b_pos in (a_pos + 1)..active_indices.len() {
                let la = enabled_healthy[active_indices[a_pos]];
                let lb = enabled_healthy[active_indices[b_pos]];
                let ka = track_key(la);
                let kb = track_key(lb);
                let corr = match (tracks.get(&ka), tracks.get(&kb)) {
                    (Some(ta), Some(tb)) => {
                        pearson_correlation_aligned(&ta.probe_rtt_deltas, &tb.probe_rtt_deltas)
                    }
                    _ => 0.0,
                };
                if corr >= SBD_CORR_THRESHOLD {
                    shared_detected = true;
                    la.shared_bottleneck.store(true, Relaxed);
                    lb.shared_bottleneck.store(true, Relaxed);
                    // Real corrective action: cap secondary/slower link concurrency to 3 so the
                    // pair stops self-inflicting shared-tower queue bloat instead of cancelling out.
                    let weaker = if la.btlbw_bps.load(Relaxed) <= lb.btlbw_bps.load(Relaxed) {
                        la
                    } else {
                        lb
                    };
                    let cur_cap = weaker.target_bulk_cap.load(Relaxed);
                    weaker.target_bulk_cap.store(cur_cap.min(3), Relaxed);
                    if let Some(ta) = tracks.get_mut(&ka) {
                        ta.shared_bottleneck = true;
                    }
                    if let Some(tb) = tracks.get_mut(&kb) {
                        tb.shared_bottleneck = true;
                    }
                }
            }
        }

        drop(tracks);

        // 7. Single-stream bottleneck check (e.g., 1 HTTPS download across 2+ adapters).
        let total_bulk: usize = enabled_healthy
            .iter()
            .map(|l| l.active_bulk_conns.load(Relaxed))
            .sum();
        let total_bps_all: u64 = enabled_healthy
            .iter()
            .map(|l| l.rx_bps.load(Relaxed) + l.tx_bps.load(Relaxed))
            .sum();
        let max_single_bps: u64 = enabled_healthy
            .iter()
            .map(|l| l.rx_bps.load(Relaxed) + l.tx_bps.load(Relaxed))
            .max()
            .unwrap_or(0);

        let single_stream_hint = if let Ok(mut ticks) = self.single_stream_ticks.lock() {
            if enabled_healthy.len() >= 2
                && total_bulk == 1
                && total_bps_all >= 128 * 1024
                && max_single_bps * 10 >= total_bps_all * 9
            {
                *ticks = ticks.saturating_add(1);
                *ticks >= SINGLE_STREAM_HINT_TICKS
            } else {
                *ticks = 0;
                false
            }
        } else {
            false
        };

        // 8. Pick the single clearest 1-line diagnosis (None when healthy/idle).
        let next_diag = if let Some(name) = stalled_name {
            Some(format!("{name} stalled — rerouting flows automatically"))
        } else if shared_detected {
            Some("Shared tower/router detected — balancing concurrency".to_string())
        } else if let Some(name) = congested_name {
            Some(format!("{name} congested — shifting load to cleaner links"))
        } else if single_stream_hint && !any_ramping {
            Some("Single stream active — use a multi-connection app (Steam/IDM) to combine all links".to_string())
        } else if any_ramping && total_bps_all >= 64 * 1024 {
            Some("Adapters ramping up — holding calibration until steady".to_string())
        } else {
            None
        };

        if let Ok(mut g) = self.diagnosis.write() {
            *g = next_diag;
        }
    }
}

/// Pearson correlation over probe RTT delta streams aligned by tick timestamp (±1000 ms).
pub fn pearson_correlation_aligned(a: &VecDeque<(u64, f64)>, b: &VecDeque<(u64, f64)>) -> f64 {
    let mut xs = VecDeque::with_capacity(a.len().min(b.len()));
    let mut ys = VecDeque::with_capacity(a.len().min(b.len()));
    let mut i = 0usize;
    let mut j = 0usize;
    while i < a.len() && j < b.len() {
        let (ta, va) = a[i];
        let (tb, vb) = b[j];
        if ta.abs_diff(tb) <= 1_000 {
            xs.push_back(va);
            ys.push_back(vb);
            i += 1;
            j += 1;
        } else if ta < tb {
            i += 1;
        } else {
            j += 1;
        }
    }
    pearson_correlation(&xs, &ys)
}

/// Pearson correlation over the trailing overlapping window of two RTT series.
pub fn pearson_correlation(a: &VecDeque<f64>, b: &VecDeque<f64>) -> f64 {
    let n = a.len().min(b.len());
    if n < 8 {
        return 0.0;
    }
    let a_skip = a.len() - n;
    let b_skip = b.len() - n;

    let mut mean_a = 0.0;
    let mut mean_b = 0.0;
    for (x, y) in a.iter().skip(a_skip).zip(b.iter().skip(b_skip)) {
        mean_a += *x;
        mean_b += *y;
    }
    mean_a /= n as f64;
    mean_b /= n as f64;

    let mut cov = 0.0;
    let mut var_a = 0.0;
    let mut var_b = 0.0;
    for (x, y) in a.iter().skip(a_skip).zip(b.iter().skip(b_skip)) {
        let da = *x - mean_a;
        let db = *y - mean_b;
        cov += da * db;
        var_a += da * da;
        var_b += db * db;
    }
    let denom = (var_a * var_b).sqrt();
    if denom < 1e-6 {
        0.0
    } else {
        (cov / denom).clamp(-1.0, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::{AdapterInfo, AdapterKind};
    use crate::config::AdapterPref;

    fn mock_link(name: &str, idx: u32) -> Arc<LinkState> {
        let info = AdapterInfo {
            luid: idx as u64,
            if_index: idx,
            friendly_name: name.to_string(),
            description: name.to_string(),
            ipv4: Ipv4Addr::new(192, 168, 1, idx as u8),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dns_servers: Vec::new(),
            link_speed_mbps: 100,
            metric: idx * 10,
            kind: AdapterKind::UsbTether,
        };
        let pref = AdapterPref {
            enabled: true,
            weight: 5,
            is_primary: false,
            data_cap_mb: None,
        };
        Arc::new(LinkState::new(info, &pref))
    }

    #[test]
    fn destination_fault_never_cools_down_healthy_adapter() {
        let ap = Autopilot::new();
        let sim1 = mock_link("Sim1", 10);
        let dead_ip = Ipv4Addr::new(198, 51, 100, 1);

        // All adapters failed the same blocked IP 5 times -> ZERO adapter cooldown!
        for _ in 0..5 {
            ap.record_dial_failure(&sim1, dead_ip, false, true);
        }
        assert!(!sim1.is_in_cooldown(now_ms()));
        assert!(!ap.is_dest_blocked_on_adapter(10, dead_ip));
    }

    #[test]
    fn isp_specific_block_is_remembered_and_reordered_to_back() {
        let ap = Autopilot::new();
        let sim1 = mock_link("Sim1", 10);
        let sim2 = mock_link("Sim2", 11);
        let target_ip = Ipv4Addr::new(104, 16, 10, 5);

        // Sim2 reaches target_ip, Sim1 fails it -> Sim1 is marked ISP-blocked for target_ip
        ap.record_dest_success(&sim2, target_ip);
        ap.record_dial_failure(&sim1, target_ip, true, false);

        assert!(ap.is_dest_blocked_on_adapter(10, target_ip));
        assert!(!ap.is_dest_blocked_on_adapter(11, target_ip));
        // One single blocked IP should NOT bench Sim1 globally!
        assert!(!sim1.is_in_cooldown(now_ms()));

        let ordered = ap.prioritize_for_destination(vec![sim1.clone(), sim2.clone()], target_ip);
        assert_eq!(ordered[0].info.if_index, 11);
        assert_eq!(ordered[1].info.if_index, 10);
    }

    #[test]
    fn gradual_cellular_ramp_up_protects_btlbw_and_prevents_false_stall() {
        let ap = Autopilot::new();
        let sim = mock_link("Cellular4G", 10);
        sim.active_bulk_conns.store(1, Relaxed);
        sim.btlbw_bps.store(5_000_000, Relaxed);

        // Simulate gradual 4G ramp-up from 100 KB/s -> 2.5 MB/s over 16 ticks (4s)
        for i in 1..=16u64 {
            sim.rx_bps.store(i * 150_000, Relaxed);
            ap.tick(std::slice::from_ref(&sim), 0.25);
        }
        assert!(ap.is_ramping_up(10), "gradual climbing cellular speed must be marked ramping_up");
        // Peak bandwidth must NOT have been decayed during ramp-up!
        assert_eq!(sim.btlbw_bps.load(Relaxed), 5_000_000);
        // Must NOT be put into soft drain during ramp-up!
        assert_eq!(sim.soft_drain_until_ms.load(Relaxed), 0);
    }

    #[test]
    fn shared_bottleneck_detector_catches_correlated_tower_rtt_spikes() {
        let ap = Autopilot::new();
        let sim1 = mock_link("Phone1", 10);
        let sim2 = mock_link("Phone2", 11);

        // Set steady state (past 6s ramp-up grace)
        {
            let mut g = ap.tracks.lock().unwrap();
            for l in [&sim1, &sim2] {
                let tr = g.entry(track_key(l)).or_default();
                tr.if_index = l.info.if_index;
                tr.burst_started_ms = Some(0);
            }
        }

        for link in [&sim1, &sim2] {
            link.active_bulk_conns.store(2, Relaxed);
            link.rx_bps.store(1_200_000, Relaxed);
            link.probe_rtprop_ms.store(30, Relaxed);
            link.probe_peak_rtt_ms.store(80, Relaxed); // >1.45x bloat
        }

        // Feed 20 correlated probe RTT samples well past the 6s cellular ramp-up window
        for i in 0..20u64 {
            let rtt = 35 + (i % 5) * 20;
            sim1.probe_ewma_rtt_ms.store(rtt, Relaxed);
            sim2.probe_ewma_rtt_ms.store(rtt + 4, Relaxed);
            ap.tick_at(&[sim1.clone(), sim2.clone()], 0.25, 20_000 + i * 250);
        }

        assert!(sim1.shared_bottleneck.load(Relaxed));
        assert!(sim2.shared_bottleneck.load(Relaxed));
        assert!(
            ap.diagnosis()
                .unwrap_or_default()
                .contains("Shared tower/router"),
            "expected shared bottleneck diagnosis, got {:?}",
            ap.diagnosis()
        );
    }

    #[test]
    fn clear_adapter_purges_isp_blocks_and_backoff() {
        let ap = Autopilot::new();
        let sim1 = mock_link("Sim1", 10);
        let sim2 = mock_link("Sim2", 11);
        let target_ip = Ipv4Addr::new(104, 16, 10, 5);

        ap.record_dest_success(&sim2, target_ip);
        ap.record_dial_failure(&sim1, target_ip, true, false);
        for last_octet in 10..14u8 {
            ap.record_dial_failure(&sim1, Ipv4Addr::new(198, 51, 100, last_octet), true, false);
        }
        assert!(ap.is_dest_blocked_on_adapter(10, target_ip));
        {
            let g = ap.tracks.lock().unwrap();
            assert!(g.get(&track_key(&sim1)).unwrap().backoff_level > 0);
        }

        ap.clear_adapter(10);
        assert!(!ap.is_dest_blocked_on_adapter(10, target_ip));
        {
            let g = ap.tracks.lock().unwrap();
            let tr = g.get(&track_key(&sim1)).unwrap();
            assert_eq!(tr.backoff_level, 0);
            assert!(tr.distinct_fail_ips.is_empty());
        }
    }

    #[test]
    fn normal_cellular_load_bloat_does_not_collapse_bulk_cap() {
        let ap = Autopilot::new();
        let cellular = mock_link("Cellular4G", 10);
        cellular.active_bulk_conns.store(4, Relaxed);
        cellular.probe_rtprop_ms.store(48, Relaxed);
        cellular.probe_peak_rtt_ms.store(320, Relaxed); // bloat ~ 3.72

        for i in 0..48u64 {
            cellular.rx_bps.store(3_000_000 + i * 10_000, Relaxed);
            cellular.recent_delta_bps.store(3_000_000, Relaxed);
            ap.tick_at(std::slice::from_ref(&cellular), 0.25, 1_000 + i * 250);
        }

        assert_eq!(
            cellular.target_bulk_cap.load(Relaxed),
            DEFAULT_BULK_CAP,
            "steady/growing 4G load must not collapse target_bulk_cap due to normal bufferbloat"
        );
    }

    #[test]
    fn bursty_low_rate_keepalive_does_not_false_soft_drain_healthy_adapter() {
        let ap = Autopilot::new();
        let eth2 = mock_link("Ethernet 2", 10);
        let eth5 = mock_link("Ethernet 5", 11);

        eth2.active_bulk_conns.store(1, Relaxed);
        eth2.probe_rtprop_ms.store(60, Relaxed);
        eth2.probe_peak_rtt_ms.store(80, Relaxed);
        eth5.active_bulk_conns.store(1, Relaxed);

        let links = [eth2.clone(), eth5.clone()];
        // Past the 6s ramp-up window, eth5 moves ~130 KB/s trickle while eth2 sits idle on keep-alive.
        for i in 0..48u64 {
            eth2.rx_bps.store(0, Relaxed);
            eth2.recent_delta_bps.store(0, Relaxed);
            eth5.rx_bps.store(130 * 1024, Relaxed);
            eth5.recent_delta_bps.store(130 * 1024, Relaxed);
            ap.tick_at(&links, 0.25, 1_000 + i * 250);
        }

        assert_eq!(
            eth2.soft_drain_until_ms.load(Relaxed),
            0,
            "idle keep-alive on healthy eth2 must not false-drain during low-rate sibling trickle"
        );
    }

    #[test]
    fn cellular_high_bloat_steady_throughput_recovers_cap_and_avoids_banner_spam() {
        let ap = Autopilot::new();
        let cellular = mock_link("Ethernet 2", 10);
        cellular.active_bulk_conns.store(4, Relaxed);
        cellular.target_bulk_cap.store(4, Relaxed);
        cellular.probe_rtprop_ms.store(60, Relaxed);
        cellular.probe_peak_rtt_ms.store(380, Relaxed); // 4.2x bloat, steady cellular queue

        for i in 0..48u64 {
            cellular.rx_bps.store(3_000_000, Relaxed);
            cellular.recent_delta_bps.store(3_000_000, Relaxed);
            ap.tick_at(std::slice::from_ref(&cellular), 0.25, 1_000 + i * 250);
        }

        assert_eq!(
            cellular.target_bulk_cap.load(Relaxed),
            DEFAULT_BULK_CAP,
            "steady cellular throughput at 4.2x bloat must recover target_bulk_cap toward DEFAULT_BULK_CAP"
        );
        assert!(
            ap.diagnosis()
                .as_deref()
                .is_none_or(|d| !d.contains("congested")),
            "steady high-speed link should not spam congestion banner: {:?}",
            ap.diagnosis()
        );
    }
}
