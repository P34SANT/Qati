use crate::adapter::AdapterInfo;
use crate::config::{AdapterPref, SchedulerMode};
use crate::process::RoutePolicy;
use crate::telemetry::{AdapterTelemetry, LinkHealth, HISTORY_LEN};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;

const COOLDOWN_MS: u64 = 10_000;
const FAILS_BEFORE_COOLDOWN: u32 = 2;
/// 12 buckets × 250 ms = 3.0-second sliding average window.
const SPEED_WINDOW_BUCKETS: usize = 12;
const BTLBW_WINDOW_BUCKETS: usize = 240; // ~60s @ 250ms
const RTPROP_WINDOW_SAMPLES: usize = 64;
const DEFAULT_BTLBW_FLOOR_BPS: u64 = 1_000_000; // 8 Mbps 4G seed floor
const BANDIT_DISCOUNT: f64 = 0.985;

pub fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

#[derive(Debug, Default, Clone, Copy)]
pub struct BanditStats {
    pub pulls: f64,
    pub reward_sum: f64,
}

#[derive(Debug)]
pub struct LinkState {
    pub info: AdapterInfo,
    pub enabled: AtomicBool,
    pub is_primary: AtomicBool,
    pub weight: AtomicU32,
    /// 0 = unlimited; otherwise cap in MB.
    pub data_cap_mb: AtomicU64,
    pub rx_bytes_total: AtomicU64,
    pub tx_bytes_total: AtomicU64,
    prev_rx_bytes: AtomicU64,
    prev_tx_bytes: AtomicU64,
    pub rx_bps: AtomicU64,
    pub tx_bps: AtomicU64,
    pub btlbw_bps: AtomicU64,
    pub rtprop_ms: AtomicU64,
    pub peak_rtt_ms: AtomicU64,
    pub ewma_rtt_ms: AtomicU64,
    pub active_conns: AtomicUsize,
    pub active_bulk_conns: AtomicUsize,
    pub inflight_dials: AtomicUsize,
    pub consecutive_fails: AtomicU32,
    pub cooldown_until_ms: AtomicU64,
    byte_deficit_kb: AtomicI64,
    rx_buckets: Mutex<VecDeque<(u64, f64)>>,
    tx_buckets: Mutex<VecDeque<(u64, f64)>>,
    btlbw_window: Mutex<VecDeque<u64>>,
    rtprop_window: Mutex<VecDeque<u64>>,
    bandit: Mutex<BanditStats>,
    rx_history: Mutex<VecDeque<u64>>,
    probe_status: Mutex<Option<String>>,
}

impl LinkState {
    pub fn new(info: AdapterInfo, pref: &AdapterPref) -> Self {
        let mut hist = VecDeque::with_capacity(HISTORY_LEN);
        for _ in 0..HISTORY_LEN {
            hist.push_back(0);
        }
        let w = pref.weight.clamp(1, 10);
        Self {
            info,
            enabled: AtomicBool::new(pref.enabled),
            is_primary: AtomicBool::new(pref.is_primary),
            weight: AtomicU32::new(w),
            data_cap_mb: AtomicU64::new(pref.data_cap_mb.unwrap_or(0)),
            rx_bytes_total: AtomicU64::new(0),
            tx_bytes_total: AtomicU64::new(0),
            prev_rx_bytes: AtomicU64::new(0),
            prev_tx_bytes: AtomicU64::new(0),
            rx_bps: AtomicU64::new(0),
            tx_bps: AtomicU64::new(0),
            btlbw_bps: AtomicU64::new(DEFAULT_BTLBW_FLOOR_BPS),
            rtprop_ms: AtomicU64::new(35),
            peak_rtt_ms: AtomicU64::new(40),
            ewma_rtt_ms: AtomicU64::new(40),
            active_conns: AtomicUsize::new(0),
            active_bulk_conns: AtomicUsize::new(0),
            inflight_dials: AtomicUsize::new(0),
            consecutive_fails: AtomicU32::new(0),
            cooldown_until_ms: AtomicU64::new(0),
            byte_deficit_kb: AtomicI64::new((w as i64) * 512),
            rx_buckets: Mutex::new(VecDeque::with_capacity(SPEED_WINDOW_BUCKETS)),
            tx_buckets: Mutex::new(VecDeque::with_capacity(SPEED_WINDOW_BUCKETS)),
            btlbw_window: Mutex::new(VecDeque::with_capacity(BTLBW_WINDOW_BUCKETS)),
            rtprop_window: Mutex::new(VecDeque::with_capacity(RTPROP_WINDOW_SAMPLES)),
            bandit: Mutex::new(BanditStats::default()),
            rx_history: Mutex::new(hist),
            probe_status: Mutex::new(None),
        }
    }

    pub fn add_rx_bytes(&self, n: u64) {
        self.rx_bytes_total.fetch_add(n, Relaxed);
    }

    pub fn add_tx_bytes(&self, n: u64) {
        self.tx_bytes_total.fetch_add(n, Relaxed);
    }

    pub fn set_probe_status(&self, status: Option<String>) {
        if let Ok(mut g) = self.probe_status.lock() {
            *g = status;
        }
    }

    pub fn probe_status(&self) -> Option<String> {
        self.probe_status.lock().ok().and_then(|g| g.clone())
    }

    pub fn effective_load(&self) -> usize {
        self.active_bulk_conns.load(Relaxed) + self.inflight_dials.load(Relaxed)
    }

    pub fn bloat_ratio(&self) -> f64 {
        let peak = self.peak_rtt_ms.load(Relaxed).max(1) as f64;
        let prop = self.rtprop_ms.load(Relaxed).max(5) as f64;
        (peak / prop).clamp(1.0, 10.0)
    }

    pub fn record_bandit_reward(&self, bps: u64, sample_weight: f64) {
        let mbps = (bps as f64) * 8.0 / 1_000_000.0;
        let norm = (mbps / 50.0).clamp(0.05, 6.0);
        if let Ok(mut b) = self.bandit.lock() {
            b.pulls = b.pulls * BANDIT_DISCOUNT + sample_weight;
            b.reward_sum = b.reward_sum * BANDIT_DISCOUNT + norm * sample_weight;
        }
    }

    pub fn bandit_stats(&self) -> BanditStats {
        self.bandit.lock().map(|g| *g).unwrap_or_default()
    }

    pub fn is_cap_reached(&self) -> bool {
        let cap_mb = self.data_cap_mb.load(Relaxed);
        if cap_mb == 0 {
            return false;
        }
        let used = self.rx_bytes_total.load(Relaxed) + self.tx_bytes_total.load(Relaxed);
        used >= cap_mb.saturating_mul(1024 * 1024)
    }

    pub fn is_in_cooldown(&self, now: u64) -> bool {
        self.cooldown_until_ms.load(Relaxed) > now
    }

    pub fn health(&self, now: u64) -> LinkHealth {
        if !self.enabled.load(Relaxed) {
            LinkHealth::Disabled
        } else if self.is_cap_reached() {
            LinkHealth::CapReached
        } else if self.is_in_cooldown(now) {
            LinkHealth::Cooldown
        } else {
            LinkHealth::Healthy
        }
    }
}

pub struct DialGuard {
    link: Arc<LinkState>,
}

impl DialGuard {
    pub fn acquire(link: Arc<LinkState>) -> Self {
        link.inflight_dials.fetch_add(1, Relaxed);
        Self { link }
    }
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        self.link.inflight_dials.fetch_sub(1, Relaxed);
    }
}

pub struct ConnGuard {
    link: Arc<LinkState>,
    is_bulk: AtomicBool,
}

impl ConnGuard {
    pub fn acquire(link: Arc<LinkState>) -> Self {
        link.active_conns.fetch_add(1, Relaxed);
        Self {
            link,
            is_bulk: AtomicBool::new(false),
        }
    }

    /// Promotes this flow to a bulk transfer once it has moved >= 64 KB so idle
    /// keep-alive sockets never distort scheduler load balancing.
    pub fn mark_bulk(&self) {
        if !self.is_bulk.swap(true, Relaxed) {
            self.link.active_bulk_conns.fetch_add(1, Relaxed);
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.link.active_conns.fetch_sub(1, Relaxed);
        if self.is_bulk.load(Relaxed) {
            self.link.active_bulk_conns.fetch_sub(1, Relaxed);
        }
    }
}

pub struct Scheduler {
    mode: RwLock<SchedulerMode>,
    links: RwLock<Vec<Arc<LinkState>>>,
    rr_cursor: AtomicUsize,
    total_peak_rx_bps: AtomicU64,
    total_rx_history: Mutex<VecDeque<u64>>,
    total_tx_history: Mutex<VecDeque<u64>>,
}

impl Scheduler {
    pub fn new(mode: SchedulerMode) -> Arc<Self> {
        let mut rx_hist = VecDeque::with_capacity(HISTORY_LEN);
        let mut tx_hist = VecDeque::with_capacity(HISTORY_LEN);
        for _ in 0..HISTORY_LEN {
            rx_hist.push_back(0);
            tx_hist.push_back(0);
        }
        Arc::new(Self {
            mode: RwLock::new(mode),
            links: RwLock::new(Vec::new()),
            rr_cursor: AtomicUsize::new(0),
            total_peak_rx_bps: AtomicU64::new(0),
            total_rx_history: Mutex::new(rx_hist),
            total_tx_history: Mutex::new(tx_hist),
        })
    }

    pub fn set_mode(&self, mode: SchedulerMode) {
        if let Ok(mut g) = self.mode.write() {
            *g = mode;
        }
    }

    pub fn mode(&self) -> SchedulerMode {
        self.mode.read().map(|g| *g).unwrap_or_default()
    }

    /// Synchronize detected adapters with user preferences while preserving live byte counters,
    /// BBR filters, bandit statistics, and sparkline history.
    pub fn sync_adapters(&self, adapters: &[AdapterInfo], prefs: &HashMap<String, AdapterPref>) {
        let existing: HashMap<String, Arc<LinkState>> = self
            .links
            .read()
            .map(|g| {
                g.iter()
                    .map(|l| (l.info.friendly_name.clone(), l.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let mut next = Vec::with_capacity(adapters.len());
        let mut any_primary = false;

        for adapter in adapters {
            let pref = prefs.get(&adapter.friendly_name).cloned().unwrap_or_else(|| {
                AdapterPref {
                    enabled: !adapter.kind.is_virtual(),
                    weight: 5,
                    is_primary: false,
                    data_cap_mb: None,
                }
            });
            if pref.is_primary {
                any_primary = true;
            }

            if let Some(prev) = existing.get(&adapter.friendly_name) {
                if prev.info == *adapter {
                    prev.enabled.store(pref.enabled, Relaxed);
                    prev.is_primary.store(pref.is_primary, Relaxed);
                    prev.weight.store(pref.weight.clamp(1, 10), Relaxed);
                    prev.data_cap_mb
                        .store(pref.data_cap_mb.unwrap_or(0), Relaxed);
                    next.push(prev.clone());
                    continue;
                }
                let fresh = Arc::new(LinkState::new(adapter.clone(), &pref));
                fresh
                    .rx_bytes_total
                    .store(prev.rx_bytes_total.load(Relaxed), Relaxed);
                fresh
                    .tx_bytes_total
                    .store(prev.tx_bytes_total.load(Relaxed), Relaxed);
                fresh
                    .prev_rx_bytes
                    .store(prev.prev_rx_bytes.load(Relaxed), Relaxed);
                fresh
                    .prev_tx_bytes
                    .store(prev.prev_tx_bytes.load(Relaxed), Relaxed);
                fresh.btlbw_bps.store(prev.btlbw_bps.load(Relaxed), Relaxed);
                fresh.rtprop_ms.store(prev.rtprop_ms.load(Relaxed), Relaxed);
                fresh
                    .peak_rtt_ms
                    .store(prev.peak_rtt_ms.load(Relaxed), Relaxed);
                fresh
                    .ewma_rtt_ms
                    .store(prev.ewma_rtt_ms.load(Relaxed), Relaxed);
                fresh.set_probe_status(prev.probe_status());
                if let (Ok(old_h), Ok(mut new_h)) =
                    (prev.rx_history.lock(), fresh.rx_history.lock())
                {
                    *new_h = old_h.clone();
                }
                if let (Ok(old_b), Ok(mut new_b)) = (prev.bandit.lock(), fresh.bandit.lock()) {
                    *new_b = *old_b;
                }
                next.push(fresh);
            } else {
                next.push(Arc::new(LinkState::new(adapter.clone(), &pref)));
            }
        }

        if !any_primary {
            if let Some(first_phys) = next
                .iter()
                .find(|l| !l.info.kind.is_virtual() && l.enabled.load(Relaxed))
                .or_else(|| next.iter().find(|l| !l.info.kind.is_virtual()))
                .or_else(|| next.first())
            {
                first_phys.is_primary.store(true, Relaxed);
            }
        }

        if let Ok(mut g) = self.links.write() {
            *g = next;
        }
    }

    pub fn all_links(&self) -> Vec<Arc<LinkState>> {
        self.links.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn select_candidates(&self, policy: RoutePolicy) -> Vec<Arc<LinkState>> {
        let links = self.all_links();
        if links.is_empty() || policy == RoutePolicy::DropLoop {
            return Vec::new();
        }

        let now = now_ms();

        if policy == RoutePolicy::BypassPrimary {
            let mut out = Vec::with_capacity(links.len());
            // Automatically pick the lowest-metric healthy physical adapter (no manual Primary config needed).
            if let Some(primary) = links
                .iter()
                .filter(|l| !l.info.kind.is_virtual() && l.enabled.load(Relaxed) && !l.is_cap_reached())
                .min_by_key(|l| l.info.metric)
                .or_else(|| {
                    links
                        .iter()
                        .filter(|l| !l.info.kind.is_virtual())
                        .min_by_key(|l| l.info.metric)
                })
                .or_else(|| links.iter().find(|l| l.enabled.load(Relaxed)))
                .or_else(|| links.first())
            {
                out.push(primary.clone());
            }
            for l in &links {
                if !out.iter().any(|x| Arc::ptr_eq(x, l))
                    && l.enabled.load(Relaxed)
                    && !l.is_cap_reached()
                {
                    out.push(l.clone());
                }
            }
            return out;
        }

        let mut eligible: Vec<Arc<LinkState>> = links
            .iter()
            .filter(|l| l.enabled.load(Relaxed) && !l.is_cap_reached() && !l.is_in_cooldown(now))
            .cloned()
            .collect();

        if eligible.is_empty() {
            eligible = links
                .iter()
                .filter(|l| l.enabled.load(Relaxed) && !l.is_cap_reached())
                .cloned()
                .collect();
        }
        if eligible.is_empty() {
            if let Some(primary) = links.iter().find(|l| l.is_primary.load(Relaxed)).or(links.first()) {
                return vec![primary.clone()];
            }
            return Vec::new();
        }

        if eligible.len() > 1 {
            let rot = self.rr_cursor.fetch_add(1, Relaxed) % eligible.len();
            eligible.rotate_left(rot);
        }

        let mode = self.mode();
        match mode {
            SchedulerMode::BbrHeadroom => {
                eligible.sort_by(|a, b| {
                    let ca = bbr_headroom_cost(a);
                    let cb = bbr_headroom_cost(b);
                    ca.partial_cmp(&cb).unwrap_or(std::cmp::Ordering::Equal)
                });
            }
            SchedulerMode::BanditUcb1 => {
                let total_pulls: f64 = eligible
                    .iter()
                    .map(|l| l.bandit_stats().pulls)
                    .sum::<f64>()
                    + 1.0;
                eligible.sort_by(|a, b| {
                    let sa = ucb1_score(a, total_pulls);
                    let sb = ucb1_score(b, total_pulls);
                    sb.partial_cmp(&sa).unwrap_or(std::cmp::Ordering::Equal)
                });
            }
            SchedulerMode::DeficitByteFair => {
                // Only replenish a DWRR round when all eligible links have exhausted
                // their current byte budget; tick_metrics also replenishes over time.
                let all_exhausted = eligible.iter().all(|l| {
                    l.byte_deficit_kb.load(Relaxed)
                        - (l.inflight_dials.load(Relaxed) as i64 * 1024)
                        <= 0
                });
                if all_exhausted {
                    for link in &eligible {
                        let w = link.weight.load(Relaxed).max(1) as i64;
                        let quantum = w * 256;
                        let max_def = w * 2048;
                        let _ = link.byte_deficit_kb.fetch_update(Relaxed, Relaxed, |cur| {
                            Some((cur + quantum).min(max_def))
                        });
                    }
                }
                eligible.sort_by(|a, b| {
                    let da = a.byte_deficit_kb.load(Relaxed)
                        - (a.inflight_dials.load(Relaxed) as i64 * 1024);
                    let db = b.byte_deficit_kb.load(Relaxed)
                        - (b.inflight_dials.load(Relaxed) as i64 * 1024);
                    db.cmp(&da)
                });
            }
        }

        eligible
    }

    pub fn select_candidates_reserved(
        &self,
        policy: RoutePolicy,
    ) -> (Vec<Arc<LinkState>>, Option<DialGuard>) {
        let candidates = self.select_candidates(policy);
        let guard = candidates.first().cloned().map(DialGuard::acquire);
        (candidates, guard)
    }

    pub fn record_connect_success(&self, link: &LinkState, rtt_ms: u64) {
        let rtt = rtt_ms.max(1);
        link.consecutive_fails.store(0, Relaxed);
        link.cooldown_until_ms.store(0, Relaxed);

        let prev_ewma = link.ewma_rtt_ms.load(Relaxed);
        let next_ewma = if prev_ewma == 0 {
            rtt
        } else {
            ((prev_ewma * 3) + rtt) / 4
        };
        link.ewma_rtt_ms.store(next_ewma, Relaxed);

        // Finagle PeakEWMA: reacts fast to latency spikes, decays smoothly on recovery.
        let prev_peak = link.peak_rtt_ms.load(Relaxed);
        let next_peak = if prev_peak == 0 {
            rtt
        } else if rtt > prev_peak {
            (prev_peak * 4 + rtt * 6) / 10
        } else {
            (prev_peak * 85 + rtt * 15) / 100
        };
        link.peak_rtt_ms.store(next_peak.max(1), Relaxed);

        // Update windowed RTprop (minimum propagation RTT).
        if let Ok(mut w) = link.rtprop_window.lock() {
            if w.len() >= RTPROP_WINDOW_SAMPLES {
                w.pop_front();
            }
            w.push_back(rtt);
            if let Some(&min_rtt) = w.iter().min() {
                link.rtprop_ms.store(min_rtt.max(5), Relaxed);
            }
        }
    }

    pub fn record_connect_failure(&self, link: &LinkState) {
        let fails = link.consecutive_fails.fetch_add(1, Relaxed) + 1;
        if fails >= FAILS_BEFORE_COOLDOWN {
            link.cooldown_until_ms.store(now_ms() + COOLDOWN_MS, Relaxed);
        }
    }

    pub fn tick_metrics(&self, elapsed_secs: f64) {
        let secs = elapsed_secs.max(0.05);
        let links = self.all_links();
        let mut total_rx_bps = 0u64;
        let mut total_tx_bps = 0u64;

        for link in &links {
            let rx_now = link.rx_bytes_total.load(Relaxed);
            let tx_now = link.tx_bytes_total.load(Relaxed);
            let rx_prev = link.prev_rx_bytes.swap(rx_now, Relaxed);
            let tx_prev = link.prev_tx_bytes.swap(tx_now, Relaxed);

            let delta_rx = rx_now.saturating_sub(rx_prev);
            let delta_tx = tx_now.saturating_sub(tx_prev);

            // Update Byte-Deficit DWRR budget: deduct transferred KB and add modest time quantum.
            let delta_kb = ((delta_rx + delta_tx) / 1024) as i64;
            let w = link.weight.load(Relaxed).max(1) as i64;
            let max_def = w * 2048;
            let min_def = -4096 * w;
            let _ = link.byte_deficit_kb.fetch_update(Relaxed, Relaxed, |cur| {
                Some((cur - delta_kb + w * 64).clamp(min_def, max_def))
            });

            let win_rx = push_and_average_window(&link.rx_buckets, delta_rx, secs);
            let win_tx = push_and_average_window(&link.tx_buckets, delta_tx, secs);

            let prev_rx_s = link.rx_bps.load(Relaxed);
            let prev_tx_s = link.tx_bps.load(Relaxed);

            let rx_idle_tail = recent_tail_zero(&link.rx_buckets, 6);
            let tx_idle_tail = recent_tail_zero(&link.tx_buckets, 6);

            let smoothed_rx = smooth_speed(prev_rx_s, win_rx, rx_idle_tail);
            let smoothed_tx = smooth_speed(prev_tx_s, win_tx, tx_idle_tail);

            link.rx_bps.store(smoothed_rx, Relaxed);
            link.tx_bps.store(smoothed_tx, Relaxed);
            total_rx_bps += smoothed_rx;
            total_tx_bps += smoothed_tx;

            // Update BBR BtlBw rolling max over 60s window.
            let win_total = win_rx + win_tx;
            if let Ok(mut bw_win) = link.btlbw_window.lock() {
                if bw_win.len() >= BTLBW_WINDOW_BUCKETS {
                    bw_win.pop_front();
                }
                bw_win.push_back(win_total);
                let max_bw = bw_win.iter().copied().max().unwrap_or(0);
                link.btlbw_bps
                    .store(max_bw.max(DEFAULT_BTLBW_FLOOR_BPS), Relaxed);
            }

            // Online bandit feedback for active bulk flows so long downloads steer continuously.
            if link.active_bulk_conns.load(Relaxed) > 0 && win_total > 64 * 1024 {
                link.record_bandit_reward(win_total, 0.15);
            }

            if let Ok(mut hist) = link.rx_history.lock() {
                if hist.len() >= HISTORY_LEN {
                    hist.pop_front();
                }
                hist.push_back(smoothed_rx);
            }
        }

        let _ = self.total_peak_rx_bps.fetch_max(total_rx_bps, Relaxed);

        if let Ok(mut hist) = self.total_rx_history.lock() {
            if hist.len() >= HISTORY_LEN {
                hist.pop_front();
            }
            hist.push_back(total_rx_bps);
        }
        if let Ok(mut hist) = self.total_tx_history.lock() {
            if hist.len() >= HISTORY_LEN {
                hist.pop_front();
            }
            hist.push_back(total_tx_bps);
        }
    }

    pub fn reset_stats(&self) {
        self.total_peak_rx_bps.store(0, Relaxed);
        for link in self.all_links() {
            link.rx_bytes_total.store(0, Relaxed);
            link.tx_bytes_total.store(0, Relaxed);
            link.prev_rx_bytes.store(0, Relaxed);
            link.prev_tx_bytes.store(0, Relaxed);
            link.rx_bps.store(0, Relaxed);
            link.tx_bps.store(0, Relaxed);
            link.btlbw_bps.store(DEFAULT_BTLBW_FLOOR_BPS, Relaxed);
            if let Ok(mut b) = link.rx_buckets.lock() {
                b.clear();
            }
            if let Ok(mut b) = link.tx_buckets.lock() {
                b.clear();
            }
            if let Ok(mut b) = link.btlbw_window.lock() {
                b.clear();
            }
            if let Ok(mut b) = link.bandit.lock() {
                *b = BanditStats::default();
            }
            if let Ok(mut hist) = link.rx_history.lock() {
                hist.clear();
                for _ in 0..HISTORY_LEN {
                    hist.push_back(0);
                }
            }
        }
        if let Ok(mut hist) = self.total_rx_history.lock() {
            hist.clear();
            for _ in 0..HISTORY_LEN {
                hist.push_back(0);
            }
        }
        if let Ok(mut hist) = self.total_tx_history.lock() {
            hist.clear();
            for _ in 0..HISTORY_LEN {
                hist.push_back(0);
            }
        }
    }

    pub fn snapshot_adapters(
        &self,
    ) -> (
        Vec<AdapterTelemetry>,
        u64,
        u64,
        u64,
        u64,
        u64,
        usize,
        Vec<u64>,
        Vec<u64>,
    ) {
        let now = now_ms();
        let links = self.all_links();
        let mut out = Vec::with_capacity(links.len());
        let mut total_rx_bps = 0u64;
        let mut total_tx_bps = 0u64;
        let mut total_rx_bytes = 0u64;
        let mut total_tx_bytes = 0u64;
        let mut total_conns = 0usize;

        for link in &links {
            let rx_bps = link.rx_bps.load(Relaxed);
            let tx_bps = link.tx_bps.load(Relaxed);
            total_rx_bps += rx_bps;
            total_tx_bps += tx_bps;
            total_rx_bytes += link.rx_bytes_total.load(Relaxed);
            total_tx_bytes += link.tx_bytes_total.load(Relaxed);
            total_conns += link.active_conns.load(Relaxed);
        }

        for link in &links {
            let rx_bps = link.rx_bps.load(Relaxed);
            let tx_bps = link.tx_bps.load(Relaxed);
            let rx_bytes = link.rx_bytes_total.load(Relaxed);
            let tx_bytes = link.tx_bytes_total.load(Relaxed);
            let active_conns = link.active_conns.load(Relaxed);
            let bulk_conns = link.active_bulk_conns.load(Relaxed);
            let cap_raw = link.data_cap_mb.load(Relaxed);
            let rx_history = link
                .rx_history
                .lock()
                .map(|g| g.iter().copied().collect())
                .unwrap_or_else(|_| vec![0; HISTORY_LEN]);

            let share_pct = if total_rx_bps > 0 {
                ((rx_bps as f64 / total_rx_bps as f64) * 100.0) as f32
            } else {
                0.0
            };
            let btlbw = link.btlbw_bps.load(Relaxed).max(DEFAULT_BTLBW_FLOOR_BPS);
            let saturation_pct = if rx_bps + tx_bps > 0 {
                (((rx_bps + tx_bps) as f64 / btlbw as f64) * 100.0).clamp(0.0, 100.0) as f32
            } else {
                0.0
            };

            out.push(AdapterTelemetry {
                info: link.info.clone(),
                enabled: link.enabled.load(Relaxed),
                is_primary: link.is_primary.load(Relaxed),
                weight: link.weight.load(Relaxed),
                data_cap_mb: if cap_raw == 0 { None } else { Some(cap_raw) },
                rx_bps,
                tx_bps,
                total_rx_bytes: rx_bytes,
                total_tx_bytes: tx_bytes,
                active_conns,
                bulk_conns,
                ewma_rtt_ms: link.ewma_rtt_ms.load(Relaxed),
                btlbw_bps: btlbw,
                bloat_ratio_x10: (link.bloat_ratio() * 10.0).round() as u32,
                share_pct,
                saturation_pct,
                health: link.health(now),
                rx_history,
                probe_status: link.probe_status(),
            });
        }

        let total_rx_history = self
            .total_rx_history
            .lock()
            .map(|g| g.iter().copied().collect())
            .unwrap_or_else(|_| vec![0; HISTORY_LEN]);
        let total_tx_history = self
            .total_tx_history
            .lock()
            .map(|g| g.iter().copied().collect())
            .unwrap_or_else(|_| vec![0; HISTORY_LEN]);

        (
            out,
            total_rx_bps,
            total_tx_bps,
            self.total_peak_rx_bps.load(Relaxed),
            total_rx_bytes,
            total_tx_bytes,
            total_conns,
            total_rx_history,
            total_tx_history,
        )
    }
}

fn push_and_average_window(
    buckets: &Mutex<VecDeque<(u64, f64)>>,
    delta_bytes: u64,
    secs: f64,
) -> u64 {
    if let Ok(mut w) = buckets.lock() {
        if w.len() >= SPEED_WINDOW_BUCKETS {
            w.pop_front();
        }
        w.push_back((delta_bytes, secs));
        let sum_bytes: u64 = w.iter().map(|(b, _)| *b).sum();
        let sum_secs: f64 = w.iter().map(|(_, s)| *s).sum::<f64>().max(0.05);
        (sum_bytes as f64 / sum_secs) as u64
    } else {
        (delta_bytes as f64 / secs) as u64
    }
}

fn recent_tail_zero(buckets: &Mutex<VecDeque<(u64, f64)>>, tail_len: usize) -> bool {
    if let Ok(w) = buckets.lock() {
        if w.is_empty() {
            return true;
        }
        w.iter().rev().take(tail_len).all(|(b, _)| *b == 0)
    } else {
        false
    }
}

fn smooth_speed(prev: u64, win_avg: u64, idle_tail: bool) -> u64 {
    if idle_tail {
        let decayed = prev / 3;
        if decayed < 512 { 0 } else { decayed }
    } else if prev == 0 {
        win_avg
    } else {
        ((prev as f64) * 0.70 + (win_avg as f64) * 0.30) as u64
    }
}

fn bbr_headroom_cost(link: &LinkState) -> f64 {
    let effective_load = link.effective_load();
    if effective_load == 0 {
        return 0.0;
    }
    let btlbw = link.btlbw_bps.load(Relaxed).max(DEFAULT_BTLBW_FLOOR_BPS) as f64;
    let cur = (link.rx_bps.load(Relaxed) + link.tx_bps.load(Relaxed)) as f64;
    let util = (cur / btlbw).clamp(0.0, 1.5);
    let headroom = (1.0 - 0.55 * util).max(0.20);
    let bloat = link.bloat_ratio().min(5.0);
    let bloat_penalty = 1.0 + (bloat - 1.0) * 0.45;
    // Equal max-drain: scale capacity strictly by observed bottleneck bandwidth, not manual weights.
    let bw_factor = (btlbw / (DEFAULT_BTLBW_FLOOR_BPS as f64)).sqrt().clamp(0.7, 3.5);
    (effective_load as f64) * bloat_penalty / (bw_factor * headroom)
}

fn ucb1_score(link: &LinkState, total_pulls: f64) -> f64 {
    let stats = link.bandit_stats();
    let effective_load = link.effective_load();
    if effective_load == 0 && stats.pulls < 1.0 {
        return 1000.0;
    }
    let mean_reward = if stats.pulls > 0.0 {
        stats.reward_sum / stats.pulls.max(0.5)
    } else {
        0.5
    };
    let explore = 0.65 * ((total_pulls.ln().max(0.0)) / (stats.pulls + 0.5)).sqrt();
    let w_mult = (link.weight.load(Relaxed).max(1) as f64) / 5.0;
    let load_pen = 0.18 * (effective_load as f64) / w_mult;
    (mean_reward * w_mult) + explore - load_pen
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::AdapterKind;
    use std::net::Ipv4Addr;

    fn mock_adapter(name: &str, idx: u32, ip_last: u8) -> AdapterInfo {
        AdapterInfo {
            luid: idx as u64,
            if_index: idx,
            friendly_name: name.to_string(),
            description: name.to_string(),
            ipv4: Ipv4Addr::new(192, 168, 1, ip_last),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dns_servers: Vec::new(),
            link_speed_mbps: 100,
            metric: idx * 10,
            kind: AdapterKind::UsbTether,
        }
    }

    #[test]
    fn sliding_window_smooths_burst_jitter_and_decays_to_zero_when_idle() {
        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let a = mock_adapter("PhoneA", 10, 10);
        let mut prefs = HashMap::new();
        prefs.insert("PhoneA".into(), AdapterPref { enabled: true, weight: 5, is_primary: true, data_cap_mb: None });
        sched.sync_adapters(&[a], &prefs);
        let link = sched.all_links()[0].clone();

        // Alternate 4 MB burst and 0-byte pause ticks (what caused 40KB <-> 4MB bounce previously)
        let mut samples = Vec::new();
        for i in 0..12 {
            if i % 2 == 0 {
                link.add_rx_bytes(1_000_000);
            }
            sched.tick_metrics(0.25);
            samples.push(link.rx_bps.load(Relaxed));
        }
        // After full 3s window (6 MB over 3.0s = 2 MB/s), reading must stay steady around ~2 MB/s
        // instead of dropping near 0 on odd zero-byte ticks.
        let last = samples[11];
        let prev = samples[10];
        assert!(last > 1_400_000 && last < 2_600_000, "last={last}");
        let swing_ratio = (prev.max(last) as f64) / (prev.min(last).max(1) as f64);
        assert!(swing_ratio < 1.35, "swing too high: prev={prev}, last={last}");

        // Idle tail: 10 ticks with zero new bytes should decay cleanly to 0.
        for _ in 0..12 {
            sched.tick_metrics(0.25);
        }
        assert_eq!(link.rx_bps.load(Relaxed), 0);
    }

    #[test]
    fn bbr_headroom_avoids_bufferbloated_saturated_link_and_ignores_idle_keepalives() {
        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let a = mock_adapter("PhoneA", 10, 10);
        let b = mock_adapter("PhoneB", 11, 11);
        let mut prefs = HashMap::new();
        prefs.insert("PhoneA".into(), AdapterPref { enabled: true, weight: 5, is_primary: true, data_cap_mb: None });
        prefs.insert("PhoneB".into(), AdapterPref { enabled: true, weight: 5, is_primary: false, data_cap_mb: None });
        sched.sync_adapters(&[a, b], &prefs);

        let links = sched.all_links();
        // PhoneA: 1 bulk flow, saturated & bufferbloated (peak 250ms vs 25ms RTprop)
        links[0].active_bulk_conns.store(1, Relaxed);
        links[0].btlbw_bps.store(5_000_000, Relaxed);
        links[0].rx_bps.store(4_800_000, Relaxed);
        links[0].rtprop_ms.store(25, Relaxed);
        links[0].peak_rtt_ms.store(250, Relaxed);

        // PhoneB: 10 idle keep-alive sockets (active_conns=10) but 0 bulk flows -> still idle!
        links[1].active_conns.store(10, Relaxed);
        links[1].active_bulk_conns.store(0, Relaxed);
        links[1].rtprop_ms.store(25, Relaxed);
        links[1].peak_rtt_ms.store(30, Relaxed);

        let picked = sched.select_candidates(RoutePolicy::Combine);
        assert_eq!(picked[0].info.friendly_name, "PhoneB");
    }

    #[test]
    fn bandit_ucb1_exploits_faster_adapter_and_explores_quiet_adapter() {
        let sched = Scheduler::new(SchedulerMode::BanditUcb1);
        let a = mock_adapter("PhoneA", 10, 10);
        let b = mock_adapter("PhoneB", 11, 11);
        let mut prefs = HashMap::new();
        prefs.insert("PhoneA".into(), AdapterPref { enabled: true, weight: 5, is_primary: true, data_cap_mb: None });
        prefs.insert("PhoneB".into(), AdapterPref { enabled: true, weight: 5, is_primary: false, data_cap_mb: None });
        sched.sync_adapters(&[a, b], &prefs);

        let links = sched.all_links();
        // PhoneA probed many times with high speed (150 Mbps)
        for _ in 0..8 {
            links[0].record_bandit_reward(150_000_000 / 8, 1.0);
        }
        // PhoneB has 0 pulls -> UCB1 must explore PhoneB first
        let first = sched.select_candidates(RoutePolicy::Combine);
        assert_eq!(first[0].info.friendly_name, "PhoneB");

        // Now PhoneB is also probed many times but slower (10 Mbps) -> PhoneA wins
        for _ in 0..8 {
            links[1].record_bandit_reward(10_000_000 / 8, 1.0);
        }
        let second = sched.select_candidates(RoutePolicy::Combine);
        assert_eq!(second[0].info.friendly_name, "PhoneA");
    }

    #[test]
    fn deficit_byte_fair_distributes_by_actual_bytes_and_weights() {
        let sched = Scheduler::new(SchedulerMode::DeficitByteFair);
        let a = mock_adapter("PhoneA", 10, 10);
        let b = mock_adapter("PhoneB", 11, 11);
        let mut prefs = HashMap::new();
        prefs.insert("PhoneA".into(), AdapterPref { enabled: true, weight: 8, is_primary: true, data_cap_mb: None });
        prefs.insert("PhoneB".into(), AdapterPref { enabled: true, weight: 4, is_primary: false, data_cap_mb: None });
        sched.sync_adapters(&[a, b], &prefs);

        let links = sched.all_links();
        // PhoneA just consumed 3 MB -> deficit drops behind PhoneB
        links[0].add_rx_bytes(3 * 1024 * 1024);
        sched.tick_metrics(0.25);

        let picked = sched.select_candidates(RoutePolicy::Combine);
        assert_eq!(picked[0].info.friendly_name, "PhoneB");
    }

    #[test]
    fn burst_reserves_spread_across_all_adapters() {
        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let a = mock_adapter("PhoneA", 10, 10);
        let b = mock_adapter("PhoneB", 11, 11);
        let mut prefs = HashMap::new();
        prefs.insert("PhoneA".into(), AdapterPref { enabled: true, weight: 5, is_primary: true, data_cap_mb: None });
        prefs.insert("PhoneB".into(), AdapterPref { enabled: true, weight: 5, is_primary: false, data_cap_mb: None });
        sched.sync_adapters(&[a, b], &prefs);

        let mut guards = Vec::new();
        let mut a_count = 0usize;
        let mut b_count = 0usize;
        for _ in 0..8 {
            let (cands, g) = sched.select_candidates_reserved(RoutePolicy::Combine);
            if cands[0].info.friendly_name == "PhoneA" {
                a_count += 1;
            } else {
                b_count += 1;
            }
            guards.push(g);
        }
        assert_eq!(a_count, 4);
        assert_eq!(b_count, 4);
    }

    #[test]
    fn cooldown_and_data_cap_skip_unhealthy_links() {
        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let a = mock_adapter("PhoneA", 10, 10);
        let b = mock_adapter("PhoneB", 11, 11);
        let c = mock_adapter("WiFi", 12, 12);
        let mut prefs = HashMap::new();
        prefs.insert("PhoneA".into(), AdapterPref { enabled: true, weight: 10, is_primary: true, data_cap_mb: Some(1) });
        prefs.insert("PhoneB".into(), AdapterPref { enabled: true, weight: 10, is_primary: false, data_cap_mb: None });
        prefs.insert("WiFi".into(), AdapterPref { enabled: true, weight: 2, is_primary: false, data_cap_mb: None });
        sched.sync_adapters(&[a, b, c], &prefs);

        let links = sched.all_links();
        links[0].add_rx_bytes(2 * 1024 * 1024);
        sched.record_connect_failure(&links[1]);
        sched.record_connect_failure(&links[1]);

        let picked = sched.select_candidates(RoutePolicy::Combine);
        assert_eq!(picked.len(), 1);
        assert_eq!(picked[0].info.friendly_name, "WiFi");
    }

    #[test]
    fn bypass_primary_puts_primary_first() {
        let sched = Scheduler::new(SchedulerMode::BbrHeadroom);
        let a = AdapterInfo {
            luid: 10,
            if_index: 10,
            friendly_name: "PhoneA".into(),
            description: "PhoneA".into(),
            ipv4: Ipv4Addr::new(192, 168, 1, 10),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dns_servers: Vec::new(),
            link_speed_mbps: 100,
            metric: 30,
            kind: AdapterKind::UsbTether,
        };
        let b = AdapterInfo {
            luid: 11,
            if_index: 11,
            friendly_name: "WiFi".into(),
            description: "WiFi".into(),
            ipv4: Ipv4Addr::new(192, 168, 1, 11),
            gateway: Some(Ipv4Addr::new(192, 168, 1, 1)),
            dns_servers: Vec::new(),
            link_speed_mbps: 100,
            metric: 10,
            kind: AdapterKind::Wifi,
        };
        let mut prefs = HashMap::new();
        prefs.insert("PhoneA".into(), AdapterPref { enabled: true, weight: 8, is_primary: false, data_cap_mb: None });
        prefs.insert("WiFi".into(), AdapterPref { enabled: true, weight: 3, is_primary: false, data_cap_mb: None });
        sched.sync_adapters(&[a, b], &prefs);

        let picked = sched.select_candidates(RoutePolicy::BypassPrimary);
        assert_eq!(picked[0].info.friendly_name, "WiFi");
    }
}
