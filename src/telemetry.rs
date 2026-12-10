use crate::adapter::AdapterInfo;
use crate::process::RoutePolicy;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::io::Write as _;
use std::time::{Duration, Instant};

pub const HISTORY_LEN: usize = 60;
const MAX_FLOWS: usize = 100;
const MAX_LOGS: usize = 200;
const APP_WINDOW_BUCKETS: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkHealth {
    Healthy,
    Cooldown,
    CapReached,
    Disabled,
}

impl LinkHealth {
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "Active",
            Self::Cooldown => "Cooldown",
            Self::CapReached => "Cap Reached",
            Self::Disabled => "Disabled",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdapterTelemetry {
    pub info: AdapterInfo,
    pub enabled: bool,
    pub is_primary: bool,
    pub weight: u32,
    pub data_cap_mb: Option<u64>,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub active_conns: usize,
    pub bulk_conns: usize,
    pub ewma_rtt_ms: u64,
    pub btlbw_bps: u64,
    pub bloat_ratio_x10: u32,
    pub share_pct: f32,
    pub saturation_pct: f32,
    pub health: LinkHealth,
    pub rx_history: Vec<u64>,
    pub probe_status: Option<String>,
}

#[derive(Debug, Clone)]
pub struct AppSpeedTelemetry {
    pub exe_name: String,
    pub rx_bps: u64,
    pub total_bytes: u64,
    pub adapter_count: usize,
}

#[derive(Debug, Clone)]
pub struct FlowRecord {
    pub timestamp: String,
    pub process_name: String,
    pub destination: String,
    pub proto: &'static str,
    pub policy: &'static str,
    pub adapter_name: String,
    pub bytes_transferred: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERR",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LogEntry {
    pub timestamp: String,
    pub level: LogLevel,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct TelemetrySnapshot {
    pub running: bool,
    pub vpn_active: bool,
    pub proxy_active: bool,
    pub is_elevated: bool,
    pub status_message: String,
    pub bottleneck_status: Option<String>,
    pub total_rx_bps: u64,
    pub total_tx_bps: u64,
    pub total_peak_rx_bps: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub total_active_conns: usize,
    pub total_rx_history: Vec<u64>,
    pub total_tx_history: Vec<u64>,
    pub combined_flows: u64,
    pub bypassed_flows: u64,
    pub adapters: Vec<AdapterTelemetry>,
    pub app_speeds: Vec<AppSpeedTelemetry>,
    pub recent_flows: Vec<FlowRecord>,
    pub logs: Vec<LogEntry>,
}

impl Default for TelemetrySnapshot {
    fn default() -> Self {
        Self {
            running: false,
            vpn_active: false,
            proxy_active: false,
            is_elevated: false,
            status_message: "Idle — select adapters and press Start".to_string(),
            bottleneck_status: None,
            total_rx_bps: 0,
            total_tx_bps: 0,
            total_peak_rx_bps: 0,
            total_rx_bytes: 0,
            total_tx_bytes: 0,
            total_active_conns: 0,
            total_rx_history: vec![0; HISTORY_LEN],
            total_tx_history: vec![0; HISTORY_LEN],
            combined_flows: 0,
            bypassed_flows: 0,
            adapters: Vec::new(),
            app_speeds: Vec::new(),
            recent_flows: Vec::new(),
            logs: Vec::new(),
        }
    }
}

/// Lock-free per-app byte accumulator used on the hot I/O copy path so concurrent
/// TCP/UDP flows never contend on a global `RwLock` or allocate strings per chunk.
#[derive(Debug, Default)]
pub struct AppCounter {
    total_bytes: AtomicU64,
    pending_rx: AtomicU64,
}

impl AppCounter {
    #[inline]
    pub fn add_rx(&self, n: u64) {
        if n > 0 {
            self.total_bytes.fetch_add(n, Relaxed);
            self.pending_rx.fetch_add(n, Relaxed);
        }
    }

    #[inline]
    pub fn add_tx(&self, n: u64) {
        if n > 0 {
            self.total_bytes.fetch_add(n, Relaxed);
        }
    }
}

#[derive(Debug)]
struct AppAccumulator {
    counter: Arc<AppCounter>,
    smoothed_rx_bps: u64,
    buckets: VecDeque<(u64, f64)>,
    adapters_seen: HashSet<String>,
    last_active: Instant,
}

impl Default for AppAccumulator {
    fn default() -> Self {
        Self {
            counter: Arc::new(AppCounter::default()),
            smoothed_rx_bps: 0,
            buckets: VecDeque::with_capacity(APP_WINDOW_BUCKETS),
            adapters_seen: HashSet::new(),
            last_active: Instant::now(),
        }
    }
}

const MAX_FILE_LOG_BYTES: usize = 256 * 1024;

#[derive(Debug, Default)]
pub struct TelemetryHub {
    flows: RwLock<VecDeque<FlowRecord>>,
    logs: RwLock<VecDeque<LogEntry>>,
    status_message: RwLock<String>,
    apps: RwLock<HashMap<String, AppAccumulator>>,
    combined_flows: AtomicU64,
    bypassed_flows: AtomicU64,
    version: AtomicU64,
    log_file: Mutex<Option<(std::fs::File, usize)>>,
}

impl TelemetryHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            flows: RwLock::new(VecDeque::with_capacity(MAX_FLOWS)),
            logs: RwLock::new(VecDeque::with_capacity(MAX_LOGS)),
            status_message: RwLock::new("Idle — ready to start".to_string()),
            apps: RwLock::new(HashMap::new()),
            combined_flows: AtomicU64::new(0),
            bypassed_flows: AtomicU64::new(0),
            version: AtomicU64::new(1),
            log_file: Mutex::new(None),
        })
    }

    pub fn enable_file_log(&self, path: std::path::PathBuf) {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        if let Ok(file) = std::fs::File::create(&path) {
            if let Ok(mut g) = self.log_file.lock() {
                *g = Some((file, 0));
            }
        }
    }

    pub fn version(&self) -> u64 {
        self.version.load(Relaxed)
    }

    pub fn record_policy(&self, policy: RoutePolicy) {
        match policy {
            RoutePolicy::Combine => {
                self.combined_flows.fetch_add(1, Relaxed);
            }
            RoutePolicy::BypassPrimary => {
                self.bypassed_flows.fetch_add(1, Relaxed);
            }
            RoutePolicy::DropLoop => {}
        }
    }

    pub fn flow_counts(&self) -> (u64, u64) {
        (
            self.combined_flows.load(Relaxed),
            self.bypassed_flows.load(Relaxed),
        )
    }

    /// Obtains (or registers) a lock-free atomic byte counter for `(exe_name, adapter_name)`
    /// once per flow so hot-path packet/stream reads never take a write lock.
    pub fn register_app_counter(&self, exe_name: &str, adapter_name: &str) -> Arc<AppCounter> {
        if let Ok(guard) = self.apps.read() {
            if let Some(acc) = guard.get(exe_name) {
                if acc.adapters_seen.contains(adapter_name) {
                    return acc.counter.clone();
                }
            }
        }
        if let Ok(mut guard) = self.apps.write() {
            let entry = guard.entry(exe_name.to_string()).or_default();
            entry.adapters_seen.insert(adapter_name.to_string());
            entry.last_active = Instant::now();
            return entry.counter.clone();
        }
        Arc::new(AppCounter::default())
    }

    pub fn record_app_bytes(&self, exe_name: &str, adapter_name: &str, rx: u64, tx: u64) {
        if rx == 0 && tx == 0 {
            return;
        }
        if let Ok(guard) = self.apps.read() {
            if let Some(acc) = guard.get(exe_name) {
                if acc.adapters_seen.contains(adapter_name) {
                    acc.counter.add_rx(rx);
                    acc.counter.add_tx(tx);
                    return;
                }
            }
        }
        let counter = self.register_app_counter(exe_name, adapter_name);
        counter.add_rx(rx);
        counter.add_tx(tx);
    }

    pub fn tick_app_metrics(&self, elapsed_secs: f64) {
        let secs = elapsed_secs.max(0.05);
        if let Ok(mut guard) = self.apps.write() {
            let now = Instant::now();
            for acc in guard.values_mut() {
                let delta = acc.counter.pending_rx.swap(0, Relaxed);
                if delta > 0 {
                    acc.last_active = now;
                }
                if acc.buckets.len() >= APP_WINDOW_BUCKETS {
                    acc.buckets.pop_front();
                }
                acc.buckets.push_back((delta, secs));

                let sum_b: u64 = acc.buckets.iter().map(|(b, _)| *b).sum();
                let sum_s: f64 = acc.buckets.iter().map(|(_, s)| *s).sum::<f64>().max(0.05);
                let win_bps = (sum_b as f64 / sum_s) as u64;
                let idle_tail = acc.buckets.iter().rev().take(6).all(|(b, _)| *b == 0);

                acc.smoothed_rx_bps = if idle_tail {
                    let d = acc.smoothed_rx_bps / 3;
                    if d < 512 { 0 } else { d }
                } else if acc.smoothed_rx_bps == 0 {
                    win_bps
                } else {
                    ((acc.smoothed_rx_bps as f64) * 0.70 + (win_bps as f64) * 0.30) as u64
                };
                if acc.smoothed_rx_bps == 0
                    && now.duration_since(acc.last_active) > Duration::from_secs(60)
                {
                    acc.adapters_seen.clear();
                }
            }
            if guard.len() > 64 {
                guard.retain(|_, acc| {
                    acc.smoothed_rx_bps > 0
                        || now.duration_since(acc.last_active) < Duration::from_secs(600)
                });
            }
        }
    }

    pub fn app_speeds(&self) -> Vec<AppSpeedTelemetry> {
        let mut list: Vec<AppSpeedTelemetry> = self
            .apps
            .read()
            .map(|g| {
                g.iter()
                    .filter_map(|(name, acc)| {
                        let total_bytes = acc.counter.total_bytes.load(Relaxed);
                        if total_bytes >= 16 * 1024 || acc.smoothed_rx_bps > 0 {
                            Some(AppSpeedTelemetry {
                                exe_name: name.clone(),
                                rx_bps: acc.smoothed_rx_bps,
                                total_bytes,
                                adapter_count: acc.adapters_seen.len(),
                            })
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        list.sort_by(|a, b| {
            b.rx_bps
                .cmp(&a.rx_bps)
                .then_with(|| b.total_bytes.cmp(&a.total_bytes))
        });
        list.truncate(8);
        list
    }

    pub fn set_status(&self, msg: impl Into<String>) {
        if let Ok(mut guard) = self.status_message.write() {
            *guard = msg.into();
        }
        self.version.fetch_add(1, Relaxed);
    }

    pub fn status(&self) -> String {
        self.status_message
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn push_log(&self, level: LogLevel, message: impl Into<String>) {
        let msg = message.into();
        let ts = timestamp_hms();
        match level {
            LogLevel::Info => tracing::info!("{msg}"),
            LogLevel::Warn => tracing::warn!("{msg}"),
            LogLevel::Error => tracing::error!("{msg}"),
        }
        if let Ok(mut guard) = self.logs.write() {
            if guard.len() >= MAX_LOGS {
                guard.pop_front();
            }
            guard.push_back(LogEntry {
                timestamp: ts.clone(),
                level,
                message: msg.clone(),
            });
        }
        if let Ok(mut f_guard) = self.log_file.lock() {
            if let Some((ref mut file, ref mut written)) = *f_guard {
                if *written < MAX_FILE_LOG_BYTES {
                    let line = format!("[{ts}] [{}] {msg}\n", level.tag());
                    if file.write_all(line.as_bytes()).is_ok() {
                        *written += line.len();
                    }
                }
            }
        }
        self.version.fetch_add(1, Relaxed);
    }

    pub fn push_flow(
        &self,
        process_name: String,
        destination: String,
        proto: &'static str,
        policy: &'static str,
        adapter_name: String,
        bytes_transferred: u64,
    ) {
        if let Ok(mut guard) = self.flows.write() {
            if guard.len() >= MAX_FLOWS {
                guard.pop_front();
            }
            guard.push_back(FlowRecord {
                timestamp: timestamp_hms(),
                process_name,
                destination,
                proto,
                policy,
                adapter_name,
                bytes_transferred,
            });
        }
        self.version.fetch_add(1, Relaxed);
    }

    pub fn recent_flows(&self) -> Vec<FlowRecord> {
        self.recent_flows_limited(MAX_FLOWS)
    }

    pub fn recent_flows_limited(&self, limit: usize) -> Vec<FlowRecord> {
        self.flows
            .read()
            .map(|g| g.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    pub fn logs(&self) -> Vec<LogEntry> {
        self.logs_limited(MAX_LOGS)
    }

    pub fn logs_limited(&self, limit: usize) -> Vec<LogEntry> {
        self.logs
            .read()
            .map(|g| g.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear_activity(&self) {
        self.combined_flows.store(0, Relaxed);
        self.bypassed_flows.store(0, Relaxed);
        if let Ok(mut guard) = self.flows.write() {
            guard.clear();
        }
        if let Ok(mut guard) = self.logs.write() {
            guard.clear();
        }
        if let Ok(mut guard) = self.apps.write() {
            guard.clear();
        }
        self.version.fetch_add(1, Relaxed);
    }
}

#[cfg(windows)]
pub fn timestamp_hms() -> String {
    #[repr(C)]
    #[derive(Default)]
    struct SystemTimeWin {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLocalTime(st: *mut SystemTimeWin);
    }
    let mut st = SystemTimeWin::default();
    unsafe {
        GetLocalTime(&mut st);
    }
    format!("{:02}:{:02}:{:02}", st.hour, st.minute, st.second)
}

#[cfg(not(windows))]
pub fn timestamp_hms() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = (secs / 3600) % 24;
    let m = (secs / 60) % 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

pub fn format_bps(bps: u64) -> String {
    let mbps = (bps as f64) * 8.0 / 1_000_000.0;
    if mbps >= 100.0 {
        format!("{mbps:.0} Mbps")
    } else if mbps >= 1.0 {
        format!("{mbps:.1} Mbps")
    } else {
        let kbps = (bps as f64) * 8.0 / 1_000.0;
        format!("{kbps:.0} Kbps")
    }
}

pub fn format_mbs(bps: u64) -> String {
    let mbs = (bps as f64) / (1024.0 * 1024.0);
    if mbs >= 1.0 {
        format!("{mbs:.1} MB/s")
    } else {
        let kbs = (bps as f64) / 1024.0;
        format!("{kbs:.0} KB/s")
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const KB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}
