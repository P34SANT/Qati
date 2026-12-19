use crate::adapter::AdapterInfo;
use crate::process::RoutePolicy;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufWriter, Write as _};
use std::path::PathBuf;
use std::sync::atomic::{
    AtomicBool, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const HISTORY_LEN: usize = 60;
const MAX_FLOWS: usize = 100;
const MAX_LOGS: usize = 200;
const APP_WINDOW_BUCKETS: usize = 12;
pub const DEFAULT_DIAG_MAX_BYTES: u64 = 16 * 1024 * 1024;
const DIAG_CHANNEL_CAP: usize = 4096;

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
    pub diag_active: bool,
    pub diag_log_path: Option<String>,
    pub diag_bytes_written: u64,
    pub diag_dropped_events: u64,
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
            diag_active: false,
            diag_log_path: None,
            diag_bytes_written: 0,
            diag_dropped_events: 0,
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

#[derive(Debug)]
enum DiagCmd {
    Line(String),
    Flush(SyncSender<()>),
    Stop,
}

#[derive(Debug, Clone)]
struct DiagSender {
    tx: SyncSender<DiagCmd>,
    path: PathBuf,
}

#[derive(Debug, Default)]
pub struct DiagnosticLogger {
    enabled: AtomicBool,
    bytes_written: Arc<AtomicU64>,
    dropped_events: Arc<AtomicU64>,
    sender: RwLock<Option<DiagSender>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl DiagnosticLogger {
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Relaxed)
    }

    pub fn log_path(&self) -> Option<PathBuf> {
        self.sender
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.path.clone()))
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written.load(Relaxed)
    }

    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Relaxed)
    }

    pub fn enable_with_limit(&self, dir: PathBuf, max_bytes: u64) -> Option<PathBuf> {
        let mut w_guard = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        if self.enabled.load(Acquire) {
            return self.log_path();
        }
        if let Err(e) = std::fs::create_dir_all(&dir) {
            tracing::warn!("Failed to create diagnostic log dir {}: {e}", dir.display());
            return None;
        }
        let path = dir.join("qati-diag.jsonl");
        let file = match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!("Failed to open diagnostic log {}: {e}", path.display());
                return None;
            }
        };
        let initial_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.bytes_written.store(initial_len, Relaxed);
        self.dropped_events.store(0, Relaxed);

        let (tx, rx) = mpsc::sync_channel::<DiagCmd>(DIAG_CHANNEL_CAP);
        let bytes_counter = self.bytes_written.clone();
        let thread_path = path.clone();
        let cap = max_bytes.max(256);

        let join = match std::thread::Builder::new()
            .name("qati-diag-log".into())
            .spawn(move || {
                run_diag_writer(rx, thread_path, file, initial_len, cap, bytes_counter);
            }) {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!("Failed to spawn diagnostic log writer thread: {e}");
                return None;
            }
        };

        if let Ok(mut s_guard) = self.sender.write() {
            *s_guard = Some(DiagSender {
                tx,
                path: path.clone(),
            });
        }
        *w_guard = Some(join);
        self.enabled.store(true, Release);
        Some(path)
    }

    pub fn disable(&self) {
        self.enabled.store(false, Release);
        let mut w_guard = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        let sender = self
            .sender
            .write()
            .ok()
            .and_then(|mut s_guard| s_guard.take());
        if let Some(s) = sender {
            let _ = s.tx.try_send(DiagCmd::Stop);
        }
        if let Some(join) = w_guard.take() {
            let _ = join.join();
        }
    }

    pub fn flush(&self) {
        if !self.enabled.load(Acquire) {
            return;
        }
        let tx_opt = self
            .sender
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.tx.clone()));
        if let Some(tx) = tx_opt {
            let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
            if tx.send(DiagCmd::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv_timeout(Duration::from_millis(500));
            }
        }
    }

    #[inline]
    pub fn record(&self, event: &'static str, fields: serde_json::Value) {
        if !self.enabled.load(Relaxed) {
            return;
        }
        self.record_slow(event, fields);
    }

    fn record_slow(&self, event: &'static str, fields: serde_json::Value) {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "ts_ms".to_string(),
            serde_json::Value::from(crate::scheduler::now_ms()),
        );
        obj.insert("wall".to_string(), serde_json::Value::from(timestamp_hms()));
        obj.insert("event".to_string(), serde_json::Value::from(event));
        match fields {
            serde_json::Value::Object(map) => {
                for (k, v) in map {
                    obj.entry(k).or_insert(v);
                }
            }
            other if !other.is_null() => {
                obj.insert("data".to_string(), other);
            }
            _ => {}
        }
        let Ok(line) = serde_json::to_string(&serde_json::Value::Object(obj)) else {
            return;
        };
        if let Ok(guard) = self.sender.read() {
            if let Some(ref s) = *guard {
                if let Err(TrySendError::Full(_)) = s.tx.try_send(DiagCmd::Line(line)) {
                    self.dropped_events.fetch_add(1, Relaxed);
                }
            }
        }
    }
}

impl Drop for DiagnosticLogger {
    fn drop(&mut self) {
        self.disable();
    }
}

fn run_diag_writer(
    rx: mpsc::Receiver<DiagCmd>,
    path: PathBuf,
    initial_file: std::fs::File,
    mut cur_written: u64,
    max_bytes: u64,
    bytes_counter: Arc<AtomicU64>,
) {
    let mut writer = Some(BufWriter::new(initial_file));
    let mut dirty = false;
    let mut last_flush = Instant::now();

    loop {
        match rx.recv_timeout(Duration::from_millis(750)) {
            Ok(DiagCmd::Line(line)) => {
                if let Some(ref mut w) = writer {
                    if w.write_all(line.as_bytes()).is_ok() && w.write_all(b"\n").is_ok() {
                        cur_written = cur_written.saturating_add(line.len() as u64 + 1);
                        bytes_counter.store(cur_written, Release);
                        dirty = true;
                        if cur_written <= 4096 || last_flush.elapsed() >= Duration::from_millis(750) {
                            let _ = w.flush();
                            dirty = false;
                            last_flush = Instant::now();
                        }
                    }
                }
                if cur_written >= max_bytes {
                    if let Some(mut old_w) = writer.take() {
                        let _ = old_w.flush();
                    }
                    let prev_path = path.with_extension("prev.jsonl");
                    let _ = std::fs::remove_file(&prev_path);
                    let _ = std::fs::rename(&path, &prev_path);
                    if let Ok(fresh) = std::fs::File::create(&path) {
                        writer = Some(BufWriter::new(fresh));
                    }
                    cur_written = 0;
                    bytes_counter.store(0, Release);
                    dirty = false;
                    last_flush = Instant::now();
                }
            }
            Ok(DiagCmd::Flush(ack)) => {
                if let Some(ref mut w) = writer {
                    let _ = w.flush();
                }
                dirty = false;
                last_flush = Instant::now();
                let _ = ack.send(());
            }
            Ok(DiagCmd::Stop) | Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {
                if dirty {
                    if let Some(ref mut w) = writer {
                        let _ = w.flush();
                    }
                    dirty = false;
                    last_flush = Instant::now();
                }
            }
        }
    }

    if let Some(ref mut w) = writer {
        let _ = w.flush();
    }
}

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
    diag: DiagnosticLogger,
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
            diag: DiagnosticLogger::default(),
        })
    }

    #[inline]
    pub fn is_diag_enabled(&self) -> bool {
        self.diag.is_enabled()
    }

    pub fn set_diagnostic_logging(&self, enabled: bool, dir: PathBuf) -> Option<PathBuf> {
        let out = if enabled {
            self.diag.enable_with_limit(dir, DEFAULT_DIAG_MAX_BYTES)
        } else {
            self.diag.disable();
            None
        };
        self.version.fetch_add(1, Relaxed);
        out
    }

    pub fn diag_log_path(&self) -> Option<PathBuf> {
        self.diag.log_path()
    }

    pub fn diag_bytes_written(&self) -> u64 {
        self.diag.bytes_written()
    }

    pub fn diag_dropped_events(&self) -> u64 {
        self.diag.dropped_events()
    }

    pub fn flush_diag(&self) {
        self.diag.flush();
    }

    #[inline]
    pub fn record_diag(&self, event: &'static str, fields: serde_json::Value) {
        self.diag.record(event, fields);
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
        if self.diag.is_enabled() {
            self.diag.record(
                "log",
                serde_json::json!({ "level": level.tag(), "msg": &msg }),
            );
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
            // Zero active app accumulators in place so existing AppByteTracker Arcs
            // keep reporting post-reset traffic instead of being orphaned.
            for acc in guard.values_mut() {
                acc.counter.total_bytes.store(0, Relaxed);
                acc.counter.pending_rx.store(0, Relaxed);
                acc.smoothed_rx_bps = 0;
                acc.buckets.clear();
                acc.adapters_seen.clear();
            }
        }
        self.version.fetch_add(1, Relaxed);
    }
}

#[cfg(all(windows, not(miri)))]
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

#[cfg(all(not(windows), not(miri)))]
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

#[cfg(miri)]
pub fn timestamp_hms() -> String {
    "00:00:00".to_string()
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

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_dir(name: &str) -> PathBuf {
        let id = TEST_DIR_SEQ.fetch_add(1, Relaxed);
        std::env::temp_dir().join(format!(
            "qati_diag_test_{name}_{}_{}",
            std::process::id(),
            id
        ))
    }

    #[test]
    fn diag_logger_off_is_noop() {
        let hub = TelemetryHub::new();
        assert!(!hub.is_diag_enabled());
        hub.record_diag("tcp_dial", serde_json::json!({ "ok": true }));
        assert_eq!(hub.diag_bytes_written(), 0);
        assert_eq!(hub.diag_dropped_events(), 0);
        assert!(hub.diag_log_path().is_none());
    }

    #[test]
    fn diag_logger_writes_valid_jsonl_and_flushes() {
        let dir = unique_temp_dir("valid");
        let hub = TelemetryHub::new();
        let path = hub
            .set_diagnostic_logging(true, dir.clone())
            .expect("enable diag log");
        assert!(hub.is_diag_enabled());
        assert_eq!(hub.diag_log_path().as_deref(), Some(path.as_path()));

        hub.record_diag(
            "tcp_dial",
            serde_json::json!({ "ok": true, "proc": "steam.exe", "dial_ms": 12 }),
        );
        hub.push_log(LogLevel::Info, "hello diag");
        hub.flush_diag();
        hub.set_diagnostic_logging(false, dir.clone());
        assert!(!hub.is_diag_enabled());

        let raw = std::fs::read_to_string(&path).expect("read jsonl");
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2);
        let first: serde_json::Value = serde_json::from_str(lines[0]).expect("valid json 1");
        assert_eq!(first["event"], "tcp_dial");
        assert_eq!(first["proc"], "steam.exe");
        assert!(first["ts_ms"].is_u64());
        assert!(first["wall"].is_string());

        let second: serde_json::Value = serde_json::from_str(lines[1]).expect("valid json 2");
        assert_eq!(second["event"], "log");
        assert_eq!(second["msg"], "hello diag");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diag_logger_rotates_to_prev_jsonl() {
        let dir = unique_temp_dir("rotate");
        let logger = DiagnosticLogger::default();
        let path = logger
            .enable_with_limit(dir.clone(), 400)
            .expect("enable limited logger");
        for i in 0..20 {
            logger.record(
                "tick_1s",
                serde_json::json!({ "seq": i, "payload": "sample_metadata_record_padding_1234567890" }),
            );
        }
        logger.disable();

        let prev_path = path.with_extension("prev.jsonl");
        assert!(prev_path.is_file(), "expected rotated prev file");
        assert!(path.is_file(), "expected active log file");
        for line in std::fs::read_to_string(&prev_path).unwrap().lines() {
            let _: serde_json::Value = serde_json::from_str(line).expect("valid prev jsonl line");
        }
        for line in std::fs::read_to_string(&path).unwrap().lines() {
            let _: serde_json::Value = serde_json::from_str(line).expect("valid current jsonl line");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diagnostic_logger_flushes_under_continuous_stream_without_manual_flush() {
        let dir = unique_temp_dir("stream_flush");
        let logger = DiagnosticLogger::default();
        let path = logger
            .enable_with_limit(dir.clone(), DEFAULT_DIAG_MAX_BYTES)
            .expect("enable logger");

        for i in 0..6 {
            logger.record("tick_1s", serde_json::json!({ "seq": i }));
            std::thread::sleep(Duration::from_millis(80));
        }

        // Wait briefly for writer thread to process queued events without calling flush() or disable().
        std::thread::sleep(Duration::from_millis(120));
        let raw = std::fs::read_to_string(&path).expect("read live diag file");
        let lines: Vec<&str> = raw.lines().collect();
        assert!(
            !lines.is_empty(),
            "expected diagnostic log to flush to disk during continuous events"
        );
        for line in lines {
            let _: serde_json::Value = serde_json::from_str(line).expect("valid live jsonl line");
        }

        logger.disable();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
