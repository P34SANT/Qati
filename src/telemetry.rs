use crate::adapter::AdapterInfo;
use crate::process::RoutePolicy;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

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

#[derive(Debug, Default)]
struct AppAccumulator {
    total_bytes: u64,
    pending_rx: u64,
    smoothed_rx_bps: u64,
    buckets: VecDeque<(u64, f64)>,
    adapters_seen: HashSet<String>,
}

#[derive(Debug, Default)]
pub struct TelemetryHub {
    flows: RwLock<VecDeque<FlowRecord>>,
    logs: RwLock<VecDeque<LogEntry>>,
    status_message: RwLock<String>,
    apps: RwLock<HashMap<String, AppAccumulator>>,
    combined_flows: AtomicU64,
    bypassed_flows: AtomicU64,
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
        })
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

    pub fn record_app_bytes(&self, exe_name: &str, adapter_name: &str, rx: u64, tx: u64) {
        if rx == 0 && tx == 0 {
            return;
        }
        if let Ok(mut guard) = self.apps.write() {
            let entry = guard.entry(exe_name.to_string()).or_default();
            entry.total_bytes = entry.total_bytes.saturating_add(rx + tx);
            entry.pending_rx = entry.pending_rx.saturating_add(rx);
            entry.adapters_seen.insert(adapter_name.to_string());
        }
    }

    pub fn tick_app_metrics(&self, elapsed_secs: f64) {
        let secs = elapsed_secs.max(0.05);
        if let Ok(mut guard) = self.apps.write() {
            for acc in guard.values_mut() {
                let delta = std::mem::take(&mut acc.pending_rx);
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
            }
        }
    }

    pub fn app_speeds(&self) -> Vec<AppSpeedTelemetry> {
        let mut list: Vec<AppSpeedTelemetry> = self
            .apps
            .read()
            .map(|g| {
                g.iter()
                    .filter(|(_, acc)| acc.total_bytes >= 16 * 1024 || acc.smoothed_rx_bps > 0)
                    .map(|(name, acc)| AppSpeedTelemetry {
                        exe_name: name.clone(),
                        rx_bps: acc.smoothed_rx_bps,
                        total_bytes: acc.total_bytes,
                        adapter_count: acc.adapters_seen.len(),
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
    }

    pub fn status(&self) -> String {
        self.status_message
            .read()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn push_log(&self, level: LogLevel, message: impl Into<String>) {
        let msg = message.into();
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
                timestamp: timestamp_hms(),
                level,
                message: msg,
            });
        }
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
    }

    pub fn recent_flows(&self) -> Vec<FlowRecord> {
        self.flows
            .read()
            .map(|g| g.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    pub fn logs(&self) -> Vec<LogEntry> {
        self.logs
            .read()
            .map(|g| g.iter().rev().cloned().collect())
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
    }
}

pub fn timestamp_hms() -> String {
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
