use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum OutputMode {
    #[default]
    VpnWhitelist,
    VpnGlobal,
    ProxyOnly,
    VpnAndProxy,
}

impl OutputMode {
    pub const ALL: [Self; 4] = [
        Self::VpnWhitelist,
        Self::VpnGlobal,
        Self::ProxyOnly,
        Self::VpnAndProxy,
    ];

    pub fn uses_vpn(self) -> bool {
        matches!(self, Self::VpnWhitelist | Self::VpnGlobal | Self::VpnAndProxy)
    }

    pub fn uses_proxy(self) -> bool {
        matches!(self, Self::ProxyOnly | Self::VpnAndProxy)
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::VpnWhitelist => "VPN + App Whitelist",
            Self::VpnGlobal => "Global VPN (All Apps)",
            Self::ProxyOnly => "SOCKS5 / HTTP Proxy Only",
            Self::VpnAndProxy => "VPN Whitelist + Proxy",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::VpnWhitelist => {
                "Only whitelisted apps (e.g. Steam) split across all adapters; all other apps stay on your Primary NIC."
            }
            Self::VpnGlobal => {
                "Routes all IPv4 traffic on Windows through the virtual VPN across enabled adapters."
            }
            Self::ProxyOnly => {
                "Runs a local SOCKS5 + HTTP proxy without installing virtual VPN routes (no driver needed)."
            }
            Self::VpnAndProxy => {
                "Runs both Wintun per-process VPN and the local SOCKS5 / HTTP proxy simultaneously."
            }
        }
    }
}

impl std::fmt::Display for OutputMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.title())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SchedulerMode {
    #[default]
    #[serde(alias = "Adaptive")]
    BbrHeadroom,
    #[serde(alias = "WeightedLeastConn")]
    BanditUcb1,
    #[serde(alias = "WeightedRoundRobin")]
    DeficitByteFair,
}

impl SchedulerMode {
    pub const ALL: [Self; 3] = [
        Self::BbrHeadroom,
        Self::BanditUcb1,
        Self::DeficitByteFair,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::BbrHeadroom => "BBR-Headroom (BtlBw + Bloat)",
            Self::BanditUcb1 => "D-UCB1 Bandit (Adaptive RL)",
            Self::DeficitByteFair => "Byte-Deficit DWRR (Weighted)",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Self::BbrHeadroom => "BBR-Headroom",
            Self::BanditUcb1 => "D-UCB1",
            Self::DeficitByteFair => "Byte-Deficit",
        }
    }
}

impl std::fmt::Display for SchedulerMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.title())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterPref {
    pub enabled: bool,
    pub weight: u32,
    pub is_primary: bool,
    pub data_cap_mb: Option<u64>,
}

impl Default for AdapterPref {
    fn default() -> Self {
        Self {
            enabled: true,
            weight: 5,
            is_primary: false,
            data_cap_mb: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AccentColor {
    #[default]
    Purple,
    Orange,
    Emerald,
    Crimson,
    White,
}

impl AccentColor {
    pub const fn all() -> [AccentColor; 5] {
        [
            AccentColor::Purple,
            AccentColor::Orange,
            AccentColor::Emerald,
            AccentColor::Crimson,
            AccentColor::White,
        ]
    }

    pub const fn label(&self) -> &'static str {
        match self {
            AccentColor::Purple => "Purple",
            AccentColor::Orange => "Orange",
            AccentColor::Emerald => "Emerald",
            AccentColor::Crimson => "Crimson",
            AccentColor::White => "White",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExperimentalConfig {
    /// Master switch for Iranian-operator / experimental throughput boosts.
    pub enabled: bool,
    /// Multi-worker 256 KB Range chunking + aggressive slow-chunk killer (>1.5s).
    pub turbo_chunking: bool,
    /// Per-(adapter, CDN IP) EWMA throughput scoring across all DNS A records.
    pub cdn_edge_scoring: bool,
    /// Split TLS ClientHello into 3B + rest (1 ms gap) on port 443 to bypass SNI throttles.
    pub tls_hello_split: bool,
    /// Race carrier DNS against 1.1.1.1 and 8.8.8.8 pinned to the same adapter.
    pub parallel_dns_race: bool,
}

impl Default for ExperimentalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            turbo_chunking: true,
            cdn_edge_scoring: true,
            tls_hello_split: true,
            parallel_dns_race: true,
        }
    }
}

impl ExperimentalConfig {
    pub const fn use_turbo_chunking(&self) -> bool {
        self.enabled && self.turbo_chunking
    }
    pub const fn use_cdn_edge_scoring(&self) -> bool {
        self.enabled && self.cdn_edge_scoring
    }
    pub const fn use_tls_hello_split(&self) -> bool {
        self.enabled && self.tls_hello_split
    }
    pub const fn use_parallel_dns_race(&self) -> bool {
        self.enabled && self.parallel_dns_race
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QatiConfig {
    pub output_mode: OutputMode,
    pub scheduler_mode: SchedulerMode,
    pub accent: AccentColor,
    pub experimental: ExperimentalConfig,
    pub proxy_bind_addr: String,
    pub proxy_port: u16,
    pub set_system_proxy: bool,
    pub adapter_prefs: HashMap<String, AdapterPref>,
    pub whitelist: Vec<String>,
    pub sticky_ports: Vec<u16>,
    pub minimize_to_tray: bool,
    pub force_ipv4_dns: bool,
    pub block_quic_udp443: bool,
    pub race_delay_ms: u64,
    pub connect_timeout_ms: u64,
    pub diagnostic_log: bool,
}

impl Default for QatiConfig {
    fn default() -> Self {
        Self {
            output_mode: OutputMode::VpnWhitelist,
            scheduler_mode: SchedulerMode::BbrHeadroom,
            accent: AccentColor::Purple,
            experimental: ExperimentalConfig::default(),
            proxy_bind_addr: "127.0.0.1".to_string(),
            proxy_port: 1080,
            set_system_proxy: false,
            adapter_prefs: HashMap::new(),
            whitelist: vec![
                "steam.exe".to_string(),
                "steamwebhelper.exe".to_string(),
                "steamservice.exe".to_string(),
            ],
            sticky_ports: Vec::new(),
            minimize_to_tray: true,
            force_ipv4_dns: true,
            block_quic_udp443: false,
            race_delay_ms: 300,
            connect_timeout_ms: 4000,
            diagnostic_log: false,
        }
    }
}

impl QatiConfig {
    pub fn config_path() -> PathBuf {
        if let Some(dirs) = directories::ProjectDirs::from("io", "qati", "Qati") {
            return dirs.config_dir().join("qati.toml");
        }
        PathBuf::from("qati.toml")
    }

    pub fn load() -> Self {
        let path = Self::config_path();
        if let Ok(raw) = fs::read_to_string(&path) {
            match toml::from_str::<Self>(&raw) {
                Ok(mut cfg) => {
                    cfg.sanitize();
                    return cfg;
                }
                Err(e) => {
                    tracing::warn!("Failed to parse {}: {e}; backing up to .bak", path.display());
                    let bak = path.with_extension("toml.bak");
                    let _ = fs::copy(&path, &bak);
                }
            }
        }
        Self::default()
    }

    pub fn sanitize(&mut self) {
        if self.proxy_port == 0 {
            self.proxy_port = 1080;
        }
        self.race_delay_ms = self.race_delay_ms.clamp(50, 5000);
        self.connect_timeout_ms = self.connect_timeout_ms.clamp(500, 30_000);
        for pref in self.adapter_prefs.values_mut() {
            pref.weight = pref.weight.clamp(1, 10);
        }
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path = Self::config_path();
        Self::save_to_path(self, &path)
    }

    pub fn save_to_path(&self, path: &std::path::Path) -> std::io::Result<()> {
        static SAVE_TMP_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let encoded = toml::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let seq = SAVE_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("toml.{}.{}.tmp", std::process::id(), seq));
        fs::write(&tmp, encoded)?;
        atomic_replace_file(&tmp, path)
    }

    pub fn normalize_whitelist_entry(name: &str) -> Option<String> {
        let trimmed = name.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            return None;
        }
        let exe = trimmed.rsplit(['/', '\\']).next().unwrap_or("").trim();
        if exe.is_empty() || exe == "." || exe == ".." || exe == ".exe" {
            None
        } else if exe.ends_with(".exe") {
            Some(exe.to_string())
        } else {
            Some(format!("{exe}.exe"))
        }
    }
}

#[cfg(windows)]
fn atomic_replace_file(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        let _ = fs::remove_file(src);
        Err(err)
    }
}

#[cfg(not(windows))]
fn atomic_replace_file(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_includes_steam_whitelist() {
        let cfg = QatiConfig::default();
        assert_eq!(cfg.output_mode, OutputMode::VpnWhitelist);
        assert_eq!(cfg.scheduler_mode, SchedulerMode::BbrHeadroom);
        assert_eq!(cfg.proxy_port, 1080);
        assert!(cfg.whitelist.contains(&"steam.exe".to_string()));
        assert!(cfg.whitelist.contains(&"steamwebhelper.exe".to_string()));
    }

    #[test]
    fn toml_round_trip() {
        let mut adapter_prefs = HashMap::new();
        adapter_prefs.insert(
            "USB Ethernet".to_string(),
            AdapterPref {
                enabled: true,
                weight: 9,
                is_primary: false,
                data_cap_mb: Some(5000),
            },
        );
        let cfg = QatiConfig {
            output_mode: OutputMode::VpnAndProxy,
            scheduler_mode: SchedulerMode::BanditUcb1,
            proxy_bind_addr: "0.0.0.0".to_string(),
            proxy_port: 7890,
            sticky_ports: vec![27015, 27016],
            adapter_prefs,
            ..Default::default()
        };

        let dir = std::env::temp_dir().join(format!("qati_cfg_test_{}", std::process::id()));
        let path = dir.join("qati.toml");
        cfg.save_to_path(&path).expect("save config");
        let loaded: QatiConfig =
            toml::from_str(&fs::read_to_string(&path).expect("read config")).expect("parse toml");
        assert_eq!(cfg, loaded);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_whitelist_adds_exe() {
        assert_eq!(
            QatiConfig::normalize_whitelist_entry("  C:\\Games\\Steam.EXE "),
            Some("steam.exe".to_string())
        );
        assert_eq!(
            QatiConfig::normalize_whitelist_entry("aria2c"),
            Some("aria2c.exe".to_string())
        );
        assert_eq!(QatiConfig::normalize_whitelist_entry("   "), None);
    }

    #[test]
    fn accent_and_experimental_config_roundtrip() {
        let mut cfg = QatiConfig::default();
        assert_eq!(cfg.accent, AccentColor::Purple);
        assert!(!cfg.experimental.enabled);
        assert!(!cfg.experimental.use_turbo_chunking());

        cfg.accent = AccentColor::Emerald;
        cfg.experimental.enabled = true;
        cfg.experimental.tls_hello_split = false;
        assert!(cfg.experimental.use_turbo_chunking());
        assert!(cfg.experimental.use_cdn_edge_scoring());
        assert!(!cfg.experimental.use_tls_hello_split());
        assert!(cfg.experimental.use_parallel_dns_race());

        let encoded = toml::to_string_pretty(&cfg).expect("encode toml");
        let decoded: QatiConfig = toml::from_str(&encoded).expect("decode toml");
        assert_eq!(cfg, decoded);
    }

    #[test]
    fn diagnostic_log_defaults_false_and_roundtrips() {
        let mut cfg = QatiConfig::default();
        assert!(!cfg.diagnostic_log);

        cfg.diagnostic_log = true;
        let encoded = toml::to_string_pretty(&cfg).expect("encode toml");
        let decoded: QatiConfig = toml::from_str(&encoded).expect("decode toml");
        assert!(decoded.diagnostic_log);
        assert_eq!(cfg, decoded);

        let partial: QatiConfig = toml::from_str("proxy_port = 1081\n").expect("partial toml");
        assert!(!partial.diagnostic_log);
    }
}
