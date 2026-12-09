pub mod adapter;
pub mod api;
pub mod brand;
pub mod config;
pub mod egress;
pub mod engine;
pub mod process;
pub mod proxy;
pub mod range_split;
pub mod scheduler;
pub mod sysproxy;
pub mod telemetry;
#[cfg(feature = "gui")]
pub mod tray;
#[cfg(feature = "gui")]
pub mod ui;
pub mod vpn;

pub use api::{ConnectedStream, QatiEngine, QatiEngineBuilder};
pub use config::{
    AccentColor, AdapterPref, ExperimentalConfig, OutputMode, QatiConfig, SchedulerMode,
};
pub use telemetry::{AdapterTelemetry, AppSpeedTelemetry, LinkHealth, TelemetrySnapshot};
