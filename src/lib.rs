pub mod adapter;
pub mod api;
pub mod autopilot;
pub mod benchmark;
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
pub mod updater;
pub mod vpn;
#[cfg(kani)]
mod kani_proofs;

pub use adapter::{AdapterInfo, AdapterKind};
pub use api::{ConnectedReadHalf, ConnectedStream, ConnectedWriteHalf, QatiEngine, QatiEngineBuilder};
pub use config::{
    AccentColor, AdapterPref, ExperimentalConfig, OutputMode, QatiConfig, SchedulerMode,
};
pub use engine::{EngineCommand, EngineHandle};
pub use telemetry::{AdapterTelemetry, AppSpeedTelemetry, LinkHealth, TelemetrySnapshot};
