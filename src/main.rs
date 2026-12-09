#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

use qati::config::{ExperimentalConfig, OutputMode, QatiConfig};
use qati::engine::{print_diagnostics_and_exit, EngineCommand, EngineHandle};
use qati::ui::QatiApp;
use tracing_subscriber::EnvFilter;

fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--list") {
        let _ = print_diagnostics_and_exit();
        return;
    }

    let headless = args.iter().any(|a| a == "--headless");
    let proxy_only = args.iter().any(|a| a == "--proxy-only");
    let boost = args.iter().any(|a| a == "--boost");
    let custom_port: Option<u16> = args
        .windows(2)
        .find_map(|w| if w[0] == "--port" { w[1].parse::<u16>().ok() } else { None });

    let has_overrides = proxy_only || boost || custom_port.is_some();
    let engine = if headless && has_overrides {
        let mut cfg = QatiConfig::load();
        if proxy_only {
            cfg.output_mode = OutputMode::ProxyOnly;
        }
        if let Some(p) = custom_port {
            cfg.proxy_port = p.max(1);
        }
        if boost {
            cfg.experimental = ExperimentalConfig {
                enabled: true,
                ..Default::default()
            };
        }
        EngineHandle::spawn_with_config(cfg, false)
    } else {
        EngineHandle::spawn()
    };

    if headless {
        engine.send(EngineCommand::Start);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("headless runtime");
        rt.block_on(async {
            let _ = tokio::signal::ctrl_c().await;
        });
        engine.shutdown_blocking();
        return;
    }

    if let Err(e) = QatiApp::run(engine.clone()) {
        eprintln!("GUI error: {e}");
    }
    engine.shutdown_blocking();
}
