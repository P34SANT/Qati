#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

use qati::benchmark::{run_live_benchmark, run_local_offline_benchmark};
use qati::config::{ExperimentalConfig, OutputMode, QatiConfig};
use qati::engine::{print_diagnostics_and_exit, EngineCommand, EngineHandle};
use qati::ui::QatiApp;
use std::sync::OnceLock;
use tracing_subscriber::EnvFilter;

#[cfg(windows)]
fn attach_parent_console() {
    extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_parent_console() {}

#[cfg(windows)]
fn install_shutdown_handler(engine: EngineHandle) {
    static HANDLER_ENGINE: OnceLock<EngineHandle> = OnceLock::new();
    let _ = HANDLER_ENGINE.set(engine);

    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> i32>,
            add: i32,
        ) -> i32;
    }

    unsafe extern "system" fn on_ctrl_event(ctrl_type: u32) -> i32 {
        // CTRL_C_EVENT(0), CTRL_BREAK_EVENT(1), CTRL_CLOSE_EVENT(2), CTRL_LOGOFF_EVENT(5), CTRL_SHUTDOWN_EVENT(6)
        if matches!(ctrl_type, 0 | 1 | 2 | 5 | 6) {
            if let Some(eng) = HANDLER_ENGINE.get() {
                eng.shutdown_blocking();
            }
        }
        0 // let default OS handler exit cleanly after our cleanup
    }

    unsafe {
        let _ = SetConsoleCtrlHandler(Some(on_ctrl_event), 1);
    }
}

#[cfg(not(windows))]
fn install_shutdown_handler(_engine: EngineHandle) {}

fn main() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--list") {
        attach_parent_console();
        let _ = print_diagnostics_and_exit();
        return;
    }

    if args.iter().any(|a| a == "--benchmark-local") {
        attach_parent_console();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("benchmark runtime");
        if let Err(e) = rt.block_on(run_local_offline_benchmark()) {
            eprintln!("Local benchmark error: {e}");
        }
        return;
    }

    if let Some(url) = args
        .windows(2)
        .find_map(|w| if w[0] == "--benchmark" { Some(w[1].clone()) } else { None })
    {
        attach_parent_console();
        let size_mb = args
            .windows(2)
            .find_map(|w| if w[0] == "--size-mb" { w[1].parse::<u64>().ok() } else { None })
            .unwrap_or(16);
        let streams = args
            .windows(2)
            .find_map(|w| if w[0] == "--streams" { w[1].parse::<usize>().ok() } else { None })
            .unwrap_or(6);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("benchmark runtime");
        if let Err(e) = rt.block_on(run_live_benchmark(&url, size_mb, streams)) {
            eprintln!("Benchmark error: {e}");
        }
        return;
    }

    let headless = args.iter().any(|a| a == "--headless");
    let proxy_only = args.iter().any(|a| a == "--proxy-only");
    let boost = args.iter().any(|a| a == "--boost");
    let custom_port: Option<u16> = args
        .windows(2)
        .find_map(|w| if w[0] == "--port" { w[1].parse::<u16>().ok() } else { None });

    if headless {
        attach_parent_console();
    }

    let has_overrides = proxy_only || boost || custom_port.is_some();
    let engine = if has_overrides {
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
        // Don't overwrite disk config with temporary CLI override flags.
        EngineHandle::spawn_with_config(cfg, !headless)
    } else {
        EngineHandle::spawn()
    };

    install_shutdown_handler(engine.clone());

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
