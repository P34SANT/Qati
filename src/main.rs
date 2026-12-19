#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

use qati::benchmark::{run_live_benchmark, run_local_offline_benchmark};
use qati::config::{OutputMode, QatiConfig};
use qati::engine::{print_diagnostics_and_exit, EngineCommand, EngineHandle};
#[cfg(feature = "gui")]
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

#[cfg(windows)]
struct SingleInstanceGuard(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
        }
        if !self.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn acquire_single_instance(headless: bool) -> Option<SingleInstanceGuard> {
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const SW_RESTORE: i32 = 9;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(
            lp_mutex_attributes: *const std::ffi::c_void,
            b_initial_owner: i32,
            lp_name: *const u16,
        ) -> *mut std::ffi::c_void;
        fn GetLastError() -> u32;
        fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> *mut std::ffi::c_void;
        fn ShowWindow(h_wnd: *mut std::ffi::c_void, n_cmd_show: i32) -> i32;
        fn SetForegroundWindow(h_wnd: *mut std::ffi::c_void) -> i32;
    }

    let name: Vec<u16> = "Local\\QatiSingleInstanceMutex\0".encode_utf16().collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Some(SingleInstanceGuard(std::ptr::null_mut()));
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe {
            let _ = CloseHandle(handle);
        }
        if !headless {
            let title: Vec<u16> = "Qati\0".encode_utf16().collect();
            let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
            if !hwnd.is_null() {
                unsafe {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                    let _ = SetForegroundWindow(hwnd);
                }
            }
        }
        return None;
    }
    Some(SingleInstanceGuard(handle))
}

#[cfg(not(windows))]
fn acquire_single_instance(_headless: bool) -> Option<()> {
    Some(())
}

fn parse_u64_flag(args: &[String], flag: &str, default: u64) -> u64 {
    let Some(idx) = args.iter().position(|a| a == flag) else {
        return default;
    };
    let Some(raw) = args.get(idx + 1) else {
        eprintln!("Missing value for {flag}");
        std::process::exit(2);
    };
    match raw.parse::<u64>() {
        Ok(v) if v > 0 => v,
        _ => {
            eprintln!("Invalid positive integer for {flag}: {raw}");
            std::process::exit(2);
        }
    }
}

fn parse_optional_port_flag(args: &[String]) -> Option<u16> {
    let idx = args.iter().position(|a| a == "--port")?;
    let Some(raw) = args.get(idx + 1) else {
        eprintln!("Missing value for --port");
        std::process::exit(2);
    };
    match raw.parse::<u16>() {
        Ok(v) if v >= 1 => Some(v),
        _ => {
            eprintln!("Invalid port for --port (expected 1..=65535): {raw}");
            std::process::exit(2);
        }
    }
}

fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let log_path = qati::engine::log_file_path();
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            use std::io::Write as _;
            let _ = writeln!(f, "[PANIC] {info}");
        }
        prev(info);
    }));
}

fn main() {
    install_panic_hook();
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
            std::process::exit(1);
        }
        return;
    }

    if let Some(bench_idx) = args.iter().position(|a| a == "--benchmark") {
        attach_parent_console();
        let Some(url) = args.get(bench_idx + 1).cloned() else {
            eprintln!("Missing URL for --benchmark");
            std::process::exit(2);
        };
        let size_mb = parse_u64_flag(&args, "--size-mb", 16);
        let streams = parse_u64_flag(&args, "--streams", 6) as usize;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("benchmark runtime");
        if let Err(e) = rt.block_on(run_live_benchmark(&url, size_mb, streams)) {
            eprintln!("Benchmark error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let headless = args.iter().any(|a| a == "--headless") || !cfg!(feature = "gui");
    let proxy_only = args.iter().any(|a| a == "--proxy-only");
    let boost = args.iter().any(|a| a == "--boost");
    let diag_log = args.iter().any(|a| a == "--diag-log");
    let custom_port = parse_optional_port_flag(&args);

    if headless {
        attach_parent_console();
    }

    let Some(_instance_guard) = acquire_single_instance(headless) else {
        if headless {
            eprintln!("Qati is already running.");
        }
        return;
    };

    let has_overrides = proxy_only || boost || diag_log || custom_port.is_some();
    let persist = !headless && !has_overrides;
    let engine = if has_overrides || !persist {
        let mut cfg = QatiConfig::load();
        if proxy_only {
            cfg.output_mode = OutputMode::ProxyOnly;
        }
        if let Some(p) = custom_port {
            cfg.proxy_port = p;
        }
        if boost {
            cfg.experimental.enabled = true;
        }
        if diag_log {
            cfg.diagnostic_log = true;
        }
        // Keep file logging active even when temporary CLI override flags disable saving `qati.toml`.
        EngineHandle::spawn_with_options(cfg, persist, true)
    } else {
        EngineHandle::spawn()
    };

    install_shutdown_handler(engine.clone());

    if headless {
        let (tx, rx) = tokio::sync::oneshot::channel();
        engine.send(EngineCommand::StartReady(tx));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("headless runtime");
        let code = rt.block_on(async {
            match rx.await {
                Ok(Ok(bound)) => {
                    if let Some(addr) = bound {
                        eprintln!("Qati headless started (proxy {addr})");
                    } else {
                        eprintln!("Qati headless started");
                    }
                }
                Ok(Err(e)) => {
                    eprintln!("Qati headless failed to start: {e}");
                    return 1;
                }
                Err(_) => {
                    eprintln!("Qati headless engine exited during startup");
                    return 1;
                }
            }
            if let Err(e) = tokio::signal::ctrl_c().await {
                eprintln!("Signal handler error: {e}");
                return 1;
            }
            0
        });
        engine.shutdown_blocking();
        if code != 0 {
            std::process::exit(code);
        }
    } else {
        #[cfg(feature = "gui")]
        {
            if let Err(e) = QatiApp::run(engine.clone()) {
                eprintln!("GUI error: {e}");
            }
            engine.shutdown_blocking();
        }
    }
}
