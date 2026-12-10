#[cfg(windows)]
mod inner {
    use serde::{Deserialize, Serialize};
    use std::fs;
    use std::io;
    use std::path::PathBuf;
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
    };

    const SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    const DEFAULT_BYPASS: &str = "<local>;localhost;127.*;10.*;192.168.*";

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct SavedState {
        proxy_enable: Option<u32>,
        proxy_server: Option<String>,
        proxy_override: Option<String>,
    }

    fn state_file_path() -> PathBuf {
        crate::config::QatiConfig::config_path()
            .parent()
            .map(|p| p.join("sysproxy_state.json"))
            .unwrap_or_else(|| PathBuf::from("sysproxy_state.json"))
    }

    fn persist_saved_state(state: &SavedState) {
        let path = state_file_path();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        if let Ok(json) = serde_json::to_string(state) {
            let _ = fs::write(&path, json);
        }
    }

    fn clear_saved_state_file() {
        let _ = fs::remove_file(state_file_path());
    }

    /// Restores any orphaned Windows System Proxy settings left behind if a previous
    /// Qati process crashed or was force-killed via Task Manager.
    pub fn cleanup_orphan_sysproxy() -> bool {
        let path = state_file_path();
        let Ok(raw) = fs::read_to_string(&path) else {
            return false;
        };
        let restored = if let Ok(saved) = serde_json::from_str::<SavedState>(&raw) {
            let enable = saved.proxy_enable.unwrap_or(0);
            let _ = write_state(
                enable,
                saved.proxy_server.as_deref(),
                saved.proxy_override.as_deref(),
            );
            notify_wininet();
            true
        } else {
            false
        };
        let _ = fs::remove_file(&path);
        restored
    }

    pub struct SysProxyGuard {
        saved: Option<SavedState>,
    }

    impl Default for SysProxyGuard {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SysProxyGuard {
        pub fn new() -> Self {
            Self { saved: None }
        }

        pub fn enable(&mut self, addr: &str, port: u16) -> io::Result<()> {
            if self.saved.is_none() {
                let current = read_current_state();
                persist_saved_state(&current);
                self.saved = Some(current);
            }
            let proxy_str = format!("{addr}:{port}");
            if let Err(e) = write_state(1, Some(&proxy_str), Some(DEFAULT_BYPASS)) {
                // Roll back cleanly on partial write failure.
                self.restore();
                return Err(e);
            }
            notify_wininet();
            Ok(())
        }

        pub fn restore(&mut self) {
            if let Some(saved) = self.saved.take() {
                let enable = saved.proxy_enable.unwrap_or(0);
                let _ = write_state(
                    enable,
                    saved.proxy_server.as_deref(),
                    saved.proxy_override.as_deref(),
                );
                notify_wininet();
                clear_saved_state_file();
            }
        }
    }

    impl Drop for SysProxyGuard {
        fn drop(&mut self) {
            self.restore();
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_reg_sz(hkey: HKEY, name: &str) -> Option<String> {
        let name_w = to_wide(name);
        let mut ty: u32 = 0;
        let mut bytes: u32 = 0;
        let ret = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut ty,
                std::ptr::null_mut(),
                &mut bytes,
            )
        };
        if ret != 0 || ty != REG_SZ || bytes == 0 {
            return None;
        }
        let mut buf = vec![0u16; (bytes as usize).div_ceil(2)];
        let mut out_bytes = (buf.len() * 2) as u32;
        let ret2 = unsafe {
            RegQueryValueExW(
                hkey,
                name_w.as_ptr(),
                std::ptr::null(),
                &mut ty,
                buf.as_mut_ptr() as *mut u8,
                &mut out_bytes,
            )
        };
        if ret2 != 0 || ty != REG_SZ {
            return None;
        }
        let wchar_len = (out_bytes as usize) / 2;
        Some(
            String::from_utf16_lossy(&buf[..wchar_len])
                .trim_end_matches('\0')
                .to_string(),
        )
    }

    fn read_current_state() -> SavedState {
        let subkey_w = to_wide(SUBKEY);
        let mut hkey: HKEY = std::ptr::null_mut();
        let ret = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if ret != 0 || hkey.is_null() {
            return SavedState {
                proxy_enable: None,
                proxy_server: None,
                proxy_override: None,
            };
        }

        let enable_name = to_wide("ProxyEnable");
        let mut dw: u32 = 0;
        let mut dw_size: u32 = std::mem::size_of::<u32>() as u32;
        let mut ty: u32 = 0;
        let proxy_enable = unsafe {
            if RegQueryValueExW(
                hkey,
                enable_name.as_ptr(),
                std::ptr::null(),
                &mut ty,
                &mut dw as *mut u32 as *mut u8,
                &mut dw_size,
            ) == 0
                && ty == REG_DWORD
            {
                Some(dw)
            } else {
                None
            }
        };

        let proxy_server = read_reg_sz(hkey, "ProxyServer");
        let proxy_override = read_reg_sz(hkey, "ProxyOverride");

        unsafe {
            RegCloseKey(hkey);
        }
        SavedState {
            proxy_enable,
            proxy_server,
            proxy_override,
        }
    }

    fn write_reg_sz_or_delete(hkey: HKEY, name: &str, val: Option<&str>) -> u32 {
        let name_w = to_wide(name);
        unsafe {
            if let Some(s) = val {
                let wide = to_wide(s);
                RegSetValueExW(
                    hkey,
                    name_w.as_ptr(),
                    0,
                    REG_SZ,
                    wide.as_ptr() as *const u8,
                    (wide.len() * 2) as u32,
                )
            } else {
                let del = RegDeleteValueW(hkey, name_w.as_ptr());
                if del == 2 { 0 } else { del }
            }
        }
    }

    fn write_state(enable: u32, server: Option<&str>, bypass: Option<&str>) -> io::Result<()> {
        let subkey_w = to_wide(SUBKEY);
        let mut hkey: HKEY = std::ptr::null_mut();
        let ret = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_WRITE, &mut hkey) };
        if ret != 0 || hkey.is_null() {
            return Err(io::Error::from_raw_os_error(ret as i32));
        }

        let enable_name = to_wide("ProxyEnable");
        let r1 = unsafe {
            RegSetValueExW(
                hkey,
                enable_name.as_ptr(),
                0,
                REG_DWORD,
                &enable as *const u32 as *const u8,
                std::mem::size_of::<u32>() as u32,
            )
        };
        let r2 = write_reg_sz_or_delete(hkey, "ProxyServer", server);
        let r3 = write_reg_sz_or_delete(hkey, "ProxyOverride", bypass);

        unsafe {
            RegCloseKey(hkey);
        }
        if r1 != 0 {
            return Err(io::Error::from_raw_os_error(r1 as i32));
        }
        if r2 != 0 {
            return Err(io::Error::from_raw_os_error(r2 as i32));
        }
        if r3 != 0 {
            return Err(io::Error::from_raw_os_error(r3 as i32));
        }
        Ok(())
    }

    fn notify_wininet() {
        unsafe {
            InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null(),
                0,
            );
            InternetSetOptionW(
                std::ptr::null(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null(),
                0,
            );
        }
    }
}

#[cfg(not(windows))]
mod inner {
    use std::io;

    pub fn cleanup_orphan_sysproxy() -> bool {
        false
    }

    #[derive(Default)]
    pub struct SysProxyGuard;

    impl SysProxyGuard {
        pub fn new() -> Self {
            Self
        }

        pub fn enable(&mut self, _addr: &str, _port: u16) -> io::Result<()> {
            Ok(())
        }

        pub fn restore(&mut self) {}
    }
}

pub use inner::{cleanup_orphan_sysproxy, SysProxyGuard};
