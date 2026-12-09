#[cfg(windows)]
mod inner {
    use std::io;
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ,
    };

    const SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";

    #[derive(Debug, Clone)]
    struct SavedState {
        proxy_enable: Option<u32>,
        proxy_server: Option<String>,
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
                self.saved = Some(read_current_state());
            }
            let proxy_str = format!("{addr}:{port}");
            write_state(1, Some(&proxy_str))?;
            notify_wininet();
            Ok(())
        }

        pub fn restore(&mut self) {
            if let Some(saved) = self.saved.take() {
                let enable = saved.proxy_enable.unwrap_or(0);
                let _ = write_state(enable, saved.proxy_server.as_deref());
                notify_wininet();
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

    fn read_current_state() -> SavedState {
        let subkey_w = to_wide(SUBKEY);
        let mut hkey: HKEY = std::ptr::null_mut();
        let ret = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if ret != 0 || hkey.is_null() {
            return SavedState {
                proxy_enable: None,
                proxy_server: None,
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

        let server_name = to_wide("ProxyServer");
        let mut buf = [0u16; 512];
        let mut buf_bytes = (buf.len() * 2) as u32;
        let proxy_server = unsafe {
            if RegQueryValueExW(
                hkey,
                server_name.as_ptr(),
                std::ptr::null(),
                &mut ty,
                buf.as_mut_ptr() as *mut u8,
                &mut buf_bytes,
            ) == 0
                && ty == REG_SZ
            {
                let wchar_len = (buf_bytes as usize) / 2;
                let s = String::from_utf16_lossy(&buf[..wchar_len])
                    .trim_end_matches('\0')
                    .to_string();
                Some(s)
            } else {
                None
            }
        };

        unsafe {
            RegCloseKey(hkey);
        }
        SavedState {
            proxy_enable,
            proxy_server,
        }
    }

    fn write_state(enable: u32, server: Option<&str>) -> io::Result<()> {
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

        let server_name = to_wide("ProxyServer");
        let r2 = unsafe {
            if let Some(srv) = server {
                let wide = to_wide(srv);
                RegSetValueExW(
                    hkey,
                    server_name.as_ptr(),
                    0,
                    REG_SZ,
                    wide.as_ptr() as *const u8,
                    (wide.len() * 2) as u32,
                )
            } else {
                let del = RegDeleteValueW(hkey, server_name.as_ptr());
                if del == 2 { 0 } else { del }
            }
        };

        unsafe {
            RegCloseKey(hkey);
        }
        if r1 != 0 {
            return Err(io::Error::from_raw_os_error(r1 as i32));
        }
        if r2 != 0 {
            return Err(io::Error::from_raw_os_error(r2 as i32));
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

pub use inner::SysProxyGuard;
