use crate::config::OutputMode;
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub exe_name: String,
    pub exe_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningProcess {
    pub pid: u32,
    pub exe_name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePolicy {
    Combine,
    BypassPrimary,
    DropLoop,
}

impl RoutePolicy {
    pub fn label(self) -> &'static str {
        match self {
            Self::Combine => "Combine",
            Self::BypassPrimary => "Primary",
            Self::DropLoop => "DropLoop",
        }
    }
}

struct CachedProc {
    info: ProcessInfo,
    cached_at: Instant,
}

#[cfg(windows)]
#[derive(Clone, Copy)]
struct TcpEntry {
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    remote_port: u16,
    state: u32,
    pid: u32,
}

#[cfg(windows)]
struct TcpTableCache {
    by_local_port: HashMap<u16, Vec<TcpEntry>>,
    refreshed_at: Instant,
}

#[cfg(windows)]
impl TcpTableCache {
    fn find(&self, local_ip: Ipv4Addr, local_port: u16, remote_ip: Ipv4Addr, remote_port: u16) -> Option<u32> {
        let entries = self.by_local_port.get(&local_port)?;
        // MIB_TCP_STATE: 1=CLOSED, 2=LISTEN, 3=SYN_SENT, 4=SYN_RCVD, 5=ESTAB, 11=TIME_WAIT
        let is_active = |st: u32| !matches!(st, 1 | 2 | 11);
        let mut exact_inactive: Option<u32> = None;
        let mut active_local: Option<u32> = None;
        let mut remote_match: Option<u32> = None;
        let mut unspec_match: Option<u32> = None;

        for e in entries {
            let exact_4tuple =
                e.local_ip == local_ip && e.remote_ip == remote_ip && e.remote_port == remote_port;
            if exact_4tuple {
                if is_active(e.state) && e.pid != 0 {
                    return Some(e.pid);
                }
                if exact_inactive.is_none() && e.pid != 0 {
                    exact_inactive = Some(e.pid);
                }
            }
            if e.local_ip == local_ip && is_active(e.state) && active_local.is_none() && e.pid != 0 {
                active_local = Some(e.pid);
            }
            if e.remote_ip == remote_ip
                && e.remote_port == remote_port
                && is_active(e.state)
                && remote_match.is_none()
                && e.pid != 0
            {
                remote_match = Some(e.pid);
            }
            if e.local_ip.is_unspecified() && unspec_match.is_none() && e.pid != 0 {
                unspec_match = Some(e.pid);
            }
        }
        exact_inactive
            .or(active_local)
            .or(remote_match)
            .or(unspec_match)
    }
}

#[cfg(windows)]
#[derive(Clone, Copy)]
struct UdpEntry {
    local_ip: Ipv4Addr,
    pid: u32,
}

#[cfg(windows)]
struct UdpTableCache {
    by_local_port: HashMap<u16, Vec<UdpEntry>>,
    refreshed_at: Instant,
}

#[cfg(windows)]
impl UdpTableCache {
    fn find(&self, local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
        let entries = self.by_local_port.get(&local_port)?;
        let mut unspec: Option<u32> = None;
        for e in entries {
            if e.local_ip == local_ip {
                return Some(e.pid);
            }
            if e.local_ip.is_unspecified() && unspec.is_none() {
                unspec = Some(e.pid);
            }
        }
        unspec
    }
}

pub struct ProcessResolver {
    cache: RwLock<HashMap<u32, CachedProc>>,
    #[cfg(windows)]
    tcp_table: RwLock<Option<TcpTableCache>>,
    #[cfg(windows)]
    tcp_refresh_lock: Mutex<()>,
    #[cfg(windows)]
    udp_table: RwLock<Option<UdpTableCache>>,
    #[cfg(windows)]
    udp_refresh_lock: Mutex<()>,
    ttl: Duration,
}

impl Default for ProcessResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessResolver {
    pub fn new() -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
            #[cfg(windows)]
            tcp_table: RwLock::new(None),
            #[cfg(windows)]
            tcp_refresh_lock: Mutex::new(()),
            #[cfg(windows)]
            udp_table: RwLock::new(None),
            #[cfg(windows)]
            udp_refresh_lock: Mutex::new(()),
            ttl: Duration::from_secs(30),
        }
    }

    #[cfg(windows)]
    pub fn lookup_tcp(
        &self,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Option<ProcessInfo> {
        const TABLE_TTL: Duration = Duration::from_millis(45);
        // Fast path: check cached kernel TCP table.
        if let Ok(guard) = self.tcp_table.read() {
            if let Some(ref tbl) = *guard {
                if tbl.refreshed_at.elapsed() < TABLE_TTL {
                    if let Some(pid) = tbl.find(local_ip, local_port, remote_ip, remote_port) {
                        return self.resolve_pid(pid);
                    }
                }
            }
        }

        // Single-flight refresh so a 32-connection burst triggers 1 kernel dump instead of 64.
        let _sf = self.tcp_refresh_lock.lock().ok();
        if let Ok(guard) = self.tcp_table.read() {
            if let Some(ref tbl) = *guard {
                if tbl.refreshed_at.elapsed() < Duration::from_millis(12) {
                    if let Some(pid) = tbl.find(local_ip, local_port, remote_ip, remote_port) {
                        return self.resolve_pid(pid);
                    }
                }
            }
        }
        let fresh = snapshot_tcp_table();
        let pid = fresh.find(local_ip, local_port, remote_ip, remote_port);
        if let Ok(mut guard) = self.tcp_table.write() {
            *guard = Some(fresh);
        }
        pid.and_then(|p| self.resolve_pid(p))
    }

    #[cfg(not(windows))]
    pub fn lookup_tcp(
        &self,
        _local_ip: Ipv4Addr,
        _local_port: u16,
        _remote_ip: Ipv4Addr,
        _remote_port: u16,
    ) -> Option<ProcessInfo> {
        None
    }

    #[cfg(windows)]
    pub fn lookup_udp(&self, local_ip: Ipv4Addr, local_port: u16) -> Option<ProcessInfo> {
        const TABLE_TTL: Duration = Duration::from_millis(45);
        if let Ok(guard) = self.udp_table.read() {
            if let Some(ref tbl) = *guard {
                if tbl.refreshed_at.elapsed() < TABLE_TTL {
                    if let Some(pid) = tbl.find(local_ip, local_port) {
                        return self.resolve_pid(pid);
                    }
                }
            }
        }
        let _sf = self.udp_refresh_lock.lock().ok();
        if let Ok(guard) = self.udp_table.read() {
            if let Some(ref tbl) = *guard {
                if tbl.refreshed_at.elapsed() < Duration::from_millis(12) {
                    if let Some(pid) = tbl.find(local_ip, local_port) {
                        return self.resolve_pid(pid);
                    }
                }
            }
        }
        let fresh = snapshot_udp_table();
        let pid = fresh.find(local_ip, local_port);
        if let Ok(mut guard) = self.udp_table.write() {
            *guard = Some(fresh);
        }
        pid.and_then(|p| self.resolve_pid(p))
    }

    #[cfg(not(windows))]
    pub fn lookup_udp(&self, _local_ip: Ipv4Addr, _local_port: u16) -> Option<ProcessInfo> {
        None
    }

    pub fn resolve_pid(&self, pid: u32) -> Option<ProcessInfo> {
        if pid == 0 {
            return Some(ProcessInfo {
                pid: 0,
                exe_name: "system".to_string(),
                exe_path: String::new(),
            });
        }
        if let Ok(guard) = self.cache.read() {
            if let Some(cached) = guard.get(&pid) {
                if cached.cached_at.elapsed() < self.ttl {
                    return Some(cached.info.clone());
                }
            }
        }

        let info = query_process_info(pid)?;
        if let Ok(mut guard) = self.cache.write() {
            if guard.len() > 1024 {
                let ttl = self.ttl;
                guard.retain(|_, v| v.cached_at.elapsed() < ttl);
            }
            guard.insert(
                pid,
                CachedProc {
                    info: info.clone(),
                    cached_at: Instant::now(),
                },
            );
        }
        Some(info)
    }
}

#[cfg(windows)]
#[allow(dead_code)]
fn ipv4_to_mapped_v6(ip: Ipv4Addr) -> [u8; 16] {
    let o = ip.octets();
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, o[0], o[1], o[2], o[3]]
}

#[cfg(windows)]
fn mapped_v6_to_ipv4(bytes: &[u8; 16]) -> Option<Ipv4Addr> {
    if bytes == &[0u8; 16] {
        return Some(Ipv4Addr::UNSPECIFIED);
    }
    if bytes[0..10] == [0u8; 10] && bytes[10] == 0xff && bytes[11] == 0xff {
        return Some(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]));
    }
    None
}

#[cfg(windows)]
fn snapshot_tcp_table() -> TcpTableCache {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut by_local_port: HashMap<u16, Vec<TcpEntry>> = HashMap::with_capacity(128);

    // 1. IPv4 TCP table
    {
        let mut size: u32 = 32 * 1024;
        let mut buf = vec![0u8; size as usize];
        let mut ret = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            buf.resize(size as usize, 0);
            ret = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut _,
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
        }
        if ret == 0 && size >= std::mem::size_of::<u32>() as u32 {
            let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
            let count = table.dwNumEntries as usize;
            let max_rows = (buf.len().saturating_sub(std::mem::size_of::<u32>()))
                / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            let rows =
                unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows)) };
            for row in rows {
                let lport = u16::from_be(row.dwLocalPort as u16);
                let lip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                let rip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                let rport = u16::from_be(row.dwRemotePort as u16);
                by_local_port.entry(lport).or_default().push(TcpEntry {
                    local_ip: lip,
                    remote_ip: rip,
                    remote_port: rport,
                    state: row.dwState,
                    pid: row.dwOwningPid,
                });
            }
        }
    }

    // 2. IPv6-mapped IPv4 TCP table
    {
        let mut size: u32 = 32 * 1024;
        let mut buf = vec![0u8; size as usize];
        let mut ret = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            buf.resize(size as usize, 0);
            ret = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr() as *mut _,
                    &mut size,
                    0,
                    AF_INET6 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
        }
        if ret == 0 && size >= std::mem::size_of::<u32>() as u32 {
            let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
            let count = table.dwNumEntries as usize;
            let max_rows = (buf.len().saturating_sub(std::mem::size_of::<u32>()))
                / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
            let rows =
                unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows)) };
            for row in rows {
                if let Some(lip) = mapped_v6_to_ipv4(&row.ucLocalAddr) {
                    let lport = u16::from_be(row.dwLocalPort as u16);
                    let rip = mapped_v6_to_ipv4(&row.ucRemoteAddr)
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let rport = u16::from_be(row.dwRemotePort as u16);
                    by_local_port.entry(lport).or_default().push(TcpEntry {
                        local_ip: lip,
                        remote_ip: rip,
                        remote_port: rport,
                        state: row.dwState,
                        pid: row.dwOwningPid,
                    });
                }
            }
        }
    }

    TcpTableCache {
        by_local_port,
        refreshed_at: Instant::now(),
    }
}

#[cfg(windows)]
fn snapshot_udp_table() -> UdpTableCache {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut by_local_port: HashMap<u16, Vec<UdpEntry>> = HashMap::with_capacity(64);

    // 1. IPv4 UDP table
    {
        let mut size: u32 = 16 * 1024;
        let mut buf = vec![0u8; size as usize];
        let mut ret = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            buf.resize(size as usize, 0);
            ret = unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr() as *mut _,
                    &mut size,
                    0,
                    AF_INET as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
        }
        if ret == 0 && size >= std::mem::size_of::<u32>() as u32 {
            let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
            let count = table.dwNumEntries as usize;
            let max_rows = (buf.len().saturating_sub(std::mem::size_of::<u32>()))
                / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
            let rows =
                unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows)) };
            for row in rows {
                let port = u16::from_be(row.dwLocalPort as u16);
                let ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                by_local_port.entry(port).or_default().push(UdpEntry {
                    local_ip: ip,
                    pid: row.dwOwningPid,
                });
            }
        }
    }

    // 2. IPv6-mapped IPv4 UDP table
    {
        let mut size: u32 = 16 * 1024;
        let mut buf = vec![0u8; size as usize];
        let mut ret = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            buf.resize(size as usize, 0);
            ret = unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr() as *mut _,
                    &mut size,
                    0,
                    AF_INET6 as u32,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
        }
        if ret == 0 && size >= std::mem::size_of::<u32>() as u32 {
            let table = unsafe { &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
            let count = table.dwNumEntries as usize;
            let max_rows = (buf.len().saturating_sub(std::mem::size_of::<u32>()))
                / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
            let rows =
                unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows)) };
            for row in rows {
                if let Some(ip) = mapped_v6_to_ipv4(&row.ucLocalAddr) {
                    let port = u16::from_be(row.dwLocalPort as u16);
                    by_local_port.entry(port).or_default().push(UdpEntry {
                        local_ip: ip,
                        pid: row.dwOwningPid,
                    });
                }
            }
        }
    }

    UdpTableCache {
        by_local_port,
        refreshed_at: Instant::now(),
    }
}

#[cfg(windows)]
#[allow(dead_code)]
fn lookup_udp_v4(local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut size: u32 = 16 * 1024;
    let mut buf = vec![0u8; size as usize];

    let mut ret = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if ret == ERROR_INSUFFICIENT_BUFFER {
        buf.resize(size as usize, 0);
        ret = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
    }
    if ret != 0 || size < std::mem::size_of::<u32>() as u32 {
        return None;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let max_rows = (buf.len().saturating_sub(std::mem::size_of::<u32>()))
        / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows)) };

    let mut fallback_pid: Option<u32> = None;
    for row in rows {
        let port = u16::from_be(row.dwLocalPort as u16);
        if port != local_port {
            continue;
        }
        let ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
        if ip == local_ip {
            return Some(row.dwOwningPid);
        }
        if ip.is_unspecified() && fallback_pid.is_none() {
            fallback_pid = Some(row.dwOwningPid);
        }
    }

    fallback_pid
}

#[cfg(windows)]
#[allow(dead_code)]
fn lookup_udp_v6_mapped(local_ip: Ipv4Addr, local_port: u16) -> Option<u32> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
        UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    let mut size: u32 = 16 * 1024;
    let mut buf = vec![0u8; size as usize];

    let mut ret = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET6 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if ret == ERROR_INSUFFICIENT_BUFFER {
        buf.resize(size as usize, 0);
        ret = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut size,
                0,
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
    }
    if ret != 0 || size < std::mem::size_of::<u32>() as u32 {
        return None;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
    let count = table.dwNumEntries as usize;
    let max_rows = (buf.len().saturating_sub(std::mem::size_of::<u32>()))
        / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows)) };

    let mapped_local = ipv4_to_mapped_v6(local_ip);
    let mut fallback_pid: Option<u32> = None;
    for row in rows {
        let port = u16::from_be(row.dwLocalPort as u16);
        if port != local_port {
            continue;
        }
        if row.ucLocalAddr == mapped_local {
            return Some(row.dwOwningPid);
        }
        if row.ucLocalAddr == [0u8; 16] && fallback_pid.is_none() {
            fallback_pid = Some(row.dwOwningPid);
        }
    }

    fallback_pid
}

#[cfg(windows)]
fn query_process_info(pid: u32) -> Option<ProcessInfo> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        let exe_path = String::from_utf16_lossy(&buf[..len as usize]);
        let exe_name = std::path::Path::new(&exe_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&exe_path)
            .to_ascii_lowercase();
        Some(ProcessInfo {
            pid,
            exe_name,
            exe_path,
        })
    }
}

#[cfg(not(windows))]
fn query_process_info(_pid: u32) -> Option<ProcessInfo> {
    None
}

#[cfg(windows)]
pub fn list_running_processes() -> Vec<RunningProcess> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let self_pid = std::process::id();

    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
            return out;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                let lower = name.to_ascii_lowercase();

                if entry.th32ProcessID != 0
                    && entry.th32ProcessID != self_pid
                    && !lower.is_empty()
                    && lower != "system"
                    && lower != "[system process]"
                    && lower != "qati.exe"
                    && seen.insert(lower.clone())
                {
                    out.push(RunningProcess {
                        pid: entry.th32ProcessID,
                        exe_name: lower,
                    });
                }

                if Process32NextW(snapshot, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snapshot);
    }

    out.sort_by(|a, b| a.exe_name.cmp(&b.exe_name));
    out
}

#[cfg(not(windows))]
pub fn list_running_processes() -> Vec<RunningProcess> {
    Vec::new()
}

pub struct PolicyRouter;

impl PolicyRouter {
    pub fn decide(
        output_mode: OutputMode,
        whitelist: &[String],
        sticky_ports: &[u16],
        proc_info: Option<&ProcessInfo>,
        dst_port: u16,
    ) -> RoutePolicy {
        let self_pid = std::process::id();
        if let Some(p) = proc_info {
            if p.pid == self_pid || p.exe_name.eq_ignore_ascii_case("qati.exe") {
                return RoutePolicy::DropLoop;
            }
        }

        if sticky_ports.contains(&dst_port) {
            return RoutePolicy::BypassPrimary;
        }

        match output_mode {
            OutputMode::VpnGlobal => RoutePolicy::Combine,
            OutputMode::VpnWhitelist | OutputMode::VpnAndProxy => {
                if let Some(p) = proc_info {
                    let matched = whitelist
                        .iter()
                        .any(|w| w.eq_ignore_ascii_case(&p.exe_name));
                    if matched {
                        RoutePolicy::Combine
                    } else {
                        RoutePolicy::BypassPrimary
                    }
                } else {
                    RoutePolicy::BypassPrimary
                }
            }
            OutputMode::ProxyOnly => RoutePolicy::Combine,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_pid_is_dropped_to_prevent_loops() {
        let self_proc = ProcessInfo {
            pid: std::process::id(),
            exe_name: "test.exe".to_string(),
            exe_path: String::new(),
        };
        assert_eq!(
            PolicyRouter::decide(
                OutputMode::VpnGlobal,
                &["steam.exe".into()],
                &[],
                Some(&self_proc),
                443,
            ),
            RoutePolicy::DropLoop
        );
    }

    #[test]
    fn whitelist_matches_case_insensitively_and_bypasses_others() {
        let steam = ProcessInfo {
            pid: 999999,
            exe_name: "Steam.EXE".to_string(),
            exe_path: String::new(),
        };
        let discord = ProcessInfo {
            pid: 999998,
            exe_name: "discord.exe".to_string(),
            exe_path: String::new(),
        };
        let wl = vec!["steam.exe".to_string()];

        assert_eq!(
            PolicyRouter::decide(OutputMode::VpnWhitelist, &wl, &[], Some(&steam), 443),
            RoutePolicy::Combine
        );
        assert_eq!(
            PolicyRouter::decide(OutputMode::VpnWhitelist, &wl, &[], Some(&discord), 443),
            RoutePolicy::BypassPrimary
        );
        assert_eq!(
            PolicyRouter::decide(OutputMode::VpnWhitelist, &wl, &[], None, 443),
            RoutePolicy::BypassPrimary
        );
    }

    #[test]
    fn sticky_port_forces_primary_even_for_whitelisted_app() {
        let steam = ProcessInfo {
            pid: 999999,
            exe_name: "steam.exe".to_string(),
            exe_path: String::new(),
        };
        let wl = vec!["steam.exe".to_string()];
        assert_eq!(
            PolicyRouter::decide(OutputMode::VpnWhitelist, &wl, &[27015], Some(&steam), 27015),
            RoutePolicy::BypassPrimary
        );
        assert_eq!(
            PolicyRouter::decide(OutputMode::VpnGlobal, &wl, &[27015], Some(&steam), 27015),
            RoutePolicy::BypassPrimary
        );
    }

    #[test]
    fn host_process_enumeration_works() {
        let procs = list_running_processes();
        assert!(!procs.is_empty());
        println!("Enumerated {} unique running processes.", procs.len());
    }
}
