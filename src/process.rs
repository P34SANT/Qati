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
    fn find_exact_active(&self, local_ip: Ipv4Addr, local_port: u16, remote_ip: Ipv4Addr, remote_port: u16) -> Option<u32> {
        let entries = self.by_local_port.get(&local_port)?;
        let is_active = |st: u32| !matches!(st, 1 | 2 | 11);
        for e in entries {
            if e.local_ip == local_ip
                && e.remote_ip == remote_ip
                && e.remote_port == remote_port
                && is_active(e.state)
                && e.pid != 0
            {
                return Some(e.pid);
            }
        }
        None
    }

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
            if e.local_ip.is_unspecified() && is_active(e.state) && unspec_match.is_none() && e.pid != 0 {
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
        // Fast path: only trust exact active 4-tuple from cached table so recycled ports don't misattribute.
        // Drop the read guard before resolving or acquiring any write/refresh locks (Edition 2021
        // `if let` scrutinee temporaries otherwise live into `else` arms).
        let fast_pid = {
            let guard = self.tcp_table.read().unwrap_or_else(|e| e.into_inner());
            guard
                .as_ref()
                .filter(|tbl| tbl.refreshed_at.elapsed() < TABLE_TTL)
                .and_then(|tbl| tbl.find_exact_active(local_ip, local_port, remote_ip, remote_port))
        };
        if let Some(pid) = fast_pid {
            return self.resolve_pid(pid);
        }

        let pid = {
            let _sf = self.tcp_refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
            let cached_pid = {
                let guard = self.tcp_table.read().unwrap_or_else(|e| e.into_inner());
                guard
                    .as_ref()
                    .filter(|tbl| tbl.refreshed_at.elapsed() < Duration::from_millis(12))
                    .and_then(|tbl| tbl.find(local_ip, local_port, remote_ip, remote_port))
            };
            if let Some(pid) = cached_pid {
                Some(pid)
            } else if let Some(fresh) = snapshot_tcp_table() {
                let p = fresh.find(local_ip, local_port, remote_ip, remote_port);
                *self.tcp_table.write().unwrap_or_else(|e| e.into_inner()) = Some(fresh);
                p
            } else {
                None
            }
        };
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
        // Drop the read guard before resolving or acquiring any write/refresh locks.
        let fast_pid = {
            let guard = self.udp_table.read().unwrap_or_else(|e| e.into_inner());
            guard
                .as_ref()
                .filter(|tbl| tbl.refreshed_at.elapsed() < TABLE_TTL)
                .and_then(|tbl| tbl.find(local_ip, local_port))
        };
        if let Some(pid) = fast_pid {
            return self.resolve_pid(pid);
        }
        let pid = {
            let _sf = self.udp_refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
            let cached_pid = {
                let guard = self.udp_table.read().unwrap_or_else(|e| e.into_inner());
                guard
                    .as_ref()
                    .filter(|tbl| tbl.refreshed_at.elapsed() < Duration::from_millis(12))
                    .and_then(|tbl| tbl.find(local_ip, local_port))
            };
            if let Some(pid) = cached_pid {
                Some(pid)
            } else if let Some(fresh) = snapshot_udp_table() {
                let p = fresh.find(local_ip, local_port);
                *self.udp_table.write().unwrap_or_else(|e| e.into_inner()) = Some(fresh);
                p
            } else {
                None
            }
        };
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
unsafe fn read_mib_entries<Row: Copy>(
    words: &[u64],
    valid_bytes: usize,
    table_offset: usize,
) -> Option<&[Row]> {
    if std::mem::align_of::<Row>() > std::mem::align_of::<u64>()
        || !table_offset.is_multiple_of(std::mem::align_of::<Row>())
    {
        return None;
    }
    let avail = valid_bytes.min(std::mem::size_of_val(words));
    if avail < std::mem::size_of::<u32>() {
        return None;
    }
    let base = words.as_ptr() as *const u8;
    let count = std::ptr::read(base.cast::<u32>()) as usize;
    let rows_bytes = avail.saturating_sub(table_offset);
    let max_rows = rows_bytes / std::mem::size_of::<Row>();
    let n = count.min(max_rows);
    if n == 0 {
        return Some(&[]);
    }
    let row_ptr = base.add(table_offset).cast::<Row>();
    Some(std::slice::from_raw_parts(row_ptr, n))
}

#[cfg(windows)]
fn query_mib_table_loop(
    initial_bytes: usize,
    mut query: impl FnMut(*mut u8, &mut u32) -> u32,
) -> Option<(Vec<u64>, usize)> {
    use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    let mut words = vec![0u64; initial_bytes.div_ceil(8)];
    let mut size: u32 = (words.len() * 8) as u32;
    for _ in 0..5 {
        let ret = query(words.as_mut_ptr() as *mut u8, &mut size);
        if ret == 0 {
            return Some((words, size as usize));
        }
        if ret != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        let target = (size as usize)
            .saturating_add((size as usize) / 4)
            .saturating_add(4096);
        words.resize(target.div_ceil(8), 0u64);
        size = (words.len() * 8) as u32;
    }
    None
}

/// Pure aligned-buffer parser for IPv4 `MIB_TCPTABLE_OWNER_PID` (safe under Miri without Win32 calls).
#[cfg(windows)]
pub fn parse_tcp4_table_words(words: &[u64], valid_bytes: usize) -> Vec<(u16, Ipv4Addr, Ipv4Addr, u16, u32, u32)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID};
    let table_offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let rows = unsafe { read_mib_entries::<MIB_TCPROW_OWNER_PID>(words, valid_bytes, table_offset) }
        .unwrap_or(&[]);
    rows.iter()
        .map(|row| {
            (
                u16::from_be(row.dwLocalPort as u16),
                Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()),
                Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()),
                u16::from_be(row.dwRemotePort as u16),
                row.dwState,
                row.dwOwningPid,
            )
        })
        .collect()
}

/// Pure aligned-buffer parser for IPv6-mapped `MIB_TCP6TABLE_OWNER_PID`.
#[cfg(windows)]
pub fn parse_tcp6_table_words(words: &[u64], valid_bytes: usize) -> Vec<(u16, Ipv4Addr, Ipv4Addr, u16, u32, u32)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID};
    let table_offset = std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    let rows = unsafe { read_mib_entries::<MIB_TCP6ROW_OWNER_PID>(words, valid_bytes, table_offset) }
        .unwrap_or(&[]);
    rows.iter()
        .filter_map(|row| {
            let lip = mapped_v6_to_ipv4(&row.ucLocalAddr)?;
            let rip = mapped_v6_to_ipv4(&row.ucRemoteAddr).unwrap_or(Ipv4Addr::UNSPECIFIED);
            Some((
                u16::from_be(row.dwLocalPort as u16),
                lip,
                rip,
                u16::from_be(row.dwRemotePort as u16),
                row.dwState,
                row.dwOwningPid,
            ))
        })
        .collect()
}

/// Pure aligned-buffer parser for IPv4 `MIB_UDPTABLE_OWNER_PID`.
#[cfg(windows)]
pub fn parse_udp4_table_words(words: &[u64], valid_bytes: usize) -> Vec<(u16, Ipv4Addr, u32)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID};
    let table_offset = std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table);
    let rows = unsafe { read_mib_entries::<MIB_UDPROW_OWNER_PID>(words, valid_bytes, table_offset) }
        .unwrap_or(&[]);
    rows.iter()
        .map(|row| {
            (
                u16::from_be(row.dwLocalPort as u16),
                Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()),
                row.dwOwningPid,
            )
        })
        .collect()
}

/// Pure aligned-buffer parser for IPv6-mapped `MIB_UDP6TABLE_OWNER_PID`.
#[cfg(windows)]
pub fn parse_udp6_table_words(words: &[u64], valid_bytes: usize) -> Vec<(u16, Ipv4Addr, u32)> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID};
    let table_offset = std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
    let rows = unsafe { read_mib_entries::<MIB_UDP6ROW_OWNER_PID>(words, valid_bytes, table_offset) }
        .unwrap_or(&[]);
    rows.iter()
        .filter_map(|row| {
            let ip = mapped_v6_to_ipv4(&row.ucLocalAddr)?;
            Some((u16::from_be(row.dwLocalPort as u16), ip, row.dwOwningPid))
        })
        .collect()
}

#[cfg(windows)]
fn snapshot_tcp_table() -> Option<TcpTableCache> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut by_local_port: HashMap<u16, Vec<TcpEntry>> = HashMap::with_capacity(128);

    let (w4, n4) = query_mib_table_loop(32 * 1024, |ptr, sz| unsafe {
        GetExtendedTcpTable(ptr as *mut _, sz, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    })?;
    for (lport, local_ip, remote_ip, remote_port, state, pid) in parse_tcp4_table_words(&w4, n4) {
        by_local_port.entry(lport).or_default().push(TcpEntry {
            local_ip,
            remote_ip,
            remote_port,
            state,
            pid,
        });
    }

    if let Some((w6, n6)) = query_mib_table_loop(32 * 1024, |ptr, sz| unsafe {
        GetExtendedTcpTable(ptr as *mut _, sz, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
    }) {
        for (lport, local_ip, remote_ip, remote_port, state, pid) in parse_tcp6_table_words(&w6, n6) {
            by_local_port.entry(lport).or_default().push(TcpEntry {
                local_ip,
                remote_ip,
                remote_port,
                state,
                pid,
            });
        }
    }

    Some(TcpTableCache {
        by_local_port,
        refreshed_at: Instant::now(),
    })
}

#[cfg(windows)]
fn snapshot_udp_table() -> Option<UdpTableCache> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedUdpTable, UDP_TABLE_OWNER_PID};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut by_local_port: HashMap<u16, Vec<UdpEntry>> = HashMap::with_capacity(64);

    let (w4, n4) = query_mib_table_loop(16 * 1024, |ptr, sz| unsafe {
        GetExtendedUdpTable(ptr as *mut _, sz, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
    })?;
    for (port, local_ip, pid) in parse_udp4_table_words(&w4, n4) {
        by_local_port.entry(port).or_default().push(UdpEntry { local_ip, pid });
    }

    if let Some((w6, n6)) = query_mib_table_loop(16 * 1024, |ptr, sz| unsafe {
        GetExtendedUdpTable(ptr as *mut _, sz, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
    }) {
        for (port, local_ip, pid) in parse_udp6_table_words(&w6, n6) {
            by_local_port.entry(port).or_default().push(UdpEntry { local_ip, pid });
        }
    }

    Some(UdpTableCache {
        by_local_port,
        refreshed_at: Instant::now(),
    })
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
    use std::sync::Arc;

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

    #[cfg(windows)]
    #[test]
    fn live_windows_lookup_tcp_resolves_self_without_deadlock() {
        use std::net::{SocketAddr, TcpListener, TcpStream};
        use std::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let srv_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(srv_addr).expect("connect loopback");
        let (_accepted, _) = listener.accept().expect("accept loopback");
        let local_port = match client.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4.port(),
            SocketAddr::V6(_) => panic!("expected ipv4"),
        };

        let resolver = Arc::new(ProcessResolver::new());
        let r_clone = resolver.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let cold = r_clone.lookup_tcp(
                Ipv4Addr::LOCALHOST,
                local_port,
                Ipv4Addr::LOCALHOST,
                srv_addr.port(),
            );
            let warm = r_clone.lookup_tcp(
                Ipv4Addr::LOCALHOST,
                local_port,
                Ipv4Addr::LOCALHOST,
                srv_addr.port(),
            );
            std::thread::sleep(Duration::from_millis(55));
            let stale_refresh = r_clone.lookup_tcp(
                Ipv4Addr::LOCALHOST,
                local_port,
                Ipv4Addr::LOCALHOST,
                srv_addr.port(),
            );
            let _ = tx.send((cold, warm, stale_refresh));
        });

        let (cold, warm, stale_refresh) = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("lookup_tcp deadlocked!");
        let expected_pid = std::process::id();
        assert_eq!(cold.expect("cold tcp pid").pid, expected_pid);
        assert_eq!(warm.expect("warm tcp pid").pid, expected_pid);
        assert_eq!(stale_refresh.expect("refreshed tcp pid").pid, expected_pid);
    }

    #[cfg(windows)]
    #[test]
    fn live_windows_lookup_udp_resolves_self_without_deadlock() {
        use std::net::{SocketAddr, UdpSocket};
        use std::sync::mpsc;

        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind loopback udp");
        let local_port = match sock.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4.port(),
            SocketAddr::V6(_) => panic!("expected ipv4"),
        };

        let resolver = Arc::new(ProcessResolver::new());
        let r_clone = resolver.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let cold = r_clone.lookup_udp(Ipv4Addr::LOCALHOST, local_port);
            let warm = r_clone.lookup_udp(Ipv4Addr::LOCALHOST, local_port);
            std::thread::sleep(Duration::from_millis(55));
            let stale_refresh = r_clone.lookup_udp(Ipv4Addr::LOCALHOST, local_port);
            let _ = tx.send((cold, warm, stale_refresh));
        });

        let (cold, warm, stale_refresh) = rx
            .recv_timeout(Duration::from_secs(3))
            .expect("lookup_udp deadlocked!");
        let expected_pid = std::process::id();
        assert_eq!(cold.expect("cold udp pid").pid, expected_pid);
        assert_eq!(warm.expect("warm udp pid").pid, expected_pid);
        assert_eq!(stale_refresh.expect("refreshed udp pid").pid, expected_pid);
    }

    #[cfg(windows)]
    #[test]
    fn live_windows_concurrent_burst_lookup_no_deadlock() {
        use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
        use std::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tcp listener");
        let srv_addr = listener.local_addr().unwrap();
        let tcp_client = TcpStream::connect(srv_addr).expect("connect tcp");
        let (_accepted, _) = listener.accept().expect("accept tcp");
        let tcp_port = match tcp_client.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4.port(),
            SocketAddr::V6(_) => panic!("expected ipv4"),
        };

        let udp_sock = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        let udp_port = match udp_sock.local_addr().unwrap() {
            SocketAddr::V4(v4) => v4.port(),
            SocketAddr::V6(_) => panic!("expected ipv4"),
        };

        let resolver = Arc::new(ProcessResolver::new());
        let expected_pid = std::process::id();
        let (tx, rx) = mpsc::channel();
        for _ in 0..16 {
            let r = resolver.clone();
            let tx = tx.clone();
            let srv_port = srv_addr.port();
            std::thread::spawn(move || {
                for _ in 0..5 {
                    let t = r
                        .lookup_tcp(Ipv4Addr::LOCALHOST, tcp_port, Ipv4Addr::LOCALHOST, srv_port)
                        .expect("tcp pid");
                    assert_eq!(t.pid, expected_pid);
                    let u = r
                        .lookup_udp(Ipv4Addr::LOCALHOST, udp_port)
                        .expect("udp pid");
                    assert_eq!(u.pid, expected_pid);
                }
                let _ = tx.send(());
            });
        }
        drop(tx);
        for _ in 0..16 {
            rx.recv_timeout(Duration::from_secs(5))
                .expect("concurrent lookup burst deadlocked or timed out!");
        }
    }
}
