use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use tokio::sync::Notify;

pub const QATI_TUN_NAME: &str = "QatiVPN";
pub const QATI_TUN_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterKind {
    UsbTether,
    Wifi,
    Ethernet,
    Cellular,
    Virtual,
}

impl AdapterKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::UsbTether => "USB Phone",
            Self::Wifi => "Wi-Fi",
            Self::Ethernet => "Ethernet",
            Self::Cellular => "Cellular",
            Self::Virtual => "Virtual",
        }
    }

    pub fn is_virtual(self) -> bool {
        matches!(self, Self::Virtual)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    pub luid: u64,
    pub if_index: u32,
    pub friendly_name: String,
    pub description: String,
    pub ipv4: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub link_speed_mbps: u64,
    pub metric: u32,
    pub kind: AdapterKind,
}

pub fn classify_adapter_kind(
    if_type: u32,
    friendly_name: &str,
    description: &str,
) -> AdapterKind {
    let combined = format!(
        "{} {}",
        friendly_name.to_ascii_lowercase(),
        description.to_ascii_lowercase()
    );

    const VIRTUAL_PATTERNS: &[&str] = &[
        "wintun",
        "wireguard",
        "hyper-v",
        "virtualbox",
        "vmware",
        "wsl",
        "tailscale",
        "zerotier",
        "tap-windows",
        "openvpn",
        "vpn",
        "sing-tun",
        "sing-box",
        "tunnel",
        "clash",
        "mihomo",
        "loopback",
        "pseudo",
        "qatitun",
        "qativpn",
        "km-test",
    ];
    if VIRTUAL_PATTERNS.iter().any(|p| combined.contains(p)) {
        return AdapterKind::Virtual;
    }

    const USB_PATTERNS: &[&str] = &[
        "remote ndis",
        "rndis",
        "usb",
        "apple mobile",
        "android",
        "tether",
        "cdc ",
        "ncm",
        "iphone",
        "xiaomi",
        "samsung mobile",
    ];
    if USB_PATTERNS.iter().any(|p| combined.contains(p)) {
        return AdapterKind::UsbTether;
    }

    match if_type {
        71 => AdapterKind::Wifi,             // IF_TYPE_IEEE80211
        243 | 244 => AdapterKind::Cellular,  // IF_TYPE_WWANPP / WWANPP2
        6 => AdapterKind::Ethernet,          // IF_TYPE_ETHERNET_CSMACD
        _ => AdapterKind::Ethernet,
    }
}

#[cfg(windows)]
pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = std::mem::size_of::<TOKEN_ELEVATION>() as u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            size,
            &mut size,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_elevated() -> bool {
    false
}

#[cfg(windows)]
pub fn discover_adapters() -> Vec<AdapterInfo> {
    use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetAdaptersAddresses, GetIpForwardTable2, GAA_FLAG_INCLUDE_GATEWAYS,
        GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    #[derive(Clone, Copy)]
    struct DefaultRoute {
        gateway: Option<Ipv4Addr>,
        metric: u32,
    }

    let mut default_routes: HashMap<u32, DefaultRoute> = HashMap::new();
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) == 0 && !table.is_null() {
            let rows = std::slice::from_raw_parts(
                (*table).Table.as_ptr(),
                (*table).NumEntries as usize,
            );
            for row in rows {
                let prefix_len = row.DestinationPrefix.PrefixLength;
                let dest_ip = Ipv4Addr::from(
                    row.DestinationPrefix
                        .Prefix
                        .Ipv4
                        .sin_addr
                        .S_un
                        .S_addr
                        .to_ne_bytes(),
                );
                if prefix_len == 0 && dest_ip.is_unspecified() {
                    let gw = if row.NextHop.si_family == AF_INET {
                        let ip = Ipv4Addr::from(
                            row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                        );
                        if ip.is_unspecified() {
                            None
                        } else {
                            Some(ip)
                        }
                    } else {
                        None
                    };
                    default_routes
                        .entry(row.InterfaceIndex)
                        .and_modify(|existing| {
                            if row.Metric < existing.metric {
                                *existing = DefaultRoute {
                                    gateway: gw.or(existing.gateway),
                                    metric: row.Metric,
                                };
                            }
                        })
                        .or_insert(DefaultRoute {
                            gateway: gw,
                            metric: row.Metric,
                        });
                }
            }
            FreeMibTable(table as *const _);
        }
    }

    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
    let mut buf_len: u32 = 32 * 1024;
    let mut buf: Vec<u8> = vec![0; buf_len as usize];

    let status = unsafe {
        let ret = GetAdaptersAddresses(
            AF_INET as u32,
            flags,
            std::ptr::null(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut buf_len,
        );
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(buf_len as usize, 0);
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        } else {
            ret
        }
    };

    if status != 0 || buf_len == 0 {
        return Vec::new();
    }

    let mut adapters = Vec::new();
    unsafe {
        let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !ptr.is_null() {
            let aa = &*ptr;
            let if_index = aa.Anonymous1.Anonymous.IfIndex;

            if aa.OperStatus == IfOperStatusUp && aa.IfType != 24 {
                if let Some(route) = default_routes.get(&if_index) {
                    let friendly_name = wide_ptr_to_string(aa.FriendlyName);
                    let description = wide_ptr_to_string(aa.Description);

                    let mut ipv4: Option<Ipv4Addr> = None;
                    let mut ua = aa.FirstUnicastAddress;
                    while !ua.is_null() {
                        let uref = &*ua;
                        if !uref.Address.lpSockaddr.is_null()
                            && (*uref.Address.lpSockaddr).sa_family == AF_INET
                        {
                            let sin = &*(uref.Address.lpSockaddr as *const SOCKADDR_IN);
                            let ip = Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes());
                            if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                                ipv4 = Some(ip);
                                break;
                            }
                        }
                        ua = uref.Next;
                    }

                    if let Some(ip) = ipv4 {
                        if friendly_name != QATI_TUN_NAME && ip != QATI_TUN_ADDR {
                            let mut gateway = route.gateway;
                            if gateway.is_none() {
                                let mut gw_ptr = aa.FirstGatewayAddress;
                                while !gw_ptr.is_null() {
                                    let gref = &*gw_ptr;
                                    if !gref.Address.lpSockaddr.is_null()
                                        && (*gref.Address.lpSockaddr).sa_family == AF_INET
                                    {
                                        let sin =
                                            &*(gref.Address.lpSockaddr as *const SOCKADDR_IN);
                                        let gip = Ipv4Addr::from(
                                            sin.sin_addr.S_un.S_addr.to_ne_bytes(),
                                        );
                                        if !gip.is_unspecified() {
                                            gateway = Some(gip);
                                            break;
                                        }
                                    }
                                    gw_ptr = gref.Next;
                                }
                            }

                            let mut dns_servers = Vec::new();
                            let mut dns_ptr = aa.FirstDnsServerAddress;
                            while !dns_ptr.is_null() {
                                let dref = &*dns_ptr;
                                if !dref.Address.lpSockaddr.is_null()
                                    && (*dref.Address.lpSockaddr).sa_family == AF_INET
                                {
                                    let sin = &*(dref.Address.lpSockaddr as *const SOCKADDR_IN);
                                    let dip = Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes());
                                    if !dip.is_loopback()
                                        && !dip.is_unspecified()
                                        && !dip.is_link_local()
                                        && dip != QATI_TUN_ADDR
                                        && !dns_servers.contains(&dip)
                                    {
                                        dns_servers.push(dip);
                                    }
                                }
                                dns_ptr = dref.Next;
                            }

                            let kind =
                                classify_adapter_kind(aa.IfType, &friendly_name, &description);
                            // Windows effective route metric = InterfaceMetric + RouteMetric.
                            let metric = aa.Ipv4Metric.saturating_add(route.metric);
                            let link_speed_mbps = if aa.ReceiveLinkSpeed == u64::MAX {
                                0
                            } else {
                                aa.ReceiveLinkSpeed / 1_000_000
                            };

                            adapters.push(AdapterInfo {
                                luid: aa.Luid.Value,
                                if_index,
                                friendly_name,
                                description,
                                ipv4: ip,
                                gateway,
                                dns_servers,
                                link_speed_mbps,
                                metric,
                                kind,
                            });
                        }
                    }
                }
            }
            ptr = aa.Next;
        }
    }

    adapters.sort_by(|a, b| {
        a.kind
            .is_virtual()
            .cmp(&b.kind.is_virtual())
            .then_with(|| a.metric.cmp(&b.metric))
            .then_with(|| a.friendly_name.cmp(&b.friendly_name))
    });
    adapters
}

#[cfg(not(windows))]
pub fn discover_adapters() -> Vec<AdapterInfo> {
    Vec::new()
}

#[cfg(windows)]
unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    String::from_utf16_lossy(slice)
}

#[cfg(windows)]
pub struct NetworkWatcher {
    route_handle: windows_sys::Win32::Foundation::HANDLE,
    addr_handle: windows_sys::Win32::Foundation::HANDLE,
    rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<()>>,
    debounce_task: tokio::task::JoinHandle<()>,
    _ctx: Box<Arc<Notify>>,
}

#[cfg(windows)]
unsafe impl Send for NetworkWatcher {}
#[cfg(windows)]
unsafe impl Sync for NetworkWatcher {}

#[cfg(windows)]
impl NetworkWatcher {
    pub fn start(notify: Arc<Notify>) -> Self {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            MIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
            NotifyRouteChange2, NotifyUnicastIpAddressChange,
        };
        use windows_sys::Win32::Networking::WinSock::AF_INET;

        unsafe extern "system" fn on_route_change(
            caller_context: *const core::ffi::c_void,
            _row: *const MIB_IPFORWARD_ROW2,
            _notification_type: MIB_NOTIFICATION_TYPE,
        ) {
            if !caller_context.is_null() {
                let notify = &*(caller_context as *const Arc<Notify>);
                notify.notify_one();
            }
        }

        unsafe extern "system" fn on_addr_change(
            caller_context: *const core::ffi::c_void,
            _row: *const MIB_UNICASTIPADDRESS_ROW,
            _notification_type: MIB_NOTIFICATION_TYPE,
        ) {
            if !caller_context.is_null() {
                let notify = &*(caller_context as *const Arc<Notify>);
                notify.notify_one();
            }
        }

        let ctx = Box::new(notify.clone());
        let ctx_ptr: *const core::ffi::c_void = (&*ctx as *const Arc<Notify>).cast();

        let mut route_handle: HANDLE = std::ptr::null_mut();
        let mut addr_handle: HANDLE = std::ptr::null_mut();

        let (route_ok, addr_ok) = unsafe {
            let r1 = NotifyRouteChange2(
                AF_INET,
                Some(on_route_change),
                ctx_ptr,
                false,
                &mut route_handle,
            );
            let r2 = NotifyUnicastIpAddressChange(
                AF_INET,
                Some(on_addr_change),
                ctx_ptr,
                false,
                &mut addr_handle,
            );
            (r1 == 0, r2 == 0)
        };

        // Dedicated debounce task so `wait_change()` inside `tokio::select!` is 100% cancel-safe
        // and never gets starved by the 250ms metrics ticker.
        let (tx, rx) = tokio::sync::mpsc::channel::<()>(1);
        let fallback_poll = !route_ok && !addr_ok;
        let debounce_task = tokio::spawn(async move {
            loop {
                if fallback_poll {
                    tokio::select! {
                        _ = notify.notified() => {}
                        _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                    }
                } else {
                    notify.notified().await;
                }
                // Coalesce rapid Win32 route/address bursts for 350ms before signaling orchestrator.
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(350);
                loop {
                    tokio::select! {
                        _ = notify.notified() => continue,
                        _ = tokio::time::sleep_until(deadline) => break,
                    }
                }
                let _ = tx.try_send(());
            }
        });

        Self {
            route_handle,
            addr_handle,
            rx: tokio::sync::Mutex::new(rx),
            debounce_task,
            _ctx: ctx,
        }
    }

    pub async fn wait_change(&self) {
        let mut guard = self.rx.lock().await;
        let _ = guard.recv().await;
    }
}

#[cfg(windows)]
impl Drop for NetworkWatcher {
    fn drop(&mut self) {
        use windows_sys::Win32::NetworkManagement::IpHelper::CancelMibChangeNotify2;
        self.debounce_task.abort();
        unsafe {
            if !self.route_handle.is_null() {
                CancelMibChangeNotify2(self.route_handle);
                self.route_handle = std::ptr::null_mut();
            }
            if !self.addr_handle.is_null() {
                CancelMibChangeNotify2(self.addr_handle);
                self.addr_handle = std::ptr::null_mut();
            }
        }
    }
}

#[cfg(not(windows))]
pub struct NetworkWatcher {
    notify: Arc<Notify>,
}

#[cfg(not(windows))]
impl NetworkWatcher {
    pub fn start(notify: Arc<Notify>) -> Self {
        Self { notify }
    }

    pub async fn wait_change(&self) {
        self.notify.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_usb_tether_adapters() {
        assert_eq!(
            classify_adapter_kind(6, "Ethernet 3", "Remote NDIS based Internet Sharing Device"),
            AdapterKind::UsbTether
        );
        assert_eq!(
            classify_adapter_kind(6, "iPhone USB", "Apple Mobile Device Ethernet"),
            AdapterKind::UsbTether
        );
    }

    #[test]
    fn classify_wifi_and_ethernet() {
        assert_eq!(
            classify_adapter_kind(71, "Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz"),
            AdapterKind::Wifi
        );
        assert_eq!(
            classify_adapter_kind(6, "Ethernet", "Realtek PCIe 2.5GbE Family Controller"),
            AdapterKind::Ethernet
        );
    }

    #[test]
    fn classify_virtual_adapters() {
        assert_eq!(
            classify_adapter_kind(6, "vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"),
            AdapterKind::Virtual
        );
        assert_eq!(
            classify_adapter_kind(53, "WireGuard Tunnel", "Wintun Userspace Tunnel"),
            AdapterKind::Virtual
        );
    }

    #[test]
    fn host_adapter_discovery_runs_cleanly() {
        let adapters = discover_adapters();
        println!("Detected {} adapters on host:", adapters.len());
        for a in &adapters {
            println!(
                "  - [{}] {} ({}) ip={} gw={:?} speed={}Mbps metric={} if={}",
                a.kind.label(),
                a.friendly_name,
                a.description,
                a.ipv4,
                a.gateway,
                a.link_speed_mbps,
                a.metric,
                a.if_index
            );
        }
    }
}
