use ahash::AHashMap;
use packet::{NetworkPacket, NetworkTuple, TransportHeader};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    select,
    sync::mpsc::{self, UnboundedReceiver, UnboundedSender},
    task::JoinHandle,
};

pub(crate) type PacketSender = UnboundedSender<NetworkPacket>;
pub(crate) type PacketReceiver = UnboundedReceiver<NetworkPacket>;
pub(crate) type SessionCollection = AHashMap<NetworkTuple, PacketSender>;

mod error;
mod packet;
mod stream;
#[cfg(kani)]
mod kani_proofs;

#[doc(hidden)]
pub mod qa {
    pub use crate::packet::{NetworkPacket, SharedPayload};
    pub use crate::stream::seqnum::SeqNum;
    pub use crate::stream::tcb::{Tcb, TcbParams, TcpState};
}

pub use self::error::{IpStackError, Result};
pub use self::stream::{
    active_tcp_sessions, IpStackStream, IpStackTcpReadHalf, IpStackTcpStream, IpStackTcpWriteHalf,
    IpStackUdpStream, IpStackUnknownTransport,
};
pub use self::stream::{TcpConfig, TcpOptions};
pub use etherparse::IpNumber;

#[cfg(unix)]
const TTL: u8 = 64;

#[cfg(windows)]
const TTL: u8 = 128;

#[cfg(unix)]
const TUN_FLAGS: [u8; 2] = [0x00, 0x00];

#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd", target_os = "espidf"))]
const TUN_PROTO_IP6: [u8; 2] = [0x86, 0xdd];
#[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd", target_os = "espidf"))]
const TUN_PROTO_IP4: [u8; 2] = [0x08, 0x00];

#[cfg(any(target_os = "macos", target_os = "ios"))]
const TUN_PROTO_IP6: [u8; 2] = [0x00, 0x0A];
#[cfg(any(target_os = "macos", target_os = "ios"))]
const TUN_PROTO_IP4: [u8; 2] = [0x00, 0x02];

/// Minimum MTU required for IPv6 (per RFC 8200 §5: MTU ≥ 1280).
/// Also satisfies IPv4 minimum MTU (RFC 791 §3.1: 68 bytes).
const MIN_MTU: u16 = 1280;

/// Configuration for the IP stack.
///
/// This structure holds configuration parameters that control the behavior of the IP stack,
/// including network settings and protocol-specific timeouts.
///
/// # Examples
///
/// ```
/// use ipstack::IpStackConfig;
/// use std::time::Duration;
///
/// let mut config = IpStackConfig::default();
/// config.mtu(1500).expect("Failed to set MTU")
///       .udp_timeout(Duration::from_secs(60))
///       .packet_information(false);
/// ```
#[non_exhaustive]
pub struct IpStackConfig {
    /// Maximum Transmission Unit (MTU) size in bytes.
    /// Default is `MIN_MTU` (1280).
    pub mtu: u16,
    /// Whether to include packet information headers (Unix platforms only).
    /// Default is `false`.
    pub packet_information: bool,
    /// TCP-specific configuration parameters.
    pub tcp_config: Arc<TcpConfig>,
    /// Timeout for UDP connections.
    /// Default is 30 seconds.
    pub udp_timeout: Duration,
}

impl Default for IpStackConfig {
    fn default() -> Self {
        IpStackConfig {
            mtu: MIN_MTU,
            packet_information: false,
            tcp_config: Arc::new(TcpConfig::default()),
            udp_timeout: Duration::from_secs(30),
        }
    }
}

impl IpStackConfig {
    /// Set custom TCP configuration.
    ///
    /// # Arguments
    ///
    /// * `config` - The TCP configuration to use
    ///
    /// # Examples
    ///
    /// ```
    /// use ipstack::{IpStackConfig, TcpConfig};
    ///
    /// let mut config = IpStackConfig::default();
    /// config.with_tcp_config(TcpConfig::default());
    /// ```
    pub fn with_tcp_config(&mut self, config: TcpConfig) -> &mut Self {
        self.tcp_config = Arc::new(config);
        self
    }

    /// Set the UDP connection timeout.
    ///
    /// # Arguments
    ///
    /// * `timeout` - The timeout duration for UDP connections
    ///
    /// # Examples
    ///
    /// ```
    /// use ipstack::IpStackConfig;
    /// use std::time::Duration;
    ///
    /// let mut config = IpStackConfig::default();
    /// config.udp_timeout(Duration::from_secs(60));
    /// ```
    pub fn udp_timeout(&mut self, timeout: Duration) -> &mut Self {
        self.udp_timeout = timeout;
        self
    }

    /// Set the Maximum Transmission Unit (MTU) size.
    ///
    /// # Arguments
    ///
    /// * `mtu` - The MTU size in bytes
    ///
    /// # Examples
    ///
    /// ```
    /// use ipstack::IpStackConfig;
    ///
    /// let mut config = IpStackConfig::default();
    /// config.mtu(1500).expect("Failed to set MTU");
    /// ```
    pub fn mtu(&mut self, mtu: u16) -> Result<&mut Self, IpStackError> {
        if mtu < MIN_MTU {
            return Err(IpStackError::InvalidMtuSize(mtu));
        }
        self.mtu = mtu;
        Ok(self)
    }

    /// Set the Maximum Transmission Unit (MTU) size without validation.
    pub fn mtu_unchecked(&mut self, mtu: u16) -> &mut Self {
        self.mtu = mtu;
        self
    }

    /// Enable or disable packet information headers (Unix platforms only).
    ///
    /// When enabled on Unix platforms, the TUN device will include 4-byte packet
    /// information headers.
    ///
    /// # Arguments
    ///
    /// * `packet_information` - Whether to include packet information headers
    ///
    /// # Examples
    ///
    /// ```
    /// use ipstack::IpStackConfig;
    ///
    /// let mut config = IpStackConfig::default();
    /// config.packet_information(true);
    /// ```
    pub fn packet_information(&mut self, packet_information: bool) -> &mut Self {
        self.packet_information = packet_information;
        self
    }
}

/// The main IP stack instance.
///
/// `IpStack` provides a userspace TCP/IP stack implementation for TUN devices.
/// It processes network packets and creates stream abstractions for TCP, UDP, and
/// unknown transport protocols.
///
/// # Examples
///
/// ```no_run
/// use ipstack::{IpStack, IpStackConfig, IpStackStream};
/// use std::net::Ipv4Addr;
///
/// #[tokio::main]
/// async fn main() -> Result<(), Box<dyn std::error::Error>> {
///     // Configure TUN device
///     let mut config = tun::Configuration::default();
///     config
///         .address(Ipv4Addr::new(10, 0, 0, 1))
///         .netmask(Ipv4Addr::new(255, 255, 255, 0))
///         .up();
///
///     // Create IP stack
///     let ipstack_config = IpStackConfig::default();
///     let mut ip_stack = IpStack::new(ipstack_config, tun::create_as_async(&config)?);
///
///     // Accept incoming streams
///     while let Ok(stream) = ip_stack.accept().await {
///         match stream {
///             IpStackStream::Tcp(tcp) => {
///                 // Handle TCP connection
///             }
///             IpStackStream::Udp(udp) => {
///                 // Handle UDP connection
///             }
///             _ => {}
///         }
///     }
///     Ok(())
/// }
/// ```
pub struct IpStack {
    accept_receiver: UnboundedReceiver<IpStackStream>,
    read_handle: JoinHandle<Result<()>>,
    write_handle: JoinHandle<Result<()>>,
}

impl IpStack {
    /// Create a new IP stack instance from a unified async TUN device.
    pub fn new<Device>(config: IpStackConfig, device: Device) -> IpStack
    where
        Device: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (reader, writer) = tokio::io::split(device);
        Self::new_split(config, reader, writer)
    }

    /// Create a new IP stack instance with independent read and write halves
    /// so outbound writes never cancel or starve inbound TUN packet reads.
    pub fn new_split<R, W>(config: IpStackConfig, reader: R, writer: W) -> IpStack
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (accept_sender, accept_receiver) = mpsc::unbounded_channel::<IpStackStream>();
        let (read_handle, write_handle) = run_split(config, reader, writer, accept_sender);
        IpStack {
            accept_receiver,
            read_handle,
            write_handle,
        }
    }

    /// Accept an incoming network stream.
    pub async fn accept(&mut self) -> Result<IpStackStream, IpStackError> {
        self.accept_receiver.recv().await.ok_or(IpStackError::AcceptError)
    }
}

impl Drop for IpStack {
    fn drop(&mut self) {
        self.read_handle.abort();
        self.write_handle.abort();
    }
}

fn run_split<R, W>(
    config: IpStackConfig,
    mut reader: R,
    mut writer: W,
    accept_sender: UnboundedSender<IpStackStream>,
) -> (JoinHandle<Result<()>>, JoinHandle<Result<()>>)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut sessions: SessionCollection = AHashMap::new();
    let (session_remove_tx, mut session_remove_rx) = mpsc::unbounded_channel::<NetworkTuple>();
    let pi = config.packet_information;
    let offset = if pi && cfg!(unix) { 4 } else { 0 };
    // Always allocate full 64 KiB IP packet buffer so a jumbo/unexpected Wintun packet
    // never triggers "Buffer too small" and kills the VPN read loop.
    let mut buffer = vec![0_u8; 65536 + offset];
    let (up_pkt_sender, mut up_pkt_receiver) = mpsc::unbounded_channel::<NetworkPacket>();

    let write_handle = tokio::spawn(async move {
        let mut scratch = Vec::<u8>::with_capacity(65536);
        let mut batch: Vec<NetworkPacket> = Vec::with_capacity(64);
        while let Some(first) = up_pkt_receiver.recv().await {
            batch.clear();
            batch.push(first);
            while batch.len() < 64 {
                match up_pkt_receiver.try_recv() {
                    Ok(pkt) => batch.push(pkt),
                    Err(_) => break,
                }
            }
            for packet in batch.drain(..) {
                if packet.to_bytes_into(&mut scratch).is_err() {
                    log::warn!("to_bytes_into error");
                    continue;
                }
                #[cfg(unix)]
                if pi {
                    if packet.src_addr().is_ipv4() {
                        scratch.splice(0..0, [TUN_FLAGS, TUN_PROTO_IP4].concat());
                    } else {
                        scratch.splice(0..0, [TUN_FLAGS, TUN_PROTO_IP6].concat());
                    }
                }

                let mut last_err = None;
                for attempt in 0..5 {
                    match writer.write_all(&scratch).await {
                        Ok(()) => {
                            last_err = None;
                            break;
                        }
                        Err(e) => {
                            let fatal = matches!(
                                e.kind(),
                                std::io::ErrorKind::BrokenPipe
                                    | std::io::ErrorKind::UnexpectedEof
                                    | std::io::ErrorKind::NotConnected
                            ) || e.to_string().contains("ShuttingDown");
                            if fatal {
                                return Err(e.into());
                            }
                            last_err = Some(e);
                            if attempt < 3 {
                                // Yield first instead of hitting Windows' 15.6 ms sleep granularity.
                                tokio::task::yield_now().await;
                            } else if attempt == 3 {
                                tokio::time::sleep(Duration::from_millis(1)).await;
                            }
                        }
                    }
                }
                if let Some(e) = last_err {
                    log::warn!("TUN writer transient error (TCP RTO will recover): {e}");
                }
            }
        }
        Ok(())
    });

    let read_handle = tokio::spawn(async move {
        loop {
            select! {
                res = reader.read(&mut buffer) => {
                    match res {
                        Ok(0) => break,
                        Ok(n) => {
                            if n <= offset {
                                continue;
                            }
                            if let Err(e) = process_device_read(&buffer[offset..n], &mut sessions, &session_remove_tx, &up_pkt_sender, &config, &accept_sender).await {
                                let io_err: std::io::Error = e.into();
                                if io_err.kind() == std::io::ErrorKind::ConnectionRefused {
                                    log::trace!("Received junk data: {io_err}");
                                } else {
                                    log::warn!("process_device_read error: {io_err}");
                                }
                            }
                        }
                        Err(e) => {
                            if e.to_string().contains("Buffer too small") {
                                log::warn!("TUN read buffer too small for packet, skipping: {e}");
                                continue;
                            }
                            return Err(e.into());
                        }
                    }
                }
                Some(network_tuple) = session_remove_rx.recv() => {
                    // Only remove if the registered channel is actually closed so a delayed
                    // removal from an older session never evicts a newly recreated session on
                    // the same 4-tuple (e.g., rapid TCP/UDP port reuse).
                    if sessions.get(&network_tuple).is_some_and(|tx| tx.is_closed()) {
                        sessions.remove(&network_tuple);
                        log::debug!("session destroyed: {network_tuple}");
                    }
                }
            }
        }
        Ok(())
    });

    (read_handle, write_handle)
}

async fn process_device_read(
    data: &[u8],
    sessions: &mut SessionCollection,
    session_remove_tx: &UnboundedSender<NetworkTuple>,
    up_pkt_sender: &PacketSender,
    config: &IpStackConfig,
    accept_sender: &UnboundedSender<IpStackStream>,
) -> Result<()> {
    let Ok(packet) = NetworkPacket::parse(data) else {
        let stream = IpStackStream::UnknownNetwork(data.to_owned());
        accept_sender.send(stream)?;
        return Ok(());
    };

    if let TransportHeader::Unknown = packet.transport_header() {
        let stream = IpStackStream::UnknownTransport(IpStackUnknownTransport::new(
            packet.src_addr().ip(),
            packet.dst_addr().ip(),
            packet.payload.map(|p| p.to_vec()).unwrap_or_default(),
            packet.ip_protocol,
            config.mtu,
            up_pkt_sender.clone(),
        ));
        accept_sender.send(stream)?;
        return Ok(());
    }

    let network_tuple = packet.network_tuple();
    if let Some(existing) = sessions.get(&network_tuple) {
        let len = packet.payload.as_ref().map(|p| p.len()).unwrap_or(0);
        log::trace!("packet sent to stream: {network_tuple} len {len}");
        match existing.send(packet) {
            Ok(()) => return Ok(()),
            Err(send_err) => {
                // Previous session exited before its removal tuple was processed;
                // drop the stale entry and transparently recreate for the new packet.
                sessions.remove(&network_tuple);
                let recovered_packet = send_err.0;
                let (ip_stack_stream, packet_sender) = create_stream(
                    recovered_packet,
                    config,
                    up_pkt_sender.clone(),
                    Some(session_remove_tx.clone()),
                )?;
                accept_sender.send(ip_stack_stream)?;
                sessions.insert(network_tuple, packet_sender);
                log::debug!("session recreated: {network_tuple}");
                return Ok(());
            }
        }
    }

    let (ip_stack_stream, packet_sender) = create_stream(
        packet,
        config,
        up_pkt_sender.clone(),
        Some(session_remove_tx.clone()),
    )?;
    accept_sender.send(ip_stack_stream)?;
    sessions.insert(network_tuple, packet_sender);
    log::debug!("session created: {network_tuple}");
    Ok(())
}

fn create_stream(
    packet: NetworkPacket,
    cfg: &IpStackConfig,
    up_pkt_sender: PacketSender,
    session_remove_tx: Option<UnboundedSender<NetworkTuple>>,
) -> Result<(IpStackStream, PacketSender)> {
    let src_addr = packet.src_addr();
    let dst_addr = packet.dst_addr();
    match packet.transport_header() {
        TransportHeader::Tcp(h) => {
            let (stream, sender) = IpStackTcpStream::new(
                src_addr,
                dst_addr,
                h.clone(),
                up_pkt_sender,
                cfg.mtu,
                session_remove_tx,
                cfg.tcp_config.clone(),
            )?;
            Ok((IpStackStream::Tcp(stream), sender))
        }
        TransportHeader::Udp(_) => {
            let payload = packet.payload.map(|p| p.to_vec()).unwrap_or_default();
            let (stream, sender) = IpStackUdpStream::new(
                src_addr,
                dst_addr,
                payload,
                up_pkt_sender,
                cfg.mtu,
                cfg.udp_timeout,
                session_remove_tx,
            );
            Ok((IpStackStream::Udp(stream), sender))
        }
        TransportHeader::Unknown => Err(IpStackError::UnsupportedTransportProtocol),
    }
}
