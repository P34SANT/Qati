use super::seqnum::SeqNum;
use crate::{
    PacketReceiver, PacketSender, TTL,
    error::IpStackError,
    packet::{
        IpHeader, NetworkPacket, NetworkTuple, SharedPayload, TransportHeader,
        tcp_flags::{ACK, FIN, PSH, RST, SYN},
        tcp_header_flags, tcp_header_fmt,
    },
    stream::tcb::{MAX_COUNT_FOR_DUP_ACK, MAX_RETRANSMIT_COUNT, MAX_UNACK, PacketType, READ_BUFFER_SIZE, RTO, Tcb, TcpState},
};
use etherparse::{IpNumber, Ipv4Header, Ipv6FlowLabel, TcpHeader, TcpOptionElement};
use std::{
    future::Future,
    io::ErrorKind::{BrokenPipe, ConnectionRefused, InvalidInput, UnexpectedEof},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite};

/// 2 * MSL (Maximum Segment Lifetime) is the maximum time a TCP connection can be in the TIME_WAIT state.
const TWO_MSL: Duration = Duration::from_secs(2);

const CLOSE_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const LAST_ACK_MAX_RETRIES: usize = 3;
const LAST_ACK_TIMEOUT: Duration = Duration::from_millis(500);
const TIMEOUT: Duration = Duration::from_secs(60);

#[non_exhaustive]
#[derive(Debug, Clone)]
/// TCP configuration
pub struct TcpConfig {
    /// Maximum number of retries for sending the last ACK in the LAST_ACK state. Default is 3.
    pub last_ack_max_retries: usize,
    /// Timeout for the last ACK in the LAST_ACK state. Default is 500ms.
    pub last_ack_timeout: Duration,
    /// Timeout for the CLOSE_WAIT state. Default is 15 seconds.
    pub close_wait_timeout: Duration,
    /// Timeout for TCP connections. Default is 60 seconds.
    pub timeout: Duration,
    /// Timeout for the TIME_WAIT state. Default is 2 seconds.
    pub two_msl: Duration,
    /// Maximum number of unacknowledged bytes allowed in the send buffer.
    pub max_unacked_bytes: u32,
    /// Size of the read buffer for incoming data.
    pub read_buffer_size: usize,
    /// Maximum number of duplicate ACKs before triggering fast retransmission.
    pub max_count_for_dup_ack: usize,
    /// Retransmission timeout duration.
    pub rto: std::time::Duration,
    /// Maximum number of retransmissions before giving up.
    pub max_retransmit_count: usize,
    /// TCP options
    pub options: Option<Vec<TcpOptions>>,
}

#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum TcpOptions {
    /// Maximum segment size (MSS) for TCP connections.
    MaximumSegmentSize(u16),
    /// RFC 7323 TCP Window Scale shift count (0..=14).
    WindowScale(u8),
}

impl Default for TcpConfig {
    fn default() -> Self {
        TcpConfig {
            last_ack_max_retries: LAST_ACK_MAX_RETRIES,
            last_ack_timeout: LAST_ACK_TIMEOUT,
            close_wait_timeout: CLOSE_WAIT_TIMEOUT,
            timeout: TIMEOUT,
            two_msl: TWO_MSL,
            max_unacked_bytes: MAX_UNACK,
            read_buffer_size: READ_BUFFER_SIZE,
            max_count_for_dup_ack: MAX_COUNT_FOR_DUP_ACK,
            rto: RTO,
            max_retransmit_count: MAX_RETRANSMIT_COUNT,
            options: Default::default(),
        }
    }
}

#[derive(Debug)]
enum Shutdown {
    None,
    Pending(Waker),
    Ready,
}

impl Shutdown {
    fn pending(&mut self, w: Waker) {
        if !matches!(self, Shutdown::Ready) {
            *self = Shutdown::Pending(w);
        }
    }
    fn ready(&mut self) {
        if let Shutdown::Pending(w) = std::mem::replace(self, Shutdown::Ready) {
            w.wake();
        }
    }
    fn is_ready(&self) -> bool {
        matches!(self, Shutdown::Ready)
    }
}

static SESSION_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Returns the current number of live TCP sessions tracked by `ipstack`.
pub fn active_tcp_sessions() -> usize {
    SESSION_COUNTER.load(Ordering::SeqCst)
}

type TcbPtr = Arc<std::sync::Mutex<Tcb>>;
type NotifyPtr = Arc<std::sync::Mutex<Option<Waker>>>;
type ShutdownPtr = Arc<std::sync::Mutex<Shutdown>>;

#[inline]
fn wake_opt(notify: &NotifyPtr) {
    if let Some(w) = notify.lock().unwrap().take() {
        w.wake();
    }
}

/// A TCP stream in the IP stack.
#[derive(Debug)]
pub struct IpStackTcpStream {
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    stream_receiver: Option<PacketReceiver>,
    up_packet_sender: PacketSender,
    tcb: TcbPtr,
    shutdown: ShutdownPtr,
    write_notify: NotifyPtr,
    session_remove_tx: Option<tokio::sync::mpsc::UnboundedSender<NetworkTuple>>,
    timeout: Pin<Box<tokio::time::Sleep>>,
    data_tx_init: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    data_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    queued_read_bytes: Arc<AtomicUsize>,
    read_notify: NotifyPtr,
    task_handle: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    exit_notifier: Option<tokio::sync::mpsc::Sender<()>>,
    temp_read_buffer: Vec<u8>,
    created_at: tokio::time::Instant,
    last_activity_ms: Arc<AtomicU64>,
    stream_dropped: Arc<AtomicBool>,
    config: Arc<TcpConfig>,
}

impl IpStackTcpStream {
    pub(crate) fn new(
        src_addr: SocketAddr,
        dst_addr: SocketAddr,
        tcp: TcpHeader,
        up_packet_sender: PacketSender,
        mtu: u16,
        session_remove_tx: Option<tokio::sync::mpsc::UnboundedSender<NetworkTuple>>,
        config: Arc<TcpConfig>,
    ) -> Result<(IpStackTcpStream, PacketSender), IpStackError> {
        let queued_read_bytes = Arc::new(AtomicUsize::new(0));
        let mut tcb = Tcb::new(
            SeqNum(tcp.sequence_number),
            mtu,
            config.max_unacked_bytes,
            config.read_buffer_size,
            config.max_count_for_dup_ack,
            config.rto,
            config.max_retransmit_count,
            queued_read_bytes.clone(),
        );
        let mut peer_ws: Option<u8> = None;
        for opt in tcp.options_iterator() {
            if let Ok(TcpOptionElement::WindowScale(ws)) = opt {
                peer_ws = Some(ws.min(14));
            }
        }
        let (peer_scale, local_scale) = if let Some(p) = peer_ws {
            (p, 7u8) // 128x scaling -> up to 8 MB window when peer supports RFC 7323
        } else {
            (0u8, 0u8)
        };
        tcb.set_window_scales(peer_scale, local_scale);
        tcb.update_send_window((tcp.window_size as u32).max(65_535));
        let tuple = NetworkTuple::new(src_addr, dst_addr, true);
        if !tcp.syn {
            if !tcp.rst {
                let (rst_flags, rst_seq) = if tcp.ack {
                    (RST, Some(SeqNum(tcp.acknowledgment_number)))
                } else {
                    (ACK | RST, Some(SeqNum(0)))
                };
                if let Err(err) = write_packet_to_device(
                    &up_packet_sender,
                    tuple,
                    &mut tcb,
                    None,
                    rst_flags,
                    rst_seq,
                    None,
                    false,
                ) {
                    log::warn!("Error sending RST packet: {err}");
                }
            }
            let info = format!("Invalid TCP packet: {tuple} {}", tcp_header_fmt(&tcp));
            return Err(IpStackError::IoError(std::io::Error::new(ConnectionRefused, info)));
        }

        let (stream_sender, stream_receiver) = tokio::sync::mpsc::unbounded_channel::<NetworkPacket>();
        let (data_tx, data_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let created_at = tokio::time::Instant::now();
        let deadline = created_at + config.timeout;

        let (seq, ack, state) = (tcb.get_seq().0, tcb.get_ack().0, tcb.get_state());
        let mut stream = IpStackTcpStream {
            src_addr,
            dst_addr,
            stream_receiver: Some(stream_receiver),
            up_packet_sender,
            tcb: Arc::new(std::sync::Mutex::new(tcb)),
            shutdown: Arc::new(std::sync::Mutex::new(Shutdown::None)),
            write_notify: Arc::new(std::sync::Mutex::new(None)),
            session_remove_tx,
            timeout: Box::pin(tokio::time::sleep_until(deadline)),
            data_tx_init: Some(data_tx),
            data_rx,
            queued_read_bytes,
            read_notify: Arc::new(std::sync::Mutex::new(None)),
            task_handle: None,
            exit_notifier: None,
            temp_read_buffer: Vec::new(),
            created_at,
            last_activity_ms: Arc::new(AtomicU64::new(0)),
            stream_dropped: Arc::new(AtomicBool::new(false)),
            config,
        };

        let sessions = SESSION_COUNTER.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        log::debug!("{tuple} {state:?}: local {{ seq: {seq}, ack: {ack} }} session begins, total TCP sessions: {sessions}");

        stream.spawn_tasks()?;
        Ok((stream, stream_sender))
    }

    pub(crate) fn network_tuple(&self) -> NetworkTuple {
        NetworkTuple::new(self.src_addr, self.dst_addr, true)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.src_addr
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.dst_addr
    }

    /// Splits the TCP stream into independent read and write halves without `BiLock`
    /// mutex contention between concurrent RX and TX tasks.
    pub fn into_split(mut self) -> (IpStackTcpReadHalf, IpStackTcpWriteHalf) {
        let nt = self.network_tuple();
        let guard = Arc::new(TcpDropGuard {
            nt,
            tcb: self.tcb.clone(),
            up_packet_sender: self.up_packet_sender.clone(),
            exit_notifier: self.exit_notifier.take(),
            stream_dropped: self.stream_dropped.clone(),
            two_msl: self.config.two_msl,
            _task_handle: self.task_handle.take(),
        });
        let read_half = IpStackTcpReadHalf {
            nt,
            up_packet_sender: self.up_packet_sender.clone(),
            tcb: self.tcb.clone(),
            shutdown: self.shutdown.clone(),
            write_notify: self.write_notify.clone(),
            read_notify: self.read_notify.clone(),
            timeout: Box::pin(tokio::time::sleep_until(tokio::time::Instant::now() + self.config.timeout)),
            data_rx: std::mem::replace(&mut self.data_rx, tokio::sync::mpsc::unbounded_channel().1),
            queued_read_bytes: self.queued_read_bytes.clone(),
            temp_read_buffer: std::mem::take(&mut self.temp_read_buffer),
            created_at: self.created_at,
            last_activity_ms: self.last_activity_ms.clone(),
            config: self.config.clone(),
            _guard: guard.clone(),
        };
        let write_half = IpStackTcpWriteHalf {
            nt,
            up_packet_sender: self.up_packet_sender.clone(),
            tcb: self.tcb.clone(),
            shutdown: self.shutdown.clone(),
            write_notify: self.write_notify.clone(),
            read_notify: self.read_notify.clone(),
            exit_notifier: guard.exit_notifier.clone(),
            created_at: self.created_at,
            last_activity_ms: self.last_activity_ms.clone(),
            stream_dropped: self.stream_dropped.clone(),
            config: self.config.clone(),
            _guard: guard,
        };
        // Mark `self` as transferred so IpStackTcpStream::drop is skipped.
        let mut me = std::mem::ManuallyDrop::new(self);
        unsafe {
            std::ptr::drop_in_place(&mut me.stream_receiver);
            std::ptr::drop_in_place(&mut me.up_packet_sender);
            std::ptr::drop_in_place(&mut me.tcb);
            std::ptr::drop_in_place(&mut me.shutdown);
            std::ptr::drop_in_place(&mut me.write_notify);
            std::ptr::drop_in_place(&mut me.session_remove_tx);
            std::ptr::drop_in_place(&mut me.timeout);
            std::ptr::drop_in_place(&mut me.data_tx_init);
            std::ptr::drop_in_place(&mut me.data_rx);
            std::ptr::drop_in_place(&mut me.queued_read_bytes);
            std::ptr::drop_in_place(&mut me.read_notify);
            std::ptr::drop_in_place(&mut me.task_handle);
            std::ptr::drop_in_place(&mut me.exit_notifier);
            std::ptr::drop_in_place(&mut me.temp_read_buffer);
            std::ptr::drop_in_place(&mut me.last_activity_ms);
            std::ptr::drop_in_place(&mut me.stream_dropped);
            std::ptr::drop_in_place(&mut me.config);
        }
        (read_half, write_half)
    }
}

#[derive(Debug)]
struct TcpDropGuard {
    nt: NetworkTuple,
    tcb: TcbPtr,
    up_packet_sender: PacketSender,
    exit_notifier: Option<tokio::sync::mpsc::Sender<()>>,
    stream_dropped: Arc<AtomicBool>,
    two_msl: Duration,
    _task_handle: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

fn finalize_dropped_stream(
    nt: NetworkTuple,
    tcb_ptr: &TcbPtr,
    up_packet_sender: &PacketSender,
    exit_notifier: Option<tokio::sync::mpsc::Sender<()>>,
    stream_dropped: &AtomicBool,
    two_msl: Duration,
) {
    stream_dropped.store(true, Ordering::Relaxed);
    let (should_abort, spawn_fin_wait2_cleanup) = {
        let mut tcb = tcb_ptr.lock().unwrap();
        let state = tcb.get_state();
        match state {
            TcpState::Listen | TcpState::SynReceived | TcpState::Established | TcpState::CloseWait => {
                if !tcb.is_fin_pending() || tcb.has_inflight_packets() {
                    let _ = write_packet_to_device(up_packet_sender, nt, &mut tcb, None, ACK | RST, None, None, false);
                    tcb.change_state(TcpState::Closed);
                    (true, false)
                } else {
                    (false, false)
                }
            }
            TcpState::Closed => (true, false),
            TcpState::FinWait2 => (false, true),
            // Let tcp_main_logic_loop complete the 4-way handshake cleanly; bounded timers
            // (task_fin_wait / task_last_ack / task_wait_to_close) guarantee exit.
            TcpState::FinWait1 | TcpState::LastAck | TcpState::TimeWait => (false, false),
        }
    };
    if let Some(notifier) = exit_notifier {
        if should_abort {
            let _ = notifier.try_send(());
        } else if spawn_fin_wait2_cleanup {
            tokio::spawn(task_wait_to_close(tcb_ptr.clone(), notifier, nt, two_msl));
        }
    }
}

impl Drop for TcpDropGuard {
    fn drop(&mut self) {
        finalize_dropped_stream(
            self.nt,
            &self.tcb,
            &self.up_packet_sender,
            self.exit_notifier.take(),
            &self.stream_dropped,
            self.two_msl,
        );
        let sessions = SESSION_COUNTER.fetch_sub(1, Ordering::SeqCst).saturating_sub(1);
        log::debug!("{} [drop-split] session dropped, total TCP sessions: {sessions}", self.nt);
    }
}

#[derive(Debug)]
pub struct IpStackTcpReadHalf {
    nt: NetworkTuple,
    up_packet_sender: PacketSender,
    tcb: TcbPtr,
    shutdown: ShutdownPtr,
    write_notify: NotifyPtr,
    read_notify: NotifyPtr,
    timeout: Pin<Box<tokio::time::Sleep>>,
    data_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    queued_read_bytes: Arc<AtomicUsize>,
    temp_read_buffer: Vec<u8>,
    created_at: tokio::time::Instant,
    last_activity_ms: Arc<AtomicU64>,
    config: Arc<TcpConfig>,
    _guard: Arc<TcpDropGuard>,
}

#[derive(Debug)]
pub struct IpStackTcpWriteHalf {
    nt: NetworkTuple,
    up_packet_sender: PacketSender,
    tcb: TcbPtr,
    shutdown: ShutdownPtr,
    write_notify: NotifyPtr,
    read_notify: NotifyPtr,
    exit_notifier: Option<tokio::sync::mpsc::Sender<()>>,
    created_at: tokio::time::Instant,
    last_activity_ms: Arc<AtomicU64>,
    stream_dropped: Arc<AtomicBool>,
    config: Arc<TcpConfig>,
    _guard: Arc<TcpDropGuard>,
}

#[inline]
fn maybe_send_window_update(nt: NetworkTuple, up_packet_sender: &PacketSender, tcb_ptr: &TcbPtr) {
    let mut tcb = tcb_ptr.lock().unwrap();
    if matches!(tcb.get_state(), TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2)
        && tcb.should_send_window_update()
    {
        let _ = write_packet_to_device(up_packet_sender, nt, &mut tcb, None, ACK, None, None, false);
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_read_common(
    nt: NetworkTuple,
    up_packet_sender: &PacketSender,
    tcb_ptr: &TcbPtr,
    shutdown: &ShutdownPtr,
    write_notify: &NotifyPtr,
    read_notify: &NotifyPtr,
    timeout: &mut Pin<Box<tokio::time::Sleep>>,
    timeout_dur: Duration,
    data_rx: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    queued_read_bytes: &AtomicUsize,
    temp_read_buffer: &mut Vec<u8>,
    created_at: tokio::time::Instant,
    last_activity_ms: &AtomicU64,
    cx: &mut Context<'_>,
    buf: &mut tokio::io::ReadBuf<'_>,
) -> Poll<std::io::Result<()>> {
    // 1. Always drain temp buffer first (even if state already transitioned to Closed).
    if !temp_read_buffer.is_empty() {
        let len = std::cmp::min(buf.remaining(), temp_read_buffer.len());
        buf.put_slice(&temp_read_buffer[..len]);
        temp_read_buffer.drain(..len);
        queued_read_bytes.fetch_sub(len, Ordering::Relaxed);
        last_activity_ms.store(created_at.elapsed().as_millis() as u64, Ordering::Relaxed);
        maybe_send_window_update(nt, up_packet_sender, tcb_ptr);
        return Poll::Ready(Ok(()));
    }

    // 2. Drain queued channel data BEFORE checking `TcpState::Closed` so unread bytes
    //    buffered just before FIN/RST are never discarded.
    match data_rx.poll_recv(cx) {
        Poll::Ready(Some(data)) => {
            let now = tokio::time::Instant::now();
            last_activity_ms.store(now.saturating_duration_since(created_at).as_millis() as u64, Ordering::Relaxed);
            timeout.as_mut().reset(now + timeout_dur);
            let capacity = buf.remaining();
            let copied = if capacity >= data.len() {
                buf.put_slice(&data);
                data.len()
            } else {
                buf.put_slice(&data[..capacity]);
                temp_read_buffer.extend_from_slice(&data[capacity..]);
                capacity
            };
            queued_read_bytes.fetch_sub(copied, Ordering::Relaxed);
            maybe_send_window_update(nt, up_packet_sender, tcb_ptr);
            return Poll::Ready(Ok(()));
        }
        Poll::Ready(None) => {
            // Peer closed write side (CloseWait / TimeWait / Closed) and all data drained.
            return Poll::Ready(Ok(()));
        }
        Poll::Pending => {}
    }

    // 3. No queued data available right now — check Closed or idle timeout.
    let state = tcb_ptr.lock().unwrap().get_state();
    if state == TcpState::Closed {
        shutdown.lock().unwrap().ready();
        wake_opt(write_notify);
        return Poll::Ready(Ok(()));
    }

    if matches!(Pin::new(&mut *timeout).poll(cx), Poll::Ready(_)) {
        // Outbound writes (e.g., >2h continuous download) keep the connection alive.
        let now = tokio::time::Instant::now();
        let elapsed_ms = now.saturating_duration_since(created_at).as_millis() as u64;
        let idle_ms = elapsed_ms.saturating_sub(last_activity_ms.load(Ordering::Relaxed));
        let timeout_ms = timeout_dur.as_millis() as u64;
        if idle_ms < timeout_ms {
            let rem = Duration::from_millis((timeout_ms - idle_ms).max(100));
            timeout.as_mut().reset(now + rem);
            let _ = Pin::new(&mut *timeout).poll(cx);
            read_notify.lock().unwrap().replace(cx.waker().clone());
            return Poll::Pending;
        }
        {
            let mut tcb = tcb_ptr.lock().unwrap();
            let _ = write_packet_to_device(up_packet_sender, nt, &mut tcb, None, ACK | RST, None, None, false);
            tcb.change_state(TcpState::Closed);
        }
        shutdown.lock().unwrap().ready();
        wake_opt(write_notify);
        return Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::TimedOut)));
    }

    read_notify.lock().unwrap().replace(cx.waker().clone());
    Poll::Pending
}

#[allow(clippy::too_many_arguments)]
fn poll_write_common(
    nt: NetworkTuple,
    up_packet_sender: &PacketSender,
    tcb_ptr: &TcbPtr,
    shutdown: &ShutdownPtr,
    write_notify: &NotifyPtr,
    read_notify: &NotifyPtr,
    created_at: tokio::time::Instant,
    last_activity_ms: &AtomicU64,
    cx: &mut Context<'_>,
    buf: &[u8],
) -> Poll<std::io::Result<usize>> {
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let mut tcb = tcb_ptr.lock().unwrap();
    let state = tcb.get_state();

    if matches!(
        state,
        TcpState::Closed | TcpState::FinWait1 | TcpState::FinWait2 | TcpState::TimeWait | TcpState::LastAck
    ) {
        shutdown.lock().unwrap().ready();
        wake_opt(read_notify);
        return Poll::Ready(Err(std::io::Error::new(BrokenPipe, "TCP connection closed")));
    }

    if state == TcpState::Listen || state == TcpState::SynReceived {
        write_notify.lock().unwrap().replace(cx.waker().clone());
        return Poll::Pending;
    }

    let mut avail = tcb.get_available_send_window();
    if avail == 0 {
        write_notify.lock().unwrap().replace(cx.waker().clone());
        return Poll::Pending;
    }

    let ip_hdr_len = if nt.src.is_ipv4() { 20 } else { 40 };
    let mut total_sent = 0usize;
    while total_sent < buf.len() && avail > 0 {
        let seg_cap = tcb.calculate_payload_max_len(ip_hdr_len, 20);
        let max_seg = seg_cap.min(avail).min(buf.len() - total_sent);
        if max_seg == 0 {
            break;
        }
        // Single allocation shared zero-copy between outbound NetworkPacket and InflightPacket.
        let shared = SharedPayload::from_slice(&buf[total_sent..total_sent + max_seg]);
        let inflight_ref = shared.clone();
        let flags = if total_sent + max_seg >= buf.len() {
            ACK | PSH
        } else {
            ACK
        };
        let payload_len = write_packet_to_device(up_packet_sender, nt, &mut tcb, None, flags, None, Some(shared), false)?;
        if payload_len == 0 {
            break;
        }
        let mut tracked = inflight_ref;
        tracked.truncate(payload_len);
        tcb.add_inflight_packet(tracked)?;
        total_sent += payload_len;
        avail = avail.saturating_sub(payload_len);
    }

    if total_sent == 0 {
        write_notify.lock().unwrap().replace(cx.waker().clone());
        return Poll::Pending;
    }

    last_activity_ms.store(created_at.elapsed().as_millis() as u64, Ordering::Relaxed);
    Poll::Ready(Ok(total_sent))
}

#[allow(clippy::too_many_arguments)]
fn poll_shutdown_common(
    nt: NetworkTuple,
    up_packet_sender: &PacketSender,
    tcb_ptr: &TcbPtr,
    shutdown_ptr: &ShutdownPtr,
    exit_notifier: Option<&tokio::sync::mpsc::Sender<()>>,
    stream_dropped: &Arc<AtomicBool>,
    config: &TcpConfig,
    cx: &mut Context<'_>,
) -> Poll<std::io::Result<()>> {
    if shutdown_ptr.lock().unwrap().is_ready() {
        return Poll::Ready(Ok(()));
    }

    let mut tcb = tcb_ptr.lock().unwrap();
    let state = tcb.get_state();
    if matches!(
        state,
        TcpState::Closed | TcpState::FinWait1 | TcpState::FinWait2 | TcpState::TimeWait | TcpState::LastAck
    ) {
        drop(tcb);
        shutdown_ptr.lock().unwrap().ready();
        return Poll::Ready(Ok(()));
    }

    tcb.set_fin_pending(true);
    if !tcb.has_inflight_packets() && matches!(state, TcpState::Established | TcpState::CloseWait) {
        let res = send_fin_from_state(
            "[poll_shutdown]",
            nt,
            up_packet_sender,
            &mut tcb,
            tcb_ptr.clone(),
            exit_notifier.cloned(),
            stream_dropped.clone(),
            config,
        );
        drop(tcb);
        shutdown_ptr.lock().unwrap().ready();
        return Poll::Ready(res);
    }

    // Inflight data still pending ACK; register waker so tcp_main_logic_loop sends FIN
    // and wakes us immediately once inflight drains.
    shutdown_ptr.lock().unwrap().pending(cx.waker().clone());
    Poll::Pending
}

impl AsyncRead for IpStackTcpReadHalf {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        poll_read_common(
            this.nt,
            &this.up_packet_sender,
            &this.tcb,
            &this.shutdown,
            &this.write_notify,
            &this.read_notify,
            &mut this.timeout,
            this.config.timeout,
            &mut this.data_rx,
            &this.queued_read_bytes,
            &mut this.temp_read_buffer,
            this.created_at,
            &this.last_activity_ms,
            cx,
            buf,
        )
    }
}

impl AsyncWrite for IpStackTcpWriteHalf {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        poll_write_common(
            self.nt,
            &self.up_packet_sender,
            &self.tcb,
            &self.shutdown,
            &self.write_notify,
            &self.read_notify,
            self.created_at,
            &self.last_activity_ms,
            cx,
            buf,
        )
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        poll_shutdown_common(
            self.nt,
            &self.up_packet_sender,
            &self.tcb,
            &self.shutdown,
            self.exit_notifier.as_ref(),
            &self.stream_dropped,
            &self.config,
            cx,
        )
    }
}

impl AsyncRead for IpStackTcpStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let nt = self.network_tuple();
        let this = self.as_mut().get_mut();
        poll_read_common(
            nt,
            &this.up_packet_sender,
            &this.tcb,
            &this.shutdown,
            &this.write_notify,
            &this.read_notify,
            &mut this.timeout,
            this.config.timeout,
            &mut this.data_rx,
            &this.queued_read_bytes,
            &mut this.temp_read_buffer,
            this.created_at,
            &this.last_activity_ms,
            cx,
            buf,
        )
    }
}

impl AsyncWrite for IpStackTcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let nt = self.network_tuple();
        poll_write_common(
            nt,
            &self.up_packet_sender,
            &self.tcb,
            &self.shutdown,
            &self.write_notify,
            &self.read_notify,
            self.created_at,
            &self.last_activity_ms,
            cx,
            buf,
        )
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let nt = self.network_tuple();
        poll_shutdown_common(
            nt,
            &self.up_packet_sender,
            &self.tcb,
            &self.shutdown,
            self.exit_notifier.as_ref(),
            &self.stream_dropped,
            &self.config,
            cx,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn send_fin_from_state(
    hint: &str,
    nt: NetworkTuple,
    sender: &PacketSender,
    tcb: &mut Tcb,
    tcb_ptr: TcbPtr,
    exit_notifier: Option<tokio::sync::mpsc::Sender<()>>,
    stream_dropped: Arc<AtomicBool>,
    config: &TcpConfig,
) -> std::io::Result<()> {
    let state = tcb.get_state();
    if tcb.has_inflight_packets() || !matches!(state, TcpState::Established | TcpState::CloseWait) {
        return Ok(());
    }
    let fin_seq = tcb.get_seq();
    tcb.set_fin_seq(fin_seq);
    write_packet_to_device(sender, nt, tcb, None, ACK | FIN, Some(fin_seq), None, false)?;
    tcb.increase_seq();
    if state == TcpState::Established {
        tcb.change_state(TcpState::FinWait1);
        log::debug!("{nt} {state:?}: {hint} sent FIN seq={fin_seq}, -> FinWait1");
        if let Some(exit_tx) = exit_notifier {
            tokio::spawn(task_fin_wait(
                tcb_ptr,
                exit_tx,
                nt,
                sender.clone(),
                fin_seq,
                stream_dropped,
                config.last_ack_timeout,
                config.last_ack_max_retries,
                config.two_msl,
            ));
        }
    } else {
        tcb.change_state(TcpState::LastAck);
        log::debug!("{nt} {state:?}: {hint} sent FIN seq={fin_seq}, -> LastAck");
        if let Some(exit_tx) = exit_notifier {
            tokio::spawn(task_last_ack(
                tcb_ptr,
                exit_tx,
                nt,
                sender.clone(),
                fin_seq,
                config.last_ack_timeout,
                config.last_ack_max_retries,
            ));
        }
    }
    Ok(())
}

impl Drop for IpStackTcpStream {
    fn drop(&mut self) {
        let nt = self.network_tuple();
        finalize_dropped_stream(
            nt,
            &self.tcb,
            &self.up_packet_sender,
            self.exit_notifier.take(),
            &self.stream_dropped,
            self.config.two_msl,
        );
        let _ = self.task_handle.take();
        let sessions = SESSION_COUNTER.fetch_sub(1, Ordering::SeqCst).saturating_sub(1);
        log::debug!("{nt} [drop] session dropped, total TCP sessions: {sessions}");
    }
}

impl IpStackTcpStream {
    fn spawn_tasks(&mut self) -> std::io::Result<()> {
        let network_tuple = self.network_tuple();
        let tcb = self.tcb.clone();
        let stream_receiver = self.stream_receiver.take().unwrap();
        let up_packet_sender = self.up_packet_sender.clone();
        let shutdown = self.shutdown.clone();
        let write_notify = self.write_notify.clone();
        let read_notify = self.read_notify.clone();
        let data_tx = self.data_tx_init.take().unwrap();
        let queued_read_bytes = self.queued_read_bytes.clone();
        let stream_dropped = self.stream_dropped.clone();
        let session_remove_tx = self.session_remove_tx.take();

        let (exit_task_notifier, exit_monitor) = tokio::sync::mpsc::channel::<()>(10);
        let exit_notifier = exit_task_notifier.clone();
        let config = self.config.clone();
        self.exit_notifier = Some(exit_task_notifier);

        let task_handle = tokio::spawn(async move {
            let v = tcp_main_logic_loop(
                tcb,
                config,
                stream_receiver,
                up_packet_sender,
                exit_notifier,
                network_tuple,
                write_notify.clone(),
                read_notify.clone(),
                shutdown.clone(),
                data_tx,
                queued_read_bytes,
                stream_dropped,
                exit_monitor,
            )
            .await;
            if let Err(e) = &v {
                log::warn!("{network_tuple} task error: {e}");
            }
            if let Some(rm) = session_remove_tx {
                let _ = rm.send(network_tuple);
            }
            shutdown.lock().unwrap().ready();
            wake_opt(&write_notify);
            wake_opt(&read_notify);
            v
        });
        self.task_handle = Some(task_handle);
        Ok(())
    }
}

async fn task_wait_to_close(tcb: TcbPtr, exit_notifier: tokio::sync::mpsc::Sender<()>, nt: NetworkTuple, two_msl: Duration) {
    tokio::time::sleep(two_msl).await;
    {
        let mut tcb = tcb.lock().unwrap();
        tcb.change_state(TcpState::Closed);
        log::debug!("{nt} Closed: [task_wait_to_close] session closed after {two_msl:?}");
    }
    let _ = exit_notifier.send(()).await;
}

async fn task_last_ack(
    tcb: TcbPtr,
    exit_notifier: tokio::sync::mpsc::Sender<()>,
    nt: NetworkTuple,
    pkt_sdr: PacketSender,
    fin_seq: SeqNum,
    last_ack_timeout: Duration,
    last_ack_max_retries: usize,
) {
    let hint = "[task_last_ack]";
    for idx in 1..=last_ack_max_retries {
        if tcb.lock().unwrap().get_state() == TcpState::Closed {
            return;
        }
        tokio::time::sleep(last_ack_timeout).await;
        {
            let mut tcb = tcb.lock().unwrap();
            let state = tcb.get_state();
            if state == TcpState::Closed {
                return;
            }
            log::debug!("{nt} {state:?}: {hint} resending ACK|FIN seq={fin_seq} (retry {idx}/{last_ack_max_retries})");
            let _ = write_packet_to_device(&pkt_sdr, nt, &mut tcb, None, ACK | FIN, Some(fin_seq), None, false);
        }
    }
    {
        let mut tcb = tcb.lock().unwrap();
        tcb.change_state(TcpState::Closed);
        log::warn!("{nt} Closed: {hint} max retries reached, forcibly closing session");
    }
    let _ = exit_notifier.send(()).await;
}

#[allow(clippy::too_many_arguments)]
async fn task_fin_wait(
    tcb: TcbPtr,
    exit_notifier: tokio::sync::mpsc::Sender<()>,
    nt: NetworkTuple,
    pkt_sdr: PacketSender,
    fin_seq: SeqNum,
    stream_dropped: Arc<AtomicBool>,
    fin_retry_timeout: Duration,
    fin_max_retries: usize,
    two_msl: Duration,
) {
    let hint = "[task_fin_wait]";
    for idx in 1..=fin_max_retries {
        tokio::time::sleep(fin_retry_timeout).await;
        let state = {
            let mut guard = tcb.lock().unwrap();
            let s = guard.get_state();
            if s == TcpState::FinWait1 {
                log::debug!("{nt} FinWait1: {hint} resending ACK|FIN seq={fin_seq} (retry {idx}/{fin_max_retries})");
                let _ = write_packet_to_device(&pkt_sdr, nt, &mut guard, None, ACK | FIN, Some(fin_seq), None, false);
            }
            s
        };
        if state != TcpState::FinWait1 {
            // If peer ACKed our FIN into FinWait2 and the upstream stream is already dropped,
            // enforce a bounded cleanup timer so the loop cannot linger forever.
            if state == TcpState::FinWait2 && stream_dropped.load(Ordering::Relaxed) {
                tokio::time::sleep(two_msl).await;
                let closed_now = {
                    let mut guard = tcb.lock().unwrap();
                    if guard.get_state() == TcpState::FinWait2 {
                        guard.change_state(TcpState::Closed);
                        true
                    } else {
                        false
                    }
                };
                if closed_now {
                    let _ = exit_notifier.send(()).await;
                }
            }
            return;
        }
    }
    let expired_fin = {
        let mut guard = tcb.lock().unwrap();
        if guard.get_state() == TcpState::FinWait1 {
            guard.change_state(TcpState::Closed);
            true
        } else {
            false
        }
    };
    if expired_fin {
        log::debug!("{nt} Closed: {hint} FIN max retries reached, closing session");
        let _ = exit_notifier.send(()).await;
    }
}

async fn task_timed_out_for_close_wait(
    tcb: TcbPtr,
    exit_notifier: tokio::sync::mpsc::Sender<()>,
    nt: NetworkTuple,
    up_packet_sender: PacketSender,
    close_wait_timeout: Duration,
    last_ack_timeout: Duration,
    last_ack_max_retries: usize,
) -> std::io::Result<()> {
    let mut last_seq = tcb.lock().unwrap().get_seq();
    loop {
        tokio::time::sleep(close_wait_timeout).await;
        let mut guard = tcb.lock().unwrap();
        if guard.get_state() != TcpState::CloseWait {
            return Ok(());
        }
        let cur_seq = guard.get_seq();
        // Do not kill an active client-half-closed download while outbound data is still flowing.
        if cur_seq != last_seq || guard.has_inflight_packets() {
            last_seq = cur_seq;
            continue;
        }
        log::warn!("{nt} CloseWait: Upstream idle timeout after {close_wait_timeout:?}, forcing FIN");
        let fin_seq = guard.get_seq();
        guard.set_fin_seq(fin_seq);
        write_packet_to_device(&up_packet_sender, nt, &mut guard, None, ACK | FIN, Some(fin_seq), None, false)?;
        guard.increase_seq();
        guard.change_state(TcpState::LastAck);
        drop(guard);

        tokio::spawn(task_last_ack(
            tcb,
            exit_notifier,
            nt,
            up_packet_sender,
            fin_seq,
            last_ack_timeout,
            last_ack_max_retries,
        ));
        return Ok(());
    }
}

#[allow(clippy::too_many_arguments)]
async fn tcp_main_logic_loop(
    tcb: TcbPtr,
    config: Arc<TcpConfig>,
    mut stream_receiver: PacketReceiver,
    up_packet_sender: PacketSender,
    exit_notifier: tokio::sync::mpsc::Sender<()>,
    network_tuple: NetworkTuple,
    write_notify: NotifyPtr,
    read_notify: NotifyPtr,
    shutdown: ShutdownPtr,
    data_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    queued_read_bytes: Arc<AtomicUsize>,
    stream_dropped: Arc<AtomicBool>,
    mut exit_monitor: tokio::sync::mpsc::Receiver<()>,
) -> std::io::Result<()> {
    let mut data_tx_opt = Some(data_tx);

    let syn_opts_cached: Vec<TcpOptions> = {
        let mut tcb = tcb.lock().unwrap();
        let state = tcb.get_state();
        if state != TcpState::Listen {
            log::warn!("{network_tuple} {state:?}: Invalid TCP state, not in Listen state");
            return Ok(());
        }

        tcb.increase_ack();
        let mut syn_opts = config.options.clone().unwrap_or_default();
        let lscale = tcb.local_window_scale();
        if lscale > 0 {
            syn_opts.push(TcpOptions::WindowScale(lscale));
        }
        let opts_ref = if syn_opts.is_empty() { None } else { Some(&syn_opts) };
        write_packet_to_device(
            &up_packet_sender,
            network_tuple,
            &mut tcb,
            opts_ref,
            ACK | SYN,
            None,
            None,
            false,
        )?;
        tcb.increase_seq();
        tcb.change_state(TcpState::SynReceived);
        syn_opts
    };

    let tcb_clone = tcb.clone();
    let rto_poll = (config.rto / 2).clamp(Duration::from_millis(25), Duration::from_millis(200));
    let mut rto_tick = tokio::time::interval(rto_poll);
    rto_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let network_packet = tokio::select! {
            _ = exit_monitor.recv() => {
                log::debug!("{network_tuple} task exited due to exit signal");
                break;
            }
            _ = rto_tick.tick() => {
                let mut tcb = tcb.lock().unwrap();
                let state = tcb.get_state();
                if state == TcpState::Closed {
                    break;
                }
                // Bounded RTO check on timer tick (max 4 segments per tick, zero per-packet scan).
                let (timed_out, exhausted) = tcb.collect_timed_out_inflight_packets();
                if exhausted {
                    log::warn!("{network_tuple} RTO max retries exhausted, sending RST and closing");
                    let _ = write_packet_to_device(&up_packet_sender, network_tuple, &mut tcb, None, ACK | RST, None, None, false);
                    tcb.change_state(TcpState::Closed);
                    drop(tcb);
                    data_tx_opt.take();
                    shutdown.lock().unwrap().ready();
                    wake_opt(&write_notify);
                    wake_opt(&read_notify);
                    break;
                }
                for packet in timed_out {
                    let (seq, count) = (packet.seq, packet.retransmit_count);
                    log::debug!("{network_tuple} timer RTO retransmit: {seq:?}, count={count}");
                    let _ = write_packet_to_device(
                        &up_packet_sender,
                        network_tuple,
                        &mut tcb,
                        None,
                        ACK | PSH,
                        Some(seq),
                        Some(packet.payload),
                        true,
                    );
                }
                // RFC 9293 Zero-Window Probe: fire whenever peer advertised window == 0
                // and we have either inflight data or a blocked writer waiting to send.
                if matches!(state, TcpState::Established | TcpState::CloseWait)
                    && tcb.get_send_window() == 0
                    && (tcb.has_inflight_packets() || write_notify.lock().unwrap().is_some())
                {
                    let zwp_seq = tcb.get_seq() - 1;
                    let _ = write_packet_to_device(
                        &up_packet_sender,
                        network_tuple,
                        &mut tcb,
                        None,
                        ACK,
                        Some(zwp_seq),
                        None,
                        false,
                    );
                }
                continue;
            }
            network_packet = stream_receiver.recv() => network_packet,
        };

        let Some(mut network_packet) = network_packet else {
            tcb.lock().unwrap().change_state(TcpState::Closed);
            data_tx_opt.take();
            shutdown.lock().unwrap().ready();
            wake_opt(&write_notify);
            wake_opt(&read_notify);
            break;
        };

        let payload = network_packet.payload.take().map(|p| p.to_vec()).unwrap_or_default();
        let payload_len = payload.len();
        let TransportHeader::Tcp(tcp_header) = network_packet.transport_header() else {
            log::warn!("{network_tuple} Invalid TCP packet");
            continue;
        };
        let flags = tcp_header_flags(tcp_header);
        let incoming_ack: SeqNum = tcp_header.acknowledgment_number.into();
        let incoming_seq: SeqNum = tcp_header.sequence_number.into();
        let incoming_win = tcp_header.window_size;

        let mut tcb = tcb.lock().unwrap();
        let state = tcb.get_state();
        if state == TcpState::Closed {
            break;
        }

        if flags & RST == RST {
            tcb.change_state(TcpState::Closed);
            drop(tcb);
            data_tx_opt.take();
            shutdown.lock().unwrap().ready();
            wake_opt(&write_notify);
            wake_opt(&read_notify);
            break;
        }

        // Retransmitted SYN while waiting for handshake ACK.
        if state == TcpState::SynReceived && (flags & SYN != 0) && (flags & ACK == 0) {
            let opts_ref = if syn_opts_cached.is_empty() { None } else { Some(&syn_opts_cached) };
            let syn_seq = tcb.get_seq() - 1;
            let _ = write_packet_to_device(
                &up_packet_sender,
                network_tuple,
                &mut tcb,
                opts_ref,
                ACK | SYN,
                Some(syn_seq),
                None,
                false,
            );
            continue;
        }

        // Validate ACK flag and ACK sequence bounds BEFORE mutating duplicate-ACK or inflight queues.
        if (flags & ACK) == 0 {
            continue;
        }
        let prev_ack = tcb.get_last_received_ack();
        let prev_win = tcb.get_send_window();
        if incoming_ack > tcb.get_seq() {
            continue;
        }
        let scaled_win = if flags & SYN != 0 {
            incoming_win as u32
        } else {
            (incoming_win as u32) << tcb.peer_window_scale()
        };

        let pkt_type = tcb.check_pkt_type(tcp_header, &payload, scaled_win);
        if pkt_type == PacketType::Invalid {
            continue;
        }

        if incoming_ack >= prev_ack {
            tcb.update_duplicate_ack_count(incoming_ack);
            tcb.update_inflight_packet_queue(incoming_ack);
            // Update ACK and scaled window BEFORE waking any pending writer in poll_write.
            tcb.update_last_received_ack(incoming_ack);
        }
        tcb.update_send_window(scaled_win);

        // Strip PSH when dispatching state transitions so ACK and ACK|PSH follow one clean path.
        let base_flags = flags & (SYN | ACK | FIN | RST);

        match state {
            TcpState::SynReceived if base_flags & ACK != 0 => {
                if payload_len > 0 {
                    tcb.add_unordered_packet(incoming_seq, payload);
                    extract_data_n_write_upstream(
                        &up_packet_sender,
                        &mut tcb,
                        network_tuple,
                        data_tx_opt.as_ref(),
                        &queued_read_bytes,
                        &read_notify,
                    )?;
                }
                tcb.change_state(TcpState::Established);
                wake_opt(&write_notify);
                if tcb.is_fin_pending() && !tcb.has_inflight_packets() {
                    send_fin_from_state(
                        "[synrecv-drain-fin]",
                        network_tuple,
                        &up_packet_sender,
                        &mut tcb,
                        tcb_clone.clone(),
                        Some(exit_notifier.clone()),
                        stream_dropped.clone(),
                        &config,
                    )?;
                    shutdown.lock().unwrap().ready();
                }
            }
            TcpState::Established => {
                if base_flags == ACK {
                    if payload_len > 0 {
                        if pkt_type == PacketType::KeepAlive {
                            write_packet_to_device(&up_packet_sender, network_tuple, &mut tcb, None, ACK, None, None, false)?;
                        } else {
                            tcb.add_unordered_packet(incoming_seq, payload);
                            extract_data_n_write_upstream(
                                &up_packet_sender,
                                &mut tcb,
                                network_tuple,
                                data_tx_opt.as_ref(),
                                &queued_read_bytes,
                                &read_notify,
                            )?;
                        }
                    } else if pkt_type == PacketType::KeepAlive {
                        write_packet_to_device(&up_packet_sender, network_tuple, &mut tcb, None, ACK, None, None, false)?;
                    } else if pkt_type == PacketType::RetransmissionRequest
                        && tcb.should_fast_retransmit(incoming_ack)
                    {
                        if let Some(packet) = tcb.find_inflight_packet(incoming_ack) {
                            let (s, p) = (packet.seq, packet.payload.clone());
                            write_packet_to_device(
                                &up_packet_sender,
                                network_tuple,
                                &mut tcb,
                                None,
                                ACK | PSH,
                                Some(s),
                                Some(p),
                                true,
                            )?;
                        }
                    }

                    if incoming_ack > prev_ack
                        || scaled_win > prev_win
                        || matches!(pkt_type, PacketType::WindowUpdate | PacketType::Ack)
                    {
                        wake_opt(&write_notify);
                    }

                    // If poll_shutdown was waiting for inflight packets to drain, send FIN now!
                    if tcb.is_fin_pending() && !tcb.has_inflight_packets() {
                        send_fin_from_state(
                            "[drain-fin]",
                            network_tuple,
                            &up_packet_sender,
                            &mut tcb,
                            tcb_clone.clone(),
                            Some(exit_notifier.clone()),
                            stream_dropped.clone(),
                            &config,
                        )?;
                        shutdown.lock().unwrap().ready();
                    }
                } else if base_flags == (ACK | FIN) {
                    if payload_len > 0 {
                        tcb.add_unordered_packet(incoming_seq, payload);
                        extract_data_n_write_upstream(
                            &up_packet_sender,
                            &mut tcb,
                            network_tuple,
                            data_tx_opt.as_ref(),
                            &queued_read_bytes,
                            &read_notify,
                        )?;
                    }
                    // Only accept FIN if all bytes prior to FIN have been received in-order.
                    if incoming_seq + payload_len as u32 == tcb.get_ack() {
                        tcb.increase_ack();
                        write_packet_to_device(&up_packet_sender, network_tuple, &mut tcb, None, ACK, None, None, false)?;
                        tcb.change_state(TcpState::CloseWait);
                        // Signal clean EOF to upstream reader while keeping write half open (true half-close).
                        data_tx_opt.take();
                        wake_opt(&read_notify);
                        wake_opt(&write_notify);

                        if tcb.is_fin_pending() && !tcb.has_inflight_packets() {
                            send_fin_from_state(
                                "[closewait-fin]",
                                network_tuple,
                                &up_packet_sender,
                                &mut tcb,
                                tcb_clone.clone(),
                                Some(exit_notifier.clone()),
                                stream_dropped.clone(),
                                &config,
                            )?;
                            shutdown.lock().unwrap().ready();
                        } else {
                            tokio::spawn(task_timed_out_for_close_wait(
                                tcb_clone.clone(),
                                exit_notifier.clone(),
                                network_tuple,
                                up_packet_sender.clone(),
                                config.close_wait_timeout,
                                config.last_ack_timeout,
                                config.last_ack_max_retries,
                            ));
                        }
                    } else {
                        // Out-of-order FIN: send dup-ACK for missing gap.
                        write_packet_to_device(&up_packet_sender, network_tuple, &mut tcb, None, ACK, None, None, false)?;
                    }
                }
            }
            TcpState::CloseWait => {
                if base_flags & ACK != 0 {
                    if pkt_type == PacketType::RetransmissionRequest
                        && tcb.should_fast_retransmit(incoming_ack)
                    {
                        if let Some(packet) = tcb.find_inflight_packet(incoming_ack) {
                            let (s, p) = (packet.seq, packet.payload.clone());
                            write_packet_to_device(
                                &up_packet_sender,
                                network_tuple,
                                &mut tcb,
                                None,
                                ACK | PSH,
                                Some(s),
                                Some(p),
                                true,
                            )?;
                        }
                    }
                    wake_opt(&write_notify);
                    if tcb.is_fin_pending() && !tcb.has_inflight_packets() {
                        send_fin_from_state(
                            "[closewait-drain-fin]",
                            network_tuple,
                            &up_packet_sender,
                            &mut tcb,
                            tcb_clone.clone(),
                            Some(exit_notifier.clone()),
                            stream_dropped.clone(),
                            &config,
                        )?;
                        shutdown.lock().unwrap().ready();
                    }
                }
            }
            TcpState::LastAck if base_flags & ACK != 0 => {
                if incoming_ack == tcb.get_seq() {
                    tcb.change_state(TcpState::Closed);
                    drop(tcb);
                    shutdown.lock().unwrap().ready();
                    break;
                }
            }
            TcpState::FinWait1 => {
                if payload_len > 0 {
                    tcb.add_unordered_packet(incoming_seq, payload);
                    extract_data_n_write_upstream(
                        &up_packet_sender,
                        &mut tcb,
                        network_tuple,
                        data_tx_opt.as_ref(),
                        &queued_read_bytes,
                        &read_notify,
                    )?;
                }
                let fin_acked = (base_flags & ACK != 0) && incoming_ack == tcb.get_seq();
                let in_order_fin = (base_flags & FIN != 0) && (incoming_seq + payload_len as u32 == tcb.get_ack());
                if in_order_fin {
                    tcb.increase_ack();
                    write_packet_to_device(&up_packet_sender, network_tuple, &mut tcb, None, ACK, None, None, false)?;
                    data_tx_opt.take();
                    wake_opt(&read_notify);
                    tcb.change_state(TcpState::TimeWait);
                    tokio::spawn(task_wait_to_close(
                        tcb_clone.clone(),
                        exit_notifier.clone(),
                        network_tuple,
                        config.two_msl,
                    ));
                } else if fin_acked {
                    tcb.change_state(TcpState::FinWait2);
                }
            }
            TcpState::FinWait2 => {
                if payload_len > 0 && pkt_type != PacketType::KeepAlive {
                    tcb.add_unordered_packet(incoming_seq, payload);
                    extract_data_n_write_upstream(
                        &up_packet_sender,
                        &mut tcb,
                        network_tuple,
                        data_tx_opt.as_ref(),
                        &queued_read_bytes,
                        &read_notify,
                    )?;
                } else if pkt_type == PacketType::KeepAlive {
                    write_packet_to_device(&up_packet_sender, network_tuple, &mut tcb, None, ACK, None, None, false)?;
                }
                if (base_flags & FIN != 0) && (incoming_seq + payload_len as u32 == tcb.get_ack()) {
                    tcb.increase_ack();
                    write_packet_to_device(&up_packet_sender, network_tuple, &mut tcb, None, ACK, None, None, false)?;
                    data_tx_opt.take();
                    wake_opt(&read_notify);
                    tcb.change_state(TcpState::TimeWait);
                    tokio::spawn(task_wait_to_close(
                        tcb_clone.clone(),
                        exit_notifier.clone(),
                        network_tuple,
                        config.two_msl,
                    ));
                }
            }
            TcpState::TimeWait if base_flags & FIN != 0 => {
                write_packet_to_device(&up_packet_sender, network_tuple, &mut tcb, None, ACK, None, None, false)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn extract_data_n_write_upstream(
    up_packet_sender: &PacketSender,
    tcb: &mut Tcb,
    network_tuple: NetworkTuple,
    data_tx: Option<&tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    queued_read_bytes: &AtomicUsize,
    read_notify: &NotifyPtr,
) -> std::io::Result<()> {
    if tcb.get_state() == TcpState::Closed {
        return Ok(());
    }

    let mut extracted_any = false;
    // Loop until ALL contiguous buffered data is extracted (prevents stranding >64 KB after a gap fills).
    while let Some(data) = tcb.consume_unordered_packets(65536) {
        extracted_any = true;
        if let Some(tx) = data_tx {
            let n = data.len();
            queued_read_bytes.fetch_add(n, Ordering::Relaxed);
            if tx.send(data).is_err() {
                queued_read_bytes.fetch_sub(n, Ordering::Relaxed);
                return Err(std::io::Error::new(BrokenPipe, "upstream reader closed"));
            }
        }
    }
    if extracted_any {
        wake_opt(read_notify);
    }
    // Always ACK (cumulative ACK if data advanced, or dup-ACK if segment was OOO/duplicate).
    write_packet_to_device(up_packet_sender, network_tuple, tcb, None, ACK, None, None, false)?;
    Ok(())
}

/// Send a TCP packet to the downstream device.
/// When `is_retransmit` is true, payload truncation uses MTU rather than `send_window`
/// so a transient zero window never truncates an already-committed segment to 0 bytes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_packet_to_device(
    up_packet_sender: &PacketSender,
    tuple: NetworkTuple,
    tcb: &mut Tcb,
    options: Option<&Vec<TcpOptions>>,
    flags: u8,
    seq: Option<SeqNum>,
    payload: Option<SharedPayload>,
    is_retransmit: bool,
) -> std::io::Result<usize> {
    use std::io::Error;
    let seq = seq.unwrap_or(tcb.get_seq()).0;
    let avail_read = tcb.get_available_read_buffer_size();
    let window_size = if flags & SYN != 0 {
        u16::MAX
    } else {
        tcb.mark_advertised_window(avail_read);
        tcb.get_recv_window_scaled()
    };
    let ack = tcb.get_ack().0;
    let (src, dst) = (tuple.dst, tuple.src); // reversed direction
    let calc = |ip_header_len: usize, tcp_header_len: usize| {
        if is_retransmit {
            tcb.calculate_mtu_payload_max_len(ip_header_len, tcp_header_len)
        } else {
            tcb.calculate_payload_max_len(ip_header_len, tcp_header_len)
        }
    };
    let packet = create_raw_packet(
        src,
        dst,
        calc,
        flags,
        TTL,
        seq,
        ack,
        window_size,
        payload.unwrap_or_default(),
        options,
    )?;
    let len = packet.payload.as_ref().map(|p| p.len()).unwrap_or(0);
    up_packet_sender.send(packet).map_err(|e| Error::new(UnexpectedEof, e))?;
    Ok(len)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_raw_packet(
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    calculate_payload_max_len: impl Fn(usize, usize) -> usize,
    flags: u8,
    ttl: u8,
    seq: u32,
    ack: u32,
    win: u16,
    mut payload: SharedPayload,
    options: Option<&Vec<TcpOptions>>,
) -> std::io::Result<NetworkPacket> {
    let mut tcp_header = etherparse::TcpHeader::new(src_addr.port(), dst_addr.port(), seq, win);
    tcp_header.acknowledgment_number = ack;
    tcp_header.syn = flags & SYN != 0;
    tcp_header.ack = flags & ACK != 0;
    tcp_header.rst = flags & RST != 0;
    tcp_header.fin = flags & FIN != 0;
    tcp_header.psh = flags & PSH != 0;

    if let Some(opts) = options {
        let mut tcp_options = Vec::new();
        for opt in opts {
            match opt {
                TcpOptions::MaximumSegmentSize(mss) => tcp_options.push(TcpOptionElement::MaximumSegmentSize(*mss)),
                TcpOptions::WindowScale(ws) => tcp_options.push(TcpOptionElement::WindowScale(*ws)),
            }
        }
        tcp_header
            .set_options(&tcp_options)
            .map_err(|e| std::io::Error::new(InvalidInput, e))?;
    }
    let ip_header = match (src_addr.ip(), dst_addr.ip()) {
        (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) => {
            let mut ip_h =
                Ipv4Header::new(0, ttl, IpNumber::TCP, src.octets(), dst.octets()).map_err(|e| std::io::Error::new(InvalidInput, e))?;
            let payload_len = calculate_payload_max_len(ip_h.header_len(), tcp_header.header_len());
            payload.truncate(payload_len);
            ip_h.set_payload_len(payload.len() + tcp_header.header_len())
                .map_err(|e| std::io::Error::new(InvalidInput, e))?;
            ip_h.dont_fragment = true;
            IpHeader::Ipv4(ip_h)
        }
        (std::net::IpAddr::V6(src), std::net::IpAddr::V6(dst)) => {
            let mut ip_h = etherparse::Ipv6Header {
                traffic_class: 0,
                flow_label: Ipv6FlowLabel::ZERO,
                payload_length: 0,
                next_header: IpNumber::TCP,
                hop_limit: ttl,
                source: src.octets(),
                destination: dst.octets(),
            };
            let payload_len = calculate_payload_max_len(ip_h.header_len(), tcp_header.header_len());
            payload.truncate(payload_len);
            let len = payload.len() + tcp_header.header_len();
            ip_h.set_payload_length(len).map_err(|e| std::io::Error::new(InvalidInput, e))?;

            IpHeader::Ipv6(ip_h)
        }
        _ => return Err(std::io::Error::new(InvalidInput, "IP version mismatch")),
    };

    match ip_header {
        IpHeader::Ipv4(ref ip_header) => {
            tcp_header.checksum = tcp_header
                .calc_checksum_ipv4(ip_header, payload.as_slice())
                .map_err(|e| std::io::Error::new(InvalidInput, e))?;
        }
        IpHeader::Ipv6(ref ip_header) => {
            tcp_header.checksum = tcp_header
                .calc_checksum_ipv6(ip_header, payload.as_slice())
                .map_err(|e| std::io::Error::new(InvalidInput, e))?;
        }
    }
    Ok(NetworkPacket {
        ip: ip_header,
        transport: TransportHeader::Tcp(tcp_header),
        payload: if payload.is_empty() { None } else { Some(payload) },
    })
}
