use super::seqnum::SeqNum;
use crate::{
    PacketReceiver, PacketSender, TTL,
    error::IpStackError,
    packet::{
        IpHeader, NetworkPacket, NetworkTuple, SharedPayload, TransportHeader,
        tcp_flags::{ACK, FIN, PSH, RST, SYN},
        tcp_header_flags, tcp_header_fmt,
    },
    stream::tcb::{
        MAX_COUNT_FOR_DUP_ACK, MAX_RETRANSMIT_COUNT, MAX_UNACK, PacketType, READ_BUFFER_SIZE, RTO, Tcb, TcbParams, TcpState,
    },
};
use etherparse::{IpNumber, Ipv4Header, Ipv6FlowLabel, TcpHeader, TcpOptionElement};
use std::{
    future::Future,
    io::ErrorKind::{BrokenPipe, ConnectionRefused, ConnectionReset, InvalidInput, UnexpectedEof},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite};

const TWO_MSL: Duration = Duration::from_secs(2);
const CLOSE_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const LAST_ACK_MAX_RETRIES: usize = 3;
const LAST_ACK_TIMEOUT: Duration = Duration::from_millis(500);
const TIMEOUT: Duration = Duration::from_secs(60);
const SYN_RECEIVED_TIMEOUT: Duration = Duration::from_secs(10);

#[inline]
fn lock_or_recover<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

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

    fn take_waker_and_mark_ready(&mut self) -> Option<Waker> {
        match std::mem::replace(self, Shutdown::Ready) {
            Shutdown::Pending(w) => Some(w),
            Shutdown::None | Shutdown::Ready => None,
        }
    }

    fn is_ready(&self) -> bool {
        matches!(self, Shutdown::Ready)
    }
}

type TcbPtr = Arc<Mutex<Tcb>>;
type ShutdownPtr = Arc<Mutex<Shutdown>>;
type NotifyPtr = Arc<Mutex<Option<Waker>>>;

static SESSION_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Returns the current number of active user-space TCP sessions in `ipstack`.
pub fn active_tcp_sessions() -> usize {
    SESSION_COUNTER.load(Ordering::Relaxed)
}

#[inline]
fn wake_opt(slot: &NotifyPtr) {
    let w = lock_or_recover(slot).take();
    if let Some(waker) = w {
        waker.wake();
    }
}

#[inline]
fn mark_shutdown_ready(shutdown: &ShutdownPtr) {
    let w = lock_or_recover(shutdown).take_waker_and_mark_ready();
    if let Some(waker) = w {
        waker.wake();
    }
}

#[inline]
fn clamped_timeout(d: Duration) -> Duration {
    d.clamp(Duration::from_millis(50), Duration::from_secs(7 * 86_400))
}

#[inline]
fn compute_local_window_scale(read_buffer_size: usize) -> u8 {
    let mut s = 0u8;
    while s < 14 && (read_buffer_size >> s) > (u16::MAX as usize) {
        s += 1;
    }
    s
}

#[derive(Debug)]
struct TcpStreamCore {
    nt: NetworkTuple,
    up_packet_sender: PacketSender,
    tcb: TcbPtr,
    shutdown: ShutdownPtr,
    write_notify: NotifyPtr,
    read_notify: NotifyPtr,
    queued_read_bytes: Arc<AtomicUsize>,
    created_at: tokio::time::Instant,
    last_activity_ms: Arc<AtomicU64>,
    stream_dropped: Arc<AtomicBool>,
    reset_by_peer: Arc<AtomicBool>,
    config: Arc<TcpConfig>,
}

/// Represents a TCP stream in the IP stack.
#[derive(Debug)]
pub struct IpStackTcpStream {
    core: TcpStreamCore,
    stream_receiver: Option<PacketReceiver>,
    session_remove_tx: Option<tokio::sync::mpsc::UnboundedSender<NetworkTuple>>,
    timeout: Pin<Box<tokio::time::Sleep>>,
    data_tx_init: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    data_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    temp_read_buffer: Vec<u8>,
    task_handle: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    exit_notifier: Option<tokio::sync::mpsc::Sender<()>>,
    split_transferred: bool,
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
        let mut peer_ws: Option<u8> = None;
        let mut peer_mss: Option<u16> = None;
        for opt in tcp.options_iterator().flatten() {
            match opt {
                TcpOptionElement::WindowScale(ws) => peer_ws = Some(ws.min(14)),
                TcpOptionElement::MaximumSegmentSize(mss) => peer_mss = Some(mss),
                _ => {}
            }
        }
        let default_mss = if src_addr.is_ipv4() { 536 } else { 1220 };
        let resolved_mss = peer_mss.unwrap_or(default_mss).max(64) as usize;
        let effective_mtu = mtu.max(if src_addr.is_ipv4() { 68 } else { 1280 });
        let effective_read_buf = config.read_buffer_size.max(256);

        let mut tcb = Tcb::new(TcbParams {
            ack: SeqNum(tcp.sequence_number),
            mtu: effective_mtu,
            peer_mss: resolved_mss,
            max_unacked_bytes: config.max_unacked_bytes,
            read_buffer_size: effective_read_buf,
            max_count_for_dup_ack: config.max_count_for_dup_ack,
            rto: config.rto,
            max_retransmit_count: config.max_retransmit_count,
            queued_read_bytes: queued_read_bytes.clone(),
        });

        let (peer_scale, local_scale) = if let Some(p) = peer_ws {
            (p, compute_local_window_scale(effective_read_buf))
        } else {
            (0u8, 0u8)
        };
        tcb.set_window_scales(peer_scale, local_scale);
        tcb.update_initial_send_window((tcp.window_size as u32).max(65_535));
        let tuple = NetworkTuple::new(src_addr, dst_addr, true);

        // RFC 9293 §3.5.2: only clean SYN (without ACK/RST) initiates a new session.
        if !tcp.syn || tcp.ack {
            if !tcp.rst {
                let (rst_flags, rst_seq, rst_ack) = if tcp.ack {
                    (RST, Some(SeqNum(tcp.acknowledgment_number)), None)
                } else {
                    let seg_len = 1u32.max((tcp.syn as u32) + (tcp.fin as u32));
                    (ACK | RST, Some(SeqNum(0)), Some(SeqNum(tcp.sequence_number) + seg_len))
                };
                if let Some(a) = rst_ack {
                    while tcb.get_ack() != a {
                        tcb.increase_ack();
                    }
                }
                if let Err(err) =
                    write_packet_inner(&up_packet_sender, tuple, &mut tcb, PacketOutOpts::with_seq(rst_flags, rst_seq), None)
                {
                    log::warn!("Error sending RST packet: {err}");
                }
            }
            let info = format!("Invalid TCP packet: {tuple} {}", tcp_header_fmt(&tcp));
            return Err(IpStackError::IoError(std::io::Error::new(ConnectionRefused, info)));
        }

        let (stream_sender, stream_receiver) = tokio::sync::mpsc::unbounded_channel::<NetworkPacket>();
        let (data_tx, data_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let created_at = tokio::time::Instant::now();
        let deadline = created_at + clamped_timeout(config.timeout);

        let (seq, ack, state) = (tcb.get_seq().0, tcb.get_ack().0, tcb.get_state());
        let core = TcpStreamCore {
            nt: tuple,
            up_packet_sender,
            tcb: Arc::new(Mutex::new(tcb)),
            shutdown: Arc::new(Mutex::new(Shutdown::None)),
            write_notify: Arc::new(Mutex::new(None)),
            read_notify: Arc::new(Mutex::new(None)),
            queued_read_bytes,
            created_at,
            last_activity_ms: Arc::new(AtomicU64::new(0)),
            stream_dropped: Arc::new(AtomicBool::new(false)),
            reset_by_peer: Arc::new(AtomicBool::new(false)),
            config,
        };
        let mut stream = IpStackTcpStream {
            core,
            stream_receiver: Some(stream_receiver),
            session_remove_tx,
            timeout: Box::pin(tokio::time::sleep_until(deadline)),
            data_tx_init: Some(data_tx),
            data_rx,
            temp_read_buffer: Vec::new(),
            task_handle: None,
            exit_notifier: None,
            split_transferred: false,
        };

        let sessions = SESSION_COUNTER.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        log::debug!("{tuple} {state:?}: local {{ seq: {seq}, ack: {ack} }} session begins, total TCP sessions: {sessions}");

        stream.spawn_tasks()?;
        Ok((stream, stream_sender))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.core.nt.src
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.core.nt.dst
    }

    /// Splits the TCP stream into independent read and write halves without `BiLock`
    /// mutex contention between concurrent RX and TX tasks.
    pub fn into_split(mut self) -> (IpStackTcpReadHalf, IpStackTcpWriteHalf) {
        self.split_transferred = true;
        let guard = Arc::new(TcpDropGuard {
            nt: self.core.nt,
            tcb: self.core.tcb.clone(),
            up_packet_sender: self.core.up_packet_sender.clone(),
            exit_notifier: self.exit_notifier.take(),
            stream_dropped: self.core.stream_dropped.clone(),
            two_msl: self.core.config.two_msl,
            _task_handle: self.task_handle.take(),
        });
        let read_core = TcpStreamCore {
            nt: self.core.nt,
            up_packet_sender: self.core.up_packet_sender.clone(),
            tcb: self.core.tcb.clone(),
            shutdown: self.core.shutdown.clone(),
            write_notify: self.core.write_notify.clone(),
            read_notify: self.core.read_notify.clone(),
            queued_read_bytes: self.core.queued_read_bytes.clone(),
            created_at: self.core.created_at,
            last_activity_ms: self.core.last_activity_ms.clone(),
            stream_dropped: self.core.stream_dropped.clone(),
            reset_by_peer: self.core.reset_by_peer.clone(),
            config: self.core.config.clone(),
        };
        let write_core = TcpStreamCore {
            nt: self.core.nt,
            up_packet_sender: self.core.up_packet_sender.clone(),
            tcb: self.core.tcb.clone(),
            shutdown: self.core.shutdown.clone(),
            write_notify: self.core.write_notify.clone(),
            read_notify: self.core.read_notify.clone(),
            queued_read_bytes: self.core.queued_read_bytes.clone(),
            created_at: self.core.created_at,
            last_activity_ms: self.core.last_activity_ms.clone(),
            stream_dropped: self.core.stream_dropped.clone(),
            reset_by_peer: self.core.reset_by_peer.clone(),
            config: self.core.config.clone(),
        };
        let (_, dummy_rx) = tokio::sync::mpsc::unbounded_channel();
        let read_half = IpStackTcpReadHalf {
            core: read_core,
            timeout: Box::pin(tokio::time::sleep_until(
                tokio::time::Instant::now() + clamped_timeout(self.core.config.timeout),
            )),
            data_rx: std::mem::replace(&mut self.data_rx, dummy_rx),
            temp_read_buffer: std::mem::take(&mut self.temp_read_buffer),
            _guard: guard.clone(),
        };
        let write_half = IpStackTcpWriteHalf {
            core: write_core,
            exit_notifier: guard.exit_notifier.clone(),
            _guard: guard,
        };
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
        let mut tcb = lock_or_recover(tcb_ptr);
        let state = tcb.get_state();
        match state {
            TcpState::Listen | TcpState::SynReceived => {
                let _ = write_packet_inner(up_packet_sender, nt, &mut tcb, PacketOutOpts::ctrl(ACK | RST), None);
                tcb.change_state(TcpState::Closed);
                (true, false)
            }
            TcpState::Established | TcpState::CloseWait => {
                if !tcb.is_fin_pending() {
                    let _ = write_packet_inner(up_packet_sender, nt, &mut tcb, PacketOutOpts::ctrl(ACK | RST), None);
                    tcb.change_state(TcpState::Closed);
                    (true, false)
                } else {
                    // `shutdown()` was requested before drop; let tcp_main_logic_loop flush inflight & send FIN.
                    (false, false)
                }
            }
            TcpState::Closed => (true, false),
            TcpState::FinWait2 => (false, true),
            TcpState::FinWait1 | TcpState::Closing | TcpState::LastAck | TcpState::TimeWait => (false, false),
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

impl Drop for IpStackTcpStream {
    fn drop(&mut self) {
        if self.split_transferred {
            return;
        }
        finalize_dropped_stream(
            self.core.nt,
            &self.core.tcb,
            &self.core.up_packet_sender,
            self.exit_notifier.take(),
            &self.core.stream_dropped,
            self.core.config.two_msl,
        );
        drop(self.task_handle.take());
        let sessions = SESSION_COUNTER.fetch_sub(1, Ordering::SeqCst).saturating_sub(1);
        log::debug!("{} [drop] session dropped, total TCP sessions: {sessions}", self.core.nt);
    }
}

#[derive(Debug)]
pub struct IpStackTcpReadHalf {
    core: TcpStreamCore,
    timeout: Pin<Box<tokio::time::Sleep>>,
    data_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    temp_read_buffer: Vec<u8>,
    _guard: Arc<TcpDropGuard>,
}

#[derive(Debug)]
pub struct IpStackTcpWriteHalf {
    core: TcpStreamCore,
    exit_notifier: Option<tokio::sync::mpsc::Sender<()>>,
    _guard: Arc<TcpDropGuard>,
}

#[inline]
fn maybe_send_window_update(nt: NetworkTuple, up_packet_sender: &PacketSender, tcb_ptr: &TcbPtr) {
    let mut tcb = lock_or_recover(tcb_ptr);
    if matches!(tcb.get_state(), TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2)
        && tcb.should_send_window_update()
    {
        let _ = write_packet_inner(up_packet_sender, nt, &mut tcb, PacketOutOpts::ctrl(ACK), None);
    }
}

fn poll_read_common(
    core: &TcpStreamCore,
    timeout: &mut Pin<Box<tokio::time::Sleep>>,
    data_rx: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    temp_read_buffer: &mut Vec<u8>,
    cx: &mut Context<'_>,
    buf: &mut tokio::io::ReadBuf<'_>,
) -> Poll<std::io::Result<()>> {
    if !temp_read_buffer.is_empty() {
        let len = std::cmp::min(buf.remaining(), temp_read_buffer.len());
        buf.put_slice(&temp_read_buffer[..len]);
        temp_read_buffer.drain(..len);
        core.queued_read_bytes.fetch_sub(len, Ordering::Relaxed);
        core.last_activity_ms
            .store(core.created_at.elapsed().as_millis() as u64, Ordering::Relaxed);
        maybe_send_window_update(core.nt, &core.up_packet_sender, &core.tcb);
        return Poll::Ready(Ok(()));
    }

    match data_rx.poll_recv(cx) {
        Poll::Ready(Some(data)) => {
            let timeout_dur = clamped_timeout(core.config.timeout);
            let now = tokio::time::Instant::now();
            core.last_activity_ms
                .store(now.saturating_duration_since(core.created_at).as_millis() as u64, Ordering::Relaxed);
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
            core.queued_read_bytes.fetch_sub(copied, Ordering::Relaxed);
            maybe_send_window_update(core.nt, &core.up_packet_sender, &core.tcb);
            return Poll::Ready(Ok(()));
        }
        Poll::Ready(None) => {
            if core.reset_by_peer.load(Ordering::Acquire) {
                return Poll::Ready(Err(std::io::Error::new(ConnectionReset, "TCP connection reset by peer")));
            }
            return Poll::Ready(Ok(()));
        }
        Poll::Pending => {}
    }

    let state = lock_or_recover(&core.tcb).get_state();
    if state == TcpState::Closed {
        mark_shutdown_ready(&core.shutdown);
        wake_opt(&core.write_notify);
        if core.reset_by_peer.load(Ordering::Acquire) {
            return Poll::Ready(Err(std::io::Error::new(ConnectionReset, "TCP connection reset by peer")));
        }
        return Poll::Ready(Ok(()));
    }

    let timeout_dur = clamped_timeout(core.config.timeout);
    loop {
        if matches!(Pin::new(&mut *timeout).poll(cx), Poll::Pending) {
            break;
        }
        let now = tokio::time::Instant::now();
        let elapsed_ms = now.saturating_duration_since(core.created_at).as_millis() as u64;
        let idle_ms = elapsed_ms.saturating_sub(core.last_activity_ms.load(Ordering::Relaxed));
        let timeout_ms = timeout_dur.as_millis() as u64;
        if idle_ms < timeout_ms {
            let rem = Duration::from_millis((timeout_ms - idle_ms).max(100));
            timeout.as_mut().reset(now + rem);
            continue;
        }
        {
            let mut tcb = lock_or_recover(&core.tcb);
            let _ = write_packet_inner(&core.up_packet_sender, core.nt, &mut tcb, PacketOutOpts::ctrl(ACK | RST), None);
            tcb.change_state(TcpState::Closed);
        }
        mark_shutdown_ready(&core.shutdown);
        wake_opt(&core.write_notify);
        return Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::TimedOut)));
    }

    lock_or_recover(&core.read_notify).replace(cx.waker().clone());
    Poll::Pending
}

fn poll_write_common(core: &TcpStreamCore, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let mut tcb = lock_or_recover(&core.tcb);
    let state = tcb.get_state();

    if matches!(
        state,
        TcpState::Closed | TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::TimeWait | TcpState::LastAck
    ) {
        drop(tcb);
        mark_shutdown_ready(&core.shutdown);
        wake_opt(&core.read_notify);
        let kind = if core.reset_by_peer.load(Ordering::Acquire) {
            ConnectionReset
        } else {
            BrokenPipe
        };
        return Poll::Ready(Err(std::io::Error::new(kind, "TCP connection closed")));
    }

    if state == TcpState::Listen || state == TcpState::SynReceived {
        lock_or_recover(&core.write_notify).replace(cx.waker().clone());
        return Poll::Pending;
    }

    let mut avail = tcb.get_available_send_window();
    if avail == 0 {
        lock_or_recover(&core.write_notify).replace(cx.waker().clone());
        return Poll::Pending;
    }

    let ip_hdr_len = if core.nt.src.is_ipv4() { 20 } else { 40 };
    let mut total_sent = 0usize;
    while total_sent < buf.len() && avail > 0 {
        let seg_cap = tcb.calculate_payload_max_len(ip_hdr_len, 20);
        let max_seg = seg_cap.min(avail).min(buf.len() - total_sent);
        if max_seg == 0 {
            break;
        }
        let shared = SharedPayload::from_slice(&buf[total_sent..total_sent + max_seg]);
        let inflight_ref = shared.clone();
        let flags = if total_sent + max_seg >= buf.len() {
            ACK | PSH
        } else {
            ACK
        };
        let payload_len =
            write_packet_inner(&core.up_packet_sender, core.nt, &mut tcb, PacketOutOpts::ctrl(flags), Some(shared))?;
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
        let seg_cap = tcb.calculate_mtu_payload_max_len(ip_hdr_len, 20);
        drop(tcb);
        if seg_cap == 0 {
            return Poll::Ready(Err(std::io::Error::new(InvalidInput, "TCP MTU too small for payload")));
        }
        lock_or_recover(&core.write_notify).replace(cx.waker().clone());
        return Poll::Pending;
    }

    core.last_activity_ms
        .store(core.created_at.elapsed().as_millis() as u64, Ordering::Relaxed);
    Poll::Ready(Ok(total_sent))
}

fn poll_shutdown_common(
    core: &TcpStreamCore,
    exit_notifier: Option<&tokio::sync::mpsc::Sender<()>>,
    cx: &mut Context<'_>,
) -> Poll<std::io::Result<()>> {
    if lock_or_recover(&core.shutdown).is_ready() {
        return Poll::Ready(Ok(()));
    }

    let mut tcb = lock_or_recover(&core.tcb);
    let state = tcb.get_state();
    if matches!(
        state,
        TcpState::Closed | TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::TimeWait | TcpState::LastAck
    ) {
        drop(tcb);
        mark_shutdown_ready(&core.shutdown);
        return Poll::Ready(Ok(()));
    }

    tcb.set_fin_pending(true);
    if !tcb.has_inflight_packets() && matches!(state, TcpState::Established | TcpState::CloseWait) {
        let res = send_fin_from_state(SendFinCtx {
            hint: "[poll_shutdown]",
            nt: core.nt,
            sender: &core.up_packet_sender,
            tcb: &mut tcb,
            tcb_ptr: core.tcb.clone(),
            exit_notifier: exit_notifier.cloned(),
            stream_dropped: core.stream_dropped.clone(),
            config: &core.config,
        });
        drop(tcb);
        mark_shutdown_ready(&core.shutdown);
        return Poll::Ready(res);
    }

    lock_or_recover(&core.shutdown).pending(cx.waker().clone());
    Poll::Pending
}

impl AsyncRead for IpStackTcpReadHalf {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        poll_read_common(&this.core, &mut this.timeout, &mut this.data_rx, &mut this.temp_read_buffer, cx, buf)
    }
}

impl AsyncWrite for IpStackTcpWriteHalf {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        poll_write_common(&self.core, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        poll_shutdown_common(&self.core, self.exit_notifier.as_ref(), cx)
    }
}

impl AsyncRead for IpStackTcpStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        poll_read_common(&this.core, &mut this.timeout, &mut this.data_rx, &mut this.temp_read_buffer, cx, buf)
    }
}

impl AsyncWrite for IpStackTcpStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        poll_write_common(&self.core, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        poll_shutdown_common(&self.core, self.exit_notifier.as_ref(), cx)
    }
}

struct SendFinCtx<'a> {
    hint: &'a str,
    nt: NetworkTuple,
    sender: &'a PacketSender,
    tcb: &'a mut Tcb,
    tcb_ptr: TcbPtr,
    exit_notifier: Option<tokio::sync::mpsc::Sender<()>>,
    stream_dropped: Arc<AtomicBool>,
    config: &'a TcpConfig,
}

fn send_fin_from_state(ctx: SendFinCtx<'_>) -> std::io::Result<()> {
    let state = ctx.tcb.get_state();
    if ctx.tcb.has_inflight_packets() || !matches!(state, TcpState::Established | TcpState::CloseWait) {
        return Ok(());
    }
    let fin_seq = ctx.tcb.get_seq();
    write_packet_inner(ctx.sender, ctx.nt, ctx.tcb, PacketOutOpts::with_seq(ACK | FIN, Some(fin_seq)), None)?;
    ctx.tcb.increase_seq();
    if state == TcpState::Established {
        ctx.tcb.change_state(TcpState::FinWait1);
        log::debug!("{} {state:?}: {} sent FIN seq={fin_seq}, -> FinWait1", ctx.nt, ctx.hint);
        if let Some(exit_tx) = ctx.exit_notifier {
            tokio::spawn(task_fin_wait(FinWaitCtx {
                tcb: ctx.tcb_ptr,
                exit_notifier: exit_tx,
                nt: ctx.nt,
                pkt_sdr: ctx.sender.clone(),
                fin_seq,
                stream_dropped: ctx.stream_dropped,
                fin_retry_timeout: ctx.config.last_ack_timeout,
                fin_max_retries: ctx.config.last_ack_max_retries,
                two_msl: ctx.config.two_msl,
            }));
        }
    } else {
        ctx.tcb.change_state(TcpState::LastAck);
        log::debug!("{} {state:?}: {} sent FIN seq={fin_seq}, -> LastAck", ctx.nt, ctx.hint);
        if let Some(exit_tx) = ctx.exit_notifier {
            tokio::spawn(task_last_ack(LastAckCtx {
                tcb: ctx.tcb_ptr,
                exit_notifier: exit_tx,
                nt: ctx.nt,
                pkt_sdr: ctx.sender.clone(),
                fin_seq,
                last_ack_timeout: ctx.config.last_ack_timeout,
                last_ack_max_retries: ctx.config.last_ack_max_retries,
            }));
        }
    }
    Ok(())
}

impl IpStackTcpStream {
    fn spawn_tasks(&mut self) -> std::io::Result<()> {
        let network_tuple = self.core.nt;
        let tcb = self.core.tcb.clone();
        let stream_receiver = self.stream_receiver.take().expect("receiver already taken");
        let up_packet_sender = self.core.up_packet_sender.clone();
        let shutdown = self.core.shutdown.clone();
        let write_notify = self.core.write_notify.clone();
        let read_notify = self.core.read_notify.clone();
        let data_tx = self.data_tx_init.take().expect("data_tx already taken");
        let queued_read_bytes = self.core.queued_read_bytes.clone();
        let stream_dropped = self.core.stream_dropped.clone();
        let reset_by_peer = self.core.reset_by_peer.clone();
        let session_remove_tx = self.session_remove_tx.take();

        let (exit_task_notifier, exit_monitor) = tokio::sync::mpsc::channel::<()>(16);
        let exit_notifier = exit_task_notifier.clone();
        let config = self.core.config.clone();
        self.exit_notifier = Some(exit_task_notifier);

        let ctx = TcpLoopCtx {
            tcb: tcb.clone(),
            config,
            stream_receiver,
            up_packet_sender,
            exit_notifier,
            network_tuple,
            write_notify: write_notify.clone(),
            read_notify: read_notify.clone(),
            shutdown: shutdown.clone(),
            data_tx,
            queued_read_bytes,
            stream_dropped,
            reset_by_peer,
            exit_monitor,
        };

        let task_handle = tokio::spawn(async move {
            let v = tcp_main_logic_loop(ctx).await;
            if let Err(e) = &v {
                log::warn!("{network_tuple} task error: {e}");
            }
            {
                let mut guard = lock_or_recover(&tcb);
                guard.change_state(TcpState::Closed);
            }
            if let Some(rm) = session_remove_tx {
                let _ = rm.send(network_tuple);
            }
            mark_shutdown_ready(&shutdown);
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
        let mut tcb = lock_or_recover(&tcb);
        tcb.change_state(TcpState::Closed);
        log::debug!("{nt} Closed: [task_wait_to_close] session closed after {two_msl:?}");
    }
    let _ = exit_notifier.send(()).await;
}

struct LastAckCtx {
    tcb: TcbPtr,
    exit_notifier: tokio::sync::mpsc::Sender<()>,
    nt: NetworkTuple,
    pkt_sdr: PacketSender,
    fin_seq: SeqNum,
    last_ack_timeout: Duration,
    last_ack_max_retries: usize,
}

async fn task_last_ack(ctx: LastAckCtx) {
    let hint = "[task_last_ack]";
    for idx in 1..=ctx.last_ack_max_retries {
        if lock_or_recover(&ctx.tcb).get_state() == TcpState::Closed {
            return;
        }
        tokio::time::sleep(ctx.last_ack_timeout).await;
        {
            let mut tcb = lock_or_recover(&ctx.tcb);
            let state = tcb.get_state();
            if state != TcpState::LastAck {
                return;
            }
            log::debug!(
                "{} {state:?}: {hint} resending ACK|FIN seq={} (retry {idx}/{})",
                ctx.nt,
                ctx.fin_seq,
                ctx.last_ack_max_retries
            );
            if write_packet_inner(
                &ctx.pkt_sdr,
                ctx.nt,
                &mut tcb,
                PacketOutOpts::with_seq(ACK | FIN, Some(ctx.fin_seq)),
                None,
            )
            .is_err()
            {
                tcb.change_state(TcpState::Closed);
                break;
            }
        }
    }
    {
        let mut tcb = lock_or_recover(&ctx.tcb);
        tcb.change_state(TcpState::Closed);
        log::warn!("{} Closed: {hint} max retries reached, forcibly closing session", ctx.nt);
    }
    let _ = ctx.exit_notifier.send(()).await;
}

struct FinWaitCtx {
    tcb: TcbPtr,
    exit_notifier: tokio::sync::mpsc::Sender<()>,
    nt: NetworkTuple,
    pkt_sdr: PacketSender,
    fin_seq: SeqNum,
    stream_dropped: Arc<AtomicBool>,
    fin_retry_timeout: Duration,
    fin_max_retries: usize,
    two_msl: Duration,
}

async fn task_fin_wait(ctx: FinWaitCtx) {
    let hint = "[task_fin_wait]";
    for idx in 1..=ctx.fin_max_retries {
        tokio::time::sleep(ctx.fin_retry_timeout).await;
        let (state, send_err) = {
            let mut guard = lock_or_recover(&ctx.tcb);
            let s = guard.get_state();
            let mut err = false;
            if matches!(s, TcpState::FinWait1 | TcpState::Closing) {
                log::debug!(
                    "{} {s:?}: {hint} resending ACK|FIN seq={} (retry {idx}/{})",
                    ctx.nt,
                    ctx.fin_seq,
                    ctx.fin_max_retries
                );
                if write_packet_inner(
                    &ctx.pkt_sdr,
                    ctx.nt,
                    &mut guard,
                    PacketOutOpts::with_seq(ACK | FIN, Some(ctx.fin_seq)),
                    None,
                )
                .is_err()
                {
                    guard.change_state(TcpState::Closed);
                    err = true;
                }
            }
            (s, err)
        };
        if send_err {
            let _ = ctx.exit_notifier.send(()).await;
            return;
        }
        if !matches!(state, TcpState::FinWait1 | TcpState::Closing) {
            if state == TcpState::FinWait2 && ctx.stream_dropped.load(Ordering::Relaxed) {
                tokio::time::sleep(ctx.two_msl).await;
                let closed_now = {
                    let mut guard = lock_or_recover(&ctx.tcb);
                    if guard.get_state() == TcpState::FinWait2 {
                        guard.change_state(TcpState::Closed);
                        true
                    } else {
                        false
                    }
                };
                if closed_now {
                    let _ = ctx.exit_notifier.send(()).await;
                }
            }
            return;
        }
    }
    let expired_fin = {
        let mut guard = lock_or_recover(&ctx.tcb);
        if matches!(guard.get_state(), TcpState::FinWait1 | TcpState::Closing) {
            guard.change_state(TcpState::Closed);
            true
        } else {
            false
        }
    };
    if expired_fin {
        log::debug!("{} Closed: {hint} FIN max retries reached, closing session", ctx.nt);
        let _ = ctx.exit_notifier.send(()).await;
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
    let mut last_seq = lock_or_recover(&tcb).get_seq();
    loop {
        tokio::time::sleep(close_wait_timeout).await;
        let mut guard = lock_or_recover(&tcb);
        if guard.get_state() != TcpState::CloseWait {
            return Ok(());
        }
        let cur_seq = guard.get_seq();
        if cur_seq != last_seq || guard.has_inflight_packets() {
            last_seq = cur_seq;
            continue;
        }
        log::warn!("{nt} CloseWait: Upstream idle timeout after {close_wait_timeout:?}, forcing FIN");
        let fin_seq = guard.get_seq();
        write_packet_inner(&up_packet_sender, nt, &mut guard, PacketOutOpts::with_seq(ACK | FIN, Some(fin_seq)), None)?;
        guard.increase_seq();
        guard.change_state(TcpState::LastAck);
        drop(guard);

        tokio::spawn(task_last_ack(LastAckCtx {
            tcb,
            exit_notifier,
            nt,
            pkt_sdr: up_packet_sender,
            fin_seq,
            last_ack_timeout,
            last_ack_max_retries,
        }));
        return Ok(());
    }
}

struct TcpLoopCtx {
    tcb: TcbPtr,
    config: Arc<TcpConfig>,
    stream_receiver: PacketReceiver,
    up_packet_sender: PacketSender,
    exit_notifier: tokio::sync::mpsc::Sender<()>,
    network_tuple: NetworkTuple,
    write_notify: NotifyPtr,
    read_notify: NotifyPtr,
    shutdown: ShutdownPtr,
    data_tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    queued_read_bytes: Arc<AtomicUsize>,
    stream_dropped: Arc<AtomicBool>,
    reset_by_peer: Arc<AtomicBool>,
    exit_monitor: tokio::sync::mpsc::Receiver<()>,
}

async fn tcp_main_logic_loop(mut ctx: TcpLoopCtx) -> std::io::Result<()> {
    let mut data_tx_opt = Some(ctx.data_tx);

    let (syn_opts_cached, syn_seq) = {
        let mut tcb = lock_or_recover(&ctx.tcb);
        let state = tcb.get_state();
        if state != TcpState::Listen {
            log::warn!("{} {state:?}: Invalid TCP state, not in Listen state", ctx.network_tuple);
            return Ok(());
        }

        tcb.increase_ack();
        let mut syn_opts: Vec<TcpOptions> = ctx
            .config
            .options
            .clone()
            .unwrap_or_default()
            .into_iter()
            .filter(|o| !matches!(o, TcpOptions::WindowScale(_)))
            .collect();
        let lscale = tcb.local_window_scale();
        if lscale > 0 {
            syn_opts.push(TcpOptions::WindowScale(lscale));
        }
        let opts_ref = if syn_opts.is_empty() { None } else { Some(&syn_opts) };
        let s = tcb.get_seq();
        write_packet_inner(
            &ctx.up_packet_sender,
            ctx.network_tuple,
            &mut tcb,
            PacketOutOpts {
                options: opts_ref,
                flags: ACK | SYN,
                seq: None,
                is_retransmit: false,
            },
            None,
        )?;
        tcb.increase_seq();
        tcb.change_state(TcpState::SynReceived);
        (syn_opts, s)
    };

    let tcb_clone = ctx.tcb.clone();
    let rto_poll = (ctx.config.rto / 2).clamp(Duration::from_millis(25), Duration::from_millis(200));
    let mut rto_tick = tokio::time::interval(rto_poll);
    rto_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let syn_deadline = tokio::time::Instant::now() + SYN_RECEIVED_TIMEOUT;
    let mut syn_retransmits = 0usize;
    let mut next_syn_ack_at = tokio::time::Instant::now() + ctx.config.rto.clamp(Duration::from_millis(100), Duration::from_secs(2));

    loop {
        let network_packet = tokio::select! {
            _ = ctx.exit_monitor.recv() => {
                log::debug!("{} task exited due to exit signal", ctx.network_tuple);
                break;
            }
            _ = rto_tick.tick() => {
                let mut tcb = lock_or_recover(&ctx.tcb);
                let state = tcb.get_state();
                if state == TcpState::Closed {
                    break;
                }
                if state == TcpState::SynReceived {
                    let now = tokio::time::Instant::now();
                    if now >= syn_deadline || syn_retransmits >= 5 {
                        log::debug!("{} SynReceived handshake timeout, closing", ctx.network_tuple);
                        tcb.change_state(TcpState::Closed);
                        break;
                    }
                    if now >= next_syn_ack_at {
                        syn_retransmits += 1;
                        let opts_ref = if syn_opts_cached.is_empty() { None } else { Some(&syn_opts_cached) };
                        if write_packet_inner(
                            &ctx.up_packet_sender,
                            ctx.network_tuple,
                            &mut tcb,
                            PacketOutOpts {
                                options: opts_ref,
                                flags: ACK | SYN,
                                seq: Some(syn_seq),
                                is_retransmit: false,
                            },
                            None,
                        ).is_err() {
                            tcb.change_state(TcpState::Closed);
                            break;
                        }
                        let delay = ctx.config.rto.saturating_mul(1u32 << syn_retransmits.min(4)).min(Duration::from_secs(3));
                        next_syn_ack_at = now + delay;
                    }
                    continue;
                }

                let (timed_out, exhausted) = tcb.collect_timed_out_inflight_packets();
                if exhausted {
                    log::warn!("{} RTO max retries exhausted, sending RST and closing", ctx.network_tuple);
                    ctx.reset_by_peer.store(true, Ordering::Release);
                    let _ = write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK | RST), None);
                    tcb.change_state(TcpState::Closed);
                    drop(tcb);
                    data_tx_opt.take();
                    mark_shutdown_ready(&ctx.shutdown);
                    wake_opt(&ctx.write_notify);
                    wake_opt(&ctx.read_notify);
                    break;
                }
                for packet in timed_out {
                    let (seq, count) = (packet.seq, packet.retransmit_count);
                    log::debug!("{} timer RTO retransmit: {seq:?}, count={count}", ctx.network_tuple);
                    if write_packet_inner(
                        &ctx.up_packet_sender,
                        ctx.network_tuple,
                        &mut tcb,
                        PacketOutOpts::retransmit(ACK | PSH, seq),
                        Some(packet.payload),
                    ).is_err() {
                        tcb.change_state(TcpState::Closed);
                        return Ok(());
                    }
                }
                if matches!(state, TcpState::Established | TcpState::CloseWait) {
                    let has_blocked_writer = lock_or_recover(&ctx.write_notify).is_some();
                    match tcb.poll_zero_window_probe(has_blocked_writer) {
                        Ok(Some((zwp_seq, probe_byte))) => {
                            let payload = probe_byte.map(|b| SharedPayload::from_vec(vec![b]));
                            let flags = if payload.is_some() { ACK | PSH } else { ACK };
                            if write_packet_inner(
                                &ctx.up_packet_sender,
                                ctx.network_tuple,
                                &mut tcb,
                                PacketOutOpts::retransmit(flags, zwp_seq),
                                payload,
                            ).is_err() {
                                tcb.change_state(TcpState::Closed);
                                break;
                            }
                        }
                        Ok(None) => {}
                        Err(()) => {
                            log::warn!("{} Zero-window persist limit reached, closing", ctx.network_tuple);
                            ctx.reset_by_peer.store(true, Ordering::Release);
                            let _ = write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK | RST), None);
                            tcb.change_state(TcpState::Closed);
                            drop(tcb);
                            data_tx_opt.take();
                            mark_shutdown_ready(&ctx.shutdown);
                            wake_opt(&ctx.write_notify);
                            wake_opt(&ctx.read_notify);
                            break;
                        }
                    }
                }
                continue;
            }
            network_packet = ctx.stream_receiver.recv() => network_packet,
        };

        let Some(mut network_packet) = network_packet else {
            lock_or_recover(&ctx.tcb).change_state(TcpState::Closed);
            data_tx_opt.take();
            mark_shutdown_ready(&ctx.shutdown);
            wake_opt(&ctx.write_notify);
            wake_opt(&ctx.read_notify);
            break;
        };

        let payload = network_packet.payload.take().map(|p| p.to_vec()).unwrap_or_default();
        let payload_len = payload.len();
        let TransportHeader::Tcp(tcp_header) = network_packet.transport_header() else {
            log::warn!("{} Invalid TCP packet", ctx.network_tuple);
            continue;
        };
        let flags = tcp_header_flags(tcp_header);
        let incoming_ack: SeqNum = tcp_header.acknowledgment_number.into();
        let incoming_seq: SeqNum = tcp_header.sequence_number.into();
        let incoming_win = tcp_header.window_size;

        let mut tcb = lock_or_recover(&ctx.tcb);
        let state = tcb.get_state();
        if state == TcpState::Closed {
            break;
        }

        if flags & RST != 0 {
            let rcv_nxt = tcb.get_ack();
            let rcv_wnd = (tcb.get_available_read_buffer_size() as u32).max(1);
            if incoming_seq == rcv_nxt {
                ctx.reset_by_peer.store(true, Ordering::Release);
                tcb.change_state(TcpState::Closed);
                drop(tcb);
                data_tx_opt.take();
                mark_shutdown_ready(&ctx.shutdown);
                wake_opt(&ctx.write_notify);
                wake_opt(&ctx.read_notify);
                break;
            } else if incoming_seq.in_window(rcv_nxt, rcv_wnd) {
                let _ = write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None);
            }
            continue;
        }

        if state == TcpState::SynReceived && (flags & SYN != 0) && (flags & ACK == 0) {
            let opts_ref = if syn_opts_cached.is_empty() { None } else { Some(&syn_opts_cached) };
            let _ = write_packet_inner(
                &ctx.up_packet_sender,
                ctx.network_tuple,
                &mut tcb,
                PacketOutOpts {
                    options: opts_ref,
                    flags: ACK | SYN,
                    seq: Some(syn_seq),
                    is_retransmit: false,
                },
                None,
            );
            continue;
        }

        if state == TcpState::TimeWait && (flags & SYN != 0) && (flags & ACK == 0) {
            tcb.change_state(TcpState::Closed);
            drop(tcb);
            data_tx_opt.take();
            break;
        }

        if state == TcpState::Established && (flags & SYN != 0) && (flags & ACK == 0) {
            let _ = write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None);
            continue;
        }

        if (flags & ACK) == 0 {
            continue;
        }
        let prev_ack = tcb.get_last_received_ack();
        let prev_win = tcb.get_send_window();
        if incoming_ack.wrapping_gt(tcb.get_seq()) {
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

        if incoming_ack.wrapping_ge(prev_ack) {
            let is_pure_dup = payload.is_empty() && scaled_win == prev_win && (flags & (SYN | FIN)) == 0 && incoming_ack == prev_ack;
            tcb.update_duplicate_ack_count(incoming_ack, is_pure_dup);
            tcb.update_inflight_packet_queue(incoming_ack);
            tcb.update_last_received_ack(incoming_ack);
            tcb.update_send_window_checked(incoming_seq, incoming_ack, scaled_win);
        }

        let mut base_flags = flags & (SYN | ACK | FIN | RST);
        if state != TcpState::SynReceived {
            // Re-evaluate pkt_type now that dup-ack count was updated first (RFC 5681 3 dup-ACKs).
        }
        let eff_pkt_type = tcb.check_pkt_type(tcp_header, &payload, scaled_win);

        match state {
            TcpState::SynReceived if base_flags & ACK != 0 => {
                if incoming_ack != tcb.get_seq() {
                    if incoming_ack.wrapping_lt(tcb.get_seq()) {
                        let _ = write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None);
                    }
                    continue;
                }
                if payload_len > 0 {
                    tcb.add_unordered_packet(incoming_seq, payload);
                    extract_data_n_write_upstream(ExtractCtx {
                        up_packet_sender: &ctx.up_packet_sender,
                        tcb: &mut tcb,
                        network_tuple: ctx.network_tuple,
                        data_tx_opt: &mut data_tx_opt,
                        queued_read_bytes: &ctx.queued_read_bytes,
                        read_notify: &ctx.read_notify,
                        ack_now: base_flags & FIN == 0,
                    })?;
                }
                tcb.change_state(TcpState::Established);
                wake_opt(&ctx.write_notify);
                if base_flags & FIN != 0 {
                    let fin_end = incoming_seq + payload_len as u32;
                    tcb.record_peer_fin_seq(fin_end);
                    if tcb.peer_fin_reached() {
                        tcb.clear_peer_fin_seq();
                        tcb.increase_ack();
                        write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                        tcb.change_state(TcpState::CloseWait);
                        data_tx_opt.take();
                        wake_opt(&ctx.read_notify);
                        wake_opt(&ctx.write_notify);
                    } else {
                        write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                    }
                }
                if tcb.is_fin_pending() && !tcb.has_inflight_packets() && matches!(tcb.get_state(), TcpState::Established | TcpState::CloseWait) {
                    send_fin_from_state(SendFinCtx {
                        hint: "[synrecv-drain-fin]",
                        nt: ctx.network_tuple,
                        sender: &ctx.up_packet_sender,
                        tcb: &mut tcb,
                        tcb_ptr: tcb_clone.clone(),
                        exit_notifier: Some(ctx.exit_notifier.clone()),
                        stream_dropped: ctx.stream_dropped.clone(),
                        config: &ctx.config,
                    })?;
                    mark_shutdown_ready(&ctx.shutdown);
                }
            }
            TcpState::Established => {
                if base_flags & FIN != 0 {
                    let fin_end = incoming_seq + payload_len as u32;
                    tcb.record_peer_fin_seq(fin_end);
                    if payload_len > 0 {
                        tcb.add_unordered_packet(incoming_seq, payload);
                        extract_data_n_write_upstream(ExtractCtx {
                            up_packet_sender: &ctx.up_packet_sender,
                            tcb: &mut tcb,
                            network_tuple: ctx.network_tuple,
                            data_tx_opt: &mut data_tx_opt,
                            queued_read_bytes: &ctx.queued_read_bytes,
                            read_notify: &ctx.read_notify,
                            ack_now: false,
                        })?;
                    }
                    if tcb.peer_fin_reached() {
                        tcb.clear_peer_fin_seq();
                        tcb.increase_ack();
                        write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                        tcb.change_state(TcpState::CloseWait);
                        data_tx_opt.take();
                        wake_opt(&ctx.read_notify);
                        wake_opt(&ctx.write_notify);

                        if tcb.is_fin_pending() && !tcb.has_inflight_packets() {
                            send_fin_from_state(SendFinCtx {
                                hint: "[closewait-fin]",
                                nt: ctx.network_tuple,
                                sender: &ctx.up_packet_sender,
                                tcb: &mut tcb,
                                tcb_ptr: tcb_clone.clone(),
                                exit_notifier: Some(ctx.exit_notifier.clone()),
                                stream_dropped: ctx.stream_dropped.clone(),
                                config: &ctx.config,
                            })?;
                            mark_shutdown_ready(&ctx.shutdown);
                        } else {
                            tokio::spawn(task_timed_out_for_close_wait(
                                tcb_clone.clone(),
                                ctx.exit_notifier.clone(),
                                ctx.network_tuple,
                                ctx.up_packet_sender.clone(),
                                ctx.config.close_wait_timeout,
                                ctx.config.last_ack_timeout,
                                ctx.config.last_ack_max_retries,
                            ));
                        }
                    } else {
                        write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                    }
                } else if base_flags == ACK {
                    if payload_len > 0 {
                        if eff_pkt_type == PacketType::KeepAlive {
                            write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                        } else {
                            tcb.add_unordered_packet(incoming_seq, payload);
                            extract_data_n_write_upstream(ExtractCtx {
                                up_packet_sender: &ctx.up_packet_sender,
                                tcb: &mut tcb,
                                network_tuple: ctx.network_tuple,
                                data_tx_opt: &mut data_tx_opt,
                                queued_read_bytes: &ctx.queued_read_bytes,
                                read_notify: &ctx.read_notify,
                                ack_now: true,
                            })?;
                            if tcb.peer_fin_reached() {
                                tcb.clear_peer_fin_seq();
                                tcb.increase_ack();
                                write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                                tcb.change_state(TcpState::CloseWait);
                                data_tx_opt.take();
                                wake_opt(&ctx.read_notify);
                            }
                        }
                    } else if eff_pkt_type == PacketType::KeepAlive {
                        write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                    } else if eff_pkt_type == PacketType::RetransmissionRequest
                        && tcb.should_fast_retransmit(incoming_ack)
                        && let Some((s, p)) = tcb.take_fast_retransmit_packet(incoming_ack)
                    {
                        write_packet_inner(
                            &ctx.up_packet_sender,
                            ctx.network_tuple,
                            &mut tcb,
                            PacketOutOpts::retransmit(ACK | PSH, s),
                            Some(p),
                        )?;
                    }

                    if incoming_ack.wrapping_gt(prev_ack)
                        || scaled_win > prev_win
                        || matches!(eff_pkt_type, PacketType::WindowUpdate | PacketType::Ack)
                    {
                        wake_opt(&ctx.write_notify);
                    }

                    if tcb.is_fin_pending() && !tcb.has_inflight_packets() {
                        send_fin_from_state(SendFinCtx {
                            hint: "[drain-fin]",
                            nt: ctx.network_tuple,
                            sender: &ctx.up_packet_sender,
                            tcb: &mut tcb,
                            tcb_ptr: tcb_clone.clone(),
                            exit_notifier: Some(ctx.exit_notifier.clone()),
                            stream_dropped: ctx.stream_dropped.clone(),
                            config: &ctx.config,
                        })?;
                        mark_shutdown_ready(&ctx.shutdown);
                    }
                }
                base_flags &= ACK | FIN;
                let _ = base_flags;
            }
            TcpState::CloseWait => {
                if base_flags & FIN != 0 || eff_pkt_type == PacketType::KeepAlive {
                    write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                }
                if base_flags & ACK != 0 {
                    if eff_pkt_type == PacketType::RetransmissionRequest
                        && tcb.should_fast_retransmit(incoming_ack)
                        && let Some((s, p)) = tcb.take_fast_retransmit_packet(incoming_ack)
                    {
                        write_packet_inner(
                            &ctx.up_packet_sender,
                            ctx.network_tuple,
                            &mut tcb,
                            PacketOutOpts::retransmit(ACK | PSH, s),
                            Some(p),
                        )?;
                    }
                    wake_opt(&ctx.write_notify);
                    if tcb.is_fin_pending() && !tcb.has_inflight_packets() {
                        send_fin_from_state(SendFinCtx {
                            hint: "[closewait-drain-fin]",
                            nt: ctx.network_tuple,
                            sender: &ctx.up_packet_sender,
                            tcb: &mut tcb,
                            tcb_ptr: tcb_clone.clone(),
                            exit_notifier: Some(ctx.exit_notifier.clone()),
                            stream_dropped: ctx.stream_dropped.clone(),
                            config: &ctx.config,
                        })?;
                        mark_shutdown_ready(&ctx.shutdown);
                    }
                }
            }
            TcpState::LastAck => {
                if base_flags & FIN != 0 {
                    write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                }
                if base_flags & ACK != 0 && incoming_ack == tcb.get_seq() {
                    tcb.change_state(TcpState::Closed);
                    drop(tcb);
                    mark_shutdown_ready(&ctx.shutdown);
                    break;
                }
            }
            TcpState::FinWait1 => {
                if base_flags & FIN != 0 {
                    tcb.record_peer_fin_seq(incoming_seq + payload_len as u32);
                }
                if payload_len > 0 {
                    tcb.add_unordered_packet(incoming_seq, payload);
                    extract_data_n_write_upstream(ExtractCtx {
                        up_packet_sender: &ctx.up_packet_sender,
                        tcb: &mut tcb,
                        network_tuple: ctx.network_tuple,
                        data_tx_opt: &mut data_tx_opt,
                        queued_read_bytes: &ctx.queued_read_bytes,
                        read_notify: &ctx.read_notify,
                        ack_now: false,
                    })?;
                }
                let fin_acked = (base_flags & ACK != 0) && incoming_ack == tcb.get_seq();
                if tcb.peer_fin_reached() {
                    tcb.clear_peer_fin_seq();
                    tcb.increase_ack();
                    write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                    data_tx_opt.take();
                    wake_opt(&ctx.read_notify);
                    if fin_acked {
                        tcb.change_state(TcpState::TimeWait);
                        tokio::spawn(task_wait_to_close(
                            tcb_clone.clone(),
                            ctx.exit_notifier.clone(),
                            ctx.network_tuple,
                            ctx.config.two_msl,
                        ));
                    } else {
                        tcb.change_state(TcpState::Closing);
                    }
                } else if payload_len > 0 || (base_flags & FIN != 0) {
                    write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                    if fin_acked {
                        tcb.change_state(TcpState::FinWait2);
                    }
                } else if fin_acked {
                    tcb.change_state(TcpState::FinWait2);
                }
            }
            TcpState::Closing => {
                if base_flags & FIN != 0 {
                    write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                }
                if (base_flags & ACK != 0) && incoming_ack == tcb.get_seq() {
                    tcb.change_state(TcpState::TimeWait);
                    tokio::spawn(task_wait_to_close(
                        tcb_clone.clone(),
                        ctx.exit_notifier.clone(),
                        ctx.network_tuple,
                        ctx.config.two_msl,
                    ));
                }
            }
            TcpState::FinWait2 => {
                if base_flags & FIN != 0 {
                    tcb.record_peer_fin_seq(incoming_seq + payload_len as u32);
                }
                if payload_len > 0 && eff_pkt_type != PacketType::KeepAlive {
                    tcb.add_unordered_packet(incoming_seq, payload);
                    let prev_ack = tcb.get_ack();
                    extract_data_n_write_upstream(ExtractCtx {
                        up_packet_sender: &ctx.up_packet_sender,
                        tcb: &mut tcb,
                        network_tuple: ctx.network_tuple,
                        data_tx_opt: &mut data_tx_opt,
                        queued_read_bytes: &ctx.queued_read_bytes,
                        read_notify: &ctx.read_notify,
                        ack_now: false,
                    })?;
                    if tcb.get_ack() != prev_ack && !tcb.peer_fin_reached() {
                        write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                    }
                } else if eff_pkt_type == PacketType::KeepAlive {
                    write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                }
                if tcb.peer_fin_reached() {
                    tcb.clear_peer_fin_seq();
                    tcb.increase_ack();
                    write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                    data_tx_opt.take();
                    wake_opt(&ctx.read_notify);
                    tcb.change_state(TcpState::TimeWait);
                    tokio::spawn(task_wait_to_close(
                        tcb_clone.clone(),
                        ctx.exit_notifier.clone(),
                        ctx.network_tuple,
                        ctx.config.two_msl,
                    ));
                } else if (base_flags & FIN != 0) && payload_len == 0 {
                    write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
                }
            }
            TcpState::TimeWait if base_flags & FIN != 0 => {
                write_packet_inner(&ctx.up_packet_sender, ctx.network_tuple, &mut tcb, PacketOutOpts::ctrl(ACK), None)?;
            }
            _ => {}
        }
    }
    Ok(())
}

struct ExtractCtx<'a> {
    up_packet_sender: &'a PacketSender,
    tcb: &'a mut Tcb,
    network_tuple: NetworkTuple,
    data_tx_opt: &'a mut Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    queued_read_bytes: &'a AtomicUsize,
    read_notify: &'a NotifyPtr,
    ack_now: bool,
}

fn extract_data_n_write_upstream(ctx: ExtractCtx<'_>) -> std::io::Result<()> {
    if ctx.tcb.get_state() == TcpState::Closed {
        return Ok(());
    }

    let mut extracted_any = false;
    while let Some(data) = ctx.tcb.consume_unordered_packets(65536) {
        extracted_any = true;
        if let Some(tx) = ctx.data_tx_opt.as_ref() {
            let n = data.len();
            ctx.queued_read_bytes.fetch_add(n, Ordering::Relaxed);
            if tx.send(data).is_err() {
                ctx.queued_read_bytes.fetch_sub(n, Ordering::Relaxed);
                // Read half was dropped while write half may still be flushing; close incoming RX cleanly.
                ctx.data_tx_opt.take();
            }
        }
    }
    if extracted_any {
        wake_opt(ctx.read_notify);
    }
    if ctx.ack_now || extracted_any {
        write_packet_inner(
            ctx.up_packet_sender,
            ctx.network_tuple,
            ctx.tcb,
            PacketOutOpts::ctrl(ACK),
            None,
        )?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct PacketOutOpts<'a> {
    options: Option<&'a Vec<TcpOptions>>,
    flags: u8,
    seq: Option<SeqNum>,
    is_retransmit: bool,
}

impl<'a> PacketOutOpts<'a> {
    const fn ctrl(flags: u8) -> Self {
        Self {
            options: None,
            flags,
            seq: None,
            is_retransmit: false,
        }
    }

    const fn with_seq(flags: u8, seq: Option<SeqNum>) -> Self {
        Self {
            options: None,
            flags,
            seq,
            is_retransmit: false,
        }
    }

    const fn retransmit(flags: u8, seq: SeqNum) -> Self {
        Self {
            options: None,
            flags,
            seq: Some(seq),
            is_retransmit: true,
        }
    }
}

fn write_packet_inner(
    up_packet_sender: &PacketSender,
    tuple: NetworkTuple,
    tcb: &mut Tcb,
    opts: PacketOutOpts<'_>,
    payload: Option<SharedPayload>,
) -> std::io::Result<usize> {
    use std::io::Error;
    let seq = opts.seq.unwrap_or(tcb.get_seq()).0;
    let avail_read = tcb.get_available_read_buffer_size();
    let window_size = if opts.flags & SYN != 0 {
        avail_read.min(u16::MAX as usize) as u16
    } else {
        tcb.mark_advertised_window(avail_read);
        tcb.get_recv_window_scaled()
    };
    let ack = tcb.get_ack().0;
    let (src, dst) = (tuple.dst, tuple.src);
    let calc = |ip_header_len: usize, tcp_header_len: usize| {
        if opts.is_retransmit {
            tcb.calculate_mtu_payload_max_len(ip_header_len, tcp_header_len)
        } else {
            tcb.calculate_payload_max_len(ip_header_len, tcp_header_len)
        }
    };
    let packet = create_raw_packet(
        src,
        dst,
        calc,
        RawPktMeta {
            flags: opts.flags,
            seq,
            ack,
            win: window_size,
            options: opts.options,
        },
        payload.unwrap_or_default(),
    )?;
    let len = packet.payload.as_ref().map(|p| p.len()).unwrap_or(0);
    up_packet_sender.send(packet).map_err(|e| Error::new(UnexpectedEof, e))?;
    Ok(len)
}

struct RawPktMeta<'a> {
    flags: u8,
    seq: u32,
    ack: u32,
    win: u16,
    options: Option<&'a Vec<TcpOptions>>,
}

fn create_raw_packet(
    src_addr: SocketAddr,
    dst_addr: SocketAddr,
    calculate_payload_max_len: impl Fn(usize, usize) -> usize,
    meta: RawPktMeta<'_>,
    mut payload: SharedPayload,
) -> std::io::Result<NetworkPacket> {
    let mut tcp_header = etherparse::TcpHeader::new(src_addr.port(), dst_addr.port(), meta.seq, meta.win);
    tcp_header.acknowledgment_number = meta.ack;
    tcp_header.syn = meta.flags & SYN != 0;
    tcp_header.ack = meta.flags & ACK != 0;
    tcp_header.rst = meta.flags & RST != 0;
    tcp_header.fin = meta.flags & FIN != 0;
    tcp_header.psh = meta.flags & PSH != 0;

    if let Some(opts) = meta.options {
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
                Ipv4Header::new(0, TTL, IpNumber::TCP, src.octets(), dst.octets()).map_err(|e| std::io::Error::new(InvalidInput, e))?;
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
                hop_limit: TTL,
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

    let ip_protocol = IpNumber::TCP;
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
        ip_protocol,
        transport: TransportHeader::Tcp(tcp_header),
        payload: if payload.is_empty() { None } else { Some(payload) },
    })
}
