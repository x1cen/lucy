use std::collections::{HashSet, VecDeque};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use kcp::Kcp;
use parking_lot::Mutex;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

use crate::config::ValidatedKcp;
use crate::crypto::fec::{FEC_OVERHEAD, FecDecoder, FecEncoder};
use crate::crypto::{FLAG_FEC, MasterKey, SessionCipher};
use crate::metrics::Metrics;
use crate::transport::PacketTransport;
use crate::transport::packet::normalize_peer;

const MAX_RECV_PACKET: usize = 65536;
const MAX_SERVER_SESSIONS: usize = 4096;
const MAX_CLOSED_SESSIONS: usize = 65536;
const MAX_INITIAL_PKT_SEQ: u64 = 64;
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const NEW_SESSION_IP_BURST: u32 = 128;

type SessionPacketTx = mpsc::Sender<(Vec<u8>, SocketAddr)>;
type SessionMap = DashMap<u64, SessionPacketTx>;

/// Bounded FIFO set of closed `session_id`s preventing cross-session replay after disconnect.
struct ClosedSessionCache {
    set: HashSet<u64>,
    order: VecDeque<u64>,
}

impl ClosedSessionCache {
    fn new() -> Self {
        Self {
            set: HashSet::with_capacity(1024),
            order: VecDeque::with_capacity(1024),
        }
    }

    fn contains(&self, sid: u64) -> bool {
        self.set.contains(&sid)
    }

    fn insert(&mut self, sid: u64) {
        if self.set.insert(sid) {
            self.order.push_back(sid);
            while self.order.len() > MAX_CLOSED_SESSIONS {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }
}

/// Internal KCP wire output sink collecting packets produced by `kcp.flush()` / `kcp.update()`.
struct KcpOutputSink {
    packets: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl KcpOutputSink {
    fn new(packets: Arc<Mutex<Vec<Vec<u8>>>>) -> Self {
        Self { packets }
    }
}

impl Write for KcpOutputSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.packets.lock().push(buf.to_vec());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct KcpCore {
    kcp: Kcp<KcpOutputSink>,
    out_packets: Arc<Mutex<Vec<Vec<u8>>>>,
    fec_enc: Option<FecEncoder>,
    fec_dec: Option<FecDecoder>,
    epoch: Instant,
    max_wait_snd: usize,
    max_send_chunk: usize,
    wdelay: bool,
    peer: SocketAddr,
    last_rx: Instant,
    closed: bool,
}

impl KcpCore {
    fn now_ms(&self) -> u32 {
        self.epoch.elapsed().as_millis() as u32
    }
}

/// Async reliable KCP byte stream implementing `AsyncRead + AsyncWrite`.
/// Driven by an event-driven background task that handles KCP timers, AEAD, FEC,
/// bounded send-window backpressure, and cancellation-safe non-blocking reads.
pub struct KcpStream {
    session_id: u64,
    peer_addr: Arc<Mutex<SocketAddr>>,
    transport: PacketTransport,
    read_rx: mpsc::Receiver<Bytes>,
    read_buf: VecDeque<u8>,
    write_tx: tokio_util::sync::PollSender<Bytes>,
    closed: Arc<AtomicBool>,
    task_handle: Option<JoinHandle<()>>,
    /// Client-side raw transport RX task (stored directly so `Drop` always aborts it — zero FD leaks!).
    aux_rx_task: Option<JoinHandle<()>>,
    shutdown_notify: Arc<Notify>,
    on_drop: Option<Arc<dyn Fn(u64, SocketAddr) + Send + Sync>>,
}

impl KcpStream {
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn peer_addr(&self) -> SocketAddr {
        *self.peer_addr.lock()
    }

    pub fn transport(&self) -> &PacketTransport {
        &self.transport
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Dial a new client KCP session over `transport` to `remote`.
    pub async fn connect(
        transport: PacketTransport,
        remote: SocketAddr,
        kcp_cfg: &ValidatedKcp,
        master_key: &MasterKey,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        // Complete stateful TCP 3-way handshake before sending KCP packets.
        transport.handshake_client(remote).await?;

        let session_id: u64 = loop {
            let id = rand::thread_rng().r#gen::<u64>();
            if id != 0 {
                break id;
            }
        };

        let cipher = Arc::new(master_key.session_cipher(session_id, true));
        let core = build_kcp_core(session_id, remote, kcp_cfg, &transport, cipher.overhead())?;

        let (pkt_tx, pkt_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(2048);
        let closed = Arc::new(AtomicBool::new(false));
        let rx_closed = closed.clone();
        let rx_transport = transport.clone();

        let rx_task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_RECV_PACKET];
            while !rx_closed.load(Ordering::Acquire) {
                match rx_transport.recv_from(&mut buf).await {
                    Ok((n, peer)) => {
                        let pkt = buf[..n].to_vec();
                        if pkt_tx.try_send((pkt, peer)).is_err() && pkt_tx.is_closed() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(error = %e, "client raw transport recv error");
                        break;
                    }
                }
            }
        });

        let stream = spawn_kcp_session_with_initial(
            session_id,
            remote,
            transport,
            cipher,
            core,
            pkt_rx,
            closed,
            metrics,
            Some(rx_task),
            None,
            None,
        );
        Ok(stream)
    }
}

impl Drop for KcpStream {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        if let Some(h) = self.task_handle.take() {
            h.abort();
        }
        if let Some(h) = self.aux_rx_task.take() {
            h.abort();
        }
        let peer = *self.peer_addr.lock();
        if let Some(ref cb) = self.on_drop {
            cb(self.session_id, peer);
        } else {
            self.transport.remove_session(self.session_id, Some(peer));
        }
    }
}

impl AsyncRead for KcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let to_copy = buf.remaining().min(self.read_buf.len());
            let (s1, s2) = self.read_buf.as_slices();
            let first = to_copy.min(s1.len());
            buf.put_slice(&s1[..first]);
            if first < to_copy {
                buf.put_slice(&s2[..to_copy - first]);
            }
            self.read_buf.drain(..to_copy);
            return Poll::Ready(Ok(()));
        }

        match self.read_rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let to_copy = buf.remaining().min(chunk.len());
                buf.put_slice(&chunk[..to_copy]);
                if to_copy < chunk.len() {
                    self.read_buf.extend(&chunk[to_copy..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())), // EOF
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for KcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "KCP session closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        match self.write_tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "KCP session closed",
            ))),
            Poll::Ready(Ok(())) => {
                let chunk_len = buf.len().min(32768);
                if self
                    .write_tx
                    .send_item(Bytes::copy_from_slice(&buf[..chunk_len]))
                    .is_err()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "KCP session closed",
                    )));
                }
                Poll::Ready(Ok(chunk_len))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "KCP session closed",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closed.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();
        Poll::Ready(Ok(()))
    }
}

/// Server-side KCP listener demultiplexing authenticated 64-bit `SessionId`s over a shared `PacketTransport`.
pub struct KcpListener {
    transport: PacketTransport,
    accept_rx: mpsc::Receiver<KcpStream>,
    closed: Arc<AtomicBool>,
    task_handle: Option<JoinHandle<()>>,
}

impl KcpListener {
    pub fn bind(
        transport: PacketTransport,
        kcp_cfg: ValidatedKcp,
        master_key: MasterKey,
        metrics: Arc<Metrics>,
    ) -> Self {
        let (accept_tx, accept_rx) = mpsc::channel::<KcpStream>(256);
        let closed = Arc::new(AtomicBool::new(false));
        let sessions: Arc<SessionMap> = Arc::new(DashMap::new());
        let closed_sids = Arc::new(Mutex::new(ClosedSessionCache::new()));

        let loop_closed = closed.clone();
        let loop_transport = transport.clone();
        let loop_sessions = sessions.clone();
        let loop_closed_sids = closed_sids.clone();
        let loop_metrics = metrics.clone();

        let task_handle = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_RECV_PACKET];
            let mut new_sess_window: std::collections::HashMap<IpAddr, (Instant, u32)> =
                std::collections::HashMap::new();

            while !loop_closed.load(Ordering::Acquire) {
                let (n, raw_peer) = match loop_transport.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) => {
                        if loop_closed.load(Ordering::Acquire) {
                            break;
                        }
                        warn!(error = %e, "server packet transport recv error; backing off");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };

                let peer = normalize_peer(raw_peer);
                let pkt = &buf[..n];
                let Ok((session_id, _dir, _flags, pkt_seq)) = SessionCipher::peek_header(pkt)
                else {
                    continue;
                };
                if session_id == 0 {
                    continue;
                }

                // Fast path: route to existing active session
                if let Some(tx) = loop_sessions.get(&session_id) {
                    if tx.try_send((pkt.to_vec(), peer)).is_err() && tx.is_closed() {
                        drop(tx);
                        loop_sessions.remove(&session_id);
                    }
                    continue;
                }

                // Reject replayed packets from recently closed sessions or mid-session replays.
                if pkt_seq == 0 || pkt_seq > MAX_INITIAL_PKT_SEQ {
                    loop_metrics.replay_drops.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                if loop_closed_sids.lock().contains(session_id) {
                    loop_metrics.replay_drops.fetch_add(1, Ordering::Relaxed);
                    continue;
                }

                // Rate-limit unauthenticated new-session probes per source IP to prevent HKDF CPU DoS.
                let now = Instant::now();
                if new_sess_window.len() > 4096 {
                    new_sess_window
                        .retain(|_, (ts, _)| now.duration_since(*ts) < Duration::from_secs(1));
                }
                let entry = new_sess_window.entry(peer.ip()).or_insert((now, 0));
                if now.duration_since(entry.0) >= Duration::from_secs(1) {
                    *entry = (now, 0);
                }
                entry.1 = entry.1.saturating_add(1);
                if entry.1 > NEW_SESSION_IP_BURST {
                    continue;
                }

                if loop_sessions.len() >= MAX_SERVER_SESSIONS {
                    warn!(
                        "max server KCP sessions reached ({MAX_SERVER_SESSIONS}); dropping new session"
                    );
                    continue;
                }

                // Authenticate packet BEFORE allocating session resources!
                let cipher = Arc::new(master_key.session_cipher(session_id, false));
                let first_open = match cipher.open(pkt) {
                    Ok(v) => v,
                    Err(_) => {
                        loop_metrics
                            .decrypt_failures
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                };

                let core = match build_kcp_core(
                    session_id,
                    peer,
                    &kcp_cfg,
                    &loop_transport,
                    cipher.overhead(),
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        warn!(error = %e, session_id, "failed to initialize KCP session");
                        continue;
                    }
                };

                let (pkt_tx, pkt_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(2048);
                loop_sessions.insert(session_id, pkt_tx);

                let cleanup_sessions = loop_sessions.clone();
                let cleanup_closed = loop_closed_sids.clone();
                let cleanup_transport = loop_transport.clone();
                let on_drop: Arc<dyn Fn(u64, SocketAddr) + Send + Sync> =
                    Arc::new(move |sid, p| {
                        cleanup_sessions.remove(&sid);
                        cleanup_closed.lock().insert(sid);
                        cleanup_transport.remove_session(sid, Some(p));
                    });

                let sess_closed = Arc::new(AtomicBool::new(false));
                let stream = spawn_kcp_session_with_initial(
                    session_id,
                    peer,
                    loop_transport.clone(),
                    cipher,
                    core,
                    pkt_rx,
                    sess_closed,
                    loop_metrics.clone(),
                    None,
                    Some(on_drop),
                    Some(first_open),
                );

                if accept_tx.try_send(stream).is_err() {
                    loop_sessions.remove(&session_id);
                    warn!(
                        session_id,
                        "server accept queue full; dropping new KCP session"
                    );
                }
            }
        });

        Self {
            transport,
            accept_rx,
            closed,
            task_handle: Some(task_handle),
        }
    }

    pub fn transport(&self) -> &PacketTransport {
        &self.transport
    }

    pub async fn accept(&mut self) -> Option<KcpStream> {
        self.accept_rx.recv().await
    }

    pub fn close(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Some(h) = self.task_handle.take() {
            h.abort();
        }
    }
}

impl Drop for KcpListener {
    fn drop(&mut self) {
        self.close();
    }
}

fn build_kcp_core(
    session_id: u64,
    peer: SocketAddr,
    cfg: &ValidatedKcp,
    transport: &PacketTransport,
    cipher_overhead: usize,
) -> io::Result<KcpCore> {
    let fec_enabled = cfg.dshard > 0 && cfg.pshard > 0;
    let fec_overhead = if fec_enabled { FEC_OVERHEAD } else { 0 };
    let link_max = transport.max_payload_len(peer);
    let max_kcp_mtu = link_max.saturating_sub(cipher_overhead + fec_overhead);
    let effective_mtu = cfg.mtu.min(max_kcp_mtu).max(128);

    // Derive deterministic 32-bit KCP conv from 64-bit session_id.
    let conv = (session_id as u32) ^ ((session_id >> 32) as u32);
    let out_packets = Arc::new(Mutex::new(Vec::with_capacity(32)));
    let mut kcp = Kcp::new_stream(conv, KcpOutputSink::new(out_packets.clone()));
    kcp.set_mtu(effective_mtu)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("kcp set_mtu: {e}")))?;
    kcp.set_wndsize(cfg.sndwnd, cfg.rcvwnd);
    kcp.set_nodelay(cfg.nodelay, cfg.interval_ms, cfg.resend, cfg.nocongestion);

    let (fec_enc, fec_dec) = if fec_enabled {
        let enc = FecEncoder::new(cfg.dshard, cfg.pshard)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let dec = FecDecoder::new(cfg.dshard, cfg.pshard)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        (Some(enc), Some(dec))
    } else {
        (None, None)
    };

    let max_wait_snd = (cfg.sndwnd as usize).saturating_mul(2).max(256);
    // Cap each `kcp.send()` call strictly below 64 * mss (well under kcp 0.5's 128-segment limit)
    // so `UserBufTooBig` can NEVER trigger even at `mtu = 200`!
    let mss = effective_mtu.saturating_sub(24).max(64);
    let max_send_chunk = mss.saturating_mul(64);

    Ok(KcpCore {
        kcp,
        out_packets,
        fec_enc,
        fec_dec,
        epoch: Instant::now(),
        max_wait_snd,
        max_send_chunk,
        wdelay: cfg.wdelay,
        peer,
        last_rx: Instant::now(),
        closed: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_kcp_session_with_initial(
    session_id: u64,
    initial_peer: SocketAddr,
    transport: PacketTransport,
    cipher: Arc<SessionCipher>,
    mut core: KcpCore,
    mut pkt_rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    closed: Arc<AtomicBool>,
    metrics: Arc<Metrics>,
    aux_rx_task: Option<JoinHandle<()>>,
    on_drop: Option<Arc<dyn Fn(u64, SocketAddr) + Send + Sync>>,
    initial_decrypted: Option<(u8, Vec<u8>)>,
) -> KcpStream {
    let (read_tx, read_rx) = mpsc::channel::<Bytes>(512);
    let (write_tx, mut write_rx) = mpsc::channel::<Bytes>(256);
    let shutdown_notify = Arc::new(Notify::new());
    let peer_addr = Arc::new(Mutex::new(initial_peer));

    let task_closed = closed.clone();
    let task_notify = shutdown_notify.clone();
    let task_peer = peer_addr.clone();
    let task_transport = transport.clone();

    let task_handle = tokio::spawn(async move {
        let mut pending_write: VecDeque<Bytes> = VecDeque::new();
        let mut kcp_recv_buf = vec![0u8; 65536];

        if let Some((flags, payload)) = initial_decrypted {
            feed_decrypted_to_kcp(&mut core, flags, &payload, &metrics);
            let _ = try_drain_kcp_reads(&mut core, &mut kcp_recv_buf, &read_tx);
            let _ = flush_kcp_output(&mut core, &cipher, &task_transport, session_id).await;
        }

        loop {
            if task_closed.load(Ordering::Acquire) || core.closed {
                break;
            }

            if core.last_rx.elapsed() > SESSION_IDLE_TIMEOUT {
                debug!(session_id, "KCP session idle timeout reached");
                break;
            }

            // `kcp 0.5.3` `check(now)` returns a RELATIVE delay in ms (`0..=interval`), NOT an absolute timestamp!
            let now = core.now_ms();
            let wait_ms = core.kcp.check(now).clamp(1, 50) as u64;
            let timer = tokio::time::sleep(Duration::from_millis(wait_ms));
            tokio::pin!(timer);

            let can_accept_write =
                core.kcp.wait_snd() < core.max_wait_snd && pending_write.len() < 128;
            let has_unread_kcp = core.kcp.peeksize().is_ok();

            tokio::select! {
                biased;

                _ = task_notify.notified() => {
                    if task_closed.load(Ordering::Acquire) {
                        break;
                    }
                }

                // Non-deadlocking backpressure: when KCP has readable bytes and read_tx was full,
                // wake up immediately as soon as the consumer frees a slot!
                permit_res = read_tx.reserve(), if has_unread_kcp => {
                    let Ok(permit) = permit_res else {
                        break;
                    };
                    if let Ok(n) = core.kcp.recv(&mut kcp_recv_buf)
                        && n > 0
                    {
                        permit.send(Bytes::copy_from_slice(&kcp_recv_buf[..n]));
                    }
                    if !try_drain_kcp_reads(&mut core, &mut kcp_recv_buf, &read_tx) {
                        break;
                    }
                }

                maybe_pkt = pkt_rx.recv() => {
                    let Some((pkt, src_peer)) = maybe_pkt else {
                        break;
                    };
                    handle_incoming_wire_packet(
                        &mut core,
                        &cipher,
                        &pkt,
                        src_peer,
                        &task_peer,
                        &metrics,
                    );
                    for _ in 0..64 {
                        match pkt_rx.try_recv() {
                            Ok((p, sp)) => {
                                handle_incoming_wire_packet(
                                    &mut core,
                                    &cipher,
                                    &p,
                                    sp,
                                    &task_peer,
                                    &metrics,
                                );
                            }
                            Err(_) => break,
                        }
                    }

                    if !try_drain_kcp_reads(&mut core, &mut kcp_recv_buf, &read_tx) {
                        break;
                    }

                    pump_pending_writes(&mut core, &mut pending_write);

                    let now = core.now_ms();
                    let _ = core.kcp.update(now);
                    if !core.wdelay {
                        let _ = core.kcp.flush();
                    }
                    if flush_kcp_output(&mut core, &cipher, &task_transport, session_id)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }

                maybe_data = write_rx.recv(), if can_accept_write => {
                    match maybe_data {
                        Some(data) => {
                            pending_write.push_back(data);
                            while pending_write.len() < 32 {
                                match write_rx.try_recv() {
                                    Ok(more) => pending_write.push_back(more),
                                    Err(_) => break,
                                }
                            }
                            pump_pending_writes(&mut core, &mut pending_write);
                            let now = core.now_ms();
                            let _ = core.kcp.update(now);
                            if !core.wdelay {
                                let _ = core.kcp.flush();
                            }
                            if flush_kcp_output(&mut core, &cipher, &task_transport, session_id)
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        None => {
                            let _ = core.kcp.flush();
                            let _ = flush_kcp_output(&mut core, &cipher, &task_transport, session_id).await;
                            break;
                        }
                    }
                }

                _ = &mut timer => {
                    pump_pending_writes(&mut core, &mut pending_write);
                    let now = core.now_ms();
                    let _ = core.kcp.update(now);
                    if flush_kcp_output(&mut core, &cipher, &task_transport, session_id)
                        .await
                        .is_err()
                    {
                        break;
                    }
                    if !try_drain_kcp_reads(&mut core, &mut kcp_recv_buf, &read_tx) {
                        break;
                    }
                }
            }
        }

        task_closed.store(true, Ordering::Release);
        task_notify.notify_waiters();
    });

    KcpStream {
        session_id,
        peer_addr,
        transport,
        read_rx,
        read_buf: VecDeque::new(),
        write_tx: tokio_util::sync::PollSender::new(write_tx),
        closed,
        task_handle: Some(task_handle),
        aux_rx_task,
        shutdown_notify,
        on_drop,
    }
}

fn handle_incoming_wire_packet(
    core: &mut KcpCore,
    cipher: &SessionCipher,
    pkt: &[u8],
    src_peer: SocketAddr,
    peer_addr: &Mutex<SocketAddr>,
    metrics: &Metrics,
) {
    match cipher.open(pkt) {
        Ok((flags, plaintext)) => {
            core.last_rx = Instant::now();
            // Seamless NAT rebinding / roaming ONLY after AEAD verification succeeds!
            if core.peer != src_peer {
                trace!(old = %core.peer, new = %src_peer, "authenticated peer address updated");
                core.peer = src_peer;
                *peer_addr.lock() = src_peer;
            }
            feed_decrypted_to_kcp(core, flags, &plaintext, metrics);
        }
        Err(crate::crypto::CryptoError::ReplayDetected(_)) => {
            metrics.replay_drops.fetch_add(1, Ordering::Relaxed);
        }
        Err(_) => {
            metrics.decrypt_failures.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn feed_decrypted_to_kcp(core: &mut KcpCore, flags: u8, payload: &[u8], metrics: &Metrics) {
    if (flags & FLAG_FEC) != 0 {
        if let Some(ref mut dec) = core.fec_dec
            && let Ok((recovered_pkts, fec_count)) = dec.decode(payload)
        {
            if fec_count > 0 {
                metrics
                    .fec_recoveries
                    .fetch_add(fec_count as u64, Ordering::Relaxed);
            }
            for orig in recovered_pkts {
                let _ = core.kcp.input(&orig);
            }
        }
    } else {
        let _ = core.kcp.input(payload);
    }
}

/// Push pending application bytes into KCP in safe MSS-bounded slices (never triggers `UserBufTooBig`).
fn pump_pending_writes(core: &mut KcpCore, pending: &mut VecDeque<Bytes>) {
    while core.kcp.wait_snd() < core.max_wait_snd {
        let Some(mut front) = pending.pop_front() else {
            break;
        };
        if front.is_empty() {
            continue;
        }
        let slice_len = front.len().min(core.max_send_chunk);
        let piece = front.split_to(slice_len);
        if core.kcp.send(&piece).is_ok() {
            if !front.is_empty() {
                pending.push_front(front);
            }
        } else {
            // Unexpected error: push piece + remainder back safely.
            if !front.is_empty() {
                pending.push_front(front);
            }
            pending.push_front(piece);
            break;
        }
    }
}

/// Non-blocking drain of KCP receive queue into `read_tx`.
/// Returns `false` ONLY if the receiver (`KcpStream`) has been dropped.
fn try_drain_kcp_reads(
    core: &mut KcpCore,
    recv_buf: &mut [u8],
    read_tx: &mpsc::Sender<Bytes>,
) -> bool {
    loop {
        if core.kcp.peeksize().is_err() {
            return true;
        }
        match read_tx.try_reserve() {
            Ok(permit) => match core.kcp.recv(recv_buf) {
                Ok(n) if n > 0 => {
                    permit.send(Bytes::copy_from_slice(&recv_buf[..n]));
                }
                Ok(_) => return true,
                Err(kcp::Error::RecvQueueEmpty)
                | Err(kcp::Error::ExpectingFragment)
                | Err(kcp::Error::UserBufTooSmall) => return true,
                Err(_) => return true,
            },
            Err(mpsc::error::TrySendError::Full(())) => {
                // Channel full — do NOT block KCP event loop; `select!` will arm `read_tx.reserve()`.
                return true;
            }
            Err(mpsc::error::TrySendError::Closed(())) => return false,
        }
    }
}

async fn flush_kcp_output(
    core: &mut KcpCore,
    cipher: &SessionCipher,
    transport: &PacketTransport,
    session_id: u64,
) -> io::Result<()> {
    let raw_kcp_pkts = std::mem::take(&mut *core.out_packets.lock());
    if raw_kcp_pkts.is_empty() {
        return Ok(());
    }
    let peer = core.peer;

    for kcp_pkt in raw_kcp_pkts {
        if let Some(ref mut enc) = core.fec_enc {
            if let Ok(shards) = enc.encode(&kcp_pkt) {
                for shard in shards {
                    if let Ok(sealed) = cipher.seal(&shard, FLAG_FEC) {
                        transport.send_to(&sealed, peer, Some(session_id)).await?;
                    }
                }
            }
        } else if let Ok(sealed) = cipher.seal(&kcp_pkt, 0) {
            transport.send_to(&sealed, peer, Some(session_id)).await?;
        }
    }
    Ok(())
}
