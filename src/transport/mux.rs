use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tracing::debug;

/// Priority-aware v2 Stream Multiplexer.
///
/// Frame wire format (9 bytes):
///   [0]     u8      version = 2
///   [1]     u8      cmd (SYN=1, DATA=2, FIN=3, RST=4, WINDOW_UPDATE=5, PING=6, PONG=7)
///   [2]     u8      flags (reserved = 0)
///   [3..5]  u16 BE  payload length (0..=MAX_FRAME_PAYLOAD)
///   [5..9]  u32 BE  stream_id
const MUX_VERSION: u8 = 2;
const MUX_HDR_LEN: usize = 9;
pub const MAX_FRAME_PAYLOAD: usize = 32768;
const INITIAL_STREAM_WIN: usize = 65536;
const MAX_PING_PAYLOAD: usize = 64;

const CMD_SYN: u8 = 1;
const CMD_DATA: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_RST: u8 = 4;
const CMD_WINDOW_UPDATE: u8 = 5;
const CMD_PING: u8 = 6;
const CMD_PONG: u8 = 7;

const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(3);
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone)]
pub struct MuxConfig {
    pub is_client: bool,
    pub max_receive_buffer: usize,
    pub max_stream_buffer: usize,
    pub max_streams: usize,
    pub keepalive_interval: Duration,
    pub keepalive_timeout: Duration,
}

impl MuxConfig {
    pub fn client(smuxbuf: usize, streambuf: usize) -> Self {
        Self {
            is_client: true,
            max_receive_buffer: smuxbuf.max(131072),
            max_stream_buffer: streambuf.max(INITIAL_STREAM_WIN).min(smuxbuf.max(131072)),
            max_streams: 2048,
            keepalive_interval: KEEPALIVE_INTERVAL,
            keepalive_timeout: KEEPALIVE_TIMEOUT,
        }
    }

    pub fn server(smuxbuf: usize, streambuf: usize, max_streams: usize) -> Self {
        Self {
            is_client: false,
            max_receive_buffer: smuxbuf.max(131072),
            max_stream_buffer: streambuf.max(INITIAL_STREAM_WIN).min(smuxbuf.max(131072)),
            max_streams: max_streams.max(1),
            keepalive_interval: KEEPALIVE_INTERVAL,
            keepalive_timeout: KEEPALIVE_TIMEOUT,
        }
    }
}

#[derive(Debug)]
struct Frame {
    cmd: u8,
    stream_id: u32,
    payload: Bytes,
}

impl Frame {
    /// Zero-allocation frame serialization directly into the writer's batch buffer.
    #[inline]
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(MUX_VERSION);
        out.push(self.cmd);
        out.push(0);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.stream_id.to_be_bytes());
        out.extend_from_slice(&self.payload);
    }
}

struct StreamState {
    rx_queue: VecDeque<Bytes>,
    rx_buffered: usize,
    rx_consumed: usize,
    remote_fin: bool,
    local_fin: bool,
    reset: bool,
    send_window: usize,
    rx_waker: Option<Waker>,
    tx_waker: Option<Waker>,
}

impl StreamState {
    fn wake_rx(&mut self) {
        if let Some(w) = self.rx_waker.take() {
            w.wake();
        }
    }

    fn wake_tx(&mut self) {
        if let Some(w) = self.tx_waker.take() {
            w.wake();
        }
    }
}

struct MuxInner {
    streams: Mutex<HashMap<u32, Arc<Mutex<StreamState>>>>,
    next_stream_id: AtomicU32,
    /// Bounded high-priority control channel (PING, PONG, WINDOW_UPDATE, SYN, RST).
    ctrl_tx: mpsc::Sender<Frame>,
    /// In-order stream data & FIN channel (`CMD_DATA` and `CMD_FIN` preserve exact stream order).
    data_tx: mpsc::Sender<Frame>,
    max_stream_buffer: usize,
    max_receive_buffer: usize,
    max_streams: usize,
    /// Atomic session-wide RX buffer accounting (eliminates AB-BA lock inversion completely!).
    total_rx_buffered: AtomicUsize,
    closed: AtomicBool,
    close_notify: Notify,
}

impl MuxInner {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn close_all(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        let streams = std::mem::take(&mut *self.streams.lock());
        for (_, st) in streams {
            let mut g = st.lock();
            g.reset = true;
            g.remote_fin = true;
            g.wake_rx();
            g.wake_tx();
        }
        self.close_notify.notify_waiters();
    }

    fn send_ctrl(&self, cmd: u8, stream_id: u32, payload: Bytes) {
        let frame = Frame {
            cmd,
            stream_id,
            payload,
        };
        if self.ctrl_tx.try_send(frame).is_err() && !self.ctrl_tx.is_closed() {
            // High-priority control queue saturated (4096 pending); fall back to async enqueue for SYN/WINDOW_UPDATE.
            if matches!(cmd, CMD_SYN | CMD_WINDOW_UPDATE | CMD_RST) {
                let tx = self.ctrl_tx.clone();
                tokio::spawn(async move {
                    let _ = tx
                        .send(Frame {
                            cmd,
                            stream_id,
                            payload: Bytes::new(),
                        })
                        .await;
                });
            }
        }
    }

    fn send_data_ordered(&self, cmd: u8, stream_id: u32, payload: Bytes) {
        let frame = Frame {
            cmd,
            stream_id,
            payload,
        };
        if self.data_tx.try_send(frame).is_err() && !self.data_tx.is_closed() {
            let tx = self.data_tx.clone();
            tokio::spawn(async move {
                let _ = tx
                    .send(Frame {
                        cmd,
                        stream_id,
                        payload: Bytes::new(),
                    })
                    .await;
            });
        }
    }

    fn maybe_remove_stream(&self, stream_id: u32) {
        let should_remove = {
            let map = self.streams.lock();
            if let Some(st) = map.get(&stream_id) {
                let g = st.lock();
                g.reset || (g.local_fin && g.remote_fin && g.rx_queue.is_empty())
            } else {
                false
            }
        };
        if should_remove {
            self.streams.lock().remove(&stream_id);
        }
    }
}

/// Handle to a multiplexed session supporting `open_stream()` and `accept_stream()`.
pub struct MuxSession {
    inner: Arc<MuxInner>,
    accept_rx: Mutex<mpsc::Receiver<MuxStream>>,
    reader_task: Mutex<Option<JoinHandle<()>>>,
    writer_task: Mutex<Option<JoinHandle<()>>>,
}

impl MuxSession {
    pub fn new<S>(stream: S, cfg: MuxConfig) -> Self
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Frame>(4096);
        let (data_tx, mut data_rx) = mpsc::channel::<Frame>(512);
        let (accept_tx, accept_rx) = mpsc::channel::<MuxStream>(256);

        let initial_sid = if cfg.is_client { 1 } else { 2 };
        let inner = Arc::new(MuxInner {
            streams: Mutex::new(HashMap::new()),
            next_stream_id: AtomicU32::new(initial_sid),
            ctrl_tx,
            data_tx,
            max_stream_buffer: cfg.max_stream_buffer,
            max_receive_buffer: cfg.max_receive_buffer,
            max_streams: cfg.max_streams,
            total_rx_buffered: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
        });

        let last_activity = Arc::new(Mutex::new(Instant::now()));

        // Writer + Keepalive task: strictly prioritizes out-of-band control frames over DATA/FIN.
        let wr_inner = inner.clone();
        let wr_activity = last_activity.clone();
        let ka_interval = cfg.keepalive_interval;
        let ka_timeout = cfg.keepalive_timeout;

        let writer_task = tokio::spawn(async move {
            let mut ka_tick = tokio::time::interval(ka_interval);
            ka_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ka_tick.tick().await;

            let mut ping_seq = 0u32;
            let mut batch_buf: Vec<u8> = Vec::with_capacity(65536);

            loop {
                if wr_inner.is_closed() {
                    break;
                }

                batch_buf.clear();

                tokio::select! {
                    biased;

                    _ = wr_inner.close_notify.notified() => {
                        break;
                    }

                    maybe_ctrl = ctrl_rx.recv() => {
                        let Some(frame) = maybe_ctrl else { break };
                        frame.encode_into(&mut batch_buf);
                        for _ in 0..64 {
                            match ctrl_rx.try_recv() {
                                Ok(f) => f.encode_into(&mut batch_buf),
                                Err(_) => break,
                            }
                        }
                    }

                    _ = ka_tick.tick() => {
                        let elapsed = wr_activity.lock().elapsed();
                        if elapsed > ka_timeout {
                            debug!(?elapsed, "mux keepalive timeout; closing session");
                            break;
                        }
                        ping_seq = ping_seq.wrapping_add(1);
                        let ping = Frame {
                            cmd: CMD_PING,
                            stream_id: 0,
                            payload: Bytes::copy_from_slice(&ping_seq.to_be_bytes()),
                        };
                        ping.encode_into(&mut batch_buf);
                    }

                    maybe_data = data_rx.recv() => {
                        let Some(frame) = maybe_data else { break };
                        while let Ok(cf) = ctrl_rx.try_recv() {
                            cf.encode_into(&mut batch_buf);
                        }
                        frame.encode_into(&mut batch_buf);
                        while batch_buf.len() < 48 * 1024 {
                            if let Ok(cf) = ctrl_rx.try_recv() {
                                cf.encode_into(&mut batch_buf);
                                continue;
                            }
                            match data_rx.try_recv() {
                                Ok(df) => df.encode_into(&mut batch_buf),
                                Err(_) => break,
                            }
                        }
                    }
                }

                if !batch_buf.is_empty() {
                    if wr.write_all(&batch_buf).await.is_err() {
                        break;
                    }
                    if wr.flush().await.is_err() {
                        break;
                    }
                }
            }

            wr_inner.close_all();
        });

        // Reader task
        let rd_inner = inner.clone();
        let rd_activity = last_activity.clone();
        let reader_task = tokio::spawn(async move {
            let mut hdr = [0u8; MUX_HDR_LEN];
            loop {
                if rd_inner.is_closed() {
                    break;
                }
                if rd.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                if hdr[0] != MUX_VERSION {
                    debug!(ver = hdr[0], "invalid mux protocol version");
                    break;
                }
                let cmd = hdr[1];
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let sid = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);
                if len > MAX_FRAME_PAYLOAD {
                    debug!(len, "mux frame exceeds MAX_FRAME_PAYLOAD");
                    break;
                }

                let payload = if len > 0 {
                    let mut body = vec![0u8; len];
                    if rd.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    Bytes::from(body)
                } else {
                    Bytes::new()
                };

                *rd_activity.lock() = Instant::now();

                match cmd {
                    CMD_PING => {
                        let echo = if payload.len() > MAX_PING_PAYLOAD {
                            payload.slice(..MAX_PING_PAYLOAD)
                        } else {
                            payload
                        };
                        rd_inner.send_ctrl(CMD_PONG, 0, echo);
                    }
                    CMD_PONG => {}
                    CMD_SYN => {
                        let peer_win = if payload.len() == 4 {
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                                as usize
                        } else {
                            INITIAL_STREAM_WIN
                        };

                        let accepted = {
                            let mut map = rd_inner.streams.lock();
                            if sid == 0
                                || map.len() >= rd_inner.max_streams
                                || map.contains_key(&sid)
                            {
                                None
                            } else {
                                let state = Arc::new(Mutex::new(StreamState {
                                    rx_queue: VecDeque::new(),
                                    rx_buffered: 0,
                                    rx_consumed: 0,
                                    remote_fin: false,
                                    local_fin: false,
                                    reset: false,
                                    send_window: peer_win.max(16384),
                                    rx_waker: None,
                                    tx_waker: None,
                                }));
                                map.insert(sid, state.clone());
                                Some(state)
                            }
                        };

                        match accepted {
                            Some(state) => {
                                // Grant delta above INITIAL_STREAM_WIN so total credit == our max_stream_buffer.
                                let extra = rd_inner
                                    .max_stream_buffer
                                    .saturating_sub(INITIAL_STREAM_WIN);
                                if extra > 0 {
                                    rd_inner.send_ctrl(
                                        CMD_WINDOW_UPDATE,
                                        sid,
                                        Bytes::copy_from_slice(&(extra as u32).to_be_bytes()),
                                    );
                                }
                                let stream = MuxStream::new(sid, rd_inner.clone(), state);
                                if accept_tx.try_send(stream).is_err() {
                                    rd_inner.streams.lock().remove(&sid);
                                    rd_inner.send_ctrl(CMD_RST, sid, Bytes::new());
                                }
                            }
                            None => {
                                rd_inner.send_ctrl(CMD_RST, sid, Bytes::new());
                            }
                        }
                    }
                    CMD_DATA => {
                        let st_opt = rd_inner.streams.lock().get(&sid).cloned();
                        if let Some(st) = st_opt {
                            let data_len = payload.len();
                            let overflow = {
                                let mut g = st.lock();
                                let cur_total = rd_inner.total_rx_buffered.load(Ordering::Relaxed);
                                if g.reset
                                    || g.remote_fin
                                    || g.rx_buffered.saturating_add(data_len)
                                        > rd_inner.max_stream_buffer.saturating_mul(2)
                                    || cur_total.saturating_add(data_len)
                                        > rd_inner.max_receive_buffer.saturating_mul(4)
                                {
                                    true
                                } else {
                                    g.rx_queue.push_back(payload);
                                    g.rx_buffered += data_len;
                                    rd_inner
                                        .total_rx_buffered
                                        .fetch_add(data_len, Ordering::Relaxed);
                                    g.wake_rx();
                                    false
                                }
                            };
                            if overflow {
                                rd_inner.send_ctrl(CMD_RST, sid, Bytes::new());
                                if let Some(removed) = rd_inner.streams.lock().remove(&sid) {
                                    let mut g = removed.lock();
                                    let freed = g.rx_buffered;
                                    g.rx_queue.clear();
                                    g.rx_buffered = 0;
                                    g.reset = true;
                                    g.wake_rx();
                                    g.wake_tx();
                                    rd_inner
                                        .total_rx_buffered
                                        .fetch_sub(freed, Ordering::Relaxed);
                                }
                            }
                        } else {
                            rd_inner.send_ctrl(CMD_RST, sid, Bytes::new());
                        }
                    }
                    CMD_FIN => {
                        let st_opt = rd_inner.streams.lock().get(&sid).cloned();
                        if let Some(st) = st_opt {
                            {
                                let mut g = st.lock();
                                g.remote_fin = true;
                                g.wake_rx();
                            }
                            rd_inner.maybe_remove_stream(sid);
                        }
                    }
                    CMD_RST => {
                        if let Some(st) = rd_inner.streams.lock().remove(&sid) {
                            let mut g = st.lock();
                            let freed = g.rx_buffered;
                            g.rx_queue.clear();
                            g.rx_buffered = 0;
                            g.reset = true;
                            g.remote_fin = true;
                            g.wake_rx();
                            g.wake_tx();
                            rd_inner
                                .total_rx_buffered
                                .fetch_sub(freed, Ordering::Relaxed);
                        }
                    }
                    CMD_WINDOW_UPDATE => {
                        if payload.len() == 4 {
                            let delta = u32::from_be_bytes([
                                payload[0], payload[1], payload[2], payload[3],
                            ]) as usize;
                            let st_opt = rd_inner.streams.lock().get(&sid).cloned();
                            if let Some(st) = st_opt {
                                let mut g = st.lock();
                                g.send_window = g.send_window.saturating_add(delta);
                                g.wake_tx();
                            }
                        }
                    }
                    _ => {
                        debug!(cmd, "unknown mux command; closing session");
                        break;
                    }
                }
            }

            rd_inner.close_all();
        });

        Self {
            inner,
            accept_rx: Mutex::new(accept_rx),
            reader_task: Mutex::new(Some(reader_task)),
            writer_task: Mutex::new(Some(writer_task)),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    pub fn active_streams(&self) -> usize {
        self.inner.streams.lock().len()
    }

    /// Open a new outbound multiplexed stream.
    pub fn open_stream(&self) -> io::Result<MuxStream> {
        if self.inner.is_closed() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session is closed",
            ));
        }

        let state = Arc::new(Mutex::new(StreamState {
            rx_queue: VecDeque::new(),
            rx_buffered: 0,
            rx_consumed: 0,
            remote_fin: false,
            local_fin: false,
            reset: false,
            send_window: INITIAL_STREAM_WIN,
            rx_waker: None,
            tx_waker: None,
        }));

        let sid = {
            let mut map = self.inner.streams.lock();
            if map.len() >= self.inner.max_streams {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "mux max streams limit reached",
                ));
            }
            let mut candidate = 0u32;
            for _ in 0..1024 {
                let s = self.inner.next_stream_id.fetch_add(2, Ordering::Relaxed);
                if s != 0 && !map.contains_key(&s) {
                    candidate = s;
                    break;
                }
            }
            if candidate == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "mux stream id space exhausted",
                ));
            }
            map.insert(candidate, state.clone());
            candidate
        };

        self.inner.send_ctrl(
            CMD_SYN,
            sid,
            Bytes::copy_from_slice(&(self.inner.max_stream_buffer as u32).to_be_bytes()),
        );

        Ok(MuxStream::new(sid, self.inner.clone(), state))
    }

    pub async fn accept_stream(&self) -> Option<MuxStream> {
        std::future::poll_fn(|cx| self.accept_rx.lock().poll_recv(cx)).await
    }

    pub fn close(&self) {
        self.inner.close_all();
        if let Some(h) = self.reader_task.lock().take() {
            h.abort();
        }
        if let Some(h) = self.writer_task.lock().take() {
            h.abort();
        }
    }
}

impl Drop for MuxSession {
    fn drop(&mut self) {
        self.close();
    }
}

/// Full-duplex multiplexed stream supporting independent half-close (`shutdown()`).
pub struct MuxStream {
    stream_id: u32,
    inner: Arc<MuxInner>,
    state: Arc<Mutex<StreamState>>,
    data_tx: tokio_util::sync::PollSender<Frame>,
    read_head: VecDeque<u8>,
}

impl MuxStream {
    fn new(stream_id: u32, inner: Arc<MuxInner>, state: Arc<Mutex<StreamState>>) -> Self {
        let data_tx = tokio_util::sync::PollSender::new(inner.data_tx.clone());
        Self {
            stream_id,
            inner,
            state,
            data_tx,
            read_head: VecDeque::new(),
        }
    }

    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }

    pub fn reset(&self) {
        let freed = {
            let mut g = self.state.lock();
            if g.reset {
                return;
            }
            g.reset = true;
            g.local_fin = true;
            g.remote_fin = true;
            let freed = g.rx_buffered;
            g.rx_queue.clear();
            g.rx_buffered = 0;
            g.wake_rx();
            g.wake_tx();
            freed
        };
        if freed > 0 {
            self.inner
                .total_rx_buffered
                .fetch_sub(freed, Ordering::Relaxed);
        }
        self.inner.send_ctrl(CMD_RST, self.stream_id, Bytes::new());
        self.inner.streams.lock().remove(&self.stream_id);
    }

    fn record_consumed(&self, n: usize) {
        if n == 0 {
            return;
        }
        let mut send_delta = 0usize;
        {
            let mut g = self.state.lock();
            g.rx_consumed += n;
            let threshold = (self.inner.max_stream_buffer / 4).max(16384);
            if g.rx_consumed >= threshold && !g.remote_fin && !g.reset {
                send_delta = g.rx_consumed;
                g.rx_consumed = 0;
            }
        }
        if send_delta > 0 {
            self.inner.send_ctrl(
                CMD_WINDOW_UPDATE,
                self.stream_id,
                Bytes::copy_from_slice(&(send_delta as u32).to_be_bytes()),
            );
        }
    }
}

impl Drop for MuxStream {
    fn drop(&mut self) {
        let (send_fin, send_rst, freed) = {
            let mut g = self.state.lock();
            let freed = g.rx_buffered;
            g.rx_queue.clear();
            g.rx_buffered = 0;
            let need_rst = !g.reset && !g.local_fin && (!g.remote_fin && freed > 0);
            let need_fin = !g.reset && !g.local_fin && !need_rst;
            g.local_fin = true;
            if need_rst {
                g.reset = true;
                g.remote_fin = true;
            }
            (need_fin, need_rst, freed)
        };
        if freed > 0 {
            self.inner
                .total_rx_buffered
                .fetch_sub(freed, Ordering::Relaxed);
        }
        if send_rst {
            self.inner.send_ctrl(CMD_RST, self.stream_id, Bytes::new());
            self.inner.streams.lock().remove(&self.stream_id);
        } else if send_fin {
            self.inner
                .send_data_ordered(CMD_FIN, self.stream_id, Bytes::new());
            self.inner.maybe_remove_stream(self.stream_id);
        } else {
            self.inner.maybe_remove_stream(self.stream_id);
        }
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_head.is_empty() {
            let to_copy = buf.remaining().min(self.read_head.len());
            let (s1, s2) = self.read_head.as_slices();
            let first = to_copy.min(s1.len());
            buf.put_slice(&s1[..first]);
            if first < to_copy {
                buf.put_slice(&s2[..to_copy - first]);
            }
            self.read_head.drain(..to_copy);
            self.record_consumed(to_copy);
            return Poll::Ready(Ok(()));
        }

        let (popped, eof, reset) = {
            let mut g = self.state.lock();
            if let Some(chunk) = g.rx_queue.pop_front() {
                let len = chunk.len();
                g.rx_buffered = g.rx_buffered.saturating_sub(len);
                self.inner
                    .total_rx_buffered
                    .fetch_sub(len, Ordering::Relaxed);
                (Some(chunk), false, false)
            } else if g.reset {
                (None, false, true)
            } else if g.remote_fin || self.inner.is_closed() {
                (None, true, false)
            } else {
                g.rx_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        };

        if let Some(chunk) = popped {
            let to_copy = buf.remaining().min(chunk.len());
            buf.put_slice(&chunk[..to_copy]);
            if to_copy < chunk.len() {
                self.read_head.extend(&chunk[to_copy..]);
            }
            self.record_consumed(to_copy);
            return Poll::Ready(Ok(()));
        }

        if reset {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "mux stream reset",
            )));
        }
        if eof {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.inner.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session closed",
            )));
        }

        let allowed = {
            let mut g = self.state.lock();
            if g.reset {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "mux stream reset",
                )));
            }
            if g.local_fin {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mux stream write half closed",
                )));
            }
            if g.send_window == 0 {
                g.tx_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            buf.len().min(MAX_FRAME_PAYLOAD).min(g.send_window)
        };

        match self.data_tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session closed",
            ))),
            Poll::Ready(Ok(())) => {
                let actual = {
                    let mut g = self.state.lock();
                    if g.reset {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "mux stream reset",
                        )));
                    }
                    if g.local_fin {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "mux stream write half closed",
                        )));
                    }
                    let n = allowed.min(g.send_window);
                    if n == 0 {
                        g.tx_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    g.send_window -= n;
                    n
                };
                let frame = Frame {
                    cmd: CMD_DATA,
                    stream_id: self.stream_id,
                    payload: Bytes::copy_from_slice(&buf[..actual]),
                };
                if self.data_tx.send_item(frame).is_err() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mux session closed",
                    )));
                }
                Poll::Ready(Ok(actual))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.inner.is_closed() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux session closed",
            )));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let g = self.state.lock();
            if g.local_fin || g.reset {
                return Poll::Ready(Ok(()));
            }
        }
        // Reserve directly on `self.data_tx` so `CMD_FIN` is guaranteed strictly ordered behind all `CMD_DATA`!
        match self.data_tx.poll_reserve(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(_)) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(())) => {
                let should_send = {
                    let mut g = self.state.lock();
                    if g.local_fin || g.reset {
                        false
                    } else {
                        g.local_fin = true;
                        true
                    }
                };
                if should_send {
                    let sid = self.stream_id;
                    let _ = self.data_tx.send_item(Frame {
                        cmd: CMD_FIN,
                        stream_id: sid,
                        payload: Bytes::new(),
                    });
                    self.inner.maybe_remove_stream(sid);
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}
