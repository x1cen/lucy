use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bytes::Bytes;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tracing::debug;

/// Bond chunk frame header (10 bytes):
///   [0..8]  u64 BE  seq (monotonic chunk sequence starting at 0; for EOF frame, total chunks sent)
///   [8..10] u16 BE  payload_len (1..=MAX_CHUNK_SIZE for data; 0 for EOF sentinel)
pub const BOND_HDR_LEN: usize = 10;
pub const MAX_CHUNK_SIZE: usize = 32 * 1024;
/// Upper bound on buffered out-of-order chunks in `BondReader` (512 * 32KB = 16 MiB max).
pub const MAX_PENDING_CHUNKS: usize = 512;

#[derive(Debug, Clone)]
struct BondChunk {
    seq: u64,
    data: Bytes,
}

impl BondChunk {
    fn encode_data(seq: u64, data: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(BOND_HDR_LEN + data.len());
        frame.extend_from_slice(&seq.to_be_bytes());
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
        frame
    }

    fn encode_eof(final_seq: u64) -> [u8; BOND_HDR_LEN] {
        let mut frame = [0u8; BOND_HDR_LEN];
        frame[0..8].copy_from_slice(&final_seq.to_be_bytes());
        frame[8..10].copy_from_slice(&0u16.to_be_bytes());
        frame
    }
}

struct WorkerHandle {
    tx: mpsc::Sender<WorkerMsg>,
    alive: Arc<AtomicBool>,
    queued: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}

enum WorkerMsg {
    Chunk(BondChunk),
    Eof(u64),
}

/// Adaptive, zero-HoL, fault-tolerant multi-stream bond writer.
pub struct BondWriter {
    workers: Vec<WorkerHandle>,
    retry_rx: mpsc::UnboundedReceiver<BondChunk>,
    in_flight: Arc<AtomicUsize>,
    in_flight_notify: Arc<Notify>,
    next_seq: u64,
    rr: usize,
    finished: bool,
}

impl BondWriter {
    pub fn new<W>(streams: Vec<W>) -> io::Result<Self>
    where
        W: AsyncWrite + Unpin + Send + 'static,
    {
        if streams.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BondWriter requires at least one stream",
            ));
        }

        let (retry_tx, retry_rx) = mpsc::unbounded_channel::<BondChunk>();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let in_flight_notify = Arc::new(Notify::new());
        let mut workers = Vec::with_capacity(streams.len());

        for mut stream in streams {
            let (tx, mut rx) = mpsc::channel::<WorkerMsg>(16);
            let alive = Arc::new(AtomicBool::new(true));
            let queued = Arc::new(AtomicUsize::new(0));

            let w_alive = alive.clone();
            let w_queued = queued.clone();
            let w_retry = retry_tx.clone();
            let w_inflight = in_flight.clone();
            let w_notify = in_flight_notify.clone();

            let handle = tokio::spawn(async move {
                let mut failed = false;
                while let Some(msg) = rx.recv().await {
                    match msg {
                        WorkerMsg::Chunk(chunk) => {
                            if failed {
                                let _ = w_retry.send(chunk);
                                w_queued.fetch_sub(1, Ordering::Relaxed);
                                w_notify.notify_waiters();
                                continue;
                            }
                            let frame = BondChunk::encode_data(chunk.seq, &chunk.data);
                            if stream.write_all(&frame).await.is_err() {
                                w_alive.store(false, Ordering::Release);
                                failed = true;
                                let _ = w_retry.send(chunk);
                                w_queued.fetch_sub(1, Ordering::Relaxed);
                                w_notify.notify_waiters();
                            } else {
                                w_queued.fetch_sub(1, Ordering::Relaxed);
                                if w_inflight.fetch_sub(1, Ordering::AcqRel) == 1 {
                                    w_notify.notify_waiters();
                                }
                            }
                        }
                        WorkerMsg::Eof(final_seq) => {
                            if !failed {
                                let eof = BondChunk::encode_eof(final_seq);
                                let _ = stream.write_all(&eof).await;
                                let _ = stream.flush().await;
                                let _ = stream.shutdown().await;
                            }
                            break;
                        }
                    }
                }
                w_alive.store(false, Ordering::Release);
                w_notify.notify_waiters();
            });

            workers.push(WorkerHandle {
                tx,
                alive,
                queued,
                handle,
            });
        }

        Ok(Self {
            workers,
            retry_rx,
            in_flight,
            in_flight_notify,
            next_seq: 0,
            rr: 0,
            finished: false,
        })
    }

    /// Write `data` across the bonded streams in `MAX_CHUNK_SIZE` sequenced chunks.
    pub async fn write_all_bonded(&mut self, mut data: &[u8]) -> io::Result<()> {
        if self.finished {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "BondWriter already finished",
            ));
        }

        self.drain_retries().await?;

        while !data.is_empty() {
            let n = data.len().min(MAX_CHUNK_SIZE);
            let chunk = BondChunk {
                seq: self.next_seq,
                data: Bytes::copy_from_slice(&data[..n]),
            };
            self.next_seq = self
                .next_seq
                .checked_add(1)
                .ok_or_else(|| io::Error::other("bond sequence counter overflow"))?;
            self.in_flight.fetch_add(1, Ordering::AcqRel);
            self.dispatch_chunk(chunk).await?;
            data = &data[n..];
        }
        Ok(())
    }

    /// Wait for ALL in-flight chunks to succeed (re-dispatching any that bounced from dead streams),
    /// then emit `EOF(final_seq)` on every surviving stream and await clean shutdown.
    pub async fn finish(mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;

        // Keep draining retries until in_flight reaches 0 (every single chunk written cleanly!).
        loop {
            self.drain_retries().await?;
            let notified = self.in_flight_notify.notified();
            if self.in_flight.load(Ordering::Acquire) == 0 {
                break;
            }
            if !self.workers.iter().any(|w| w.alive.load(Ordering::Acquire)) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "all bonded streams died before flushing in-flight chunks",
                ));
            }
            tokio::select! {
                _ = notified => {}
                maybe_retry = self.retry_rx.recv() => {
                    if let Some(chunk) = maybe_retry {
                        self.dispatch_chunk(chunk).await?;
                    }
                }
            }
        }

        let final_seq = self.next_seq;
        let workers = std::mem::take(&mut self.workers);
        let mut handles = Vec::with_capacity(workers.len());
        for w in workers {
            if w.alive.load(Ordering::Acquire) {
                let _ = w.tx.send(WorkerMsg::Eof(final_seq)).await;
            }
            // Drop `w.tx` immediately so failed workers (which didn't receive Eof) exit `rx.recv()`!
            drop(w.tx);
            handles.push(w.handle);
        }

        for h in handles {
            let _ = h.await;
        }
        Ok(())
    }

    async fn drain_retries(&mut self) -> io::Result<()> {
        while let Ok(chunk) = self.retry_rx.try_recv() {
            self.dispatch_chunk(chunk).await?;
        }
        Ok(())
    }

    async fn dispatch_chunk(&mut self, chunk: BondChunk) -> io::Result<()> {
        let n = self.workers.len();
        let mut best_idx = None;
        let mut best_load = usize::MAX;

        for offset in 0..n {
            let idx = (self.rr + offset) % n;
            let w = &self.workers[idx];
            if !w.alive.load(Ordering::Acquire) {
                continue;
            }
            let load = w.queued.load(Ordering::Relaxed);
            if load < best_load {
                best_load = load;
                best_idx = Some(idx);
                if load == 0 {
                    break;
                }
            }
        }

        let idx = best_idx.ok_or_else(|| {
            io::Error::new(io::ErrorKind::BrokenPipe, "all bonded streams have failed")
        })?;

        self.rr = (idx + 1) % n;
        let w = &self.workers[idx];
        w.queued.fetch_add(1, Ordering::Relaxed);
        if let Err(mpsc::error::SendError(WorkerMsg::Chunk(returned))) =
            w.tx.send(WorkerMsg::Chunk(chunk)).await
        {
            w.queued.fetch_sub(1, Ordering::Relaxed);
            w.alive.store(false, Ordering::Release);
            return Box::pin(self.dispatch_chunk(returned)).await;
        }
        Ok(())
    }
}

impl Drop for BondWriter {
    fn drop(&mut self) {
        for w in &self.workers {
            w.handle.abort();
        }
    }
}

struct ReorderState {
    next_seq: u64,
    pending: BTreeMap<u64, Bytes>,
    final_seq: Option<u64>,
    active_readers: usize,
    last_err: Option<io::ErrorKind>,
    closed: bool,
}

/// In-order, bounded-memory, deadlock-free, fault-tolerant multi-stream bond reader.
pub struct BondReader {
    state: Arc<Mutex<ReorderState>>,
    data_ready: Arc<Notify>,
    space_ready: Arc<Notify>,
    current: Bytes,
    tasks: Vec<JoinHandle<()>>,
}

impl BondReader {
    pub fn new<R>(streams: Vec<R>) -> io::Result<Self>
    where
        R: AsyncRead + Unpin + Send + 'static,
    {
        if streams.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BondReader requires at least one stream",
            ));
        }

        let state = Arc::new(Mutex::new(ReorderState {
            next_seq: 0,
            pending: BTreeMap::new(),
            final_seq: None,
            active_readers: streams.len(),
            last_err: None,
            closed: false,
        }));
        let data_ready = Arc::new(Notify::new());
        let space_ready = Arc::new(Notify::new());
        let mut tasks = Vec::with_capacity(streams.len());

        for mut stream in streams {
            let st = state.clone();
            let d_notify = data_ready.clone();
            let s_notify = space_ready.clone();

            let handle = tokio::spawn(async move {
                let mut hdr = [0u8; BOND_HDR_LEN];
                loop {
                    if st.lock().closed {
                        break;
                    }

                    match stream.read_exact(&mut hdr).await {
                        Ok(_) => {}
                        Err(e) => {
                            let mut g = st.lock();
                            if e.kind() != io::ErrorKind::UnexpectedEof {
                                g.last_err = Some(e.kind());
                            }
                            break;
                        }
                    }

                    let seq = u64::from_be_bytes([
                        hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7],
                    ]);
                    let len = u16::from_be_bytes([hdr[8], hdr[9]]) as usize;

                    if len == 0 {
                        let mut g = st.lock();
                        g.final_seq = Some(match g.final_seq {
                            Some(prev) => prev.max(seq),
                            None => seq,
                        });
                        d_notify.notify_waiters();
                        break;
                    }

                    if len > MAX_CHUNK_SIZE {
                        debug!(len, "bond frame exceeds MAX_CHUNK_SIZE");
                        let mut g = st.lock();
                        g.last_err = Some(io::ErrorKind::InvalidData);
                        break;
                    }

                    let mut payload = vec![0u8; len];
                    if let Err(e) = stream.read_exact(&mut payload).await {
                        let mut g = st.lock();
                        g.last_err = Some(e.kind());
                        break;
                    }

                    // Deadlock-free backpressure: NEVER block whichever stream carries `next_seq`!
                    // Construct `s_notify.notified()` BEFORE acquiring `st.lock()` so wakeups are never missed!
                    loop {
                        let notified = s_notify.notified();
                        {
                            let mut g = st.lock();
                            if g.closed {
                                break;
                            }
                            if seq < g.next_seq || g.pending.contains_key(&seq) {
                                // Already delivered or duplicate
                                break;
                            }
                            if seq == g.next_seq || g.pending.len() < MAX_PENDING_CHUNKS {
                                g.pending.insert(seq, Bytes::from(payload));
                                if seq == g.next_seq {
                                    d_notify.notify_waiters();
                                }
                                break;
                            }
                        }
                        notified.await;
                    }
                }

                let mut g = st.lock();
                g.active_readers = g.active_readers.saturating_sub(1);
                d_notify.notify_waiters();
            });

            tasks.push(handle);
        }

        Ok(Self {
            state,
            data_ready,
            space_ready,
            current: Bytes::new(),
            tasks,
        })
    }

    pub async fn read_bonded(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }

        if !self.current.is_empty() {
            let n = out.len().min(self.current.len());
            out[..n].copy_from_slice(&self.current[..n]);
            let _ = self.current.split_to(n);
            return Ok(n);
        }

        loop {
            let notified = self.data_ready.notified();
            let action = {
                let mut g = self.state.lock();
                let next = g.next_seq;
                if let Some(chunk) = g.pending.remove(&next) {
                    g.next_seq += 1;
                    self.space_ready.notify_waiters();
                    Ok(Some(chunk))
                } else if let Some(final_seq) = g.final_seq
                    && g.next_seq >= final_seq
                {
                    Ok(None)
                } else if g.active_readers == 0 {
                    let kind = g.last_err.unwrap_or(io::ErrorKind::UnexpectedEof);
                    Err(io::Error::new(
                        kind,
                        format!(
                            "bonded stream terminated prematurely at seq {} (expected {:?})",
                            g.next_seq, g.final_seq
                        ),
                    ))
                } else {
                    Ok(Some(Bytes::new()))
                }
            };

            match action {
                Ok(Some(chunk)) if !chunk.is_empty() => {
                    let n = out.len().min(chunk.len());
                    out[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.current = chunk.slice(n..);
                    }
                    return Ok(n);
                }
                Ok(None) => return Ok(0),
                Err(e) => return Err(e),
                Ok(Some(_)) => {
                    notified.await;
                }
            }
        }
    }
}

impl Drop for BondReader {
    fn drop(&mut self) {
        {
            let mut g = self.state.lock();
            g.closed = true;
            g.pending.clear();
        }
        self.space_ready.notify_waiters();
        self.data_ready.notify_waiters();
        for t in &self.tasks {
            t.abort();
        }
    }
}
