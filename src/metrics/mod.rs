use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Instant;

use dashmap::DashMap;

/// Lock-free global runtime metrics.
#[derive(Debug, Default)]
pub struct Metrics {
    pub packets_tx: AtomicU64,
    pub packets_rx: AtomicU64,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub active_conns: AtomicI64,
    pub active_streams: AtomicI64,
    pub total_conns: AtomicU64,
    pub total_streams: AtomicU64,
    pub socks_sessions: AtomicI64,
    pub forward_sessions: AtomicI64,
    pub decrypt_failures: AtomicU64,
    pub replay_drops: AtomicU64,
    pub fec_recoveries: AtomicU64,
    pub reconnects: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MetricsSnapshot {
    pub packets_tx: u64,
    pub packets_rx: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub active_conns: i64,
    pub active_streams: i64,
    pub total_conns: u64,
    pub total_streams: u64,
    pub socks_sessions: i64,
    pub forward_sessions: i64,
    pub decrypt_failures: u64,
    pub replay_drops: u64,
    pub fec_recoveries: u64,
    pub reconnects: u64,
}

impl Metrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            packets_tx: self.packets_tx.load(Ordering::Relaxed),
            packets_rx: self.packets_rx.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            active_conns: self.active_conns.load(Ordering::Relaxed),
            active_streams: self.active_streams.load(Ordering::Relaxed),
            total_conns: self.total_conns.load(Ordering::Relaxed),
            total_streams: self.total_streams.load(Ordering::Relaxed),
            socks_sessions: self.socks_sessions.load(Ordering::Relaxed),
            forward_sessions: self.forward_sessions.load(Ordering::Relaxed),
            decrypt_failures: self.decrypt_failures.load(Ordering::Relaxed),
            replay_drops: self.replay_drops.load(Ordering::Relaxed),
            fec_recoveries: self.fec_recoveries.load(Ordering::Relaxed),
            reconnects: self.reconnects.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnKind {
    SocksTcp,
    SocksUdp,
    SocksBond,
    ForwardTcp,
    ForwardUdp,
    ServerTcp,
    ServerUdp,
    ServerBond,
}

#[derive(Debug)]
pub struct ConnEntry {
    pub id: u64,
    pub kind: ConnKind,
    pub target: String,
    pub created_at: Instant,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
}

/// Concurrent connection tracker with O(1) `count()` and zero global lock contention.
#[derive(Debug, Default)]
pub struct ConnTracker {
    entries: DashMap<u64, ConnEntry>,
    next_id: AtomicU64,
}

impl ConnTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, kind: ConnKind, target: String) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        self.entries.insert(
            id,
            ConnEntry {
                id,
                kind,
                target,
                created_at: Instant::now(),
                bytes_tx: AtomicU64::new(0),
                bytes_rx: AtomicU64::new(0),
            },
        );
        id
    }

    pub fn add_tx(&self, id: u64, bytes: u64) {
        if let Some(entry) = self.entries.get(&id) {
            entry.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn add_rx(&self, id: u64, bytes: u64) {
        if let Some(entry) = self.entries.get(&id) {
            entry.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    pub fn unregister(&self, id: u64) {
        self.entries.remove(&id);
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }
}
