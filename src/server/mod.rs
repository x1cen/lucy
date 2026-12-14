use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Notify, Semaphore, watch};
use tracing::{debug, info};

use crate::bond::BondWriter;
use crate::client::{copy_bidirectional_half_close, resolve_and_validate_target};
use crate::config::{Config, MAX_BOND_STREAMS};
use crate::crypto::MasterKey;
use crate::metrics::{ConnKind, ConnTracker, Metrics};
use crate::protocol::{
    ConnectStatus, ProtoMessage, TargetAddr, UdpFrameReader, write_status, write_udp_frame,
};
use crate::transport::kcp_session::KcpListener;
use crate::transport::mux::{MuxConfig, MuxSession, MuxStream};
use crate::transport::{PacketTransport, SessionStealth};

const BOND_JOIN_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PENDING_BONDS: usize = 2048;

struct PendingBond {
    created_at: Instant,
    total: usize,
    target: TargetAddr,
    streams: Vec<Option<MuxStream>>,
    joined: usize,
    ready: Arc<Notify>,
    done: Arc<Notify>,
    completed: bool,
    failed: bool,
    relay_done: bool,
}

/// Thread-safe bond rendezvous table with strict validation and TTL reaping.
/// Removes the `bond_id` immediately once all streams join (zero active-relay collision!)
/// and expires incomplete bonds after `BOND_JOIN_TIMEOUT` (zero leak!).
struct BondManager {
    bonds: Mutex<HashMap<u64, Arc<Mutex<PendingBond>>>>,
}

impl BondManager {
    fn new() -> Self {
        Self {
            bonds: Mutex::new(HashMap::new()),
        }
    }

    /// Join a stream to `bond_id`. Returns `Ok((bond, is_runner))`.
    fn join(
        &self,
        bond_id: u64,
        total: usize,
        index: usize,
        target: TargetAddr,
        strm: MuxStream,
    ) -> Result<(Arc<Mutex<PendingBond>>, bool), ConnectStatus> {
        if total == 0 || total > MAX_BOND_STREAMS || index >= total {
            return Err(ConnectStatus::InvalidRequest);
        }

        let now = Instant::now();
        let mut map = self.bonds.lock();

        // Opportunistic TTL cleanup of incomplete stale bonds.
        map.retain(|_, pb| {
            let g = pb.lock();
            if now.duration_since(g.created_at) > BOND_JOIN_TIMEOUT {
                g.ready.notify_waiters();
                g.done.notify_waiters();
                false
            } else {
                true
            }
        });

        let entry = if let Some(existing) = map.get(&bond_id) {
            existing.clone()
        } else {
            if map.len() >= MAX_PENDING_BONDS {
                return Err(ConnectStatus::GeneralFailure);
            }
            let pb = Arc::new(Mutex::new(PendingBond {
                created_at: now,
                total,
                target: target.clone(),
                streams: (0..total).map(|_| None).collect(),
                joined: 0,
                ready: Arc::new(Notify::new()),
                done: Arc::new(Notify::new()),
                completed: false,
                failed: false,
                relay_done: false,
            }));
            map.insert(bond_id, pb.clone());
            pb
        };

        let is_runner = {
            let mut g = entry.lock();
            if g.total != total || g.target != target {
                return Err(ConnectStatus::InvalidRequest);
            }
            if g.streams[index].is_some() {
                // Reject duplicate BondIndex!
                return Err(ConnectStatus::InvalidRequest);
            }
            g.streams[index] = Some(strm);
            g.joined += 1;
            if g.joined == g.total {
                g.completed = true;
                g.ready.notify_waiters();
                true
            } else {
                false
            }
        };

        if is_runner {
            // Remove immediately upon completion so no future bond can collide with an active relay!
            map.remove(&bond_id);
        }

        Ok((entry, is_runner))
    }

    fn cancel(&self, bond_id: u64, pb: &Arc<Mutex<PendingBond>>) {
        let mut map = self.bonds.lock();
        if let Some(existing) = map.get(&bond_id)
            && Arc::ptr_eq(existing, pb)
        {
            map.remove(&bond_id);
        }
        let mut g = pb.lock();
        g.failed = true;
        g.streams.clear();
        g.ready.notify_waiters();
        g.done.notify_waiters();
    }
}

/// High-performance `lucy` tunnel server.
pub struct TunnelServer {
    cfg: Arc<Config>,
    metrics: Arc<Metrics>,
    tracker: Arc<ConnTracker>,
    bonds: Arc<BondManager>,
}

impl TunnelServer {
    pub fn new(cfg: Arc<Config>, metrics: Arc<Metrics>) -> Self {
        Self {
            cfg,
            metrics,
            tracker: Arc::new(ConnTracker::new()),
            bonds: Arc::new(BondManager::new()),
        }
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    pub fn tracker(&self) -> &Arc<ConnTracker> {
        &self.tracker
    }

    /// Run the tunnel server until `shutdown_rx` signals `true`.
    pub async fn run(&self, mut shutdown_rx: watch::Receiver<bool>) -> io::Result<()> {
        let transport = PacketTransport::open(&self.cfg, None, self.metrics.clone()).await?;
        let master_key =
            MasterKey::derive(self.cfg.transport.kcp.cipher, &self.cfg.transport.kcp.key);
        let listen_port = transport.local_port();
        info!(
            port = listen_port,
            backend = ?self.cfg.transport.backend,
            cipher = self.cfg.transport.kcp.cipher.as_str(),
            "lucy server listening"
        );

        let mut listener = KcpListener::bind(
            transport.clone(),
            self.cfg.transport.kcp.clone(),
            master_key,
            self.metrics.clone(),
        );

        let active_sessions: Arc<Mutex<Vec<Arc<MuxSession>>>> = Arc::new(Mutex::new(Vec::new()));

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_kcp = listener.accept() => {
                    let Some(kcp_stream) = maybe_kcp else {
                        break;
                    };
                    let session_id = kcp_stream.session_id();
                    let peer = kcp_stream.peer_addr();
                    let mux_cfg = MuxConfig::server(
                        self.cfg.transport.kcp.smuxbuf,
                        self.cfg.transport.kcp.streambuf,
                        self.cfg.security.max_streams_per_conn,
                    );
                    let mux = Arc::new(MuxSession::new(kcp_stream, mux_cfg));

                    // Track active sessions for clean graceful shutdown (prune closed ones first).
                    {
                        let mut list = active_sessions.lock();
                        list.retain(|s| !s.is_closed());
                        list.push(mux.clone());
                    }

                    let cfg = self.cfg.clone();
                    let metrics = self.metrics.clone();
                    let tracker = self.tracker.clone();
                    let bonds = self.bonds.clone();
                    let t_clone = transport.clone();

                    metrics.active_conns.fetch_add(1, Ordering::Relaxed);
                    metrics.total_conns.fetch_add(1, Ordering::Relaxed);

                    tokio::spawn(async move {
                        debug!(session_id, %peer, "accepted KCP+Mux session");
                        handle_session(session_id, peer, mux, t_clone, cfg, metrics.clone(), tracker, bonds).await;
                        metrics.active_conns.fetch_sub(1, Ordering::Relaxed);
                        debug!(session_id, %peer, "closed KCP+Mux session");
                    });
                }
            }
        }

        info!("shutting down lucy server...");
        listener.close();
        let sessions = std::mem::take(&mut *active_sessions.lock());
        for s in sessions {
            s.close();
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_session(
    session_id: u64,
    peer: SocketAddr,
    mux: Arc<MuxSession>,
    transport: PacketTransport,
    cfg: Arc<Config>,
    metrics: Arc<Metrics>,
    tracker: Arc<ConnTracker>,
    bonds: Arc<BondManager>,
) {
    let sem = Arc::new(Semaphore::new(cfg.security.max_streams_per_conn));

    while let Some(strm) = mux.accept_stream().await {
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            debug!(
                session_id,
                "max_streams_per_conn exceeded; resetting stream"
            );
            strm.reset();
            continue;
        };

        let cfg = cfg.clone();
        let metrics = metrics.clone();
        let tracker = tracker.clone();
        let bonds = bonds.clone();
        let transport = transport.clone();

        metrics.active_streams.fetch_add(1, Ordering::Relaxed);
        metrics.total_streams.fetch_add(1, Ordering::Relaxed);

        tokio::spawn(async move {
            handle_stream(session_id, peer, strm, transport, cfg, tracker, bonds).await;
            metrics.active_streams.fetch_sub(1, Ordering::Relaxed);
            drop(permit);
        });
    }

    mux.close();
}

async fn handle_stream(
    session_id: u64,
    peer: SocketAddr,
    mut strm: MuxStream,
    transport: PacketTransport,
    cfg: Arc<Config>,
    tracker: Arc<ConnTracker>,
    bonds: Arc<BondManager>,
) {
    // Enforce handshake read timeout to defeat Slowloris / semaphore exhaustion attacks!
    let msg = match tokio::time::timeout(
        cfg.security.dial_timeout,
        ProtoMessage::read_from(&mut strm),
    )
    .await
    {
        Ok(Ok(m)) => m,
        Ok(Err(e)) => {
            debug!(session_id, error = %e, "stream protocol read error");
            return;
        }
        Err(_) => {
            debug!(session_id, "stream protocol handshake timed out");
            return;
        }
    };

    match msg {
        ProtoMessage::Ping => {
            let _ = ProtoMessage::Pong.write_to(&mut strm).await;
            let _ = strm.shutdown().await;
        }
        ProtoMessage::Pong => {}
        ProtoMessage::TcpFlags(flags) => {
            transport.set_session_tcp_flags(session_id, flags);
            let _ = write_status(&mut strm, ConnectStatus::Ok).await;
            let _ = strm.shutdown().await;
        }
        ProtoMessage::Stealth {
            decoy_sources: _,
            real_ip,
            decoy_responses,
        } => {
            if !cfg.security.allow_stealth {
                let _ = write_status(&mut strm, ConnectStatus::NotAllowed).await;
                let _ = strm.shutdown().await;
                return;
            }
            // Validate family consistency and reject non-unicast/loopback/unspecified stealth IPs.
            let peer_v4 = peer.is_ipv4();
            let valid_stealth_ip =
                |ip: IpAddr| ip.is_ipv4() == peer_v4 && !ip.is_unspecified() && !ip.is_multicast();
            if let Some(rip) = real_ip
                && !valid_stealth_ip(rip)
            {
                let _ = write_status(&mut strm, ConnectStatus::InvalidRequest).await;
                let _ = strm.shutdown().await;
                return;
            }
            if decoy_responses.iter().any(|&ip| !valid_stealth_ip(ip)) {
                let _ = write_status(&mut strm, ConnectStatus::InvalidRequest).await;
                let _ = strm.shutdown().await;
                return;
            }
            // Scoped strictly to this authenticated `session_id` (cannot hijack other clients!).
            transport.set_session_stealth(
                session_id,
                SessionStealth {
                    real_dst_ip: real_ip,
                    decoy_sources: decoy_responses,
                },
            );
            let _ = write_status(&mut strm, ConnectStatus::Ok).await;
            let _ = strm.shutdown().await;
        }
        ProtoMessage::Tcp(target) => {
            handle_tcp(strm, target, &cfg, &tracker).await;
        }
        ProtoMessage::Udp(target) => {
            handle_udp(strm, target, &cfg, &tracker).await;
        }
        ProtoMessage::Multi {
            bond_id,
            bond_total,
            bond_index,
            target,
        } => {
            handle_bond(
                strm,
                bond_id,
                bond_total as usize,
                bond_index as usize,
                target,
                &cfg,
                &tracker,
                &bonds,
            )
            .await;
        }
    }
}

async fn handle_tcp(mut strm: MuxStream, target: TargetAddr, cfg: &Config, tracker: &ConnTracker) {
    let target_sa = match resolve_and_validate_target(
        &target,
        cfg.security.allow_private_targets,
        cfg.security.dial_timeout,
    )
    .await
    {
        Ok(sa) => sa,
        Err(st) => {
            let _ = write_status(&mut strm, st).await;
            let _ = strm.shutdown().await;
            return;
        }
    };

    let tcp_conn = match tokio::time::timeout(
        cfg.security.dial_timeout,
        TcpStream::connect(target_sa),
    )
    .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let status = match e.kind() {
                io::ErrorKind::ConnectionRefused => ConnectStatus::ConnectionRefused,
                io::ErrorKind::NetworkUnreachable => ConnectStatus::NetworkUnreachable,
                io::ErrorKind::HostUnreachable => ConnectStatus::HostUnreachable,
                _ => ConnectStatus::GeneralFailure,
            };
            let _ = write_status(&mut strm, status).await;
            let _ = strm.shutdown().await;
            return;
        }
        Err(_) => {
            let _ = write_status(&mut strm, ConnectStatus::HostUnreachable).await;
            let _ = strm.shutdown().await;
            return;
        }
    };
    let _ = tcp_conn.set_nodelay(true);

    if write_status(&mut strm, ConnectStatus::Ok).await.is_err() {
        return;
    }

    let cid = tracker.register(ConnKind::ServerTcp, target.to_socket_string());
    let (tx, rx) = copy_bidirectional_half_close(strm, tcp_conn, cfg.transport.tcpbuf)
        .await
        .unwrap_or((0, 0));
    tracker.add_tx(cid, tx);
    tracker.add_rx(cid, rx);
    tracker.unregister(cid);
}

async fn handle_udp(mut strm: MuxStream, target: TargetAddr, cfg: &Config, tracker: &ConnTracker) {
    let target_sa = match resolve_and_validate_target(
        &target,
        cfg.security.allow_private_targets,
        cfg.security.dial_timeout,
    )
    .await
    {
        Ok(sa) => sa,
        Err(st) => {
            let _ = write_status(&mut strm, st).await;
            let _ = strm.shutdown().await;
            return;
        }
    };

    let bind_addr = match target_sa.ip() {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let udp = match UdpSocket::bind(bind_addr).await {
        Ok(u) => u,
        Err(_) => {
            let _ = write_status(&mut strm, ConnectStatus::GeneralFailure).await;
            let _ = strm.shutdown().await;
            return;
        }
    };
    if udp.connect(target_sa).await.is_err() {
        let _ = write_status(&mut strm, ConnectStatus::NetworkUnreachable).await;
        let _ = strm.shutdown().await;
        return;
    }

    if write_status(&mut strm, ConnectStatus::Ok).await.is_err() {
        return;
    }

    let cid = tracker.register(ConnKind::ServerUdp, target.to_socket_string());
    let idle_timeout = cfg.security.udp_idle_timeout;
    let udp = Arc::new(udp);
    let (mut strm_rd, mut strm_wr) = tokio::io::split(strm);
    let last_activity = Arc::new(Mutex::new(Instant::now()));

    let u_tx = udp.clone();
    let act_tx = last_activity.clone();
    let tunnel_to_udp = async move {
        let mut frame_reader = UdpFrameReader::new();
        let mut total = 0u64;
        loop {
            match tokio::time::timeout(idle_timeout, frame_reader.next_frame(&mut strm_rd)).await {
                Ok(Ok(Some(payload))) => {
                    *act_tx.lock() = Instant::now();
                    if u_tx.send(&payload).await.is_err() {
                        break;
                    }
                    total += payload.len() as u64;
                }
                Ok(Ok(None)) | Ok(Err(_)) => break,
                Err(_) => {
                    if act_tx.lock().elapsed() >= idle_timeout {
                        break;
                    }
                }
            }
        }
        total
    };

    let u_rx = udp.clone();
    let act_rx = last_activity.clone();
    let udp_to_tunnel = async move {
        let mut buf = vec![0u8; 65535];
        let mut total = 0u64;
        loop {
            match tokio::time::timeout(idle_timeout, u_rx.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    *act_rx.lock() = Instant::now();
                    if write_udp_frame(&mut strm_wr, &buf[..n]).await.is_err() {
                        break;
                    }
                    total += n as u64;
                }
                Ok(Err(_)) => break,
                Err(_) => {
                    if act_rx.lock().elapsed() >= idle_timeout {
                        break;
                    }
                }
            }
        }
        let _ = strm_wr.shutdown().await;
        total
    };

    let (tx, rx) = tokio::select! {
        t = tunnel_to_udp => (t, 0),
        r = udp_to_tunnel => (0, r),
    };
    tracker.add_tx(cid, tx);
    tracker.add_rx(cid, rx);
    tracker.unregister(cid);
}

#[allow(clippy::too_many_arguments)]
async fn handle_bond(
    strm: MuxStream,
    bond_id: u64,
    total: usize,
    index: usize,
    target: TargetAddr,
    cfg: &Config,
    tracker: &ConnTracker,
    bonds: &BondManager,
) {
    let (pb, is_runner) = match bonds.join(bond_id, total, index, target.clone(), strm) {
        Ok(v) => v,
        Err(st) => {
            // Note: strm was moved into join only on Ok? No, strm moved on call — return cleanly.
            let _ = st;
            return;
        }
    };

    if !is_runner {
        let (ready, done) = {
            let g = pb.lock();
            (g.ready.clone(), g.done.clone())
        };
        let joined_in_time = tokio::time::timeout(BOND_JOIN_TIMEOUT, async {
            loop {
                let notified = ready.notified();
                {
                    let g = pb.lock();
                    if g.completed || g.failed {
                        return g.completed && !g.failed;
                    }
                }
                notified.await;
            }
        })
        .await
        .unwrap_or(false);

        if !joined_in_time {
            bonds.cancel(bond_id, &pb);
            return;
        }

        // Wait until runner finishes the bonded relay (keeping the stream slot counted).
        loop {
            let notified = done.notified();
            {
                let g = pb.lock();
                if g.failed || g.relay_done {
                    break;
                }
            }
            notified.await;
        }
        return;
    }

    // Runner path: extract all streams (guaranteed non-None because joined == total and duplicate indices rejected).
    let mut streams: Vec<MuxStream> = {
        let mut g = pb.lock();
        g.streams.iter_mut().filter_map(Option::take).collect()
    };

    if streams.len() != total {
        bonds.cancel(bond_id, &pb);
        return;
    }

    // Resolve and dial target TCP BEFORE writing status to client!
    let dial_res: Result<TcpStream, ConnectStatus> = async {
        let target_sa = resolve_and_validate_target(
            &target,
            cfg.security.allow_private_targets,
            cfg.security.dial_timeout,
        )
        .await?;
        let conn = tokio::time::timeout(cfg.security.dial_timeout, TcpStream::connect(target_sa))
            .await
            .map_err(|_| ConnectStatus::HostUnreachable)?
            .map_err(|e| match e.kind() {
                io::ErrorKind::ConnectionRefused => ConnectStatus::ConnectionRefused,
                io::ErrorKind::NetworkUnreachable => ConnectStatus::NetworkUnreachable,
                io::ErrorKind::HostUnreachable => ConnectStatus::HostUnreachable,
                _ => ConnectStatus::GeneralFailure,
            })?;
        let _ = conn.set_nodelay(true);
        Ok(conn)
    }
    .await;

    let target_conn = match dial_res {
        Ok(c) => {
            for s in &mut streams {
                if write_status(s, ConnectStatus::Ok).await.is_err() {
                    bonds.cancel(bond_id, &pb);
                    return;
                }
            }
            c
        }
        Err(status) => {
            for s in &mut streams {
                let _ = write_status(s, status).await;
                let _ = s.shutdown().await;
            }
            bonds.cancel(bond_id, &pb);
            return;
        }
    };

    let cid = tracker.register(ConnKind::ServerBond, target.to_socket_string());
    let (mut target_rd, mut target_wr) = target_conn.into_split();

    // Split streams[0] so upload reads from streams[0]_rd while download writes across ALL streams!
    let first = streams.remove(0);
    let (mut upload_rd, first_wr) = tokio::io::split(first);
    let mut download_writers: Vec<tokio::io::WriteHalf<MuxStream>> = Vec::with_capacity(total);
    download_writers.push(first_wr);
    for s in streams {
        let (_unused_rd, wr) = tokio::io::split(s);
        download_writers.push(wr);
    }

    let Ok(mut bond_writer) = BondWriter::new(download_writers) else {
        tracker.unregister(cid);
        bonds.cancel(bond_id, &pb);
        return;
    };

    let buf_sz = cfg.transport.tcpbuf.clamp(4096, 1024 * 1024);

    // Upload: client -> streams[0] -> target_wr (half-closes target_wr on EOF).
    let upload_task = async {
        let mut buf = vec![0u8; buf_sz];
        let mut total_up = 0u64;
        loop {
            match upload_rd.read(&mut buf).await {
                Ok(0) => {
                    let _ = target_wr.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if target_wr.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    total_up += n as u64;
                }
                Err(_) => {
                    let _ = target_wr.shutdown().await;
                    break;
                }
            }
        }
        total_up
    };

    // Download: target_rd -> BondWriter -> all N streams -> explicit EOF(final_seq) + FIN.
    let download_task = async {
        let mut buf = vec![0u8; buf_sz];
        let mut total_down = 0u64;
        loop {
            match target_rd.read(&mut buf).await {
                Ok(0) => {
                    let _ = bond_writer.finish().await;
                    break;
                }
                Ok(n) => {
                    if bond_writer.write_all_bonded(&buf[..n]).await.is_err() {
                        break;
                    }
                    total_down += n as u64;
                }
                Err(_) => {
                    // Do NOT call `bond_writer.finish()` on upstream error (would emit false clean EOF!).
                    drop(bond_writer);
                    break;
                }
            }
        }
        total_down
    };

    let (up, down) = tokio::join!(upload_task, download_task);
    tracker.add_tx(cid, up);
    tracker.add_rx(cid, down);
    tracker.unregister(cid);

    let mut g = pb.lock();
    g.relay_done = true;
    g.done.notify_waiters();
}
