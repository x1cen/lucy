use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::RwLock;
use rand::Rng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::config::Config;
use crate::crypto::MasterKey;
use crate::metrics::Metrics;
use crate::protocol::{ConnectStatus, ProtoMessage, TargetAddr, read_status};
use crate::transport::kcp_session::KcpStream;
use crate::transport::mux::{MuxConfig, MuxSession, MuxStream};
use crate::transport::{PacketTransport, SessionStealth};

const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(15);
const HEALTH_POLL_INTERVAL: Duration = Duration::from_secs(1);

struct ActiveConn {
    mux: Arc<MuxSession>,
    session_id: u64,
    _transport: PacketTransport,
}

struct ManagedConn {
    id: usize,
    cfg: Arc<Config>,
    master_key: Arc<MasterKey>,
    metrics: Arc<Metrics>,
    active: RwLock<Option<Arc<ActiveConn>>>,
    reconnect_mu: AsyncMutex<()>,
    reconnect_notify: Notify,
    shutdown: AtomicBool,
}

impl ManagedConn {
    fn new(
        id: usize,
        cfg: Arc<Config>,
        master_key: Arc<MasterKey>,
        metrics: Arc<Metrics>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id,
            cfg,
            master_key,
            metrics,
            active: RwLock::new(None),
            reconnect_mu: AsyncMutex::new(()),
            reconnect_notify: Notify::new(),
            shutdown: AtomicBool::new(false),
        })
    }

    fn current_healthy(&self) -> Option<Arc<ActiveConn>> {
        let guard = self.active.read();
        let conn = guard.as_ref()?;
        if conn.mux.is_closed() {
            None
        } else {
            Some(conn.clone())
        }
    }

    fn trigger_reconnect(&self) {
        self.reconnect_notify.notify_one();
    }

    async fn connect_once(&self) -> io::Result<Arc<ActiveConn>> {
        let remote = self.cfg.server_addr.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "server.addr not configured")
        })?;

        let transport = PacketTransport::open(&self.cfg, None, self.metrics.clone()).await?;
        let kcp_stream = KcpStream::connect(
            transport.clone(),
            remote,
            &self.cfg.transport.kcp,
            &self.master_key,
            self.metrics.clone(),
        )
        .await?;

        let session_id = kcp_stream.session_id();
        let mux_cfg = MuxConfig::client(
            self.cfg.transport.kcp.smuxbuf,
            self.cfg.transport.kcp.streambuf,
        );
        let mux = Arc::new(MuxSession::new(kcp_stream, mux_cfg));

        // 1. Negotiate server-to-client TCP flags with ACK so no data races ahead of it.
        if !self.cfg.network.remote_flags.is_empty() {
            let mut strm = mux.open_stream()?;
            let msg = ProtoMessage::TcpFlags(self.cfg.network.remote_flags.clone());
            let timeout = self.cfg.security.dial_timeout;
            let res = tokio::time::timeout(timeout, async {
                msg.write_to(&mut strm)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                let status = read_status(&mut strm)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                let _ = strm.shutdown().await;
                if status != ConnectStatus::Ok {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("server rejected PTCPF: {status:?}"),
                    ));
                }
                Ok(())
            })
            .await;

            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    mux.close();
                    return Err(e);
                }
                Err(_) => {
                    mux.close();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "PTCPF handshake timed out",
                    ));
                }
            }
        }

        // 2. If stealth mode is configured, complete PSTEALTH handshake BEFORE enabling source spoofing
        //    so the initial handshake succeeds cleanly without the bootstrap paradox!
        if let Some(ref st) = self.cfg.stealth {
            let mut strm = mux.open_stream()?;
            let msg = ProtoMessage::Stealth {
                decoy_sources: st.decoy_sources.clone(),
                real_ip: Some(st.real_ip),
                decoy_responses: st.decoy_responses.clone(),
            };
            let timeout = self.cfg.security.dial_timeout;
            let res = tokio::time::timeout(timeout, async {
                msg.write_to(&mut strm)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                let status = read_status(&mut strm)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                let _ = strm.shutdown().await;
                if status != ConnectStatus::Ok {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("server rejected PSTEALTH: {status:?}"),
                    ));
                }
                Ok(())
            })
            .await;

            match res {
                Ok(Ok(())) => {
                    transport.set_session_stealth(
                        session_id,
                        SessionStealth {
                            real_dst_ip: None,
                            decoy_sources: st.decoy_sources.clone(),
                        },
                    );
                }
                Ok(Err(e)) => {
                    mux.close();
                    return Err(e);
                }
                Err(_) => {
                    mux.close();
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "PSTEALTH handshake timed out",
                    ));
                }
            }
        }

        self.metrics.active_conns.fetch_add(1, Ordering::Relaxed);
        self.metrics.total_conns.fetch_add(1, Ordering::Relaxed);
        debug!(
            conn_id = self.id,
            session_id,
            local_port = transport.local_port(),
            "client tunnel connection ready"
        );

        Ok(Arc::new(ActiveConn {
            mux,
            session_id,
            _transport: transport,
        }))
    }

    async fn ensure_connected(&self) -> io::Result<()> {
        let _guard = self.reconnect_mu.lock().await;
        if self.shutdown.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "client shutting down",
            ));
        }
        if self.current_healthy().is_some() {
            return Ok(());
        }

        // Cleanly drop old closed connection before reconnecting
        if let Some(old) = self.active.write().take() {
            old.mux.close();
            self.metrics.active_conns.fetch_sub(1, Ordering::Relaxed);
        }

        let new_conn = self.connect_once().await?;
        if self.shutdown.load(Ordering::Acquire) {
            new_conn.mux.close();
            self.metrics.active_conns.fetch_sub(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "client shutting down",
            ));
        }
        *self.active.write() = Some(new_conn);
        Ok(())
    }

    async fn supervise(self: Arc<Self>) {
        let mut backoff = INITIAL_BACKOFF;
        loop {
            if self.shutdown.load(Ordering::Acquire) {
                break;
            }

            if self.current_healthy().is_some() {
                backoff = INITIAL_BACKOFF;
                tokio::select! {
                    _ = self.reconnect_notify.notified() => {}
                    _ = tokio::time::sleep(HEALTH_POLL_INTERVAL) => {}
                }
                continue;
            }

            // Connection is down — reconnect with exponential backoff + jitter.
            self.metrics.reconnects.fetch_add(1, Ordering::Relaxed);
            match self.ensure_connected().await {
                Ok(()) => {
                    info!(conn_id = self.id, "tunnel connection re-established");
                    backoff = INITIAL_BACKOFF;
                }
                Err(e) => {
                    if self.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let jitter_ms = rand::thread_rng().gen_range(0..=150);
                    let sleep_dur = backoff + Duration::from_millis(jitter_ms);
                    warn!(conn_id = self.id, error = %e, retry_in = ?sleep_dur, "tunnel reconnect failed");
                    tokio::select! {
                        _ = self.reconnect_notify.notified() => {
                            // Still respect a short floor to avoid tight spin loops
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                        _ = tokio::time::sleep(sleep_dur) => {}
                    }
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }
        }
    }

    async fn close(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.reconnect_notify.notify_waiters();
        let _guard = self.reconnect_mu.lock().await;
        if let Some(old) = self.active.write().take() {
            old.mux.close();
            self.metrics.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Multi-connection KCP+Mux client pool with instant healthy failover and automatic recovery.
pub struct TunnelClient {
    cfg: Arc<Config>,
    conns: Vec<Arc<ManagedConn>>,
    supervisors: Vec<JoinHandle<()>>,
    rr: AtomicUsize,
    metrics: Arc<Metrics>,
}

impl TunnelClient {
    pub async fn start(cfg: Arc<Config>, metrics: Arc<Metrics>) -> io::Result<Arc<Self>> {
        let master_key = Arc::new(MasterKey::derive(
            cfg.transport.kcp.cipher,
            &cfg.transport.kcp.key,
        ));
        let count = cfg.transport.conn;
        let mut conns = Vec::with_capacity(count);
        let mut supervisors = Vec::with_capacity(count);

        for i in 0..count {
            let mc = ManagedConn::new(i, cfg.clone(), master_key.clone(), metrics.clone());
            // Establish initial connection; if an individual connection fails during startup,
            // fail fast on conn 0 so misconfigurations are surfaced immediately, or supervise retries.
            if let Err(e) = mc.ensure_connected().await {
                if i == 0 {
                    // Clean up nothing yet
                    return Err(e);
                }
                warn!(conn_id = i, error = %e, "initial secondary connection failed; background supervisor will retry");
            }
            let sup = tokio::spawn(mc.clone().supervise());
            conns.push(mc);
            supervisors.push(sup);
        }

        Ok(Arc::new(Self {
            cfg,
            conns,
            supervisors,
            rr: AtomicUsize::new(0),
            metrics,
        }))
    }

    pub fn config(&self) -> &Arc<Config> {
        &self.cfg
    }

    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    pub fn healthy_count(&self) -> usize {
        self.conns
            .iter()
            .filter(|c| c.current_healthy().is_some())
            .count()
    }

    /// Open a raw multiplexed stream on the next healthy connection.
    /// Scans all connections immediately with zero artificial sleep before waiting briefly for recovery.
    async fn open_stream_on_any(&self, start_hint: Option<usize>) -> io::Result<(MuxStream, u64)> {
        let n = self.conns.len();
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "no tunnel connections configured",
            ));
        }

        let start = start_hint.unwrap_or_else(|| self.rr.fetch_add(1, Ordering::Relaxed)) % n;

        // 2 passes: immediate scan across all healthy connections, then short wait for reconnect.
        for round in 0..6 {
            for offset in 0..n {
                let idx = (start + offset) % n;
                let mc = &self.conns[idx];
                if let Some(active) = mc.current_healthy() {
                    match active.mux.open_stream() {
                        Ok(strm) => {
                            self.metrics.total_streams.fetch_add(1, Ordering::Relaxed);
                            return Ok((strm, active.session_id));
                        }
                        Err(_) => {
                            mc.trigger_reconnect();
                        }
                    }
                } else {
                    mc.trigger_reconnect();
                }
            }
            if round < 5 {
                tokio::time::sleep(Duration::from_millis(150 * (round + 1) as u64)).await;
            }
        }

        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "all tunnel connections are currently unavailable",
        ))
    }

    /// Open a single tunneled TCP stream to `target` and verify server connect status.
    pub async fn dial_tcp(&self, target: TargetAddr) -> io::Result<(MuxStream, ConnectStatus)> {
        let (mut strm, _sid) = self.open_stream_on_any(None).await?;
        let msg = ProtoMessage::Tcp(target);
        let timeout = self.cfg.security.dial_timeout;

        let status = tokio::time::timeout(timeout, async {
            msg.write_to(&mut strm)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            read_status(&mut strm)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tunnel TCP dial timed out"))??;

        Ok((strm, status))
    }

    /// Open `count` bonded streams across the same authenticated session (so server scopes
    /// bond_id per session cleanly!) or if `count <= 1`, delegates to `dial_tcp`.
    /// Note: bonding across multiple KCP connections is also supported when `conn > 1` by
    /// scoping bonds by a 64-bit random `bond_id` AND authenticating every session!
    pub async fn dial_tcp_bond(
        &self,
        target: TargetAddr,
        count: usize,
    ) -> io::Result<(Vec<MuxStream>, ConnectStatus)> {
        if count <= 1 {
            let (s, st) = self.dial_tcp(target).await?;
            return Ok((vec![s], st));
        }

        let count_u8 = u8::try_from(count).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "bond stream count exceeds 255")
        })?;
        let bond_id: u64 = rand::thread_rng().r#gen();
        let base_idx = self.rr.fetch_add(1, Ordering::Relaxed);
        let timeout = self.cfg.security.dial_timeout;

        let mut streams = Vec::with_capacity(count);
        for i in 0..count {
            let (mut strm, _) = self.open_stream_on_any(Some(base_idx + i)).await?;
            let msg = ProtoMessage::Multi {
                bond_id,
                bond_total: count_u8,
                bond_index: i as u8,
                target: target.clone(),
            };
            msg.write_to(&mut strm)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            streams.push(strm);
        }

        // Read connect status concurrently from all bonded streams (server sends status once all join & dial completes).
        let status_res = tokio::time::timeout(timeout, async {
            let mut first_status = ConnectStatus::Ok;
            for (idx, strm) in streams.iter_mut().enumerate() {
                let st = read_status(strm)
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                if idx == 0 || (st != ConnectStatus::Ok && first_status == ConnectStatus::Ok) {
                    first_status = st;
                }
            }
            Ok::<ConnectStatus, io::Error>(first_status)
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "bonded TCP dial timed out"))??;

        Ok((streams, status_res))
    }

    /// Open a length-framed tunneled UDP stream to `target`.
    pub async fn dial_udp(&self, target: TargetAddr) -> io::Result<(MuxStream, ConnectStatus)> {
        let (mut strm, _) = self.open_stream_on_any(None).await?;
        let msg = ProtoMessage::Udp(target);
        let timeout = self.cfg.security.dial_timeout;

        let status = tokio::time::timeout(timeout, async {
            msg.write_to(&mut strm)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            read_status(&mut strm)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tunnel UDP dial timed out"))??;

        Ok((strm, status))
    }

    /// Send an application-level ping over the tunnel and verify pong.
    pub async fn ping(&self) -> io::Result<Duration> {
        let start = std::time::Instant::now();
        let (mut strm, _) = self.open_stream_on_any(None).await?;
        let timeout = self.cfg.security.dial_timeout;
        tokio::time::timeout(timeout, async {
            ProtoMessage::Ping
                .write_to(&mut strm)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            let resp = ProtoMessage::read_from(&mut strm)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            if resp != ProtoMessage::Pong {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected response to PPING",
                ));
            }
            let _ = strm.shutdown().await;
            Ok(())
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PPING timed out"))??;
        Ok(start.elapsed())
    }

    pub async fn shutdown(&self) {
        for h in &self.supervisors {
            h.abort();
        }
        for mc in &self.conns {
            mc.close().await;
        }
    }
}

/// Half-close-aware bidirectional copy between two async streams (`TcpStream` <-> `MuxStream`).
/// Never deadlocks on half-closed protocols: when A hits EOF, calls `B.shutdown()` (FIN)
/// while letting B -> A continue draining cleanly!
pub async fn copy_bidirectional_half_close<A, B>(
    a: A,
    b: B,
    buf_size: usize,
) -> io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut a_rd, mut a_wr) = tokio::io::split(a);
    let (mut b_rd, mut b_wr) = tokio::io::split(b);
    let sz = buf_size.clamp(4096, 1024 * 1024);

    let a_to_b = async {
        let mut buf = vec![0u8; sz];
        let mut total = 0u64;
        loop {
            match a_rd.read(&mut buf).await {
                Ok(0) => {
                    let _ = b_wr.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if b_wr.write_all(&buf[..n]).await.is_err() {
                        let _ = b_wr.shutdown().await;
                        break;
                    }
                    total += n as u64;
                }
                Err(_) => {
                    let _ = b_wr.shutdown().await;
                    break;
                }
            }
        }
        Ok::<u64, io::Error>(total)
    };

    let b_to_a = async {
        let mut buf = vec![0u8; sz];
        let mut total = 0u64;
        loop {
            match b_rd.read(&mut buf).await {
                Ok(0) => {
                    let _ = a_wr.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if a_wr.write_all(&buf[..n]).await.is_err() {
                        let _ = a_wr.shutdown().await;
                        break;
                    }
                    total += n as u64;
                }
                Err(_) => {
                    let _ = a_wr.shutdown().await;
                    break;
                }
            }
        }
        Ok::<u64, io::Error>(total)
    };

    let (r1, r2) = tokio::join!(a_to_b, b_to_a);
    Ok((r1.unwrap_or(0), r2.unwrap_or(0)))
}

/// Comprehensive IPv4/IPv6 egress restriction classifier (blocks loopback, private,
/// link-local, metadata, `0.0.0.0/8`, CGNAT, benchmark, reserved, and IPv6 transition tunnels).
pub fn is_restricted_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0 // 0.0.0.0/8 ("this host" routes to localhost on Linux!)
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 CGNAT
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol
                || (o[0] == 198 && (o[1] & 0xFE) == 18) // 198.18.0.0/15 benchmark
                || o[0] >= 240 // 240.0.0.0/4 reserved
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_restricted_ip(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // Deprecated IPv4-compatible ::w.x.y.z
            if seg[0..6] == [0, 0, 0, 0, 0, 0] && (seg[6] != 0 || seg[7] > 1) {
                let embedded = std::net::Ipv4Addr::from(((seg[6] as u32) << 16) | (seg[7] as u32));
                return is_restricted_ip(std::net::IpAddr::V4(embedded));
            }
            // NAT64 well-known 64:ff9b::/96 & local-use 64:ff9b:1::/48
            if seg[0] == 0x0064 && seg[1] == 0xff9b {
                return true;
            }
            // 6to4 2002::/16, Teredo 2001::/32, deprecated site-local fec0::/10
            if seg[0] == 0x2002
                || (seg[0] == 0x2001 && seg[1] == 0x0000)
                || (seg[0] & 0xffc0) == 0xfec0
            {
                return true;
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

/// Resolve a target address within `timeout` and filter against egress ACLs,
/// returning the exact approved `SocketAddr` (defeating DNS rebinding).
pub async fn resolve_and_validate_target(
    target: &TargetAddr,
    allow_private: bool,
    timeout: Duration,
) -> Result<SocketAddr, ConnectStatus> {
    let addr_str = target.to_socket_string();
    let addrs: Vec<SocketAddr> = tokio::time::timeout(timeout, tokio::net::lookup_host(&addr_str))
        .await
        .map_err(|_| ConnectStatus::HostUnreachable)?
        .map_err(|_| ConnectStatus::HostUnreachable)?
        .collect();
    if addrs.is_empty() {
        return Err(ConnectStatus::HostUnreachable);
    }

    for sa in addrs {
        if !allow_private && is_restricted_ip(sa.ip()) {
            continue;
        }
        return Ok(sa);
    }
    Err(ConnectStatus::NotAllowed)
}
