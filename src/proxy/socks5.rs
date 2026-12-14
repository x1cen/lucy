use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc, watch};
use tracing::{debug, info, warn};

use crate::bond::BondReader;
use crate::client::{TunnelClient, copy_bidirectional_half_close};
use crate::config::ValidatedSocks5;
use crate::metrics::{ConnKind, ConnTracker};
use crate::protocol::{ConnectStatus, TargetAddr, UdpFrameReader, write_udp_frame};

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RATE_LIMIT_ENTRIES: usize = 65536;
const MAX_UDP_SESSIONS: usize = 4096;

struct RateEntry {
    fails: u32,
    last_fail: Instant,
    blocked_until: Option<Instant>,
}

/// Bounded, auto-evicting per-IP rate limiter for SOCKS5 authentication.
/// Evicts both expired blocks and stale partial failures (fixing Go's unbounded memory leak).
struct RateLimiter {
    enabled: bool,
    max_fails: u32,
    block_for: Duration,
    entries: Mutex<HashMap<IpAddr, RateEntry>>,
}

impl RateLimiter {
    fn new(enabled: bool, max_fails: u32, block_for: Duration) -> Self {
        Self {
            enabled,
            max_fails: max_fails.max(1),
            block_for,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn is_blocked(&self, ip: IpAddr) -> bool {
        if !self.enabled {
            return false;
        }
        let now = Instant::now();
        let mut map = self.entries.lock();
        if let Some(entry) = map.get(&ip) {
            if let Some(until) = entry.blocked_until {
                if now < until {
                    return true;
                }
                map.remove(&ip);
            } else if now.duration_since(entry.last_fail) > self.block_for {
                map.remove(&ip);
            }
        }
        false
    }

    fn record_fail(&self, ip: IpAddr) {
        if !self.enabled {
            return;
        }
        let now = Instant::now();
        let mut map = self.entries.lock();
        if map.len() >= MAX_RATE_LIMIT_ENTRIES {
            map.retain(|_, e| match e.blocked_until {
                Some(until) => now < until,
                None => now.duration_since(e.last_fail) <= self.block_for,
            });
            if map.len() >= MAX_RATE_LIMIT_ENTRIES {
                // Evict oldest arbitrary entry to strictly bound memory.
                if let Some(k) = map.keys().next().copied() {
                    map.remove(&k);
                }
            }
        }
        let entry = map.entry(ip).or_insert(RateEntry {
            fails: 0,
            last_fail: now,
            blocked_until: None,
        });
        if now.duration_since(entry.last_fail) > self.block_for {
            entry.fails = 0;
            entry.blocked_until = None;
        }
        entry.fails = entry.fails.saturating_add(1);
        entry.last_fail = now;
        if entry.fails >= self.max_fails {
            entry.blocked_until = Some(now + self.block_for);
        }
    }

    fn record_success(&self, ip: IpAddr) {
        if !self.enabled {
            return;
        }
        self.entries.lock().remove(&ip);
    }
}

/// Run a full RFC 1928 SOCKS5 proxy listener (TCP CONNECT + multi-stream bonding + UDP ASSOCIATE).
pub async fn run_socks5(
    cfg: ValidatedSocks5,
    client: Arc<TunnelClient>,
    tracker: Arc<ConnTracker>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let listener = TcpListener::bind(cfg.listen).await?;
    let local_addr = listener.local_addr()?;
    info!(
        listen = %local_addr,
        streams = cfg.streams,
        auth = !cfg.username.is_empty(),
        "SOCKS5 proxy listening"
    );

    let metrics = client.metrics().clone();
    metrics.socks_sessions.fetch_add(1, Ordering::Relaxed);

    let cfg = Arc::new(cfg);
    let rate_limiter = Arc::new(RateLimiter::new(
        cfg.rate_limit_enabled,
        cfg.max_fails,
        cfg.block_for,
    ));
    let conn_sem = Arc::new(Semaphore::new(cfg.max_connections));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                            warn!(%peer, "SOCKS5 max_connections reached; dropping");
                            drop(stream);
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let cfg = cfg.clone();
                        let rl = rate_limiter.clone();
                        let client = client.clone();
                        let tracker = tracker.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_socks_conn(stream, peer, cfg, rl, client, tracker).await {
                                debug!(%peer, error = %e, "SOCKS5 connection ended");
                            }
                            drop(permit);
                        });
                    }
                    Err(e) => {
                        // Never exit accept loop on transient errors (e.g. EMFILE); back off briefly.
                        warn!(error = %e, "SOCKS5 accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    metrics.socks_sessions.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

async fn handle_socks_conn(
    mut conn: TcpStream,
    peer: SocketAddr,
    cfg: Arc<ValidatedSocks5>,
    rl: Arc<RateLimiter>,
    client: Arc<TunnelClient>,
    tracker: Arc<ConnTracker>,
) -> io::Result<()> {
    let peer_ip = peer.ip();
    if rl.is_blocked(peer_ip) {
        let _ = conn.write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE]).await;
        return Ok(());
    }

    // 1. Greeting & Method Negotiation (under handshake timeout)
    let require_auth = !cfg.username.is_empty();
    let negotiate_res = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let ver = conn.read_u8().await?;
        if ver != SOCKS_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported SOCKS version",
            ));
        }
        let n_methods = conn.read_u8().await? as usize;
        if n_methods == 0 {
            let _ = conn.write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE]).await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty SOCKS5 auth methods",
            ));
        }
        let mut methods = vec![0u8; n_methods];
        conn.read_exact(&mut methods).await?;

        if require_auth {
            if !methods.contains(&AUTH_USERPASS) {
                let _ = conn.write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE]).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "client does not support username/password auth",
                ));
            }
            conn.write_all(&[SOCKS_VERSION, AUTH_USERPASS]).await?;

            // RFC 1929 Username/Password subnegotiation
            let sub_ver = conn.read_u8().await?;
            if sub_ver != 0x01 {
                let _ = conn.write_all(&[0x01, 0x01]).await;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid RFC 1929 auth version",
                ));
            }
            let ulen = conn.read_u8().await? as usize;
            let mut ubuf = vec![0u8; ulen];
            conn.read_exact(&mut ubuf).await?;
            let plen = conn.read_u8().await? as usize;
            let mut pbuf = vec![0u8; plen];
            conn.read_exact(&mut pbuf).await?;

            // Constant-time credential verification
            let u_ok = constant_time_eq_bytes(&ubuf, cfg.username.as_bytes());
            let p_ok = constant_time_eq_bytes(&pbuf, cfg.password.as_bytes());
            if !(u_ok && p_ok) {
                rl.record_fail(peer_ip);
                let _ = conn.write_all(&[0x01, 0x01]).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "invalid SOCKS5 credentials",
                ));
            }
            rl.record_success(peer_ip);
            conn.write_all(&[0x01, 0x00]).await?;
        } else {
            if !methods.contains(&AUTH_NONE) {
                let _ = conn.write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE]).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "no-auth method not offered",
                ));
            }
            conn.write_all(&[SOCKS_VERSION, AUTH_NONE]).await?;
        }

        // 2. Read SOCKS5 Request
        let mut req_hdr = [0u8; 4];
        conn.read_exact(&mut req_hdr).await?;
        if req_hdr[0] != SOCKS_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SOCKS5 request version",
            ));
        }
        let cmd = req_hdr[1];
        let atyp = req_hdr[3];
        let (host, port) = read_socks_addr(&mut conn, atyp).await?;
        Ok((cmd, host, port))
    })
    .await;

    let (cmd, host, port) = match negotiate_res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "SOCKS5 handshake timed out",
            ));
        }
    };

    match cmd {
        CMD_CONNECT => {
            let Ok(target) = TargetAddr::new(host, port) else {
                send_socks_reply(&mut conn, ConnectStatus::InvalidRequest as u8, None).await?;
                return Ok(());
            };
            if cfg.streams > 1 {
                handle_connect_bond(conn, target, cfg.streams, client, tracker).await
            } else {
                handle_connect_single(conn, target, client, tracker).await
            }
        }
        CMD_UDP_ASSOCIATE => handle_udp_associate(conn, peer_ip, client, tracker).await,
        _ => {
            send_socks_reply(&mut conn, ConnectStatus::InvalidRequest as u8, None).await?;
            Ok(())
        }
    }
}

async fn handle_connect_single(
    mut conn: TcpStream,
    target: TargetAddr,
    client: Arc<TunnelClient>,
    tracker: Arc<ConnTracker>,
) -> io::Result<()> {
    let (strm, status) = match client.dial_tcp(target.clone()).await {
        Ok(v) => v,
        Err(_) => {
            let _ = send_socks_reply(&mut conn, ConnectStatus::GeneralFailure as u8, None).await;
            return Ok(());
        }
    };

    if status != ConnectStatus::Ok {
        let _ = send_socks_reply(&mut conn, status as u8, None).await;
        return Ok(());
    }

    let local = conn.local_addr().ok();
    send_socks_reply(&mut conn, ConnectStatus::Ok as u8, local).await?;

    let cid = tracker.register(ConnKind::SocksTcp, target.to_socket_string());
    let (tx, rx) = copy_bidirectional_half_close(conn, strm, client.config().transport.tcpbuf)
        .await
        .unwrap_or((0, 0));
    tracker.add_tx(cid, tx);
    tracker.add_rx(cid, rx);
    tracker.unregister(cid);
    Ok(())
}

async fn handle_connect_bond(
    mut conn: TcpStream,
    target: TargetAddr,
    stream_count: usize,
    client: Arc<TunnelClient>,
    tracker: Arc<ConnTracker>,
) -> io::Result<()> {
    let (mut streams, status) = match client.dial_tcp_bond(target.clone(), stream_count).await {
        Ok(v) => v,
        Err(_) => {
            let _ = send_socks_reply(&mut conn, ConnectStatus::GeneralFailure as u8, None).await;
            return Ok(());
        }
    };

    if status != ConnectStatus::Ok {
        let _ = send_socks_reply(&mut conn, status as u8, None).await;
        return Ok(());
    }

    let local = conn.local_addr().ok();
    send_socks_reply(&mut conn, ConnectStatus::Ok as u8, local).await?;

    let cid = tracker.register(ConnKind::SocksBond, target.to_socket_string());
    let (mut tcp_rd, mut tcp_wr) = conn.into_split();

    // streams[0] carries upload write half AND participates in download read halves!
    let first = streams.remove(0);
    let (first_rd, mut upload_wr) = tokio::io::split(first);
    let mut download_readers = Vec::with_capacity(stream_count);
    download_readers.push(first_rd);
    for s in streams {
        let (rd, _unused_wr) = tokio::io::split(s);
        download_readers.push(rd);
    }

    let mut bond_reader = BondReader::new(download_readers)?;
    let buf_sz = client.config().transport.tcpbuf.clamp(4096, 1024 * 1024);

    // Upload: local TCP -> streams[0] (half-closes streams[0] on EOF).
    let upload = async {
        let mut buf = vec![0u8; buf_sz];
        let mut total_up = 0u64;
        loop {
            match tcp_rd.read(&mut buf).await {
                Ok(0) => {
                    let _ = upload_wr.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if upload_wr.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    total_up += n as u64;
                }
                Err(_) => {
                    let _ = upload_wr.shutdown().await;
                    break;
                }
            }
        }
        total_up
    };

    // Download: BondReader -> local TCP (half-closes tcp_wr on verified complete EOF).
    let download = async {
        let mut buf = vec![0u8; buf_sz];
        let mut total_down = 0u64;
        loop {
            match bond_reader.read_bonded(&mut buf).await {
                Ok(0) => {
                    let _ = tcp_wr.shutdown().await;
                    break;
                }
                Ok(n) => {
                    if tcp_wr.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    total_down += n as u64;
                }
                Err(_) => {
                    let _ = tcp_wr.shutdown().await;
                    break;
                }
            }
        }
        total_down
    };

    let (up, down) = tokio::join!(upload, download);
    tracker.add_tx(cid, up);
    tracker.add_rx(cid, down);
    tracker.unregister(cid);
    Ok(())
}

struct UdpAssocEntry {
    gen_id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

/// Full RFC 1928 SOCKS5 `UDP ASSOCIATE` implementation.
/// Enforces `src.ip() == peer_ip` to prevent unauthenticated UDP bypass on shared interfaces.
async fn handle_udp_associate(
    mut tcp_ctrl: TcpStream,
    peer_ip: IpAddr,
    client: Arc<TunnelClient>,
    tracker: Arc<ConnTracker>,
) -> io::Result<()> {
    let bind_ip = tcp_ctrl
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let udp = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?);
    let udp_local = udp.local_addr()?;

    send_socks_reply(&mut tcp_ctrl, ConnectStatus::Ok as u8, Some(udp_local)).await?;

    let sessions: Arc<DashMap<(SocketAddr, String), UdpAssocEntry>> = Arc::new(DashMap::new());
    let gen_seq = Arc::new(AtomicU64::new(1));
    let idle_timeout = client.config().security.udp_idle_timeout;

    let udp_loop = async {
        let mut pkt = vec![0u8; 65535];
        loop {
            let Ok((n, src)) = udp.recv_from(&mut pkt).await else {
                break;
            };
            // RFC 1928 §7 security control: accept UDP packets only from the authenticated TCP control client IP!
            if !peer_ip.is_unspecified() && src.ip() != peer_ip {
                continue;
            }
            let Some((target, payload)) = parse_socks5_udp_datagram(&pkt[..n]) else {
                continue;
            };
            let key = (src, target.to_socket_string());

            if let Some(entry) = sessions.get(&key) {
                match entry.tx.try_send(payload.to_vec()) {
                    Ok(()) => continue,
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        // Drop excess burst packet cleanly instead of respawning duplicate sessions!
                        continue;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {}
                }
            }

            if sessions.len() >= MAX_UDP_SESSIONS {
                continue;
            }

            let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
            let _ = tx.try_send(payload.to_vec());
            let my_gen = gen_seq.fetch_add(1, Ordering::Relaxed);
            sessions.insert(key.clone(), UdpAssocEntry { gen_id: my_gen, tx });

            let c = client.clone();
            let u = udp.clone();
            let tr = tracker.clone();
            let sess_map = sessions.clone();

            tokio::spawn(async move {
                let Ok((strm, ConnectStatus::Ok)) = c.dial_udp(target.clone()).await else {
                    remove_if_gen(&sess_map, &key, my_gen);
                    return;
                };
                let cid = tr.register(ConnKind::SocksUdp, target.to_socket_string());
                let (mut strm_rd, mut strm_wr) = tokio::io::split(strm);
                let last_act = Arc::new(Mutex::new(Instant::now()));

                let act_tx = last_act.clone();
                let up = async move {
                    loop {
                        match tokio::time::timeout(idle_timeout, rx.recv()).await {
                            Ok(Some(dgram)) => {
                                *act_tx.lock() = Instant::now();
                                if write_udp_frame(&mut strm_wr, &dgram).await.is_err() {
                                    break;
                                }
                            }
                            Ok(None) => break,
                            Err(_) => {
                                if act_tx.lock().elapsed() >= idle_timeout {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = strm_wr.shutdown().await;
                };

                let act_rx = last_act.clone();
                let t_hdr = target.clone();
                let down = async move {
                    let mut frame_reader = UdpFrameReader::new();
                    loop {
                        match tokio::time::timeout(
                            idle_timeout,
                            frame_reader.next_frame(&mut strm_rd),
                        )
                        .await
                        {
                            Ok(Ok(Some(resp))) => {
                                *act_rx.lock() = Instant::now();
                                let wrapped = build_socks5_udp_datagram(&t_hdr, &resp);
                                if u.send_to(&wrapped, src).await.is_err() {
                                    break;
                                }
                            }
                            Ok(Ok(None)) | Ok(Err(_)) => break,
                            Err(_) => {
                                if act_rx.lock().elapsed() >= idle_timeout {
                                    break;
                                }
                            }
                        }
                    }
                };

                tokio::select! {
                    _ = up => {}
                    _ = down => {}
                }

                tr.unregister(cid);
                remove_if_gen(&sess_map, &key, my_gen);
            });
        }
    };

    // RFC 1928 §7: UDP association terminates when the TCP control connection closes.
    let ctrl_watch = async {
        let mut sink = [0u8; 64];
        loop {
            match tcp_ctrl.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };

    tokio::select! {
        _ = ctrl_watch => {}
        _ = udp_loop => {}
    }
    sessions.clear();
    Ok(())
}

fn remove_if_gen(
    map: &DashMap<(SocketAddr, String), UdpAssocEntry>,
    key: &(SocketAddr, String),
    gen_id: u64,
) {
    map.remove_if(key, |_, v| v.gen_id == gen_id);
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

async fn read_socks_addr<R: AsyncReadExt + Unpin>(
    r: &mut R,
    atyp: u8,
) -> io::Result<(String, u16)> {
    let host = match atyp {
        ATYP_IPV4 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        ATYP_DOMAIN => {
            let len = r.read_u8().await? as usize;
            let mut b = vec![0u8; len];
            r.read_exact(&mut b).await?;
            String::from_utf8(b)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain UTF-8"))?
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported SOCKS5 address type",
            ));
        }
    };
    let port = r.read_u16().await?;
    Ok((host, port))
}

async fn send_socks_reply<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    rep: u8,
    bind: Option<SocketAddr>,
) -> io::Result<()> {
    let mut reply = Vec::with_capacity(22);
    reply.push(SOCKS_VERSION);
    reply.push(rep);
    reply.push(0x00); // RSV
    match bind {
        Some(SocketAddr::V4(v4)) => {
            reply.push(ATYP_IPV4);
            reply.extend_from_slice(&v4.ip().octets());
            reply.extend_from_slice(&v4.port().to_be_bytes());
        }
        Some(SocketAddr::V6(v6)) => {
            reply.push(ATYP_IPV6);
            reply.extend_from_slice(&v6.ip().octets());
            reply.extend_from_slice(&v6.port().to_be_bytes());
        }
        None => {
            reply.push(ATYP_IPV4);
            reply.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        }
    }
    w.write_all(&reply).await?;
    w.flush().await
}

/// Parse RFC 1928 UDP request header: `[RSV:2][FRAG:1][ATYP:1][DST.ADDR][DST.PORT:2][DATA]`.
fn parse_socks5_udp_datagram(pkt: &[u8]) -> Option<(TargetAddr, &[u8])> {
    if pkt.len() < 7 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
        // Fragmentation (FRAG != 0) is not supported per RFC 1928 §7.
        return None;
    }
    let atyp = pkt[3];
    let (host, port_off) = match atyp {
        ATYP_IPV4 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            (ip.to_string(), 8)
        }
        ATYP_IPV6 => {
            if pkt.len() < 22 {
                return None;
            }
            let octets: [u8; 16] = pkt[4..20].try_into().ok()?;
            (Ipv6Addr::from(octets).to_string(), 20)
        }
        ATYP_DOMAIN => {
            let len = *pkt.get(4)? as usize;
            if pkt.len() < 5 + len + 2 {
                return None;
            }
            let domain = std::str::from_utf8(&pkt[5..5 + len]).ok()?;
            (domain.to_string(), 5 + len)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([pkt[port_off], pkt[port_off + 1]]);
    let target = TargetAddr::new(host, port).ok()?;
    Some((target, &pkt[port_off + 2..]))
}

fn build_socks5_udp_datagram(target: &TargetAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + target.host.len() + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV=0, FRAG=0
    if let Ok(v4) = target.host.parse::<Ipv4Addr>() {
        out.push(ATYP_IPV4);
        out.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = target.host.parse::<Ipv6Addr>() {
        out.push(ATYP_IPV6);
        out.extend_from_slice(&v6.octets());
    } else {
        out.push(ATYP_DOMAIN);
        out.push(target.host.len() as u8);
        out.extend_from_slice(target.host.as_bytes());
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    out.extend_from_slice(payload);
    out
}
