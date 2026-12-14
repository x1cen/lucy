use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, mpsc, watch};
use tracing::{debug, info, warn};

use crate::client::{TunnelClient, copy_bidirectional_half_close};
use crate::config::{ForwardProtocol, ValidatedForward};
use crate::metrics::{ConnKind, ConnTracker};
use crate::protocol::{ConnectStatus, TargetAddr, UdpFrameReader, write_udp_frame};

const MAX_FORWARD_TCP_CONNS: usize = 4096;
const MAX_FORWARD_UDP_SESSIONS: usize = 4096;

pub async fn run_forward(
    cfg: ValidatedForward,
    client: Arc<TunnelClient>,
    tracker: Arc<ConnTracker>,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    match cfg.protocol {
        ForwardProtocol::Tcp => run_forward_tcp(cfg, client, tracker, shutdown_rx).await,
        ForwardProtocol::Udp => run_forward_udp(cfg, client, tracker, shutdown_rx).await,
    }
}

async fn run_forward_tcp(
    cfg: ValidatedForward,
    client: Arc<TunnelClient>,
    tracker: Arc<ConnTracker>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let listener = TcpListener::bind(cfg.listen).await?;
    let local_addr = listener.local_addr()?;
    let target = TargetAddr::new(cfg.target_host.clone(), cfg.target_port)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    info!(
        listen = %local_addr,
        target = %target.to_socket_string(),
        "TCP forwarder listening"
    );

    let metrics = client.metrics().clone();
    metrics.forward_sessions.fetch_add(1, Ordering::Relaxed);
    let sem = Arc::new(Semaphore::new(MAX_FORWARD_TCP_CONNS));

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((conn, peer)) => {
                        let Ok(permit) = sem.clone().try_acquire_owned() else {
                            warn!(%peer, "TCP forwarder connection limit reached");
                            drop(conn);
                            continue;
                        };
                        let _ = conn.set_nodelay(true);
                        let client = client.clone();
                        let tracker = tracker.clone();
                        let target = target.clone();
                        tokio::spawn(async move {
                            match client.dial_tcp(target.clone()).await {
                                Ok((strm, ConnectStatus::Ok)) => {
                                    let cid = tracker.register(ConnKind::ForwardTcp, target.to_socket_string());
                                    let (tx, rx) = copy_bidirectional_half_close(
                                        conn,
                                        strm,
                                        client.config().transport.tcpbuf,
                                    )
                                    .await
                                    .unwrap_or((0, 0));
                                    tracker.add_tx(cid, tx);
                                    tracker.add_rx(cid, rx);
                                    tracker.unregister(cid);
                                }
                                Ok((_, st)) => {
                                    debug!(%peer, status = ?st, "TCP forward target rejected");
                                }
                                Err(e) => {
                                    debug!(%peer, error = %e, "TCP forward tunnel dial failed");
                                }
                            }
                            drop(permit);
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "TCP forwarder accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
    }

    metrics.forward_sessions.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

struct UdpFwdSession {
    gen_id: u64,
    tx: mpsc::Sender<Vec<u8>>,
}

/// Non-blocking, length-framed UDP port forwarder.
/// Each client source address gets an isolated async worker task with a unique generation ID
/// so dialing/backpressure on one client NEVER stalls other clients, and idle eviction NEVER
/// kills a replacement session.
async fn run_forward_udp(
    cfg: ValidatedForward,
    client: Arc<TunnelClient>,
    tracker: Arc<ConnTracker>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<()> {
    let udp = Arc::new(UdpSocket::bind(cfg.listen).await?);
    let local_addr = udp.local_addr()?;
    let target = TargetAddr::new(cfg.target_host.clone(), cfg.target_port)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    info!(
        listen = %local_addr,
        target = %target.to_socket_string(),
        "UDP forwarder listening"
    );

    let metrics = client.metrics().clone();
    metrics.forward_sessions.fetch_add(1, Ordering::Relaxed);

    let sessions: Arc<DashMap<SocketAddr, UdpFwdSession>> = Arc::new(DashMap::new());
    let gen_seq = Arc::new(AtomicU64::new(1));
    let idle_timeout = client.config().security.udp_idle_timeout;
    let mut buf = vec![0u8; 65535];

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = udp.recv_from(&mut buf) => {
                let (n, src) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        warn!(error = %e, "UDP forwarder recv error; backing off");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                };
                let dgram = buf[..n].to_vec();

                if let Some(entry) = sessions.get(&src) {
                    match entry.tx.try_send(dgram.clone()) {
                        Ok(()) => continue,
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            // Drop excess burst packet instead of respawning duplicate sessions!
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {}
                    }
                }

                if sessions.len() >= MAX_FORWARD_UDP_SESSIONS {
                    continue;
                }

                // Spawn isolated async worker for this client source address.
                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
                let _ = tx.try_send(dgram);
                let my_gen = gen_seq.fetch_add(1, Ordering::Relaxed);
                sessions.insert(src, UdpFwdSession { gen_id: my_gen, tx });

                let c = client.clone();
                let u = udp.clone();
                let tr = tracker.clone();
                let tgt = target.clone();
                let sess_map = sessions.clone();

                tokio::spawn(async move {
                    let Ok((strm, ConnectStatus::Ok)) = c.dial_udp(tgt.clone()).await else {
                        sess_map.remove_if(&src, |_, v| v.gen_id == my_gen);
                        return;
                    };
                    let cid = tr.register(ConnKind::ForwardUdp, tgt.to_socket_string());
                    let (mut strm_rd, mut strm_wr) = tokio::io::split(strm);
                    let last_act = Arc::new(Mutex::new(Instant::now()));

                    let act_tx = last_act.clone();
                    let up = async move {
                        let mut total = 0u64;
                        loop {
                            match tokio::time::timeout(idle_timeout, rx.recv()).await {
                                Ok(Some(pkt)) => {
                                    *act_tx.lock() = Instant::now();
                                    let len = pkt.len() as u64;
                                    if write_udp_frame(&mut strm_wr, &pkt).await.is_err() {
                                        break;
                                    }
                                    total += len;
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
                        total
                    };

                    let act_rx = last_act.clone();
                    let down = async move {
                        let mut frame_reader = UdpFrameReader::new();
                        let mut total = 0u64;
                        loop {
                            match tokio::time::timeout(idle_timeout, frame_reader.next_frame(&mut strm_rd)).await {
                                Ok(Ok(Some(resp))) => {
                                    *act_rx.lock() = Instant::now();
                                    if u.send_to(&resp, src).await.is_err() {
                                        break;
                                    }
                                    total += resp.len() as u64;
                                }
                                Ok(Ok(None)) | Ok(Err(_)) => break,
                                Err(_) => {
                                    if act_rx.lock().elapsed() >= idle_timeout {
                                        break;
                                    }
                                }
                            }
                        }
                        total
                    };

                    let (tx_b, rx_b) = tokio::select! {
                        t = up => (t, 0),
                        r = down => (0, r),
                    };
                    tr.add_tx(cid, tx_b);
                    tr.add_rx(cid, rx_b);
                    tr.unregister(cid);
                    sess_map.remove_if(&src, |_, v| v.gen_id == my_gen);
                });
            }
        }
    }

    sessions.clear();
    metrics.forward_sessions.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}
