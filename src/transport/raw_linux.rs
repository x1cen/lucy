use std::ffi::CString;
use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex;
use rand::Rng;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::Notify;
use tracing::debug;

use crate::config::{MacAddr, TcpFlagCycle, TcpFlags};
use crate::metrics::Metrics;
use crate::transport::packet::{CraftParams, TcpFlowState, craft_tcp_frame, parse_tcp_frame};
use crate::transport::{PortLease, SessionStealth};

const MAX_FRAME_LEN: usize = 65536;
const FLOW_IDLE_TTL: Duration = Duration::from_secs(300);
const MAX_TRACKED_FLOWS: usize = 16384;

/// Linux classic BPF `SKF_AD_OFF + SKF_AD_PKTTYPE` ancillary load offset (-4096 + 4).
const BPF_ANCILLARY_PKTTYPE: u32 = 0xFFFF_F004;

/// Native Linux `AF_PACKET` (`SOCK_RAW`) transport with kernel BPF filtering,
/// Tokio `AsyncFd` non-blocking I/O, and stateful per-peer TCP flow tracking.
pub struct LinuxRawTransport {
    fd: AsyncFd<OwnedFd>,
    ifindex: i32,
    src_mac: MacAddr,
    lease: PortLease,
    local_ipv4: Option<(Ipv4Addr, MacAddr)>,
    local_ipv6: Option<(Ipv6Addr, MacAddr)>,
    default_flags: TcpFlagCycle,
    session_flags: DashMap<u64, TcpFlagCycle>,
    session_stealth: DashMap<u64, SessionStealth>,
    flows: DashMap<SocketAddr, TcpFlowState>,
    /// Notifiers waiting for a `SYN+ACK` during client-side 3-way handshake.
    syn_waiters: DashMap<SocketAddr, Arc<Notify>>,
    tx_buf_pool: Mutex<Vec<Vec<u8>>>,
    rx_buf_pool: Mutex<Vec<Vec<u8>>>,
    metrics: Arc<Metrics>,
}

impl LinuxRawTransport {
    pub fn open(
        iface_name: &str,
        lease: PortLease,
        local_ipv4: Option<(Ipv4Addr, MacAddr)>,
        local_ipv6: Option<(Ipv6Addr, MacAddr)>,
        default_flags: TcpFlagCycle,
        sockbuf: usize,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        let ifindex = get_interface_index(iface_name)?;
        let src_mac = get_interface_mac(iface_name)?;
        let local_port = lease.port();

        // SAFETY: standard POSIX socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, htons(ETH_P_ALL)).
        let raw_fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                (libc::ETH_P_ALL as u16).to_be() as libc::c_int,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw_fd is a newly created valid file descriptor owned exclusively by us.
        let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // Configure socket buffer sizes (best effort; kernel may cap at rmem_max/wmem_max).
        let buf_sz = (sockbuf.min(i32::MAX as usize)) as libc::c_int;
        // SAFETY: valid owned_fd and pointer to properly aligned c_int.
        unsafe {
            let _ = libc::setsockopt(
                owned_fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&buf_sz as *const libc::c_int).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                owned_fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&buf_sz as *const libc::c_int).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            // Ignore ENOBUFS/drain errors on receive if kernel drops packets under overload.
            let one: libc::c_int = 1;
            let _ = libc::setsockopt(
                owned_fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_IGNORE_OUTGOING,
                (&one as *const libc::c_int).cast(),
                mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        // Attach kernel BPF filter BEFORE binding so no unrelated packets enter the queue.
        attach_tcp_dport_bpf(owned_fd.as_raw_fd(), local_port)?;

        // Bind to specific interface.
        let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        sll.sll_ifindex = ifindex;
        // SAFETY: valid owned_fd and initialized sockaddr_ll struct.
        let bind_rc = unsafe {
            libc::bind(
                owned_fd.as_raw_fd(),
                (&sll as *const libc::sockaddr_ll).cast(),
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if bind_rc < 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `owned_fd` is exclusively owned by this `AsyncFd`, remains open for the
        // entire lifetime of the registration, and is configured non-blocking (`SOCK_NONBLOCK`).
        let async_fd = unsafe {
            AsyncFd::register_with_interest(owned_fd, Interest::READABLE | Interest::WRITABLE)?
        };

        Ok(Self {
            fd: async_fd,
            ifindex,
            src_mac,
            lease,
            local_ipv4,
            local_ipv6,
            default_flags,
            session_flags: DashMap::new(),
            session_stealth: DashMap::new(),
            flows: DashMap::new(),
            syn_waiters: DashMap::new(),
            tx_buf_pool: Mutex::new(Vec::with_capacity(64)),
            rx_buf_pool: Mutex::new(Vec::with_capacity(8)),
            metrics,
        })
    }

    pub fn local_port(&self) -> u16 {
        self.lease.port()
    }

    pub fn local_addr(&self) -> SocketAddr {
        let ip = self
            .local_ipv4
            .map(|(ip, _)| IpAddr::V4(ip))
            .or_else(|| self.local_ipv6.map(|(ip, _)| IpAddr::V6(ip)))
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        SocketAddr::new(ip, self.lease.port())
    }

    pub fn set_session_tcp_flags(&self, session_id: u64, flags: Vec<TcpFlags>) {
        if !flags.is_empty() {
            self.session_flags
                .insert(session_id, TcpFlagCycle::new(flags));
        }
    }

    pub fn set_session_stealth(&self, session_id: u64, stealth: SessionStealth) {
        self.session_stealth.insert(session_id, stealth);
    }

    pub fn remove_session(&self, session_id: u64, peer: Option<SocketAddr>) {
        self.session_flags.remove(&session_id);
        let removed_stealth = self.session_stealth.remove(&session_id);
        if let Some(p) = peer {
            self.flows.remove(&p);
            if let Some((_, st)) = removed_stealth
                && let Some(real_ip) = st.real_dst_ip
            {
                self.flows.remove(&SocketAddr::new(real_ip, p.port()));
            }
        }
    }

    /// Perform client-side TCP 3-way handshake (`SYN` -> `SYN+ACK` -> `ACK`) against `remote`.
    /// This transitions any intermediate stateful NAT/conntrack firewall to `ESTABLISHED`
    /// with WindowScale=8 (16 MiB window) before KCP packets flow.
    pub async fn handshake_client(&self, remote: SocketAddr) -> io::Result<()> {
        let mut flow = TcpFlowState::new_client();
        let (syn_seq, _ack, ipv4_id, ts_val, _) = flow.next_tx(0, true);
        self.flows.insert(remote, flow);

        let notify = Arc::new(Notify::new());
        self.syn_waiters.insert(remote, notify.clone());

        // Attempt up to 3 SYN transmissions with short retry for packet loss.
        let mut handshaked = false;
        for attempt in 0..3 {
            self.send_control_frame(
                remote,
                syn_seq,
                0,
                TcpFlags::SYN_ONLY,
                ipv4_id.wrapping_add(attempt),
                ts_val,
                0,
            )
            .await?;

            // Wait for SYN+ACK directly or via background reader loop.
            let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
            loop {
                if self.flows.get(&remote).is_some_and(|f| f.established) {
                    handshaked = true;
                    break;
                }
                let mut tmp = [0u8; 2048];
                tokio::select! {
                    _ = notify.notified() => {
                        if self.flows.get(&remote).is_some_and(|f| f.established) {
                            handshaked = true;
                            break;
                        }
                    }
                    res = self.poll_one_frame(&mut tmp) => {
                        if res.is_err() {
                            break;
                        }
                        if self.flows.get(&remote).is_some_and(|f| f.established) {
                            handshaked = true;
                            break;
                        }
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        break;
                    }
                }
            }
            if handshaked {
                break;
            }
        }

        self.syn_waiters.remove(&remote);

        if handshaked {
            // Send final ACK to complete 3-way handshake on NAT/server.
            if let Some(mut entry) = self.flows.get_mut(&remote) {
                let (seq, ack, ip_id, ts_v, ts_e) = entry.next_tx(0, false);
                drop(entry);
                let _ = self
                    .send_control_frame(remote, seq, ack, TcpFlags::ACK_ONLY, ip_id, ts_v, ts_e)
                    .await;
            }
            debug!(%remote, "raw TCP 3-way handshake completed");
        } else {
            // Still proceed cleanly even if an upstream drops bare SYN (e.g., asymmetric stealth path).
            if let Some(mut entry) = self.flows.get_mut(&remote) {
                entry.established = true;
            }
            debug!(%remote, "raw TCP SYN-ACK not received within timeout; proceeding with data packets");
        }
        Ok(())
    }

    /// Receive the next non-empty TCP payload from the raw socket.
    /// Automatically replies to incoming `SYN` with `SYN+ACK` and updates `TcpFlowState`.
    /// Uses a pooled RX frame buffer (zero 64 KiB heap allocation per packet).
    pub async fn recv_from(&self, out_buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let mut frame = self
            .rx_buf_pool
            .lock()
            .pop()
            .unwrap_or_else(|| vec![0u8; MAX_FRAME_LEN]);
        if frame.len() < MAX_FRAME_LEN {
            frame.resize(MAX_FRAME_LEN, 0);
        }
        let res = loop {
            match self.poll_one_frame_into(&mut frame, out_buf).await {
                Ok(Some(v)) => break Ok(v),
                Ok(None) => continue,
                Err(e) => break Err(e),
            }
        };
        let mut pool = self.rx_buf_pool.lock();
        if pool.len() < 16 {
            pool.push(frame);
        }
        res
    }

    async fn poll_one_frame(&self, frame: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        let mut discard = [0u8; 1];
        self.poll_one_frame_into(frame, &mut discard).await
    }

    async fn poll_one_frame_into(
        &self,
        frame: &mut [u8],
        out_buf: &mut [u8],
    ) -> io::Result<Option<(usize, SocketAddr)>> {
        let (pkt_len, pkttype) = loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| recv_packet_nonblock(inner.get_ref().as_raw_fd(), frame)) {
                Ok(Ok(res)) => break res,
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        };

        // Defense in depth: never process our own outbound packets.
        if pkttype == libc::PACKET_OUTGOING {
            return Ok(None);
        }

        let Some(parsed) = parse_tcp_frame(&frame[..pkt_len]) else {
            return Ok(None);
        };

        if parsed.dst_port != self.lease.port() {
            return Ok(None);
        }

        // Ignore kernel RST packets so they don't disrupt flow state or spin KCP.
        if parsed.flags.is_rst() {
            return Ok(None);
        }

        let peer = SocketAddr::new(parsed.src_ip, parsed.src_port);

        // Handle pure control SYN (server-side 3-way handshake response) ONLY when payload is empty.
        // Protect already-established flows from unauthenticated spoofed SYN resets!
        if parsed.flags.is_syn() && !parsed.flags.is_ack() && parsed.payload.is_empty() {
            let already_active = self
                .flows
                .get(&peer)
                .is_some_and(|f| f.established && f.last_seen.elapsed() < Duration::from_secs(15));
            if already_active {
                return Ok(None);
            }
            if !self.can_insert_flow() {
                return Ok(None);
            }
            let mut flow = TcpFlowState::new_server_from_rx(parsed.seq, 0, true, parsed.ts_val);
            let (synack_seq, synack_ack, ip_id, ts_v, ts_e) = flow.next_tx(0, true);
            flow.established = true;
            self.flows.insert(peer, flow);
            let _ = self
                .send_control_frame(
                    peer,
                    synack_seq,
                    synack_ack,
                    TcpFlags::SYN_ACK,
                    ip_id,
                    ts_v,
                    ts_e,
                )
                .await;
            return Ok(None);
        }

        // Handle pure control SYN+ACK (client-side 3-way handshake completion) ONLY when payload is empty.
        if parsed.flags.is_syn() && parsed.flags.is_ack() && parsed.payload.is_empty() {
            if let Some(mut flow) = self.flows.get_mut(&peer) {
                flow.observe_rx(parsed.seq, 0, true, parsed.ts_val);
                flow.established = true;
            }
            if let Some(waiter) = self.syn_waiters.get(&peer) {
                waiter.notify_waiters();
            }
            return Ok(None);
        }

        // Update flow state for ACK/data packets (including custom S/SA flagged data packets!)
        if let Some(mut flow) = self.flows.get_mut(&peer) {
            flow.observe_rx(
                parsed.seq,
                parsed.payload.len(),
                parsed.flags.is_syn(),
                parsed.ts_val,
            );
        } else if !parsed.payload.is_empty() && self.can_insert_flow() {
            self.flows.insert(
                peer,
                TcpFlowState::new_server_from_rx(
                    parsed.seq,
                    parsed.payload.len(),
                    parsed.flags.is_syn(),
                    parsed.ts_val,
                ),
            );
        }

        // Skip zero-payload control packets (pure ACK / FIN) — never hand empty frames to KCP.
        if parsed.payload.is_empty() {
            return Ok(None);
        }

        if parsed.payload.len() > out_buf.len() {
            // Never silently truncate a packet (truncation corrupts AEAD/KCP framing).
            return Ok(None);
        }

        out_buf[..parsed.payload.len()].copy_from_slice(parsed.payload);
        self.metrics.packets_rx.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .bytes_rx
            .fetch_add(parsed.payload.len() as u64, Ordering::Relaxed);
        Ok(Some((parsed.payload.len(), peer)))
    }

    pub async fn send_to(
        &self,
        payload: &[u8],
        remote: SocketAddr,
        session_id: Option<u64>,
    ) -> io::Result<usize> {
        // Resolve stealth overrides if configured for this session.
        let mut effective_dst_ip = remote.ip();
        let mut src_ip_override: Option<IpAddr> = None;

        if let Some(sid) = session_id
            && let Some(st) = self.session_stealth.get(&sid)
        {
            if let Some(real_ip) = st.real_dst_ip
                && real_ip.is_ipv4() == remote.is_ipv4()
            {
                effective_dst_ip = real_ip;
            }
            if !st.decoy_sources.is_empty() {
                let idx = rand::thread_rng().gen_range(0..st.decoy_sources.len());
                let candidate = st.decoy_sources[idx];
                if candidate.is_ipv4() == effective_dst_ip.is_ipv4() {
                    src_ip_override = Some(candidate);
                }
            }
        }

        let flags = session_id
            .and_then(|sid| self.session_flags.get(&sid).map(|c| c.next()))
            .unwrap_or_else(|| self.default_flags.next());

        let (src_ip, dst_mac) = self.resolve_local_l2_l3(effective_dst_ip, src_ip_override)?;

        // Get or create per-peer TCP flow state and advance monotonic sequence numbers.
        let flow_key = SocketAddr::new(effective_dst_ip, remote.port());
        let (seq, ack, ipv4_id, ts_val, ts_ecr) = {
            let mut entry = self
                .flows
                .entry(flow_key)
                .or_insert_with(TcpFlowState::new_client);
            entry.next_tx(payload.len(), flags.is_syn())
        };

        let mut frame = self
            .tx_buf_pool
            .lock()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(1600));
        let craft_res = craft_tcp_frame(
            &CraftParams {
                src_mac: self.src_mac,
                dst_mac,
                src_ip,
                dst_ip: effective_dst_ip,
                src_port: self.lease.port(),
                dst_port: remote.port(),
                seq,
                ack,
                flags,
                ipv4_id,
                ts_val,
                ts_ecr,
                payload,
            },
            &mut frame,
        );
        if let Err(e) = craft_res {
            self.return_tx_buf(frame);
            return Err(io::Error::new(io::ErrorKind::InvalidInput, e));
        }

        let send_res = self.send_ethernet_frame(&frame, dst_mac).await;
        self.return_tx_buf(frame);
        send_res?;

        self.metrics.packets_tx.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .bytes_tx
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        Ok(payload.len())
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_control_frame(
        &self,
        remote: SocketAddr,
        seq: u32,
        ack: u32,
        flags: TcpFlags,
        ipv4_id: u16,
        ts_val: u32,
        ts_ecr: u32,
    ) -> io::Result<()> {
        let (src_ip, dst_mac) = self.resolve_local_l2_l3(remote.ip(), None)?;
        let mut frame = self
            .tx_buf_pool
            .lock()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(128));
        let craft_res = craft_tcp_frame(
            &CraftParams {
                src_mac: self.src_mac,
                dst_mac,
                src_ip,
                dst_ip: remote.ip(),
                src_port: self.lease.port(),
                dst_port: remote.port(),
                seq,
                ack,
                flags,
                ipv4_id,
                ts_val,
                ts_ecr,
                payload: &[],
            },
            &mut frame,
        );
        if let Err(e) = craft_res {
            self.return_tx_buf(frame);
            return Err(io::Error::new(io::ErrorKind::InvalidInput, e));
        }
        let res = self.send_ethernet_frame(&frame, dst_mac).await;
        self.return_tx_buf(frame);
        res
    }

    fn resolve_local_l2_l3(
        &self,
        dst_ip: IpAddr,
        src_override: Option<IpAddr>,
    ) -> io::Result<(IpAddr, MacAddr)> {
        match dst_ip {
            IpAddr::V4(_) => {
                let (local_v4, router_mac) = self.local_ipv4.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "cannot send IPv4 packet: network.ipv4 is not configured",
                    )
                })?;
                let src = match src_override {
                    Some(IpAddr::V4(v4)) => IpAddr::V4(v4),
                    _ => IpAddr::V4(local_v4),
                };
                Ok((src, router_mac))
            }
            IpAddr::V6(_) => {
                let (local_v6, router_mac) = self.local_ipv6.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        "cannot send IPv6 packet: network.ipv6 is not configured",
                    )
                })?;
                let src = match src_override {
                    Some(IpAddr::V6(v6)) => IpAddr::V6(v6),
                    _ => IpAddr::V6(local_v6),
                };
                Ok((src, router_mac))
            }
        }
    }

    async fn send_ethernet_frame(&self, frame: &[u8], dst_mac: MacAddr) -> io::Result<()> {
        let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_ifindex = self.ifindex;
        sll.sll_halen = 6;
        sll.sll_addr[0..6].copy_from_slice(&dst_mac.0);

        let mut enobufs_retries = 0u8;
        loop {
            let mut guard = self.fd.writable().await?;
            match guard
                .try_io(|inner| send_packet_nonblock(inner.get_ref().as_raw_fd(), frame, &sll))
            {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    enobufs_retries += 1;
                    if enobufs_retries >= 8 {
                        // Drop silently after brief backoff rather than spinning 100% CPU; KCP will retransmit.
                        return Ok(());
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    continue;
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    fn return_tx_buf(&self, mut buf: Vec<u8>) {
        if buf.capacity() <= 4096 {
            buf.clear();
            let mut pool = self.tx_buf_pool.lock();
            if pool.len() < 128 {
                pool.push(buf);
            }
        }
    }

    fn can_insert_flow(&self) -> bool {
        if self.flows.len() < MAX_TRACKED_FLOWS {
            return true;
        }
        let now = Instant::now();
        self.flows
            .retain(|_, flow| now.duration_since(flow.last_seen) <= FLOW_IDLE_TTL);
        self.flows.len() < MAX_TRACKED_FLOWS
    }
}

fn recv_packet_nonblock(fd: libc::c_int, buf: &mut [u8]) -> io::Result<(usize, u8)> {
    let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
    let mut sll_len = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
    // SAFETY: valid fd, valid writable buffer slice, valid sockaddr_ll storage.
    let n = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            (&mut sll as *mut libc::sockaddr_ll).cast(),
            &mut sll_len,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((n as usize, sll.sll_pkttype))
}

fn send_packet_nonblock(fd: libc::c_int, frame: &[u8], sll: &libc::sockaddr_ll) -> io::Result<()> {
    // SAFETY: valid fd, valid readable slice, initialized sockaddr_ll.
    let n = unsafe {
        libc::sendto(
            fd,
            frame.as_ptr().cast(),
            frame.len(),
            0,
            (sll as *const libc::sockaddr_ll).cast(),
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Attach a classic kernel BPF filter accepting only inbound IPv4/IPv6 TCP frames
/// (plain Ethernet or single 802.1Q VLAN) whose TCP destination port equals `dst_port`.
fn attach_tcp_dport_bpf(fd: libc::c_int, dst_port: u16) -> io::Result<()> {
    const BPF_LD: u16 = 0x00;
    const BPF_LDX: u16 = 0x01;
    const BPF_JMP: u16 = 0x05;
    const BPF_RET: u16 = 0x06;
    const BPF_W: u16 = 0x00;
    const BPF_H: u16 = 0x08;
    const BPF_B: u16 = 0x10;
    const BPF_ABS: u16 = 0x20;
    const BPF_IND: u16 = 0x40;
    const BPF_MSH: u16 = 0xA0;
    const BPF_JEQ: u16 = 0x10;
    const BPF_JSET: u16 = 0x40;
    const BPF_K: u16 = 0x00;

    let p = u32::from(dst_port);
    // Program layout (indices 0..19):
    //  0: ldw  [SKF_AD_PKTTYPE]
    //  1: jeq  PACKET_OUTGOING (4), drop(19), next
    //  2: ldh  [12] (EtherType)
    //  3: jeq  0x0800, ipv4(6), next
    //  4: jeq  0x86DD, ipv6(12), next
    //  5: jeq  0x8100, vlan(15), drop(19)
    //  -- IPv4 (no VLAN) --
    //  6: ldb  [23] (ip.proto)
    //  7: jeq  6, next, drop(19)
    //  8: ldh  [20] (flags/frag)
    //  9: jset 0x1fff, drop(19), next
    // 10: ldxb 4*([14]&0xf)
    // 11: ldh  [x + 16] (tcp.dport) -> jump to check_port(17)
    //     Wait: we can jump or check inline! Let's check inline cleanly:
    let prog: [libc::sock_filter; 21] = [
        // 0: drop outbound packets in kernel
        libc::sock_filter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: BPF_ANCILLARY_PKTTYPE,
        },
        // 1: if pkttype == PACKET_OUTGOING -> 20 (drop)
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 18,
            jf: 0,
            k: u32::from(libc::PACKET_OUTGOING),
        },
        // 2: load EtherType [12]
        libc::sock_filter {
            code: BPF_LD | BPF_H | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 12,
        },
        // 3: IPv4 -> 6
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 0,
            k: 0x0800,
        },
        // 4: IPv6 -> 13
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 8,
            jf: 0,
            k: 0x86DD,
        },
        // 5: VLAN 802.1Q -> 17 (accept VLAN to userspace parser; rare path)
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 13,
            jf: 14,
            k: 0x8100,
        },
        // 6: IPv4 proto == TCP (6)
        libc::sock_filter {
            code: BPF_LD | BPF_B | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 23,
        },
        // 7: if != 6 -> 20 (drop)
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 12,
            k: 6,
        },
        // 8: IPv4 frag offset == 0
        libc::sock_filter {
            code: BPF_LD | BPF_H | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 20,
        },
        // 9: if fragmented (MF=1 or offset!=0) -> 20 (drop)
        libc::sock_filter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 10,
            jf: 0,
            k: 0x3FFF,
        },
        // 10: X = IHL * 4
        libc::sock_filter {
            code: BPF_LDX | BPF_B | BPF_MSH,
            jt: 0,
            jf: 0,
            k: 14,
        },
        // 11: A = TCP dst port at 14 + X + 2
        libc::sock_filter {
            code: BPF_LD | BPF_H | BPF_IND,
            jt: 0,
            jf: 0,
            k: 16,
        },
        // 12: if A == dst_port -> 19 (accept) else 20 (drop)
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 6,
            jf: 7,
            k: p,
        },
        // 13: IPv6 Next Header == TCP (6)
        libc::sock_filter {
            code: BPF_LD | BPF_B | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 20,
        },
        // 14: if != 6 -> 20 (drop)
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 5,
            k: 6,
        },
        // 15: TCP dst port at 14 + 40 + 2 = 56
        libc::sock_filter {
            code: BPF_LD | BPF_H | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 56,
        },
        // 16: if A == dst_port -> 19 (accept) else 20 (drop)
        libc::sock_filter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 3,
            k: p,
        },
        // 17: unused pad -> drop
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 18: unused pad -> drop
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 19: ACCEPT (max 65536 bytes)
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: MAX_FRAME_LEN as u32,
        },
        // 20: DROP
        libc::sock_filter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];

    let fprog = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr().cast_mut(),
    };

    // SAFETY: valid socket fd and properly sized sock_fprog pointing to `prog` array alive during call.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&fprog as *const libc::sock_fprog).cast(),
            mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn get_interface_index(name: &str) -> io::Result<i32> {
    let cname = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    // SAFETY: cname is a valid NUL-terminated C string.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("network interface '{name}' not found"),
        ));
    }
    Ok(idx as i32)
}

pub fn get_interface_mac(name: &str) -> io::Result<MacAddr> {
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface name '{name}' too long"),
        ));
    }
    // SAFETY: standard AF_INET SOCK_DGRAM socket used solely for SIOCGIFHWADDR ioctl.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    for (dst, &src) in ifr.ifr_name.iter_mut().zip(name.as_bytes()) {
        *dst = src as libc::c_char;
    }

    // SAFETY: valid owned socket fd and properly zeroed/populated ifreq struct.
    // Cast to `libc::Ioctl` so both glibc (`c_ulong`) and musl (`c_int`) compile cleanly.
    let rc = unsafe {
        libc::ioctl(
            owned.as_raw_fd(),
            libc::SIOCGIFHWADDR as libc::Ioctl,
            &mut ifr,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: SIOCGIFHWADDR populates ifr_ifru.ifru_hwaddr.sa_data[0..6].
    let sa_data = unsafe { ifr.ifr_ifru.ifru_hwaddr.sa_data };
    let mut mac = [0u8; 6];
    for (i, b) in mac.iter_mut().enumerate() {
        *b = sa_data[i] as u8;
    }
    Ok(MacAddr(mac))
}
