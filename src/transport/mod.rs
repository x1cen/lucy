pub mod kcp_session;
pub mod mux;
pub mod packet;
#[cfg(target_os = "linux")]
pub mod raw_linux;
pub mod raw_udp;

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use rand::Rng;

use crate::config::{Config, MacAddr, TcpFlagCycle, TcpFlags, TransportBackend};
use crate::metrics::Metrics;

/// Globally unique ephemeral port allocator preventing collisions across parallel
/// `lucy` connections on the same host.
pub struct PortAllocator {
    used: Mutex<HashSet<u16>>,
}

impl PortAllocator {
    pub fn global() -> &'static Self {
        static INSTANCE: OnceLock<PortAllocator> = OnceLock::new();
        INSTANCE.get_or_init(|| PortAllocator {
            used: Mutex::new(HashSet::new()),
        })
    }

    /// Allocate a unique random port in `[32768, 60999]` not currently held by
    /// another `lucy` connection or an active local TCP/UDP listener.
    pub fn allocate(&self, bind_ip: IpAddr) -> io::Result<u16> {
        let mut used = self.used.lock();
        let mut rng = rand::thread_rng();
        for _ in 0..4096 {
            let port = rng.gen_range(32768u16..=60999u16);
            if used.contains(&port) {
                continue;
            }
            // Quick non-listening bind probe to ensure no OS TCP socket owns this port.
            if let Ok(sock) = std::net::TcpListener::bind(SocketAddr::new(bind_ip, port)) {
                drop(sock);
                used.insert(port);
                return Ok(port);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "exhausted ephemeral port range 32768..=60999",
        ))
    }

    pub fn release(&self, port: u16) {
        self.used.lock().remove(&port);
    }
}

/// RAII guard releasing an allocated ephemeral port when dropped.
#[derive(Debug)]
pub struct PortLease {
    port: u16,
    owned: bool,
}

impl PortLease {
    pub fn fixed(port: u16) -> Self {
        Self { port, owned: false }
    }

    pub fn ephemeral(bind_ip: IpAddr) -> io::Result<Self> {
        let port = PortAllocator::global().allocate(bind_ip)?;
        Ok(Self { port, owned: true })
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for PortLease {
    fn drop(&mut self) {
        if self.owned {
            PortAllocator::global().release(self.port);
        }
    }
}

/// Per-session stealth routing override.
#[derive(Debug, Clone)]
pub struct SessionStealth {
    pub real_dst_ip: Option<IpAddr>,
    pub decoy_sources: Vec<IpAddr>,
}

/// Unified async packet transport abstraction (`AF_PACKET` raw TCP on Linux, or UDP fallback).
#[derive(Clone)]
pub enum PacketTransport {
    #[cfg(target_os = "linux")]
    LinuxRaw(Arc<raw_linux::LinuxRawTransport>),
    Udp(Arc<raw_udp::UdpTransport>),
}

impl PacketTransport {
    /// Open a transport socket configured from `cfg`.
    /// When `port_override` is `Some(p)`, uses that local port (e.g. client ephemeral port).
    pub async fn open(
        cfg: &Config,
        port_override: Option<PortLease>,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        let lease = match port_override {
            Some(l) => l,
            None => {
                if cfg.network.port != 0 {
                    PortLease::fixed(cfg.network.port)
                } else {
                    let bind_ip = cfg
                        .network
                        .ipv4
                        .map(|(ip, _, _)| IpAddr::V4(ip))
                        .or_else(|| cfg.network.ipv6.map(|(ip, _, _)| IpAddr::V6(ip)))
                        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                    PortLease::ephemeral(bind_ip)?
                }
            }
        };

        match cfg.transport.backend {
            TransportBackend::Raw => {
                #[cfg(target_os = "linux")]
                {
                    let t = raw_linux::LinuxRawTransport::open(
                        &cfg.network.interface,
                        lease,
                        cfg.network.ipv4.map(|(ip, _, mac)| (ip, mac)),
                        cfg.network.ipv6.map(|(ip, _, mac)| (ip, mac)),
                        TcpFlagCycle::new(cfg.network.local_flags.clone()),
                        cfg.network.sockbuf,
                        metrics,
                    )?;
                    Ok(Self::LinuxRaw(Arc::new(t)))
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (&cfg, lease, metrics);
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "native raw transport is currently implemented for Linux AF_PACKET; set transport.backend: udp on non-Linux hosts",
                    ))
                }
            }
            TransportBackend::Udp => {
                let bind_ip = cfg
                    .network
                    .ipv4
                    .map(|(ip, _, _)| IpAddr::V4(ip))
                    .or_else(|| cfg.network.ipv6.map(|(ip, _, _)| IpAddr::V6(ip)))
                    .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
                let t = raw_udp::UdpTransport::open(bind_ip, lease, cfg.network.sockbuf, metrics)
                    .await?;
                Ok(Self::Udp(Arc::new(t)))
            }
        }
    }

    pub fn local_port(&self) -> u16 {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxRaw(t) => t.local_port(),
            Self::Udp(t) => t.local_port(),
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxRaw(t) => t.local_addr(),
            Self::Udp(t) => t.local_addr(),
        }
    }

    /// Perform the stateful TCP 3-way handshake (`SYN` -> `SYN+ACK` -> `ACK`) when running
    /// over raw TCP packets so stateful NAT/firewalls transition cleanly to `ESTABLISHED`.
    /// No-op on UDP transport.
    pub async fn handshake_client(&self, remote: SocketAddr) -> io::Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxRaw(t) => t.handshake_client(remote).await,
            Self::Udp(_) => Ok(()),
        }
    }

    /// Receive the next payload packet from the transport.
    /// Control-only TCP packets (SYN/SYN-ACK/ACK/FIN/RST) are handled internally.
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxRaw(t) => t.recv_from(buf).await,
            Self::Udp(t) => t.recv_from(buf).await,
        }
    }

    /// Send a payload packet to `remote`, applying any per-session TCP flags or stealth overrides.
    pub async fn send_to(
        &self,
        payload: &[u8],
        remote: SocketAddr,
        session_id: Option<u64>,
    ) -> io::Result<usize> {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxRaw(t) => t.send_to(payload, remote, session_id).await,
            Self::Udp(t) => t.send_to(payload, remote).await,
        }
    }

    /// Send a raw single packet (used by `lucy ping`).
    pub async fn send_raw_once(&self, payload: &[u8], remote: SocketAddr) -> io::Result<usize> {
        self.send_to(payload, remote, None).await
    }

    /// Configure custom outgoing TCP flags for a specific authenticated `session_id`.
    pub fn set_session_tcp_flags(&self, session_id: u64, flags: Vec<TcpFlags>) {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxRaw(t) => t.set_session_tcp_flags(session_id, flags),
            Self::Udp(_) => {
                let _ = (session_id, flags);
            }
        }
    }

    /// Configure stealth IP spoofing for a specific authenticated `session_id`.
    pub fn set_session_stealth(&self, session_id: u64, stealth: SessionStealth) {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxRaw(t) => t.set_session_stealth(session_id, stealth),
            Self::Udp(_) => {
                let _ = (session_id, stealth);
            }
        }
    }

    /// Remove per-session state (TCP flags, stealth overrides, flow state) on session teardown.
    pub fn remove_session(&self, session_id: u64, peer: Option<SocketAddr>) {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxRaw(t) => t.remove_session(session_id, peer),
            Self::Udp(_) => {
                let _ = (session_id, peer);
            }
        }
    }

    /// Maximum safe KCP+crypto+FEC payload size that fits within a 1500-byte Ethernet MTU,
    /// budgeting the full 40-byte TCP SYN header so custom `S`/`SA` flags never exceed 1500B.
    pub fn max_payload_len(&self, remote: SocketAddr) -> usize {
        match self {
            #[cfg(target_os = "linux")]
            Self::LinuxRaw(_) => match remote {
                SocketAddr::V4(_) => 1500 - packet::IPV4_HDR_LEN - packet::TCP_SYN_HDR_LEN, // 1440
                SocketAddr::V6(_) => 1500 - packet::IPV6_HDR_LEN - packet::TCP_SYN_HDR_LEN, // 1420
            },
            Self::Udp(_) => match remote {
                SocketAddr::V4(_) => 1472,
                SocketAddr::V6(_) => 1452,
            },
        }
    }

    /// Query hardware MAC address of a Linux network interface.
    #[cfg(target_os = "linux")]
    pub fn interface_mac(name: &str) -> io::Result<MacAddr> {
        raw_linux::get_interface_mac(name)
    }
}
