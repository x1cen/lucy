use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use crate::metrics::Metrics;
use crate::transport::PortLease;

/// Standard UDP packet transport backend (for unprivileged testing & cross-platform fallback).
pub struct UdpTransport {
    socket: UdpSocket,
    local_addr: SocketAddr,
    _lease: PortLease,
    metrics: Arc<Metrics>,
}

impl UdpTransport {
    pub async fn open(
        bind_ip: IpAddr,
        lease: PortLease,
        sockbuf: usize,
        metrics: Arc<Metrics>,
    ) -> io::Result<Self> {
        let domain = match bind_ip {
            IpAddr::V4(_) => Domain::IPV4,
            IpAddr::V6(_) => Domain::IPV6,
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        let _ = sock.set_recv_buffer_size(sockbuf);
        let _ = sock.set_send_buffer_size(sockbuf);
        sock.set_nonblocking(true)?;

        let bind_addr = SocketAddr::new(bind_ip, lease.port());
        sock.bind(&bind_addr.into())?;

        let std_sock: std::net::UdpSocket = sock.into();
        let socket = UdpSocket::from_std(std_sock)?;
        let local_addr = socket.local_addr()?;

        Ok(Self {
            socket,
            local_addr,
            _lease: lease,
            metrics,
        })
    }

    pub fn local_port(&self) -> u16 {
        self.local_addr.port()
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let (n, peer) = self.socket.recv_from(buf).await?;
        self.metrics.packets_rx.fetch_add(1, Ordering::Relaxed);
        self.metrics.bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
        Ok((n, peer))
    }

    pub async fn send_to(&self, payload: &[u8], remote: SocketAddr) -> io::Result<usize> {
        let n = self.socket.send_to(payload, remote).await?;
        self.metrics.packets_tx.fetch_add(1, Ordering::Relaxed);
        self.metrics.bytes_tx.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}
