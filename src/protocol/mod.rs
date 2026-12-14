use std::net::IpAddr;

use bytes::{Buf, BytesMut};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::{MAX_BOND_STREAMS, TcpFlags};

pub const MAX_HOST_LEN: usize = 255;
pub const MAX_TCP_FLAGS_COUNT: usize = 64;
pub const MAX_STEALTH_IPS: usize = 255;
pub const MAX_UDP_DATAGRAM_LEN: usize = 65507;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MsgType {
    Ping = 0x01,
    Pong = 0x02,
    TcpFlags = 0x03,
    Tcp = 0x04,
    Udp = 0x05,
    Stealth = 0x06,
    Multi = 0x07,
}

impl TryFrom<u8> for MsgType {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::Ping),
            0x02 => Ok(Self::Pong),
            0x03 => Ok(Self::TcpFlags),
            0x04 => Ok(Self::Tcp),
            0x05 => Ok(Self::Udp),
            0x06 => Ok(Self::Stealth),
            0x07 => Ok(Self::Multi),
            other => Err(ProtocolError::UnknownType(other)),
        }
    }
}

/// 1-byte server status response for handshake/connect messages (aligned with RFC 1928).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ConnectStatus {
    Ok = 0x00,
    GeneralFailure = 0x01,
    NotAllowed = 0x02,
    NetworkUnreachable = 0x03,
    HostUnreachable = 0x04,
    ConnectionRefused = 0x05,
    InvalidRequest = 0x07,
}

impl From<u8> for ConnectStatus {
    fn from(value: u8) -> Self {
        match value {
            0x00 => Self::Ok,
            0x02 => Self::NotAllowed,
            0x03 => Self::NetworkUnreachable,
            0x04 => Self::HostUnreachable,
            0x05 => Self::ConnectionRefused,
            0x07 => Self::InvalidRequest,
            _ => Self::GeneralFailure,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetAddr {
    pub host: String,
    pub port: u16,
}

impl TargetAddr {
    pub fn new(host: impl Into<String>, port: u16) -> Result<Self, ProtocolError> {
        let host = host.into();
        if host.is_empty() || host.len() > MAX_HOST_LEN {
            return Err(ProtocolError::InvalidHostLength(host.len()));
        }
        if port == 0 {
            return Err(ProtocolError::InvalidPort);
        }
        Ok(Self { host, port })
    }

    pub fn to_socket_string(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtoMessage {
    Ping,
    Pong,
    TcpFlags(Vec<TcpFlags>),
    Tcp(TargetAddr),
    Udp(TargetAddr),
    Stealth {
        decoy_sources: Vec<IpAddr>,
        real_ip: Option<IpAddr>,
        decoy_responses: Vec<IpAddr>,
    },
    Multi {
        bond_id: u64,
        bond_total: u8,
        bond_index: u8,
        target: TargetAddr,
    },
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unknown protocol message type: 0x{0:02x}")]
    UnknownType(u8),
    #[error("invalid host length: {0}")]
    InvalidHostLength(usize),
    #[error("invalid UTF-8 in target host")]
    InvalidHostUtf8,
    #[error("invalid target port (must be 1..=65535)")]
    InvalidPort,
    #[error("invalid TCP flags count: {0}")]
    InvalidFlagsCount(usize),
    #[error("invalid IP address byte length: {0} (expected 4 or 16)")]
    InvalidIpLength(usize),
    #[error("too many stealth IPs: {0}")]
    TooManyStealthIps(usize),
    #[error("invalid bond parameters: total={total}, index={index}")]
    InvalidBondParams { total: u8, index: u8 },
    #[error("UDP datagram too large: {0} bytes")]
    DatagramTooLarge(usize),
}

impl ProtoMessage {
    /// Encode into a single contiguous buffer to avoid fragmented mux frames.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut buf = Vec::with_capacity(64);
        match self {
            ProtoMessage::Ping => buf.push(MsgType::Ping as u8),
            ProtoMessage::Pong => buf.push(MsgType::Pong as u8),
            ProtoMessage::TcpFlags(flags) => {
                if flags.is_empty() || flags.len() > MAX_TCP_FLAGS_COUNT {
                    return Err(ProtocolError::InvalidFlagsCount(flags.len()));
                }
                buf.push(MsgType::TcpFlags as u8);
                buf.push(flags.len() as u8);
                for f in flags {
                    buf.extend_from_slice(&f.to_wire_u16().to_be_bytes());
                }
            }
            ProtoMessage::Tcp(target) => {
                buf.push(MsgType::Tcp as u8);
                encode_target(&mut buf, target)?;
            }
            ProtoMessage::Udp(target) => {
                buf.push(MsgType::Udp as u8);
                encode_target(&mut buf, target)?;
            }
            ProtoMessage::Stealth {
                decoy_sources,
                real_ip,
                decoy_responses,
            } => {
                if decoy_sources.len() > MAX_STEALTH_IPS {
                    return Err(ProtocolError::TooManyStealthIps(decoy_sources.len()));
                }
                if decoy_responses.len() > MAX_STEALTH_IPS {
                    return Err(ProtocolError::TooManyStealthIps(decoy_responses.len()));
                }
                buf.push(MsgType::Stealth as u8);
                buf.push(decoy_sources.len() as u8);
                for ip in decoy_sources {
                    encode_ip(&mut buf, *ip);
                }
                match real_ip {
                    Some(ip) => encode_ip(&mut buf, *ip),
                    None => buf.push(0),
                }
                buf.push(decoy_responses.len() as u8);
                for ip in decoy_responses {
                    encode_ip(&mut buf, *ip);
                }
            }
            ProtoMessage::Multi {
                bond_id,
                bond_total,
                bond_index,
                target,
            } => {
                if *bond_total == 0
                    || (*bond_total as usize) > MAX_BOND_STREAMS
                    || *bond_index >= *bond_total
                {
                    return Err(ProtocolError::InvalidBondParams {
                        total: *bond_total,
                        index: *bond_index,
                    });
                }
                buf.push(MsgType::Multi as u8);
                buf.extend_from_slice(&bond_id.to_be_bytes());
                buf.push(*bond_total);
                buf.push(*bond_index);
                encode_target(&mut buf, target)?;
            }
        }
        Ok(buf)
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, w: &mut W) -> Result<(), ProtocolError> {
        let bytes = self.encode()?;
        w.write_all(&bytes).await?;
        w.flush().await?;
        Ok(())
    }

    pub async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> Result<Self, ProtocolError> {
        let ty = MsgType::try_from(r.read_u8().await?)?;
        match ty {
            MsgType::Ping => Ok(ProtoMessage::Ping),
            MsgType::Pong => Ok(ProtoMessage::Pong),
            MsgType::TcpFlags => {
                let count = r.read_u8().await? as usize;
                if count == 0 || count > MAX_TCP_FLAGS_COUNT {
                    return Err(ProtocolError::InvalidFlagsCount(count));
                }
                let mut flags = Vec::with_capacity(count);
                for _ in 0..count {
                    let bits = r.read_u16().await?;
                    flags.push(TcpFlags::from_bits(bits));
                }
                Ok(ProtoMessage::TcpFlags(flags))
            }
            MsgType::Tcp => Ok(ProtoMessage::Tcp(read_target(r).await?)),
            MsgType::Udp => Ok(ProtoMessage::Udp(read_target(r).await?)),
            MsgType::Stealth => {
                let n_src = r.read_u8().await? as usize;
                let mut decoy_sources = Vec::with_capacity(n_src);
                for _ in 0..n_src {
                    decoy_sources.push(read_ip_required(r).await?);
                }
                let real_ip = read_ip_optional(r).await?;
                let n_resp = r.read_u8().await? as usize;
                let mut decoy_responses = Vec::with_capacity(n_resp);
                for _ in 0..n_resp {
                    decoy_responses.push(read_ip_required(r).await?);
                }
                Ok(ProtoMessage::Stealth {
                    decoy_sources,
                    real_ip,
                    decoy_responses,
                })
            }
            MsgType::Multi => {
                let bond_id = r.read_u64().await?;
                let bond_total = r.read_u8().await?;
                let bond_index = r.read_u8().await?;
                if bond_total == 0
                    || (bond_total as usize) > MAX_BOND_STREAMS
                    || bond_index >= bond_total
                {
                    return Err(ProtocolError::InvalidBondParams {
                        total: bond_total,
                        index: bond_index,
                    });
                }
                let target = read_target(r).await?;
                Ok(ProtoMessage::Multi {
                    bond_id,
                    bond_total,
                    bond_index,
                    target,
                })
            }
        }
    }
}

pub async fn write_status<W: AsyncWrite + Unpin>(
    w: &mut W,
    status: ConnectStatus,
) -> Result<(), ProtocolError> {
    w.write_all(&[status as u8]).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_status<R: AsyncRead + Unpin>(r: &mut R) -> Result<ConnectStatus, ProtocolError> {
    Ok(ConnectStatus::from(r.read_u8().await?))
}

/// Write a length-prefixed UDP datagram over a reliable byte stream (`[u16 BE len][data]`).
pub async fn write_udp_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    data: &[u8],
) -> Result<(), ProtocolError> {
    if data.len() > MAX_UDP_DATAGRAM_LEN {
        return Err(ProtocolError::DatagramTooLarge(data.len()));
    }
    let mut frame = Vec::with_capacity(2 + data.len());
    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(data);
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

/// Cancellation-safe length-prefixed UDP frame reader (`[u16 BE len][datagram]`).
/// Safe to poll inside `tokio::time::timeout` / `tokio::select!` without losing frame alignment!
pub struct UdpFrameReader {
    buf: BytesMut,
}

impl Default for UdpFrameReader {
    fn default() -> Self {
        Self::new()
    }
}

impl UdpFrameReader {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(8192),
        }
    }

    /// Cancellation-safe read of the next complete UDP datagram.
    /// Returns `Ok(None)` on clean EOF at a frame boundary.
    pub async fn next_frame<R: AsyncRead + Unpin>(
        &mut self,
        r: &mut R,
    ) -> Result<Option<Vec<u8>>, ProtocolError> {
        loop {
            if self.buf.len() >= 2 {
                let len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
                if len > MAX_UDP_DATAGRAM_LEN {
                    return Err(ProtocolError::DatagramTooLarge(len));
                }
                if self.buf.len() >= 2 + len {
                    self.buf.advance(2);
                    let frame = self.buf.split_to(len).to_vec();
                    return Ok(Some(frame));
                }
            }
            let n = r.read_buf(&mut self.buf).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(ProtocolError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated UDP frame before EOF",
                )));
            }
        }
    }
}

fn encode_target(buf: &mut Vec<u8>, target: &TargetAddr) -> Result<(), ProtocolError> {
    if target.host.is_empty() || target.host.len() > MAX_HOST_LEN {
        return Err(ProtocolError::InvalidHostLength(target.host.len()));
    }
    if target.port == 0 {
        return Err(ProtocolError::InvalidPort);
    }
    buf.extend_from_slice(&(target.host.len() as u16).to_be_bytes());
    buf.extend_from_slice(target.host.as_bytes());
    buf.extend_from_slice(&target.port.to_be_bytes());
    Ok(())
}

async fn read_target<R: AsyncRead + Unpin>(r: &mut R) -> Result<TargetAddr, ProtocolError> {
    let host_len = r.read_u16().await? as usize;
    if host_len == 0 || host_len > MAX_HOST_LEN {
        return Err(ProtocolError::InvalidHostLength(host_len));
    }
    let mut host_bytes = vec![0u8; host_len];
    r.read_exact(&mut host_bytes).await?;
    let host = String::from_utf8(host_bytes).map_err(|_| ProtocolError::InvalidHostUtf8)?;
    let port = r.read_u16().await?;
    if port == 0 {
        return Err(ProtocolError::InvalidPort);
    }
    Ok(TargetAddr { host, port })
}

fn encode_ip(buf: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            buf.push(4);
            buf.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            buf.push(16);
            buf.extend_from_slice(&v6.octets());
        }
    }
}

async fn read_ip_required<R: AsyncRead + Unpin>(r: &mut R) -> Result<IpAddr, ProtocolError> {
    let len = r.read_u8().await? as usize;
    read_ip_bytes(r, len).await
}

async fn read_ip_optional<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Option<IpAddr>, ProtocolError> {
    let len = r.read_u8().await? as usize;
    if len == 0 {
        return Ok(None);
    }
    Ok(Some(read_ip_bytes(r, len).await?))
}

async fn read_ip_bytes<R: AsyncRead + Unpin>(
    r: &mut R,
    len: usize,
) -> Result<IpAddr, ProtocolError> {
    match len {
        4 => {
            let mut octets = [0u8; 4];
            r.read_exact(&mut octets).await?;
            Ok(IpAddr::V4(octets.into()))
        }
        16 => {
            let mut octets = [0u8; 16];
            r.read_exact(&mut octets).await?;
            Ok(IpAddr::V6(octets.into()))
        }
        other => Err(ProtocolError::InvalidIpLength(other)),
    }
}
