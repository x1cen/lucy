use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

use rand::Rng;

use crate::config::{MacAddr, TcpFlags};

pub const ETH_HDR_LEN: usize = 14;
pub const IPV4_HDR_LEN: usize = 20;
pub const IPV6_HDR_LEN: usize = 40;
pub const TCP_BASE_HDR_LEN: usize = 20;
/// Standard non-SYN TCP header: 20B base + 12B options (NOP, NOP, Timestamps[10]).
pub const TCP_TS_HDR_LEN: usize = 32;
/// SYN/SYN-ACK TCP header: 20B base + 20B options (MSS[4], SACK[2], TS[10], NOP[1], WScale[3]).
pub const TCP_SYN_HDR_LEN: usize = 40;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_IPV6: u16 = 0x86DD;
pub const ETHERTYPE_VLAN: u16 = 0x8100;
pub const IPPROTO_TCP: u8 = 6;

/// Parsed incoming TCP-over-Ethernet packet.
#[derive(Debug)]
pub struct ParsedTcpPacket<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub ts_val: Option<u32>,
    pub payload: &'a [u8],
}

/// Per-peer stateful TCP flow tracker.
/// Maintains RFC-compliant monotonic sequence numbers, peer ACK tracking,
/// monotonic RFC 7323 Timestamps, and incrementing IPv4 IDs so strict stateful
/// NAT/firewalls (`nf_conntrack`) keep flows cleanly in `ESTABLISHED` state.
#[derive(Debug, Clone)]
pub struct TcpFlowState {
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    pub peer_ts_val: u32,
    pub ipv4_id: u16,
    pub established: bool,
    pub epoch: Instant,
    pub last_seen: Instant,
}

impl TcpFlowState {
    pub fn new_client() -> Self {
        let mut rng = rand::thread_rng();
        let now = Instant::now();
        Self {
            snd_nxt: rng.r#gen::<u32>(),
            rcv_nxt: 0,
            peer_ts_val: 0,
            ipv4_id: rng.r#gen::<u16>(),
            established: false,
            epoch: now,
            last_seen: now,
        }
    }

    pub fn new_server_from_rx(
        rx_seq: u32,
        rx_len: usize,
        is_syn: bool,
        ts_val: Option<u32>,
    ) -> Self {
        let mut rng = rand::thread_rng();
        let now = Instant::now();
        let advance = (rx_len as u32).wrapping_add(u32::from(is_syn));
        Self {
            snd_nxt: rng.r#gen::<u32>(),
            rcv_nxt: rx_seq.wrapping_add(advance),
            peer_ts_val: ts_val.unwrap_or(0),
            ipv4_id: rng.r#gen::<u16>(),
            established: !is_syn,
            epoch: now,
            last_seen: now,
        }
    }

    /// Monotonic millisecond timestamp for RFC 7323 `TSval`.
    pub fn ts_val_now(&self) -> u32 {
        let ms = self.epoch.elapsed().as_millis() as u32;
        ms.wrapping_add(1_000_000)
    }

    /// Update receiver state on an incoming packet (modular wrapping comparison).
    pub fn observe_rx(&mut self, rx_seq: u32, rx_len: usize, is_syn: bool, ts_val: Option<u32>) {
        self.last_seen = Instant::now();
        let end = rx_seq.wrapping_add((rx_len as u32).wrapping_add(u32::from(is_syn)));
        if self.rcv_nxt == 0 || (end.wrapping_sub(self.rcv_nxt) as i32) > 0 {
            self.rcv_nxt = end;
        }
        if let Some(ts) = ts_val {
            // Keep TSval monotonically non-decreasing (RFC 7323)
            if self.peer_ts_val == 0 || (ts.wrapping_sub(self.peer_ts_val) as i32) > 0 {
                self.peer_ts_val = ts;
            }
        }
    }

    /// Allocate `(seq, ack, ipv4_id, ts_val, ts_ecr)` for the next outgoing packet and advance `snd_nxt`.
    pub fn next_tx(&mut self, payload_len: usize, is_syn: bool) -> (u32, u32, u16, u32, u32) {
        let seq = self.snd_nxt;
        let advance = (payload_len as u32).wrapping_add(u32::from(is_syn));
        self.snd_nxt = self.snd_nxt.wrapping_add(advance);
        self.ipv4_id = self.ipv4_id.wrapping_add(1);
        let ts_val = self.ts_val_now();
        let ts_ecr = self.peer_ts_val;
        (seq, self.rcv_nxt, self.ipv4_id, ts_val, ts_ecr)
    }
}

/// Parameters for crafting an Ethernet + IP + TCP frame.
pub struct CraftParams<'a> {
    pub src_mac: MacAddr,
    pub dst_mac: MacAddr,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub ipv4_id: u16,
    pub ts_val: u32,
    pub ts_ecr: u32,
    pub payload: &'a [u8],
}

/// Build a complete Ethernet + IPv4/IPv6 + TCP packet into `out` (reusing allocation).
pub fn craft_tcp_frame(params: &CraftParams<'_>, out: &mut Vec<u8>) -> Result<(), &'static str> {
    out.clear();
    let is_syn = params.flags.is_syn();
    let tcp_hdr_len = if is_syn {
        TCP_SYN_HDR_LEN
    } else {
        TCP_TS_HDR_LEN
    };
    let tcp_total_len = tcp_hdr_len + params.payload.len();
    if tcp_total_len > 65500 {
        return Err("TCP payload too large");
    }

    match (params.src_ip, params.dst_ip) {
        (IpAddr::V4(src4), IpAddr::V4(dst4)) => {
            let ip_total_len = IPV4_HDR_LEN + tcp_total_len;
            if ip_total_len > u16::MAX as usize {
                return Err("IPv4 packet exceeds 65535 bytes");
            }
            let total = ETH_HDR_LEN + ip_total_len;
            out.resize(total, 0);

            // Ethernet header [0..14]
            out[0..6].copy_from_slice(&params.dst_mac.0);
            out[6..12].copy_from_slice(&params.src_mac.0);
            out[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

            // IPv4 header [14..34]
            let ip = &mut out[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN];
            ip[0] = 0x45; // Version 4, IHL 5
            ip[1] = 0x00; // Standard DSCP/ECN (no suspicious EF fingerprint)
            ip[2..4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
            ip[4..6].copy_from_slice(&params.ipv4_id.to_be_bytes());
            ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
            ip[8] = 64; // TTL
            ip[9] = IPPROTO_TCP;
            ip[10..12].copy_from_slice(&[0, 0]);
            ip[12..16].copy_from_slice(&src4.octets());
            ip[16..20].copy_from_slice(&dst4.octets());
            let ip_csum = ipv4_header_checksum(ip);
            ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            // TCP header + payload [34..]
            let tcp_off = ETH_HDR_LEN + IPV4_HDR_LEN;
            write_tcp_segment(params, &mut out[tcp_off..], tcp_hdr_len);

            let tcp_csum = tcp_checksum_v4(src4, dst4, &out[tcp_off..]);
            out[tcp_off + 16..tcp_off + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            Ok(())
        }
        (IpAddr::V6(src6), IpAddr::V6(dst6)) => {
            if tcp_total_len > u16::MAX as usize {
                return Err("IPv6 payload exceeds 65535 bytes");
            }
            let total = ETH_HDR_LEN + IPV6_HDR_LEN + tcp_total_len;
            out.resize(total, 0);

            // Ethernet header [0..14]
            out[0..6].copy_from_slice(&params.dst_mac.0);
            out[6..12].copy_from_slice(&params.src_mac.0);
            out[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

            // IPv6 header [14..54]
            let ip6 = &mut out[ETH_HDR_LEN..ETH_HDR_LEN + IPV6_HDR_LEN];
            ip6[0] = 0x60; // Version 6, TC=0, FlowLabel=0
            ip6[1] = 0x00;
            ip6[2] = 0x00;
            ip6[3] = 0x00;
            ip6[4..6].copy_from_slice(&(tcp_total_len as u16).to_be_bytes());
            ip6[6] = IPPROTO_TCP;
            ip6[7] = 64; // Hop Limit
            ip6[8..24].copy_from_slice(&src6.octets());
            ip6[24..40].copy_from_slice(&dst6.octets());

            // TCP header + payload [54..]
            let tcp_off = ETH_HDR_LEN + IPV6_HDR_LEN;
            write_tcp_segment(params, &mut out[tcp_off..], tcp_hdr_len);

            let tcp_csum = tcp_checksum_v6(src6, dst6, &out[tcp_off..]);
            out[tcp_off + 16..tcp_off + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            Ok(())
        }
        _ => Err("source and destination IP address families do not match"),
    }
}

fn write_tcp_segment(params: &CraftParams<'_>, tcp: &mut [u8], tcp_hdr_len: usize) {
    tcp[0..2].copy_from_slice(&params.src_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&params.dst_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&params.seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&params.ack.to_be_bytes());
    let data_off = ((tcp_hdr_len / 4) as u8) << 4;
    tcp[12] = data_off | u8::from(params.flags.ns());
    tcp[13] = params.flags.low_byte();
    // Window = 65535 (with WScale=8 negotiated in SYN -> 16 MiB conntrack window!)
    tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
    tcp[16..18].copy_from_slice(&[0, 0]); // Checksum filled by caller
    tcp[18..20].copy_from_slice(&[0, 0]); // Urgent pointer

    if params.flags.is_syn() {
        // 20 bytes of standard Linux-like SYN options:
        // MSS(1460) [4] + SACKPermitted [2] + Timestamps [10] + NOP [1] + WindowScale(8) [3]
        tcp[20..24].copy_from_slice(&[0x02, 0x04, 0x05, 0xB4]);
        tcp[24..26].copy_from_slice(&[0x04, 0x02]);
        tcp[26..28].copy_from_slice(&[0x08, 0x0A]);
        tcp[28..32].copy_from_slice(&params.ts_val.to_be_bytes());
        let ecr = if params.flags.is_ack() {
            params.ts_ecr
        } else {
            0
        };
        tcp[32..36].copy_from_slice(&ecr.to_be_bytes());
        tcp[36] = 0x01; // NOP
        tcp[37..40].copy_from_slice(&[0x03, 0x03, 0x08]); // Window Scale shift = 8
    } else {
        // 12 bytes of standard TCP options: NOP, NOP, Timestamps(10)
        tcp[20] = 0x01;
        tcp[21] = 0x01;
        tcp[22] = 0x08;
        tcp[23] = 0x0A;
        tcp[24..28].copy_from_slice(&params.ts_val.to_be_bytes());
        tcp[28..32].copy_from_slice(&params.ts_ecr.to_be_bytes());
    }

    if !params.payload.is_empty() {
        tcp[tcp_hdr_len..tcp_hdr_len + params.payload.len()].copy_from_slice(params.payload);
    }
}

/// Zero-copy parser for Ethernet (including single 802.1Q VLAN tag) + IPv4/IPv6 + TCP frames.
pub fn parse_tcp_frame(frame: &[u8]) -> Option<ParsedTcpPacket<'_>> {
    if frame.len() < ETH_HDR_LEN {
        return None;
    }
    let mut offset = ETH_HDR_LEN;
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);

    // Handle optional 802.1Q VLAN tag
    if ethertype == ETHERTYPE_VLAN {
        if frame.len() < offset + 4 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
        offset += 4;
    }

    let (src_ip, dst_ip, tcp_slice) = match ethertype {
        ETHERTYPE_IPV4 => {
            if frame.len() < offset + IPV4_HDR_LEN {
                return None;
            }
            let ip = &frame[offset..];
            if (ip[0] >> 4) != 4 {
                return None;
            }
            let ihl = ((ip[0] & 0x0F) as usize) * 4;
            if ihl < IPV4_HDR_LEN || ip.len() < ihl {
                return None;
            }
            if ip[9] != IPPROTO_TCP {
                return None;
            }
            // Reject fragmented IPv4 packets (MF=1 or non-zero fragment offset)
            let frag = u16::from_be_bytes([ip[6], ip[7]]) & 0x3FFF;
            if frag != 0 {
                return None;
            }
            let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
            if total_len < ihl || total_len > ip.len() {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));
            (src, dst, &ip[ihl..total_len])
        }
        ETHERTYPE_IPV6 => {
            if frame.len() < offset + IPV6_HDR_LEN {
                return None;
            }
            let ip6 = &frame[offset..];
            if (ip6[0] >> 4) != 6 {
                return None;
            }
            if ip6[6] != IPPROTO_TCP {
                return None;
            }
            let payload_len = u16::from_be_bytes([ip6[4], ip6[5]]) as usize;
            if IPV6_HDR_LEN + payload_len > ip6.len() {
                return None;
            }
            let src_bytes: [u8; 16] = ip6[8..24].try_into().ok()?;
            let dst_bytes: [u8; 16] = ip6[24..40].try_into().ok()?;
            (
                IpAddr::V6(Ipv6Addr::from(src_bytes)),
                IpAddr::V6(Ipv6Addr::from(dst_bytes)),
                &ip6[IPV6_HDR_LEN..IPV6_HDR_LEN + payload_len],
            )
        }
        _ => return None,
    };

    if tcp_slice.len() < TCP_BASE_HDR_LEN {
        return None;
    }
    let data_off = ((tcp_slice[12] >> 4) as usize) * 4;
    if data_off < TCP_BASE_HDR_LEN || data_off > tcp_slice.len() {
        return None;
    }

    let src_port = u16::from_be_bytes([tcp_slice[0], tcp_slice[1]]);
    let dst_port = u16::from_be_bytes([tcp_slice[2], tcp_slice[3]]);
    let seq = u32::from_be_bytes([tcp_slice[4], tcp_slice[5], tcp_slice[6], tcp_slice[7]]);
    let ack = u32::from_be_bytes([tcp_slice[8], tcp_slice[9], tcp_slice[10], tcp_slice[11]]);
    let flag_bits = u16::from(tcp_slice[13]) | (u16::from(tcp_slice[12] & 0x01) << 8);
    let flags = TcpFlags::from_bits(flag_bits);
    let ts_val = parse_tcp_tsval(&tcp_slice[TCP_BASE_HDR_LEN..data_off]);
    let payload = &tcp_slice[data_off..];

    Some(ParsedTcpPacket {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        ts_val,
        payload,
    })
}

fn parse_tcp_tsval(opts: &[u8]) -> Option<u32> {
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,  // End of options
            1 => i += 1, // NOP
            kind => {
                if i + 1 >= opts.len() {
                    break;
                }
                let len = opts[i + 1] as usize;
                if len < 2 || i + len > opts.len() {
                    break;
                }
                if kind == 8 && len == 10 {
                    return Some(u32::from_be_bytes([
                        opts[i + 2],
                        opts[i + 3],
                        opts[i + 4],
                        opts[i + 5],
                    ]));
                }
                i += len;
            }
        }
    }
    None
}

pub fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let sum = ones_complement_sum(hdr, 0);
    fold_checksum(sum)
}

pub fn tcp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, tcp_segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    let s = src.octets();
    let d = dst.octets();
    sum += u32::from(u16::from_be_bytes([s[0], s[1]]));
    sum += u32::from(u16::from_be_bytes([s[2], s[3]]));
    sum += u32::from(u16::from_be_bytes([d[0], d[1]]));
    sum += u32::from(u16::from_be_bytes([d[2], d[3]]));
    sum += u32::from(IPPROTO_TCP);
    sum += tcp_segment.len() as u32;
    sum = ones_complement_sum(tcp_segment, sum);
    fold_checksum(sum)
}

pub fn tcp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, tcp_segment: &[u8]) -> u16 {
    let mut sum = ones_complement_sum(&src.octets(), 0);
    sum = ones_complement_sum(&dst.octets(), sum);
    let len_bytes = (tcp_segment.len() as u32).to_be_bytes();
    sum = ones_complement_sum(&len_bytes, sum);
    sum += u32::from(IPPROTO_TCP);
    sum = ones_complement_sum(tcp_segment, sum);
    fold_checksum(sum)
}

#[inline]
fn ones_complement_sum(data: &[u8], mut sum: u32) -> u32 {
    let (chunks, rem) = data.as_chunks::<2>();
    for &c in chunks {
        sum += u32::from(u16::from_be_bytes(c));
    }
    if let Some(&b) = rem.first() {
        sum += u32::from(b) << 8;
    }
    sum
}

#[inline]
fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Normalize peer SocketAddr (converting IPv4-mapped IPv6 addresses to pure IPv4).
pub fn normalize_peer(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => {
            if let Some(v4) = v6.ip().to_ipv4_mapped() {
                SocketAddr::V4(std::net::SocketAddrV4::new(v4, v6.port()))
            } else {
                addr
            }
        }
        SocketAddr::V4(_) => addr,
    }
}
