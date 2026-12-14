# Lucy Rust Architecture & Decision Records

This document captures the architectural decisions (ADRs), domain glossary, and module boundaries for the pure-Rust rewrite of `lucy`, following the `rust-anything` migration methodology and hardened against all defects identified during the codebase and security audits.

## Architectural Decision Records (ADRs)

### ADR-001: Native Linux `AF_PACKET` (`SOCK_RAW`) + Tokio `AsyncFd` instead of `libpcap`
- **Status**: Accepted
- **Context**: The Go implementation linked `libpcap` via CGO (`gopacket/pcap`), allocating two separate promiscuous pcap handles per connection (leaking 8–16 MiB ring buffers and blocking `BlockForever` threads on every reconnect) and requiring `libpcap-dev` C headers to compile.
- **Decision**: Implement the Linux raw packet engine directly on `AF_PACKET` (`SOCK_RAW`) with classic kernel BPF (`SO_ATTACH_FILTER`), `PACKET_OUTGOING` suppression, and Tokio `AsyncFd` non-blocking I/O. Provide a clean `PacketTransport` trait with a UDP backend (`raw_udp`) for unprivileged/cross-platform testing and non-Linux hosts.
- **Consequences**: Zero C dependencies on Linux, instant cancellation on shutdown/reconnect, zero leaked FDs or threads, and direct buffer reuse without heap-per-packet double copying.

### ADR-002: Stateful Per-Peer TCP Flow Tracking & 3-Way Handshake
- **Status**: Accepted
- **Context**: Legacy `lucy` forged stateless TCP headers with fixed `Seq` strides (`counter << 7`), non-monotonic `TSecr`, static `IPv4 ID = 0`, `DSCP = 46`, and no TCP handshake. Strict stateful NAT/firewalls (`nf_conntrack`) dropped packets as `INVALID` under packet loss/reordering, and DPI trivially fingerprinted the traffic.
- **Decision**: Maintain per-peer `TcpFlowState` with CSPRNG ISNs, automatic `SYN` -> `SYN+ACK` -> `ACK` 3-way handshake with `WindowScale = 8` (16 MiB conntrack window), payload-accurate monotonic `seq`/`ack`, RFC 7323 monotonic `TSval`/`TSecr`, and incrementing per-flow IPv4 IDs.
- **Consequences**: Passes through strict stateful NAT and conntrack firewalls (`nf_conntrack_tcp_loose=0`) cleanly, even under heavy packet loss and reordering.

### ADR-003: Authenticated `SessionId` & AEAD-Only Default Cryptography
- **Status**: Accepted
- **Context**: Legacy `lucy` defaulted to malleable AES-256-CFB with a static PBKDF2 salt `"lucy"`, allowed broken ciphers (`xor`, `3des`, `tea`), and keyed server KCP sessions by `src_ip:src_port` (causing stealth mode session splintering and NAT rebinding failures).
- **Decision**: Use HKDF-SHA256 + PBKDF2-HMAC-SHA256 key derivation with per-session, direction-separated AEAD keys (`aes-256-gcm`, `aes-128-gcm`, `chacha20-poly1305`; explicit `none` allowed only for trusted benchmarks), 12-byte nonces (`4B derived salt || 8B monotonic seq`), 2048-packet sliding anti-replay window, and authenticated `SessionId` demultiplexing.
- **Consequences**: Eliminates malleability, replay attacks, stealth session splintering, and enables seamless NAT port/IP migration after AEAD verification.

### ADR-004: Priority-Aware Stream Multiplexer (`mux`) with True Half-Close
- **Status**: Accepted
- **Context**: Legacy `smux` suffered from keepalive starvation under bulk transfers (triggering 30s disconnects), broken cross-stream backpressure, and asymmetric deadlines that killed entire sessions.
- **Decision**: Implement a priority-aware v2 stream multiplexer where `PING`/`PONG`/`WINDOW_UPDATE`/`SYN`/`FIN`/`RST` control frames strictly preempt `DATA` frames, with per-stream and session-level credit flow control, fair round-robin stream scheduling, and independent write-side `FIN` half-close.
- **Consequences**: Zero keepalive starvation under saturation, zero cross-stream interference, and clean TCP half-close semantics.

### ADR-005: Fault-Tolerant, Zero-HoL Multi-Stream Bonding (`bond`)
- **Status**: Accepted
- **Context**: Legacy bonding held a global mutex across blocking writes, split 6B header + payload into 2 writes, panicked on invalid `BondTotal`/`BondIndex`, leaked pending bonds, OOM'd on unbounded reorder maps, truncated transfers on single-stream errors, and deadlocked on EOF.
- **Decision**: Scope 64-bit CSPRNG `bond_id`s per authenticated session with TTL reaping, validate all indices strictly, use per-stream bounded async queues with adaptive ready-stream dispatch, atomic single-buffer `[8B seq | 2B len | payload]` frames, bounded reorder window with backpressure, chunk re-dispatch failover on single-stream failure, and explicit `EOF(final_seq)` completion.
- **Consequences**: Eliminates panics, OOMs, HoL blocking, data corruption, and deadlocks; bonded downloads survive single-stream drops transparently.

### ADR-006: Length-Framed UDP Tunneling & Full RFC 1928 SOCKS5 UDP Associate
- **Status**: Accepted
- **Context**: Legacy `lucy` wrote raw UDP datagrams into a stream without framing (causing coalescing/splitting corruption and 4KB silent truncation), used a hard 8s RX-only timeout, ran UDP forwarding single-threaded, and left SOCKS5 `UDPHandle` unwired dead code.
- **Decision**: Frame every tunneled UDP datagram as `[u16 BE len][payload]` (up to 65,507 B), track sliding bidirectional idle timeouts (default 60s), isolate sessions with generation IDs in a concurrent map, and implement full RFC 1928 `UDP_ASSOCIATE` bound to the TCP control lifecycle.
- **Consequences**: Exact datagram preservation, no truncation, high concurrency, and working SOCKS5 UDP proxying.

## Domain Glossary

| Term | Rust Module / Type | Description |
|---|---|---|
| Raw Packet Engine | `transport::raw_linux::LinuxRawTransport` | `AF_PACKET` + BPF socket with Tokio `AsyncFd` |
| TCP Flow State | `transport::packet::TcpFlowState` | Per-peer stateful TCP header & handshake tracker |
| Session Cipher | `crypto::PacketCipher` | Per-session AEAD + direction-separated keys + anti-replay |
| FEC Codec | `crypto::fec::{FecEncoder, FecDecoder}` | Bounded Reed-Solomon erasure coding over tunnel packets |
| KCP Session | `transport::kcp_session::KcpSession` | Async KCP reliable byte stream keyed by authenticated `SessionId` |
| Stream Mux | `transport::mux::{MuxSession, MuxStream}` | Priority-aware credit-flow-controlled stream multiplexer |
| Bond Writer/Reader | `bond::{BondWriter, BondReader}` | Multi-stream adaptive distributor & bounded in-order reassembler |
| Client Pool | `client::TunnelClient` | Parallel KCP+Mux pool with fast health checks & instant failover |
| Server Daemon | `server::TunnelServer` | Accepting tunnel server with per-session limits & egress ACLs |
