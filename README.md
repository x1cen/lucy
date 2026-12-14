# lucy

A high-performance bidirectional packet-level proxy written in pure Rust that tunnels traffic over KCP inside stateful crafted raw TCP packets. Built for maximum throughput and reliability with AEAD encryption, priority-aware multiplexing, fault-tolerant multi-stream bonding, full SOCKS5 (TCP + UDP), port forwarding, and stealth routing.

## How It Works

`lucy` operates at the packet level on Linux using native **`AF_PACKET` (`SOCK_RAW`) + kernel BPF** (zero `libpcap` C dependencies) to craft stateful TCP/IPv4/IPv6 packets carrying AEAD-authenticated KCP payloads. A real 3-way TCP handshake (`SYN` -> `SYN+ACK` -> `ACK`) with `WindowScale = 8`, payload-accurate monotonic sequence numbers, and RFC 7323 timestamps ensures clean passage through strict stateful NAT and conntrack firewalls.

```
┌─────────┐    stateful raw TCP packets (AEAD + KCP)    ┌─────────┐
│  Client │ ─────────────────────────────────────────── │  Server │
│         │    AF_PACKET + BPF ← Ethernet → AF_PACKET   │         │
└────┬────┘                                             └────┬────┘
     │                                                       │
  SOCKS5 (TCP+UDP) / Forward                        Dials target hosts
  (local listeners)                                 (TCP / framed UDP)
```

## Key Features

- **Zero C Dependencies on Linux**: Native `AF_PACKET` (`SOCK_RAW`) with classic kernel BPF filtering and Tokio `AsyncFd` non-blocking I/O.
- **Stateful NAT & Firewall Friendly**: Automatic TCP 3-way handshake, monotonic `seq`/`ack`/`TSval`/`TSecr`, `WindowScale=8` (16 MiB conntrack window), and authenticated `SessionId` roaming across NAT rebinds.
- **Authenticated Encryption (AEAD)**: `aes-256-gcm` (default), `aes-128-gcm`, `chacha20-poly1305` (with HKDF-SHA256 direction-separated session keys, monotonic 12-byte nonces, and 2048-packet sliding anti-replay protection), plus optional Reed-Solomon FEC.
- **Priority-Aware Multiplexer**: Control frames (`PING`/`PONG`/`WINDOW_UPDATE`/`SYN`/`FIN`/`RST`) strictly preempt bulk `DATA` frames — eliminating keepalive starvation under heavy load — with per-stream credit flow control and true TCP half-close.
- **Fault-Tolerant Multi-Stream Bonding**: Zero-HoL per-stream async dispatch, bounded reorder window, automatic chunk re-dispatch failover on single-stream drop, and verified `EOF(final_seq)` completion.
- **Full SOCKS5 & Port Forwarding**: RFC 1928 TCP `CONNECT` + `UDP ASSOCIATE`, constant-time auth with bounded auto-evicting rate limiting, and non-blocking length-framed UDP forwarding.

## Requirements

- Linux (primary, native `AF_PACKET` — no `libpcap-dev` needed)
- `CAP_NET_RAW` / root privileges for raw transport (`transport.backend: raw`), or unprivileged mode with `transport.backend: udp`
- Rust 1.85+ (for building from source)

## Installation

```bash
git clone https://github.com/x1cen/lucy.git
cd lucy
cargo build --release
```

The release binary is produced at `target/release/lucy`.

## Commands

| Command | Description |
|---|---|
| `lucy run [-c config.yaml]` | Start client or server from YAML configuration |
| `lucy dump [-c server.yaml]` | Capture and hex-dump incoming raw TCP payloads (server config) |
| `lucy ping [-c client.yaml] [--payload PING]` | Send a single crafted raw TCP test packet (client config) |
| `lucy secret` | Generate a cryptographically secure 256-bit hex key for `transport.kcp.key` |
| `lucy iface` | List available network interfaces with MAC and IPv4/IPv6 CIDR addresses |
| `lucy wizard [-o config.yaml]` | Interactive configuration generator (writes mode `0600`) |
| `lucy monitor [-c]` | Launch `glances` (or `iftop` with `-c`) from trusted system paths |
| `lucy version` | Print build version, commit, Rust compiler, and target |

## Configuration

See the ready-to-use profiles in [`example/`](example/):
- `example/client.yaml.example` & `example/server.yaml.example` — Normal (AES-256-GCM, 1 conn)
- `example/client-balanced.yaml.example` & `example/server-balanced.yaml.example` — Balanced (AES-128-GCM, 4 conns, 2-stream bonding)
- `example/client-highspeed.yaml.example` & `example/server-highspeed.yaml.example` — High-Speed (ChaCha20-Poly1305, 16 conns, 4-stream bonding)

### Key Parameters

- `transport.backend`: `"raw"` (default, Linux `AF_PACKET`) or `"udp"` (standard UDP socket).
- `transport.kcp.mode`: `"normal"`, `"fast"`, `"fast2"`, `"fast3"`, or `"manual"`.
- `transport.kcp.block`: `"aes-256-gcm"` (default; alias `"aes"`), `"aes-128-gcm"` (alias `"aes-128"`), `"chacha20-poly1305"`, or `"none"`.
- `transport.kcp.dshard` / `pshard`: Optional Reed-Solomon FEC data & parity shards (`dshard + pshard <= 255`).
- `socks5[].streams`: Multi-stream bonding count (`1..=32`, default `1`).
- `security.max_streams_per_conn`: Per-session concurrent stream cap on server (default `512`).
- `security.allow_private_targets`: Set `false` on public servers to block SSRF to loopback/RFC1918/link-local/metadata IPs (default `true`).
- `security.allow_stealth`: Allow/disallow client-requested stealth IP spoofing on server (default `true`).

## Linux Firewall Setup

Because `raw` mode bypasses the kernel TCP stack, configure `iptables` so the host kernel does not emit TCP `RST` packets for `lucy`'s tunnel port:

### Server (listen port `9999`)

```bash
sudo iptables -t raw -A PREROUTING -p tcp --dport 9999 -j NOTRACK
sudo iptables -t raw -A OUTPUT -p tcp --sport 9999 -j NOTRACK
sudo iptables -t mangle -A OUTPUT -p tcp --sport 9999 --tcp-flags RST RST -j DROP
```

### Client (when connecting to server port `9999`, especially behind stateful NAT)

```bash
sudo iptables -t raw -A PREROUTING -p tcp --sport 9999 -j NOTRACK
sudo iptables -t raw -A OUTPUT -p tcp --dport 9999 -j NOTRACK
sudo iptables -t mangle -A OUTPUT -p tcp --dport 9999 --tcp-flags RST RST -j DROP
```

## Documentation

- [Architecture & Decision Records](docs/ARCHITECTURE.md)
- [Security Audit & Threat Model](docs/SECURITY-AUDIT.md)

## License

MIT — Copyright (c) 2026 x1cen
