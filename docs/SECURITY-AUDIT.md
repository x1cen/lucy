# Security Audit & Threat Model (`lucy` v2 Rust Rewrite)

This document records the threat model, trust boundaries, and verified remediations applied during the Rust rewrite, following the `improve` and `security-audit` methodologies.

## Trust Boundaries

1. **Untrusted Network -> Raw Packet Engine (`AF_PACKET` / UDP)**:
   - Arbitrary spoofed, truncated, malformed, fragmented, replayed, or flooded Ethernet/IP/TCP frames arrive on the server listen port.
   - **Controls**: Kernel BPF filters to `dst port == local_port` and drops outbound echoes (`PACKET_OUTGOING`). Zero-copy parser validates all header lengths/bounds without panics. Packets are cryptographically authenticated via AEAD (`SessionCipher::open`) BEFORE creating server KCP sessions or updating peer addresses (roaming). Anti-replay 2048-packet sliding window commits sequence numbers only AFTER AEAD tag verification succeeds.

2. **Authenticated Tunnel Client -> Server Multiplexer & Protocol Handlers**:
   - A semi-trusted or compromised client opens streams and sends `PTCP`, `PUDP`, `PMULTI`, `PTCPF`, or `PSTEALTH` requests.
   - **Controls**:
     - `security.max_streams_per_conn` semaphore caps concurrent streams per session.
     - `security.dial_timeout` enforces strict handshake & dial deadlines (defeating Slowloris semaphore exhaustion).
     - `PMULTI` strictly validates `1 <= bond_total <= 32`, `bond_index < bond_total`, rejects duplicate indices and mismatched targets, scopes `bond_id` with 64-bit CSPRNG, removes completed bonds immediately, and expires incomplete bonds after 10s.
     - `PSTEALTH` validates IP lengths (`4` or `16` only) and address-family consistency, scopes stealth overrides strictly to the caller's `session_id` (preventing cross-client traffic hijacking), and can be disabled via `security.allow_stealth: false`.
     - Egress target filtering (`security.allow_private_targets: false`) classifies resolved binary IPv4/IPv6 addresses (including IPv4-mapped IPv6, loopback, RFC1918, CGNAT, link-local/cloud metadata `169.254.169.254`) and connects strictly to the approved resolved `SocketAddr` (defeating DNS rebinding).

3. **Local / LAN Clients -> SOCKS5 & Port Forwarders**:
   - Potentially untrusted clients connect to SOCKS5 listeners.
   - **Controls**:
     - Per-listener `max_connections` semaphore and 10s handshake timeout prevent FD/task exhaustion.
     - Username/password verification uses constant-time comparison (`subtle::ConstantTimeEq`).
     - Bounded per-IP rate limiter (max 65,536 entries) evicts both expired blocks and stale partial failures, defeating memory DoS.
     - `block_for` must be strictly `> 0`.

4. **Local Operator / Privileged Execution (`wizard`, `monitor`, Config Loader)**:
   - `lucy` often runs with `CAP_NET_RAW` or `sudo`.
   - **Controls**:
     - `monitor` resolves `glances`/`iftop` only in fixed trusted system directories (`/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/usr/local/bin`, `/usr/local/sbin`) and scrubs dangerous environment variables (`PYTHONPATH`, `PYTHONSTARTUP`, `LD_PRELOAD`, `LD_LIBRARY_PATH`).
     - `wizard` serializes YAML via `serde_yaml_ng` (no string-interpolation YAML injection), confirms before overwriting existing files, and creates files atomically with `0600` permissions on Unix.
     - Config loader uses `#[serde(deny_unknown_fields)]` and validates all ranges, address families, cipher allowlists, and cross-field constraints before startup.

## Cryptography Posture

- **KDF**: PBKDF2-HMAC-SHA256 (100,000 iterations) -> HKDF-SHA256 per-session, direction-separated keys (`client->server` and `server->client` use distinct keys and distinct 4-byte nonce salts).
- **Ciphers**: `aes-256-gcm` (default), `aes-128-gcm`, `chacha20-poly1305` (AEAD with 12-byte monotonic nonce and 16-byte tag); explicit `none` emits a startup warning. Legacy unauthenticated/weak ciphers (`xor`, `3des`, `tea`, `xtea`, `blowfish`, `cast5`, `aes-cfb`) are rejected.
- **Secret Hygiene**: `MasterKey` implements `ZeroizeOnDrop`; secrets are never printed in debug formatting or logs.

## Unsafe Code Audit

All `unsafe` blocks are strictly isolated to POSIX/Linux OS syscalls with explicit `// SAFETY:` justifications:
- `src/transport/raw_linux.rs`: `socket(AF_PACKET)`, `setsockopt(SO_RCVBUF/SO_SNDBUF/PACKET_IGNORE_OUTGOING/SO_ATTACH_FILTER)`, `bind`, `recvfrom`, `sendto`, `if_nametoindex`, `ioctl(SIOCGIFHWADDR)`.
- `src/cli/iface.rs`: `getifaddrs` / `freeifaddrs` for listing interface MACs and CIDRs.

Zero `unsafe` blocks exist in packet parsing, cryptography, FEC, KCP, multiplexing, bonding, protocol decoding, SOCKS5, or port forwarding.
