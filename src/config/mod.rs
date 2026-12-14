pub mod tcp_flags;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use tcp_flags::{TcpFlagCycle, TcpFlags};

pub const MIN_PCAP_SOCKBUF: usize = 1024;
pub const MAX_PCAP_SOCKBUF: usize = 100 * 1024 * 1024;
pub const MIN_TCP_BUF: usize = 4096;
pub const MAX_TCP_BUF: usize = 16 * 1024 * 1024;
pub const MIN_UDP_BUF: usize = 2048;
pub const MAX_UDP_BUF: usize = 65535;
pub const MAX_BOND_STREAMS: usize = 32;
pub const MAX_CONN: usize = 256;
pub const MIN_KCP_MTU: usize = 200;
pub const MAX_KCP_MTU: usize = 1500;
pub const MAX_KCP_WND: usize = 32768;
pub const MAX_MUX_BUF: usize = 256 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse YAML config: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("configuration validation failed:\n{}", .0.iter().map(|e| format!("  - {e}")).collect::<Vec<_>>().join("\n"))]
    Validation(Vec<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Client,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    #[default]
    None,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl LogLevel {
    pub fn as_filter_str(self) -> &'static str {
        match self {
            LogLevel::None => "off",
            LogLevel::Debug => "debug",
            LogLevel::Info => "info",
            LogLevel::Warn => "warn",
            LogLevel::Error => "error",
            LogLevel::Fatal => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum KcpMode {
    Normal,
    #[default]
    Fast,
    Fast2,
    Fast3,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TransportBackend {
    /// Native raw Ethernet/IP/TCP packet capture & injection (`AF_PACKET` on Linux).
    #[default]
    Raw,
    /// Standard UDP socket transport (useful for unprivileged local/loopback testing or non-Linux).
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ForwardProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherKind {
    Aes256Gcm,
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

impl CipherKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes" | "aes-256-gcm" | "aes-256" => Ok(Self::Aes256Gcm),
            "aes-128" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" | "chacha20" | "salsa20" => Ok(Self::ChaCha20Poly1305),
            "none" | "null" => Ok(Self::None),
            legacy @ ("xor" | "3des" | "tea" | "xtea" | "blowfish" | "cast5" | "twofish"
            | "sm4" | "aes-192") => Err(format!(
                "cipher '{legacy}' is deprecated/unauthenticated; use 'aes-256-gcm', 'aes-128-gcm', 'chacha20-poly1305', or 'none'"
            )),
            other => Err(format!(
                "unsupported cipher '{other}' (supported: aes-256-gcm, aes-128-gcm, chacha20-poly1305, aes, aes-128, none)"
            )),
        }
    }

    pub fn requires_key(self) -> bool {
        !matches!(self, Self::None)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Aes128Gcm => "aes-128-gcm",
            Self::ChaCha20Poly1305 => "chacha20-poly1305",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let parts: Vec<&str> = s.split([':', '-']).collect();
        if parts.len() != 6 {
            return Err(format!("invalid MAC address '{s}' (expected 6 octets)"));
        }
        let mut bytes = [0u8; 6];
        for (i, part) in parts.iter().enumerate() {
            if part.len() != 2 {
                return Err(format!("invalid MAC octet '{part}' in '{s}'"));
            }
            bytes[i] = u8::from_str_radix(part, 16)
                .map_err(|_| format!("invalid hex octet '{part}' in MAC '{s}'"))?;
        }
        Ok(Self(bytes))
    }

    pub fn to_colon_string(self) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

/// Raw YAML-deserializable configuration structure.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfig {
    pub role: Role,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub listen: Option<EndpointConfig>,
    #[serde(default)]
    pub server: Option<EndpointConfig>,
    #[serde(default)]
    pub socks5: Vec<Socks5Config>,
    #[serde(default)]
    pub forward: Vec<ForwardConfig>,
    pub network: NetworkConfig,
    pub transport: TransportConfig,
    #[serde(default)]
    pub stealth: Option<StealthConfig>,
    #[serde(default)]
    pub security: SecurityConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    #[serde(default)]
    pub level: LogLevel,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointConfig {
    pub addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Socks5Config {
    pub listen: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub streams: Option<usize>,
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    #[serde(default)]
    pub max_connections: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_max_fails")]
    pub max_fails: u32,
    #[serde(default = "default_block_for")]
    pub block_for: String,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_fails: default_max_fails(),
            block_for: default_block_for(),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_max_fails() -> u32 {
    5
}
fn default_block_for() -> String {
    "5m".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardConfig {
    pub listen: String,
    pub target: String,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub interface: String,
    #[serde(default)]
    pub guid: String,
    #[serde(default)]
    pub ipv4: Option<NetAddrConfig>,
    #[serde(default)]
    pub ipv6: Option<NetAddrConfig>,
    #[serde(default)]
    pub tcp: TcpFlagsConfig,
    #[serde(default)]
    pub pcap: PcapConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetAddrConfig {
    pub addr: String,
    pub router_mac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct TcpFlagsConfig {
    #[serde(default)]
    pub local_flag: Vec<String>,
    #[serde(default)]
    pub remote_flag: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PcapConfig {
    #[serde(default)]
    pub sockbuf: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransportConfig {
    pub protocol: String,
    #[serde(default)]
    pub backend: TransportBackend,
    #[serde(default)]
    pub conn: Option<usize>,
    #[serde(default)]
    pub tcpbuf: Option<usize>,
    #[serde(default)]
    pub udpbuf: Option<usize>,
    #[serde(default)]
    pub kcp: Option<KcpConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct KcpConfig {
    #[serde(default)]
    pub mode: KcpMode,
    #[serde(default)]
    pub nodelay: Option<i32>,
    #[serde(default)]
    pub interval: Option<i32>,
    #[serde(default)]
    pub resend: Option<i32>,
    #[serde(default)]
    pub nocongestion: Option<i32>,
    #[serde(default)]
    pub wdelay: Option<bool>,
    #[serde(default)]
    pub acknodelay: Option<bool>,
    #[serde(default)]
    pub mtu: Option<usize>,
    #[serde(default)]
    pub rcvwnd: Option<usize>,
    #[serde(default)]
    pub sndwnd: Option<usize>,
    #[serde(default)]
    pub dshard: Option<usize>,
    #[serde(default)]
    pub pshard: Option<usize>,
    #[serde(default)]
    pub block: Option<String>,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub smuxbuf: Option<usize>,
    #[serde(default)]
    pub streambuf: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct StealthConfig {
    #[serde(default)]
    pub decoy_sources: Vec<String>,
    #[serde(default)]
    pub decoy_responses: Vec<String>,
    #[serde(default)]
    pub real_ip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Maximum concurrent multiplexed streams per KCP session on the server.
    #[serde(default = "default_max_streams_per_conn")]
    pub max_streams_per_conn: usize,
    /// Allow server to dial private/loopback target addresses (default true for compatibility; set false to harden public servers against SSRF).
    #[serde(default = "default_true")]
    pub allow_private_targets: bool,
    /// Allow clients to register stealth IP spoofing rules on the server.
    #[serde(default = "default_true")]
    pub allow_stealth: bool,
    /// Timeout for stream protocol handshake and target TCP dial.
    #[serde(default = "default_dial_timeout")]
    pub dial_timeout: String,
    /// Sliding idle timeout for tunneled UDP sessions.
    #[serde(default = "default_udp_idle_timeout")]
    pub udp_idle_timeout: String,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            max_streams_per_conn: default_max_streams_per_conn(),
            allow_private_targets: true,
            allow_stealth: true,
            dial_timeout: default_dial_timeout(),
            udp_idle_timeout: default_udp_idle_timeout(),
        }
    }
}

fn default_max_streams_per_conn() -> usize {
    512
}
fn default_dial_timeout() -> String {
    "10s".to_string()
}
fn default_udp_idle_timeout() -> String {
    "60s".to_string()
}

/// Validated, strongly typed runtime configuration.
#[derive(Debug, Clone)]
pub struct Config {
    pub role: Role,
    pub log_level: LogLevel,
    pub listen_addr: Option<SocketAddr>,
    pub server_addr: Option<SocketAddr>,
    pub socks5: Vec<ValidatedSocks5>,
    pub forward: Vec<ValidatedForward>,
    pub network: ValidatedNetwork,
    pub transport: ValidatedTransport,
    pub stealth: Option<ValidatedStealth>,
    pub security: ValidatedSecurity,
    pub warnings: Vec<String>,
}

#[derive(Clone)]
pub struct ValidatedSocks5 {
    pub listen: SocketAddr,
    pub username: String,
    pub password: String,
    pub streams: usize,
    pub rate_limit_enabled: bool,
    pub max_fails: u32,
    pub block_for: Duration,
    pub max_connections: usize,
}

impl std::fmt::Debug for ValidatedSocks5 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatedSocks5")
            .field("listen", &self.listen)
            .field("username", &self.username)
            .field(
                "password",
                &if self.password.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("streams", &self.streams)
            .field("rate_limit_enabled", &self.rate_limit_enabled)
            .field("max_fails", &self.max_fails)
            .field("block_for", &self.block_for)
            .field("max_connections", &self.max_connections)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedForward {
    pub listen: SocketAddr,
    pub target_host: String,
    pub target_port: u16,
    pub protocol: ForwardProtocol,
}

#[derive(Debug, Clone)]
pub struct ValidatedNetwork {
    pub interface: String,
    pub guid: String,
    pub ipv4: Option<(Ipv4Addr, u16, MacAddr)>,
    pub ipv6: Option<(Ipv6Addr, u16, MacAddr)>,
    pub port: u16,
    pub local_flags: Vec<TcpFlags>,
    pub remote_flags: Vec<TcpFlags>,
    pub sockbuf: usize,
}

#[derive(Debug, Clone)]
pub struct ValidatedTransport {
    pub backend: TransportBackend,
    pub conn: usize,
    pub tcpbuf: usize,
    pub udpbuf: usize,
    pub kcp: ValidatedKcp,
}

#[derive(Clone)]
pub struct ValidatedKcp {
    pub mode: KcpMode,
    pub nodelay: bool,
    pub interval_ms: i32,
    pub resend: i32,
    pub nocongestion: bool,
    pub wdelay: bool,
    pub acknodelay: bool,
    pub mtu: usize,
    pub rcvwnd: u16,
    pub sndwnd: u16,
    pub dshard: usize,
    pub pshard: usize,
    pub cipher: CipherKind,
    pub key: String,
    pub smuxbuf: usize,
    pub streambuf: usize,
}

impl std::fmt::Debug for ValidatedKcp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatedKcp")
            .field("mode", &self.mode)
            .field("nodelay", &self.nodelay)
            .field("interval_ms", &self.interval_ms)
            .field("resend", &self.resend)
            .field("nocongestion", &self.nocongestion)
            .field("wdelay", &self.wdelay)
            .field("acknodelay", &self.acknodelay)
            .field("mtu", &self.mtu)
            .field("rcvwnd", &self.rcvwnd)
            .field("sndwnd", &self.sndwnd)
            .field("dshard", &self.dshard)
            .field("pshard", &self.pshard)
            .field("cipher", &self.cipher)
            .field(
                "key",
                &if self.key.is_empty() {
                    ""
                } else {
                    "<redacted>"
                },
            )
            .field("smuxbuf", &self.smuxbuf)
            .field("streambuf", &self.streambuf)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedStealth {
    pub decoy_sources: Vec<IpAddr>,
    pub decoy_responses: Vec<IpAddr>,
    pub real_ip: IpAddr,
}

#[derive(Debug, Clone)]
pub struct ValidatedSecurity {
    pub max_streams_per_conn: usize,
    pub allow_private_targets: bool,
    pub allow_stealth: bool,
    pub dial_timeout: Duration,
    pub udp_idle_timeout: Duration,
}

impl Config {
    pub fn load_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let data = std::fs::read_to_string(path)?;
        Self::from_yaml_str(&data)
    }

    pub fn from_yaml_str(yaml: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = serde_yaml_ng::from_str(yaml)?;
        Self::validate(raw)
    }

    pub fn validate(raw: RawConfig) -> Result<Self, ConfigError> {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();

        // 1. Validate listen / server endpoints
        let listen_addr = match raw.role {
            Role::Server => match &raw.listen {
                Some(ep) => match parse_socket_addr(&ep.addr, true) {
                    Ok(addr) => Some(addr),
                    Err(e) => {
                        errors.push(format!("listen.addr: {e}"));
                        None
                    }
                },
                None => {
                    errors.push("listen.addr is required for server role".to_string());
                    None
                }
            },
            Role::Client => None,
        };

        let server_addr = match raw.role {
            Role::Client => match &raw.server {
                Some(ep) => match parse_socket_addr(&ep.addr, true) {
                    Ok(addr) => {
                        if addr.ip().is_unspecified() {
                            errors.push(
                                "server.addr must specify a concrete remote IP or host".to_string(),
                            );
                            None
                        } else {
                            Some(addr)
                        }
                    }
                    Err(e) => {
                        errors.push(format!("server.addr: {e}"));
                        None
                    }
                },
                None => {
                    errors.push("server.addr is required for client role".to_string());
                    None
                }
            },
            Role::Server => None,
        };

        // 2. Validate network
        if raw.network.interface.is_empty() {
            errors.push("network.interface is required".to_string());
        } else if raw.network.interface.len() > 15 {
            errors.push(format!(
                "network.interface '{}' exceeds 15 characters",
                raw.network.interface
            ));
        }

        #[cfg(target_os = "windows")]
        if raw.transport.backend == TransportBackend::Raw && raw.network.guid.is_empty() {
            errors.push("network.guid is required on Windows for raw transport".to_string());
        }

        let mut ipv4 = None;
        if let Some(ref v4) = raw.network.ipv4 {
            match parse_socket_addr(&v4.addr, false) {
                Ok(SocketAddr::V4(sa)) => {
                    if sa.ip().is_unspecified() && raw.transport.backend == TransportBackend::Raw {
                        errors.push(
                            "network.ipv4.addr must specify a non-zero local IPv4 address"
                                .to_string(),
                        );
                    }
                    match MacAddr::parse(&v4.router_mac) {
                        Ok(mac) => ipv4 = Some((*sa.ip(), sa.port(), mac)),
                        Err(e) => errors.push(format!("network.ipv4.router_mac: {e}")),
                    }
                }
                Ok(SocketAddr::V6(_)) => {
                    errors.push("network.ipv4.addr must be an IPv4 address, got IPv6".to_string());
                }
                Err(e) => errors.push(format!("network.ipv4.addr: {e}")),
            }
        }

        let mut ipv6 = None;
        if let Some(ref v6) = raw.network.ipv6 {
            match parse_socket_addr(&v6.addr, false) {
                Ok(SocketAddr::V6(sa)) => {
                    if sa.ip().is_unspecified() && raw.transport.backend == TransportBackend::Raw {
                        errors.push(
                            "network.ipv6.addr must specify a non-zero local IPv6 address"
                                .to_string(),
                        );
                    }
                    match MacAddr::parse(&v6.router_mac) {
                        Ok(mac) => ipv6 = Some((*sa.ip(), sa.port(), mac)),
                        Err(e) => errors.push(format!("network.ipv6.router_mac: {e}")),
                    }
                }
                Ok(SocketAddr::V4(_)) => {
                    errors.push("network.ipv6.addr must be an IPv6 address, got IPv4".to_string());
                }
                Err(e) => errors.push(format!("network.ipv6.addr: {e}")),
            }
        }

        if raw.network.ipv4.is_none() && raw.network.ipv6.is_none() {
            errors.push(
                "at least one of network.ipv4 or network.ipv6 must be configured".to_string(),
            );
        }

        let mut net_port = 0u16;
        match (ipv4, ipv6) {
            (Some((_, p4, _)), Some((_, p6, _))) => {
                if p4 != p6 {
                    errors.push(format!(
                        "network.ipv4 port ({p4}) and network.ipv6 port ({p6}) must match"
                    ));
                }
                net_port = p4;
            }
            (Some((_, p4, _)), None) => net_port = p4,
            (None, Some((_, p6, _))) => net_port = p6,
            (None, None) => {}
        }

        if raw.role == Role::Server {
            if net_port == 0 {
                errors.push("server network address port must be non-zero (1-65535)".to_string());
            } else if let Some(la) = listen_addr
                && la.port() != net_port
            {
                errors.push(format!(
                    "listen.addr port ({}) must match network addr port ({net_port})",
                    la.port()
                ));
            }
        }

        // Cross-check client server_addr family vs local configured family
        if let Some(sa) = server_addr {
            match sa {
                SocketAddr::V4(_) if raw.network.ipv4.is_none() => {
                    errors.push(
                        "server.addr is IPv4, but network.ipv4 is not configured".to_string(),
                    );
                }
                SocketAddr::V6(_) if raw.network.ipv6.is_none() => {
                    errors.push(
                        "server.addr is IPv6, but network.ipv6 is not configured".to_string(),
                    );
                }
                _ => {}
            }
        }

        // TCP flags
        let local_flag_strs = if raw.network.tcp.local_flag.is_empty() {
            vec!["PA".to_string()]
        } else {
            raw.network.tcp.local_flag.clone()
        };
        let mut local_flags = Vec::with_capacity(local_flag_strs.len());
        for s in &local_flag_strs {
            match TcpFlags::parse(s) {
                Ok(f) => local_flags.push(f),
                Err(e) => errors.push(format!("network.tcp.local_flag '{s}': {e}")),
            }
        }

        let remote_flag_strs = if raw.network.tcp.remote_flag.is_empty() {
            vec!["PA".to_string()]
        } else {
            raw.network.tcp.remote_flag.clone()
        };
        let mut remote_flags = Vec::with_capacity(remote_flag_strs.len());
        for s in &remote_flag_strs {
            match TcpFlags::parse(s) {
                Ok(f) => remote_flags.push(f),
                Err(e) => errors.push(format!("network.tcp.remote_flag '{s}': {e}")),
            }
        }

        // PCAP sockbuf
        let default_sockbuf = match raw.role {
            Role::Client => 4 * 1024 * 1024,
            Role::Server => 8 * 1024 * 1024,
        };
        let sockbuf = raw.network.pcap.sockbuf.unwrap_or(default_sockbuf);
        if !(MIN_PCAP_SOCKBUF..=MAX_PCAP_SOCKBUF).contains(&sockbuf) {
            errors.push(format!(
                "network.pcap.sockbuf ({sockbuf}) must be between {MIN_PCAP_SOCKBUF} and {MAX_PCAP_SOCKBUF}"
            ));
        } else if !sockbuf.is_power_of_two() {
            warnings.push(format!(
                "network.pcap.sockbuf ({sockbuf}) is not a power of 2; consider a power-of-2 value"
            ));
        }

        // 3. Validate transport & KCP
        if !raw.transport.protocol.eq_ignore_ascii_case("kcp") {
            errors.push(format!(
                "transport.protocol '{}' is unsupported (only 'kcp' is supported)",
                raw.transport.protocol
            ));
        }

        let conn = raw.transport.conn.unwrap_or(1);
        if !(1..=MAX_CONN).contains(&conn) {
            errors.push(format!(
                "transport.conn ({conn}) must be between 1 and {MAX_CONN}"
            ));
        }
        if raw.role == Role::Client && conn > 1 && net_port != 0 {
            errors.push(
                "client transport.conn > 1 requires network port 0 (ephemeral ports)".to_string(),
            );
        }

        let tcpbuf = raw.transport.tcpbuf.unwrap_or(65536);
        if !(MIN_TCP_BUF..=MAX_TCP_BUF).contains(&tcpbuf) {
            errors.push(format!(
                "transport.tcpbuf ({tcpbuf}) must be between {MIN_TCP_BUF} and {MAX_TCP_BUF}"
            ));
        }

        let udpbuf = raw.transport.udpbuf.unwrap_or(65535);
        if !(MIN_UDP_BUF..=MAX_UDP_BUF).contains(&udpbuf) {
            errors.push(format!(
                "transport.udpbuf ({udpbuf}) must be between {MIN_UDP_BUF} and {MAX_UDP_BUF}"
            ));
        }

        let kcp_raw = raw.transport.kcp.unwrap_or_default();
        let (nodelay, interval_ms, resend, nocongestion, wdelay, acknodelay) = match kcp_raw.mode {
            KcpMode::Normal => (false, 40, 2, false, true, false),
            KcpMode::Fast => (true, 20, 2, false, false, true),
            KcpMode::Fast2 => (true, 15, 2, true, false, true),
            KcpMode::Fast3 => (true, 10, 2, true, false, true),
            KcpMode::Manual => {
                let nd = kcp_raw.nodelay.unwrap_or(0);
                if nd != 0 && nd != 1 {
                    errors.push(format!("transport.kcp.nodelay ({nd}) must be 0 or 1"));
                }
                let iv = kcp_raw.interval.unwrap_or(20);
                if !(5..=5000).contains(&iv) {
                    errors.push(format!(
                        "transport.kcp.interval ({iv}) must be between 5 and 5000 ms"
                    ));
                }
                let rs = kcp_raw.resend.unwrap_or(2);
                if !(0..=10).contains(&rs) {
                    errors.push(format!(
                        "transport.kcp.resend ({rs}) must be between 0 and 10"
                    ));
                }
                let nc = kcp_raw.nocongestion.unwrap_or(0);
                if nc != 0 && nc != 1 {
                    errors.push(format!("transport.kcp.nocongestion ({nc}) must be 0 or 1"));
                }
                (
                    nd != 0,
                    iv,
                    rs,
                    nc != 0,
                    kcp_raw.wdelay.unwrap_or(false),
                    kcp_raw.acknodelay.unwrap_or(true),
                )
            }
        };

        let mtu = kcp_raw.mtu.unwrap_or(1350);
        if !(MIN_KCP_MTU..=MAX_KCP_MTU).contains(&mtu) {
            errors.push(format!(
                "transport.kcp.mtu ({mtu}) must be between {MIN_KCP_MTU} and {MAX_KCP_MTU}"
            ));
        }

        let default_wnd = match raw.role {
            Role::Client => 512,
            Role::Server => 2048,
        };
        let rcvwnd = kcp_raw.rcvwnd.unwrap_or(default_wnd);
        let sndwnd = kcp_raw.sndwnd.unwrap_or(default_wnd);
        if !(1..=MAX_KCP_WND).contains(&rcvwnd) {
            errors.push(format!(
                "transport.kcp.rcvwnd ({rcvwnd}) must be between 1 and {MAX_KCP_WND}"
            ));
        }
        if !(1..=MAX_KCP_WND).contains(&sndwnd) {
            errors.push(format!(
                "transport.kcp.sndwnd ({sndwnd}) must be between 1 and {MAX_KCP_WND}"
            ));
        }

        let dshard = kcp_raw.dshard.unwrap_or(0);
        let pshard = kcp_raw.pshard.unwrap_or(0);
        if (dshard == 0) != (pshard == 0) {
            errors.push(
                "transport.kcp.dshard and pshard must either both be 0 (disabled) or both > 0"
                    .to_string(),
            );
        } else if dshard > 0 && dshard + pshard > 255 {
            errors.push(format!(
                "transport.kcp dshard ({dshard}) + pshard ({pshard}) must be <= 255"
            ));
        }

        let block_str = kcp_raw.block.as_deref().unwrap_or("aes-256-gcm");
        let cipher = match CipherKind::parse(block_str) {
            Ok(c) => {
                if c.requires_key() && kcp_raw.key.is_empty() {
                    errors.push(format!(
                        "transport.kcp.key is required when block is '{}'",
                        c.as_str()
                    ));
                } else if c == CipherKind::None {
                    warnings.push(
                        "transport.kcp.block is 'none' — tunnel traffic is UNENCRYPTED".to_string(),
                    );
                }
                c
            }
            Err(e) => {
                errors.push(format!("transport.kcp.block: {e}"));
                CipherKind::Aes256Gcm
            }
        };

        let default_smuxbuf = match raw.role {
            Role::Client => 4 * 1024 * 1024,
            Role::Server => 8 * 1024 * 1024,
        };
        let default_streambuf = match raw.role {
            Role::Client => 2 * 1024 * 1024,
            Role::Server => 4 * 1024 * 1024,
        };
        let smuxbuf = kcp_raw.smuxbuf.unwrap_or(default_smuxbuf);
        let streambuf = kcp_raw.streambuf.unwrap_or(default_streambuf);
        if !(16 * 1024..=MAX_MUX_BUF).contains(&smuxbuf) {
            errors.push(format!(
                "transport.kcp.smuxbuf ({smuxbuf}) must be between 16384 and {MAX_MUX_BUF}"
            ));
        }
        if !(16 * 1024..=MAX_MUX_BUF).contains(&streambuf) {
            errors.push(format!(
                "transport.kcp.streambuf ({streambuf}) must be between 16384 and {MAX_MUX_BUF}"
            ));
        }
        if streambuf > smuxbuf {
            errors.push(format!(
                "transport.kcp.streambuf ({streambuf}) cannot exceed transport.kcp.smuxbuf ({smuxbuf})"
            ));
        }

        // 4. Validate SOCKS5 entries
        let mut socks5 = Vec::with_capacity(raw.socks5.len());
        for (idx, s) in raw.socks5.iter().enumerate() {
            let listen = match parse_socket_addr(&s.listen, true) {
                Ok(a) => Some(a),
                Err(e) => {
                    errors.push(format!("socks5[{idx}].listen: {e}"));
                    None
                }
            };
            if s.username.is_empty() != s.password.is_empty() {
                errors.push(format!(
                    "socks5[{idx}]: username and password must either both be set or both be empty"
                ));
            }
            let streams = s.streams.unwrap_or(1);
            if !(1..=MAX_BOND_STREAMS).contains(&streams) {
                errors.push(format!(
                    "socks5[{idx}].streams ({streams}) must be between 1 and {MAX_BOND_STREAMS}"
                ));
            }
            if s.rate_limit.max_fails == 0 {
                errors.push(format!("socks5[{idx}].rate_limit.max_fails must be >= 1"));
            }
            let block_for = match humantime::parse_duration(&s.rate_limit.block_for) {
                Ok(d) if !d.is_zero() => d,
                Ok(_) => {
                    errors.push(format!("socks5[{idx}].rate_limit.block_for must be > 0"));
                    Duration::from_secs(300)
                }
                Err(e) => {
                    errors.push(format!("socks5[{idx}].rate_limit.block_for: {e}"));
                    Duration::from_secs(300)
                }
            };
            let max_connections = s.max_connections.unwrap_or(4096);
            if max_connections == 0 {
                errors.push(format!("socks5[{idx}].max_connections must be >= 1"));
            }

            if let Some(listen) = listen {
                if !listen.ip().is_loopback() && s.username.is_empty() {
                    warnings.push(format!(
                        "socks5[{idx}] listens on non-loopback {listen} without authentication"
                    ));
                }
                socks5.push(ValidatedSocks5 {
                    listen,
                    username: s.username.clone(),
                    password: s.password.clone(),
                    streams,
                    rate_limit_enabled: s.rate_limit.enabled,
                    max_fails: s.rate_limit.max_fails,
                    block_for,
                    max_connections,
                });
            }
        }

        // 5. Validate Forward entries
        let mut forward = Vec::with_capacity(raw.forward.len());
        for (idx, f) in raw.forward.iter().enumerate() {
            let listen = match parse_socket_addr(&f.listen, true) {
                Ok(a) => Some(a),
                Err(e) => {
                    errors.push(format!("forward[{idx}].listen: {e}"));
                    None
                }
            };
            let target = match split_host_port(&f.target) {
                Ok(hp) => Some(hp),
                Err(e) => {
                    errors.push(format!("forward[{idx}].target: {e}"));
                    None
                }
            };
            let protocol = match f.protocol.to_ascii_lowercase().as_str() {
                "tcp" => Some(ForwardProtocol::Tcp),
                "udp" => Some(ForwardProtocol::Udp),
                other => {
                    errors.push(format!(
                        "forward[{idx}].protocol '{other}' must be 'tcp' or 'udp'"
                    ));
                    None
                }
            };
            if let (Some(listen), Some((target_host, target_port)), Some(protocol)) =
                (listen, target, protocol)
            {
                forward.push(ValidatedForward {
                    listen,
                    target_host,
                    target_port,
                    protocol,
                });
            }
        }

        if raw.role == Role::Client && raw.socks5.is_empty() && raw.forward.is_empty() {
            warnings.push("client has neither socks5 nor forward listeners configured".to_string());
        }

        // 6. Validate Stealth
        let stealth = if let Some(st) = raw.stealth {
            let has_any = !st.decoy_sources.is_empty()
                || !st.decoy_responses.is_empty()
                || !st.real_ip.is_empty();
            if has_any {
                if raw.role == Role::Server {
                    errors.push(
                        "stealth configuration is client-only and must not be set on server"
                            .to_string(),
                    );
                    None
                } else {
                    let mut decoy_sources = Vec::with_capacity(st.decoy_sources.len());
                    if st.decoy_sources.is_empty() {
                        errors.push(
                            "stealth.decoy_sources requires at least one IP when stealth is configured"
                                .to_string(),
                        );
                    }
                    if st.decoy_sources.len() > 255 {
                        errors.push("stealth.decoy_sources cannot exceed 255 entries".to_string());
                    }
                    for s in &st.decoy_sources {
                        match s.parse::<IpAddr>() {
                            Ok(ip) => decoy_sources.push(ip),
                            Err(_) => {
                                errors.push(format!("stealth.decoy_sources invalid IP '{s}'"))
                            }
                        }
                    }

                    let mut decoy_responses = Vec::with_capacity(st.decoy_responses.len());
                    if st.decoy_responses.len() > 255 {
                        errors
                            .push("stealth.decoy_responses cannot exceed 255 entries".to_string());
                    }
                    for s in &st.decoy_responses {
                        match s.parse::<IpAddr>() {
                            Ok(ip) => decoy_responses.push(ip),
                            Err(_) => {
                                errors.push(format!("stealth.decoy_responses invalid IP '{s}'"))
                            }
                        }
                    }

                    let real_ip = match st.real_ip.parse::<IpAddr>() {
                        Ok(ip) => Some(ip),
                        Err(_) => {
                            errors.push(format!(
                                "stealth.real_ip '{}' must be a valid IP address",
                                st.real_ip
                            ));
                            None
                        }
                    };

                    // Ensure address family consistency with server_addr
                    if let (Some(sa), Some(rip)) = (server_addr, real_ip) {
                        let want_v4 = sa.is_ipv4();
                        if rip.is_ipv4() != want_v4 {
                            errors.push(
                                "stealth.real_ip address family must match server.addr".to_string(),
                            );
                        }
                        for ip in &decoy_sources {
                            if ip.is_ipv4() != want_v4 {
                                errors.push(format!(
                                    "stealth.decoy_sources IP '{ip}' address family must match server.addr"
                                ));
                            }
                        }
                        for ip in &decoy_responses {
                            if ip.is_ipv4() != want_v4 {
                                errors.push(format!(
                                    "stealth.decoy_responses IP '{ip}' address family must match server.addr"
                                ));
                            }
                        }
                    }

                    real_ip.map(|real_ip| ValidatedStealth {
                        decoy_sources,
                        decoy_responses,
                        real_ip,
                    })
                }
            } else {
                None
            }
        } else {
            None
        };

        // 7. Validate security settings
        if raw.security.max_streams_per_conn == 0 || raw.security.max_streams_per_conn > 65535 {
            errors.push("security.max_streams_per_conn must be between 1 and 65535".to_string());
        }
        let dial_timeout = match humantime::parse_duration(&raw.security.dial_timeout) {
            Ok(d) if !d.is_zero() => d,
            _ => {
                errors.push("security.dial_timeout must be a positive duration".to_string());
                Duration::from_secs(10)
            }
        };
        let udp_idle_timeout = match humantime::parse_duration(&raw.security.udp_idle_timeout) {
            Ok(d) if !d.is_zero() => d,
            _ => {
                errors.push("security.udp_idle_timeout must be a positive duration".to_string());
                Duration::from_secs(60)
            }
        };

        if !errors.is_empty() {
            return Err(ConfigError::Validation(errors));
        }

        Ok(Config {
            role: raw.role,
            log_level: raw.log.level,
            listen_addr,
            server_addr,
            socks5,
            forward,
            network: ValidatedNetwork {
                interface: raw.network.interface,
                guid: raw.network.guid,
                ipv4,
                ipv6,
                port: net_port,
                local_flags,
                remote_flags,
                sockbuf,
            },
            transport: ValidatedTransport {
                backend: raw.transport.backend,
                conn,
                tcpbuf,
                udpbuf,
                kcp: ValidatedKcp {
                    mode: kcp_raw.mode,
                    nodelay,
                    interval_ms,
                    resend,
                    nocongestion,
                    wdelay,
                    acknodelay,
                    mtu,
                    rcvwnd: rcvwnd as u16,
                    sndwnd: sndwnd as u16,
                    dshard,
                    pshard,
                    cipher,
                    key: kcp_raw.key,
                    smuxbuf,
                    streambuf,
                },
            },
            stealth,
            security: ValidatedSecurity {
                max_streams_per_conn: raw.security.max_streams_per_conn,
                allow_private_targets: raw.security.allow_private_targets,
                allow_stealth: raw.security.allow_stealth,
                dial_timeout,
                udp_idle_timeout,
            },
            warnings,
        })
    }
}

/// Parse `host:port` or `:port` (converting `:port` to `0.0.0.0:port`).
pub fn parse_socket_addr(input: &str, require_nonzero_port: bool) -> Result<SocketAddr, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("address cannot be empty".to_string());
    }
    let normalized = if let Some(port_str) = trimmed.strip_prefix(':') {
        format!("0.0.0.0:{port_str}")
    } else {
        trimmed.to_string()
    };

    let addr = if let Ok(sa) = normalized.parse::<SocketAddr>() {
        sa
    } else {
        normalized
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve '{trimmed}': {e}"))?
            .next()
            .ok_or_else(|| format!("no addresses resolved for '{trimmed}'"))?
    };

    if require_nonzero_port && addr.port() == 0 {
        return Err(format!("port must be between 1 and 65535 in '{trimmed}'"));
    }
    Ok(addr)
}

/// Split `host:port` (supporting `[ipv6]:port` and domain names) and validate port 1..=65535.
pub fn split_host_port(input: &str) -> Result<(String, u16), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("target address cannot be empty".to_string());
    }
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| format!("invalid bracketed IPv6 address '{trimmed}'"))?;
        (h, p)
    } else {
        trimmed
            .rsplit_once(':')
            .ok_or_else(|| format!("missing port in '{trimmed}'"))?
    };

    if host.is_empty() {
        return Err(format!("host cannot be empty in '{trimmed}'"));
    }
    if host.len() > 255 {
        return Err(format!("host exceeds 255 bytes in '{trimmed}'"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port '{port_str}' in '{trimmed}'"))?;
    if port == 0 {
        return Err(format!("port must be between 1 and 65535 in '{trimmed}'"));
    }
    Ok((host.to_string(), port))
}
