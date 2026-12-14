use std::io::{self, BufRead, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use rand::RngCore;

use crate::cli::iface::list_interfaces;
use crate::config::{
    EndpointConfig, ForwardConfig, KcpConfig, KcpMode, LogConfig, LogLevel, NetAddrConfig,
    NetworkConfig, PcapConfig, RateLimitConfig, RawConfig, Role, SecurityConfig, Socks5Config,
    TcpFlagsConfig, TransportBackend, TransportConfig,
};

pub fn wizard_cmd(output_path: &Path) -> Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();

    println!("=== lucy Configuration Wizard ===\n");

    if output_path.exists() {
        let overwrite = ask_yes_no(
            &mut reader,
            &format!(
                "File '{}' already exists. Overwrite?",
                output_path.display()
            ),
            false,
        )?;
        if !overwrite {
            println!("Aborted without modifying '{}'.", output_path.display());
            return Ok(());
        }
    }

    let role_str = ask_choice(
        &mut reader,
        "Role (client/server)",
        &["client", "server"],
        "client",
    )?;
    let role = if role_str == "server" {
        Role::Server
    } else {
        Role::Client
    };

    let log_str = ask_choice(
        &mut reader,
        "Log level (none/debug/info/warn/error/fatal)",
        &["none", "debug", "info", "warn", "error", "fatal"],
        "info",
    )?;
    let log_level = match log_str.as_str() {
        "none" => LogLevel::None,
        "debug" => LogLevel::Debug,
        "warn" => LogLevel::Warn,
        "error" => LogLevel::Error,
        "fatal" => LogLevel::Fatal,
        _ => LogLevel::Info,
    };

    // Interface selection (safe even when list is empty!)
    let ifaces = list_interfaces().unwrap_or_default();
    let non_lo: Vec<_> = ifaces
        .iter()
        .filter(|i| i.is_up && !i.is_loopback)
        .collect();
    let candidates: Vec<&str> = if !non_lo.is_empty() {
        non_lo.iter().map(|i| i.name.as_str()).collect()
    } else {
        ifaces.iter().map(|i| i.name.as_str()).collect()
    };

    let interface = if candidates.is_empty() {
        ask_string(&mut reader, "Network interface name", "eth0")?
    } else {
        println!("\nAvailable interfaces:");
        for (i, name) in candidates.iter().enumerate() {
            println!("  {}. {name}", i + 1);
        }
        let idx = ask_usize(
            &mut reader,
            "Select interface number",
            1,
            1,
            candidates.len(),
        )?;
        candidates[idx - 1].to_string()
    };

    let default_v4 = if role == Role::Server {
        "10.0.0.100:9999"
    } else {
        "192.168.1.100:0"
    };
    let ipv4_addr = ask_string(
        &mut reader,
        "Local IPv4 addr (ip:port, empty to skip)",
        default_v4,
    )?;
    let ipv4 = if !ipv4_addr.is_empty() {
        let router_mac = ask_string(&mut reader, "IPv4 gateway router MAC", "aa:bb:cc:dd:ee:ff")?;
        Some(NetAddrConfig {
            addr: ipv4_addr,
            router_mac,
        })
    } else {
        None
    };

    let ipv6_addr = ask_string(
        &mut reader,
        "Local IPv6 addr ([ip]:port, empty to skip)",
        "",
    )?;
    let ipv6 = if !ipv6_addr.is_empty() {
        let router_mac = ask_string(&mut reader, "IPv6 gateway router MAC", "aa:bb:cc:dd:ee:ff")?;
        Some(NetAddrConfig {
            addr: ipv6_addr,
            router_mac,
        })
    } else {
        None
    };

    if ipv4.is_none() && ipv6.is_none() {
        bail!("at least one of IPv4 or IPv6 must be configured");
    }

    let local_flag = ask_string(&mut reader, "Outgoing TCP flags", "PA")?;
    let remote_flag = ask_string(&mut reader, "Incoming TCP flags", "PA")?;

    let (listen, server, conn) = match role {
        Role::Client => {
            let srv_addr = ask_string(
                &mut reader,
                "Remote lucy server addr (ip:port)",
                "10.0.0.100:9999",
            )?;
            let c = ask_usize(&mut reader, "Parallel KCP connections (1-256)", 1, 1, 256)?;
            (None, Some(EndpointConfig { addr: srv_addr }), Some(c))
        }
        Role::Server => {
            let l_addr = ask_string(&mut reader, "Server listen addr (:port)", ":9999")?;
            (Some(EndpointConfig { addr: l_addr }), None, None)
        }
    };

    let mode_str = ask_choice(
        &mut reader,
        "KCP mode (normal/fast/fast2/fast3)",
        &["normal", "fast", "fast2", "fast3"],
        "fast",
    )?;
    let mode = match mode_str.as_str() {
        "normal" => KcpMode::Normal,
        "fast2" => KcpMode::Fast2,
        "fast3" => KcpMode::Fast3,
        _ => KcpMode::Fast,
    };

    let cipher = ask_choice(
        &mut reader,
        "Encryption cipher (aes-256-gcm/aes-128-gcm/chacha20-poly1305/none)",
        &["aes-256-gcm", "aes-128-gcm", "chacha20-poly1305", "none"],
        "aes-256-gcm",
    )?;
    let key = if cipher != "none" {
        let mut key_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key_bytes);
        let default_key = hex::encode(key_bytes);
        ask_string(
            &mut reader,
            "Encryption key (Enter to use generated 256-bit key)",
            &default_key,
        )?
    } else {
        String::new()
    };

    let mut socks5 = Vec::new();
    let mut forward = Vec::new();

    if role == Role::Client {
        if ask_yes_no(&mut reader, "Configure SOCKS5 proxy?", true)? {
            loop {
                let listen = ask_string(&mut reader, "SOCKS5 listen addr", "127.0.0.1:1080")?;
                let streams =
                    ask_usize(&mut reader, "Multi-stream bonding count (1-32)", 1, 1, 32)?;
                let username = ask_string(&mut reader, "SOCKS5 username (empty for none)", "")?;
                let password = if !username.is_empty() {
                    ask_string(&mut reader, "SOCKS5 password", "")?
                } else {
                    String::new()
                };
                socks5.push(Socks5Config {
                    listen,
                    username,
                    password,
                    streams: Some(streams),
                    rate_limit: RateLimitConfig::default(),
                    max_connections: None,
                });
                if !ask_yes_no(&mut reader, "Add another SOCKS5 listener?", false)? {
                    break;
                }
            }
        }

        if ask_yes_no(&mut reader, "Configure port forwarding?", false)? {
            loop {
                let listen = ask_string(&mut reader, "Forward listen addr", "127.0.0.1:8080")?;
                let target = ask_string(&mut reader, "Forward target addr", "127.0.0.1:80")?;
                let protocol =
                    ask_choice(&mut reader, "Protocol (tcp/udp)", &["tcp", "udp"], "tcp")?;
                forward.push(ForwardConfig {
                    listen,
                    target,
                    protocol,
                });
                if !ask_yes_no(&mut reader, "Add another forward rule?", false)? {
                    break;
                }
            }
        }
    }

    let raw = RawConfig {
        role,
        log: LogConfig { level: log_level },
        listen,
        server,
        socks5,
        forward,
        network: NetworkConfig {
            interface,
            guid: String::new(),
            ipv4,
            ipv6,
            tcp: TcpFlagsConfig {
                local_flag: vec![local_flag],
                remote_flag: vec![remote_flag],
            },
            pcap: PcapConfig { sockbuf: None },
        },
        transport: TransportConfig {
            protocol: "kcp".to_string(),
            backend: TransportBackend::Raw,
            conn,
            tcpbuf: None,
            udpbuf: None,
            kcp: Some(KcpConfig {
                mode,
                block: Some(cipher),
                key,
                ..Default::default()
            }),
        },
        stealth: None,
        security: SecurityConfig::default(),
    };

    // Serialize safely with serde_yaml_ng (immune to YAML injection!)
    let yaml = serde_yaml_ng::to_string(&raw).context("failed to serialize YAML")?;
    write_secret_file(output_path, yaml.as_bytes())?;

    println!(
        "\nWrote configuration to '{}' (mode 0600).",
        output_path.display()
    );
    println!("\nFirewall setup recommended on Linux to prevent kernel TCP RST interference:");
    match role {
        Role::Server => {
            println!("  sudo iptables -t raw -A PREROUTING -p tcp --dport <PORT> -j NOTRACK");
            println!("  sudo iptables -t raw -A OUTPUT -p tcp --sport <PORT> -j NOTRACK");
            println!(
                "  sudo iptables -t mangle -A OUTPUT -p tcp --sport <PORT> --tcp-flags RST RST -j DROP"
            );
        }
        Role::Client => {
            println!(
                "  sudo iptables -t raw -A PREROUTING -p tcp --sport <SERVER_PORT> -j NOTRACK"
            );
            println!("  sudo iptables -t raw -A OUTPUT -p tcp --dport <SERVER_PORT> -j NOTRACK");
            println!(
                "  sudo iptables -t mangle -A OUTPUT -p tcp --dport <SERVER_PORT> --tcp-flags RST RST -j DROP"
            );
        }
    }
    Ok(())
}

/// Create config file atomically with restrictive `0600` permissions on Unix via a sibling
/// temp file (`O_CREAT | O_EXCL | O_NOFOLLOW`) and rename, rejecting symlinks and preventing
/// world-readable permission leaks when overwriting an existing file.
fn write_secret_file(path: &Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;

        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            bail!("refusing to overwrite symlink '{}'", path.display());
        }

        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut suffix = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut suffix);
        let tmp_path = parent.join(format!(".lucy-wizard-{}.tmp", hex::encode(suffix)));

        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp config '{}'", tmp_path.display()))?;
        let write_res = f.write_all(data).and_then(|()| f.sync_all());
        drop(f);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e)
                .with_context(|| format!("failed to move config into '{}'", path.display()));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data).with_context(|| format!("failed to write '{}'", path.display()))
    }
}

fn ask_string<R: BufRead>(reader: &mut R, prompt: &str, default: &str) -> Result<String> {
    if default.is_empty() {
        print!("{prompt}: ");
    } else {
        print!("{prompt} [{default}]: ");
    }
    io::stdout().flush()?;
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Ok(default.to_string());
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn ask_choice<R: BufRead>(
    reader: &mut R,
    prompt: &str,
    choices: &[&str],
    default: &str,
) -> Result<String> {
    let ans = ask_string(reader, prompt, default)?;
    let lower = ans.to_ascii_lowercase();
    if choices.contains(&lower.as_str()) {
        Ok(lower)
    } else {
        println!("Invalid choice '{ans}', using default '{default}'.");
        Ok(default.to_string())
    }
}

fn ask_usize<R: BufRead>(
    reader: &mut R,
    prompt: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize> {
    let ans = ask_string(reader, prompt, &default.to_string())?;
    match ans.parse::<usize>() {
        Ok(v) if (min..=max).contains(&v) => Ok(v),
        _ => {
            println!("Invalid value '{ans}', using default {default}.");
            Ok(default)
        }
    }
}

fn ask_yes_no<R: BufRead>(reader: &mut R, prompt: &str, default: bool) -> Result<bool> {
    let hint = if default { "Y/n" } else { "y/N" };
    print!("{prompt} [{hint}]: ");
    io::stdout().flush()?;
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Ok(default);
    }
    match line.trim().to_ascii_lowercase().as_str() {
        "" => Ok(default),
        "y" | "yes" => Ok(true),
        _ => Ok(false),
    }
}
