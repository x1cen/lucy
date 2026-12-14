use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};

use crate::config::{Config, Role};
use crate::metrics::Metrics;
use crate::transport::PacketTransport;

pub async fn dump_cmd(config_path: &Path) -> Result<()> {
    let cfg = Config::load_file(config_path)
        .with_context(|| format!("failed to load config '{}'", config_path.display()))?;
    if cfg.role != Role::Server {
        bail!("dump requires a server-role configuration file");
    }

    let transport = PacketTransport::open(&cfg, None, Arc::new(Metrics::new()))
        .await
        .context("failed to open packet transport")?;

    eprintln!(
        "Dumping packets on interface '{}' port {} (press Ctrl+C to stop)...",
        cfg.network.interface,
        transport.local_port()
    );

    let mut buf = vec![0u8; 65536];
    let local = transport.local_addr();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("\nStopping dump.");
                break;
            }
            res = transport.recv_from(&mut buf) => {
                let (n, peer) = res.context("packet receive error")?;
                println!("Packet: {peer} -> {local} | Length: {n} bytes");
                println!("--- PAYLOAD (HEX DUMP) ---");
                print!("{}", format_hex_dump(&buf[..n]));
                println!("--------------------------");
            }
        }
    }
    Ok(())
}

fn format_hex_dump(data: &[u8]) -> String {
    let mut out = String::new();
    for (row, chunk) in data.chunks(16).enumerate() {
        out.push_str(&format!("{:08x}  ", row * 16));
        for i in 0..16 {
            if i == 8 {
                out.push(' ');
            }
            if let Some(b) = chunk.get(i) {
                out.push_str(&format!("{b:02x} "));
            } else {
                out.push_str("   ");
            }
        }
        out.push_str(" |");
        for &b in chunk {
            let ch = if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            };
            out.push(ch);
        }
        out.push_str("|\n");
    }
    out
}
