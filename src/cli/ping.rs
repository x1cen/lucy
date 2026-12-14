use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};

use crate::config::{Config, Role};
use crate::metrics::Metrics;
use crate::transport::PacketTransport;

pub async fn ping_cmd(config_path: &Path, payload: &str) -> Result<()> {
    let cfg = Config::load_file(config_path)
        .with_context(|| format!("failed to load config '{}'", config_path.display()))?;
    if cfg.role != Role::Client {
        bail!("ping requires a client-role configuration file");
    }
    let remote = cfg
        .server_addr
        .context("server.addr is required for ping")?;

    let transport = PacketTransport::open(&cfg, None, Arc::new(Metrics::new()))
        .await
        .context("failed to open packet transport")?;

    let bytes = payload.as_bytes();
    eprintln!(
        "Sending raw packet from {} to {} via '{}'...",
        transport.local_addr(),
        remote,
        cfg.network.interface
    );
    eprintln!("Payload: \"{payload}\" ({} bytes)", bytes.len());

    transport
        .send_raw_once(bytes, remote)
        .await
        .context("failed to send packet")?;

    eprintln!("Packet sent successfully!");
    Ok(())
}
