pub mod dump;
pub mod iface;
pub mod monitor;
pub mod ping;
pub mod run;
pub mod secret;
pub mod version;
pub mod wizard;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "lucy",
    about = "KCP transport over crafted raw TCP packets.",
    long_about = "lucy is a high-performance bidirectional packet-level proxy tunneling KCP over crafted raw TCP packets with AEAD encryption, priority multiplexing, and multi-stream bonding."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Start lucy client or server based on configuration file
    Run {
        /// Path to the YAML configuration file
        #[arg(short = 'c', long = "config", default_value = "config.yaml")]
        config: PathBuf,
    },
    /// Capture and hex-dump incoming TCP payloads (server config required)
    Dump {
        /// Path to a server YAML configuration file
        #[arg(short = 'c', long = "config", default_value = "config.yaml")]
        config: PathBuf,
    },
    /// Send a single raw TCP packet with a custom payload (client config required)
    Ping {
        /// Path to a client YAML configuration file
        #[arg(short = 'c', long = "config", default_value = "config.yaml")]
        config: PathBuf,
        /// Custom string payload to send
        #[arg(long = "payload", default_value = "PING")]
        payload: String,
    },
    /// Generate a cryptographically secure 32-byte (256-bit) hex key for transport.kcp.key
    Secret,
    /// List available network interfaces with MAC and IP addresses
    Iface,
    /// Print build and version information
    Version,
    /// Interactive configuration wizard that generates a YAML config file
    Wizard {
        /// Output YAML file path
        #[arg(short = 'o', long = "output", default_value = "config.yaml")]
        output: PathBuf,
    },
    /// Launch system/network monitor (glances or iftop)
    Monitor {
        /// Show live network connections via iftop instead of glances
        #[arg(short = 'c', long = "connections", default_value_t = false)]
        connections: bool,
    },
}

pub async fn execute() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run { config } => run::run_cmd(&config).await,
        Commands::Dump { config } => dump::dump_cmd(&config).await,
        Commands::Ping { config, payload } => ping::ping_cmd(&config, &payload).await,
        Commands::Secret => secret::secret_cmd(),
        Commands::Iface => iface::iface_cmd(),
        Commands::Version => version::version_cmd(),
        Commands::Wizard { output } => wizard::wizard_cmd(&output),
        Commands::Monitor { connections } => monitor::monitor_cmd(connections),
    }
}
