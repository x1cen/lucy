use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::client::TunnelClient;
use crate::config::{Config, Role};
use crate::metrics::{ConnTracker, Metrics};
use crate::proxy::{forward, socks5};
use crate::server::TunnelServer;

pub async fn run_cmd(config_path: &Path) -> Result<()> {
    let cfg = Config::load_file(config_path)
        .with_context(|| format!("failed to load config '{}'", config_path.display()))?;

    init_logging(cfg.log_level);
    for w in &cfg.warnings {
        warn!("{w}");
    }

    let cfg = Arc::new(cfg);
    let metrics = Arc::new(Metrics::new());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Unified SIGINT + SIGTERM signal handler
    tokio::spawn(async move {
        wait_shutdown_signal().await;
        info!("shutdown signal received");
        let _ = shutdown_tx.send(true);
    });

    match cfg.role {
        Role::Server => {
            let srv = TunnelServer::new(cfg, metrics);
            srv.run(shutdown_rx).await?;
        }
        Role::Client => {
            let client = TunnelClient::start(cfg.clone(), metrics)
                .await
                .context("failed to start tunnel client")?;
            let tracker = Arc::new(ConnTracker::new());

            let mut tasks = JoinSet::new();

            for socks_cfg in cfg.socks5.clone() {
                let c = client.clone();
                let t = tracker.clone();
                let rx = shutdown_rx.clone();
                tasks.spawn(async move { socks5::run_socks5(socks_cfg, c, t, rx).await });
            }

            for fwd_cfg in cfg.forward.clone() {
                let c = client.clone();
                let t = tracker.clone();
                let rx = shutdown_rx.clone();
                tasks.spawn(async move { forward::run_forward(fwd_cfg, c, t, rx).await });
            }

            // Wait for shutdown signal or fatal listener bind failure
            let mut rx = shutdown_rx.clone();
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                    maybe_res = tasks.join_next(), if !tasks.is_empty() => {
                        match maybe_res {
                            Some(Ok(Err(e))) => {
                                client.shutdown().await;
                                return Err(e.into());
                            }
                            Some(Err(e)) => {
                                client.shutdown().await;
                                return Err(e.into());
                            }
                            _ => {}
                        }
                    }
                }
            }

            // Drain listener tasks cleanly
            while tasks.join_next().await.is_some() {}
            client.shutdown().await;
        }
    }

    Ok(())
}

fn init_logging(level: crate::config::LogLevel) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level.as_filter_str()));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
