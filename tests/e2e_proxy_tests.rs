use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

use lucy::client::TunnelClient;
use lucy::config::Config;
use lucy::metrics::{ConnTracker, Metrics};
use lucy::proxy::{forward, socks5};
use lucy::server::TunnelServer;

async fn free_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap().port()
}

async fn free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

async fn socks5_connect(
    proxy: SocketAddr,
    target: SocketAddr,
    auth: Option<(&str, &str)>,
) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await?;
    if let Some((user, pass)) = auth {
        s.write_all(&[0x05, 0x01, 0x02]).await?;
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp).await?;
        assert_eq!(resp, [0x05, 0x02]);
        let mut req = Vec::new();
        req.push(0x01);
        req.push(user.len() as u8);
        req.extend_from_slice(user.as_bytes());
        req.push(pass.len() as u8);
        req.extend_from_slice(pass.as_bytes());
        s.write_all(&req).await?;
        let mut aresp = [0u8; 2];
        s.read_exact(&mut aresp).await?;
        if aresp[1] != 0x00 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "socks5 auth rejected",
            ));
        }
    } else {
        s.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp).await?;
        assert_eq!(resp, [0x05, 0x00]);
    }

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    match target {
        SocketAddr::V4(v4) => {
            req.extend_from_slice(&v4.ip().octets());
            req.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(_) => unreachable!(),
    }
    s.write_all(&req).await?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await?;
    if rep[1] != 0x00 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("socks5 connect status 0x{:02x}", rep[1]),
        ));
    }
    Ok(s)
}

#[tokio::test]
async fn e2e_socks5_bonded_bulk_udp_associate_and_port_forward() {
    let tunnel_port = free_udp_port().await;
    let socks_port = free_tcp_port().await;
    let fwd_tcp_port = free_tcp_port().await;
    let fwd_udp_port = free_udp_port().await;

    // 1. Start a local bulk TCP target server (sends 2 MiB on connect, echoes client writes)
    let tcp_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_target_addr = tcp_target.local_addr().unwrap();
    let bulk_size = 2 * 1024 * 1024usize;
    let bulk_payload: Arc<Vec<u8>> = Arc::new(
        (0..bulk_size)
            .map(|i| ((i.wrapping_mul(73) ^ (i >> 5)) & 0xFF) as u8)
            .collect(),
    );
    let bulk_hash = Sha256::digest(&bulk_payload[..]);

    let bp = bulk_payload.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = tcp_target.accept().await {
            let bp = bp.clone();
            tokio::spawn(async move {
                let mut cmd = [0u8; 4];
                if conn.read_exact(&mut cmd).await.is_err() {
                    return;
                }
                if &cmd == b"BULK" {
                    let _ = conn.write_all(&bp).await;
                    let _ = conn.shutdown().await;
                } else {
                    let _ = conn.write_all(&cmd).await;
                    let mut rest = Vec::new();
                    let _ = conn.read_to_end(&mut rest).await;
                    let _ = conn.write_all(&rest).await;
                    let _ = conn.shutdown().await;
                }
            });
        }
    });

    // 2. Start a local UDP echo target server (including large 8192-byte datagrams!)
    let udp_target = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_target_addr = udp_target.local_addr().unwrap();
    let ut = udp_target.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, peer)) = ut.recv_from(&mut buf).await {
            let _ = ut.send_to(&buf[..n], peer).await;
        }
    });

    // 3. Configure and start TunnelServer + TunnelClient (AES-256-GCM + FEC 4:2 + 4 parallel conns + 4-stream bonding!)
    let server_yaml = format!(
        r#"
role: "server"
log:
  level: "error"
listen:
  addr: "127.0.0.1:{tunnel_port}"
network:
  interface: "lo"
  ipv4:
    addr: "127.0.0.1:{tunnel_port}"
    router_mac: "00:00:00:00:00:00"
transport:
  protocol: "kcp"
  backend: "udp"
  kcp:
    mode: "fast2"
    mtu: 1350
    rcvwnd: 1024
    sndwnd: 1024
    dshard: 4
    pshard: 2
    block: "aes-256-gcm"
    key: "integration-test-secret-key"
"#
    );

    let client_yaml = format!(
        r#"
role: "client"
log:
  level: "error"
socks5:
  - listen: "127.0.0.1:{socks_port}"
    username: "lucyuser"
    password: "lucypass"
    streams: 4
    rate_limit:
      enabled: true
      max_fails: 3
      block_for: "30s"
forward:
  - listen: "127.0.0.1:{fwd_tcp_port}"
    target: "{tcp_target_addr}"
    protocol: "tcp"
  - listen: "127.0.0.1:{fwd_udp_port}"
    target: "{udp_target_addr}"
    protocol: "udp"
network:
  interface: "lo"
  ipv4:
    addr: "127.0.0.1:0"
    router_mac: "00:00:00:00:00:00"
server:
  addr: "127.0.0.1:{tunnel_port}"
transport:
  protocol: "kcp"
  backend: "udp"
  conn: 4
  kcp:
    mode: "fast2"
    mtu: 1350
    rcvwnd: 1024
    sndwnd: 1024
    dshard: 4
    pshard: 2
    block: "aes-256-gcm"
    key: "integration-test-secret-key"
"#
    );

    let srv_cfg = Arc::new(Config::from_yaml_str(&server_yaml).unwrap());
    let cli_cfg = Arc::new(Config::from_yaml_str(&client_yaml).unwrap());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let server = TunnelServer::new(srv_cfg, Arc::new(Metrics::new()));
    let srv_rx = shutdown_rx.clone();
    let srv_handle = tokio::spawn(async move {
        let _ = server.run(srv_rx).await;
    });
    tokio::time::sleep(Duration::from_millis(100)).await;

    let client = TunnelClient::start(cli_cfg.clone(), Arc::new(Metrics::new()))
        .await
        .unwrap();
    let tracker = Arc::new(ConnTracker::new());

    // Verify application-level ping works
    let rtt = client.ping().await.unwrap();
    assert!(rtt < Duration::from_secs(2));

    // Start SOCKS5 and Forward listeners
    let s_cfg = cli_cfg.socks5[0].clone();
    let c1 = client.clone();
    let t1 = tracker.clone();
    let rx1 = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = socks5::run_socks5(s_cfg, c1, t1, rx1).await;
    });

    for f_cfg in cli_cfg.forward.clone() {
        let c2 = client.clone();
        let t2 = tracker.clone();
        let rx2 = shutdown_rx.clone();
        tokio::spawn(async move {
            let _ = forward::run_forward(f_cfg, c2, t2, rx2).await;
        });
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    let socks_addr: SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();

    // Test A: 4 concurrent 2 MiB bonded downloads via authenticated SOCKS5 (8 MiB total, exact SHA-256!)
    let mut bulk_tasks = Vec::new();
    for _ in 0..4 {
        bulk_tasks.push(tokio::spawn(async move {
            let mut s = socks5_connect(socks_addr, tcp_target_addr, Some(("lucyuser", "lucypass")))
                .await
                .unwrap();
            s.write_all(b"BULK").await.unwrap();
            s.shutdown().await.unwrap();
            let mut data = Vec::with_capacity(bulk_size);
            s.read_to_end(&mut data).await.unwrap();
            assert_eq!(data.len(), bulk_size);
            assert_eq!(Sha256::digest(&data), bulk_hash);
        }));
    }
    for t in bulk_tasks {
        t.await.unwrap();
    }

    // Test B: TCP Port Forwarding with half-close echo
    {
        let mut s = TcpStream::connect(format!("127.0.0.1:{fwd_tcp_port}"))
            .await
            .unwrap();
        let msg = b"ECHO-hello-from-tcp-forwarder-half-close!";
        s.write_all(msg).await.unwrap();
        s.shutdown().await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, msg);
    }

    // Test C: UDP Port Forwarding — exact boundary preservation (NO coalescing, NO 4KB truncation!)
    {
        let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fwd_addr: SocketAddr = format!("127.0.0.1:{fwd_udp_port}").parse().unwrap();
        for size in [32usize, 512, 4096, 8192, 12000] {
            let dgram: Vec<u8> = (0..size).map(|i| ((i * 13 + size) & 0xFF) as u8).collect();
            u.send_to(&dgram, fwd_addr).await.unwrap();
            let mut resp = vec![0u8; 65535];
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), u.recv_from(&mut resp))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                n, size,
                "UDP datagram size {size} was truncated or coalesced!"
            );
            assert_eq!(&resp[..n], dgram.as_slice());
        }
    }

    // Test D: SOCKS5 UDP ASSOCIATE (full RFC 1928)
    {
        let mut ctrl = TcpStream::connect(socks_addr).await.unwrap();
        ctrl.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut m = [0u8; 2];
        ctrl.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x02]);
        let mut auth_req = vec![0x01, 8];
        auth_req.extend_from_slice(b"lucyuser");
        auth_req.push(8);
        auth_req.extend_from_slice(b"lucypass");
        ctrl.write_all(&auth_req).await.unwrap();
        let mut ar = [0u8; 2];
        ctrl.read_exact(&mut ar).await.unwrap();
        assert_eq!(ar, [0x01, 0x00]);

        // Send UDP ASSOCIATE (CMD=0x03)
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        ctrl.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
        let relay_addr: SocketAddr = format!("127.0.0.1:{relay_port}").parse().unwrap();

        let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut dgram = vec![0x00, 0x00, 0x00, 0x01];
        if let SocketAddr::V4(v4) = udp_target_addr {
            dgram.extend_from_slice(&v4.ip().octets());
            dgram.extend_from_slice(&v4.port().to_be_bytes());
        }
        dgram.extend_from_slice(b"hello-socks5-udp-associate");
        u.send_to(&dgram, relay_addr).await.unwrap();

        let mut resp = vec![0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), u.recv_from(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&resp[10..n], b"hello-socks5-udp-associate");
        drop(ctrl);
    }

    // Test E: SOCKS5 Rate Limiting (3 failed auths -> blocked)
    {
        for _ in 0..3 {
            let err = socks5_connect(socks_addr, tcp_target_addr, Some(("lucyuser", "wrong")))
                .await
                .unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }
        // 4th attempt should be immediately rejected with NO ACCEPTABLE METHODS (0xFF)
        let mut s = TcpStream::connect(socks_addr).await.unwrap();
        s.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp).await.unwrap();
        assert_eq!(
            resp,
            [0x05, 0xFF],
            "rate limiter failed to block after max_fails"
        );
    }

    let _ = shutdown_tx.send(true);
    client.shutdown().await;
    let _ = tokio::time::timeout(Duration::from_secs(3), srv_handle).await;
}

#[tokio::test]
async fn e2e_egress_acl_blocks_private_loopback_targets() {
    let tunnel_port = free_udp_port().await;
    let tcp_target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_target_addr = tcp_target.local_addr().unwrap();

    let server_yaml = format!(
        r#"
role: "server"
log:
  level: "error"
listen:
  addr: "127.0.0.1:{tunnel_port}"
network:
  interface: "lo"
  ipv4:
    addr: "127.0.0.1:{tunnel_port}"
    router_mac: "00:00:00:00:00:00"
transport:
  protocol: "kcp"
  backend: "udp"
  kcp:
    block: "aes-256-gcm"
    key: "acl-test-key"
security:
  allow_private_targets: false
"#
    );
    let client_yaml = format!(
        r#"
role: "client"
log:
  level: "error"
network:
  interface: "lo"
  ipv4:
    addr: "127.0.0.1:0"
    router_mac: "00:00:00:00:00:00"
server:
  addr: "127.0.0.1:{tunnel_port}"
transport:
  protocol: "kcp"
  backend: "udp"
  kcp:
    block: "aes-256-gcm"
    key: "acl-test-key"
"#
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server = TunnelServer::new(
        Arc::new(Config::from_yaml_str(&server_yaml).unwrap()),
        Arc::new(Metrics::new()),
    );
    let srv_rx = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = server.run(srv_rx).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let client = TunnelClient::start(
        Arc::new(Config::from_yaml_str(&client_yaml).unwrap()),
        Arc::new(Metrics::new()),
    )
    .await
    .unwrap();

    let target = lucy::protocol::TargetAddr::new("127.0.0.1", tcp_target_addr.port()).unwrap();
    let (_strm, status) = client.dial_tcp(target).await.unwrap();
    assert_eq!(
        status,
        lucy::protocol::ConnectStatus::NotAllowed,
        "server egress ACL must reject loopback targets when allow_private_targets=false"
    );

    let _ = shutdown_tx.send(true);
    client.shutdown().await;
}
