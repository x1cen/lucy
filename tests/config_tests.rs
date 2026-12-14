use lucy::config::{CipherKind, Config, ConfigError, Role};

#[test]
fn all_example_configs_parse_and_validate() {
    let examples = [
        "example/client.yaml.example",
        "example/server.yaml.example",
        "example/client-balanced.yaml.example",
        "example/server-balanced.yaml.example",
        "example/client-highspeed.yaml.example",
        "example/server-highspeed.yaml.example",
    ];

    for path in examples {
        let cfg = Config::load_file(path)
            .unwrap_or_else(|e| panic!("example config '{path}' failed to validate: {e}"));
        assert!(!cfg.network.interface.is_empty());
        assert!(cfg.transport.kcp.mtu >= 200);
    }
}

#[test]
fn rejects_unknown_yaml_fields() {
    let yaml = r#"
role: "client"
unknown_typo_field: 123
network:
  interface: "eth0"
  ipv4:
    addr: "192.168.1.10:0"
    router_mac: "aa:bb:cc:dd:ee:ff"
server:
  addr: "10.0.0.1:9999"
transport:
  protocol: "kcp"
  kcp:
    block: "aes-256-gcm"
    key: "test-key"
"#;
    assert!(matches!(
        Config::from_yaml_str(yaml),
        Err(ConfigError::Yaml(_))
    ));
}

#[test]
fn rejects_legacy_unauthenticated_ciphers() {
    for weak in ["xor", "3des", "tea", "xtea", "blowfish", "cast5"] {
        assert!(
            CipherKind::parse(weak).is_err(),
            "cipher '{weak}' should be rejected"
        );
    }
    assert_eq!(CipherKind::parse("aes").unwrap(), CipherKind::Aes256Gcm);
    assert_eq!(
        CipherKind::parse("aes-256-gcm").unwrap(),
        CipherKind::Aes256Gcm
    );
    assert_eq!(CipherKind::parse("aes-128").unwrap(), CipherKind::Aes128Gcm);
    assert_eq!(
        CipherKind::parse("chacha20-poly1305").unwrap(),
        CipherKind::ChaCha20Poly1305
    );
    assert_eq!(CipherKind::parse("none").unwrap(), CipherKind::None);
}

#[test]
fn rejects_broken_cross_field_constraints_without_panicking() {
    // Missing server.addr on client, missing kcp block, server stealth, streambuf > smuxbuf, etc.
    let bad_client = r#"
role: "client"
network:
  interface: "eth0"
  ipv4:
    addr: "192.168.1.10:9999"
    router_mac: "aa:bb:cc:dd:ee:ff"
  tcp:
    local_flag: [""]
transport:
  protocol: "kcp"
  conn: 4
  kcp:
    block: "aes-256-gcm"
    key: ""
    dshard: 10
    pshard: 0
    smuxbuf: 65536
    streambuf: 131072
socks5:
  - listen: "127.0.0.1:1080"
    username: "alice"
    password: ""
    streams: 64
    rate_limit:
      enabled: true
      max_fails: 0
      block_for: "0s"
forward:
  - listen: "127.0.0.1:8080"
    target: ":80"
    protocol: "sctp"
"#;
    let err = Config::from_yaml_str(bad_client).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("server.addr"),
        "missing server.addr error: {msg}"
    );
    assert!(
        msg.contains("conn > 1"),
        "missing multi-conn port error: {msg}"
    );
    assert!(
        msg.contains("local_flag"),
        "missing empty tcp flag error: {msg}"
    );
    assert!(msg.contains("dshard"), "missing FEC shard error: {msg}");
    assert!(
        msg.contains("streambuf"),
        "missing streambuf>smuxbuf error: {msg}"
    );
    assert!(
        msg.contains("username and password"),
        "missing auth pair error: {msg}"
    );
    assert!(msg.contains("streams"), "missing max streams error: {msg}");
    assert!(
        msg.contains("block_for"),
        "missing zero block_for error: {msg}"
    );
    assert!(
        msg.contains("protocol"),
        "missing forward protocol error: {msg}"
    );
}

#[test]
fn rejects_server_port_mismatch_and_server_stealth() {
    let bad_server = r#"
role: "server"
listen:
  addr: ":9999"
network:
  interface: "eth0"
  ipv4:
    addr: "10.0.0.1:8888"
    router_mac: "aa:bb:cc:dd:ee:ff"
transport:
  protocol: "kcp"
  kcp:
    block: "none"
stealth:
  real_ip: "1.2.3.4"
"#;
    let err = Config::from_yaml_str(bad_server).unwrap_err().to_string();
    assert!(err.contains("must match network addr port"), "{err}");
    assert!(err.contains("stealth"), "{err}");
}

#[test]
fn valid_minimal_server_and_client_configs() {
    let srv_yaml = r#"
role: "server"
listen:
  addr: ":9999"
network:
  interface: "lo"
  ipv4:
    addr: "127.0.0.1:9999"
    router_mac: "00:00:00:00:00:00"
transport:
  protocol: "kcp"
  backend: "udp"
  kcp:
    block: "aes-256-gcm"
    key: "super-secret-key"
"#;
    let cfg = Config::from_yaml_str(srv_yaml).unwrap();
    assert_eq!(cfg.role, Role::Server);
    assert_eq!(cfg.network.port, 9999);
    assert_eq!(cfg.transport.kcp.cipher, CipherKind::Aes256Gcm);
}
