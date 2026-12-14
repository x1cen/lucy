use lucy::config::CipherKind;
use lucy::crypto::fec::{FecDecoder, FecEncoder};
use lucy::crypto::{CryptoError, FLAG_FEC, MasterKey};

#[test]
fn aead_ciphers_roundtrip_tamper_replay_and_direction_isolation() {
    for kind in [
        CipherKind::Aes256Gcm,
        CipherKind::Aes128Gcm,
        CipherKind::ChaCha20Poly1305,
        CipherKind::None,
    ] {
        let mk = MasterKey::derive(kind, "super-secret-passphrase-123");
        let client = mk.session_cipher(0x1234_5678, true);
        let server = mk.session_cipher(0x1234_5678, false);

        let pt = b"hello lucy v2 packet payload!";
        let pkt = client.seal(pt, FLAG_FEC).unwrap();

        // Direction isolation: client cannot decrypt its own C->S packet
        assert!(matches!(
            client.open(&pkt),
            Err(CryptoError::DirectionMismatch { .. })
        ));

        // Tamper detection: flipping any bit in payload or header fails authentication
        let mut tampered = pkt.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            server.open(&tampered),
            Err(CryptoError::AuthenticationFailed)
        );

        // Valid open succeeds even after failed tamper attempt (replay window unpolluted!)
        let (flags, opened) = server.open(&pkt).unwrap();
        assert_eq!(flags, FLAG_FEC);
        assert_eq!(opened, pt);

        // Exact replay is rejected
        assert!(matches!(
            server.open(&pkt),
            Err(CryptoError::ReplayDetected(1))
        ));

        // Reverse direction works independently
        let reply = server.seal(b"server-ack", 0).unwrap();
        let (rflags, ropened) = client.open(&reply).unwrap();
        assert_eq!(rflags, 0);
        assert_eq!(ropened, b"server-ack");
    }
}

#[test]
fn sliding_replay_window_tolerates_reordering_and_rejects_expired() {
    let mk = MasterKey::derive(CipherKind::Aes256Gcm, "reorder-key");
    let client = mk.session_cipher(42, true);
    let server = mk.session_cipher(42, false);

    // Generate 2500 packets
    let pkts: Vec<Vec<u8>> = (0..2500u32)
        .map(|i| client.seal(&i.to_be_bytes(), 0).unwrap())
        .collect();

    // Deliver packet 2499 first (advances highest to 2500)
    assert!(server.open(&pkts[2499]).is_ok());

    // Packet 2000 is within the 2048-packet window -> accepted out of order!
    let (_, data) = server.open(&pkts[2000]).unwrap();
    assert_eq!(data, 2000u32.to_be_bytes());

    // Duplicate of 2000 -> rejected
    assert!(matches!(
        server.open(&pkts[2000]),
        Err(CryptoError::ReplayDetected(_))
    ));

    // Packet 0 is older than 2048 behind highest -> rejected as expired replay
    assert!(matches!(
        server.open(&pkts[0]),
        Err(CryptoError::ReplayDetected(1))
    ));
}

#[test]
fn fec_recovers_multiple_lost_data_shards() {
    let mut enc = FecEncoder::new(4, 2).unwrap();
    let mut dec = FecDecoder::new(4, 2).unwrap();

    let originals: Vec<Vec<u8>> = vec![
        b"packet-zero".to_vec(),
        b"packet-one-longer-payload-here".to_vec(),
        b"pkt2".to_vec(),
        vec![0xAB; 1200],
    ];

    let mut all_shards = Vec::new();
    for orig in &originals {
        all_shards.extend(enc.encode(orig).unwrap());
    }
    assert_eq!(all_shards.len(), 6); // 4 data + 2 parity

    // Drop data shards 1 and 3 (33% loss!) and deliver remaining 2 data + 2 parity shards
    let mut recovered = Vec::new();
    let mut total_fec_recoveries = 0usize;
    for idx in [0usize, 2, 4, 5] {
        let (pkts, rec) = dec.decode(&all_shards[idx]).unwrap();
        recovered.extend(pkts);
        total_fec_recoveries += rec;
    }

    assert_eq!(total_fec_recoveries, 2);
    assert_eq!(recovered.len(), 4);
    for orig in &originals {
        assert!(recovered.contains(orig), "missing recovered payload");
    }
}
