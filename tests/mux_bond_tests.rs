use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use lucy::bond::{BondReader, BondWriter};
use lucy::transport::mux::{MuxConfig, MuxSession};

#[tokio::test]
async fn mux_high_concurrency_and_half_close_preserve_exact_bytes() {
    let (a, b) = tokio::io::duplex(256 * 1024);
    let client_mux = Arc::new(MuxSession::new(
        a,
        MuxConfig::client(2 * 1024 * 1024, 512 * 1024),
    ));
    let server_mux = Arc::new(MuxSession::new(
        b,
        MuxConfig::server(2 * 1024 * 1024, 512 * 1024, 256),
    ));

    // Server echoes every stream until client half-closes (FIN), then sends trailing marker + FIN!
    let srv = server_mux.clone();
    let srv_task = tokio::spawn(async move {
        while let Some(mut strm) = srv.accept_stream().await {
            tokio::spawn(async move {
                let mut all = Vec::new();
                let _ = strm.read_to_end(&mut all).await;
                let _ = strm.write_all(&all).await;
                let _ = strm.write_all(b"::HALF_CLOSE_OK").await;
                let _ = strm.shutdown().await;
            });
        }
    });

    // Launch 48 concurrent streams transferring 64 KiB each
    let mut handles = Vec::new();
    for i in 0..48u8 {
        let cm = client_mux.clone();
        handles.push(tokio::spawn(async move {
            let mut strm = cm.open_stream().unwrap();
            let payload: Vec<u8> = (0..65536).map(|j| (j as u8).wrapping_add(i)).collect();
            strm.write_all(&payload).await.unwrap();
            // Half-close write direction only!
            strm.shutdown().await.unwrap();

            let mut resp = Vec::new();
            strm.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp.len(), payload.len() + 15);
            assert_eq!(&resp[..payload.len()], payload.as_slice());
            assert_eq!(&resp[payload.len()..], b"::HALF_CLOSE_OK");
        }));
    }

    for h in handles {
        h.await.unwrap();
    }

    client_mux.close();
    server_mux.close();
    srv_task.abort();
}

#[tokio::test]
async fn bond_multi_stream_out_of_order_and_single_stream_failover() {
    // 4 duplex streams simulating 4 parallel KCP connections.
    // Close reader #2 immediately so worker #2 hits BrokenPipe on write_all and transparently
    // re-dispatches its chunks onto the surviving healthy streams!
    let mut writers = Vec::new();
    let mut readers = Vec::new();
    for i in 0..4 {
        let (w, r) = tokio::io::duplex(16 * 1024);
        writers.push(w);
        if i == 2 {
            // Drop reader #2 immediately to trigger write-side failover!
            drop(r);
        } else {
            readers.push(r);
        }
    }

    let mut bond_writer = BondWriter::new(writers).unwrap();
    let mut bond_reader = BondReader::new(readers).unwrap();

    // Transfer 4 MiB of deterministic high-entropy data
    let total_size = 4 * 1024 * 1024;
    let payload: Vec<u8> = (0..total_size)
        .map(|i: usize| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8)
        .collect();
    let expected_hash = Sha256::digest(&payload);

    let send_data = payload.clone();
    let writer_task = tokio::spawn(async move {
        for chunk in send_data.chunks(65536) {
            bond_writer.write_all_bonded(chunk).await.unwrap();
        }
        bond_writer.finish().await.unwrap();
    });

    let mut received = Vec::with_capacity(total_size);
    let mut buf = vec![0u8; 32768];
    let read_res = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let n = bond_reader.read_bonded(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
    })
    .await;
    assert!(read_res.is_ok(), "bond reader timed out");
    writer_task.await.unwrap();

    assert_eq!(
        received.len(),
        total_size,
        "byte count mismatch after failover"
    );
    assert_eq!(
        Sha256::digest(&received),
        expected_hash,
        "SHA-256 mismatch after single-stream drop failover!"
    );
}
