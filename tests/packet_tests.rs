use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use lucy::config::{MacAddr, TcpFlags};
use lucy::transport::packet::{
    CraftParams, ETH_HDR_LEN, IPV4_HDR_LEN, TcpFlowState, craft_tcp_frame, ipv4_header_checksum,
    parse_tcp_frame, tcp_checksum_v4,
};

#[test]
fn ipv4_syn_and_data_frames_craft_and_parse_with_valid_checksums() {
    let src_mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let dst_mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    let src_ip = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 2));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(10, 20, 0, 2));

    let mut client_flow = TcpFlowState::new_client();
    let (syn_seq, _, id1, ts1, _) = client_flow.next_tx(0, true);

    let mut buf = Vec::new();
    craft_tcp_frame(
        &CraftParams {
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            src_port: 41234,
            dst_port: 9999,
            seq: syn_seq,
            ack: 0,
            flags: TcpFlags::SYN_ONLY,
            ipv4_id: id1,
            ts_val: ts1,
            ts_ecr: 0,
            payload: &[],
        },
        &mut buf,
    )
    .unwrap();

    // Verify RFC 1071 IPv4 header checksum validates to 0
    assert_eq!(
        ipv4_header_checksum(&buf[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN]),
        0
    );
    // Verify TCP checksum validates to 0
    assert_eq!(
        tcp_checksum_v4(
            Ipv4Addr::new(10, 10, 0, 2),
            Ipv4Addr::new(10, 20, 0, 2),
            &buf[ETH_HDR_LEN + IPV4_HDR_LEN..]
        ),
        0
    );

    let parsed = parse_tcp_frame(&buf).unwrap();
    assert_eq!(parsed.src_ip, src_ip);
    assert_eq!(parsed.dst_ip, dst_ip);
    assert_eq!(parsed.src_port, 41234);
    assert_eq!(parsed.dst_port, 9999);
    assert_eq!(parsed.seq, syn_seq);
    assert!(parsed.flags.is_syn());
    assert_eq!(parsed.ts_val, Some(ts1));
    assert!(parsed.payload.is_empty());

    // Server processes SYN and replies SYN+ACK
    let mut server_flow = TcpFlowState::new_server_from_rx(parsed.seq, 0, true, parsed.ts_val);
    let (sa_seq, sa_ack, id2, ts2, ecr2) = server_flow.next_tx(0, true);
    assert_eq!(sa_ack, syn_seq.wrapping_add(1));
    assert_eq!(ecr2, ts1);

    // Client observes SYN+ACK and sends payload
    client_flow.observe_rx(sa_seq, 0, true, Some(ts2));
    let payload = b"encrypted-kcp-segment-data";
    let (d_seq, d_ack, id3, ts3, ecr3) = client_flow.next_tx(payload.len(), false);
    assert_eq!(d_seq, syn_seq.wrapping_add(1));
    assert_eq!(d_ack, sa_seq.wrapping_add(1));
    assert_eq!(ecr3, ts2);

    craft_tcp_frame(
        &CraftParams {
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            src_port: 41234,
            dst_port: 9999,
            seq: d_seq,
            ack: d_ack,
            flags: TcpFlags::PSH_ACK,
            ipv4_id: id3,
            ts_val: ts3,
            ts_ecr: ecr3,
            payload,
        },
        &mut buf,
    )
    .unwrap();

    let parsed2 = parse_tcp_frame(&buf).unwrap();
    assert_eq!(parsed2.payload, payload);
    assert_eq!(parsed2.seq, d_seq);
    assert_eq!(parsed2.ack, d_ack);
    assert_ne!(id1, id2);
}

#[test]
fn ipv6_frame_crafts_and_parses_cleanly() {
    let src_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    let dst_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
    let payload = vec![0x5A; 1300];
    let mut buf = Vec::new();
    craft_tcp_frame(
        &CraftParams {
            src_mac: MacAddr([1, 2, 3, 4, 5, 6]),
            dst_mac: MacAddr([6, 5, 4, 3, 2, 1]),
            src_ip,
            dst_ip,
            src_port: 50000,
            dst_port: 9999,
            seq: 123456,
            ack: 654321,
            flags: TcpFlags::PSH_ACK,
            ipv4_id: 0,
            ts_val: 1000,
            ts_ecr: 900,
            payload: &payload,
        },
        &mut buf,
    )
    .unwrap();

    let parsed = parse_tcp_frame(&buf).unwrap();
    assert_eq!(parsed.src_ip, src_ip);
    assert_eq!(parsed.dst_ip, dst_ip);
    assert_eq!(parsed.payload, payload.as_slice());
}

#[test]
fn malformed_and_truncated_frames_never_panic() {
    for len in 0..80 {
        let garbage = vec![0xFFu8; len];
        let _ = parse_tcp_frame(&garbage);
    }
    assert!(parse_tcp_frame(&[]).is_none());
}
