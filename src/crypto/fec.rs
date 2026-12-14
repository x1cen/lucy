use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use reed_solomon_erasure::galois_8::ReedSolomon;
use thiserror::Error;

/// FEC shard wire header (8 bytes):
///   [0..4]  u32 BE  group_id
///   [4]     u8      shard_idx (0..data_shards+parity_shards)
///   [5]     u8      data_shards
///   [6]     u8      parity_shards
///   [7]     u8      reserved (0)
/// Followed by:
///   [8..10] u16 BE  original_payload_len (inside the RS-protected shard body!)
///   [10..]  bytes   payload (zero-padded to uniform group shard_size)
pub const FEC_HEADER_LEN: usize = 8;
pub const FEC_LEN_PREFIX: usize = 2;
pub const FEC_OVERHEAD: usize = FEC_HEADER_LEN + FEC_LEN_PREFIX;

const MAX_PENDING_GROUPS: usize = 256;
const MAX_COMPLETED_GROUPS: usize = 1024;
const GROUP_TTL: Duration = Duration::from_secs(2);

#[derive(Debug, Error)]
pub enum FecError {
    #[error("invalid FEC shard parameters: data={data}, parity={parity}")]
    InvalidShards { data: usize, parity: usize },
    #[error("reed-solomon error: {0}")]
    Codec(String),
    #[error("malformed FEC packet")]
    MalformedPacket,
}

pub struct FecEncoder {
    rs: ReedSolomon,
    data_shards: usize,
    parity_shards: usize,
    group_id: u32,
    pending: Vec<Vec<u8>>,
    max_len: usize,
}

impl FecEncoder {
    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self, FecError> {
        if data_shards == 0 || parity_shards == 0 || data_shards + parity_shards > 255 {
            return Err(FecError::InvalidShards {
                data: data_shards,
                parity: parity_shards,
            });
        }
        let rs = ReedSolomon::new(data_shards, parity_shards)
            .map_err(|e| FecError::Codec(e.to_string()))?;
        Ok(Self {
            rs,
            data_shards,
            parity_shards,
            group_id: 0,
            pending: Vec::with_capacity(data_shards),
            max_len: 0,
        })
    }

    /// Encode one data payload into its FEC data shard packet, plus parity shard packets
    /// once `data_shards` packets have been collected for the current group.
    pub fn encode(&mut self, payload: &[u8]) -> Result<Vec<Vec<u8>>, FecError> {
        if payload.len() > u16::MAX as usize {
            return Err(FecError::MalformedPacket);
        }
        let shard_idx = self.pending.len();
        let body_len = FEC_LEN_PREFIX + payload.len();

        let mut body = Vec::with_capacity(body_len);
        body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        body.extend_from_slice(payload);

        let mut data_pkt = Vec::with_capacity(FEC_HEADER_LEN + body.len());
        write_fec_header(
            &mut data_pkt,
            self.group_id,
            shard_idx as u8,
            self.data_shards as u8,
            self.parity_shards as u8,
        );
        data_pkt.extend_from_slice(&body);

        if body.len() > self.max_len {
            self.max_len = body.len();
        }
        self.pending.push(body);

        let mut out = vec![data_pkt];

        if self.pending.len() == self.data_shards {
            let shard_size = self.max_len.max(FEC_LEN_PREFIX);
            let mut shards: Vec<Vec<u8>> =
                Vec::with_capacity(self.data_shards + self.parity_shards);
            for mut s in self.pending.drain(..) {
                s.resize(shard_size, 0);
                shards.push(s);
            }
            for _ in 0..self.parity_shards {
                shards.push(vec![0u8; shard_size]);
            }

            self.rs
                .encode(&mut shards)
                .map_err(|e| FecError::Codec(e.to_string()))?;

            for (p_idx, parity_body) in shards.iter().skip(self.data_shards).enumerate() {
                let mut pkt = Vec::with_capacity(FEC_HEADER_LEN + shard_size);
                write_fec_header(
                    &mut pkt,
                    self.group_id,
                    (self.data_shards + p_idx) as u8,
                    self.data_shards as u8,
                    self.parity_shards as u8,
                );
                pkt.extend_from_slice(parity_body);
                out.push(pkt);
            }

            self.group_id = self.group_id.wrapping_add(1);
            self.max_len = 0;
        }

        Ok(out)
    }
}

struct DecodeGroup {
    created_at: Instant,
    shards: Vec<Option<Vec<u8>>>,
    received: usize,
    delivered_data: Vec<bool>,
    reconstructed: bool,
    max_body_len: usize,
}

pub struct FecDecoder {
    rs: ReedSolomon,
    data_shards: usize,
    parity_shards: usize,
    groups: HashMap<u32, DecodeGroup>,
    completed: HashSet<u32>,
    completed_order: VecDeque<u32>,
}

impl FecDecoder {
    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self, FecError> {
        if data_shards == 0 || parity_shards == 0 || data_shards + parity_shards > 255 {
            return Err(FecError::InvalidShards {
                data: data_shards,
                parity: parity_shards,
            });
        }
        let rs = ReedSolomon::new(data_shards, parity_shards)
            .map_err(|e| FecError::Codec(e.to_string()))?;
        Ok(Self {
            rs,
            data_shards,
            parity_shards,
            groups: HashMap::new(),
            completed: HashSet::with_capacity(MAX_COMPLETED_GROUPS),
            completed_order: VecDeque::with_capacity(MAX_COMPLETED_GROUPS),
        })
    }

    /// Feed a received FEC packet. Returns 0, 1, or more recovered original data payloads
    /// and the number of parity-reconstructed packets.
    pub fn decode(&mut self, packet: &[u8]) -> Result<(Vec<Vec<u8>>, usize), FecError> {
        if packet.len() < FEC_HEADER_LEN + FEC_LEN_PREFIX {
            return Err(FecError::MalformedPacket);
        }
        let group_id = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
        let shard_idx = packet[4] as usize;
        let d = packet[5] as usize;
        let p = packet[6] as usize;

        if d != self.data_shards || p != self.parity_shards || shard_idx >= d + p {
            return Err(FecError::MalformedPacket);
        }

        // O(1) skip for trailing parity/duplicate shards of already-completed groups!
        if self.completed.contains(&group_id) {
            return Ok((Vec::new(), 0));
        }

        let now = Instant::now();
        self.evict_stale(now);

        let body = &packet[FEC_HEADER_LEN..];
        let mut results = Vec::new();
        let mut recovered_count = 0usize;

        let group = self.groups.entry(group_id).or_insert_with(|| DecodeGroup {
            created_at: now,
            shards: vec![None; d + p],
            received: 0,
            delivered_data: vec![false; d],
            reconstructed: false,
            max_body_len: 0,
        });

        if group.shards[shard_idx].is_some() {
            // Duplicate shard
            return Ok((results, 0));
        }

        if body.len() > group.max_body_len {
            group.max_body_len = body.len();
        }
        group.shards[shard_idx] = Some(body.to_vec());
        group.received += 1;

        // Immediately emit data shard if not yet delivered
        if shard_idx < d
            && !group.delivered_data[shard_idx]
            && let Some(orig) = extract_original_payload(body)
        {
            group.delivered_data[shard_idx] = true;
            results.push(orig);
        }

        // If we have enough shards and still have undelivered data shards, reconstruct!
        let all_data_delivered = group.delivered_data.iter().all(|&x| x);
        if !all_data_delivered && !group.reconstructed && group.received >= d {
            let shard_size = group.max_body_len;
            for shard in group.shards.iter_mut().flatten() {
                if shard.len() < shard_size {
                    shard.resize(shard_size, 0);
                }
            }
            if self.rs.reconstruct(&mut group.shards).is_ok() {
                group.reconstructed = true;
                for i in 0..d {
                    if !group.delivered_data[i]
                        && let Some(ref recovered_body) = group.shards[i]
                        && let Some(orig) = extract_original_payload(recovered_body)
                    {
                        group.delivered_data[i] = true;
                        results.push(orig);
                        recovered_count += 1;
                    }
                }
            }
        }

        // Remove fully completed groups immediately and remember their ID so trailing
        // parity shards do not allocate zombie groups.
        if group.delivered_data.iter().all(|&x| x) {
            self.groups.remove(&group_id);
            if self.completed.insert(group_id) {
                self.completed_order.push_back(group_id);
                while self.completed_order.len() > MAX_COMPLETED_GROUPS {
                    if let Some(old) = self.completed_order.pop_front() {
                        self.completed.remove(&old);
                    }
                }
            }
        }

        Ok((results, recovered_count))
    }

    fn evict_stale(&mut self, now: Instant) {
        self.groups
            .retain(|_, g| now.duration_since(g.created_at) <= GROUP_TTL);
        while self.groups.len() >= MAX_PENDING_GROUPS {
            if let Some(oldest_key) = self
                .groups
                .iter()
                .min_by_key(|(_, g)| g.created_at)
                .map(|(k, _)| *k)
            {
                self.groups.remove(&oldest_key);
            } else {
                break;
            }
        }
    }
}

fn write_fec_header(buf: &mut Vec<u8>, group_id: u32, shard_idx: u8, d: u8, p: u8) {
    buf.extend_from_slice(&group_id.to_be_bytes());
    buf.push(shard_idx);
    buf.push(d);
    buf.push(p);
    buf.push(0);
}

fn extract_original_payload(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() < FEC_LEN_PREFIX {
        return None;
    }
    let orig_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if FEC_LEN_PREFIX + orig_len > body.len() {
        return None;
    }
    Some(body[FEC_LEN_PREFIX..FEC_LEN_PREFIX + orig_len].to_vec())
}
