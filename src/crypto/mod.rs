pub mod fec;

use std::sync::atomic::{AtomicU64, Ordering};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use hkdf::Hkdf;
use parking_lot::Mutex;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::config::CipherKind;

/// Wire header layout (18 bytes):
///   [0..8]   u64 BE   session_id (64-bit CSPRNG, eliminates 32-bit birthday nonce collision)
///   [8]      u8       direction (0 = client->server, 1 = server->client) | flags
///   [9]      u8       reserved (0)
///   [10..18] u64 BE   packet sequence number (strictly monotonic per session+direction)
/// Followed by:
///   - AEAD modes: ciphertext + 16-byte authentication tag (total overhead = 34 bytes)
///   - None mode:  4-byte CRC32 + plaintext (total overhead = 22 bytes)
pub const WIRE_HEADER_LEN: usize = 18;
pub const AEAD_TAG_LEN: usize = 16;
pub const NONE_CRC_LEN: usize = 4;

pub const DIR_CLIENT_TO_SERVER: u8 = 0x00;
pub const DIR_SERVER_TO_CLIENT: u8 = 0x01;
pub const FLAG_FEC: u8 = 0x80;

const KDF_SALT: &[u8] = b"lucy-v2-kdf-salt-2026";
const KDF_ITERATIONS: u32 = 100_000;
const REPLAY_WINDOW_BITS: u64 = 2048;
const REPLAY_WORDS: usize = (REPLAY_WINDOW_BITS as usize) / 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("packet too short ({0} bytes)")]
    PacketTooShort(usize),
    #[error("authentication / integrity verification failed")]
    AuthenticationFailed,
    #[error("replayed or expired packet sequence {0}")]
    ReplayDetected(u64),
    #[error("direction mismatch (expected {expected}, got {got})")]
    DirectionMismatch { expected: u8, got: u8 },
    #[error("packet sequence counter exhausted")]
    SequenceExhausted,
}

/// Master key derived once at startup from the configured secret key.
/// Zeroized automatically on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    #[zeroize(skip)]
    kind: CipherKind,
    key: [u8; 32],
}

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterKey")
            .field("kind", &self.kind)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl MasterKey {
    pub fn derive(kind: CipherKind, password: &str) -> Self {
        let mut key = [0u8; 32];
        if kind.requires_key() {
            pbkdf2_hmac::<Sha256>(password.as_bytes(), KDF_SALT, KDF_ITERATIONS, &mut key);
        }
        Self { kind, key }
    }

    pub fn kind(&self) -> CipherKind {
        self.kind
    }

    pub fn overhead(&self) -> usize {
        match self.kind {
            CipherKind::None => WIRE_HEADER_LEN + NONE_CRC_LEN,
            _ => WIRE_HEADER_LEN + AEAD_TAG_LEN,
        }
    }

    /// Derive a per-session cipher with direction-separated keys and nonce prefixes.
    pub fn session_cipher(&self, session_id: u64, is_client: bool) -> SessionCipher {
        let (tx_dir, rx_dir) = if is_client {
            (DIR_CLIENT_TO_SERVER, DIR_SERVER_TO_CLIENT)
        } else {
            (DIR_SERVER_TO_CLIENT, DIR_CLIENT_TO_SERVER)
        };

        let (tx_key, tx_salt) = self.derive_dir_material(session_id, tx_dir);
        let (rx_key, rx_salt) = self.derive_dir_material(session_id, rx_dir);

        SessionCipher {
            session_id,
            tx_dir,
            rx_dir,
            tx_engine: CipherEngine::new(self.kind, &tx_key),
            rx_engine: CipherEngine::new(self.kind, &rx_key),
            tx_salt,
            rx_salt,
            tx_seq: AtomicU64::new(1),
            replay: Mutex::new(ReplayWindow::new()),
        }
    }

    fn derive_dir_material(&self, session_id: u64, dir: u8) -> ([u8; 32], [u8; 4]) {
        if self.kind == CipherKind::None {
            return ([0u8; 32], [0u8; 4]);
        }
        let sid_bytes = session_id.to_be_bytes();
        let mut info = [0u8; 20];
        info[0..11].copy_from_slice(b"lucy-v2-key");
        info[11..19].copy_from_slice(&sid_bytes);
        info[19] = dir;

        let hk = Hkdf::<Sha256>::new(Some(&sid_bytes), &self.key);
        let mut okm = [0u8; 36];
        // INFALLIBLE: okm length 36 <= 255 * 32 for HKDF-SHA256
        let _ = hk.expand(&info, &mut okm);

        let mut key = [0u8; 32];
        let mut salt = [0u8; 4];
        key.copy_from_slice(&okm[0..32]);
        salt.copy_from_slice(&okm[32..36]);
        okm.zeroize();
        (key, salt)
    }
}

enum CipherEngine {
    Aes256Gcm(Box<Aes256Gcm>),
    Aes128Gcm(Box<Aes128Gcm>),
    ChaCha20Poly1305(Box<ChaCha20Poly1305>),
    None,
}

impl CipherEngine {
    fn new(kind: CipherKind, key: &[u8; 32]) -> Self {
        match kind {
            CipherKind::Aes256Gcm => Self::Aes256Gcm(Box::new(Aes256Gcm::new(key.into()))),
            CipherKind::Aes128Gcm => {
                let k16: &[u8; 16] = (&key[0..16]).try_into().unwrap_or(&[0u8; 16]);
                Self::Aes128Gcm(Box::new(Aes128Gcm::new(k16.into())))
            }
            CipherKind::ChaCha20Poly1305 => {
                Self::ChaCha20Poly1305(Box::new(ChaCha20Poly1305::new(key.into())))
            }
            CipherKind::None => Self::None,
        }
    }

    fn encrypt_slice_detached(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        plaintext_in_out: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN], CryptoError> {
        let tag_bytes: [u8; AEAD_TAG_LEN] = match self {
            Self::Aes256Gcm(c) => {
                let tag = c
                    .encrypt_in_place_detached(AesNonce::from_slice(nonce), aad, plaintext_in_out)
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
                tag.into()
            }
            Self::Aes128Gcm(c) => {
                let tag = c
                    .encrypt_in_place_detached(AesNonce::from_slice(nonce), aad, plaintext_in_out)
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
                tag.into()
            }
            Self::ChaCha20Poly1305(c) => {
                let tag = c
                    .encrypt_in_place_detached(
                        ChaChaNonce::from_slice(nonce),
                        aad,
                        plaintext_in_out,
                    )
                    .map_err(|_| CryptoError::AuthenticationFailed)?;
                tag.into()
            }
            Self::None => [0u8; AEAD_TAG_LEN],
        };
        Ok(tag_bytes)
    }

    fn decrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext_and_tag: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        if ciphertext_and_tag.len() < AEAD_TAG_LEN {
            return Err(CryptoError::PacketTooShort(ciphertext_and_tag.len()));
        }
        let ct_len = ciphertext_and_tag.len() - AEAD_TAG_LEN;
        let mut tag_bytes = [0u8; AEAD_TAG_LEN];
        tag_bytes.copy_from_slice(&ciphertext_and_tag[ct_len..]);
        ciphertext_and_tag.truncate(ct_len);

        let res = match self {
            Self::Aes256Gcm(c) => c.decrypt_in_place_detached(
                AesNonce::from_slice(nonce),
                aad,
                ciphertext_and_tag,
                (&tag_bytes).into(),
            ),
            Self::Aes128Gcm(c) => c.decrypt_in_place_detached(
                AesNonce::from_slice(nonce),
                aad,
                ciphertext_and_tag,
                (&tag_bytes).into(),
            ),
            Self::ChaCha20Poly1305(c) => c.decrypt_in_place_detached(
                ChaChaNonce::from_slice(nonce),
                aad,
                ciphertext_and_tag,
                (&tag_bytes).into(),
            ),
            Self::None => Ok(()),
        };
        res.map_err(|_| CryptoError::AuthenticationFailed)
    }
}

/// 2048-packet sliding anti-replay window.
struct ReplayWindow {
    highest: u64,
    bitmap: [u64; REPLAY_WORDS],
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            highest: 0,
            bitmap: [0u64; REPLAY_WORDS],
        }
    }

    fn check_only(&self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest {
            return true;
        }
        let diff = self.highest - seq;
        if diff >= REPLAY_WINDOW_BITS {
            return false;
        }
        let word = (diff / 64) as usize;
        let bit = diff % 64;
        (self.bitmap[word] & (1u64 << bit)) == 0
    }

    fn mark(&mut self, seq: u64) -> bool {
        if seq == 0 {
            return false;
        }
        if seq > self.highest {
            let shift = seq - self.highest;
            if shift >= REPLAY_WINDOW_BITS {
                self.bitmap = [0u64; REPLAY_WORDS];
            } else {
                let word_shift = (shift / 64) as usize;
                let bit_shift = (shift % 64) as u32;
                for i in (0..REPLAY_WORDS).rev() {
                    let mut val = if i >= word_shift {
                        self.bitmap[i - word_shift] << bit_shift
                    } else {
                        0
                    };
                    if bit_shift > 0 && i > word_shift {
                        val |= self.bitmap[i - word_shift - 1] >> (64 - bit_shift);
                    }
                    self.bitmap[i] = val;
                }
            }
            self.highest = seq;
            self.bitmap[0] |= 1;
            true
        } else {
            let diff = self.highest - seq;
            if diff >= REPLAY_WINDOW_BITS {
                return false;
            }
            let word = (diff / 64) as usize;
            let bit = diff % 64;
            if (self.bitmap[word] & (1u64 << bit)) != 0 {
                return false;
            }
            self.bitmap[word] |= 1u64 << bit;
            true
        }
    }
}

/// Per-session authenticated packet codec.
pub struct SessionCipher {
    session_id: u64,
    tx_dir: u8,
    rx_dir: u8,
    tx_engine: CipherEngine,
    rx_engine: CipherEngine,
    tx_salt: [u8; 4],
    rx_salt: [u8; 4],
    tx_seq: AtomicU64,
    replay: Mutex<ReplayWindow>,
}

impl SessionCipher {
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    pub fn overhead(&self) -> usize {
        match self.tx_engine {
            CipherEngine::None => WIRE_HEADER_LEN + NONE_CRC_LEN,
            _ => WIRE_HEADER_LEN + AEAD_TAG_LEN,
        }
    }

    /// Peek `(session_id, direction, flags, pkt_seq)` from an unverified wire packet.
    pub fn peek_header(packet: &[u8]) -> Result<(u64, u8, u8, u64), CryptoError> {
        if packet.len() < WIRE_HEADER_LEN {
            return Err(CryptoError::PacketTooShort(packet.len()));
        }
        let sid = u64::from_be_bytes([
            packet[0], packet[1], packet[2], packet[3], packet[4], packet[5], packet[6], packet[7],
        ]);
        let dir = packet[8] & 0x01;
        let flags = packet[8] & 0xFE;
        let seq = u64::from_be_bytes([
            packet[10], packet[11], packet[12], packet[13], packet[14], packet[15], packet[16],
            packet[17],
        ]);
        Ok((sid, dir, flags, seq))
    }

    /// Seal `plaintext` into a single-allocation authenticated wire packet.
    pub fn seal(&self, plaintext: &[u8], flags: u8) -> Result<Vec<u8>, CryptoError> {
        let seq = self.tx_seq.fetch_add(1, Ordering::Relaxed);
        if seq == 0 || seq == u64::MAX {
            return Err(CryptoError::SequenceExhausted);
        }

        let dir_flags = (flags & 0xFE) | (self.tx_dir & 0x01);
        let mut header = [0u8; WIRE_HEADER_LEN];
        header[0..8].copy_from_slice(&self.session_id.to_be_bytes());
        header[8] = dir_flags;
        header[9] = 0;
        header[10..18].copy_from_slice(&seq.to_be_bytes());

        match self.tx_engine {
            CipherEngine::None => {
                let mut hasher = crc32fast::Hasher::new();
                hasher.update(&header);
                hasher.update(plaintext);
                let crc = hasher.finalize();

                let mut out = Vec::with_capacity(WIRE_HEADER_LEN + NONE_CRC_LEN + plaintext.len());
                out.extend_from_slice(&header);
                out.extend_from_slice(&crc.to_be_bytes());
                out.extend_from_slice(plaintext);
                Ok(out)
            }
            _ => {
                let nonce = make_nonce(self.tx_salt, seq);
                let mut out = Vec::with_capacity(WIRE_HEADER_LEN + plaintext.len() + AEAD_TAG_LEN);
                out.extend_from_slice(&header);
                out.extend_from_slice(plaintext);
                let tag = self.tx_engine.encrypt_slice_detached(
                    &nonce,
                    &header,
                    &mut out[WIRE_HEADER_LEN..],
                )?;
                out.extend_from_slice(&tag);
                Ok(out)
            }
        }
    }

    /// Open and authenticate a wire packet, returning `(flags, plaintext)`.
    /// Anti-replay state is mutated ONLY after cryptographic verification succeeds.
    pub fn open(&self, packet: &[u8]) -> Result<(u8, Vec<u8>), CryptoError> {
        let (sid, dir, flags, seq) = Self::peek_header(packet)?;
        if sid != self.session_id {
            return Err(CryptoError::AuthenticationFailed);
        }
        if dir != self.rx_dir {
            return Err(CryptoError::DirectionMismatch {
                expected: self.rx_dir,
                got: dir,
            });
        }

        // Pre-check replay before expensive AEAD work (without mutating state yet)
        if !self.replay.lock().check_only(seq) {
            return Err(CryptoError::ReplayDetected(seq));
        }

        let header = &packet[0..WIRE_HEADER_LEN];
        let payload = match self.rx_engine {
            CipherEngine::None => {
                if packet.len() < WIRE_HEADER_LEN + NONE_CRC_LEN {
                    return Err(CryptoError::PacketTooShort(packet.len()));
                }
                let expected_crc = u32::from_be_bytes([
                    packet[WIRE_HEADER_LEN],
                    packet[WIRE_HEADER_LEN + 1],
                    packet[WIRE_HEADER_LEN + 2],
                    packet[WIRE_HEADER_LEN + 3],
                ]);
                let body = &packet[WIRE_HEADER_LEN + NONE_CRC_LEN..];
                let mut hasher = crc32fast::Hasher::new();
                hasher.update(header);
                hasher.update(body);
                if hasher.finalize() != expected_crc {
                    return Err(CryptoError::AuthenticationFailed);
                }
                body.to_vec()
            }
            _ => {
                let nonce = make_nonce(self.rx_salt, seq);
                let mut body = packet[WIRE_HEADER_LEN..].to_vec();
                self.rx_engine.decrypt_in_place(&nonce, header, &mut body)?;
                body
            }
        };

        // Cryptographic verification succeeded — now commit seq to anti-replay window.
        if !self.replay.lock().mark(seq) {
            return Err(CryptoError::ReplayDetected(seq));
        }
        Ok((flags, payload))
    }
}

fn make_nonce(salt: [u8; 4], seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&salt);
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}
