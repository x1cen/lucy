use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use thiserror::Error;

/// TCP header flag bits (9 bits including NS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpFlags {
    pub bits: u16,
}

impl TcpFlags {
    pub const FIN: u16 = 1 << 0;
    pub const SYN: u16 = 1 << 1;
    pub const RST: u16 = 1 << 2;
    pub const PSH: u16 = 1 << 3;
    pub const ACK: u16 = 1 << 4;
    pub const URG: u16 = 1 << 5;
    pub const ECE: u16 = 1 << 6;
    pub const CWR: u16 = 1 << 7;
    pub const NS: u16 = 1 << 8;

    pub const PSH_ACK: Self = Self {
        bits: Self::PSH | Self::ACK,
    };

    pub const SYN_ONLY: Self = Self { bits: Self::SYN };

    pub const SYN_ACK: Self = Self {
        bits: Self::SYN | Self::ACK,
    };

    pub const ACK_ONLY: Self = Self { bits: Self::ACK };

    pub fn from_bits(bits: u16) -> Self {
        Self {
            bits: bits & 0x01FF,
        }
    }

    /// Parse flag string such as `"PA"`, `"SA"`, `"A"`, `"FPU"`.
    pub fn parse(s: &str) -> Result<Self, TcpFlagParseError> {
        if s.is_empty() {
            return Err(TcpFlagParseError::Empty);
        }
        let mut bits = 0u16;
        for ch in s.chars() {
            match ch {
                'F' => bits |= Self::FIN,
                'S' => bits |= Self::SYN,
                'R' => bits |= Self::RST,
                'P' => bits |= Self::PSH,
                'A' => bits |= Self::ACK,
                'U' => bits |= Self::URG,
                'E' => bits |= Self::ECE,
                'C' => bits |= Self::CWR,
                'N' => bits |= Self::NS,
                other => return Err(TcpFlagParseError::InvalidChar(other)),
            }
        }
        Ok(Self { bits })
    }

    pub fn is_syn(self) -> bool {
        (self.bits & Self::SYN) != 0
    }

    pub fn is_ack(self) -> bool {
        (self.bits & Self::ACK) != 0
    }

    pub fn is_rst(self) -> bool {
        (self.bits & Self::RST) != 0
    }

    pub fn is_fin(self) -> bool {
        (self.bits & Self::FIN) != 0
    }

    pub fn ns(self) -> bool {
        (self.bits & Self::NS) != 0
    }

    /// Lower 8 TCP flag bits (byte offset 13 of TCP header).
    pub fn low_byte(self) -> u8 {
        (self.bits & 0xFF) as u8
    }

    /// Encode flags into protocol bitfield (compatible with wire layout).
    pub fn to_wire_u16(self) -> u16 {
        self.bits & 0x01FF
    }
}

impl fmt::Display for TcpFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MAP: [(u16, char); 9] = [
            (TcpFlags::FIN, 'F'),
            (TcpFlags::SYN, 'S'),
            (TcpFlags::RST, 'R'),
            (TcpFlags::PSH, 'P'),
            (TcpFlags::ACK, 'A'),
            (TcpFlags::URG, 'U'),
            (TcpFlags::ECE, 'E'),
            (TcpFlags::CWR, 'C'),
            (TcpFlags::NS, 'N'),
        ];
        for (bit, ch) in MAP {
            if (self.bits & bit) != 0 {
                write!(f, "{ch}")?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TcpFlagParseError {
    #[error("TCP flag specification cannot be empty")]
    Empty,
    #[error("invalid TCP flag character '{0}' (valid: F, S, R, P, A, U, E, C, N)")]
    InvalidChar(char),
}

/// Lock-free round-robin cycler over a non-empty list of TCP flags.
/// Starts at index 0 on the first call to `next()`.
#[derive(Debug)]
pub struct TcpFlagCycle {
    flags: Vec<TcpFlags>,
    idx: AtomicUsize,
}

impl TcpFlagCycle {
    pub fn new(flags: Vec<TcpFlags>) -> Self {
        let flags = if flags.is_empty() {
            vec![TcpFlags::PSH_ACK]
        } else {
            flags
        };
        Self {
            flags,
            idx: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub fn next(&self) -> TcpFlags {
        let n = self.flags.len();
        if n == 1 {
            return self.flags[0];
        }
        let i = self.idx.fetch_add(1, Ordering::Relaxed);
        self.flags[i % n]
    }

    pub fn as_slice(&self) -> &[TcpFlags] {
        &self.flags
    }
}

impl Clone for TcpFlagCycle {
    fn clone(&self) -> Self {
        Self::new(self.flags.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_flags() {
        let f = TcpFlags::parse("FSRPAUECN").unwrap();
        assert_eq!(f.bits, 0x01FF);
        assert_eq!(f.to_string(), "FSRPAUECN");
        assert!(f.is_syn());
        assert!(f.is_ack());
        assert!(f.ns());
    }

    #[test]
    fn rejects_empty_and_invalid() {
        assert_eq!(TcpFlags::parse(""), Err(TcpFlagParseError::Empty));
        assert_eq!(
            TcpFlags::parse("pa"),
            Err(TcpFlagParseError::InvalidChar('p'))
        );
        assert_eq!(
            TcpFlags::parse("PX"),
            Err(TcpFlagParseError::InvalidChar('X'))
        );
    }

    #[test]
    fn cycle_starts_at_index_zero() {
        let c = TcpFlagCycle::new(vec![
            TcpFlags::SYN_ACK,
            TcpFlags::PSH_ACK,
            TcpFlags::ACK_ONLY,
        ]);
        assert_eq!(c.next(), TcpFlags::SYN_ACK);
        assert_eq!(c.next(), TcpFlags::PSH_ACK);
        assert_eq!(c.next(), TcpFlags::ACK_ONLY);
        assert_eq!(c.next(), TcpFlags::SYN_ACK);
    }
}
