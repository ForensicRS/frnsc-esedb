//! The checksum of a log segment (one 4096-byte unit of a log's data).
//!
//! It is the database page checksum, an ECC over the segment's 32-bit words in the low and high
//! halves of a `u64`, keyed by the segment's sector number. Ported from
//! `ChecksumNewFormatSlowly` (`dev/ese/src/checksum/checksum_amd64.cxx`) and its use for log
//! segments (`ese/_log/logwrite.cxx`) in Microsoft's Extensible-Storage-Engine, commit
//! `7030fe7`. Copyright (c) Microsoft Corporation. MIT licence.

use crate::ese::log::record::{le_u16, le_u32, le_u64};

/// Bytes a segment has; current logs use no other size.
const SEGMENT_SIZE: usize = 4096;
/// Flag, at offset 36 of the segment header, of the checksum format this computes.
const NEW_CHECKSUM_FORMAT: u32 = 0x2000;

/// All ones when `x` has an odd number of bits set.
fn parity_mask(x: u32) -> u32 {
    0u32.wrapping_sub(x.count_ones() & 1)
}

/// The checksum `segment` should carry in its first 8 bytes, which are not part of it.
pub fn segment_checksum(segment: &[u8]) -> u64 {
    let mut parity = 0u32;
    let mut columns = [0u32; 4];
    let mut row_index = 0xff80_0000u32;
    for (row, chunk) in segment.chunks_exact(16).enumerate() {
        let mut words = [0, 1, 2, 3].map(|i| le_u32(chunk, i * 4));
        if row == 0 {
            (words[0], words[1]) = (0, 0);
        }
        for (column, word) in columns.iter_mut().zip(words) {
            *column ^= word;
        }
        parity ^= row_index & parity_mask(words.iter().fold(0, |a, w| a ^ w));
        row_index = row_index.wrapping_add(0xff80_0080);
    }
    let [c0, c1, c2, c3] = columns;
    parity |= 0x0040_0000 & parity_mask(c0 ^ c1);
    parity |= 0x0000_0040 & parity_mask(c2 ^ c3);
    let (r0, r1) = (c0 ^ c2, c1 ^ c3);
    parity |= 0x0020_0000 & parity_mask(r0);
    parity |= 0x0000_0020 & parity_mask(r1);
    let xor = r0 ^ r1;

    let mut bits = 0u32;
    let mut bit_index = 0xffff_0000u32;
    for bit in 0..32 {
        if xor & (1 << bit) != 0 {
            bits ^= bit_index;
        }
        bit_index = bit_index.wrapping_add(0xffff_0001);
    }
    // High bits beyond the segment's size in bits don't exist.
    let size_mask = (segment.len() as u32).wrapping_shl(19).wrapping_sub(1);
    let ecc = (parity & 0xffe0_ffe0 & size_mask) | (bits & 0x001f_001f);
    let sector = u32::from(le_u16(segment, 10));
    (u64::from(ecc) << 32) | u64::from(xor ^ sector)
}

/// Whether `segment` is a whole segment in the current format carrying its own checksum.
pub fn segment_checksum_ok(segment: &[u8]) -> bool {
    segment.len() == SEGMENT_SIZE
        && le_u32(segment, 36) & NEW_CHECKSUM_FORMAT != 0
        && le_u64(segment, 0) == segment_checksum(segment)
}

#[cfg(test)]
mod tst {
    use super::*;

    fn segment() -> Vec<u8> {
        let mut s: Vec<u8> = (0..4096u32).map(|i| (i * 31 % 251) as u8).collect();
        // LGPOS at 8: byte 0, sector 7, generation 3; the flags say new checksum format.
        s[8..16].copy_from_slice(&[0, 0, 7, 0, 3, 0, 0, 0]);
        s[36..40].copy_from_slice(&0x2000u32.to_le_bytes());
        let sum = segment_checksum(&s).to_le_bytes();
        s[..8].copy_from_slice(&sum);
        s
    }

    #[test]
    fn a_segment_with_its_checksum_is_accepted_and_a_changed_one_is_not() {
        assert!(segment_checksum_ok(&segment()));
        for at in [0, 8, 40, 4095] {
            let mut s = segment();
            s[at] ^= 0x10;
            assert!(!segment_checksum_ok(&s), "byte {at}");
        }
        assert!(!segment_checksum_ok(&[0u8; 4096]));
        assert!(!segment_checksum_ok(&[1, 2, 3]));
    }

    /// Every live sector of the local log sets named in `ESE_LOG_DIRS` (colon-separated).
    /// The port is only right if this passes: a round trip cannot show it.
    #[test]
    #[ignore = "needs real logs, which are not committed"]
    fn real_segments_verify() {
        let dirs = std::env::var("ESE_LOG_DIRS").expect("ESE_LOG_DIRS");
        let (mut checked, mut bad) = (0u32, Vec::new());
        for dir in dirs.split(':') {
            for file in std::fs::read_dir(dir).unwrap() {
                let path = file.unwrap().path();
                if path.extension().is_none_or(|e| e != "log") {
                    continue;
                }
                let Ok(log) = crate::ese::log::LogFile::open(&path) else {
                    continue;
                };
                for sector in log.sectors() {
                    let sector = sector.unwrap();
                    if sector.classify(log.header()) == crate::ese::log::sector::SectorClass::Live {
                        checked += 1;
                        if !segment_checksum_ok(&sector.data) {
                            bad.push((path.clone(), sector.index));
                        }
                    }
                }
            }
        }
        println!("{checked} live sectors, {} failed", bad.len());
        assert!(checked > 0);
        assert!(bad.is_empty(), "{:?}", &bad[..bad.len().min(10)]);
    }
}
