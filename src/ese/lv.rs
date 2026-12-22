//! Long-value reassembly for ESE databases.
//!
//! ESE stores large binary and text column values (LongBinary, LongText) in a
//! dedicated B-tree per table.  Each value is split into one or more segments,
//! keyed by a long-value ID of 4 or 8 bytes (LVID, big-endian) plus an optional 4-byte
//! chunk offset.  `LongValueStore` traverses that B-tree and reassembles each
//! LVID into a contiguous `Vec<u8>`.

use std::collections::{HashMap, HashSet};

use forensic_rs::err::ForensicResult;

use crate::ese::{
    compression::decompress, header::Header, page::entries::PageEntry, reader::PageReader, tree,
};

/// Reassembled long values for one table, keyed by LVID.
pub struct LongValueStore {
    values: HashMap<u64, Vec<u8>>,
    /// Values whose bytes here are not the whole value: cut at a gap or an overlap, or of a
    /// size other than the one their root entry declares (a lost segment, or a chunk that does not
    /// decompress).
    partial: HashSet<u64>,
    /// What the walk over the long-value tree lost.
    damage: tree::TreeStats,
    /// See [`crate::ese::budget`].
    budget: u64,
}

/// Segments by LVID, as `(offset, bytes)`.
type Segments = HashMap<u64, Vec<(u32, Vec<u8>)>>;

/// Sort each LVID's segments by offset and concatenate, stopping at the first gap or overlap.
/// A segment shorter than the stretch it covers (up to the next offset, or to the size in
/// `sizes`) is compressed on its own. Returns the values and the ids of those that are not
/// whole: cut, or of a size other than the one `sizes` gives them. Decompression stops adding
/// bytes past `budget`: what is left stays as stored.
pub(crate) fn reassemble(
    segments: Segments,
    sizes: &HashMap<u64, u32>,
    mut budget: u64,
) -> (HashMap<u64, Vec<u8>>, HashSet<u64>) {
    let mut values = HashMap::with_capacity(segments.len());
    let mut partial = HashSet::new();
    // In id order, so that which values fit the budget does not change from run to run.
    let mut segments: Vec<_> = segments.into_iter().collect();
    segments.sort_by_key(|(lvid, _)| *lvid);
    for (lvid, mut segs) in segments {
        segs.sort_by_key(|(off, _)| *off);
        let size = sizes.get(&lvid).copied();
        let ends: Vec<Option<u32>> = segs
            .iter()
            .skip(1)
            .map(|(off, _)| Some(*off))
            .chain([size])
            .collect();
        let mut data = Vec::new();
        for ((off, seg), end) in segs.into_iter().zip(ends) {
            if off as usize != data.len() {
                forensic_rs::warn!(
                    "ESE: long value {lvid:#x} has a segment gap/overlap at offset {off} (expected {}); value truncated",
                    data.len()
                );
                partial.insert(lvid);
                break;
            }
            let covers = end.and_then(|end| end.checked_sub(off)).map(|n| n as usize);
            let plain = covers
                .filter(|&n| n != seg.len() && n as u64 <= budget)
                .and_then(|n| decompress(&seg).filter(|plain| plain.len() == n));
            budget -= plain.as_ref().map_or(0, |p| p.len() as u64);
            data.extend_from_slice(plain.as_deref().unwrap_or(&seg));
        }
        if size.is_some_and(|size| data.len() != size as usize) {
            partial.insert(lvid);
        }
        values.insert(lvid, data);
    }
    (values, partial)
}

impl LongValueStore {
    /// Traverse the long-value B-tree rooted at `lv_page` and collect all
    /// long values, reassembling multi-chunk values in offset order.
    ///
    /// A gap or overlap between a value's segments (an offset that doesn't
    /// pick up exactly where the previous segment left off) stops
    /// reassembly at the discontinuity rather than silently concatenating
    /// across it — a silently-stitched value would misrepresent evidence
    /// that was actually incomplete or corrupted.
    pub fn from_db(reader: &dyn PageReader, header: &Header, lv_page: u32) -> ForensicResult<Self> {
        let mut segments: HashMap<u64, Vec<(u32, Vec<u8>)>> = HashMap::new();
        let mut sizes: HashMap<u64, u32> = HashMap::new();
        let stats = tree::visit_leaves(reader, header, lv_page, |leaf| {
            // What an update or a delete left behind is no part of a value.
            if leaf.defunct {
                return;
            }
            let entry = &leaf.data;
            if let PageEntry::LongValue(lv) = entry {
                if let Some(size) = lv.declared_size() {
                    sizes.insert(lv.lvid, size);
                } else if lv.lvid != 0 || !lv.data.is_empty() {
                    segments
                        .entry(lv.lvid)
                        .or_default()
                        .push((lv.segment_offset, lv.data.to_vec()));
                }
            }
        })?;

        let budget = crate::ese::budget(reader.total_size());
        let (values, partial) = reassemble(segments, &sizes, budget);
        Ok(Self {
            values,
            partial,
            damage: stats,
            budget,
        })
    }

    /// Whether `lvid`'s bytes are the whole value. When not, they are still what was stored,
    /// and must not be read as text.
    pub fn is_complete(&self, lvid: u64) -> bool {
        !self.partial.contains(&lvid)
    }

    /// A store for a table whose tree yields nothing.
    pub(crate) fn empty(budget: u64) -> Self {
        Self {
            values: HashMap::new(),
            partial: HashSet::new(),
            damage: tree::TreeStats::default(),
            budget,
        }
    }

    pub(crate) fn budget(&self) -> u64 {
        self.budget
    }

    /// Bytes of values held.
    pub(crate) fn held(&self) -> u64 {
        self.values.values().map(|v| v.len() as u64).sum()
    }

    /// What the walk over the long-value tree lost.
    pub fn damage(&self) -> tree::TreeStats {
        self.damage
    }

    /// Return the reassembled bytes for `lvid`, or `None` if not found.
    pub fn get(&self, lvid: u64) -> Option<&[u8]> {
        self.values.get(&lvid).map(Vec::as_slice)
    }
}
