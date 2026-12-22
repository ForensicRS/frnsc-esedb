use forensic_rs::err::ForensicResult;

use crate::ese::tag::TagData;

/// One segment of a long-value record from an ESE long-value page.
///
/// In the long-value B-tree each leaf entry has:
///   - A key composed of a 4-byte long-value ID (LVID, big-endian) concatenated with an
///     optional 4-byte chunk offset (big-endian).  The key is stored in the `page_key`
///     field of the owning `LeafPageEntry`.
///   - The raw data bytes for this segment.
///
/// Callers that need to reassemble a multi-chunk long value must collect all
/// `LongValueEntry` items with the same LVID and concatenate their `data`
/// slices in ascending `segment_offset` order.
#[derive(Clone, Debug)]
pub struct LongValueEntry<'a> {
    /// Long-value identifier, derived from the first 4 bytes of the page key.
    pub lvid: u64,
    /// Raw segment data bytes.
    pub data: &'a [u8],
    /// Byte offset of this segment within the full long value.
    /// 0 for single-segment values or the first segment of multi-chunk values.
    pub segment_offset: u32,
    /// The value's root entry (its key is the id alone): `data` is not content but the
    /// reference count and the value's size.
    pub is_root: bool,
}

impl<'a> LongValueEntry<'a> {
    /// The size of the whole value, from a root entry.
    pub fn declared_size(&self) -> Option<u32> {
        let bytes = self.data.get(4..8).filter(|_| self.is_root)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    /// Parse a long-value leaf tag, extracting LVID and segment offset from
    /// the entry's whole key (first 4 bytes = LVID, next 4 bytes = offset).
    pub fn new(tag: TagData<'a>, page_key: &[u8]) -> ForensicResult<Self> {
        // An id is 4 bytes of key, or 8 in databases with large ids, whose top bit is set: that
        // tells a large id's root (8 bytes) from a small id's segment (also 8).
        let wide = matches!(page_key.len(), 8 | 12) && page_key[0] & 0x80 != 0;
        let id_len = if wide { 8 } else { 4 };
        let (id, rest) = page_key.split_at_checked(id_len).unwrap_or((&[], &[]));
        let lvid = id
            .iter()
            .fold(0u64, |lvid, &byte| (lvid << 8) | u64::from(byte));
        let segment_offset = rest
            .first_chunk::<4>()
            .map_or(0, |offset| u32::from_be_bytes(*offset));
        Ok(Self {
            lvid,
            data: tag.data,
            segment_offset,
            is_root: page_key.len() == id_len,
        })
    }
}

#[cfg(test)]
mod tst {
    use super::*;

    #[test]
    fn parse_lv_segment_single_chunk() {
        let payload = [0xDE, 0xAD, 0xBE, 0xEF];
        let tag = TagData {
            data: &payload,
            flags: 0,
        };
        let key = [0x00, 0x00, 0x00, 0x2A]; // LVID = 42
        let lv = LongValueEntry::new(tag, &key).unwrap();
        assert_eq!(42, lv.lvid);
        assert_eq!(0, lv.segment_offset);
        assert_eq!(&[0xDE, 0xAD, 0xBE, 0xEF], lv.data);
    }

    #[test]
    fn parse_lv_segment_multi_chunk() {
        let payload = [0x01, 0x02];
        let tag = TagData {
            data: &payload,
            flags: 0,
        };
        // LVID = 1, offset = 256
        let key = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00];
        let lv = LongValueEntry::new(tag, &key).unwrap();
        assert_eq!(1, lv.lvid);
        assert_eq!(256, lv.segment_offset);
        assert_eq!(&[0x01, 0x02], lv.data);
    }

    #[test]
    fn parse_empty_lv_segment() {
        let tag = TagData {
            data: &[],
            flags: 0,
        };
        let lv = LongValueEntry::new(tag, &[]).unwrap();
        assert!(lv.data.is_empty());
        assert_eq!(0, lv.lvid);
        assert_eq!(0, lv.segment_offset);
    }
}
