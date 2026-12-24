use forensic_rs::err::{ForensicError, ForensicResult};

use crate::ese::{
    page::Page,
    tag::{TagData, large_page_tags},
};

/// Parsed data record from an ESE leaf page.
#[derive(Debug, Clone)]
pub struct TableValueEntry<'a> {
    pub header: RecordHeader,
    pub data: RecordData<'a>,
}

/// First four bytes of every ESE data record.
#[derive(Debug, Clone)]
pub struct RecordHeader {
    /// Highest fixed-column ID present in this record (0 = none).
    pub last_fixed_column_id: u8,
    /// Highest variable-column ID present (IDs start at 128; 127 means none).
    pub last_variable_column_id: u8,
    /// Byte offset from the record start to the variable-column offset array, which follows the
    /// fixed data and its null bitmap.
    pub variable_data_offset: u16,
}

/// Raw byte regions of an ESE data record.
///
/// ESE record layout (libesedb, "Data definition"):
/// ```text
/// [0]      last_fixed_column_id
/// [1]      last_variable_column_id   (127 = no variable columns)
/// [2-3]    variable_data_offset      (LE u16; offset of the variable offset array)
/// [4 ..]   fixed data, then the fixed-column null bitmap: ceil(last_fixed_column_id / 8) bytes,
///          bit (id - 1) set when column `id` is NULL
/// [variable_data_offset ..]          num_var × u16 LE end offsets, cumulative from the start of
///                                    the variable data; bit 15 set when that column is NULL
/// [.. + num_var*2 ..]                variable data
/// [.. + last end offset ..]          tagged descriptors, then tagged data
/// ```
///
/// Use `TableSchema::decode_record` for schema-aware decoding.
#[derive(Debug, Clone)]
pub struct RecordData<'a> {
    /// The fixed data followed by its null bitmap (`[4 .. variable_data_offset]`).
    pub pre_tagged_data: &'a [u8],
    /// Variable-column end offsets (num_var × u16 LE, cumulative; bit 15 = NULL).
    pub var_column_offsets: &'a [u8],
    /// The variable data the offsets index into.
    pub var_data: &'a [u8],
    /// Tagged column entries (decoded descriptors; see `TaggedColumn`).
    pub tagged_columns: Vec<TaggedColumn<'a>>,
}

/// Tagged-data type flag: the data is compressed.
pub const TAGGED_COMPRESSED: u8 = 0x02;
/// Tagged-data type flag: the data is a 4-byte long-value id, the value itself in the LV tree.
pub const TAGGED_LONG_VALUE: u8 = 0x04;
/// Tagged-data type flag: the column holds several values.
pub const TAGGED_MULTI_VALUE: u8 = 0x08;
/// Tagged-data type flag: the column holds two values, the first one's size in one byte.
pub const TAGGED_TWO_VALUES: u8 = 0x10;

/// One tagged column value decoded from the tagged descriptor array.
#[derive(Debug, Clone)]
pub struct TaggedColumn<'a> {
    /// Column identifier (≥ 256).
    pub id: u16,
    /// The data-type flags byte, when the descriptor says the data starts with one (bit 14 of
    /// its offset field): `0x01` variable size, [`TAGGED_COMPRESSED`], [`TAGGED_LONG_VALUE`],
    /// [`TAGGED_MULTI_VALUE`], ... `None` when the data has no such byte.
    pub type_flags: Option<u8>,
    /// The column's bytes, after the flags byte when there is one.
    pub data: &'a [u8],
}

impl<'a> TableValueEntry<'a> {
    /// Parse a tagged-page data record.
    pub fn new(page: &'a Page<'_>, tag: TagData<'a>) -> ForensicResult<TableValueEntry<'a>> {
        let large = large_page_tags(page.header.revision, page.data.len() as u32);
        Self::from_bytes(tag.data, large)
    }

    /// Parse a data record held apart from its page. `large` says the page it is of has the
    /// tagged-column format of 16 and 32 KiB pages.
    pub(crate) fn from_bytes(data: &'a [u8], large: bool) -> ForensicResult<TableValueEntry<'a>> {
        if data.len() < 4 {
            return Err(ForensicError::invalid_format(
                "ESE",
                "TableValueEntry must be at least 4 bytes",
            ));
        }

        let last_fixed_column_id = data[0];
        let last_variable_column_id = data[1];
        let variable_data_offset = u16::from_le_bytes([data[2], data[3]]) as usize;

        let header = RecordHeader {
            last_fixed_column_id,
            last_variable_column_id,
            variable_data_offset: variable_data_offset as u16,
        };

        let num_var: usize = if last_variable_column_id >= 128 {
            (last_variable_column_id - 127) as usize
        } else {
            0
        };

        let offsets_end = variable_data_offset + num_var * 2;
        if variable_data_offset < 4 || offsets_end > data.len() {
            return Err(ForensicError::invalid_format(
                "ESE",
                "TableValueEntry: the variable offset array runs past the record",
            ));
        }
        let pre_tagged_data = &data[4..variable_data_offset];
        let var_column_offsets = &data[variable_data_offset..offsets_end];
        // The last offset is where the variable data ends, NULL or not (bit 15 is the flag).
        let var_len = var_column_offsets
            .chunks_exact(2)
            .last()
            .map(|c| (u16::from_le_bytes([c[0], c[1]]) & 0x7FFF) as usize)
            .unwrap_or(0);
        let var_end = (offsets_end + var_len).min(data.len());
        let var_data = &data[offsets_end..var_end];

        let tagged_columns = if var_end < data.len() {
            Self::parse_tagged_columns(&data[var_end..], large)
        } else {
            Vec::new()
        };

        Ok(TableValueEntry {
            header,
            data: RecordData {
                pre_tagged_data,
                var_column_offsets,
                var_data,
                tagged_columns,
            },
        })
    }

    /// Parse the tagged-column descriptor block.
    ///
    /// The first descriptor's data-offset field equals the total number of descriptors × 4,
    /// which is how we derive the count. On 4 and 8 KiB pages the offset is bits 13:0 and bit 14
    /// says the data starts with a data-type flags byte. On 16 and 32 KiB pages (`large`) the
    /// offset is bits 14:0 and every value starts with that byte: bit 14 is part of the offset.
    fn parse_tagged_columns(block: &'a [u8], large: bool) -> Vec<TaggedColumn<'a>> {
        if block.len() < 4 {
            return Vec::new();
        }
        let offset_mask: u16 = if large { 0x7FFF } else { 0x3FFF };
        // Number of descriptors derived from the first descriptor's offset field.
        let first_offset_raw = u16::from_le_bytes([block[2], block[3]]);
        let num_tags = ((first_offset_raw & offset_mask) as usize) / 4;
        if num_tags == 0 || num_tags * 4 > block.len() {
            return Vec::new();
        }
        let mut cols = Vec::with_capacity(num_tags);
        for i in 0..num_tags {
            let base = i * 4;
            if base + 4 > block.len() {
                break;
            }
            let col_id = u16::from_le_bytes([block[base], block[base + 1]]);
            let off_raw = u16::from_le_bytes([block[base + 2], block[base + 3]]);
            let has_type_flags = large || off_raw & 0x4000 != 0;
            let data_offset = (off_raw & offset_mask) as usize;

            let data_end = if i + 1 < num_tags {
                let next_off_raw =
                    u16::from_le_bytes([block[(i + 1) * 4 + 2], block[(i + 1) * 4 + 3]]);
                (next_off_raw & offset_mask) as usize
            } else {
                block.len()
            };

            let col_data = if data_offset < data_end && data_end <= block.len() {
                &block[data_offset..data_end]
            } else {
                &block[..0]
            };
            let (type_flags, col_data) = match col_data.split_first() {
                Some((&flags, rest)) if has_type_flags => (Some(flags), rest),
                _ => (None, col_data),
            };

            cols.push(TaggedColumn {
                id: col_id,
                type_flags,
                data: col_data,
            });
        }
        cols
    }
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::tag::TagData;

    fn make_tag(data: &[u8]) -> TagData<'_> {
        TagData { data, flags: 0x04 }
    }

    /// Minimal record: one fixed column (4 bytes), no variable, no tagged.
    /// last_fixed_column_id = 1, last_variable_column_id = 127 (none),
    /// variable_data_offset = 8, pre_tagged_data = [0xAB, 0xCD, 0xEF, 0x01]
    #[test]
    fn parse_minimal_record() {
        let data: &[u8] = &[0x01, 0x7F, 0x08, 0x00, 0xAB, 0xCD, 0xEF, 0x01];
        let tag = make_tag(data);
        let page = crate::ese::page::Page::dummy();
        let entry = TableValueEntry::new(&page, tag).unwrap();
        assert_eq!(1, entry.header.last_fixed_column_id);
        assert_eq!(127, entry.header.last_variable_column_id);
        assert_eq!(8, entry.header.variable_data_offset);
        assert_eq!(&[0xAB, 0xCD, 0xEF, 0x01], entry.data.pre_tagged_data);
        assert!(entry.data.var_column_offsets.is_empty());
        assert!(entry.data.tagged_columns.is_empty());
    }

    /// Record with one variable column (id 128) containing bytes [0x01, 0x02], in the real
    /// layout: the offset array at `variable_data_offset`, the data after it.
    ///   last_fixed = 0, last_var = 128 → num_var = 1, variable_data_offset = 4
    ///   offset array at [4..6] = [0x02, 0x00] → the data ends 2 bytes into the variable data
    ///   variable data at [6..8] = [0x01, 0x02]
    #[test]
    fn parse_variable_column() {
        let data: &[u8] = &[0x00, 0x80, 0x04, 0x00, 0x02, 0x00, 0x01, 0x02];
        let tag = make_tag(data);
        let page = crate::ese::page::Page::dummy();
        let entry = TableValueEntry::new(&page, tag).unwrap();
        assert_eq!(&[0x02, 0x00], entry.data.var_column_offsets);
        assert_eq!(&[0x01, 0x02], entry.data.var_data);
        assert!(entry.data.pre_tagged_data.is_empty());
        assert!(entry.data.tagged_columns.is_empty());
    }

    /// The tagged region starts after the variable data; a descriptor with bit 14 set has a
    /// data-type flags byte first, which is not part of the value. Shaped on a real UAL `CLIENTS`
    /// record: column 256 (flags 0x01, UTF-16 text) and column 454 (a bare 2-byte count).
    #[test]
    fn tagged_columns_follow_the_variable_data_and_lose_their_flags_byte() {
        let mut data = vec![0x00, 0x80, 0x04, 0x00, 0x02, 0x00, 0xAA, 0xBB];
        data.extend([0x00, 0x01, 0x08, 0x40, 0xC6, 0x01, 0x0D, 0x00]);
        data.extend([0x01, b'u', 0, b'1', 0]); // flags byte, then "u1"
        data.extend([0x3E, 0x00]); // 62
        let tag = make_tag(&data);
        let page = crate::ese::page::Page::dummy();
        let entry = TableValueEntry::new(&page, tag).unwrap();
        assert_eq!(&[0xAA, 0xBB], entry.data.var_data);
        let tagged = &entry.data.tagged_columns;
        assert_eq!(tagged.len(), 2);
        assert_eq!((tagged[0].id, tagged[0].type_flags), (256, Some(0x01)));
        assert_eq!(tagged[0].data, &[b'u', 0, b'1', 0]);
        assert_eq!((tagged[1].id, tagged[1].type_flags), (454, None));
        assert_eq!(tagged[1].data, &[0x3E, 0x00]);
    }

    /// On a 32 KiB page every tagged value starts with its flags byte, bit 14 of the descriptor
    /// unset: shaped on a real `WebCacheV01.dat` `Containers` record (column 257, `Directory`).
    /// The same bytes on a 4 KiB page have no flags byte.
    #[test]
    fn on_a_large_page_every_tagged_value_has_a_flags_byte() {
        let mut data = vec![0x00, 0x7F, 0x04, 0x00];
        data.extend([0x01, 0x01, 0x04, 0x00]); // column 257 at offset 4, bit 14 clear
        data.extend([0x01, b'C', 0, b':', 0]);
        let tag = make_tag(&data);
        let large = crate::ese::page::Page::dummy_large();
        let entry = TableValueEntry::new(&large, tag.clone()).unwrap();
        let tagged = &entry.data.tagged_columns;
        assert_eq!((tagged[0].id, tagged[0].type_flags), (257, Some(0x01)));
        assert_eq!(tagged[0].data, &[b'C', 0, b':', 0]);

        let small = crate::ese::page::Page::dummy();
        let entry = TableValueEntry::new(&small, tag).unwrap();
        assert_eq!(entry.data.tagged_columns[0].type_flags, None);
        assert_eq!(entry.data.tagged_columns[0].data, &[0x01, b'C', 0, b':', 0]);
    }
}
