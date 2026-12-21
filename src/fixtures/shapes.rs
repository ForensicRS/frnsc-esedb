//! One database with the shapes real ones have and single-page fixtures do not: trees of several
//! levels whose pages hold shared key bytes once, long values spread over leaves of such a tree,
//! compressed values, and a deleted row. Used by the regression tests and to seed the fuzzers.

use forensic_rs::err::ForensicResult;

use crate::ese::column::ColumnType;
use crate::ese::page::entries::table_value::TAGGED_LONG_VALUE;

use super::{EseDbBuilder, Record, TableBuilder};

/// Rows in table `rows`, two to a leaf.
pub const ROWS: usize = 9;
/// The plain text of long value 2 (XPRESS) and of long value 3 (7-bit) in table `long`.
pub const XPRESS_TEXT: &str = "abcdefghijklmnopqrstuvwxyz";
/// See [`XPRESS_TEXT`].
pub const SEVEN_BIT_TEXT: &str = "abc";
/// The chunks of long value 1.
pub const PLAIN_CHUNKS: [&[u8]; 3] = [b"first chunk, ", b"second chunk, ", b"third chunk"];

/// [MS-XCA] 3.1: the 26 letters as literals.
const XPRESS: &[u8] = b"\x18\x1a\x00\x3f\x00\x00\x00abcdefghijklmnopqrstuvwxyz";
const SEVEN_BIT: &[u8] = &[0x0c, 0x61, 0xf1, 0x18];

const COLUMNS: [(u16, ColumnType, &str); 3] = [
    (256, ColumnType::LongBinary, "a"),
    (257, ColumnType::LongBinary, "b"),
    (258, ColumnType::LongBinary, "c"),
];

/// Tables `rows` (inline values, deep data tree), `long` (one row naming three long values in a
/// deep long-value tree) and `flat` (an inline compressed value and a deleted row).
pub fn database() -> ForensicResult<Vec<u8>> {
    let rows = (0..ROWS).fold(TableBuilder::new("rows", &COLUMNS).deep(), |table, i| {
        table.with_row(Record::new().tagged(256, format!("row {i}").into_bytes()))
    });
    let long = TableBuilder::new("long", &COLUMNS)
        .deep()
        .with_row(
            Record::new()
                .tagged_with_flags(256, TAGGED_LONG_VALUE, 1u32.to_le_bytes())
                .tagged_with_flags(257, TAGGED_LONG_VALUE, 2u32.to_le_bytes())
                .tagged_with_flags(258, TAGGED_LONG_VALUE, 3u32.to_le_bytes()),
        )
        .long_value(1, &PLAIN_CHUNKS)
        .long_value_compressed(2, &[(XPRESS_TEXT.len() as u32, XPRESS)])
        .long_value_compressed(3, &[(SEVEN_BIT_TEXT.len() as u32, SEVEN_BIT)]);
    let flat = TableBuilder::new("flat", &COLUMNS)
        .with_row(Record::new().tagged_with_flags(256, 0x03, XPRESS.to_vec()))
        .deleted_row(Record::new().tagged_with_flags(256, 0x03, SEVEN_BIT.to_vec()));
    EseDbBuilder::new()
        .with_table(rows)
        .with_table(long)
        .with_table(flat)
        .build()
}
