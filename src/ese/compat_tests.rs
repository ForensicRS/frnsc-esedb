//! Layouts real databases use that the reader once misread.

use forensic_rs::traits::db::IncompleteScan;

use crate::ese::column::ColumnType;
use crate::ese::db::EseDb;
use crate::ese::header::HeaderRpr;
use crate::ese::page::entries::table_value::TAGGED_LONG_VALUE;
use crate::fixtures::{CATALOG_PAGE, EseDbBuilder, PAGE_SIZE, Record, TableBuilder, shapes};

/// A fixed `Binary` or `Text` column is as wide as the catalog says, and the columns after it
/// start where it ends (Windows Search keeps FILETIMEs so).
#[test]
fn a_fixed_binary_or_text_column_takes_the_width_the_catalog_gives() {
    let table = TableBuilder::new(
        "t",
        &[
            (1, ColumnType::Binary, "when"),
            (2, ColumnType::Text, "code"),
            (3, ColumnType::Long, "flags"),
        ],
    )
    .width(1, 8)
    .width(2, 2)
    .with_row(
        Record::new()
            .fixed(1, [1, 2, 3, 4, 5, 6, 7, 8])
            .fixed(2, *b"ab")
            .long(3, 2422),
    );
    let db = EseDb::from_bytes(EseDbBuilder::new().with_table(table).build().unwrap()).unwrap();
    let row = db.rows("t").unwrap().next().unwrap();
    assert_eq!(row.get_bytes("when"), Some(&[1, 2, 3, 4, 5, 6, 7, 8][..]));
    assert_eq!(row.get_str("code").as_deref(), Some("ab"));
    assert_eq!(row.get_i64("flags"), Some(2422));
}

/// From format revision 0x122 the top four bits of a page's tag count are reserved.
#[test]
fn reserved_bits_of_the_tag_count_are_ignored_from_revision_0x122() {
    const TAG_COUNT: usize = 34;
    let table =
        TableBuilder::new("t", &[(1, ColumnType::Long, "n")]).with_row(Record::new().long(1, 7));
    let mut bytes = EseDbBuilder::new().with_table(table).build().unwrap();
    let revision = std::mem::offset_of!(HeaderRpr, file_format_revision);
    bytes[revision..revision + 4].copy_from_slice(&0x122u32.to_le_bytes());
    for page in bytes.chunks_mut(PAGE_SIZE).skip(CATALOG_PAGE as usize + 1) {
        page[TAG_COUNT + 1] |= 0x20;
    }
    let db = EseDb::from_bytes(bytes).unwrap();
    assert_eq!(db.catalog_incomplete(), None);
    let mut rows = db.rows("t").unwrap();
    assert_eq!(rows.next().and_then(|r| r.get_i64("n")), Some(7));
    assert_eq!(rows.incomplete_scan(), None);
}

/// A dropped table's catalog entry stays on its page until the space is reused. It is not a table.
#[test]
fn a_deleted_catalog_entry_is_not_a_table() {
    let table =
        TableBuilder::new("t", &[(1, ColumnType::Long, "n")]).with_row(Record::new().long(1, 7));
    let builder = EseDbBuilder::new()
        .with_table(table)
        .with_dropped_table("t");
    let db = EseDb::from_bytes(builder.build().unwrap()).unwrap();
    assert_eq!(db.table_names(), ["t"]);
    assert_eq!(db.catalog_incomplete(), None);
}

/// The null bitmap ends the fixed data, wherever the columns this reader knows of end: newer
/// catalog records carry fixed columns it does not know.
#[test]
fn a_fixed_column_the_schema_does_not_know_does_not_move_the_null_bitmap() {
    let table = TableBuilder::new(
        "t",
        &[(1, ColumnType::Long, "n"), (2, ColumnType::Long, "newer")],
    )
    .undeclared(2)
    .with_row(Record::new().long(1, 7).long(2, -1));
    let db = EseDb::from_bytes(EseDbBuilder::new().with_table(table).build().unwrap()).unwrap();
    let row = db.rows("t").unwrap().next().unwrap();
    assert_eq!(row.get_i64("n"), Some(7));
}

/// Databases with large long-value ids key the tree by 8 bytes, and records hold 8.
#[test]
fn a_long_value_with_an_8_byte_id_is_read() {
    let lvid = 0x8000_0000_8000_0001u64;
    let table = TableBuilder::new("t", &[(256, ColumnType::LongBinary, "blob")])
        .with_row(Record::new().tagged_with_flags(256, TAGGED_LONG_VALUE, lvid.to_le_bytes()))
        .long_value_64(lvid, &[b"first, ", b"second"]);
    let db = EseDb::from_bytes(EseDbBuilder::new().with_table(table).build().unwrap()).unwrap();
    let mut rows = db.rows("t").unwrap();
    let row = rows.next().unwrap();
    assert_eq!(row.get_bytes("blob"), Some(&b"first, second"[..]));
    assert_eq!(rows.incomplete_scan(), None);
}

/// A column holding several values: offsets, then the values; or the two-value form, a size byte
/// and both. A compressed multi-value compresses only its first entry.
#[test]
fn a_multi_value_is_split_into_its_values() {
    let table = TableBuilder::new(
        "t",
        &[
            (256, ColumnType::LongText, "names"),
            (257, ColumnType::Long, "numbers"),
            (258, ColumnType::LongText, "broken"),
        ],
    )
    .with_row(
        Record::new()
            // two offsets (4 and 6), "ab", "cde"
            .tagged_with_flags(256, 0x09, [4, 0, 6, 0, b'a', b'b', b'c', b'd', b'e'])
            // two values, the first 4 bytes long
            .tagged_with_flags(257, 0x18, [4, 1, 0, 0, 0, 2, 0, 0, 0])
            // an offset past the end
            .tagged_with_flags(258, 0x09, [4, 0, 99, 0, b'x']),
    );
    let db = EseDb::from_bytes(EseDbBuilder::new().with_table(table).build().unwrap()).unwrap();
    let mut rows = db.rows("t").unwrap();
    let row = rows.next().unwrap();
    let values = |name| {
        let all = row.get(name).and_then(|v| v.as_multi_value());
        all.unwrap()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(values("names"), ["ab", "cde"]);
    assert_eq!(values("numbers"), ["1", "2"]);
    assert_eq!(row.get_bytes("broken"), Some(&[4, 0, 99, 0, b'x'][..]));
    assert_eq!(
        rows.incomplete_scan(),
        IncompleteScan::from_counts(1, false)
    );
}

/// Rows come in key order: the order of the tree's leaves, left to right.
#[test]
fn rows_of_a_tree_with_branches_come_in_key_order() {
    let db = EseDb::from_bytes(shapes::database().unwrap()).unwrap();
    let values: Vec<_> = db
        .rows("rows")
        .unwrap()
        .map(|r| r.get_bytes("a").unwrap().to_vec())
        .collect();
    let expected: Vec<_> = (0..shapes::ROWS)
        .map(|i| format!("row {i}").into_bytes())
        .collect();
    assert_eq!(values, expected);
}
