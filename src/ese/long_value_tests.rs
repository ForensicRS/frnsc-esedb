//! Long values read through a long-value tree.

use forensic_rs::prelude::*;

use forensic_rs::traits::db::IncompleteScan;

use crate::ese::column::ColumnType;
use crate::ese::db::EseDb;
use crate::ese::page::entries::table_value::TAGGED_LONG_VALUE;
use crate::fixtures::{EseDbBuilder, Record, TableBuilder};

#[test]
fn a_long_value_is_its_segments_not_its_root_entry() {
    let bytes = EseDbBuilder::new()
        .with_table(
            TableBuilder::new(
                "t",
                &[
                    (256, ColumnType::LongText, "text"),
                    (257, ColumnType::LongBinary, "blob"),
                ],
            )
            .with_row(
                Record::new()
                    .tagged_with_flags(256, TAGGED_LONG_VALUE, 7u32.to_le_bytes())
                    .tagged_with_flags(257, TAGGED_LONG_VALUE, 8u32.to_le_bytes()),
            )
            .long_value(7, &[b"first segment, ", b"second segment"])
            .long_value(8, &[&[0xAB; 40]]),
        )
        .build()
        .unwrap();
    let db = EseDb::from_bytes(bytes).unwrap();
    let table = ForensicDb::table(&db, "t").unwrap();
    let mut rows = table.iter_rows().unwrap();
    assert!(rows.next().unwrap());
    assert_eq!(
        rows.read_named("text").unwrap(),
        ForensicValue::Text("first segment, second segment".into())
    );
    assert_eq!(
        rows.read_named("blob").unwrap(),
        ForensicValue::Binary(vec![0xAB; 40])
    );
}

/// Chunks stored compressed, or a lost tail: what was stored is not what the value is, so a text
/// column must not read it as text.
#[test]
fn a_long_value_shorter_than_its_root_says_comes_back_as_bytes() {
    let stored: &[u8] = &[0x18, 0xED, 0x0A, 0x00];
    let bytes = EseDbBuilder::new()
        .with_table(
            TableBuilder::new("t", &[(256, ColumnType::LongText, "text")])
                .with_row(Record::new().tagged_with_flags(
                    256,
                    TAGGED_LONG_VALUE,
                    7u32.to_le_bytes(),
                ))
                .long_value_declaring(7, 2797, &[stored]),
        )
        .build()
        .unwrap();
    let db = EseDb::from_bytes(bytes).unwrap();
    let table = ForensicDb::table(&db, "t").unwrap();
    let mut rows = table.iter_rows().unwrap();
    assert!(rows.next().unwrap());
    assert_eq!(
        rows.read_named("text").unwrap(),
        ForensicValue::Binary(stored.to_vec())
    );
}

/// "abc" in the 7-bit scheme, and "abc" a hundred times in XPRESS.
const SEVEN_BIT_ABC: [u8; 4] = [0x0c, 0x61, 0xf1, 0x18];
const XPRESS_ABC: [u8; 16] = [
    0x18, 0x2c, 0x01, 0xff, 0xff, 0xff, 0x1f, 0x61, 0x62, 0x63, 0x17, 0x00, 0x0f, 0xff, 0x26, 0x01,
];

fn one_row(table: TableBuilder) -> EseDb {
    EseDb::from_bytes(EseDbBuilder::new().with_table(table).build().unwrap()).unwrap()
}

fn read(db: &EseDb, column: &str) -> (ForensicValue, Option<IncompleteScan>) {
    let table = ForensicDb::table(db, "t").unwrap();
    let mut rows = table.iter_rows().unwrap();
    assert!(rows.next().unwrap());
    let value = rows.read_named(column).unwrap();
    assert!(!rows.next().unwrap());
    (value, rows.incomplete_scan())
}

fn long_text_table() -> TableBuilder {
    TableBuilder::new("t", &[(256, ColumnType::LongText, "text")])
}

#[test]
fn an_inline_compressed_value_is_decompressed() {
    for stored in [&SEVEN_BIT_ABC[..], &XPRESS_ABC[..]] {
        let db = one_row(long_text_table().with_row(Record::new().tagged_with_flags(
            256,
            0x03,
            stored.to_vec(),
        )));
        let (value, note) = read(&db, "text");
        let ForensicValue::Text(text) = value else {
            panic!("{value:?}")
        };
        assert!(text.starts_with("abc") && text.len() % 3 == 0, "{text}");
        assert_eq!(note, None);
    }
}

#[test]
fn compressed_data_that_does_not_decompress_stays_bytes_and_is_counted() {
    let stored = XPRESS_ABC[..10].to_vec();
    let db = one_row(long_text_table().with_row(Record::new().tagged_with_flags(
        256,
        0x03,
        stored.clone(),
    )));
    assert_eq!(
        read(&db, "text"),
        (
            ForensicValue::Binary(stored),
            IncompleteScan::from_counts(1, false)
        )
    );
}

/// Each chunk is compressed on its own (or not), and offsets count decompressed bytes.
#[test]
fn a_long_value_s_compressed_chunks_are_decompressed_one_by_one() {
    let db = one_row(
        long_text_table()
            .with_row(Record::new().tagged_with_flags(256, TAGGED_LONG_VALUE, 7u32.to_le_bytes()))
            .long_value_compressed(7, &[(300, &XPRESS_ABC), (3, &SEVEN_BIT_ABC), (3, b"end")]),
    );
    let expected = "abc".repeat(101) + "end";
    assert_eq!(read(&db, "text"), (ForensicValue::Text(expected), None));
}

/// Newer formats can give long values 8-byte ids, which this crate does not follow.
#[test]
fn an_id_that_is_not_four_bytes_is_not_returned_as_the_value() {
    let db = one_row(long_text_table().with_row(Record::new().tagged_with_flags(
        256,
        TAGGED_LONG_VALUE,
        7u64.to_le_bytes(),
    )));
    assert_eq!(
        read(&db, "text"),
        (ForensicValue::Null, IncompleteScan::from_counts(1, false))
    );
}
