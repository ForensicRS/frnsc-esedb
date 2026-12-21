//! Long values read through a long-value tree.

use forensic_rs::prelude::*;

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
