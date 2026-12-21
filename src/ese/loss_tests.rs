//! Damage must not pass as data: a value the reader could not resolve is not replaced by
//! something else, and a scan that lost rows or values says so.

use forensic_rs::prelude::*;

use crate::ese::column::ColumnType;
use crate::ese::db::EseDb;
use crate::ese::page::entries::table_value::TAGGED_LONG_VALUE;
use crate::fixtures::{EseDbBuilder, Record, TableBuilder};

/// A table whose one row holds long-value ids, in a database with no long-value tree for it.
fn unresolvable_long_values() -> EseDb {
    let id = 7u32.to_le_bytes();
    let bytes = EseDbBuilder::new()
        .with_table(
            TableBuilder::new(
                "t",
                &[
                    (1, ColumnType::Long, "n"),
                    (256, ColumnType::LongText, "text"),
                    (257, ColumnType::LongBinary, "blob"),
                ],
            )
            .with_row(
                Record::new()
                    .long(1, 42)
                    .tagged_with_flags(256, TAGGED_LONG_VALUE, id)
                    .tagged_with_flags(257, TAGGED_LONG_VALUE, id),
            ),
        )
        .build()
        .unwrap();
    EseDb::from_bytes(bytes).unwrap()
}

#[test]
fn a_long_value_id_is_never_returned_as_the_value() {
    let db = unresolvable_long_values();
    let table = ForensicDb::table(&db, "t").unwrap();
    let mut rows = table.iter_rows().unwrap();
    assert!(rows.next().unwrap());
    assert_eq!(rows.read_named("n").unwrap(), ForensicValue::I64(42));
    assert_eq!(rows.read_named("text").unwrap(), ForensicValue::Null);
    assert_eq!(rows.read_named("blob").unwrap(), ForensicValue::Null);
}
