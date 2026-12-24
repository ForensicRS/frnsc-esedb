//! `cargo +nightly fuzz run ese_log_structure`: hostile log records of every kind, structural
//! ones included, redone against a small database. The input is records, each after its
//! two-byte length. No input may panic, hang or allocate without bound.
//!
//! Seeds: synthetic records, never a real database or log set.
#![no_main]

use frnsc_esedb::ese::column::ColumnType;
use frnsc_esedb::ese::db::EseDb;
use frnsc_esedb::ese::log::replay::fuzz_records;
use frnsc_esedb::fixtures::{EseDbBuilder, Record, TableBuilder};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static DB: OnceLock<EseDb> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let db = DB.get_or_init(|| {
        let table = TableBuilder::new(
            "T",
            &[(1, ColumnType::Long, "Id"), (128, ColumnType::Text, "Name")],
        )
        .with_rows([(1, "one"), (2, "two")].map(|(id, name)| {
            Record::new()
                .long(1, id)
                .variable(128, name.as_bytes().to_vec())
        }));
        let mut bytes = EseDbBuilder::new()
            .with_table(table)
            .build()
            .expect("fixture");
        // The dbtime the unit tests' records expect the table's page to have.
        let at = (frnsc_esedb::fixtures::FIRST_TABLE_PAGE as usize + 1)
            * frnsc_esedb::fixtures::PAGE_SIZE;
        bytes[at + 8..at + 16].copy_from_slice(&5u64.to_le_bytes());
        EseDb::from_bytes(bytes).expect("fixture")
    });
    fuzz_records(db, data);
});
