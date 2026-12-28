//! `cargo +nightly fuzz run ese_log_replay`: hostile row records applied to a hostile page, the
//! same bytes read as a row for the history, and as recycled log segments. The
//! first 4 KiB are the page, then each record follows its two-byte length. No input may panic,
//! hang or allocate without bound.
//!
//! Seeds: synthetic pages and records, never a real database or log set.
#![no_main]

use frnsc_esedb::ese::header::Header;
use frnsc_esedb::EseDb;
use frnsc_esedb::ese::log::replay::fuzz;
use frnsc_esedb::ese::log::replay::history::fuzz_version;
use frnsc_esedb::ese::column::ColumnType;
use frnsc_esedb::ese::log::replay::carve::fuzz_segments;
use frnsc_esedb::fixtures::{EseDbBuilder, Record, TableBuilder};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static HEADER: OnceLock<Option<Header>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let header = HEADER.get_or_init(|| {
        let table = TableBuilder::new("T", &[(1, ColumnType::Long, "Id")])
            .with_rows([Record::new().long(1, 1)]);
        let file = EseDbBuilder::new().with_table(table).build().expect("fixture");
        Header::from_buff(&file).ok()
    });
    fuzz(data, header.as_ref().expect("fixture header"));

    static DB: OnceLock<Option<EseDb>> = OnceLock::new();
    let db = DB.get_or_init(|| {
        let table = TableBuilder::new(
            "T",
            &[
                (1, ColumnType::Long, "Id"),
                (128, ColumnType::Text, "Name"),
                (256, ColumnType::LongText, "Text"),
                (257, ColumnType::Binary, "Bytes"),
            ],
        )
        .with_rows([Record::new().long(1, 1)]);
        let file = EseDbBuilder::new().with_table(table).build().expect("fixture");
        EseDb::from_bytes(file).ok()
    });
    let large = data.first().is_some_and(|b| b & 1 != 0);
    fuzz_version(db.as_ref().expect("fixture database"), data, large);
    fuzz_segments(data);
});
