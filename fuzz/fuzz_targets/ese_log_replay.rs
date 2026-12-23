//! `cargo +nightly fuzz run ese_log_replay`: hostile row records applied to a hostile page. The
//! first 4 KiB are the page, then each record follows its two-byte length. No input may panic,
//! hang or allocate without bound.
//!
//! Seeds: synthetic pages and records, never a real database or log set.
#![no_main]

use frnsc_esedb::ese::header::Header;
use frnsc_esedb::ese::log::replay::fuzz;
use frnsc_esedb::ese::column::ColumnType;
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
});
