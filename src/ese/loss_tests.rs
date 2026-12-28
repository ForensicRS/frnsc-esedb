//! Damage must not pass as data: a value the reader could not resolve is not replaced by
//! something else, and a scan that lost rows or values says so.

use forensic_rs::prelude::*;
use forensic_rs::traits::db::RecoverRows;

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

fn numbers(table: TableBuilder) -> TableBuilder {
    table.with_row(Record::new().long(1, 1))
}

fn table_of_numbers(name: &str) -> TableBuilder {
    numbers(TableBuilder::new(name, &[(1, ColumnType::Long, "n")]))
}

fn open(builder: EseDbBuilder) -> EseDb {
    EseDb::from_bytes(builder.build().unwrap()).unwrap()
}

/// (rows read, note) through the trait.
fn read_all(db: &EseDb, name: &str) -> (usize, Option<IncompleteScan>) {
    let table = ForensicDb::table(db, name).unwrap();
    let mut rows = table.iter_rows().unwrap();
    let mut read = 0;
    while rows.next().unwrap() {
        read += 1;
    }
    (read, rows.incomplete_scan())
}

#[test]
fn a_clean_table_has_no_note() {
    let db = open(EseDbBuilder::new().with_table(table_of_numbers("t")));
    assert_eq!(read_all(&db, "t"), (1, None));
    assert_eq!(db.catalog_incomplete(), None);
}

#[test]
fn an_entry_that_is_not_a_record_is_counted() {
    let db = open(EseDbBuilder::new().with_table(table_of_numbers("t").damaged_row()));
    assert_eq!(
        read_all(&db, "t"),
        (1, IncompleteScan::from_counts(1, false))
    );
}

#[test]
fn an_unreadable_page_is_a_truncated_scan_not_an_empty_table() {
    let db = open(EseDbBuilder::new().with_table(table_of_numbers("t").unreadable()));
    assert_eq!(
        read_all(&db, "t"),
        (0, IncompleteScan::from_counts(1, true))
    );
}

#[test]
fn unresolved_long_values_are_counted() {
    let db = unresolvable_long_values();
    assert_eq!(
        read_all(&db, "t"),
        (1, IncompleteScan::from_counts(2, false))
    );
}

#[test]
fn a_damaged_catalog_entry_is_reported_by_the_database() {
    let db = open(
        EseDbBuilder::new()
            .with_table(table_of_numbers("t"))
            .with_damaged_catalog_row(),
    );
    assert_eq!(
        db.catalog_incomplete(),
        IncompleteScan::from_counts(1, false)
    );
}

#[test]
fn a_long_value_cut_at_a_gap_is_known_to_be_cut() {
    let (values, partial) = crate::ese::lv::reassemble(
        [(1, vec![(0, vec![1, 2]), (5, vec![3])])].into(),
        &Default::default(),
        u64::MAX,
    );
    assert_eq!(values[&1], [1, 2]);
    assert!(partial.contains(&1));
}

/// A recovery pass that could not read part of the table says so: no deleted rows there is not
/// the same as none found.
#[test]
fn a_recovery_scan_that_lost_pages_says_so() {
    let db = open(EseDbBuilder::new().with_table(table_of_numbers("t").unreadable()));
    let mut rows = RecoverRows::recovered_rows(&db, "t").unwrap();
    assert!(!rows.next().unwrap());
    assert_eq!(rows.incomplete_scan(), IncompleteScan::from_counts(1, true));
    assert_eq!(rows.scan_report().unwrap().unreadable, 1);
}

#[test]
fn a_clean_recovery_scan_has_no_note() {
    let db = open(EseDbBuilder::new().with_table(table_of_numbers("t")));
    let rows = RecoverRows::recovered_rows(&db, "t").unwrap();
    assert_eq!(rows.incomplete_scan(), None);
}

/// A dirty database lacks what only its logs hold, and the reader does not replay them: the
/// parsers say so.
#[test]
fn a_dirty_database_is_reported_by_the_ual_parser() {
    use std::sync::Arc;

    use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};

    let errors = |builder: EseDbBuilder| {
        let fs = InMemoryVirtualFileSystem::new().with_file(
            "Windows/System32/LogFiles/Sum/Current.mdb",
            builder.build().unwrap(),
        );
        let sources = TriageSources::builder().vfs(Arc::new(fs)).build();
        let triage = TriageContext::new("h", "t");
        let cancel = CancellationToken::new();
        let ctx = ParseContext::new(&sources, &triage, &cancel);
        let run = crate::ual::UalParserFactory::new().open(&ctx).unwrap();
        collect_run(run)
            .unwrap()
            .into_iter()
            .filter_map(Result::err)
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
    };
    let database = || EseDbBuilder::new().with_table(table_of_numbers("CLIENTS"));
    assert_eq!(errors(database()), Vec::<String>::new());
    let dirty = errors(database().dirty());
    assert_eq!(dirty.len(), 1, "{dirty:?}");
    assert!(dirty[0].contains("transaction logs"), "{dirty:?}");
}

/// Without a flags byte, four bytes in a long-value column may be an id. A recovered row never
/// follows one, so in a table that has a long-value tree it has no value there: not the id.
#[test]
fn a_recovered_row_never_shows_a_long_value_id_as_text() {
    let db = open(
        EseDbBuilder::new().with_table(
            TableBuilder::new("t", &[(256, ColumnType::LongText, "text")])
                .with_row(Record::new())
                .deleted_row(
                    Record::new()
                        .tagged(256, 7u32.to_le_bytes())
                        .tagged(257, [1]),
                )
                .long_value(7, &[b"content"]),
        ),
    );
    let (rows, _) = crate::ese::recovery::defunct::recover_defunct_rows(&db, "t").unwrap();
    for row in rows {
        assert_eq!(row.into_value().get_str("text"), None);
    }
}

/// The columns each row of `t` says it could not read.
fn unread_of(db: &EseDb) -> Vec<Vec<String>> {
    db.table("t")
        .unwrap()
        .iter_rows()
        .map(|row| row.not_read().map(str::to_string).collect())
        .collect()
}

/// An empty value and one that could not be read look the same: the row says which it is.
#[test]
fn a_row_names_the_columns_it_could_not_read_and_not_the_empty_ones() {
    let columns = [
        (1, ColumnType::Long, "n"),
        (256, ColumnType::LongText, "lost"),
        (257, ColumnType::LongBinary, "empty"),
    ];
    let lost =
        Record::new()
            .long(1, 1)
            .tagged_with_flags(256, TAGGED_LONG_VALUE, 7u32.to_le_bytes());
    let whole = Record::new().long(1, 2);
    let table = TableBuilder::new("t", &columns).with_rows([lost, whole]);
    let db = open(EseDbBuilder::new().with_table(table));
    assert_eq!(unread_of(&db), [vec!["lost".to_string()], vec![]]);
}

/// A record that ends before a value it says it has.
#[test]
fn a_value_past_the_end_of_its_record_is_not_read_and_is_counted() {
    let columns = [
        (1, ColumnType::Long, "n"),
        (128, ColumnType::Text, "name"),
        (129, ColumnType::Text, "gone"),
    ];
    let record = Record::new()
        .long(1, 1)
        .variable(128, b"abc".to_vec())
        .variable(129, b"defgh".to_vec());
    let table = TableBuilder::new("t", &columns).with_row(record);
    let mut bytes = EseDbBuilder::new().with_table(table).build().unwrap();
    // The offsets where the two values end, then the values: the second now ends far past them.
    let stored = [&[3, 0, 8, 0][..], b"abcdefgh"].concat();
    let at = bytes
        .windows(stored.len())
        .position(|w| w == stored)
        .unwrap();
    bytes[at + 2] = 200;
    let db = EseDb::from_bytes(bytes).unwrap();
    assert_eq!(unread_of(&db), [vec!["gone".to_string()]]);
    assert_eq!(
        read_all(&db, "t"),
        (1, IncompleteScan::from_counts(1, false))
    );
}
