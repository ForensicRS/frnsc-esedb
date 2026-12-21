//! The shapes of real databases that broke the reader. See [`crate::fixtures::shapes`].

use forensic_rs::traits::db::IncompleteScan;

use crate::ese::db::{EseDb, Row};
use crate::fixtures::shapes;

fn read(table: &str) -> (Vec<Row>, Option<IncompleteScan>) {
    let db = EseDb::from_bytes(shapes::database().unwrap()).unwrap();
    assert_eq!(db.catalog_incomplete(), None);
    let table = db.table(table).unwrap();
    let mut rows = table.iter_rows();
    let read: Vec<Row> = rows.by_ref().collect();
    (read, rows.incomplete_scan())
}

/// Rows below an internal page whose entries share key bytes with the page.
#[test]
fn rows_under_branch_entries_with_a_shared_key_are_read() {
    let (rows, note) = read("rows");
    let mut values: Vec<_> = rows.iter().map(|r| r.get_bytes("a").unwrap()).collect();
    values.sort_unstable();
    let expected: Vec<_> = (0..shapes::ROWS)
        .map(|i| format!("row {i}").into_bytes())
        .collect();
    assert_eq!(values, expected);
    assert_eq!(note, None);
}

/// Root entries and segments on different leaves, under keys shared with their page, below an
/// internal page of the long-value tree.
#[test]
fn long_values_in_a_deep_tree_are_their_segments() {
    let (rows, note) = read("long");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].get_bytes("a"),
        Some(shapes::PLAIN_CHUNKS.concat().as_slice())
    );
    assert_eq!(rows[0].get_bytes("b"), Some(shapes::XPRESS_TEXT.as_bytes()));
    assert_eq!(
        rows[0].get_bytes("c"),
        Some(shapes::SEVEN_BIT_TEXT.as_bytes())
    );
    assert_eq!(note, None);
}
