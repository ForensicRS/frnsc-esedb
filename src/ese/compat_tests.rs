//! Layouts real databases use that the reader once misread.

use crate::ese::column::ColumnType;
use crate::ese::db::EseDb;
use crate::fixtures::{EseDbBuilder, Record, TableBuilder};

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
