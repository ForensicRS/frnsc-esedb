//! What a file makes the reader hold or hand out is bounded by the file's size.

use forensic_rs::traits::db::IncompleteScan;

use crate::ese::column::ColumnType;
use crate::ese::db::EseDb;
use crate::ese::page::entries::table_value::TAGGED_LONG_VALUE;
use crate::fixtures::{EseDbBuilder, Record, TableBuilder};

/// 60,000 times "a" in 12 bytes of XPRESS stream.
const BOMB: [u8; 14] = [
    0x18, 0x60, 0xEA, 0xff, 0xff, 0xff, 0x7f, b'a', 0x07, 0x00, 0x0f, 0xff, 0x5c, 0xea,
];
const PLAIN: usize = 60_000;
/// The floor of the budget, which these small files get.
const BUDGET: usize = 4 << 20;

fn columns(count: u16) -> Vec<(u16, ColumnType, String)> {
    (0..count)
        .map(|i| (256 + i, ColumnType::LongBinary, format!("c{i}")))
        .collect()
}

fn table(name: &str, count: u16) -> TableBuilder {
    let columns = columns(count);
    let borrowed: Vec<_> = columns.iter().map(|c| (c.0, c.1, c.2.as_str())).collect();
    TableBuilder::new(name, &borrowed)
}

fn open(builder: EseDbBuilder) -> EseDb {
    EseDb::from_bytes(builder.build().unwrap()).unwrap()
}

/// (bytes of long values handed out, values that came out NULL, note) over table `t`.
fn drain(db: &EseDb) -> (usize, usize, Option<IncompleteScan>) {
    let table = db.table("t").unwrap();
    let mut rows = table.iter_rows();
    let (mut bytes, mut null) = (0, 0);
    for row in rows.by_ref() {
        for (name, _) in row.iter() {
            match row.get_bytes(name) {
                Some(value) => bytes += value.len(),
                None => null += 1,
            }
        }
    }
    (bytes, null, rows.incomplete_scan())
}

#[test]
fn the_bomb_is_what_it_says() {
    assert_eq!(
        crate::ese::compression::decompress(&BOMB),
        Some(vec![b'a'; PLAIN])
    );
}

/// One long value named by every column of a row is copied only as far as the budget goes.
#[test]
fn a_long_value_copied_into_every_column_is_bounded() {
    let row = (0..80).fold(Record::new(), |row, i| {
        row.tagged_with_flags(256 + i, TAGGED_LONG_VALUE, 7u32.to_le_bytes())
    });
    let db = open(
        EseDbBuilder::new().with_table(
            table("t", 80)
                .with_row(row)
                .long_value_compressed(7, &[(PLAIN as u32, &BOMB)]),
        ),
    );
    let fit = BUDGET / PLAIN;
    assert_eq!(
        drain(&db),
        (
            fit * PLAIN,
            80 - fit,
            IncompleteScan::from_counts((80 - fit) as u64, false)
        )
    );
}

#[test]
fn inline_values_that_expand_share_the_budget() {
    let row = (0..80).fold(Record::new(), |row, i| {
        row.tagged_with_flags(256 + i, 0x03, BOMB.to_vec())
    });
    let db = open(EseDbBuilder::new().with_table(table("t", 80).with_row(row)));
    let fit = BUDGET / PLAIN;
    assert_eq!(
        drain(&db),
        (
            fit * PLAIN,
            80 - fit,
            IncompleteScan::from_counts((80 - fit) as u64, false)
        )
    );
}

/// Long values decompress only as far as the budget goes: the rest stay as stored.
#[test]
fn a_long_value_tree_that_expands_is_bounded() {
    let row = (0..80u16).fold(Record::new(), |row, i| {
        row.tagged_with_flags(256 + i, TAGGED_LONG_VALUE, (u32::from(i) + 1).to_le_bytes())
    });
    let t = (1..=80u8).fold(table("t", 80).with_row(row), |t, id| {
        t.long_value_compressed(id, &[(PLAIN as u32, &BOMB)])
    });
    let db = open(EseDbBuilder::new().with_table(t));
    let fit = BUDGET / PLAIN;
    let (bytes, _, note) = drain(&db);
    assert_eq!(bytes, fit * PLAIN + (80 - fit) * BOMB.len());
    assert_eq!(note, IncompleteScan::from_counts((80 - fit) as u64, false));
}

/// Rows share the column names: a wide table of small rows does not repeat them.
#[test]
fn rows_share_their_column_names() {
    let db = open(
        EseDbBuilder::new().with_table(
            table("t", 1)
                .with_row(Record::new())
                .with_row(Record::new()),
        ),
    );
    let rows: Vec<_> = db.table("t").unwrap().iter_rows().collect();
    assert_eq!(rows.len(), 2);
    assert!(std::ptr::eq(
        rows[0].column_name(0).unwrap(),
        rows[1].column_name(0).unwrap()
    ));
}

/// Long-value stores are kept between scans only within the budget; past it they are rebuilt.
#[test]
fn cached_long_value_stores_are_bounded() {
    let expanding = |name: &str| {
        (1..=40u8).fold(table(name, 1).with_row(Record::new()), |t, id| {
            t.long_value_compressed(id, &[(PLAIN as u32, &BOMB)])
        })
    };
    let db = open(
        EseDbBuilder::new()
            .with_table(expanding("t"))
            .with_table(expanding("u")),
    );
    for _ in 0..2 {
        for name in ["t", "u"] {
            db.table(name).unwrap().iter_rows().count();
        }
        assert_eq!(db.lv_cached_bytes(), 40 * PLAIN as u64);
    }
}

/// Recovered rows share one budget and one set of names, like the rows of a live scan.
#[test]
fn recovered_rows_share_the_budget_and_the_names() {
    let deleted = || {
        (0..40).fold(Record::new(), |row, i| {
            row.tagged_with_flags(256 + i, 0x03, BOMB.to_vec())
        })
    };
    let db = open(
        EseDbBuilder::new().with_table(
            table("t", 40)
                .with_row(Record::new())
                .deleted_row(deleted())
                .deleted_row(deleted()),
        ),
    );
    let (rows, _) = crate::ese::recovery::defunct::recover_defunct_rows(&db, "t").unwrap();
    let rows: Vec<_> = rows.into_iter().map(|r| r.into_value()).collect();
    assert_eq!(rows.len(), 2);
    let bytes: usize = rows
        .iter()
        .flat_map(|row| row.iter())
        .filter_map(|(_, v)| v.as_bytes())
        .map(<[u8]>::len)
        .sum();
    assert_eq!(bytes, BUDGET / PLAIN * PLAIN);
    assert!(std::ptr::eq(
        rows[0].column_name(0).unwrap(),
        rows[1].column_name(0).unwrap()
    ));
}
