//! A synthetic `DataStore.edb`: a few rows of Windows Update's history. Every value is invented.

use forensic_rs::err::ForensicResult;

use super::{EseDbBuilder, Record, TableBuilder};
use crate::ese::column::ColumnType;

/// 2026-12-01T12:00:00 as an OLE date: days since 1899-12-30.
pub const DAY: f64 = 46_357.5;
/// [`DAY`] in seconds since 1970.
pub const DAY_UNIX: i64 = 1_796_126_400;

/// The update id of the rows: a GUID as stored, then the revision.
pub fn update_id(revision: u32) -> Vec<u8> {
    let mut out: Vec<u8> = (1..=16).collect();
    out.extend(revision.to_le_bytes());
    out
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// One history row. `status` 1 is success and 2 failure; `error` is the result code.
pub fn row(event: i32, title: &str, status: i32, error: i32, id: Vec<u8>) -> Record {
    Record::new()
        .long(1, event)
        .tagged(256, utf16(title))
        .tagged(257, DAY.to_le_bytes())
        .tagged(258, status.to_le_bytes())
        .tagged(259, error.to_le_bytes())
        .tagged(260, id)
        .tagged(261, utf16("Windows Defender"))
        .tagged(262, utf16("an invented update"))
        .tagged(263, 1i32.to_le_bytes())
}

pub fn database(rows: Vec<Record>) -> EseDbBuilder {
    let mut table = TableBuilder::new(
        "tbHistory",
        &[
            (1, ColumnType::Long, "IdEvent"),
            (256, ColumnType::LongText, "Title"),
            (257, ColumnType::DateTime, "Date"),
            (258, ColumnType::Long, "Status"),
            (259, ColumnType::Long, "MappedResult"),
            (260, ColumnType::LongBinary, "UpdateId"),
            (261, ColumnType::LongText, "ClientId"),
            (262, ColumnType::LongText, "Description"),
            (263, ColumnType::Long, "Flags"),
        ],
    );
    for id in [256, 261, 262] {
        table = table.codepage(id, 1200);
    }
    EseDbBuilder::new().with_table(table.with_rows(rows))
}

/// A success, a failure and a row whose update id is cut short.
pub fn sample() -> ForensicResult<Vec<u8>> {
    database(vec![
        row(1, "Invented update A", 1, 0, update_id(200)),
        row(
            2,
            "Invented update B",
            2,
            0x8024_0016_u32 as i32,
            update_id(1),
        ),
        row(3, "Invented update C", 3, 0, vec![0xAB; 3]),
    ])
    .build()
}
