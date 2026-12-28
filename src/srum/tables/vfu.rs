//! `{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}`, which Windows registers as `vfuprov`.
//!
//! Nothing public says what it measures or how to read `Usage`, so that is kept as stored.
use forensic_rs::traits::db::IncompleteScan;
use forensic_rs::utils::time::ForensicTimestamp;

use crate::{Row, RowIter};

pub const TABLE_GUID: &str = "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}";

#[derive(Debug, Clone)]
pub struct Vfu {
    pub auto_inc_id: i64,
    pub timestamp: ForensicTimestamp,
    pub app_id: i64,
    pub user_id: i64,
    pub flags: Option<i64>,
    pub start_time: Option<ForensicTimestamp>,
    pub end_time: Option<ForensicTimestamp>,
    /// The `Usage` column as stored.
    pub usage: Option<Vec<u8>>,
}

pub struct VfuIter<'a> {
    rows: RowIter<'a>,
}

impl<'a> VfuIter<'a> {
    pub(crate) fn new(rows: RowIter<'a>) -> Self {
        Self { rows }
    }

    /// What this scan has lost so far, rows without the columns every event has among it. Ask
    /// after the last row.
    pub fn incomplete_scan(&self) -> Option<IncompleteScan> {
        self.rows.incomplete_scan()
    }

    /// The page the event just returned is on.
    pub(crate) fn page(&self) -> Option<u32> {
        self.rows.current_page()
    }
}

impl Vfu {
    /// `None` for a row without the columns every event has.
    pub(crate) fn from_row(row: &Row) -> Option<Self> {
        let auto_inc_id = row.get_i64("AutoIncId")?;
        let timestamp = row.get_datetime("TimeStamp")?;
        let app_id = row.get_i64("AppId")?;
        let user_id = row.get_i64("UserId")?;
        Some(Vfu {
            auto_inc_id,
            timestamp,
            app_id,
            user_id,
            flags: row.get_i64("Flags"),
            start_time: super::time_of(row, "StartTime"),
            end_time: super::time_of(row, "EndTime"),
            usage: row.get_bytes("Usage").map(<[u8]>::to_vec),
        })
    }
}

impl<'a> Iterator for VfuIter<'a> {
    type Item = Vfu;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let row = self.rows.next()?;
            match Vfu::from_row(&row) {
                Some(event) => return Some(event),
                None => self.rows.reject(),
            }
        }
    }
}
