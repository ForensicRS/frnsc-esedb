//! `{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}`, which Windows registers as the Energy Estimation
//! Provider.
//!
//! Nothing public says how to read `BinaryData`, so it is kept as stored.
use forensic_rs::traits::db::IncompleteScan;
use forensic_rs::utils::time::ForensicTimestamp;

use crate::{Row, RowIter};

pub const TABLE_GUID: &str = "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}";

#[derive(Debug, Clone)]
pub struct EnergyEstimation {
    pub auto_inc_id: i64,
    pub timestamp: ForensicTimestamp,
    pub app_id: i64,
    pub user_id: i64,
    /// The `BinaryData` column as stored.
    pub data: Option<Vec<u8>>,
}

pub struct EnergyEstimationIter<'a> {
    rows: RowIter<'a>,
}

impl<'a> EnergyEstimationIter<'a> {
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

impl EnergyEstimation {
    /// `None` for a row without the columns every event has.
    pub(crate) fn from_row(row: &Row) -> Option<Self> {
        let auto_inc_id = row.get_i64("AutoIncId")?;
        let timestamp = row.get_datetime("TimeStamp")?;
        let app_id = row.get_i64("AppId")?;
        let user_id = row.get_i64("UserId")?;
        Some(EnergyEstimation {
            auto_inc_id,
            timestamp,
            app_id,
            user_id,
            data: row.get_bytes("BinaryData").map(<[u8]>::to_vec),
        })
    }
}

impl<'a> Iterator for EnergyEstimationIter<'a> {
    type Item = EnergyEstimation;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let row = self.rows.next()?;
            match EnergyEstimation::from_row(&row) {
                Some(event) => return Some(event),
                None => self.rows.reject(),
            }
        }
    }
}
