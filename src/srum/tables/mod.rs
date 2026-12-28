pub mod app_resource;
pub mod app_timeline;
pub mod energy_estimator;
pub mod energy_lt;
pub mod energy_usage;
pub mod network_connectivity;
pub mod network_usage;
pub mod push_notification;

pub use app_resource::{AppResourceUsage, AppResourceUsageIter};
pub use app_timeline::{AppTimelineIter, AppTimelineRecord, TimelineBitmap};
pub use energy_estimator::{EnergyEstimator, EnergyEstimatorIter};
pub use energy_lt::{EnergyUsageLt, EnergyUsageLtIter};
pub use energy_usage::{EnergyUsage, EnergyUsageIter};
pub use network_connectivity::{NetworkConnectivity, NetworkConnectivityIter};
pub use network_usage::{NetworkUsage, NetworkUsageIter};
pub use push_notification::{PushNotification, PushNotificationIter};

use forensic_rs::utils::time::ForensicTimestamp;

use crate::Row;

/// A time column other than `TimeStamp`: SRUM stores most as a `FILETIME` in a 64-bit integer.
/// Zero and negative values are unset.
fn time_of(row: &Row, column: &str) -> Option<ForensicTimestamp> {
    row.get_datetime(column).or_else(|| {
        let filetime = u64::try_from(row.get_i64(column)?).ok()?;
        (filetime != 0).then(|| ForensicTimestamp::from_win_filetime(filetime))
    })
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::{EseDateTime, OwnedColumnValue};

    const FILETIME: i64 = 134_376_054_000_119_069;

    /// The columns every event has, and `column` as SRUM stores a `FILETIME`: a 64-bit integer.
    fn row(column: &str, value: i64) -> Row {
        Row::from_pairs(vec![
            ("AutoIncId".into(), OwnedColumnValue::Long(1)),
            (
                "TimeStamp".into(),
                OwnedColumnValue::DateTime(EseDateTime::from_raw(46_000.0_f64.to_bits())),
            ),
            ("AppId".into(), OwnedColumnValue::Long(2)),
            ("UserId".into(), OwnedColumnValue::Long(3)),
            (column.into(), OwnedColumnValue::LongLong(value)),
        ])
    }

    /// What each table reads from a `FILETIME` column.
    fn read(value: i64) -> [Option<ForensicTimestamp>; 5] {
        [
            AppTimelineRecord::from_row(&row("EndTime", value))
                .unwrap()
                .end_time,
            EnergyUsage::from_row(&row("EventTimestamp", value))
                .unwrap()
                .event_timestamp,
            NetworkConnectivity::from_row(&row("ConnectStartTime", value))
                .unwrap()
                .connect_start_time,
            EnergyEstimator::from_row(&row("StartTime", value))
                .unwrap()
                .start_time,
            EnergyEstimator::from_row(&row("EndTime", value))
                .unwrap()
                .end_time,
        ]
    }

    #[test]
    fn times_stored_as_integers_are_read() {
        let expected = ForensicTimestamp::from_win_filetime(FILETIME as u64);
        assert_eq!(read(FILETIME), [Some(expected); 5]);
    }

    #[test]
    fn an_unset_time_stays_missing() {
        assert_eq!(read(0), [None; 5]);
        assert_eq!(read(-1), [None; 5]);
    }
}
