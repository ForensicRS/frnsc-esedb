use crate::Row;
use forensic_rs::err::{DataAccessError, ForensicError, ForensicResult};
use forensic_rs::traits::db::IncompleteScan;
use forensic_rs::utils::time::ForensicTimestamp;

use crate::srum::SrumDatabase;
use crate::srum::tables::{
    AppResourceUsage, AppResourceUsageIter, AppTimelineIter, AppTimelineRecord, EnergyEstimation,
    EnergyEstimationIter, EnergyUsage, EnergyUsageIter, EnergyUsageLt, EnergyUsageLtIter,
    NetworkConnectivity, NetworkConnectivityIter, NetworkUsage, NetworkUsageIter, PushNotification,
    PushNotificationIter, Vfu, VfuIter,
};

// ---------------------------------------------------------------------------
// TimelineEvent — one entry across all SRUM tables
// ---------------------------------------------------------------------------

/// A single event sampled from any SRUM table, used when building a unified
/// cross-table timeline.
#[derive(Debug, Clone)]
pub enum TimelineEvent {
    AppResource(Box<AppResourceUsage>),
    AppTimeline(Box<AppTimelineRecord>),
    NetworkUsage(NetworkUsage),
    NetworkConnectivity(NetworkConnectivity),
    EnergyUsage(EnergyUsage),
    EnergyUsageLt(EnergyUsageLt),
    EnergyEstimation(EnergyEstimation),
    PushNotification(PushNotification),
    Vfu(Vfu),
}

impl TimelineEvent {
    /// The ESE `TimeStamp` column for this event.
    pub fn timestamp(&self) -> ForensicTimestamp {
        match self {
            TimelineEvent::AppResource(r) => r.timestamp,
            TimelineEvent::AppTimeline(r) => r.timestamp,
            TimelineEvent::NetworkUsage(r) => r.timestamp,
            TimelineEvent::NetworkConnectivity(r) => r.timestamp,
            TimelineEvent::EnergyUsage(r) => r.timestamp,
            TimelineEvent::EnergyUsageLt(r) => r.timestamp,
            TimelineEvent::EnergyEstimation(r) => r.timestamp,
            TimelineEvent::PushNotification(r) => r.timestamp,
            TimelineEvent::Vfu(r) => r.timestamp,
        }
    }

    /// The `AppId` foreign key (resolvable via [`crate::srum::SrumIdIndex`]).
    pub fn app_id(&self) -> Option<i64> {
        Some(match self {
            TimelineEvent::AppResource(r) => r.app_id,
            TimelineEvent::AppTimeline(r) => r.app_id,
            TimelineEvent::NetworkUsage(r) => r.app_id,
            TimelineEvent::NetworkConnectivity(r) => r.app_id,
            TimelineEvent::EnergyUsage(r) => r.app_id,
            TimelineEvent::EnergyUsageLt(r) => r.app_id,
            TimelineEvent::EnergyEstimation(r) => r.app_id,
            TimelineEvent::PushNotification(r) => r.app_id,
            TimelineEvent::Vfu(r) => r.app_id,
        })
    }

    /// The `UserId` foreign key (resolvable via [`crate::srum::SrumIdIndex`]).
    pub fn user_id(&self) -> Option<i64> {
        Some(match self {
            TimelineEvent::AppResource(r) => r.user_id,
            TimelineEvent::AppTimeline(r) => r.user_id,
            TimelineEvent::NetworkUsage(r) => r.user_id,
            TimelineEvent::NetworkConnectivity(r) => r.user_id,
            TimelineEvent::EnergyUsage(r) => r.user_id,
            TimelineEvent::EnergyUsageLt(r) => r.user_id,
            TimelineEvent::EnergyEstimation(r) => r.user_id,
            TimelineEvent::PushNotification(r) => r.user_id,
            TimelineEvent::Vfu(r) => r.user_id,
        })
    }
}

// ---------------------------------------------------------------------------
// Table flags — which tables to include in the timeline
// ---------------------------------------------------------------------------

/// Bitflags controlling which SRUM tables the [`TimelineBuilder`] reads.
#[derive(Clone, Copy)]
pub struct TableFlags(u16);

impl TableFlags {
    pub const APP_RESOURCE: u16 = 1 << 0;
    pub const APP_TIMELINE: u16 = 1 << 1;
    pub const NETWORK_USAGE: u16 = 1 << 2;
    pub const NET_CONNECTIVITY: u16 = 1 << 3;
    pub const ENERGY_USAGE: u16 = 1 << 4;
    pub const ENERGY_LT: u16 = 1 << 5;
    pub const ENERGY_ESTIMATION: u16 = 1 << 6;
    pub const PUSH_NOTIFICATION: u16 = 1 << 7;
    pub const VFU: u16 = 1 << 8;
    pub const ALL: u16 = 0x1FF;

    fn has(self, flag: u16) -> bool {
        self.0 & flag != 0
    }
}

/// Resolve one table accessor's result into an optional iterator: a missing
/// table (common — SRUM's table set varies across Windows builds) becomes an
/// empty stream, but every other error propagates. This is the explicit
/// version of what `.into_iter().flatten()` over a `Result` would otherwise
/// do implicitly and silently for *every* kind of error, not just "missing".
/// A table cursor that can say what it lost.
trait Lossy {
    fn note(&self) -> Option<IncompleteScan>;
    /// The page of the row just returned.
    fn row_page(&self) -> Option<u32>;
}

macro_rules! lossy {
    ($($iter:ident),*) => {$(
        impl Lossy for $iter<'_> {
            fn note(&self) -> Option<IncompleteScan> {
                self.incomplete_scan()
            }
            fn row_page(&self) -> Option<u32> {
                self.page()
            }
        }
    )*};
}

lossy!(
    AppResourceUsageIter,
    AppTimelineIter,
    NetworkUsageIter,
    NetworkConnectivityIter,
    EnergyUsageIter,
    EnergyUsageLtIter,
    EnergyEstimationIter,
    PushNotificationIter,
    VfuIter
);

/// The rows of `it`, then one call to `report` if it lost something.
fn reporting<'a, I>(
    mut it: I,
    table: &'static str,
    report: &'a dyn Fn(&'static str, IncompleteScan),
) -> impl Iterator<Item = (I::Item, Option<u32>)> + 'a
where
    I: Iterator + Lossy + 'a,
{
    let mut reported = false;
    std::iter::from_fn(move || {
        let item = it.next();
        if item.is_none() && !reported {
            reported = true;
            if let Some(note) = it.note() {
                report(table, note);
            }
        }
        item.map(|item| (item, it.row_page()))
    })
}

/// The event a row of the table `table` holds, for a row that did not come from a scan.
pub(crate) fn event_of(table: &str, row: &Row) -> Option<TimelineEvent> {
    macro_rules! of {
        ($guid:ident, $record:ident, $wrap:expr) => {
            if table.eq_ignore_ascii_case(super::$guid) {
                return super::tables::$record::from_row(row).map($wrap);
            }
        };
    }
    of!(APP_RESOURCE_GUID, AppResourceUsage, |r| {
        TimelineEvent::AppResource(Box::new(r))
    });
    of!(APP_TIMELINE_GUID, AppTimelineRecord, |r| {
        TimelineEvent::AppTimeline(Box::new(r))
    });
    of!(NET_USAGE_GUID, NetworkUsage, TimelineEvent::NetworkUsage);
    of!(
        NET_CONNECTIVITY_GUID,
        NetworkConnectivity,
        TimelineEvent::NetworkConnectivity
    );
    of!(ENERGY_USAGE_GUID, EnergyUsage, TimelineEvent::EnergyUsage);
    of!(ENERGY_LT_GUID, EnergyUsageLt, TimelineEvent::EnergyUsageLt);
    of!(
        ENERGY_ESTIMATION_GUID,
        EnergyEstimation,
        TimelineEvent::EnergyEstimation
    );
    of!(VFU_GUID, Vfu, TimelineEvent::Vfu);
    of!(
        PUSH_NOTIFICATION_GUID,
        PushNotification,
        TimelineEvent::PushNotification
    );
    None
}

fn tolerate_missing<T>(result: ForensicResult<T>) -> ForensicResult<Option<T>> {
    match result {
        Ok(v) => Ok(Some(v)),
        Err(ForensicError::DataAccess(DataAccessError::Missing { .. })) => Ok(None),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// TimelineBuilder
// ---------------------------------------------------------------------------

/// Fluent builder for a cross-table SRUM timeline.
///
/// # Examples
/// ```rust,ignore
/// // Lazy, unsorted (zero extra memory):
/// for event in db.timeline().with_all().iter()? {
///     println!("{} {:?}", event.timestamp(), event.app_id());
/// }
///
/// // Sorted by timestamp (collects all events into memory first):
/// let events = db.timeline().with_network_usage().with_app_resource().sorted()?;
/// ```
pub struct TimelineBuilder<'a> {
    db: &'a SrumDatabase,
    flags: TableFlags,
}

impl<'a> TimelineBuilder<'a> {
    pub(crate) fn new(db: &'a SrumDatabase) -> Self {
        Self {
            db,
            flags: TableFlags(0),
        }
    }

    pub fn with_app_resource(mut self) -> Self {
        self.flags.0 |= TableFlags::APP_RESOURCE;
        self
    }
    pub fn with_app_timeline(mut self) -> Self {
        self.flags.0 |= TableFlags::APP_TIMELINE;
        self
    }
    pub fn with_network_usage(mut self) -> Self {
        self.flags.0 |= TableFlags::NETWORK_USAGE;
        self
    }
    pub fn with_network_connectivity(mut self) -> Self {
        self.flags.0 |= TableFlags::NET_CONNECTIVITY;
        self
    }
    pub fn with_energy_usage(mut self) -> Self {
        self.flags.0 |= TableFlags::ENERGY_USAGE;
        self
    }
    pub fn with_energy_usage_lt(mut self) -> Self {
        self.flags.0 |= TableFlags::ENERGY_LT;
        self
    }
    pub fn with_energy_estimation(mut self) -> Self {
        self.flags.0 |= TableFlags::ENERGY_ESTIMATION;
        self
    }
    pub fn with_push_notifications(mut self) -> Self {
        self.flags.0 |= TableFlags::PUSH_NOTIFICATION;
        self
    }
    pub fn with_vfu(mut self) -> Self {
        self.flags.0 |= TableFlags::VFU;
        self
    }
    /// Include all available tables.
    pub fn with_all(mut self) -> Self {
        self.flags.0 = TableFlags::ALL;
        self
    }

    /// Select tables by raw [`TableFlags`] bits.
    ///
    /// The `with_*` methods above are the readable way to select a known table. This is for a
    /// caller that holds a flag as *data* — `srum::parser` drives one builder per table from a
    /// table of `(label, flag)` pairs, which is what lets a test prove those pairs cover exactly
    /// [`TableFlags::ALL`] with no duplicates. Doing the same with one `fn(TimelineBuilder)`
    /// selector per table would need an open database just to observe which table was picked.
    pub(crate) fn with_flags(mut self, flags: u16) -> Self {
        self.flags.0 |= flags;
        self
    }

    /// Lazy iterator — chains all selected tables sequentially.
    /// Events are **not** guaranteed to be in timestamp order; use
    /// [`sorted`](Self::sorted) if ordering matters.
    ///
    /// A table that doesn't exist in this database (SRUM's table set varies
    /// across Windows builds) is treated as empty. A corrupt tree or page does
    /// not make this call fail: the rows that can be read come out and the
    /// rest is silent here. Use [`iter_reporting`](Self::iter_reporting) to be
    /// told.
    pub fn iter(self) -> ForensicResult<impl Iterator<Item = TimelineEvent> + 'a> {
        self.iter_reporting(&|_, _| {})
    }

    /// [`Self::iter`], calling `report` with a table's name when its scan ends having lost
    /// something.
    pub fn iter_reporting(
        self,
        report: &'a dyn Fn(&'static str, IncompleteScan),
    ) -> ForensicResult<impl Iterator<Item = TimelineEvent> + 'a> {
        Ok(self.iter_located(report)?.map(|(event, _)| event))
    }

    /// [`Self::iter_reporting`], each event with the page its row is on.
    pub(crate) fn iter_located(
        self,
        report: &'a dyn Fn(&'static str, IncompleteScan),
    ) -> ForensicResult<impl Iterator<Item = (TimelineEvent, Option<u32>)> + 'a> {
        let db = self.db;
        let flags = self.flags;

        let app_res = if flags.has(TableFlags::APP_RESOURCE) {
            tolerate_missing(db.app_resource_usage())?
        } else {
            None
        };
        let app_tl = if flags.has(TableFlags::APP_TIMELINE) {
            tolerate_missing(db.app_timeline())?
        } else {
            None
        };
        let net_use = if flags.has(TableFlags::NETWORK_USAGE) {
            tolerate_missing(db.network_usage())?
        } else {
            None
        };
        let net_con = if flags.has(TableFlags::NET_CONNECTIVITY) {
            tolerate_missing(db.network_connectivity())?
        } else {
            None
        };
        let en_use = if flags.has(TableFlags::ENERGY_USAGE) {
            tolerate_missing(db.energy_usage())?
        } else {
            None
        };
        let en_lt = if flags.has(TableFlags::ENERGY_LT) {
            tolerate_missing(db.energy_usage_lt())?
        } else {
            None
        };
        let en_est = if flags.has(TableFlags::ENERGY_ESTIMATION) {
            tolerate_missing(db.energy_estimation())?
        } else {
            None
        };
        let vfu = if flags.has(TableFlags::VFU) {
            tolerate_missing(db.vfu())?
        } else {
            None
        };
        let push = if flags.has(TableFlags::PUSH_NOTIFICATION) {
            tolerate_missing(db.push_notifications())?
        } else {
            None
        };

        Ok(std::iter::empty::<(TimelineEvent, Option<u32>)>()
            .chain(
                app_res
                    .into_iter()
                    .flat_map(move |it| reporting(it, "AppResourceUsage", report))
                    .map(|(r, page)| (TimelineEvent::AppResource(Box::new(r)), page)),
            )
            .chain(
                app_tl
                    .into_iter()
                    .flat_map(move |it| reporting(it, "AppTimeline", report))
                    .map(|(r, page)| (TimelineEvent::AppTimeline(Box::new(r)), page)),
            )
            .chain(
                net_use
                    .into_iter()
                    .flat_map(move |it| reporting(it, "NetworkUsage", report))
                    .map(|(r, page)| (TimelineEvent::NetworkUsage(r), page)),
            )
            .chain(
                net_con
                    .into_iter()
                    .flat_map(move |it| reporting(it, "NetworkConnectivity", report))
                    .map(|(r, page)| (TimelineEvent::NetworkConnectivity(r), page)),
            )
            .chain(
                en_use
                    .into_iter()
                    .flat_map(move |it| reporting(it, "EnergyUsage", report))
                    .map(|(r, page)| (TimelineEvent::EnergyUsage(r), page)),
            )
            .chain(
                en_lt
                    .into_iter()
                    .flat_map(move |it| reporting(it, "EnergyUsageLongTerm", report))
                    .map(|(r, page)| (TimelineEvent::EnergyUsageLt(r), page)),
            )
            .chain(
                en_est
                    .into_iter()
                    .flat_map(move |it| reporting(it, "EnergyEstimation", report))
                    .map(|(r, page)| (TimelineEvent::EnergyEstimation(r), page)),
            )
            .chain(
                push.into_iter()
                    .flat_map(move |it| reporting(it, "PushNotification", report))
                    .map(|(r, page)| (TimelineEvent::PushNotification(r), page)),
            )
            .chain(
                vfu.into_iter()
                    .flat_map(move |it| reporting(it, "Vfu", report))
                    .map(|(r, page)| (TimelineEvent::Vfu(r), page)),
            ))
    }

    /// Collect all events from the selected tables and sort by timestamp
    /// (ascending). This holds everything in memory.
    pub fn sorted(self) -> ForensicResult<Vec<TimelineEvent>> {
        let mut events: Vec<TimelineEvent> = self.iter()?.collect();
        events.sort_by_key(|e| e.timestamp());
        Ok(events)
    }
}
