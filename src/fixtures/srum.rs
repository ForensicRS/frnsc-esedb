//! A synthetic SRUM database: `SruDbIdMapTable` plus two of the eight SRUM data tables.
//!
//! Enough to drive [`crate::srum::SrumParserFactory`] to real events without the gitignored
//! `artifacts/sru/SRUDB.dat`, and shaped so that every soundness property the parser claims is
//! observable on it:
//!
//! * two app ids and two user ids that the id map covers, plus [`APP_ID_UNMAPPED`], which it
//!   deliberately does not — an id with no map entry must get no resolved field, not a guess;
//! * two users in one table, so "one record per user, each carrying its own SID" is testable;
//! * `PayloadSize` absent on one `PushNotification` row, so "an absent column stays absent rather
//!   than zero" is testable;
//! * six of the eight SRUM tables missing outright, which is what makes `timeline.rs`'s
//!   `tolerate_missing` split observable: they must contribute neither events nor errors.
//!
//! Table names and the column names every record reader looks up are taken from this crate's own
//! constants and accessors, so a rename there fails here rather than silently producing a fixture
//! the parser skips. The column *ids* and types, by contrast, are this fixture's own choice — see
//! [`super`] on what a reader fixture does and does not prove.

use forensic_rs::err::{ForensicError, ForensicResult};

use super::{EseDbBuilder, Record, TableBuilder};
use crate::ese::column::ColumnType;
use crate::srum::tables::{
    network_usage::TABLE_GUID as NETWORK_USAGE, push_notification::TABLE_GUID as PUSH_NOTIFICATION,
};

/// The id-map table's name, as [`crate::srum::SrumDatabase::from_db`] looks it up. A SRUM database
/// without it is not a SRUM database.
pub const ID_MAP_TABLE: &str = "SruDbIdMapTable";

/// The two data tables this fixture carries, re-exported under stable names so a caller can drop
/// one by name without importing the per-table modules.
pub const NETWORK_USAGE_TABLE: &str = NETWORK_USAGE;
/// See [`NETWORK_USAGE_TABLE`].
pub const PUSH_NOTIFICATION_TABLE: &str = PUSH_NOTIFICATION;

/// `IdType` for the three app-identity variants (`AppEntry::Path`/`Temporal`/`StoreApp`).
const ID_TYPE_APP: i32 = 0;
/// `IdType` for a binary Windows SID.
const ID_TYPE_USER: i32 = 3;
/// The tagged-data flags byte a real `IdBlob` carries (variable size). It belongs to the record
/// format, not the blob: the reader strips it.
const VARIABLE_SIZE: u8 = 0x01;

/// An app id the map resolves to a kernel device path.
pub const APP_ID_PATH: i32 = 2;
/// An app id the map resolves to a temporal (`!!name!timestamp!id!`) identity.
pub const APP_ID_TEMPORAL: i32 = 3;
/// An app id that is **not** in `SruDbIdMapTable`. Records referencing it must carry the raw
/// `srum.app_id` and no resolved field at all.
pub const APP_ID_UNMAPPED: i32 = 99;

/// A user id the map resolves to [`SID_A`].
pub const USER_ID_A: i32 = 10;
/// A user id the map resolves to [`SID_B`].
pub const USER_ID_B: i32 = 11;
/// A user id that is **not** in `SruDbIdMapTable`.
pub const USER_ID_UNMAPPED: i32 = 98;

pub const SID_A: &str = "S-1-5-21-1-2-3-1001";
pub const SID_B: &str = "S-1-5-21-1-2-3-1002";

/// The identity string behind [`APP_ID_PATH`], stored in the blob exactly like this.
pub const APP_PATH: &str = r"\Device\HarddiskVolume2\Windows\System32\svchost.exe";
/// The identity string behind [`APP_ID_TEMPORAL`].
pub const APP_TEMPORAL: &str = "!!msedge.exe!2024/05/01:22:21:50!3f2312!";

/// Each row's `TimeStamp`, as the OLE Automation date the column really stores (days since
/// 1899-12-30). Distinct per row, ascending, and exactly representable as an `f64` so a test can
/// name the expected instant by running the same conversion the reader does
/// (`ForensicTimestamp::try_from_ole_date`).
pub const TS_NETWORK_1: f64 = 45_000.25;
pub const TS_NETWORK_2: f64 = 45_000.50;
pub const TS_NETWORK_3: f64 = 45_001.00;
pub const TS_PUSH_1: f64 = 45_002.00;
pub const TS_PUSH_2: f64 = 45_003.00;

/// `NetworkUsage` rows in this fixture, in on-disk order.
pub const NETWORK_USAGE_ROWS: usize = 3;
/// `PushNotification` rows in this fixture, in on-disk order.
pub const PUSH_NOTIFICATION_ROWS: usize = 2;

// ---------------------------------------------------------------------------
// Blobs
// ---------------------------------------------------------------------------

/// An app-identity `IdBlob`: the identity as UTF-16LE with the NUL terminator a real blob carries
/// (`decode_utf16_blob` strips it).
pub fn app_blob(identity: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend(identity.encode_utf16().flat_map(u16::to_le_bytes));
    out.extend_from_slice(&[0, 0]);
    out
}

/// A user `IdBlob`: a binary Windows SID
/// (`[revision u8][sub-authority count u8][authority 6 bytes big-endian][sub-authorities u32 LE]`).
///
/// The identifier authority is 48-bit by the SID format, so only the low six bytes of `authority`
/// are written — which is also all `parse_sid` reads back. At most 255 sub-authorities fit in the
/// format's one-byte count; a longer slice is refused rather than silently written truncated to a
/// different, shorter SID (Windows itself allows at most 15, so this is not expected to trigger).
pub fn sid_blob(authority: u64, sub_authorities: &[u32]) -> ForensicResult<Vec<u8>> {
    let count = u8::try_from(sub_authorities.len()).map_err(|_| {
        ForensicError::invalid_format(
            "ESE fixture",
            format!(
                "a SID has at most 255 sub-authorities, got {}",
                sub_authorities.len()
            ),
        )
    })?;
    let mut out = vec![1, count];
    out.extend_from_slice(&authority.to_be_bytes()[2..]);
    for sub in sub_authorities {
        out.extend_from_slice(&sub.to_le_bytes());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

fn id_map_table() -> TableBuilder {
    TableBuilder::new(
        ID_MAP_TABLE,
        &[
            (1, ColumnType::Long, "IdType"),
            (2, ColumnType::Long, "IdIndex"),
            // Tagged, like every variable-length SRUM column: a tagged column is absent when it has
            // no descriptor, which is the presence model the blob needs.
            (256, ColumnType::Binary, "IdBlob"),
        ],
    )
    .with_rows([
        id_map_row(ID_TYPE_APP, APP_ID_PATH, app_blob(APP_PATH)),
        id_map_row(ID_TYPE_APP, APP_ID_TEMPORAL, app_blob(APP_TEMPORAL)),
        id_map_row(
            ID_TYPE_USER,
            USER_ID_A,
            sid_blob(5, &[21, 1, 2, 3, 1001]).expect("5 sub-authorities fits in a SID"),
        ),
        id_map_row(
            ID_TYPE_USER,
            USER_ID_B,
            sid_blob(5, &[21, 1, 2, 3, 1002]).expect("5 sub-authorities fits in a SID"),
        ),
        // No entry for APP_ID_UNMAPPED or USER_ID_UNMAPPED, on purpose.
    ])
}

fn id_map_row(id_type: i32, id_index: i32, blob: Vec<u8>) -> Record {
    Record::new()
        .long(1, id_type)
        .long(2, id_index)
        .tagged_with_flags(256, VARIABLE_SIZE, blob)
}

fn network_usage_table() -> TableBuilder {
    TableBuilder::new(
        NETWORK_USAGE,
        &[
            (1, ColumnType::Long, "AutoIncId"),
            (2, ColumnType::DateTime, "TimeStamp"),
            (3, ColumnType::Long, "AppId"),
            (4, ColumnType::Long, "UserId"),
            (5, ColumnType::LongLong, "InterfaceLuid"),
            (6, ColumnType::Long, "L2ProfileId"),
            (7, ColumnType::Long, "L2ProfileFlags"),
            (8, ColumnType::LongLong, "BytesSent"),
            (9, ColumnType::LongLong, "BytesRecvd"),
        ],
    )
    .with_rows([
        network_usage_row(1, TS_NETWORK_1, APP_ID_PATH, USER_ID_A, 1_234, 4_096, 8_192),
        // The second user, so the two SIDs have to stay on separate records.
        network_usage_row(
            2,
            TS_NETWORK_2,
            APP_ID_TEMPORAL,
            USER_ID_B,
            1_235,
            512,
            1_024,
        ),
        // An app id and a user id the map does not cover.
        network_usage_row(
            3,
            TS_NETWORK_3,
            APP_ID_UNMAPPED,
            USER_ID_UNMAPPED,
            1_236,
            7,
            11,
        ),
    ])
}

fn network_usage_row(
    auto_inc_id: i32,
    timestamp: f64,
    app_id: i32,
    user_id: i32,
    interface_luid: i64,
    bytes_sent: i64,
    bytes_received: i64,
) -> Record {
    Record::new()
        .long(1, auto_inc_id)
        .datetime(2, timestamp)
        .long(3, app_id)
        .long(4, user_id)
        .long_long(5, interface_luid)
        .long(6, 5)
        .long(7, 0)
        .long_long(8, bytes_sent)
        .long_long(9, bytes_received)
}

fn push_notification_table() -> TableBuilder {
    TableBuilder::new(
        PUSH_NOTIFICATION,
        &[
            (1, ColumnType::Long, "AutoIncId"),
            (2, ColumnType::DateTime, "TimeStamp"),
            (3, ColumnType::Long, "AppId"),
            (4, ColumnType::Long, "UserId"),
            (5, ColumnType::Long, "NotificationType"),
            (6, ColumnType::Long, "NetworkType"),
            // Highest fixed id, so a record can drop it by lowering its own
            // `last_fixed_column_id` — the only way the fixed region expresses absence.
            (7, ColumnType::LongLong, "PayloadSize"),
        ],
    )
    .with_rows([
        Record::new()
            .long(1, 1)
            .datetime(2, TS_PUSH_1)
            .long(3, APP_ID_PATH)
            .long(4, USER_ID_A)
            .long(5, 3)
            .long(6, 1)
            .long_long(7, 640),
        // `PayloadSize` omitted: it must read back absent, never as a zero payload.
        Record::new()
            .long(1, 2)
            .datetime(2, TS_PUSH_2)
            .long(3, APP_ID_TEMPORAL)
            .long(4, USER_ID_B)
            .long(5, 4)
            .long(6, 2),
    ])
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// The fixture's builder, so a caller can add or drop a table before serializing.
pub fn srum_builder() -> EseDbBuilder {
    EseDbBuilder::new()
        .with_table(id_map_table())
        .with_table(network_usage_table())
        .with_table(push_notification_table())
}

/// A complete SRUM database: the id map, `NetworkUsage` and `PushNotification`.
pub fn srum_database() -> ForensicResult<Vec<u8>> {
    srum_builder().build()
}

/// The same database minus `table` (matched case-insensitively). `Err` when the fixture has no such
/// table, so a test cannot accidentally assert against an unchanged database.
pub fn srum_database_without(table: &str) -> ForensicResult<Vec<u8>> {
    srum_builder().without_table(table)?.build()
}

/// The same database with `table` still in the catalog but its rows unreachable — the "present but
/// unreadable" case, which is a different evidential situation from a table a Windows build never
/// created. See [`super::TableBuilder::unreadable`].
pub fn srum_database_with_unreadable_table(table: &str) -> ForensicResult<Vec<u8>> {
    srum_builder().with_unreadable_table(table)?.build()
}

#[cfg(test)]
mod tst {
    use forensic_rs::err::{DataAccessError, ForensicError};
    use forensic_rs::utils::time::ForensicTimestamp;

    use super::*;
    use crate::EseDb;
    use crate::srum::{AppEntry, SrumDatabase};

    fn open() -> SrumDatabase {
        let bytes = srum_database().expect("the SRUM fixture must build");
        let db = EseDb::from_bytes(bytes).expect("the SRUM fixture must parse as an ESE database");
        SrumDatabase::from_db(db).expect("SruDbIdMapTable must be present and readable")
    }

    #[test]
    fn the_id_map_resolves_both_app_variants_and_both_sids() {
        let db = open();
        match db.index.resolve_app(i64::from(APP_ID_PATH)) {
            Some(AppEntry::Path(p)) => assert_eq!(p, APP_PATH),
            other => panic!("expected a Path identity, got {other:?}"),
        }
        match db.index.resolve_app(i64::from(APP_ID_TEMPORAL)) {
            Some(AppEntry::Temporal {
                name,
                timestamp,
                id,
            }) => {
                assert_eq!(name, "msedge.exe");
                assert_eq!(timestamp, "2024/05/01:22:21:50");
                assert_eq!(*id, 0x3f2312);
            }
            other => panic!("expected a Temporal identity, got {other:?}"),
        }
        assert_eq!(db.index.resolve_user(i64::from(USER_ID_A)), Some(SID_A));
        assert_eq!(db.index.resolve_user(i64::from(USER_ID_B)), Some(SID_B));
        assert!(
            db.index.resolve_app(i64::from(APP_ID_UNMAPPED)).is_none(),
            "APP_ID_UNMAPPED must stay unmapped, or every test built on it is vacuous"
        );
        assert!(db.index.resolve_user(i64::from(USER_ID_UNMAPPED)).is_none());
    }

    #[test]
    fn network_usage_rows_carry_their_own_timestamp_and_counters() {
        let db = open();
        let rows: Vec<_> = db
            .network_usage()
            .expect("NetworkUsage must be readable")
            .collect();
        assert_eq!(rows.len(), NETWORK_USAGE_ROWS);
        assert_eq!(
            rows[0].timestamp,
            ForensicTimestamp::try_from_ole_date(TS_NETWORK_1).unwrap()
        );
        assert_eq!(rows[0].app_id, i64::from(APP_ID_PATH));
        assert_eq!(rows[0].user_id, i64::from(USER_ID_A));
        assert_eq!(rows[0].bytes_sent, Some(4_096));
        assert_eq!(rows[0].bytes_received, Some(8_192));
        assert_eq!(rows[1].user_id, i64::from(USER_ID_B));
        assert_eq!(rows[2].app_id, i64::from(APP_ID_UNMAPPED));
        // Ascending, distinct sample times, so an ordering assertion is meaningful.
        assert!(rows[0].timestamp < rows[1].timestamp);
        assert!(rows[1].timestamp < rows[2].timestamp);
    }

    #[test]
    fn the_push_notification_row_without_a_payload_size_reports_none() {
        let db = open();
        let rows: Vec<_> = db
            .push_notifications()
            .expect("PushNotification must be readable")
            .collect();
        assert_eq!(rows.len(), PUSH_NOTIFICATION_ROWS);
        assert_eq!(rows[0].payload_size, Some(640));
        assert_eq!(
            rows[1].payload_size, None,
            "an omitted PayloadSize must be absent, not zero"
        );
        assert_eq!(rows[1].notification_type, Some(4));
    }

    #[test]
    fn the_six_tables_this_fixture_omits_are_reported_missing_not_empty() {
        // `tolerate_missing` can only turn a missing table into an empty stream if the accessor
        // really does return a `Missing` error for one.
        let db = open();
        for missing in [
            db.app_resource_usage().err(),
            db.app_timeline().err(),
            db.network_connectivity().err(),
            db.energy_usage().err(),
            db.energy_usage_lt().err(),
            db.energy_estimator().err(),
        ] {
            let err = missing.expect("this fixture has none of these tables");
            assert!(
                matches!(
                    err,
                    ForensicError::DataAccess(DataAccessError::Missing { .. })
                ),
                "a table this fixture omits must report Missing, which is the only variant \
                 `tolerate_missing` turns into an empty stream: {err:?}"
            );
        }
    }

    #[test]
    fn without_the_id_map_the_database_is_not_a_srum_database() {
        let bytes = srum_database_without(ID_MAP_TABLE).expect("must build");
        let db = EseDb::from_bytes(bytes).expect("must still parse as an ESE database");
        assert!(
            SrumDatabase::from_db(db).is_err(),
            "SruDbIdMapTable is what makes a database a SRUM database"
        );
    }

    /// An absent table and a present-but-unreadable one are, today, indistinguishable at every
    /// layer above `RowIter`: the first reports `DataAccess(Missing)`, which `tolerate_missing`
    /// turns into an empty stream, and the second reports `Ok` with zero rows. Only
    /// [`crate::ese::tree::TreeStats`] — which `RowIter` maintains and nothing above it reads —
    /// tells them apart. This pins that behaviour so the follow-up that makes the distinction
    /// reach an analyst has a fixture to work against and a test that has to change.
    #[test]
    fn a_present_but_unreadable_table_is_ok_with_zero_rows_not_missing() {
        let bytes = srum_database_with_unreadable_table(NETWORK_USAGE).expect("must build");
        let db = EseDb::from_bytes(bytes).expect("must parse");

        // The catalog still lists it, so `EseDb::table` succeeds: this is not `Missing`.
        let rows = db
            .table(NETWORK_USAGE)
            .expect("the catalog still lists the table")
            .iter_rows();
        assert_eq!(
            rows.stats().pages_unreadable,
            0,
            "nothing is walked until the cursor is driven"
        );
        let mut rows = db.table(NETWORK_USAGE).unwrap().iter_rows();
        assert!(
            rows.next().is_none(),
            "its root page is past the end of the file"
        );
        assert_eq!(
            rows.stats().pages_unreadable,
            1,
            "the unreadable root page is counted, and only here"
        );

        let srum = SrumDatabase::from_db(db).expect("the id map is untouched");
        assert_eq!(
            srum.network_usage()
                .expect("not Missing: the table exists")
                .count(),
            0,
            "an unreadable table currently looks exactly like an absent one from here up"
        );
    }

    #[test]
    fn a_sid_with_too_many_sub_authorities_is_refused() {
        let too_many = vec![1u32; 256];
        let err = sid_blob(5, &too_many).expect_err("256 sub-authorities must be refused");
        assert!(
            err.to_string().contains("at most 255 sub-authorities"),
            "{err}"
        );
    }

    #[test]
    fn dropping_one_data_table_leaves_the_rest_readable() {
        let bytes = srum_database_without(NETWORK_USAGE).expect("must build");
        let db = EseDb::from_bytes(bytes).expect("must parse");
        let srum = SrumDatabase::from_db(db).expect("the id map is still there");
        assert!(srum.network_usage().is_err(), "NetworkUsage was removed");
        assert_eq!(
            srum.push_notifications()
                .expect("PushNotification is untouched")
                .count(),
            PUSH_NOTIFICATION_ROWS
        );
    }
}
