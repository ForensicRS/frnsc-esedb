//! [`ArtifactParserFactory`] over the `WindowsSystemResourceUsageMonitorDatabaseFile` artifact
//! definition, wrapping [`SrumDatabase::timeline`].
//!
//! Where [`crate::EseFormatFactory`] answers "these bytes are an ESE database, mount them", this
//! answers "find every SRUM database this evidence has, and emit its events". A pipeline
//! registers both.
//!
//! # Why one `TimelineBuilder` per table
//!
//! [`crate::srum::timeline::TimelineBuilder::iter`] selects every requested table up front and
//! returns the first failure, so one `with_all().iter()` call would let one table cost the whole
//! database. One builder per table also gives a cancellation check between tables.
//!
//! # What was lost is said
//!
//! An absent table contributes nothing. A damaged one still yields what can be read, followed by
//! an `Err` item from its cursor's note; damage to the catalog or to `SruDbIdMapTable` is
//! reported once per database, before its records.

use std::cell::Cell;
use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::traits::db::IncompleteScan;

use crate::ese::db::EseDb;
use crate::ese::log::replay::ChangeKind;
use crate::ese::log::replay::history::{Entry, Fate, Version};
use crate::ese::log::replay::{
    self, Logged, Options as Replaying, held_deletes, lost_deletes, mark_record, recover, removed,
};
use crate::srum::SrumDatabase;
use crate::srum::index::{AppEntry, SrumIdIndex};
use crate::srum::timeline::{TableFlags, TimelineEvent, event_of};
use crate::srum::{
    APP_RESOURCE_GUID, APP_TIMELINE_GUID, ENERGY_ESTIMATION_GUID, ENERGY_LT_GUID,
    ENERGY_USAGE_GUID, ID_MAP_TABLE, NET_CONNECTIVITY_GUID, NET_USAGE_GUID, PUSH_NOTIFICATION_GUID,
    VFU_GUID,
};

/// Registration id of [`SrumParserFactory`], in the `ParserRegistry`/`AccessRequirements`
/// namespace.
pub const PARSER_ID: &str = "windows.srum";

/// The ForensicArtifacts definition this parser reads.
pub const DEFINITION: &str = "WindowsSystemResourceUsageMonitorDatabaseFile";

/// Every SRUM table this parser reads, one at a time, in a fixed order so a run's output order
/// is deterministic. Sorted by label.
///
/// Each entry is `(label, TableFlags bit)` rather than a `fn(TimelineBuilder) -> TimelineBuilder`
/// selector, so that which table an entry picks is *data* a test can inspect: see
/// `every_table_is_selected_exactly_once_and_labels_match_the_events`. With closures, two entries
/// both calling `with_network_usage()` would need an open database to detect — and it would mean
/// one table silently never read.
pub const TABLES: &[(&str, u16)] = &[
    ("AppResourceUsage", TableFlags::APP_RESOURCE),
    ("AppTimeline", TableFlags::APP_TIMELINE),
    ("EnergyEstimation", TableFlags::ENERGY_ESTIMATION),
    ("EnergyUsage", TableFlags::ENERGY_USAGE),
    ("EnergyUsageLongTerm", TableFlags::ENERGY_LT),
    ("NetworkConnectivity", TableFlags::NET_CONNECTIVITY),
    ("NetworkUsage", TableFlags::NETWORK_USAGE),
    ("PushNotification", TableFlags::PUSH_NOTIFICATION),
    ("Vfu", TableFlags::VFU),
];

/// The SRUM databases of a source, as the parser finds them, and what kept the search from being
/// whole.
pub fn locate_databases(
    ctx: &ParseContext<'_>,
) -> ForensicResult<(Vec<FPathBuf>, Vec<ForensicError>)> {
    let (files, problems) = located(ctx)?;
    Ok((files.into_iter().map(|f| f.path).collect(), problems))
}

type Located = (Vec<LocatedFile>, Vec<ForensicError>);

fn located(ctx: &ParseContext<'_>) -> ForensicResult<Located> {
    let located = ctx.locate_artifact_files(&[DEFINITION])?;
    // A directory that could not be listed is not "the database is absent": it is a hole in
    // the evidence, and it stays visible as its own item.
    let mut problems = located.errors;
    // Likewise a source of the definition that never became a search pattern at all: that
    // part of the definition was not examined, which is not the same as "not found".
    // `notes` below are only how the patterns were built (which fallback was used, ...), so
    // those are for the engineer — every record already carries the path it really came
    // from, and how it was found.
    problems.extend(located.unresolved.into_iter().map(|u| {
        ForensicError::other(
            "catalog",
            format!(
                "{DEFINITION}: source {:?} was not searched: {}",
                u.source, u.reason
            ),
        )
    }));
    for note in &located.notes {
        debug!("{PARSER_ID}: {DEFINITION}: {note}");
    }
    Ok((located.files, problems))
}

/// Emits one [`ForensicData`] per SRUM event of every `SRUDB.dat` the run's [`ArtifactCatalog`]
/// locates.
///
/// Stateless (`&self`): the open database, its ID index and the registered sources all live
/// inside the [`ParserRun::Push`] closure [`Self::open`] returns — the timeline iterators borrow
/// the open [`SrumDatabase`], so the whole borrow chain has to stay in one stack frame.
///
/// # Requires an artifact catalog
///
/// The database is located exclusively through [`ParseContext::locate_artifact_files`] over
/// [`DEFINITION`]: at the location the definition names, or, on a collection with its own
/// layout, by the file name it ends in (`SRUDB.dat`); every record says which in
/// `artifact.located_by`. There is deliberately no local glob list here to drift from the
/// knowledge base. A run with no catalog cannot be served and [`Self::can_parse`] returns
/// `false`.
///
/// # What a record carries
///
/// Every integer foreign key is kept verbatim (`srum.app_id`, `srum.user_id`) beside whatever
/// `SruDbIdMapTable` resolved it to, and an id the map does not cover simply has no resolved
/// field — never a guessed one. `@timestamp` is the row's own `TimeStamp` column, the moment
/// SRUM sampled the counters.
///
/// The `AppTimeline` per-second activity bitmaps are deliberately **not** flattened into
/// records: they are blobs with no `Field` representation, and a record set carrying thirteen of
/// them per row would be unusable. Every aggregate seconds counter beside them *is* carried, and
/// the bitmaps stay reachable through [`SrumDatabase::app_timeline`].
pub struct SrumParserFactory {
    descriptor: ParserDescriptor,
    /// What reading a database through its logs may hold.
    replay: Replaying,
}

impl Default for SrumParserFactory {
    fn default() -> Self {
        Self {
            replay: Replaying::default(),
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "SRUM",
                "Emits one record per System Resource Usage Monitor (SRUDB.dat) event across \
                 every SRUM table present: application resource and focus usage, network usage \
                 and connectivity, energy usage and push notifications",
                env!("CARGO_PKG_VERSION"),
            )
            // Never left empty: empty means "every artifact".
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::SRU)])
            .with_requirements(vec![Requirement::Artifact(ArtifactRef::from_static(
                DEFINITION,
            ))]),
        }
    }
}

impl SrumParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads databases through their logs with these limits instead of the defaults.
    pub fn with_replay(mut self, options: Replaying) -> Self {
        self.replay = options;
        self
    }
}

impl ArtifactParserFactory for SrumParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    /// Both a filesystem to read and a catalog to locate the database with. Deliberately does
    /// not resolve the definition here: that walks the evidence, and [`Self::open`] would only
    /// have to walk it again.
    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some() && ctx.sources().catalog().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx.vfs().cloned().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new(PARSER_ID),
            )
        })?;
        if ctx.sources().catalog().is_none() {
            return Err(ForensicError::missing_data(
                "ArtifactCatalog required: this parser locates SRUDB.dat by artifact definition \
                 name, never by a local glob list",
                CompactString::const_new(PARSER_ID),
            ));
        }
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let cancellation = ctx.cancellation().clone();
        let replay = self.replay;

        // Problems first, so they are not buried after thousands of records.
        let mut head: Vec<ForensicResult<ForensicData>> = Vec::new();
        // An `open()` failure, not a head item: with a single definition, a catalog that does
        // not know it means the run is misconfigured.
        if ctx
            .sources()
            .catalog()
            .is_some_and(|catalog| catalog.get(DEFINITION).is_none())
        {
            return Err(ForensicError::other(
                "catalog",
                format!("unknown artifact definition: {DEFINITION}"),
            ));
        }
        let (files, problems) = located(ctx)?;
        head.extend(problems.into_iter().map(Err));

        // Sorted by path, each path once, so emission order does not depend on the filesystem's
        // walk order, and one registered source stands for exactly one real database file.
        let targets: Vec<(FPathBuf, FoundBy, SourceHandle)> = files
            .into_iter()
            .map(|file| {
                let source = ctx.register_source(SourceKey::Path(file.path.as_str().to_string()));
                (file.path, file.found_by, source)
            })
            .collect();

        Ok(ParserRun::push(move |out| {
            for item in head {
                if out.emit(item).is_stop() {
                    return Ok(());
                }
            }
            for (path, found_by, source) in targets {
                if cancellation.is_cancelled() {
                    return Ok(());
                }
                // Plain locals: `db` owns the open database and the timeline iterators below
                // borrow it, so the whole chain lives and dies in this frame.
                let (db, logs) = match open_srum(&fs, path.as_path(), replay) {
                    Ok(opened) => opened,
                    Err(e) => {
                        if out.emit(Err(e)).is_stop() {
                            return Ok(());
                        }
                        continue;
                    }
                };
                // What could not be read of the database is said, never left to look absent.
                let lost = |note: IncompleteScan, what: &str| {
                    note.into_error("SRUM", &format!("{path}: {what}"))
                };
                let said = replay::problems(&logs, db.database(), &fs, "SRUM", path.as_path());
                for e in said {
                    if out.emit(Err(e)).is_stop() {
                        return Ok(());
                    }
                }
                let logs = logs.ok().flatten();
                let record = Record {
                    host: &host,
                    path: path.as_path(),
                    source: &source,
                    acquisition,
                    found_by,
                };
                let notes = [
                    (db.catalog_incomplete(), "catalog"),
                    (db.index.incomplete_scan(), "SruDbIdMapTable"),
                ];
                for (note, what) in notes {
                    if let Some(note) = note {
                        if out.emit(Err(lost(note, what))).is_stop() {
                            return Ok(());
                        }
                    }
                }
                for (table, flag) in TABLES.iter().copied() {
                    if cancellation.is_cancelled() {
                        return Ok(());
                    }
                    // One builder per table: see this module's header for why the whole-database
                    // `with_all().iter()` shortcut is not used.
                    let note = Cell::new(None);
                    let report = |_, found| note.set(Some(found));
                    let events = match db.timeline().with_flags(flag).iter_located(&report) {
                        Ok(events) => events,
                        Err(e) => {
                            // Defensive: a table accessor only fails with `DataAccess(Missing)`
                            // today, which is an empty stream. Damage arrives as the note below.
                            let e = ForensicError::other(
                                "srum table",
                                format!("{path}: reading {table} failed: {e}"),
                            );
                            if out.emit(Err(e)).is_stop() {
                                return Ok(());
                            }
                            continue;
                        }
                    };
                    for (event, page) in events {
                        if cancellation.is_cancelled() {
                            return Ok(());
                        }
                        let replayed = logs
                            .as_ref()
                            .zip(page)
                            .is_some_and(|(logs, page)| logs.changed.binary_search(&page).is_ok());
                        let recovery = match replayed {
                            true => Recovery::LogReplayed,
                            false => Recovery::Allocated,
                        };
                        let data = record.data(&db.index, recovery, event);
                        if out.emit(Ok(data)).is_stop() {
                            return Ok(());
                        }
                    }
                    if let Some(note) = note.take() {
                        if out.emit(Err(lost(note, table))).is_stop() {
                            return Ok(());
                        }
                    }
                }
                // Deletes are only taken from logs that could be replayed.
                if let Some(logs) = logs.as_ref().filter(|l| l.refused.is_none()) {
                    if deleted_rows(&db, logs, &record, out) {
                        return Ok(());
                    }
                }
            }
            Ok(())
        }))
    }
}

/// What every record of one database shares.
struct Record<'a> {
    host: &'a str,
    path: &'a FPath,
    source: &'a SourceHandle,
    acquisition: Acquisition,
    found_by: FoundBy,
}

impl Record<'_> {
    fn data(&self, index: &SrumIdIndex, recovery: Recovery, event: TimelineEvent) -> ForensicData {
        let mut data = to_forensic_data(
            self.host,
            self.path,
            index,
            self.source,
            self.acquisition,
            recovery,
            event,
        );
        data.set(ARTIFACT_LOCATED_BY, self.found_by.as_str());
        data
    }
}

/// The most ids deleted from the map that are kept to name deleted rows.
const DELETED_IDS: usize = 1 << 16;

/// Emits a record for each row a committed delete in the logs removed, and counts the deletes
/// the logs give no values for. `true` once the run wants no more.
fn deleted_rows(
    db: &SrumDatabase,
    logs: &Logged,
    record: &Record<'_>,
    out: &mut dyn ParserOutput,
) -> bool {
    // A row's ids may be deleted or reused after it in the logs, so they are gathered first.
    let mut index = db.index.clone();
    let (mut ids, mut with_values, mut without, mut unread, mut held) =
        (0usize, 0u64, 0u64, 0u64, 0u64);
    // Set once an entry of the map went that the logs do not say the meaning of: an id written
    // after it may be that one again.
    let mut unsaid = false;
    logs.changes(db.database(), &mut |entry| {
        let Some(table) = entry.change.table.as_deref() else {
            return;
        };
        if table.eq_ignore_ascii_case(ID_MAP_TABLE) && !entry.change.long_value {
            let room = ids < DELETED_IDS;
            ids += 1;
            name_ids(&mut index, &entry, room, &mut unsaid);
        } else if removed(&entry) && is_read(table) {
            let row = entry.before.as_ref().and_then(|v| v.row.as_ref());
            match row.and_then(|row| event_of(table, row)) {
                Some(_) if logs.is_record(&entry) => with_values += 1,
                Some(_) => held += 1,
                None if entry.before.is_some() => unread += 1,
                None => without += 1,
            }
        }
    });
    let mut stopped = false;
    if with_values > 0 {
        logs.changes(db.database(), &mut |entry| {
            if stopped || !removed(&entry) || !logs.is_record(&entry) {
                return;
            }
            let Some(table) = entry.change.table.as_deref() else {
                return;
            };
            let Some(version) = entry.before.as_ref() else {
                return;
            };
            let Some(event) = version.row.as_ref().and_then(|row| event_of(table, row)) else {
                return;
            };
            let mut data = record.data(&index, Recovery::LogReplayed, event);
            mark_record(&mut data, &entry, version);
            stopped = out.emit(Ok(data)).is_stop();
        });
    }
    if without > 0 && !stopped {
        let e = lost_deletes("SRUM", record.path.as_str(), without);
        stopped = out.emit(Err(e)).is_stop();
    }
    if held > 0 && !stopped {
        let e = held_deletes("SRUM", record.path.as_str(), held);
        stopped = out.emit(Err(e)).is_stop();
    }
    if unread > 0 && !stopped {
        let e = replay::unreadable_deletes("SRUM", record.path.as_str(), unread);
        stopped = out.emit(Err(e)).is_stop();
    }
    stopped
}

/// Takes into `index` what a change of the id map says ids meant.
fn name_ids(index: &mut SrumIdIndex, entry: &Entry<'_>, room: bool, unsaid: &mut bool) {
    let said = |version: &Option<Version>| {
        version
            .as_ref()
            .filter(|v| !v.not_read.iter().any(|column| column == "IdBlob"))
            .and_then(|v| v.row.clone())
    };
    let (before, after) = (said(&entry.before), said(&entry.after));
    let overwritten = said(&entry.overwritten);
    // Whether the change took a meaning away, and the logs do not say which.
    let lost = match entry.change.kind {
        ChangeKind::Inserted => after.is_none() || (entry.change.reused && overwritten.is_none()),
        _ => before.is_none(),
    };
    *unsaid |= lost;
    // A mapping that was never committed may make an id doubtful, but never names it.
    let names = matches!(entry.fate, Fate::Committed | Fate::NoTransaction);
    for row in [&before, &overwritten].into_iter().flatten() {
        index.add_logged(row, room && names);
    }
    if let Some(row) = &after {
        if *unsaid && entry.change.kind != ChangeKind::Deleted {
            index.forget_logged(row, room);
        } else {
            index.add_logged(row, room && names);
        }
    }
}

/// Whether the parser makes records of the table `table`.
fn is_read(table: &str) -> bool {
    [
        APP_RESOURCE_GUID,
        APP_TIMELINE_GUID,
        NET_USAGE_GUID,
        NET_CONNECTIVITY_GUID,
        ENERGY_USAGE_GUID,
        ENERGY_LT_GUID,
        ENERGY_ESTIMATION_GUID,
        PUSH_NOTIFICATION_GUID,
        VFU_GUID,
    ]
    .iter()
    .any(|guid| table.eq_ignore_ascii_case(guid))
}

/// Opens the SRUM database at `path`. Every failure carries the path, so an `Err` item names the
/// database it came from.
///
/// Reads through [`EseDb::from_virtual_file`] rather than the run's `MountResolver`: this crate
/// owns the format, so the parser is self-sufficient and works on a run that configured no
/// resolver. A caller that already has a mounted [`EseDb`] should use
/// [`SrumDatabase::from_db`] directly.
fn open_srum(
    fs: &Arc<dyn FileSystem>,
    path: &FPath,
    replay: Replaying,
) -> ForensicResult<(SrumDatabase, ForensicResult<Option<Logged>>)> {
    let owned = FPathBuf::from(path.as_str());
    let file = fs.open(path).map_err(|e| e.with_path(owned.clone()))?;
    let db = EseDb::from_virtual_file(file).map_err(|e| e.with_path(owned.clone()))?;
    let (db, logs) = recover(db, fs, path, replay);
    let db = SrumDatabase::from_db(db).map_err(|e| e.with_path(owned))?;
    Ok((db, logs))
}

/// Which SRUM table an event came from, derived from the event itself so the field can never
/// disagree with the payload beside it.
fn table_label(event: &TimelineEvent) -> &'static str {
    match event {
        TimelineEvent::AppResource(_) => "AppResourceUsage",
        TimelineEvent::AppTimeline(_) => "AppTimeline",
        TimelineEvent::NetworkUsage(_) => "NetworkUsage",
        TimelineEvent::NetworkConnectivity(_) => "NetworkConnectivity",
        TimelineEvent::EnergyUsage(_) => "EnergyUsage",
        TimelineEvent::EnergyUsageLt(_) => "EnergyUsageLongTerm",
        TimelineEvent::EnergyEstimation(_) => "EnergyEstimation",
        TimelineEvent::Vfu(_) => "Vfu",
        TimelineEvent::PushNotification(_) => "PushNotification",
    }
}

/// `SruDbIdMapTable`'s classification of an app identity blob.
fn app_kind(entry: &AppEntry) -> &'static str {
    match entry {
        AppEntry::Path(_) => "path",
        AppEntry::Temporal { .. } => "temporal",
        AppEntry::StoreApp(_) => "store_app",
    }
}

fn set_i64(data: &mut ForensicData, key: &'static str, value: Option<i64>) {
    if let Some(value) = value {
        data.set(key, value);
    }
}

/// A missing timestamp stays missing.
fn set_time(data: &mut ForensicData, key: &'static str, value: Option<ForensicTimestamp>) {
    if let Some(value) = value {
        data.set(key, value);
    }
}

/// One SRUM event as a record.
///
/// `index` resolves the `AppId`/`UserId` foreign keys. The raw integers are always written; a
/// resolved value is written only when the map actually covers the id.
pub(crate) fn to_forensic_data(
    host: &str,
    path: &FPath,
    index: &SrumIdIndex,
    source: &SourceHandle,
    acquisition: Acquisition,
    recovery: Recovery,
    event: TimelineEvent,
) -> ForensicData {
    let provenance = source.mint(acquisition, recovery);
    let mut data = ForensicData::new(host, Artifact::from(WindowsArtifacts::SRU), provenance);
    data.set(ARTIFACT_PATH, path.as_str().to_string());
    data.set(ARTIFACT_DEFINITION, DEFINITION);
    data.set("srum.table", table_label(&event));
    // The row's own `TimeStamp` column: when SRUM sampled these counters. A real event time,
    // which is why it goes in `@timestamp`.
    data.set(TIMESTAMP, event.timestamp());

    if let Some(app_id) = event.app_id() {
        data.set("srum.app_id", app_id);
        if let Some(entry) = index.app.get(&app_id) {
            data.set("srum.app.kind", app_kind(entry));
            // The identity string as `SruDbIdMapTable` stored it, kept beside anything split
            // out of it below.
            data.set("srum.app.identity", entry.to_string());
            data.set(PROCESS_NAME, entry.name().to_string());
            match entry {
                // A kernel device path (`\Device\HarddiskVolume2\...`). Not rewritten to a
                // drive letter here: that needs a `VolumeMap`, which is a separate resolve step.
                AppEntry::Path(p) => data.set(PROCESS_EXECUTABLE, p.clone()),
                AppEntry::Temporal { timestamp, id, .. } => {
                    // The raw `YYYY/MM/DD:HH:MM:SS` string exactly as the blob carried it. Not
                    // parsed into a `@timestamp`-shaped value: it is the app instance's own
                    // label, not this event's time.
                    data.set("srum.app.temporal.timestamp_raw", timestamp.clone());
                    data.set("srum.app.temporal.instance_id", *id);
                }
                AppEntry::StoreApp(_) => {}
            }
        }
    }
    if let Some(user_id) = event.user_id() {
        data.set("srum.user_id", user_id);
        // One record per user, carrying that user's own SID — ids are never merged.
        if let Some(sid) = index.user.get(&user_id) {
            data.set(USER_ID, sid.clone());
        }
    }

    match event {
        TimelineEvent::AppResource(r) => {
            data.set("srum.auto_inc_id", r.auto_inc_id);
            set_i64(&mut data, "srum.app_resource.flags", r.flags);
            set_i64(
                &mut data,
                "srum.app_resource.foreground_cycle_time",
                r.foreground_cycle_time,
            );
            set_i64(
                &mut data,
                "srum.app_resource.background_cycle_time",
                r.background_cycle_time,
            );
            set_i64(&mut data, "srum.app_resource.face_time", r.face_time);
            set_i64(
                &mut data,
                "srum.app_resource.foreground_context_switches",
                r.foreground_context_switches,
            );
            set_i64(
                &mut data,
                "srum.app_resource.background_context_switches",
                r.background_context_switches,
            );
            set_i64(
                &mut data,
                "srum.app_resource.foreground_bytes_read",
                r.foreground_bytes_read,
            );
            set_i64(
                &mut data,
                "srum.app_resource.foreground_bytes_written",
                r.foreground_bytes_written,
            );
            set_i64(
                &mut data,
                "srum.app_resource.foreground_num_read_ops",
                r.foreground_num_read_ops,
            );
            set_i64(
                &mut data,
                "srum.app_resource.foreground_num_write_ops",
                r.foreground_num_write_ops,
            );
            set_i64(
                &mut data,
                "srum.app_resource.foreground_num_flushes",
                r.foreground_num_flushes,
            );
            set_i64(
                &mut data,
                "srum.app_resource.background_bytes_read",
                r.background_bytes_read,
            );
            set_i64(
                &mut data,
                "srum.app_resource.background_bytes_written",
                r.background_bytes_written,
            );
            set_i64(
                &mut data,
                "srum.app_resource.background_num_read_ops",
                r.background_num_read_ops,
            );
            set_i64(
                &mut data,
                "srum.app_resource.background_num_write_ops",
                r.background_num_write_ops,
            );
            set_i64(
                &mut data,
                "srum.app_resource.background_num_flushes",
                r.background_num_flushes,
            );
        }
        TimelineEvent::AppTimeline(r) => {
            data.set("srum.auto_inc_id", r.auto_inc_id);
            set_i64(&mut data, "srum.app_timeline.flags", r.flags);
            set_time(&mut data, "srum.app_timeline.end_time", r.end_time);
            set_i64(&mut data, "srum.app_timeline.in_focus_s", r.in_focus_s);
            set_i64(
                &mut data,
                "srum.app_timeline.psm_foreground_s",
                r.psm_foreground_s,
            );
            set_i64(&mut data, "srum.app_timeline.user_input_s", r.user_input_s);
            set_i64(
                &mut data,
                "srum.app_timeline.comp_rendered_s",
                r.comp_rendered_s,
            );
            set_i64(
                &mut data,
                "srum.app_timeline.comp_dirtied_s",
                r.comp_dirtied_s,
            );
            set_i64(
                &mut data,
                "srum.app_timeline.comp_propagated_s",
                r.comp_propagated_s,
            );
            set_i64(&mut data, "srum.app_timeline.audio_in_s", r.audio_in_s);
            set_i64(&mut data, "srum.app_timeline.audio_out_s", r.audio_out_s);
            set_i64(&mut data, "srum.app_timeline.cycles", r.cycles);
            set_i64(&mut data, "srum.app_timeline.cycles_wob", r.cycles_wob);
            set_i64(&mut data, "srum.app_timeline.disk_raw", r.disk_raw);
            set_i64(
                &mut data,
                "srum.app_timeline.network_tail_raw",
                r.network_tail_raw,
            );
            set_i64(
                &mut data,
                "srum.app_timeline.network_bytes_raw",
                r.network_bytes_raw,
            );
            set_i64(&mut data, "srum.app_timeline.mbb_tail_raw", r.mbb_tail_raw);
            set_i64(
                &mut data,
                "srum.app_timeline.mbb_bytes_raw",
                r.mbb_bytes_raw,
            );
            set_i64(
                &mut data,
                "srum.app_timeline.display_required_s",
                r.display_required_s,
            );
            set_i64(
                &mut data,
                "srum.app_timeline.keyboard_input_s",
                r.keyboard_input_s,
            );
            set_i64(
                &mut data,
                "srum.app_timeline.mouse_input_s",
                r.mouse_input_s,
            );
        }
        TimelineEvent::NetworkUsage(r) => {
            data.set("srum.auto_inc_id", r.auto_inc_id);
            set_i64(
                &mut data,
                "srum.network_usage.interface_luid",
                r.interface_luid,
            );
            set_i64(
                &mut data,
                "srum.network_usage.l2_profile_id",
                r.l2_profile_id,
            );
            set_i64(
                &mut data,
                "srum.network_usage.l2_profile_flags",
                r.l2_profile_flags,
            );
            set_i64(&mut data, "srum.network_usage.bytes_sent", r.bytes_sent);
            set_i64(
                &mut data,
                "srum.network_usage.bytes_received",
                r.bytes_received,
            );
            // ECS aliases: SRUM counts from the local host's point of view, which is exactly
            // what `source.bytes`/`destination.bytes` mean. The raw columns stay above.
            set_i64(&mut data, SOURCE_BYTES, r.bytes_sent);
            set_i64(&mut data, DESTINATION_BYTES, r.bytes_received);
        }
        TimelineEvent::NetworkConnectivity(r) => {
            data.set("srum.auto_inc_id", r.auto_inc_id);
            set_i64(
                &mut data,
                "srum.network_connectivity.interface_luid",
                r.interface_luid,
            );
            set_i64(
                &mut data,
                "srum.network_connectivity.l2_profile_id",
                r.l2_profile_id,
            );
            set_i64(
                &mut data,
                "srum.network_connectivity.l2_profile_flags",
                r.l2_profile_flags,
            );
            set_i64(
                &mut data,
                "srum.network_connectivity.connected_time_s",
                r.connected_time,
            );
            set_time(
                &mut data,
                "srum.network_connectivity.connect_start_time",
                r.connect_start_time,
            );
        }
        TimelineEvent::EnergyUsage(r) => {
            data.set("srum.auto_inc_id", r.auto_inc_id);
            // The battery state transition's own time, distinct from the row's sample time in
            // `@timestamp`. Never substituted for it.
            set_time(
                &mut data,
                "srum.energy_usage.event_timestamp",
                r.event_timestamp,
            );
            set_i64(
                &mut data,
                "srum.energy_usage.state_transition",
                r.state_transition,
            );
            set_i64(
                &mut data,
                "srum.energy_usage.designed_capacity_mwh",
                r.designed_capacity,
            );
            set_i64(
                &mut data,
                "srum.energy_usage.full_charged_capacity_mwh",
                r.full_charged_capacity,
            );
            set_i64(
                &mut data,
                "srum.energy_usage.charge_level_mwh",
                r.charge_level,
            );
            set_i64(&mut data, "srum.energy_usage.cycle_count", r.cycle_count);
            set_i64(
                &mut data,
                "srum.energy_usage.configuration_hash",
                r.configuration_hash,
            );
        }
        TimelineEvent::EnergyUsageLt(r) => {
            data.set("srum.auto_inc_id", r.auto_inc_id);
            set_i64(
                &mut data,
                "srum.energy_usage_lt.active_ac_time_s",
                r.active_ac_time,
            );
            set_i64(&mut data, "srum.energy_usage_lt.cs_ac_time_s", r.cs_ac_time);
            set_i64(
                &mut data,
                "srum.energy_usage_lt.active_dc_time_s",
                r.active_dc_time,
            );
            set_i64(&mut data, "srum.energy_usage_lt.cs_dc_time_s", r.cs_dc_time);
            set_i64(
                &mut data,
                "srum.energy_usage_lt.active_discharge_time_s",
                r.active_discharge_time,
            );
            set_i64(
                &mut data,
                "srum.energy_usage_lt.cs_discharge_time_s",
                r.cs_discharge_time,
            );
            set_i64(
                &mut data,
                "srum.energy_usage_lt.active_energy_mwh",
                r.active_energy,
            );
            set_i64(&mut data, "srum.energy_usage_lt.cs_energy_mwh", r.cs_energy);
            set_i64(
                &mut data,
                "srum.energy_usage_lt.designed_capacity_mwh",
                r.designed_capacity,
            );
            set_i64(
                &mut data,
                "srum.energy_usage_lt.full_charged_capacity_mwh",
                r.full_charged_capacity,
            );
            set_i64(&mut data, "srum.energy_usage_lt.cycle_count", r.cycle_count);
            set_i64(
                &mut data,
                "srum.energy_usage_lt.configuration_hash",
                r.configuration_hash,
            );
        }
        TimelineEvent::EnergyEstimation(r) => {
            data.set("srum.auto_inc_id", r.auto_inc_id);
            if let Some(bytes) = &r.data {
                data.set("srum.energy_estimation.data", bytes.clone());
            }
        }
        TimelineEvent::Vfu(r) => {
            data.set("srum.auto_inc_id", r.auto_inc_id);
            set_i64(&mut data, "srum.vfu.flags", r.flags);
            set_time(&mut data, "srum.vfu.start_time", r.start_time);
            set_time(&mut data, "srum.vfu.end_time", r.end_time);
            if let Some(bytes) = &r.usage {
                data.set("srum.vfu.usage", bytes.clone());
            }
        }
        TimelineEvent::PushNotification(r) => {
            data.set("srum.auto_inc_id", r.auto_inc_id);
            set_i64(
                &mut data,
                "srum.push_notification.notification_type",
                r.notification_type,
            );
            set_i64(
                &mut data,
                "srum.push_notification.payload_size",
                r.payload_size,
            );
            set_i64(
                &mut data,
                "srum.push_notification.network_type",
                r.network_type,
            );
        }
    }
    data
}

#[cfg(test)]
#[path = "parser_log_tests.rs"]
mod log_tests;

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::Arc;

    use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, TestingRegistry, collect_run};
    use forensic_rs::traits::registry::RegValue;

    use super::*;
    use crate::fixtures::srum as fx;
    use crate::fixtures::srum::{srum_database, srum_database_without};
    use crate::srum::tables::{NetworkUsage, PushNotification};

    const NT: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    pub(super) const SRU_DIR: &str = "Windows/System32/sru";
    const FIXTURE: &str = "./artifacts/sru/SRUDB.dat";

    /// The real `WindowsSystemResourceUsageMonitorDatabaseFile` source, restated as an in-test
    /// catalog: this crate cannot depend on `frnsc-artifacts` (that would invert the dependency
    /// — the catalog crate is downstream), and a pinned copy also fails loudly here if the
    /// definition's path ever changes.
    fn catalog() -> Arc<dyn ArtifactCatalog> {
        let def = ArtifactDefinition {
            name: Cow::Borrowed(DEFINITION),
            aliases: Cow::Borrowed(&[]),
            doc: Cow::Borrowed(""),
            sources: Cow::Owned(vec![SourceEntry {
                source: ArtifactSource::File {
                    paths: Cow::Borrowed(&[Cow::Borrowed(
                        r"%%environ_systemroot%%\System32\sru\SRUDB.dat",
                    )]),
                    separator: Separator::Backslash,
                },
                supported_os: Cow::Borrowed(&[]),
            }]),
            supported_os: Cow::Borrowed(&[Os::Windows]),
            urls: Cow::Borrowed(&[]),
        };
        Arc::new(SliceCatalog::new(vec![def]).unwrap())
    }

    /// `%%environ_systemroot%%` resolves through the host profile, so the registry has to carry
    /// a `SystemRoot`.
    fn registry() -> Arc<dyn Registry> {
        let mut reg = TestingRegistry::empty();
        reg.add_value(NT, "SystemRoot", RegValue::new_sz(r"C:\Windows"));
        Arc::new(reg)
    }

    pub(super) fn sources(vfs: InMemoryVirtualFileSystem, with_catalog: bool) -> TriageSources {
        let mut builder = TriageSources::builder()
            .vfs(Arc::new(vfs))
            .registry(registry())
            .acquisition(Acquisition::ImageRead);
        if with_catalog {
            builder = builder.catalog(catalog());
        }
        builder.build()
    }

    pub(super) fn run(sources: &TriageSources) -> Vec<ForensicResult<ForensicData>> {
        run_by(&SrumParserFactory::new(), sources)
    }

    pub(super) fn run_by(
        parser: &SrumParserFactory,
        sources: &TriageSources,
    ) -> Vec<ForensicResult<ForensicData>> {
        let triage = TriageContext::new("TEST-HOST", "default");
        let cancellation = CancellationToken::new();
        let ctx = ParseContext::new(sources, &triage, &cancellation);
        assert!(parser.can_parse(&ctx));
        collect_run(parser.open(&ctx).unwrap()).unwrap()
    }

    fn field<'a>(data: &'a ForensicData, key: &str) -> Option<&'a str> {
        data.field_as_str(key)
    }

    fn index() -> SrumIdIndex {
        let mut index = SrumIdIndex::default();
        index.app.insert(
            7,
            AppEntry::Path(r"\Device\HarddiskVolume2\Windows\System32\svchost.exe".to_string()),
        );
        index.app.insert(
            8,
            AppEntry::Temporal {
                name: "msedge.exe".to_string(),
                timestamp: "2024/05/01:22:21:50".to_string(),
                id: 0x3f2312,
            },
        );
        index.user.insert(3, "S-1-5-21-1-2-3-1001".to_string());
        index.user.insert(4, "S-1-5-21-1-2-3-1002".to_string());
        index
    }

    /// Mints against a real store, the way a run does.
    fn handle() -> (ProvenanceStore, SourceHandle) {
        let store = ProvenanceStore::new();
        let handle = store.register_source(SourceKey::Path(format!("{SRU_DIR}/SRUDB.dat")));
        (store, handle)
    }

    #[test]
    fn a_dirty_database_is_reported() {
        let fs = InMemoryVirtualFileSystem::new().with_file(
            format!("{SRU_DIR}/SRUDB.dat"),
            crate::fixtures::srum::srum_builder()
                .dirty()
                .build()
                .unwrap(),
        );
        let errors: Vec<String> = run(&sources(fs, true))
            .into_iter()
            .filter_map(Result::err)
            .map(|e| e.to_string())
            .collect();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("transaction logs"), "{errors:?}");
    }

    #[test]
    fn declares_the_definition_as_a_requirement() {
        let parser = SrumParserFactory::new();
        let declared: Vec<&str> = parser
            .descriptor()
            .requirements
            .iter()
            .filter_map(|r| match r {
                Requirement::Artifact(a) => Some(a.name.as_ref()),
                _ => None,
            })
            .collect();
        assert_eq!(declared, vec![DEFINITION]);
        assert_eq!(
            parser.descriptor().artifacts.as_ref(),
            &[Artifact::from(WindowsArtifacts::SRU)]
        );
    }

    #[test]
    fn every_table_is_selected_exactly_once_and_labels_match_the_events() {
        // The per-table loop is only equivalent to `with_all()` if it actually covers every
        // table `with_all()` would have. Labels alone cannot show that: eight distinct labels
        // whose *selectors* collide would read one table twice and another never, and the
        // difference between those two runs is silently missing evidence.
        let labels: Vec<&str> = TABLES.iter().map(|(label, _)| *label).collect();
        let mut sorted = labels.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            labels, sorted,
            "TABLES must be sorted and free of duplicates"
        );
        assert_eq!(labels.len(), 9, "SRUM has nine tables in TableFlags::ALL");

        // What actually matters: the selected tables are distinct and together are exactly
        // `TableFlags::ALL`.
        let mut union = 0u16;
        for (label, flag) in TABLES.iter().copied() {
            assert_ne!(flag, 0, "{label} selects no table at all");
            assert_eq!(
                flag.count_ones(),
                1,
                "{label} must select exactly one table, not {flag:#010b}"
            );
            assert_eq!(
                union & flag,
                0,
                "{label} selects a table an earlier entry already selected ({flag:#010b}); one \
                 table would be read twice and another never read"
            );
            union |= flag;
        }
        assert_eq!(
            union,
            TableFlags::ALL,
            "TABLES must cover every table `with_all()` would select; missing {:#010b}",
            TableFlags::ALL & !union
        );

        // A label a record carries always comes from the event, never from the loop.
        let event = TimelineEvent::NetworkUsage(NetworkUsage {
            auto_inc_id: 1,
            timestamp: ForensicTimestamp::from_unix_secs(1_700_000_000),
            app_id: 7,
            user_id: 3,
            interface_luid: None,
            l2_profile_id: None,
            l2_profile_flags: None,
            bytes_sent: None,
            bytes_received: None,
        });
        assert!(labels.contains(&table_label(&event)));
    }

    #[test]
    fn keeps_the_raw_foreign_keys_beside_what_the_id_map_resolved() {
        let (store, source) = handle();
        let index = index();
        let event = TimelineEvent::NetworkUsage(NetworkUsage {
            auto_inc_id: 42,
            timestamp: ForensicTimestamp::from_unix_secs(1_700_000_000),
            app_id: 7,
            user_id: 3,
            interface_luid: Some(1234),
            l2_profile_id: Some(5),
            l2_profile_flags: Some(0),
            bytes_sent: Some(100),
            bytes_received: Some(200),
        });
        let path = FPathBuf::from(format!("{SRU_DIR}/SRUDB.dat"));
        let data = to_forensic_data(
            "TEST-HOST",
            path.as_path(),
            &index,
            &source,
            Acquisition::ImageRead,
            Recovery::Allocated,
            event,
        );

        assert_eq!(field(&data, ARTIFACT_HOST), Some("TEST-HOST"));
        assert_eq!(field(&data, "srum.table"), Some("NetworkUsage"));
        assert_eq!(field(&data, ARTIFACT_DEFINITION), Some(DEFINITION));
        assert_eq!(field(&data, ARTIFACT_PATH), Some(path.as_str()));
        assert_eq!(
            data.field_as_date(TIMESTAMP),
            Some(&ForensicTimestamp::from_unix_secs(1_700_000_000))
        );

        // Raw keys kept verbatim next to the resolved values.
        assert_eq!(data.field_as_i64("srum.app_id"), Some(7));
        assert_eq!(data.field_as_i64("srum.user_id"), Some(3));
        assert_eq!(
            field(&data, PROCESS_EXECUTABLE),
            Some(r"\Device\HarddiskVolume2\Windows\System32\svchost.exe")
        );
        assert_eq!(field(&data, PROCESS_NAME), Some("svchost.exe"));
        assert_eq!(field(&data, "srum.app.kind"), Some("path"));
        assert_eq!(field(&data, USER_ID), Some("S-1-5-21-1-2-3-1001"));

        // Every raw column, plus the ECS aliases beside them rather than instead of them.
        assert_eq!(
            data.field_as_i64("srum.network_usage.bytes_sent"),
            Some(100)
        );
        assert_eq!(
            data.field_as_i64("srum.network_usage.bytes_received"),
            Some(200)
        );
        assert_eq!(data.field_as_i64(SOURCE_BYTES), Some(100));
        assert_eq!(data.field_as_i64(DESTINATION_BYTES), Some(200));
        assert_eq!(data.field_as_i64("srum.auto_inc_id"), Some(42));

        assert_ne!(data.confidence(&store), Confidence::Unknown);
    }

    #[test]
    fn an_unresolvable_id_gets_no_resolved_field_rather_than_a_guess() {
        let (_store, source) = handle();
        let event = TimelineEvent::PushNotification(PushNotification {
            auto_inc_id: 1,
            timestamp: ForensicTimestamp::from_unix_secs(1_700_000_000),
            app_id: 999,
            user_id: 998,
            notification_type: Some(3),
            payload_size: None,
            network_type: None,
        });
        let data = to_forensic_data(
            "TEST-HOST",
            FPath::new("x/SRUDB.dat"),
            // An empty map: nothing resolves.
            &SrumIdIndex::default(),
            &source,
            Acquisition::ImageRead,
            Recovery::Allocated,
            event,
        );
        assert_eq!(data.field_as_i64("srum.app_id"), Some(999));
        assert_eq!(data.field_as_i64("srum.user_id"), Some(998));
        assert!(data.field(PROCESS_EXECUTABLE).is_none());
        assert!(data.field(PROCESS_NAME).is_none());
        assert!(data.field("srum.app.kind").is_none());
        assert!(data.field(USER_ID).is_none());
        // A column absent from the row stays absent; it is never written as a zero.
        assert!(data.field("srum.push_notification.payload_size").is_none());
        assert_eq!(
            data.field_as_i64("srum.push_notification.notification_type"),
            Some(3)
        );
    }

    #[test]
    fn two_users_stay_two_records_each_with_its_own_sid() {
        let (_store, source) = handle();
        let index = index();
        let mut sids = Vec::new();
        for user_id in [3i64, 4] {
            let event = TimelineEvent::PushNotification(PushNotification {
                auto_inc_id: user_id,
                timestamp: ForensicTimestamp::from_unix_secs(1_700_000_000),
                app_id: 7,
                user_id,
                notification_type: None,
                payload_size: None,
                network_type: None,
            });
            let data = to_forensic_data(
                "TEST-HOST",
                FPath::new("x/SRUDB.dat"),
                &index,
                &source,
                Acquisition::ImageRead,
                Recovery::Allocated,
                event,
            );
            sids.push(field(&data, USER_ID).map(str::to_string));
        }
        assert_eq!(
            sids,
            vec![
                Some("S-1-5-21-1-2-3-1001".to_string()),
                Some("S-1-5-21-1-2-3-1002".to_string())
            ]
        );
    }

    #[test]
    fn the_temporal_app_timestamp_stays_a_raw_string_not_an_event_time() {
        let (_store, source) = handle();
        let event = TimelineEvent::PushNotification(PushNotification {
            auto_inc_id: 1,
            timestamp: ForensicTimestamp::from_unix_secs(1_700_000_000),
            app_id: 8,
            user_id: 3,
            notification_type: None,
            payload_size: None,
            network_type: None,
        });
        let data = to_forensic_data(
            "TEST-HOST",
            FPath::new("x/SRUDB.dat"),
            &index(),
            &source,
            Acquisition::ImageRead,
            Recovery::Allocated,
            event,
        );
        assert_eq!(field(&data, "srum.app.kind"), Some("temporal"));
        assert_eq!(
            field(&data, "srum.app.temporal.timestamp_raw"),
            Some("2024/05/01:22:21:50")
        );
        assert_eq!(
            data.field_as_i64("srum.app.temporal.instance_id"),
            Some(0x3f2312)
        );
        // `@timestamp` is still the row's own sample time, never the app label's.
        assert_eq!(
            data.field_as_date(TIMESTAMP),
            Some(&ForensicTimestamp::from_unix_secs(1_700_000_000))
        );
    }

    #[test]
    fn a_corrupt_database_is_one_err_item() {
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{SRU_DIR}/SRUDB.dat"), vec![0xAAu8; 8192]);
        let items = run(&sources(vfs, true));
        assert_eq!(
            items.len(),
            1,
            "one Err item for the one unreadable database"
        );
        let Err(err) = &items[0] else {
            panic!("expected an Err item, not a record");
        };
        assert!(
            err.to_string().contains("SRUDB.dat"),
            "the error must name the database it came from: {err}"
        );
    }

    #[test]
    fn a_corrupt_database_does_not_stop_the_next_one() {
        // With no `SystemRoot` in the registry, `%%environ_systemroot%%` degrades to a search
        // pattern, which is exactly the real case where more than one SRUDB.dat resolves: a
        // `Windows.old` upgrade leftover beside the live system root. Each has to be attempted
        // and reported on its own.
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{SRU_DIR}/SRUDB.dat"), vec![0xAAu8; 8192])
            .with_file("Windows.old/System32/sru/SRUDB.dat", vec![0u8; 4096]);
        let sources = TriageSources::builder()
            .vfs(Arc::new(vfs))
            .registry(Arc::new(TestingRegistry::empty()))
            .catalog(catalog())
            .acquisition(Acquisition::ImageRead)
            .build();
        let items = run(&sources);

        let paths: Vec<String> = items
            .iter()
            .map(|i| match i {
                Err(e) => e.to_string(),
                Ok(d) => field(d, ARTIFACT_PATH).unwrap_or_default().to_string(),
            })
            .collect();
        assert_eq!(
            items.len(),
            2,
            "both databases must be attempted, not just the first: {paths:?}"
        );
        assert!(items.iter().all(|i| i.is_err()), "{paths:?}");
        assert!(
            paths.iter().any(|p| p.contains("Windows.old")),
            "the second database must still be reached: {paths:?}"
        );
    }

    #[test]
    fn a_truncated_database_is_one_err_item_and_never_panics() {
        for len in [0usize, 1, 4, 12, 512, 4095] {
            let vfs = InMemoryVirtualFileSystem::new()
                .with_file(format!("{SRU_DIR}/SRUDB.dat"), vec![0u8; len]);
            let items = run(&sources(vfs, true));
            assert_eq!(items.len(), 1, "{len}-byte database");
            assert!(items[0].is_err(), "{len}-byte database must be an Err item");
        }
    }

    #[test]
    fn a_missing_database_is_not_an_error() {
        let items = run(&sources(InMemoryVirtualFileSystem::new(), true));
        assert!(
            items.is_empty(),
            "a host with no SRUM database produces neither records nor errors: {items:?}"
        );
    }

    #[test]
    fn without_a_catalog_the_parser_declines_instead_of_guessing_paths() {
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{SRU_DIR}/SRUDB.dat"), vec![0u8; 8192]);
        let sources = sources(vfs, false);
        let triage = TriageContext::new("TEST-HOST", "default");
        let cancellation = CancellationToken::new();
        let ctx = ParseContext::new(&sources, &triage, &cancellation);
        let parser = SrumParserFactory::new();
        assert!(!parser.can_parse(&ctx));
        assert!(parser.open(&ctx).is_err());
    }

    #[test]
    fn cancellation_stops_before_any_database_is_opened() {
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{SRU_DIR}/SRUDB.dat"), vec![0xAAu8; 8192]);
        let sources = sources(vfs, true);
        let triage = TriageContext::new("TEST-HOST", "default");
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let ctx = ParseContext::new(&sources, &triage, &cancellation);
        let items = collect_run(SrumParserFactory::new().open(&ctx).unwrap()).unwrap();
        assert!(items.is_empty());
    }

    // ── End to end on the synthetic database ─────────────────────────────────
    //
    // Unconditional: these drive the whole stack (ESE bytes → `Catalog` → `EseDb` → `Row` →
    // `SrumDatabase` → this factory) over `fixtures::srum`, so the happy path is asserted on
    // every machine rather than skipped wherever `artifacts/` is absent. The real-fixture test
    // below stays exactly as it is: only a real sample can show this crate agrees with Windows.

    /// Puts the synthetic database where the catalog definition says `SRUDB.dat` lives.
    fn synthetic_sources(bytes: Vec<u8>) -> TriageSources {
        sources(
            InMemoryVirtualFileSystem::new().with_file(format!("{SRU_DIR}/SRUDB.dat"), bytes),
            true,
        )
    }

    /// Every record the synthetic database yields, with any `Err` item turned into a panic naming
    /// it: a run over this fixture has nothing to fail on, so an error here is a real regression,
    /// not a case to tolerate.
    fn synthetic_records(bytes: Vec<u8>) -> Vec<ForensicData> {
        let items = run(&synthetic_sources(bytes));
        let errors: Vec<String> = items
            .iter()
            .filter_map(|i| i.as_ref().err())
            .map(|e| e.to_string())
            .collect();
        assert!(
            errors.is_empty(),
            "the synthetic database must yield no errors: {errors:?}"
        );
        items.into_iter().filter_map(Result::ok).collect()
    }

    /// The two energy tables whose data is kept as bytes: nothing public says how to read them.
    #[test]
    fn the_energy_estimation_and_vfu_tables_keep_their_data_as_bytes() {
        use crate::ese::column::ColumnType;
        use crate::fixtures::{EseDbBuilder, Record, TableBuilder};

        const START: i64 = 134_376_054_000_119_069;
        let columns = |extra: &[(u16, ColumnType, &'static str)]| {
            let mut columns = vec![
                (1, ColumnType::Long, "AutoIncId"),
                (2, ColumnType::DateTime, "TimeStamp"),
                (3, ColumnType::Long, "AppId"),
                (4, ColumnType::Long, "UserId"),
            ];
            columns.extend_from_slice(extra);
            columns
        };
        let row = || {
            Record::new()
                .long(1, 1)
                .datetime(2, fx::TS_PUSH_1)
                .long(3, 7)
                .long(4, 3)
        };
        let estimation = TableBuilder::new(
            "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}",
            &columns(&[(128, ColumnType::Binary, "BinaryData")]),
        )
        .with_row(row().variable(128, vec![2, 0x98, 0, 0]));
        let vfu = TableBuilder::new(
            "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}",
            &columns(&[
                (5, ColumnType::Long, "Flags"),
                (6, ColumnType::LongLong, "StartTime"),
                (7, ColumnType::LongLong, "EndTime"),
                (128, ColumnType::Binary, "Usage"),
            ]),
        )
        .with_row(
            row()
                .long(5, 0)
                .long_long(6, START)
                .long_long(7, START)
                .variable(128, vec![0x65, 0xa6, 0x9e, 0, 1, 0, 0, 0]),
        );
        let database = EseDbBuilder::new()
            .with_table(fx::id_map_table())
            .with_table(estimation)
            .with_table(vfu)
            .build()
            .unwrap();

        let records = synthetic_records(database);
        let tables: Vec<&str> = records
            .iter()
            .filter_map(|r| field(r, "srum.table"))
            .collect();
        assert_eq!(tables, ["EnergyEstimation", "Vfu"]);
        assert_eq!(
            records[0].field("srum.energy_estimation.data"),
            Some(&Field::Bytes(vec![2, 0x98, 0, 0]))
        );
        assert_eq!(
            records[1].field("srum.vfu.usage"),
            Some(&Field::Bytes(vec![0x65, 0xa6, 0x9e, 0, 1, 0, 0, 0]))
        );
        let start = ForensicTimestamp::from_win_filetime(START as u64);
        assert_eq!(
            records[1].field_as_date("srum.vfu.start_time"),
            Some(&start)
        );
    }

    #[test]
    fn the_synthetic_database_yields_one_record_per_row_in_tables_order() {
        let records = synthetic_records(srum_database().unwrap());
        assert_eq!(
            records.len(),
            fx::NETWORK_USAGE_ROWS + fx::PUSH_NOTIFICATION_ROWS,
            "one record per row of the two tables this fixture has"
        );
        // `TABLES` is sorted, so NetworkUsage precedes PushNotification — and every record's
        // label comes from the event, never from the loop.
        let tables: Vec<&str> = records
            .iter()
            .filter_map(|r| field(r, "srum.table"))
            .collect();
        assert_eq!(
            tables,
            vec![
                "NetworkUsage",
                "NetworkUsage",
                "NetworkUsage",
                "PushNotification",
                "PushNotification"
            ]
        );

        for record in &records {
            assert_eq!(field(record, ARTIFACT_HOST), Some("TEST-HOST"));
            assert_eq!(field(record, ARTIFACT_DEFINITION), Some(DEFINITION));
            assert_eq!(
                field(record, ARTIFACT_PATH),
                Some(format!("{SRU_DIR}/SRUDB.dat").as_str())
            );
            assert_eq!(field(record, ARTIFACT_LOCATED_BY), Some("location"));
        }
    }

    #[test]
    fn a_collection_with_its_own_layout_is_read_by_the_definitions_file_name() {
        // A triage tool that copies SRUM into its own folder, not under `System32\sru`.
        const COPIED: &str = "LiveResponseData/CopiedFiles/srum/SRUDB.dat";
        let items = run(&sources(
            InMemoryVirtualFileSystem::new().with_file(COPIED, srum_database().unwrap()),
            true,
        ));
        assert!(
            items.iter().all(|i| i.is_ok()),
            "unexpected error items: {:?}",
            items
                .iter()
                .filter_map(|i| i.as_ref().err())
                .collect::<Vec<_>>()
        );
        let records: Vec<&ForensicData> = items.iter().filter_map(|i| i.as_ref().ok()).collect();
        assert_eq!(
            records.len(),
            fx::NETWORK_USAGE_ROWS + fx::PUSH_NOTIFICATION_ROWS
        );
        for record in records {
            assert_eq!(field(record, ARTIFACT_PATH), Some(COPIED));
            assert_eq!(field(record, ARTIFACT_LOCATED_BY), Some("file_name"));
        }
    }

    #[test]
    fn every_record_carries_the_rows_own_timestamp_column() {
        let records = synthetic_records(srum_database().unwrap());
        let times: Vec<Option<&ForensicTimestamp>> =
            records.iter().map(|r| r.field_as_date(TIMESTAMP)).collect();
        let expected: Vec<ForensicTimestamp> = [
            fx::TS_NETWORK_1,
            fx::TS_NETWORK_2,
            fx::TS_NETWORK_3,
            fx::TS_PUSH_1,
            fx::TS_PUSH_2,
        ]
        .iter()
        .map(|&ole| ForensicTimestamp::try_from_ole_date(ole).unwrap())
        .collect();
        assert_eq!(times, expected.iter().map(Some).collect::<Vec<_>>());
    }

    #[test]
    fn the_synthetic_database_keeps_the_raw_ids_beside_what_the_map_resolved() {
        let records = synthetic_records(srum_database().unwrap());
        let first = &records[0];
        // Raw foreign keys, verbatim.
        assert_eq!(
            first.field_as_i64("srum.app_id"),
            Some(i64::from(fx::APP_ID_PATH))
        );
        assert_eq!(
            first.field_as_i64("srum.user_id"),
            Some(i64::from(fx::USER_ID_A))
        );
        // …and the resolved values beside them, not instead of them.
        assert_eq!(field(first, "srum.app.kind"), Some("path"));
        assert_eq!(field(first, PROCESS_EXECUTABLE), Some(fx::APP_PATH));
        assert_eq!(field(first, PROCESS_NAME), Some("svchost.exe"));
        assert_eq!(field(first, USER_ID), Some(fx::SID_A));
        // Raw counters, plus the ECS aliases beside them.
        assert_eq!(
            first.field_as_i64("srum.network_usage.bytes_sent"),
            Some(4_096)
        );
        assert_eq!(
            first.field_as_i64("srum.network_usage.bytes_received"),
            Some(8_192)
        );
        assert_eq!(first.field_as_i64(SOURCE_BYTES), Some(4_096));
        assert_eq!(first.field_as_i64(DESTINATION_BYTES), Some(8_192));

        // The temporal identity's own label stays a raw string, never a `@timestamp`.
        let second = &records[1];
        assert_eq!(field(second, "srum.app.kind"), Some("temporal"));
        assert_eq!(
            field(second, "srum.app.temporal.timestamp_raw"),
            Some("2024/05/01:22:21:50")
        );
        assert_eq!(
            second.field_as_i64("srum.app.temporal.instance_id"),
            Some(0x3f2312)
        );
    }

    #[test]
    fn an_id_the_synthetic_map_does_not_cover_gets_no_resolved_field() {
        let records = synthetic_records(srum_database().unwrap());
        let unmapped = &records[2];
        assert_eq!(
            unmapped.field_as_i64("srum.app_id"),
            Some(i64::from(fx::APP_ID_UNMAPPED))
        );
        assert_eq!(
            unmapped.field_as_i64("srum.user_id"),
            Some(i64::from(fx::USER_ID_UNMAPPED))
        );
        assert!(unmapped.field("srum.app.kind").is_none());
        assert!(unmapped.field("srum.app.identity").is_none());
        assert!(unmapped.field(PROCESS_NAME).is_none());
        assert!(unmapped.field(PROCESS_EXECUTABLE).is_none());
        assert!(
            unmapped.field(USER_ID).is_none(),
            "a SID must never be guessed"
        );
    }

    #[test]
    fn two_users_in_one_table_stay_two_records_each_with_its_own_sid() {
        let records = synthetic_records(srum_database().unwrap());
        let by_user: Vec<(Option<i64>, Option<&str>)> = records
            .iter()
            .map(|r| (r.field_as_i64("srum.user_id"), field(r, USER_ID)))
            .collect();
        assert_eq!(
            by_user,
            vec![
                (Some(i64::from(fx::USER_ID_A)), Some(fx::SID_A)),
                (Some(i64::from(fx::USER_ID_B)), Some(fx::SID_B)),
                (Some(i64::from(fx::USER_ID_UNMAPPED)), None),
                (Some(i64::from(fx::USER_ID_A)), Some(fx::SID_A)),
                (Some(i64::from(fx::USER_ID_B)), Some(fx::SID_B)),
            ],
            "each record carries its own user's SID; the two are never merged"
        );
    }

    #[test]
    fn a_column_absent_from_a_row_stays_absent_rather_than_zero() {
        let records = synthetic_records(srum_database().unwrap());
        let with_payload = &records[3];
        let without_payload = &records[4];
        assert_eq!(
            with_payload.field_as_i64("srum.push_notification.payload_size"),
            Some(640)
        );
        assert!(
            without_payload
                .field("srum.push_notification.payload_size")
                .is_none(),
            "a PayloadSize the row does not carry must be absent, not 0: {:?}",
            without_payload.field("srum.push_notification.payload_size")
        );
        // The columns the row *does* carry are still there, so this is absence, not a failed row.
        assert_eq!(
            without_payload.field_as_i64("srum.push_notification.notification_type"),
            Some(4)
        );
        assert_eq!(
            without_payload.field_as_i64("srum.push_notification.network_type"),
            Some(2)
        );
    }

    /// The `tolerate_missing` split, from the parser's side: a table this database does not have
    /// contributes neither events nor an error, while every other table is still read.
    #[test]
    fn a_table_the_database_does_not_have_contributes_no_events_and_no_error() {
        // The default fixture already omits six of the eight tables; removing NetworkUsage makes
        // it seven, and the count has to drop by exactly that table's rows.
        let full = synthetic_records(srum_database().unwrap());
        let items = run(&synthetic_sources(
            srum_database_without(fx::NETWORK_USAGE_TABLE).unwrap(),
        ));
        let errors: Vec<String> = items
            .iter()
            .filter_map(|i| i.as_ref().err())
            .map(|e| e.to_string())
            .collect();
        assert!(
            errors.is_empty(),
            "an absent table is not a failure: it must produce no Err item at all: {errors:?}"
        );
        let records: Vec<&ForensicData> = items.iter().filter_map(|i| i.as_ref().ok()).collect();
        assert_eq!(records.len(), full.len() - fx::NETWORK_USAGE_ROWS);
        assert!(
            records
                .iter()
                .all(|r| field(r, "srum.table") == Some("PushNotification")),
            "the remaining table must still be read"
        );
    }

    fn synthetic_errors(bytes: Vec<u8>) -> (usize, Vec<String>) {
        let items = run(&synthetic_sources(bytes));
        let errors: Vec<String> = items
            .iter()
            .filter_map(|i| i.as_ref().err())
            .map(|e| e.to_string())
            .collect();
        (items.len() - errors.len(), errors)
    }

    /// One error, naming the database, `what` lost something and saying so.
    fn assert_one_loss(errors: &[String], what: &str) {
        assert_eq!(errors.len(), 1, "{errors:?}");
        for part in [SRU_DIR, what, "incomplete scan"] {
            assert!(errors[0].contains(part), "{part}: {errors:?}");
        }
    }

    #[test]
    fn a_table_that_cannot_be_read_is_an_error_not_an_empty_table() {
        let full = synthetic_records(srum_database().unwrap()).len();
        let (records, errors) = synthetic_errors(
            fx::srum_database_with_unreadable_table(fx::NETWORK_USAGE_TABLE).unwrap(),
        );
        assert_one_loss(&errors, "NetworkUsage");
        assert_eq!(records, full - fx::NETWORK_USAGE_ROWS);
    }

    #[test]
    fn a_row_without_the_columns_every_event_has_is_counted() {
        let full = synthetic_records(srum_database().unwrap()).len();
        // AutoIncId, TimeStamp and AppId, but no UserId.
        let row = crate::fixtures::Record::new()
            .long(1, 9)
            .datetime(2, 45000.0)
            .long(3, 1);
        let bytes = fx::srum_builder()
            .with_row_in(fx::NETWORK_USAGE_TABLE, row)
            .unwrap()
            .build()
            .unwrap();
        let (records, errors) = synthetic_errors(bytes);
        assert_one_loss(&errors, "NetworkUsage");
        assert_eq!(records, full);
    }

    #[test]
    fn a_damaged_id_map_is_an_error() {
        let bytes = fx::srum_builder()
            .with_damaged_row("SruDbIdMapTable")
            .unwrap()
            .build()
            .unwrap();
        assert_one_loss(&synthetic_errors(bytes).1, "SruDbIdMapTable");
    }

    #[test]
    fn a_damaged_catalog_is_an_error() {
        let bytes = fx::srum_builder()
            .with_damaged_catalog_row()
            .build()
            .unwrap();
        assert_one_loss(&synthetic_errors(bytes).1, "catalog");
    }

    /// End to end on the real fixture. `artifacts/` is gitignored, so this skips (rather than
    /// fails) wherever it isn't present — the crate's established pattern.
    #[test]
    fn real_fixture_yields_records_with_per_file_provenance() {
        let Ok(bytes) = std::fs::read(FIXTURE) else {
            eprintln!("SKIP: fixture '{FIXTURE}' unavailable");
            return;
        };
        let vfs = InMemoryVirtualFileSystem::new().with_file(format!("{SRU_DIR}/SRUDB.dat"), bytes);
        let sources = sources(vfs, true);
        let items = run(&sources);

        let records: Vec<&ForensicData> = items.iter().filter_map(|i| i.as_ref().ok()).collect();
        assert!(
            !records.is_empty(),
            "the real SRUM fixture must yield records; errors: {:?}",
            items
                .iter()
                .filter_map(|i| i.as_ref().err())
                .collect::<Vec<_>>()
        );
        for record in &records {
            assert_eq!(
                field(record, ARTIFACT_PATH),
                Some(format!("{SRU_DIR}/SRUDB.dat").as_str())
            );
            assert!(
                record.field_as_date(TIMESTAMP).is_some(),
                "every SRUM record carries its own sample time"
            );
            assert!(
                record.field_as_i64("srum.app_id").is_some(),
                "the raw AppId is always kept"
            );
        }
        // Table order is the fixed `TABLES` order, so output is reproducible run to run.
        let mut seen: Vec<&str> = Vec::new();
        for record in &records {
            if let Some(table) = field(record, "srum.table") {
                if seen.last() != Some(&table) {
                    seen.push(table);
                }
            }
        }
        let expected: Vec<&str> = TABLES
            .iter()
            .map(|(label, _)| *label)
            .filter(|label| seen.contains(label))
            .collect();
        assert_eq!(seen, expected, "tables must be emitted in TABLES order");
    }
}
