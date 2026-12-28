//! [`ArtifactParserFactory`] over every `qmgr.db`: one record per transfer, one per job with no
//! file and one per file no job names, from the current rows, the deleted ones and the logs.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::sync::Arc;

use forensic_rs::traits::db::IncompleteScan;
use forensic_rs::{dictionary, prelude::*};

use super::{FILES, Guid, JOBS, Job, MAX_BLOB, Transfer, is_file, job, job_id, transfer};
use crate::ese::column::OwnedColumnValue;
use crate::ese::db::{EseDb, Row};
use crate::ese::lgpos::Lgpos;
use crate::ese::log::replay::history::{Entry as HistoryEntry, Fate};
use crate::ese::log::replay::{
    ChangeKind, Logged, Options as Replaying, held_deletes, lost_deletes, problems as log_problems,
    recover,
};
use crate::ese::page::entries::table_value::{TAGGED_LONG_VALUE, TableValueEntry};
use crate::ese::recovery::defunct::visit_defunct;
use crate::ese::tag::large_page_tags;

/// Registration id of [`BitsParserFactory`].
pub const PARSER_ID: &str = "windows.bits";
/// The ForensicArtifacts definition this parser reads.
pub const DEFINITION: &str = "WindowsBITSQueueManagerDatabases";
/// The definition's files, for a run with no artifact catalog.
const BUILTIN_GLOBS: [&str; 2] = [
    "ProgramData/Microsoft/Network/Downloader/qmgr.db",
    "ProgramData/Microsoft/Network/Downloader/qmgr*.dat",
];
const ARTIFACT: &str = "BITS";

/// The most jobs, and files, kept of one database.
const MAX_KEPT: usize = 1 << 16;
/// The most bytes of blobs held of one database.
const MAX_HELD: usize = 64 << 20;
/// What a chunk of a long value costs to hold beside its bytes.
const CHUNK_WEIGHT: usize = 96;

/// Where what a record says was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// A row of the table.
    Current,
    /// A row the table no longer has: a delete says so.
    Deleted,
    /// Only the logs have it, and nothing says it was deleted.
    LogOnly,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Current => "current",
            State::Deleted => "deleted",
            State::LogOnly => "log_only",
        }
    }
}

/// A job or a file.
struct Item {
    blob: Option<Vec<u8>>,
    state: State,
    recovery: Recovery,
    /// Where the logs delete it.
    deleted_at: Option<Lgpos>,
    /// How late in the logs its blob was written.
    written: u64,
}

/// The jobs or the files of one database, by id.
#[derive(Default)]
struct Items {
    by_id: BTreeMap<Guid, Item>,
    held: usize,
    /// Something was left out for want of room.
    full: bool,
}

impl Items {
    /// The item `id`, made as `state` says if it is new.
    fn entry(&mut self, id: Guid, state: State, recovery: Recovery) -> Option<&mut Item> {
        if !self.by_id.contains_key(&id) && self.by_id.len() >= MAX_KEPT {
            self.full = true;
            return None;
        }
        Some(self.by_id.entry(id).or_insert(Item {
            blob: None,
            state,
            recovery,
            deleted_at: None,
            written: 0,
        }))
    }

    /// Gives the item its content as written at `written`, unless it is a current one or has a
    /// later content.
    fn fill(&mut self, id: Guid, blob: &[u8], written: u64) {
        let Some(item) = self.by_id.get_mut(&id) else {
            return;
        };
        if item.state == State::Current || (item.blob.is_some() && item.written > written) {
            return;
        }
        let before = item.blob.as_ref().map_or(0, Vec::len);
        if self.held - before + blob.len() > MAX_HELD {
            self.full = true;
            return;
        }
        self.held = self.held - before + blob.len();
        item.blob = Some(blob.to_vec());
        item.written = written;
    }

    fn current(&mut self, id: Guid, blob: Option<&[u8]>, recovery: Recovery) {
        if self.entry(id, State::Current, recovery).is_none() {
            return;
        }
        let len = blob.map_or(0, <[u8]>::len);
        if self.held + len > MAX_HELD {
            self.full = true;
            return;
        }
        self.held += len;
        if let Some(item) = self.by_id.get_mut(&id) {
            item.blob = blob.map(<[u8]>::to_vec);
        }
    }
}

fn id_of(row: &Row) -> Option<Guid> {
    match row.get("Id")? {
        OwnedColumnValue::GUID(id) => Some(*id),
        other => other.as_bytes()?.try_into().ok(),
    }
}

fn blob_of(row: &Row) -> Option<&[u8]> {
    row.get_bytes("Blob").filter(|b| !b.is_empty())
}

fn guid(id: Guid) -> String {
    OwnedColumnValue::GUID(id).to_string()
}

/// What every record of one database shares.
struct Context<'a> {
    host: &'a str,
    path: &'a str,
    found_by: FoundBy,
}

impl Context<'_> {
    fn lost(&self, note: IncompleteScan, what: &str) -> ForensicError {
        note.into_error(ARTIFACT, &format!("{}: {what}", self.path))
    }

    fn note(&self, what: String) -> ForensicError {
        ForensicError::other(ARTIFACT, format!("{}: {what}", self.path))
    }

    fn base(&self, provenance: ProvenanceId, record: &'static str) -> ForensicData {
        let artifact = Artifact::from(WindowsArtifacts::Other(ARTIFACT.into()));
        let mut data = ForensicData::new(self.host, artifact, provenance);
        data.set(dictionary::ARTIFACT_PATH, self.path.to_string());
        data.set(dictionary::ARTIFACT_LOCATED_BY, self.found_by.as_str());
        data.set(dictionary::ARTIFACT_DEFINITION, DEFINITION);
        data.set("bits.record", record);
        data.set(dictionary::EVENT_ACTION, format!("bits-{record}"));
        data
    }
}

fn set_time(data: &mut ForensicData, field: &'static str, time: Option<u64>) {
    if let Some(raw) = time {
        data.set(field, ForensicTimestamp::from_win_filetime(raw));
    }
}

fn set_text(data: &mut ForensicData, field: &'static str, text: &str) {
    if !text.is_empty() {
        data.set(field, text.to_string());
    }
}

/// A number as its name, or as itself when it has none.
fn set_named(data: &mut ForensicData, field: &'static str, value: u32, name: Option<&'static str>) {
    match name {
        Some(name) => data.set(field, name),
        None => data.set(field, u64::from(value)),
    }
}

fn set_bytes(data: &mut ForensicData, field: &'static str, bytes: &[u8]) {
    data.insert(Text::Borrowed(field), Field::Bytes(bytes.to_vec()));
}

fn job_fields(data: &mut ForensicData, job: &Job) {
    set_text(data, "bits.job.name", &job.name);
    set_text(data, "bits.job.description", &job.description);
    set_text(data, "bits.job.owner_sid", &job.owner);
    set_text(data, dictionary::USER_ID, &job.owner);
    set_named(data, "bits.job.type", job.kind, super::kind_name(job.kind));
    set_named(
        data,
        "bits.job.priority",
        job.priority,
        super::priority_name(job.priority),
    );
    set_named(
        data,
        "bits.job.state",
        job.state,
        super::state_name(job.state),
    );
    set_text(data, "bits.notify_command", &job.command);
    set_text(data, "bits.notify_arguments", &job.arguments);
    if let Some((code, context)) = job.error {
        data.set("bits.job.error_code", format!("0x{code:08x}"));
        data.set("bits.job.error_context", u64::from(context));
    }
    if let Some(count) = job.error_count {
        data.set("bits.job.error_count", u64::from(count));
    }
    set_time(data, "bits.job.created_time", job.created);
    set_time(data, "bits.job.modified_time", job.modified);
    set_time(data, "bits.job.completed_time", job.completed);
    if let Some((bytes, headers)) = &job.sealed {
        let field = match headers {
            true => "bits.custom_headers_encrypted",
            false => "bits.encrypted_data",
        };
        set_bytes(data, field, bytes);
    }
    if job.partial {
        data.set("bits.partial", true);
    }
    let time = job
        .completed
        .map(|t| (t, "completed"))
        .or_else(|| job.created.map(|t| (t, "created")));
    if let Some((raw, from)) = time {
        set_time(data, dictionary::TIMESTAMP, Some(raw));
        data.set("bits.timestamp_from", from);
    }
}

fn file_fields(data: &mut ForensicData, file: &Transfer) {
    set_text(data, dictionary::URL_FULL, &file.url);
    set_text(data, dictionary::FILE_PATH, &file.path);
    set_text(data, "bits.temp_path", &file.temporary);
    data.set("bits.bytes_transferred", file.transferred);
    if let Some(total) = file.total {
        data.set("bits.bytes_total", total);
    }
}

/// The record's own state and where the logs delete it.
fn state_fields(data: &mut ForensicData, item: &Item) {
    data.set("bits.record_state", item.state.name());
    if let Some(at) = item.deleted_at {
        data.set("ese.log.deleted", "true");
        data.set("ese.log.generation", u64::from(at.generation));
        data.set("ese.log.sector", u64::from(at.sector));
        data.set("ese.log.byte", u64::from(at.byte));
    }
}

/// A long value as the logs have written it so far.
#[derive(Default)]
struct LongValue {
    /// By offset.
    chunks: BTreeMap<usize, Vec<u8>>,
    /// The row that named it: no other is given it.
    owner: Option<Guid>,
    /// Its owner has it as it is now.
    read: bool,
    /// The logs delete it: only the delete of a row can still name it.
    dead: bool,
    /// How late in the logs it was started.
    written: u64,
}

impl LongValue {
    /// The chunks one after another, up to [`MAX_BLOB`], and whether there is more.
    fn bytes(&self) -> (Vec<u8>, bool) {
        let mut value = Vec::new();
        while let Some(chunk) = self.chunks.get(&value.len()) {
            let room = MAX_BLOB - value.len();
            if chunk.len() > room {
                value.extend_from_slice(&chunk[..room]);
                return (value, true);
            }
            value.extend_from_slice(chunk);
        }
        (value, false)
    }

    fn held(&self) -> usize {
        self.chunks.values().map(|c| c.len() + CHUNK_WEIGHT).sum()
    }
}

/// Whether the value is one of the row `row`: a file's says it is a file, a job's names its job.
fn fits(of_files: bool, row: Guid, value: &[u8]) -> bool {
    match of_files {
        true => is_file(value),
        false => job_id(value) == Some(row),
    }
}

/// What the two tables and the logs hold of one database.
#[derive(Default)]
struct Queue {
    jobs: Items,
    files: Items,
    /// The long values, by whether they are of `Files` and by id. ESE gives an id again once
    /// its value is gone, so a row takes its value at the point of the log that shows the row.
    long_values: BTreeMap<(bool, Vec<u8>), LongValue>,
    long_held: usize,
    /// Rows deleted before the logs showed the value they name.
    waiting: BTreeMap<(bool, Vec<u8>), Guid>,
    /// Files no row names, by their URL and paths, in their latest state.
    unnamed: BTreeMap<(String, String, String), (u64, Vec<u8>)>,
    /// Counts what the logs write, to order it.
    clock: u64,
    /// Long values longer than a blob is taken to be.
    cut: u64,
    /// Committed deletes the logs give no row for.
    lost: u64,
    /// Committed deletes that are not shown to have left the database as it is.
    unconfirmed: u64,
    /// Inserts that never committed: the rows they left flagged are not records.
    never: BTreeSet<Guid>,
}

/// The key prefix of the long value a row, as stored, keeps one of its columns in: the id, most
/// significant byte first.
fn long_value_of(raw: &[u8], large: bool) -> Option<Vec<u8>> {
    let record = TableValueEntry::from_bytes(raw, large).ok()?;
    let column = record
        .data
        .tagged_columns
        .iter()
        .find(|c| c.type_flags.is_some_and(|f| f & TAGGED_LONG_VALUE != 0))?;
    matches!(column.data.len(), 4 | 8).then(|| column.data.iter().rev().copied().collect())
}

impl Queue {
    fn table(&mut self, name: &str) -> Option<&mut Items> {
        if name.eq_ignore_ascii_case(JOBS) {
            Some(&mut self.jobs)
        } else if name.eq_ignore_ascii_case(FILES) {
            Some(&mut self.files)
        } else {
            None
        }
    }

    fn items(&mut self, of_files: bool) -> &mut Items {
        match of_files {
            true => &mut self.files,
            false => &mut self.jobs,
        }
    }

    /// Takes in a chunk of a long value, under its key: one written, or one a delete removes.
    fn chunk(&mut self, of_files: bool, key: &[u8], data: &[u8], kind: ChangeKind) {
        let Some((id, offset)) = key.split_at_checked(key.len().saturating_sub(4)) else {
            return;
        };
        // A key with no offset is the value's root: its size and references.
        let (4 | 8, Ok(offset)) = (id.len(), <[u8; 4]>::try_from(offset)) else {
            return;
        };
        let Ok(offset) = usize::try_from(u32::from_be_bytes(offset)) else {
            return;
        };
        if data.is_empty() {
            return;
        }
        let id = (of_files, id.to_vec());
        let dead = self.long_values.get(&id).is_some_and(|v| v.dead);
        // An insert starts a value again, or follows one that is gone: the id is used again.
        if kind == ChangeKind::Inserted && (offset == 0 || dead) {
            self.retire(&id);
            if offset != 0 {
                return;
            }
        }
        let held = self
            .long_values
            .get(&id)
            .and_then(|v| v.chunks.get(&offset))
            .map(Vec::len);
        // What the logs wrote earlier is what a delete removes.
        if kind == ChangeKind::Deleted {
            let value = self.long_values.entry(id.clone()).or_default();
            value.dead = true;
            if held.is_some() {
                return;
            }
        }
        let weight = data.len() + CHUNK_WEIGHT;
        let new = !self.long_values.contains_key(&id);
        if self.long_held + weight > MAX_HELD || (new && self.long_values.len() >= MAX_KEPT) {
            // What is held of this value is not what it is now.
            if let Some(old) = self.long_values.remove(&id) {
                self.long_held -= old.held();
            }
            self.files.full = true;
            return;
        }
        if new {
            self.clock += 1;
        }
        let clock = self.clock;
        let value = self.long_values.entry(id).or_insert_with(|| LongValue {
            written: clock,
            ..LongValue::default()
        });
        if value.written == 0 {
            value.written = clock;
        }
        self.long_held += weight;
        value.read = false;
        if let Some(old) = value.chunks.insert(offset, data.to_vec()) {
            self.long_held -= old.len() + CHUNK_WEIGHT;
        }
    }

    /// Done with a long value: the row that waits for it takes it, and one no row named is a
    /// job by its own id, or a file of its own.
    fn retire(&mut self, id: &(bool, Vec<u8>)) {
        let of_files = id.0;
        let waiting = self.waiting.remove(id);
        let Some(value) = self.long_values.remove(id) else {
            return;
        };
        self.long_held -= value.held();
        if value.owner.is_some() {
            return;
        }
        let (bytes, cut) = value.bytes();
        self.cut += u64::from(cut);
        if let Some(row) = waiting.filter(|&row| fits(of_files, row, &bytes)) {
            self.items(of_files).fill(row, &bytes, value.written);
        } else if of_files {
            let Some(file) = transfer(&bytes) else {
                return;
            };
            let names = (file.url, file.path, file.temporary);
            let room = self.unnamed.len() < MAX_KEPT && self.long_held + bytes.len() <= MAX_HELD;
            if !room && !self.unnamed.contains_key(&names) {
                self.files.full = true;
                return;
            }
            let later = self
                .unnamed
                .get(&names)
                .is_none_or(|(written, _)| *written < value.written);
            if later {
                self.long_held += bytes.len();
                if let Some((_, old)) = self.unnamed.insert(names, (value.written, bytes)) {
                    self.long_held -= old.len();
                }
            }
        } else if let Some(job) = job_id(&bytes) {
            // A job's value names its job, so one with no row in the logs is still a job.
            let entry = self.jobs.entry(job, State::LogOnly, Recovery::LogReplayed);
            if entry.is_some() {
                self.jobs.fill(job, &bytes, value.written);
            }
        }
    }

    /// Done with the logs.
    fn finish(&mut self) {
        let ids: Vec<(bool, Vec<u8>)> = self.long_values.keys().cloned().collect();
        for id in ids {
            self.retire(&id);
        }
        self.waiting.clear();
    }

    /// The value a row's long value id holds now, if it is that row's, and how late it was
    /// written. `deleted` is the delete of the row.
    fn named(
        &mut self,
        of_files: bool,
        row: Guid,
        id: Vec<u8>,
        deleted: bool,
    ) -> Option<(Vec<u8>, u64)> {
        let id = (of_files, id);
        let Some(value) = self.long_values.get_mut(&id) else {
            if deleted && self.waiting.len() < MAX_KEPT {
                self.waiting.insert(id, row);
            }
            return None;
        };
        if value.owner.is_some_and(|owner| owner != row) || (value.dead && !deleted) {
            return None;
        }
        // The first chunk says whose it can be, before the rest is put together.
        let first = value.chunks.get(&0)?;
        if value.read || !fits(of_files, row, first) {
            return None;
        }
        let (bytes, cut) = value.bytes();
        value.owner = Some(row);
        value.read = true;
        self.cut += u64::from(cut);
        Some((bytes, value.written))
    }

    /// Takes in a deleted row an insert wrote over.
    fn written_over(&mut self, of_files: bool, row: &Row) {
        let Some(id) = id_of(row) else {
            return;
        };
        if self.never.contains(&id) {
            return;
        }
        let clock = self.clock;
        let items = self.items(of_files);
        let Some(item) = items.entry(id, State::Deleted, Recovery::LogReplayed) else {
            return;
        };
        if item.state == State::Current {
            return;
        }
        item.state = State::Deleted;
        if let Some(blob) = blob_of(row).filter(|_| item.blob.is_none()) {
            items.fill(id, blob, clock);
        }
    }

    /// Takes in one logged change. `is_record` is whether a delete's row is a record, `large`
    /// how the database stores its records.
    fn logged(&mut self, entry: &HistoryEntry<'_>, is_record: bool, large: bool) {
        let change = entry.change;
        let Some(name) = change.table.as_deref() else {
            return;
        };
        if self.table(name).is_none() {
            return;
        }
        let of_files = name.eq_ignore_ascii_case(FILES);
        let committed = matches!(entry.fate, Fate::Committed | Fate::NoTransaction);
        if !committed {
            // How it ended may only be unknown, and that says nothing against the row.
            let undone = matches!(
                entry.fate,
                Fate::RolledBack | Fate::Unfinished | Fate::GivenUp
            );
            if undone && change.kind == ChangeKind::Inserted && !change.reused {
                let row = entry.after.as_ref().and_then(|v| v.row.as_ref());
                if let Some(id) = row.and_then(id_of) {
                    if self.never.len() < MAX_KEPT {
                        self.never.insert(id);
                    } else {
                        self.items(of_files).full = true;
                    }
                }
            }
            return;
        }
        let deleted = change.kind == ChangeKind::Deleted;
        if change.long_value {
            let version = match deleted {
                true => &entry.before,
                false => &entry.after,
            };
            if let Some(version) = version {
                self.chunk(of_files, &change.key, &version.raw, change.kind);
            }
            return;
        }
        if let Some(row) = entry.overwritten.as_ref().and_then(|v| v.row.as_ref()) {
            self.written_over(of_files, row);
        }
        let version = match deleted {
            true => entry.before.as_ref(),
            false => entry.after.as_ref(),
        };
        let named = version.and_then(|v| Some((v, v.row.as_ref()?, id_of(v.row.as_ref()?)?)));
        let Some((version, row, id)) = named else {
            self.lost += u64::from(deleted);
            return;
        };
        if change.kind == ChangeKind::Inserted {
            self.never.remove(&id);
        }
        self.unconfirmed += u64::from(deleted && !is_record);
        let inline = blob_of(row);
        let long = match inline {
            Some(_) => None,
            None => long_value_of(&version.raw, large)
                .and_then(|long| self.named(of_files, id, long, deleted)),
        };
        self.clock += 1;
        let clock = self.clock;
        let items = self.items(of_files);
        let Some(item) = items.entry(id, State::LogOnly, Recovery::LogReplayed) else {
            return;
        };
        if deleted && is_record && item.state != State::Current {
            item.state = State::Deleted;
            item.deleted_at = Some(change.at);
        }
        if let Some(blob) = inline {
            items.fill(id, blob, clock);
        } else if let Some((blob, written)) = long {
            items.fill(id, &blob, written);
        }
    }

    /// The files only the logs' long values hold: no row names them, so they have no id.
    fn loose(&self) -> Vec<Vec<u8>> {
        // A transfer is the same one while its names are: the counts move as it runs.
        let held: BTreeSet<_> = self
            .files
            .by_id
            .values()
            .filter_map(|i| transfer(i.blob.as_deref()?))
            .map(|t| (t.url, t.path, t.temporary))
            .collect();
        self.unnamed
            .iter()
            .filter(|(names, _)| !held.contains(names))
            .map(|(_, (_, value))| value.clone())
            .collect()
    }

    /// Takes in the rows of a table that are flagged deleted.
    fn flagged(&mut self, name: &str, row: &Row) {
        let Some(id) = id_of(row) else {
            return;
        };
        let never = self.never.contains(&id);
        let Some(items) = self.table(name) else {
            return;
        };
        if never && !items.by_id.contains_key(&id) {
            return;
        }
        let Some(item) = items.entry(id, State::Deleted, Recovery::DeletedMetadata) else {
            return;
        };
        if item.state == State::Current {
            return;
        }
        item.state = State::Deleted;
        let empty = item.blob.is_none();
        if let Some(blob) = blob_of(row).filter(|_| empty) {
            items.fill(id, blob, 0);
        }
    }
}

/// Reads one database: its tables, then what its logs and its flagged rows add. `None` once the
/// run wants no more.
fn gather(
    db: &EseDb,
    logs: Option<&Logged>,
    context: &Context<'_>,
    out: &mut dyn ParserOutput,
) -> Option<Queue> {
    let mut queue = Queue::default();
    for name in [JOBS, FILES] {
        let handle = match db.table(name) {
            Ok(handle) => handle,
            Err(e) => {
                if out.emit(Err(e)).is_stop() {
                    return None;
                }
                continue;
            }
        };
        let mut unnamed = 0u64;
        let mut rows = handle.iter_rows();
        while let Some(row) = rows.next() {
            let replayed = logs
                .zip(rows.current_page())
                .is_some_and(|(logs, page)| logs.changed.binary_search(&page).is_ok());
            let recovery = match replayed {
                true => Recovery::LogReplayed,
                false => Recovery::Allocated,
            };
            match (id_of(&row), queue.table(name)) {
                (Some(id), Some(items)) => items.current(id, blob_of(&row), recovery),
                _ => unnamed += 1,
            }
        }
        if unnamed > 0 {
            let note = context.note(format!("{unnamed} row(s) of {name} have no id to read"));
            if out.emit(Err(note)).is_stop() {
                return None;
            }
        }
        if let Some(note) = rows.incomplete_scan() {
            if out.emit(Err(context.lost(note, name))).is_stop() {
                return None;
            }
        }
    }
    if let Some(logs) = logs {
        let header = db.header();
        let large = large_page_tags(header.file_format_revision, header.page_size);
        logs.changes(db, &mut |entry| {
            let is_record = entry.change.kind == ChangeKind::Deleted && logs.is_record(&entry);
            queue.logged(&entry, is_record, large);
        });
        queue.finish();
    }
    for name in [JOBS, FILES] {
        // A table that could not be read has said so above.
        let scanned = visit_defunct(db, name, &mut |row| {
            queue.flagged(name, row.value());
            ControlFlow::Continue(())
        });
        if let Ok(stats) = scanned {
            if let Some(note) = stats.incomplete {
                if out.emit(Err(context.lost(note, name))).is_stop() {
                    return None;
                }
            }
        }
    }
    Some(queue)
}

/// Emits every record of one database. `true` once the run wants no more.
fn database_records(
    db: &EseDb,
    logs: &ForensicResult<Option<Logged>>,
    context: &Context<'_>,
    said: Vec<ForensicError>,
    mint: &mut dyn FnMut(Recovery) -> ProvenanceId,
    out: &mut dyn ParserOutput,
) -> bool {
    for e in said {
        if out.emit(Err(e)).is_stop() {
            return true;
        }
    }
    if let Some(note) = db.catalog_incomplete() {
        if out.emit(Err(context.lost(note, "catalog"))).is_stop() {
            return true;
        }
    }
    // Deletes are only taken from logs that could be replayed.
    let logs = logs
        .as_ref()
        .ok()
        .and_then(Option::as_ref)
        .filter(|l| l.refused.is_none());
    let Some(queue) = gather(db, logs, context, out) else {
        return true;
    };

    let mut unread = 0u64;
    let mut used = BTreeSet::new();
    // The current jobs first, then the others, each by id.
    let jobs = |current: bool| {
        queue
            .jobs
            .by_id
            .iter()
            .filter(move |(_, item)| (item.state == State::Current) == current)
    };
    for (&id, item) in jobs(true).chain(jobs(false)) {
        let Some(blob) = item.blob.as_deref() else {
            unread += 1;
            continue;
        };
        let Some(job) = job(blob) else {
            let mut data = context.base(mint(item.recovery), "job");
            data.set("bits.job_id", guid(id));
            state_fields(&mut data, item);
            set_bytes(&mut data, "bits.blob", blob);
            if out.emit(Ok(data)).is_stop() {
                return true;
            }
            continue;
        };
        let base = |record, recovery, mint: &mut dyn FnMut(Recovery) -> ProvenanceId| {
            let mut data = context.base(mint(recovery), record);
            data.set("bits.job_id", guid(id));
            state_fields(&mut data, item);
            job_fields(&mut data, &job);
            data
        };
        if job.files.is_empty() {
            let data = base("job", item.recovery, mint);
            if out.emit(Ok(data)).is_stop() {
                return true;
            }
        }
        for &file_id in &job.files {
            let file = queue.files.by_id.get(&file_id);
            let mut data = base("transfer", item.recovery, mint);
            data.set("bits.file_id", guid(file_id));
            if let Some((file, blob)) = file.and_then(|f| Some((f, f.blob.as_deref()?))) {
                used.insert(file_id);
                if file.state != item.state {
                    data.set("bits.file_record_state", file.state.name());
                }
                match transfer(blob) {
                    Some(transfer) => file_fields(&mut data, &transfer),
                    None => set_bytes(&mut data, "bits.blob", blob),
                }
            }
            if out.emit(Ok(data)).is_stop() {
                return true;
            }
        }
    }

    for (&id, item) in &queue.files.by_id {
        if used.contains(&id) {
            continue;
        }
        let Some(blob) = item.blob.as_deref() else {
            unread += 1;
            continue;
        };
        let mut data = context.base(mint(item.recovery), "file");
        data.set("bits.file_id", guid(id));
        state_fields(&mut data, item);
        match transfer(blob) {
            Some(transfer) => file_fields(&mut data, &transfer),
            None => set_bytes(&mut data, "bits.blob", blob),
        }
        if out.emit(Ok(data)).is_stop() {
            return true;
        }
    }
    for blob in queue.loose() {
        let Some(transfer) = transfer(&blob) else {
            continue;
        };
        let mut data = context.base(mint(Recovery::LogReplayed), "file");
        data.set("bits.record_state", State::LogOnly.name());
        file_fields(&mut data, &transfer);
        if out.emit(Ok(data)).is_stop() {
            return true;
        }
    }

    let mut stopped = false;
    if queue.lost > 0 {
        stopped = out
            .emit(Err(lost_deletes(ARTIFACT, context.path, queue.lost)))
            .is_stop();
    }
    if queue.unconfirmed > 0 && !stopped {
        stopped = out
            .emit(Err(held_deletes(ARTIFACT, context.path, queue.unconfirmed)))
            .is_stop();
    }
    if queue.cut > 0 && !stopped {
        stopped = out
            .emit(Err(context.note(format!(
                "{} logged value(s) longer than {MAX_BLOB} bytes were cut",
                queue.cut
            ))))
            .is_stop();
    }
    if !stopped && queue.jobs.full || queue.files.full {
        stopped = out
            .emit(Err(context.note(
                "the queue is larger than is kept: some jobs or files are left out".to_string(),
            )))
            .is_stop();
    }
    if unread > 0 && !stopped {
        stopped = out
            .emit(Err(context.note(format!(
                "{unread} job(s) or file(s) are known to have existed, and their content could \
                 not be read"
            ))))
            .is_stop();
    }
    stopped
}

/// Fuzzing: `data` as a run of long value changes and row lookups, the part of reading the logs
/// that keeps state.
#[doc(hidden)]
pub fn fuzz_logged(mut data: &[u8]) {
    let mut queue = Queue::default();
    while let Some((&[op, id, offset, len], rest)) = data.split_first_chunk::<4>() {
        let (bytes, rest) = rest.split_at(usize::from(len).min(rest.len()));
        data = rest;
        let of_files = op & 4 != 0;
        let id = u32::from(id % 8).to_be_bytes();
        let key = [id, (u32::from(offset) * 16).to_be_bytes()].concat();
        match op % 4 {
            0 => queue.chunk(of_files, &key, bytes, ChangeKind::Inserted),
            1 => queue.chunk(of_files, &key, bytes, ChangeKind::Deleted),
            2 => queue.chunk(of_files, &key, bytes, ChangeKind::Updated),
            _ => {
                let row = [offset; 16];
                let found = queue.named(of_files, row, id.to_vec(), op & 8 != 0);
                if let Some((blob, written)) = found {
                    let items = queue.items(of_files);
                    items.entry(row, State::LogOnly, Recovery::LogReplayed);
                    items.fill(row, &blob, written);
                }
            }
        }
    }
    queue.finish();
    for item in queue.jobs.by_id.values() {
        item.blob.as_deref().map(job);
    }
    queue.loose();
}

type Located = (Vec<(FPathBuf, FoundBy)>, Vec<ForensicError>);

fn located(ctx: &ParseContext<'_>) -> ForensicResult<Located> {
    let fs = ctx.vfs().ok_or_else(|| {
        ForensicError::missing_data(
            "FileSystem source required",
            CompactString::const_new(PARSER_ID),
        )
    })?;
    let has_definition = ctx
        .sources()
        .catalog()
        .is_some_and(|catalog| catalog.get(DEFINITION).is_some());
    let (files, mut problems): (Vec<(FPathBuf, FoundBy)>, Vec<ForensicError>) = if has_definition {
        let located = ctx.locate_artifact_files(&[DEFINITION])?;
        let mut problems = located.errors;
        problems.extend(located.unresolved.into_iter().map(|u| {
            ForensicError::other(
                "catalog",
                format!(
                    "{DEFINITION}: source {:?} was not searched: {}",
                    u.source, u.reason
                ),
            )
        }));
        let files = located.files.into_iter().map(|f| (f.path, f.found_by));
        (files.collect(), problems)
    } else {
        let mut found = Vec::new();
        for glob in BUILTIN_GLOBS {
            found.extend(fs.glob(glob)?);
        }
        found.sort();
        let found = found.into_iter().map(|p| (p, FoundBy::Location));
        (found.collect(), Vec::new())
    };
    // `qmgr0.dat` and `qmgr1.dat`, of Windows before 10 1809, are not ESE databases.
    let (older, files): (Vec<_>, Vec<_>) = files.into_iter().partition(|(path, _)| {
        path.as_path()
            .file_name()
            .is_some_and(|name| name.to_ascii_lowercase().ends_with(".dat"))
    });
    problems.extend(older.into_iter().map(|(path, _)| {
        ForensicError::missing_data(
            "BITS queue",
            format!("{path}: the older BITS queue format is not read").into(),
        )
    }));
    Ok((files, problems))
}

/// The BITS databases of a source, as the parser finds them, and what kept the search from being
/// whole.
pub fn locate_databases(
    ctx: &ParseContext<'_>,
) -> ForensicResult<(Vec<FPathBuf>, Vec<ForensicError>)> {
    let (files, problems) = located(ctx)?;
    Ok((files.into_iter().map(|(path, _)| path).collect(), problems))
}

/// The database at `path` as its logs leave it.
fn open_database(
    fs: &Arc<dyn FileSystem>,
    path: &FPath,
    replay: Replaying,
) -> ForensicResult<(EseDb, ForensicResult<Option<Logged>>)> {
    let db = fs
        .open(path)
        .and_then(EseDb::from_virtual_file)
        .map_err(|e| e.with_path(FPathBuf::from(path.as_str())))?;
    Ok(recover(db, fs, path, replay))
}

/// One record per transfer of every BITS queue of the source.
pub struct BitsParserFactory {
    descriptor: ParserDescriptor,
    /// What reading a database through its logs may hold.
    replay: Replaying,
}

impl Default for BitsParserFactory {
    fn default() -> Self {
        Self {
            replay: Replaying::default(),
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "BITS",
                "BITS jobs (qmgr.db): URLs, destination files, owners and notify commands, \
                 deleted jobs included",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::Other(
                ARTIFACT.into(),
            ))])
            .with_requirements(vec![Requirement::Artifact(ArtifactRef::from_static(
                DEFINITION,
            ))]),
        }
    }
}

impl BitsParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads databases through their logs with these limits instead of the defaults.
    pub fn with_replay(mut self, options: Replaying) -> Self {
        self.replay = options;
        self
    }
}

impl ArtifactParserFactory for BitsParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx.vfs().cloned().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new(PARSER_ID),
            )
        })?;
        let (files, problems) = located(ctx)?;
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let cancellation = ctx.cancellation().clone();
        let replay = self.replay;
        let targets: Vec<(FPathBuf, FoundBy, SourceHandle)> = files
            .into_iter()
            .map(|(path, found_by)| {
                let source = ctx.register_source(SourceKey::Path(path.to_string()));
                (path, found_by, source)
            })
            .collect();
        Ok(ParserRun::push(move |out| {
            for problem in problems {
                if out.emit(Err(problem)).is_stop() {
                    return Ok(());
                }
            }
            for (path, found_by, source) in targets {
                if cancellation.is_cancelled() {
                    break;
                }
                let (db, logs) = match open_database(&fs, path.as_path(), replay) {
                    Ok(opened) => opened,
                    Err(e) => {
                        if out.emit(Err(e)).is_stop() {
                            break;
                        }
                        continue;
                    }
                };
                let path_str = path.to_string();
                let context = Context {
                    host: &host,
                    path: &path_str,
                    found_by,
                };
                let mut mint = |recovery| source.mint(acquisition, recovery);
                let said = log_problems(&logs, &db, &fs, ARTIFACT, path.as_path());
                if database_records(&db, &logs, &context, said, &mut mint, out) {
                    break;
                }
            }
            Ok(())
        }))
    }
}

#[cfg(test)]
#[path = "log_tests.rs"]
mod log_tests;
