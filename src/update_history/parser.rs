//! [`ArtifactParserFactory`] over every `DataStore.edb`.

use std::collections::HashSet;
use std::sync::Arc;

use forensic_rs::{dictionary, prelude::*};

use super::HISTORY;
use crate::ese::column::OwnedColumnValue;
use crate::ese::db::{EseDb, Row};
use crate::ese::log::replay::{
    Logged, Options as Replaying, held_deletes, lost_deletes, mark_record,
    problems as log_problems, recover, removed, unreadable_deletes,
};

/// Registration id of [`UpdateHistoryParserFactory`].
pub const PARSER_ID: &str = "windows.update_history";
/// The ForensicArtifacts definition this parser reads.
pub const DEFINITION: &str = "WindowsUpdateDataStoreDatabaseFile";
/// The definition's files, for a run with no artifact catalog.
const BUILTIN_GLOB: &str = "Windows/SoftwareDistribution/DataStore/DataStore.edb";
/// What messages call the artifact.
const ARTIFACT: &str = "UpdateHistory";
/// The most characters one text is kept to.
const MAX_TEXT: usize = 8192;
/// The most current rows a removed one is looked for among.
const MAX_ROWS: usize = 1 << 20;

/// What makes two rows the same event: its number and its update.
type Event = (Option<i64>, Option<Vec<u8>>);

fn event(row: &Row) -> Event {
    let update = row.get_bytes("UpdateId");
    (
        row.get_i64("IdEvent"),
        update.map(|b| b[..b.len().min(64)].to_vec()),
    )
}

const TEXTS: &[(&str, &str)] = &[
    ("Title", "update_history.title"),
    ("Description", "update_history.description"),
    ("ClientId", "update_history.client"),
    ("Categories", "update_history.categories"),
    ("SupportUrl", "update_history.support_url"),
    ("MoreInfoUrl", "update_history.more_info_url"),
    ("UninstallNotes", "update_history.uninstall_notes"),
    ("UninstallSteps", "update_history.uninstall_steps"),
];

const NUMBERS: &[(&str, &str)] = &[
    ("IdEvent", "update_history.event_id"),
    ("IdUser", "update_history.user_id"),
    ("Status", "update_history.status"),
    ("ServerSelection", "update_history.server_selection"),
    ("Flags", "update_history.flags"),
];

const CODES: &[(&str, &str)] = &[
    ("MappedResult", "update_history.error_code"),
    ("UnmappedResult", "update_history.unmapped_error_code"),
];

const IDS: &[(&str, &str)] = &[
    ("ServerId", "update_history.server_id"),
    ("Classification", "update_history.classification_id"),
];

fn guid(bytes: &[u8]) -> Option<String> {
    let b: &[u8; 16] = bytes.try_into().ok()?;
    let mut out = format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9]
    );
    for byte in &b[10..] {
        out.push_str(&format!("{byte:02x}"));
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The text as it is kept, and whether part of it was left out.
pub(super) fn cut(mut text: String) -> (String, bool) {
    text.truncate(text.trim_end_matches('\0').len());
    let end = text.char_indices().nth(MAX_TEXT).map(|(end, _)| end);
    if let Some(end) = end {
        text.truncate(end);
    }
    text.shrink_to_fit();
    (text, end.is_some())
}

/// The first bytes of a value as hex, and whether there were more.
fn hex_cut(bytes: &[u8]) -> (String, bool) {
    let kept = bytes.len().min(MAX_TEXT / 2);
    (hex(&bytes[..kept]), kept < bytes.len())
}

/// A value no field of its own could be made from.
fn stored(value: &OwnedColumnValue) -> Option<(Field, bool)> {
    let text = |(text, cut): (String, bool)| (Field::Text(text.into()), cut);
    Some(match value {
        OwnedColumnValue::Nil => return None,
        OwnedColumnValue::Bit(v) => (Field::Bool(*v), false),
        OwnedColumnValue::DateTime(v) => text((format!("0x{:016x}", v.raw()), false)),
        other => match (other.as_i64(), other.as_bytes()) {
            (Some(number), _) => (Field::I64(number), false),
            (None, Some(bytes)) => text(hex_cut(bytes)),
            _ => text(cut(other.as_string().unwrap_or_else(|| other.to_string()))),
        },
    })
}

/// What every record of one database shares.
struct Context<'a> {
    host: &'a str,
    path: &'a str,
    found_by: FoundBy,
}

impl Context<'_> {
    fn record(&self, provenance: ProvenanceId, row: &Row) -> ForensicData {
        let artifact = Artifact::from(WindowsArtifacts::Other(ARTIFACT.into()));
        let mut data = ForensicData::new(self.host, artifact, provenance);
        data.set(dictionary::ARTIFACT_PATH, self.path.to_string());
        data.set(dictionary::ARTIFACT_LOCATED_BY, self.found_by.as_str());
        data.set(dictionary::ARTIFACT_DEFINITION, DEFINITION);
        data.set(dictionary::EVENT_ACTION, "windows-update-history");
        // The columns a field was made from; the rest are given as they are stored.
        let mut used: HashSet<&str> = HashSet::new();
        let mut shortened: Vec<&'static str> = Vec::new();
        // A column of zero is no date, though it reads as the first day of OLE's calendar.
        if let Some(OwnedColumnValue::DateTime(date)) = row.get("Date") {
            if let Some(time) = date.ole().filter(|_| date.raw() != 0) {
                data.set(dictionary::TIMESTAMP, time);
                used.insert("Date");
            }
        }
        for &(column, field) in TEXTS {
            if let Some(value) = row.get_str(column) {
                let (value, was_cut) = cut(value.to_string());
                if !value.is_empty() {
                    data.set(field, value);
                }
                if was_cut {
                    shortened.push(field);
                }
                used.insert(column);
            }
        }
        for &(column, field) in NUMBERS {
            if let Some(value) = row.get_i64(column) {
                data.set(field, value);
                used.insert(column);
            }
        }
        // The two outcomes seen to agree with what Windows lists.
        match row.get_i64("Status") {
            Some(1) => data.set("update_history.result", "succeeded"),
            Some(2) => data.set("update_history.result", "failed"),
            _ => {}
        }
        for &(column, field) in CODES {
            // A code is 32 bits, signed or not: a wider number is not one.
            let code = row
                .get_i64(column)
                .filter(|c| (i64::from(i32::MIN)..=i64::from(u32::MAX)).contains(c));
            if let Some(code) = code {
                if code != 0 {
                    data.set(field, format!("0x{:08x}", code as u32));
                }
                used.insert(column);
            }
        }
        for &(column, field) in IDS {
            let id = if let Some(id) = row.get_guid(column) {
                guid(&id).map(|id| (id, false))
            } else if let Some(text) = row.get_str(column) {
                Some(cut(text.to_string()))
            } else {
                row.get_bytes(column).map(|bytes| match guid(bytes) {
                    Some(id) => (id, false),
                    None => hex_cut(bytes),
                })
            };
            if let Some((id, was_cut)) = id {
                data.set(field, id);
                if was_cut {
                    shortened.push(field);
                }
                used.insert(column);
            }
        }
        // The update's GUID, then its revision.
        if let Some(bytes) = row.get_bytes("UpdateId") {
            let parts = bytes.split_first_chunk::<16>().and_then(|(id, revision)| {
                Some((guid(id)?, u32::from_le_bytes(revision.try_into().ok()?)))
            });
            match parts {
                Some((id, revision)) => {
                    data.set("update_history.update_id", id);
                    data.set("update_history.revision", u64::from(revision));
                }
                None => {
                    let (raw, was_cut) = hex_cut(bytes);
                    data.set("update_history.update_id_raw", raw);
                    if was_cut {
                        shortened.push("update_history.update_id_raw");
                    }
                }
            }
            used.insert("UpdateId");
        }
        if let Some(OwnedColumnValue::Bit(value)) = row.get("IsServiceIsAdditional") {
            data.set("update_history.service_is_additional", *value);
            used.insert("IsServiceIsAdditional");
        }
        if let Some(OwnedColumnValue::MultiValue(many)) = row.get("Categories") {
            let values: Vec<_> = many.values.iter().filter_map(|v| v.as_string()).collect();
            if values.len() == many.values.len() {
                let values = values.into_iter().map(|v| {
                    let (value, was_cut) = cut(v);
                    if was_cut {
                        shortened.push("update_history.categories");
                    }
                    Text::from(value)
                });
                let values = values.collect();
                data.insert(
                    Text::Borrowed("update_history.categories"),
                    Field::Array(values),
                );
                used.insert("Categories");
            }
        }
        for (column, value) in row.iter() {
            if used.contains(column) {
                continue;
            }
            if let Some((value, was_cut)) = stored(value) {
                let field = format!("update_history.column.{column}");
                data.insert(Text::Owned(field), value);
                if was_cut {
                    shortened.push("update_history.column");
                }
            }
        }
        if !shortened.is_empty() {
            let shortened = shortened.into_iter().map(Text::Borrowed).collect();
            data.insert(
                Text::Borrowed("update_history.truncated"),
                Field::Array(shortened),
            );
        }
        let unread: Vec<Text> = row.not_read().map(|c| Text::from(c.to_string())).collect();
        if !unread.is_empty() {
            data.insert(
                Text::Borrowed("update_history.not_read"),
                Field::Array(unread),
            );
        }
        data
    }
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
        let lost = note.into_error(ARTIFACT, &format!("{}: catalog", context.path));
        if out.emit(Err(lost)).is_stop() {
            return true;
        }
    }
    let logs = logs.as_ref().ok().and_then(Option::as_ref);
    let mut current: HashSet<Event> = HashSet::new();
    match db.table(HISTORY) {
        Ok(handle) => {
            let mut rows = handle.iter_rows();
            while let Some(row) = rows.next() {
                let changed = logs
                    .zip(rows.current_page())
                    .is_some_and(|(logs, page)| logs.changed.binary_search(&page).is_ok());
                let recovery = match changed {
                    true => Recovery::LogReplayed,
                    false => Recovery::Allocated,
                };
                if logs.is_some() && current.len() < MAX_ROWS {
                    current.insert(event(&row));
                }
                let data = context.record(mint(recovery), &row);
                if out.emit(Ok(data)).is_stop() {
                    return true;
                }
            }
            if let Some(note) = rows.incomplete_scan() {
                let lost = note.into_error(ARTIFACT, &format!("{}: {HISTORY}", context.path));
                if out.emit(Err(lost)).is_stop() {
                    return true;
                }
            }
        }
        Err(e) => {
            let said = ForensicError::other(
                ARTIFACT,
                format!("{}: no {HISTORY} table: {e}", context.path),
            );
            if out.emit(Err(said)).is_stop() {
                return true;
            }
        }
    }
    // Deletes are only taken from logs that could be replayed.
    let Some(logs) = logs.filter(|l| l.refused.is_none()) else {
        return false;
    };
    let (mut without, mut unread, mut held) = (0u64, 0u64, 0u64);
    let mut stopped = false;
    logs.changes(db, &mut |entry| {
        let ours = removed(&entry)
            && entry
                .change
                .table
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case(HISTORY));
        if stopped || !ours {
            return;
        }
        match entry
            .before
            .as_ref()
            .and_then(|v| v.row.as_ref().map(|row| (v, row)))
        {
            Some((version, row)) if logs.is_record(&entry) => {
                let mut data = context.record(mint(Recovery::LogReplayed), row);
                if current.contains(&event(row)) {
                    data.set("update_history.still_present", true);
                }
                mark_record(&mut data, &entry, version);
                stopped = out.emit(Ok(data)).is_stop();
            }
            Some(_) => held += 1,
            None if entry.before.is_some() => unread += 1,
            None => without += 1,
        }
    });
    for (count, say) in [
        (
            without,
            lost_deletes as fn(&str, &str, u64) -> ForensicError,
        ),
        (held, held_deletes),
        (unread, unreadable_deletes),
    ] {
        if count > 0 && !stopped {
            stopped = out.emit(Err(say(ARTIFACT, context.path, count))).is_stop();
        }
    }
    stopped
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
    if !has_definition {
        let mut found = fs.glob(BUILTIN_GLOB)?;
        found.sort();
        let found = found.into_iter().map(|p| (p, FoundBy::Location)).collect();
        return Ok((found, Vec::new()));
    }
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
    let files = located
        .files
        .into_iter()
        .map(|f| (f.path, f.found_by))
        .collect();
    Ok((files, problems))
}

/// The update databases of a source, as the parser finds them, and what kept the search from
/// being whole.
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

/// Windows Update's history of every update database of the source.
pub struct UpdateHistoryParserFactory {
    descriptor: ParserDescriptor,
    /// What reading a database through its logs may hold.
    replay: Replaying,
}

impl Default for UpdateHistoryParserFactory {
    fn default() -> Self {
        Self {
            replay: Replaying::default(),
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "Windows Update history",
                "Windows Update's history (DataStore.edb): one record per update tried, with its \
                 title, id, result, error code, time and who asked for it",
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

impl UpdateHistoryParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads databases through their logs with these limits instead of the defaults.
    pub fn with_replay(mut self, options: Replaying) -> Self {
        self.replay = options;
        self
    }
}

impl ArtifactParserFactory for UpdateHistoryParserFactory {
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
