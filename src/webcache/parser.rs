//! [`ArtifactParserFactory`] over every `WebCacheV*.dat`: one record per entry of every
//! container and cookie table, then the entries a committed delete in its logs removed.

use std::collections::BTreeMap;
use std::sync::Arc;

use forensic_rs::traits::db::IncompleteScan;
use forensic_rs::{dictionary, prelude::*};

use super::{Kind, domain_of, download, http_headers, local_time, page_title, parse_url};
use crate::ese::column::bytes_to_string;
use crate::ese::db::{EseDb, Row};
use crate::ese::log::replay::{
    Logged, Options as Replaying, held_deletes, lost_deletes, mark_record,
    problems as log_problems, recover, removed, unreadable_deletes,
};

/// Registration id of [`WebCacheParserFactory`].
pub const PARSER_ID: &str = "windows.webcache";
/// The ForensicArtifacts definition this parser reads.
pub const DEFINITION: &str = "InternetExplorerHistoryDatabaseFile";
/// The definition's files, for a run with no artifact catalog.
const BUILTIN_GLOB: &str = "Users/*/AppData/Local/Microsoft/Windows/WebCache/WebCacheV*.dat";

/// The table that names the containers.
pub(crate) const CONTAINERS: &str = "Containers";
const ENTRY_PREFIX: &str = "Container_";
const COOKIE_PREFIX: &str = "CookieEntryEx_";
/// The most containers whose names are kept: real databases have dozens.
const MAX_CONTAINERS: usize = 1 << 16;

/// Which of the two shapes of table holds entries, and its number. `None` for any other table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum EntryTable {
    Container(u64),
    Cookies(u64),
}

pub(crate) fn entry_table(name: &str) -> Option<EntryTable> {
    let number = |prefix: &str| {
        let (head, digits) = name.split_at_checked(prefix.len())?;
        (head.eq_ignore_ascii_case(prefix) && digits.bytes().all(|b| b.is_ascii_digit()))
            .then(|| digits.parse::<u64>().ok())
            .flatten()
    };
    number(ENTRY_PREFIX)
        .map(EntryTable::Container)
        .or_else(|| number(COOKIE_PREFIX).map(EntryTable::Cookies))
}

/// The most characters of a container's name, folder or partition that each record repeats.
const MAX_CONTAINER_TEXT: usize = 1024;

/// What every record of a container repeats about it.
struct Container {
    kind: Kind,
    name: Option<String>,
    directory: Option<String>,
    partition: Option<String>,
    /// One of the texts was longer than is repeated.
    cut: bool,
}

/// Takes in a row of `Containers`, keeping what is already known of its id.
fn add_container(containers: &mut BTreeMap<u64, Container>, row: &Row) {
    let Some(id) = row
        .get_i64("ContainerId")
        .and_then(|id| u64::try_from(id).ok())
    else {
        return;
    };
    if containers.len() < MAX_CONTAINERS {
        containers.entry(id).or_insert_with(|| {
            let mut cut = false;
            let mut text = |column: &str| {
                let mut text = row.get_str(column)?;
                if let Some((end, _)) = text.char_indices().nth(MAX_CONTAINER_TEXT) {
                    text.truncate(end);
                    cut = true;
                }
                Some(text)
            };
            let name = text("Name");
            Container {
                kind: Kind::of(name.as_deref()),
                directory: text("Directory"),
                partition: text("PartitionId"),
                name,
                cut,
            }
        });
    }
}

/// What every record of one database shares.
struct Context<'a> {
    host: &'a str,
    path: &'a str,
    found_by: FoundBy,
}

impl Context<'_> {
    fn lost(&self, note: IncompleteScan, what: &str) -> ForensicError {
        note.into_error("WebCache", &format!("{}: {what}", self.path))
    }

    /// One row of an entry table as a record.
    fn record(
        &self,
        provenance: ProvenanceId,
        table: EntryTable,
        name: &str,
        containers: &BTreeMap<u64, Container>,
        row: &Row,
    ) -> ForensicData {
        let container = match table {
            EntryTable::Container(id) => containers.get(&id),
            EntryTable::Cookies(_) => None,
        };
        let visit_text = row.get_str("Url").unwrap_or_default();
        let visit = parse_url(&visit_text);
        let kind = container.map_or(Kind::Unknown, |c| c.kind);
        let label = match table {
            EntryTable::Container(_) => kind.label(),
            EntryTable::Cookies(_) => "cookie",
        };
        let artifact = match (table, kind) {
            (EntryTable::Cookies(_), _) | (_, Kind::Cookies) => {
                Artifact::from(WebBrowsingArtifact::Cookie)
            }
            (_, Kind::History | Kind::DailyHistory | Kind::WeeklyHistory) => {
                Artifact::from(WebBrowsingArtifact::BrowserHistory)
            }
            (_, Kind::Cache) => Artifact::from(WebBrowsingArtifact::BrowserCache),
            (_, Kind::Download) => Artifact::from(WebBrowsingArtifact::Download),
            (_, Kind::DomStorage) => Artifact::from(WebBrowsingArtifact::LocalStorage),
            _ => Artifact::from(WebBrowsingArtifact::BrowserStorage),
        };
        let mut data = ForensicData::new(self.host, artifact, provenance);
        data.set(dictionary::ARTIFACT_PATH, self.path.to_string());
        data.set(dictionary::ARTIFACT_LOCATED_BY, self.found_by.as_str());
        data.set(dictionary::ARTIFACT_DEFINITION, DEFINITION);
        data.set(dictionary::EVENT_ACTION, format!("webcache-{label}"));
        data.set("webcache.kind", label);
        data.set("webcache.table", name.to_string());
        set_int(&mut data, "webcache.entry_id", row, "EntryId");
        match table {
            EntryTable::Container(id) => {
                data.set("webcache.container_id", id);
                if let Some(c) = container {
                    let fields = [
                        ("webcache.container", &c.name),
                        ("webcache.directory", &c.directory),
                        ("webcache.partition", &c.partition),
                    ];
                    for (field, value) in fields {
                        if let Some(value) = value {
                            data.set(field, value.clone());
                        }
                    }
                    if c.cut {
                        data.set("webcache.container_cut", "true");
                    }
                }
                entry(&mut data, row, kind, &visit_text, &visit);
            }
            EntryTable::Cookies(_) => cookie(&mut data, row),
        }
        data
    }
}

fn set_int(data: &mut ForensicData, field: &'static str, row: &Row, column: &str) {
    if let Some(value) = row.get_i64(column) {
        data.set(field, value);
    }
}

fn set_text(data: &mut ForensicData, field: &'static str, row: &Row, column: &str) {
    if let Some(text) = row.get_str(column).filter(|t| !t.is_empty()) {
        data.set(field, text);
    }
}

/// A `FILETIME` column; zero is no time.
fn time(row: &Row, column: &str) -> Option<ForensicTimestamp> {
    let raw = u64::try_from(row.get_i64(column)?)
        .ok()
        .filter(|&t| t != 0)?;
    Some(ForensicTimestamp::from_win_filetime(raw))
}

fn set_time(
    data: &mut ForensicData,
    field: &'static str,
    row: &Row,
    column: &str,
) -> Option<ForensicTimestamp> {
    let time = time(row, column)?;
    data.set(field, time);
    Some(time)
}

fn set_bytes(data: &mut ForensicData, field: &'static str, row: &Row, column: &str) {
    if let Some(bytes) = row.get_bytes(column).filter(|b| !b.is_empty()) {
        data.insert(Text::Borrowed(field), Field::Bytes(bytes.to_vec()));
    }
}

/// A row of a `Container_<id>` table.
fn entry(data: &mut ForensicData, row: &Row, kind: Kind, url: &str, visit: &super::Visit<'_>) {
    if !url.is_empty() {
        data.set("webcache.url", url.to_string());
    }
    if let Some(user) = visit.user {
        data.set(dictionary::USER_NAME, user.to_string());
    }
    if let Some((from, to)) = &visit.period {
        data.set("webcache.period_from", from.clone());
        data.set("webcache.period_to", to.clone());
    }
    let cookie = visit.cookie || kind == Kind::Cookies;
    if let Some(target) = visit.target {
        if cookie {
            let (domain, path) = target.split_at(target.find('/').unwrap_or(target.len()));
            data.set(dictionary::URL_DOMAIN, domain.to_string());
            data.set("webcache.cookie.path", path.to_string());
        } else {
            data.set(dictionary::URL_FULL, target.to_string());
        }
    }

    if let Some(ts) = set_time(data, "webcache.accessed_time", row, "AccessedTime") {
        data.set(dictionary::TIMESTAMP, ts);
    }
    set_time(data, "webcache.creation_time", row, "CreationTime");
    set_time(data, "webcache.expiry_time", row, "ExpiryTime");
    set_time(data, "webcache.sync_time", row, "SyncTime");
    set_time(data, "webcache.post_check_time", row, "PostCheckTime");
    // Local time in daily and weekly history, also in one whose container is gone.
    if matches!(kind, Kind::DailyHistory | Kind::WeeklyHistory) || visit.period.is_some() {
        let raw = row
            .get_i64("ModifiedTime")
            .and_then(|t| u64::try_from(t).ok());
        if let Some((raw, local)) = raw.and_then(|raw| Some((raw, local_time(raw)?))) {
            data.set("webcache.modified_time_local", local);
            data.set("webcache.modified_time_raw", raw);
        }
    } else {
        set_time(data, "webcache.modified_time", row, "ModifiedTime");
    }

    set_text(data, dictionary::FILE_NAME, row, "Filename");
    set_int(data, "webcache.file_size", row, "FileSize");
    set_int(data, "webcache.access_count", row, "AccessCount");
    set_int(data, "webcache.sync_count", row, "SyncCount");
    set_int(data, "webcache.flags", row, "Flags");
    set_int(data, "webcache.type", row, "Type");
    set_int(data, "webcache.secure_directory", row, "SecureDirectory");
    set_text(data, "webcache.redirect_url", row, "RedirectUrl");
    // A cookie's blobs may hold its value.
    if cookie {
        return;
    }
    set_blob(
        data,
        "webcache.response_headers",
        "webcache.response_data",
        row,
        "ResponseHeaders",
    );
    set_blob(
        data,
        "webcache.request_headers",
        "webcache.request_data",
        row,
        "RequestHeaders",
    );
    set_blob(
        data,
        "webcache.extra_headers",
        "webcache.extra_data",
        row,
        "ExtraData",
    );
    let Some(headers) = row.get_bytes("ResponseHeaders") else {
        return;
    };
    if kind == Kind::Download {
        if let Some(download) = download(headers) {
            data.set(dictionary::URL_FULL, download.source_url);
            data.set(dictionary::FILE_PATH, download.target_path);
            data.set("webcache.download.temp_path", download.temp_path);
            if let Some(referrer) = download.referrer {
                data.set("webcache.download.referrer", referrer);
            }
            if let Some(mime) = download.mime_type {
                data.set("webcache.download.mime_type", mime);
            }
        }
    } else if let Some(title) = page_title(headers) {
        data.set("webcache.title", title);
    }
}

/// A blob column: as text, its credentials taken out, when it holds headers; else as stored.
fn set_blob(
    data: &mut ForensicData,
    text_field: &'static str,
    bytes_field: &'static str,
    row: &Row,
    column: &str,
) {
    match row.get_bytes(column).and_then(http_headers) {
        Some(text) => data.set(text_field, text),
        None => set_bytes(data, bytes_field, row, column),
    }
}

/// A row of a `CookieEntryEx_<n>` table. Its value is never taken.
fn cookie(data: &mut ForensicData, row: &Row) {
    if let Some(reversed) = row.get_str("RDomain").filter(|d| !d.is_empty()) {
        data.set(dictionary::URL_DOMAIN, domain_of(&reversed));
    }
    set_text(data, "webcache.cookie.path", row, "Path");
    if let Some(name) = row.get_bytes("Name") {
        let name = bytes_to_string(name);
        data.set(
            "webcache.cookie.name",
            name.trim_end_matches('\0').to_string(),
        );
    }
    if let Some(value) = row.get_bytes("Value") {
        data.set("webcache.cookie.value_size", value.len() as i64);
    }
    set_int(data, "webcache.flags", row, "Flags");
    if let Some(ts) = set_time(data, "webcache.modified_time", row, "LastModified") {
        data.set(dictionary::TIMESTAMP, ts);
    }
    set_time(data, "webcache.expiry_time", row, "Expires");
}

/// Emits every record of one database: its rows, then the rows a committed delete in its logs
/// removed. `true` once the run wants no more.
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
    let logs = logs.as_ref().ok().and_then(Option::as_ref);

    let mut containers = BTreeMap::new();
    if let Ok(table) = db.table(CONTAINERS) {
        let mut rows = table.iter_rows();
        for row in rows.by_ref() {
            add_container(&mut containers, &row);
        }
        if let Some(note) = rows.incomplete_scan() {
            if out.emit(Err(context.lost(note, CONTAINERS))).is_stop() {
                return true;
            }
        }
    }

    let mut tables: Vec<(EntryTable, &str)> = db
        .table_names()
        .into_iter()
        .filter_map(|name| Some((entry_table(name)?, name)))
        .collect();
    tables.sort();
    for (table, name) in tables {
        let Ok(handle) = db.table(name) else {
            continue;
        };
        let mut rows = handle.iter_rows();
        while let Some(row) = rows.next() {
            let replayed = logs
                .zip(rows.current_page())
                .is_some_and(|(logs, page)| logs.changed.binary_search(&page).is_ok());
            let recovery = match replayed {
                true => Recovery::LogReplayed,
                false => Recovery::Allocated,
            };
            let data = context.record(mint(recovery), table, name, &containers, &row);
            if out.emit(Ok(data)).is_stop() {
                return true;
            }
        }
        if let Some(note) = rows.incomplete_scan() {
            if out.emit(Err(context.lost(note, name))).is_stop() {
                return true;
            }
        }
    }

    // Deletes are only taken from logs that could be replayed.
    let Some(logs) = logs.filter(|l| l.refused.is_none()) else {
        return false;
    };
    let (mut with_values, mut without, mut unread, mut held) = (0u64, 0u64, 0u64, 0u64);
    // History containers come and go by the day, so a deleted row's may be deleted too.
    logs.changes(db, &mut |entry| {
        let Some(name) = entry.change.table.as_deref().filter(|_| removed(&entry)) else {
            return;
        };
        let row = entry.before.as_ref().and_then(|v| v.row.as_ref());
        if name.eq_ignore_ascii_case(CONTAINERS) {
            if let Some(row) = row {
                add_container(&mut containers, row);
            }
        } else if entry_table(name).is_some() {
            match row {
                Some(_) if logs.is_record(&entry) => with_values += 1,
                Some(_) => held += 1,
                None if entry.before.is_some() => unread += 1,
                None => without += 1,
            }
        }
    });
    let mut stopped = false;
    if with_values > 0 {
        logs.changes(db, &mut |entry| {
            if stopped || !removed(&entry) || !logs.is_record(&entry) {
                return;
            }
            let Some(name) = entry.change.table.as_deref() else {
                return;
            };
            let Some(table) = entry_table(name) else {
                return;
            };
            let Some(version) = entry.before.as_ref() else {
                return;
            };
            let Some(row) = version.row.as_ref() else {
                return;
            };
            let provenance = mint(Recovery::LogReplayed);
            let mut data = context.record(provenance, table, name, &containers, row);
            mark_record(&mut data, &entry, version);
            stopped = out.emit(Ok(data)).is_stop();
        });
    }
    if without > 0 && !stopped {
        stopped = out
            .emit(Err(lost_deletes("WebCache", context.path, without)))
            .is_stop();
    }
    if held > 0 && !stopped {
        stopped = out
            .emit(Err(held_deletes("WebCache", context.path, held)))
            .is_stop();
    }
    if unread > 0 && !stopped {
        stopped = out
            .emit(Err(unreadable_deletes("WebCache", context.path, unread)))
            .is_stop();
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

/// The WebCache databases of a source, as the parser finds them, and what kept the search from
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

/// One record per entry of every WebCache database of the source.
pub struct WebCacheParserFactory {
    descriptor: ParserDescriptor,
    /// What reading a database through its logs may hold.
    replay: Replaying,
}

impl Default for WebCacheParserFactory {
    fn default() -> Self {
        Self {
            replay: Replaying::default(),
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "WebCache",
                "Internet Explorer and legacy Edge: history, downloads, cache, cookies (without \
                 their values), DOM storage and compatibility lists",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![
                Artifact::from(WebBrowsingArtifact::BrowserHistory),
                Artifact::from(WebBrowsingArtifact::Download),
                Artifact::from(WebBrowsingArtifact::BrowserCache),
                Artifact::from(WebBrowsingArtifact::Cookie),
                Artifact::from(WebBrowsingArtifact::LocalStorage),
                Artifact::from(WebBrowsingArtifact::BrowserStorage),
            ])
            .with_requirements(vec![Requirement::Artifact(ArtifactRef::from_static(
                DEFINITION,
            ))]),
        }
    }
}

impl WebCacheParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads databases through their logs with these limits instead of the defaults.
    pub fn with_replay(mut self, options: Replaying) -> Self {
        self.replay = options;
        self
    }
}

impl ArtifactParserFactory for WebCacheParserFactory {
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
                let said = log_problems(&logs, &db, &fs, "WebCache", path.as_path());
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
