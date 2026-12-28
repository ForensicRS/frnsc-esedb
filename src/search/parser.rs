//! [`ArtifactParserFactory`] over every `Windows.edb`: one record per indexed item, then one per
//! item only the gatherer has, then what a committed delete in the logs removed.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use forensic_rs::traits::db::IncompleteScan;
use forensic_rs::{dictionary, prelude::*};

use super::{
    Crawled, GATHER, GATHER_PATHS, MAX_PATH, PROPERTY_STORE, crawled, file_path, property_name,
    strings,
};
use crate::ese::column::OwnedColumnValue;
use crate::ese::db::{EseDb, Row};
use crate::ese::log::replay::history::Entry as HistoryEntry;
use crate::ese::log::replay::{
    Logged, Options as Replaying, held_deletes, lost_deletes, mark_record,
    problems as log_problems, recover, removed, unreadable_deletes,
};
use crate::webcache::local_time;

/// Registration id of [`WindowsSearchParserFactory`].
pub const PARSER_ID: &str = "windows.search";
/// The ForensicArtifacts definition this parser reads.
pub const DEFINITION: &str = "WindowsSearchDatabaseFile";
/// The definition's files, for a run with no artifact catalog.
const BUILTIN_GLOB: &str = "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb";

/// The most folders, and the most gathered items, kept to join with the items.
const MAX_KEPT: usize = 1 << 20;

/// Properties that are a `FILETIME` stored as eight bytes.
const TIMES: &[(&str, &str)] = &[
    ("System_DateModified", "search.modified_time"),
    ("System_DateCreated", "search.created_time"),
    ("System_DateAccessed", "search.accessed_time"),
    ("System_DateImported", "search.imported_time"),
    ("System_ItemDate", "search.item_date"),
    ("System_Search_GatherTime", "search.gather_time"),
    ("System_Link_DateVisited", "search.link.visited_time"),
    (
        "System_ActivityHistory_StartTime",
        "search.activity.start_time",
    ),
    ("System_ActivityHistory_EndTime", "search.activity.end_time"),
];

/// Times with no field of their own: read as times under their property's name.
const OTHER_TIMES: &[&str] = &[
    "System_Document_DateCreated",
    "System_Document_DateSaved",
    "System_Document_DatePrinted",
    "System_Photo_DateTaken",
    "System_Message_DateReceived",
    "System_Message_DateSent",
];

/// Times of the machine's own clock and zone.
const LOCAL_TIMES: &[(&str, &str)] = &[
    (
        "System_ActivityHistory_LocalStartTime",
        "search.activity.local_start_time",
    ),
    (
        "System_ActivityHistory_LocalEndTime",
        "search.activity.local_end_time",
    ),
];

/// Properties that hold several strings in a binary column.
const LISTS: &[&str] = &[
    "System_Kind",
    "System_Author",
    "System_ItemAuthors",
    "System_ItemParticipants",
    "System_HighKeywords",
    "System_MediumKeywords",
    "System_LowKeywords",
    "System_Photo_TagViewAggregate",
    "System_Keywords",
    "System_Category",
    "System_Music_Artist",
    "System_Music_Genre",
    "System_Music_Composer",
    "System_Message_ToAddress",
    "System_Message_ToName",
    "System_Message_FromAddress",
    "System_Message_FromName",
    "System_Message_CcAddress",
    "System_Message_CcName",
    "System_Activity_AppIdList",
    "System_ActivityHistory_DaysActive",
    "System_ActivityHistory_HoursActive",
];

/// The properties with a field of their own, the times aside.
const NAMED: &[(&str, &str)] = &[
    ("System_ItemUrl", "search.item_url"),
    ("System_ItemPathDisplay", "search.path_display"),
    ("System_ItemNameDisplay", "search.name"),
    ("System_FileName", dictionary::FILE_NAME),
    ("System_ItemType", "search.item_type"),
    ("System_ItemTypeText", "search.item_type_text"),
    ("System_Kind", "search.kind"),
    ("System_FileAttributes", "search.attributes"),
    ("System_FileOwner", "search.owner"),
    ("System_ComputerName", "search.computer"),
    ("System_Search_AutoSummary", "search.summary"),
    ("System_Title", "search.title"),
    ("System_Author", "search.author"),
    ("System_Link_TargetUrl", "search.link.target_url"),
    ("System_Link_TargetParsingPath", "search.link.target_path"),
    ("System_History_VisitCount", "search.link.visit_count"),
    ("System_Activity_AppDisplayName", "search.activity.app"),
    ("System_ActivityHistory_AppId", "search.activity.app_id"),
    (
        "System_Activity_DisplayText",
        "search.activity.display_text",
    ),
    ("System_Activity_ContentUri", "search.activity.content_uri"),
];

/// A value's eight bytes as a `FILETIME`; zero is no time.
fn filetime(value: &OwnedColumnValue) -> Option<u64> {
    let raw = u64::from_le_bytes(value.as_bytes()?.try_into().ok()?);
    (raw != 0 && i64::try_from(raw).is_ok()).then_some(raw)
}

/// Whether the value says nothing: absent, or an empty text or blob.
fn empty(value: &OwnedColumnValue) -> bool {
    match value {
        OwnedColumnValue::Nil => true,
        OwnedColumnValue::Text(t) | OwnedColumnValue::LongText(t) => {
            t.decode().trim_end_matches('\0').is_empty()
        }
        OwnedColumnValue::Binary(b) | OwnedColumnValue::LongBinary(b) => b.is_empty(),
        _ => false,
    }
}

/// A property's value as a field: nothing is dropped, so what has no reading stays bytes.
fn field(name: &str, value: &OwnedColumnValue) -> Field {
    match value {
        OwnedColumnValue::Text(t) | OwnedColumnValue::LongText(t) => {
            Field::Text(t.decode().trim_end_matches('\0').to_string().into())
        }
        OwnedColumnValue::Binary(b) | OwnedColumnValue::LongBinary(b) => {
            if LISTS.contains(&name) {
                if let Some(found) = strings(b) {
                    return Field::Array(found.into_iter().map(Text::from).collect());
                }
            }
            if OTHER_TIMES.contains(&name) {
                if let Some(raw) = filetime(value) {
                    return Field::Date(ForensicTimestamp::from_win_filetime(raw));
                }
            }
            Field::Bytes(b.to_vec())
        }
        OwnedColumnValue::Bit(b) => Field::Bool(*b),
        OwnedColumnValue::MultiValue(many) => {
            Field::Array(many.values.iter().map(|v| v.to_string().into()).collect())
        }
        _ => match (value.as_i64(), value.as_f64()) {
            (Some(n), _) => Field::I64(n),
            (None, Some(n)) => Field::F64(n),
            (None, None) => Field::Text(value.to_string().into()),
        },
    }
}

/// An item's properties as fields, and the time and kind they give the record.
fn properties(data: &mut ForensicData, row: &Row) {
    let mut present: BTreeMap<&str, &OwnedColumnValue> = BTreeMap::new();
    let mut taken = BTreeSet::new();
    let columns = || row.iter().filter(|(c, v)| *c != "WorkID" && !empty(v));
    for (column, value) in columns() {
        present.entry(property_name(column)).or_insert(value);
    }

    for &(property, name) in TIMES {
        if let Some(raw) = present.get(property).and_then(|v| filetime(v)) {
            data.set(name, ForensicTimestamp::from_win_filetime(raw));
            taken.insert(property);
        }
    }
    for &(property, name) in LOCAL_TIMES {
        let local = present
            .get(property)
            .and_then(|v| filetime(v))
            .and_then(local_time);
        if let Some(local) = local {
            data.set(name, local);
            taken.insert(property);
        }
    }
    for &(property, name) in NAMED {
        if let Some(value) = present.get(property) {
            data.insert(Text::Borrowed(name), field(property, value));
            taken.insert(property);
        }
    }
    let size = present
        .get("System_Size")
        .and_then(|v| v.as_bytes())
        .and_then(|b| b.try_into().ok())
        .map(u64::from_le_bytes);
    if let Some(size) = size {
        data.set(dictionary::FILE_SIZE, size);
        taken.insert("System_Size");
    }

    // Every other property, and any a field of its own could not read, under its name.
    for (column, value) in columns() {
        let property = property_name(column);
        let first = present
            .get(property)
            .is_some_and(|&kept| std::ptr::eq(kept, value));
        if first && taken.contains(property) {
            continue;
        }
        // Two columns of one property keep both, the second under its whole column name.
        let name = if first { property } else { column };
        data.insert(
            Text::Owned(format!("search.property.{name}")),
            field(property, value),
        );
    }

    let text = |property: &str| {
        present
            .get(property)
            .and_then(|v| v.as_string())
            .map(|t| t.trim_end_matches('\0').to_string())
    };
    let url = text("System_ItemUrl");
    if let Some(path) = url.as_deref().and_then(file_path) {
        data.set(dictionary::FILE_PATH, path);
    }
    let link = text("System_Link_TargetUrl");
    let content = text("System_Activity_ContentUri").filter(|u| u.starts_with("http"));
    if let Some(full) = link.clone().or(content) {
        data.set(dictionary::URL_FULL, full);
    }

    let time = |property: &str| present.get(property).and_then(|v| filetime(v));
    let started = time("System_ActivityHistory_StartTime");
    let visited = time("System_Link_DateVisited");
    let record = if started.is_some() || present.contains_key("System_Activity_DisplayText") {
        "activity"
    } else if link.is_some() || visited.is_some() {
        "link"
    } else if url.is_some_and(|u| u.starts_with("file:")) {
        "file"
    } else {
        "item"
    };
    data.set("search.record", record);
    // When the item was indexed says nothing of what was done with it: it is never the time.
    let event = started
        .map(|t| (t, "activity_start"))
        .or_else(|| visited.map(|t| (t, "visited")))
        .or_else(|| time("System_DateModified").map(|t| (t, "modified")));
    if let Some((raw, from)) = event {
        data.set(
            dictionary::TIMESTAMP,
            ForensicTimestamp::from_win_filetime(raw),
        );
        data.set("search.timestamp_from", from);
    }
}

/// A row of the gatherer.
struct Gathered {
    scope: Option<u64>,
    /// `None` when it could not be read.
    name: Option<String>,
    name_cut: bool,
    not_read: Vec<String>,
    /// The gatherer's own modified time, which it stores big-endian.
    modified: Option<u64>,
    scalars: Vec<(&'static str, i64)>,
    user_data: Option<Vec<u8>>,
    recovery: Recovery,
    /// An item's record has taken it.
    joined: bool,
}

impl Gathered {
    fn read(row: &Row, recovery: Recovery) -> Self {
        let not_read: Vec<String> = row.not_read().map(str::to_string).collect();
        let unread = |column: &str| not_read.iter().any(|c| c == column);
        let (name, name_cut) = match unread("FileName") {
            true => (None, false),
            false => {
                let (name, cut) = bounded(row.get_str("FileName").unwrap_or_default());
                (Some(name), cut)
            }
        };
        Gathered {
            scope: number(row, "ScopeID"),
            name,
            name_cut,
            modified: row
                .get_bytes("LastModified")
                .and_then(|b| b.try_into().ok())
                .map(u64::from_be_bytes)
                .filter(|&t| t != 0 && i64::try_from(t).is_ok()),
            scalars: [
                ("search.gather.sdid", "SDID"),
                ("search.gather.transaction_flags", "TransactionFlags"),
            ]
            .into_iter()
            .filter_map(|(field, column)| Some((field, row.get_i64(column)?)))
            .collect(),
            user_data: row
                .get_bytes("UserData")
                .filter(|b| !b.is_empty())
                .map(<[u8]>::to_vec),
            not_read,
            recovery,
            joined: false,
        }
    }

    /// Whether both rows put the item in the same place under the same name.
    fn same_place(&self, other: &Self) -> bool {
        self.scope == other.scope && self.name == other.name
    }

    /// Whether the row's name is the last part of `leaf`'s path.
    fn named(&self, leaf: &str) -> bool {
        self.name
            .as_deref()
            .is_some_and(|name| name.to_lowercase() == leaf.to_lowercase())
    }
}

/// Text cut to what one name of a path may hold, and whether it was.
fn bounded(mut text: String) -> (String, bool) {
    text.truncate(text.trim_end_matches('\0').len());
    let end = text.char_indices().nth(MAX_PATH).map(|(end, _)| end);
    if let Some(end) = end {
        text.truncate(end);
    }
    (text, end.is_some())
}

/// The gatherer's rows: one for each document, and any more that claim the same or none.
#[derive(Default)]
struct Gathers {
    by_id: BTreeMap<u64, Gathered>,
    more: Vec<(Option<u64>, Gathered)>,
}

impl Gathers {
    /// `false` when there is no room for the row.
    fn add(&mut self, row: &Row, recovery: Recovery) -> bool {
        if self.by_id.len() + self.more.len() >= MAX_KEPT {
            return false;
        }
        let gathered = Gathered::read(row, recovery);
        match number(row, "DocumentID") {
            Some(id) => match self.by_id.entry(id) {
                Entry::Vacant(free) => {
                    free.insert(gathered);
                }
                Entry::Occupied(_) => self.more.push((Some(id), gathered)),
            },
            None => self.more.push((None, gathered)),
        }
        true
    }
}

type Folders = BTreeMap<u64, (u64, Option<String>)>;

fn number(row: &Row, column: &str) -> Option<u64> {
    row.get_i64(column).and_then(|n| u64::try_from(n).ok())
}

/// Takes in a row of the gatherer's folders, keeping what is already known of one. `false` when
/// there is no room for it.
fn add_folder(folders: &mut Folders, row: &Row) -> bool {
    let (Some(scope), Some(parent)) = (number(row, "Scope"), number(row, "Parent")) else {
        return true;
    };
    if folders.len() >= MAX_KEPT {
        return folders.contains_key(&scope);
    }
    folders.entry(scope).or_insert_with(|| {
        let name = (!row.not_read().any(|c| c == "Name"))
            .then(|| bounded(row.get_str("Name").unwrap_or_default()).0);
        (parent, name)
    });
    true
}

/// What the gatherer says of an item. The URL it gives.
fn gather_fields(data: &mut ForensicData, row: &Gathered, folders: &Folders) -> Crawled {
    let mut place = crawled(folders, row.scope.unwrap_or_default(), row.name.as_deref());
    place.partial |= row.scope.is_none() || row.name_cut;
    if let Some(name) = &row.name {
        data.set("search.gather.name", name.clone());
    }
    data.set("search.gather.url", place.url.clone());
    if let Some(volume) = &place.volume {
        data.set("search.gather.volume", volume.clone());
    }
    if place.partial {
        data.set("search.gather.partial_path", true);
    }
    if place.cut || row.name_cut {
        data.set("search.gather.path_cut", true);
    }
    if let Some(scope) = row.scope {
        data.set("search.gather.scope_id", scope);
    }
    if let Some(raw) = row.modified {
        data.set(
            "search.gather.modified_time",
            ForensicTimestamp::from_win_filetime(raw),
        );
    }
    for &(field, value) in &row.scalars {
        data.set(field, value);
    }
    if let Some(bytes) = &row.user_data {
        data.insert(
            Text::Borrowed("search.gather.user_data"),
            Field::Bytes(bytes.clone()),
        );
    }
    if !row.not_read.is_empty() {
        let names = row.not_read.iter().map(|c| c.clone().into()).collect();
        data.insert(
            Text::Borrowed("search.gather.not_read"),
            Field::Array(names),
        );
    }
    place
}

/// The URL a row of the property store gives.
fn url_of(row: &Row) -> Option<String> {
    row.iter()
        .find(|(column, _)| property_name(column) == "System_ItemUrl")
        .and_then(|(_, value)| value.as_string())
        .map(|url| bounded(url).0)
}

/// The name the item of a row of the property store has on disk.
fn leaf_of(row: &Row) -> Option<String> {
    let url = url_of(row);
    let leaf = url.as_deref().and_then(|u| u.rsplit('/').next());
    leaf.filter(|l| !l.is_empty())
        .map(str::to_string)
        .or_else(|| {
            row.iter()
                .find(|(column, _)| property_name(column) == "System_FileName")
                .and_then(|(_, value)| value.as_string())
        })
}

/// What every record of one database shares.
struct Context<'a> {
    host: &'a str,
    path: &'a str,
    found_by: FoundBy,
}

impl Context<'_> {
    fn lost(&self, note: IncompleteScan, what: &str) -> ForensicError {
        note.into_error("Windows Search", &format!("{}: {what}", self.path))
    }

    fn too_many(&self, table: &str) -> ForensicError {
        ForensicError::other(
            "Windows Search",
            format!(
                "{}: {table} has more than {MAX_KEPT} rows: the rest are left out",
                self.path
            ),
        )
    }

    fn base(&self, provenance: ProvenanceId, id: Option<u64>) -> ForensicData {
        let artifact = Artifact::from(WindowsArtifacts::Other("WindowsSearch".into()));
        let mut data = ForensicData::new(self.host, artifact, provenance);
        data.set(dictionary::ARTIFACT_PATH, self.path.to_string());
        data.set(dictionary::ARTIFACT_LOCATED_BY, self.found_by.as_str());
        data.set(dictionary::ARTIFACT_DEFINITION, DEFINITION);
        if let Some(id) = id {
            data.set("search.work_id", id);
        }
        data
    }

    /// A row of the property store, with the gatherer's row of the same item.
    fn item(
        &self,
        provenance: ProvenanceId,
        row: &Row,
        gathered: Option<&Gathered>,
        folders: &Folders,
    ) -> ForensicData {
        let mut data = self.base(provenance, number(row, "WorkID"));
        if let Some(gathered) = gathered {
            gather_fields(&mut data, gathered, folders);
        }
        properties(&mut data, row);
        let unread: Vec<Text> = row
            .not_read()
            .map(|c| property_name(c).to_string().into())
            .collect();
        if !unread.is_empty() {
            data.insert(Text::Borrowed("search.not_read"), Field::Array(unread));
        }
        action(&mut data);
        data
    }

    /// An item only the gatherer has.
    fn gathered_only(
        &self,
        provenance: ProvenanceId,
        id: Option<u64>,
        row: &Gathered,
        folders: &Folders,
    ) -> ForensicData {
        let mut data = self.base(provenance, id);
        let place = gather_fields(&mut data, row, folders);
        if let Some(path) = file_path(&place.url).filter(|_| !place.partial) {
            data.set(dictionary::FILE_PATH, path);
        }
        data.set("search.record", "gathered");
        action(&mut data);
        data
    }
}

fn action(data: &mut ForensicData) {
    let record = data.field_as_str("search.record").unwrap_or("item");
    let action = format!("windows-search-{record}");
    data.set(dictionary::EVENT_ACTION, action);
}

/// Whether a logged change removed a row of `table`.
fn of_table(entry: &HistoryEntry, table: &str) -> bool {
    removed(entry)
        && entry
            .change
            .table
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case(table))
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
    let logs = logs.as_ref().ok().and_then(Option::as_ref);
    let replayed = |page: Option<u32>| {
        let changed = logs
            .zip(page)
            .is_some_and(|(logs, page)| logs.changed.binary_search(&page).is_ok());
        match changed {
            true => Recovery::LogReplayed,
            false => Recovery::Allocated,
        }
    };
    // Deletes are only taken from logs that could be replayed.
    let deletes = logs.filter(|l| l.refused.is_none());

    // The small tables are kept, the property store is streamed.
    let mut folders = Folders::new();
    let mut gathered = Gathers::default();
    for table in [GATHER_PATHS, GATHER] {
        let handle = match db.table(table) {
            Ok(handle) => handle,
            Err(e) => {
                if out.emit(Err(e)).is_stop() {
                    return true;
                }
                continue;
            }
        };
        let mut full = false;
        let mut rows = handle.iter_rows();
        while let Some(row) = rows.next() {
            let kept = match table == GATHER {
                true => gathered.add(&row, replayed(rows.current_page())),
                false => add_folder(&mut folders, &row),
            };
            full |= !kept;
        }
        if full && out.emit(Err(context.too_many(table))).is_stop() {
            return true;
        }
        if let Some(note) = rows.incomplete_scan() {
            if out.emit(Err(context.lost(note, table))).is_stop() {
                return true;
            }
        }
    }

    // The items the logs removed: which of them the database still has is noted on the way.
    let mut removed_items = BTreeSet::new();
    if let Some(logs) = deletes {
        logs.changes(db, &mut |entry| {
            if !of_table(&entry, PROPERTY_STORE) || !logs.is_record(&entry) {
                return;
            }
            let row = entry.before.as_ref().and_then(|v| v.row.as_ref());
            if let Some(id) = row.and_then(|row| number(row, "WorkID")) {
                if removed_items.len() < MAX_KEPT {
                    removed_items.insert(id);
                }
            }
        });
    }
    let mut current: BTreeSet<(u64, Option<String>)> = BTreeSet::new();

    match db.table(PROPERTY_STORE) {
        Ok(handle) => {
            let mut rows = handle.iter_rows();
            while let Some(row) = rows.next() {
                let id = number(&row, "WorkID");
                let provenance = mint(replayed(rows.current_page()));
                let joined = id.and_then(|id| gathered.by_id.get_mut(&id));
                let data = context.item(provenance, &row, joined.as_deref(), &folders);
                if let Some(found) = joined {
                    found.joined = true;
                }
                if let Some(id) = id.filter(|id| removed_items.contains(id)) {
                    current.insert((id, url_of(&row)));
                }
                if out.emit(Ok(data)).is_stop() {
                    return true;
                }
            }
            if let Some(note) = rows.incomplete_scan() {
                if out.emit(Err(context.lost(note, PROPERTY_STORE))).is_stop() {
                    return true;
                }
            }
        }
        Err(e) => {
            if out.emit(Err(e)).is_stop() {
                return true;
            }
        }
    }

    let unjoined = gathered
        .by_id
        .iter()
        .filter(|(_, row)| !row.joined)
        .map(|(&id, row)| (Some(id), row))
        .chain(gathered.more.iter().map(|(id, row)| (*id, row)));
    for (id, row) in unjoined {
        let data = context.gathered_only(mint(row.recovery), id, row, &folders);
        if out.emit(Ok(data)).is_stop() {
            return true;
        }
    }

    let Some(logs) = deletes else {
        return false;
    };
    let before = Before { gathered, current };
    deleted(db, logs, context, &before, &mut folders, mint, out)
}

/// What the database holds now, for what the logs removed to be compared with.
struct Before {
    gathered: Gathers,
    /// The items removed by the logs that the database still has, with their URL.
    current: BTreeSet<(u64, Option<String>)>,
}

/// Emits what a committed delete in the logs removed. `true` once the run wants no more.
fn deleted(
    db: &EseDb,
    logs: &Logged,
    context: &Context<'_>,
    now: &Before,
    folders: &mut Folders,
    mint: &mut dyn FnMut(Recovery) -> ProvenanceId,
    out: &mut dyn ParserOutput,
) -> bool {
    let (mut without, mut unread, mut held) = (0u64, 0u64, 0u64);
    // The gatherer's removed rows, to join removed items with.
    let mut lost: BTreeMap<u64, Vec<Gathered>> = BTreeMap::new();
    let mut kept = 0;
    let mut full = false;
    logs.changes(db, &mut |entry| {
        let row = entry.before.as_ref().and_then(|v| v.row.as_ref());
        if of_table(&entry, GATHER_PATHS) {
            if let Some(row) = row {
                add_folder(folders, row);
            }
            return;
        }
        let gather = of_table(&entry, GATHER);
        if !gather && !of_table(&entry, PROPERTY_STORE) {
            return;
        }
        match row {
            Some(row) if logs.is_record(&entry) => {
                if let Some(id) = number(row, "DocumentID").filter(|_| gather) {
                    if kept < MAX_KEPT {
                        lost.entry(id)
                            .or_default()
                            .push(Gathered::read(row, Recovery::LogReplayed));
                        kept += 1;
                    } else {
                        full = true;
                    }
                }
            }
            Some(_) => held += 1,
            None if entry.before.is_some() => unread += 1,
            None => without += 1,
        }
    });

    let mut stopped = full && out.emit(Err(context.too_many(GATHER))).is_stop();
    // The gatherer's rows a removed item's record has shown.
    let mut shown: BTreeSet<(u64, Option<u64>, Option<String>)> = BTreeSet::new();
    logs.changes(db, &mut |entry| {
        if stopped || !of_table(&entry, PROPERTY_STORE) || !logs.is_record(&entry) {
            return;
        }
        let Some(version) = entry.before.as_ref() else {
            return;
        };
        let Some(row) = version.row.as_ref() else {
            return;
        };
        let id = number(row, "WorkID");
        // Ids are reused: a row of the gatherer is this item's only if it names the same file.
        let joined = id.zip(leaf_of(row)).and_then(|(id, leaf)| {
            let removed = lost.get(&id).into_iter().flatten();
            now.gathered
                .by_id
                .get(&id)
                .into_iter()
                .chain(removed)
                .find(|g| g.named(&leaf))
        });
        let mut data = context.item(mint(Recovery::LogReplayed), row, joined, folders);
        if let Some(id) = id {
            if now.current.contains(&(id, url_of(row))) {
                data.set("search.still_indexed", true);
            }
            if let Some(g) = joined {
                shown.insert((id, g.scope, g.name.clone()));
            }
        }
        mark_record(&mut data, &entry, version);
        stopped = out.emit(Ok(data)).is_stop();
    });

    // The gatherer's removed rows that say something no other record does.
    let mut said: BTreeSet<(Option<u64>, Option<u64>, Option<String>)> = BTreeSet::new();
    logs.changes(db, &mut |entry| {
        if stopped || !of_table(&entry, GATHER) || !logs.is_record(&entry) {
            return;
        }
        let Some(version) = entry.before.as_ref() else {
            return;
        };
        let Some(row) = version.row.as_ref() else {
            return;
        };
        let id = number(row, "DocumentID");
        let gone = Gathered::read(row, Recovery::LogReplayed);
        // A row written again as it was is not a removal.
        let rewritten = id
            .and_then(|id| now.gathered.by_id.get(&id))
            .is_some_and(|g| g.same_place(&gone));
        let shown = id.is_some_and(|id| shown.contains(&(id, gone.scope, gone.name.clone())));
        if rewritten || shown {
            return;
        }
        if said.len() < MAX_KEPT && !said.insert((id, gone.scope, gone.name.clone())) {
            return;
        }
        let mut data = context.gathered_only(mint(Recovery::LogReplayed), id, &gone, folders);
        mark_record(&mut data, &entry, version);
        stopped = out.emit(Ok(data)).is_stop();
    });
    if without > 0 && !stopped {
        stopped = out
            .emit(Err(lost_deletes("Windows Search", context.path, without)))
            .is_stop();
    }
    if held > 0 && !stopped {
        stopped = out
            .emit(Err(held_deletes("Windows Search", context.path, held)))
            .is_stop();
    }
    if unread > 0 && !stopped {
        stopped = out
            .emit(Err(unreadable_deletes(
                "Windows Search",
                context.path,
                unread,
            )))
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

/// The Windows Search databases of a source, as the parser finds them, and what kept the search from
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

/// One record per indexed item of every Windows Search database of the source.
pub struct WindowsSearchParserFactory {
    descriptor: ParserDescriptor,
    /// What reading a database through its logs may hold.
    replay: Replaying,
}

impl Default for WindowsSearchParserFactory {
    fn default() -> Self {
        Self {
            replay: Replaying::default(),
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "Windows Search",
                "Windows Search (Windows.edb): indexed files, folders, web links and activities \
                 with their properties and content summaries",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::Other(
                "WindowsSearch".into(),
            ))])
            .with_requirements(vec![Requirement::Artifact(ArtifactRef::from_static(
                DEFINITION,
            ))]),
        }
    }
}

impl WindowsSearchParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads databases through their logs with these limits instead of the defaults.
    pub fn with_replay(mut self, options: Replaying) -> Self {
        self.replay = options;
        self
    }
}

impl ArtifactParserFactory for WindowsSearchParserFactory {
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
                let said = log_problems(&logs, &db, &fs, "Windows Search", path.as_path());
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
