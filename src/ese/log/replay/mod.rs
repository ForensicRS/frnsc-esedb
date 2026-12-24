//! Applies the row changes of a log set to pages held in memory. The database file and the logs
//! are only read. Hidden from docs, not part of the stable API yet.
//!
//! This is the redo of row operations only: a set that changes the shape of a tree, or holds a
//! transaction that never ended, is refused, and nothing half applied is handed back. The list
//! of changes is given in either case.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use forensic_rs::err::ForensicResult;

use crate::EseDb;
use crate::ese::lgpos::Lgpos;
use crate::ese::log::record::{le_u16, le_u64, type_name};
use crate::ese::log::stream::{RecordStream, StreamError, StreamErrorKind};
use crate::ese::log::survey::{follow_attachment, moved_pages};
use crate::ese::reader::PageReader;

use self::page::EditPage;
use self::record::{Op, RowRecord, Undone, after_image};
use super::{EseLogSet, LogFile};

mod page;
mod record;

/// Node flags: a version exists, the node is deleted, its key starts with the page's prefix.
const VERSION: u8 = 0x01;
const DELETED: u8 = 0x02;
const COMPRESSED: u8 = 0x04;
/// Page flags of a leaf, and of a space tree page: rows live on leaves that are not the latter.
const LEAF: u32 = 0x0002;
const SPACE_TREE: u32 = 0x0020;
/// The low bits of a key length; large pages keep tag flags above them.
const KEY_MASK: u16 = 0x1FFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Most bytes of changed pages and undo data held before the replay is given up.
    pub max_bytes: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_bytes: 256 << 20,
        }
    }
}

/// One transaction of one session of the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Transaction {
    pub session: u16,
    /// Counts the session's transactions within the logs read.
    pub number: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Committed,
    RolledBack,
    /// The logs end with it still open: Windows recovery would undo it.
    Unfinished,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Inserted,
    Updated,
    Deleted,
    /// A node deleted earlier leaves the page.
    Purged,
    /// A rollback takes back an earlier change.
    Undone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub at: Lgpos,
    /// `None` for a change made outside a transaction, and for one of a macro that never
    /// committed, which is listed unverified.
    pub transaction: Option<Transaction>,
    pub kind: ChangeKind,
    /// The table whose rows or long values the tree holds; `None` for an index or a tree the
    /// catalog on disk does not name.
    pub table: Option<String>,
    /// The tree is the table's long values, not its rows.
    pub long_value: bool,
    pub object: u32,
    pub page: u32,
    /// The node's key, empty when neither the record nor the page give it.
    pub key: Vec<u8>,
    /// The node's data before and after, as stored.
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
    /// The change was applied to its page. If not, only what the record itself carries is here.
    pub verified: bool,
    /// The file's page already held this change.
    pub in_file: bool,
    /// The log record as written, so nothing it carries is lost when the page can't be used.
    pub record: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Change(Box<Change>),
    End {
        transaction: Transaction,
        outcome: Outcome,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    /// The logs never attach the database.
    NotAttached,
    /// A record that changes this database in a way not replayed yet.
    Unsupported {
        kind: u8,
        at: Lgpos,
    },
    /// The page is older than the record expects.
    Mismatch {
        page: u32,
        at: Lgpos,
    },
    /// The page is missing, unreadable, or the change does not fit it.
    BadPage {
        page: u32,
        at: Lgpos,
    },
    BadRecord {
        kind: u8,
        at: Lgpos,
    },
    /// A transaction never ended, and undoing it is not supported yet.
    Unfinished,
    Stream(StreamError),
    /// The logs end before a generation the database requires.
    MissingRequired(u32),
    Budget,
    /// The log set or the replayed database could not be opened.
    Open(String),
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported { kind, at } => {
                write!(
                    f,
                    "{} record at {at:?} is not replayed yet",
                    type_name(*kind)
                )
            }
            other => write!(f, "{other:?}"),
        }
    }
}

impl std::error::Error for ReplayError {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Row records applied, and those the file already held.
    pub applied: u64,
    pub skipped: u64,
    /// Numbers of the pages the replay changed, in order.
    pub pages_changed: Vec<u32>,
    /// Where reading stopped short of the end of the logs: what follows is neither applied nor
    /// listed.
    pub cut_off: Option<Lgpos>,
}

/// The database as the file and `set` together have it. `events` receives every row change the
/// logs hold in order, and how each transaction ended, whether or not the replay succeeds. A
/// database shut down cleanly needs no replay: it comes back as it is, and the changes its logs
/// still hold are listed without being checked against it.
pub fn replay(
    db: &EseDb,
    set: &EseLogSet,
    options: Options,
    events: &mut dyn FnMut(Event),
) -> Result<(EseDb, Report), ReplayError> {
    let header = db.header();
    let (first, last) = (
        header.min_required_generation,
        header.max_required_generation,
    );
    let mut replay = Replay {
        db,
        options,
        events,
        pages: BTreeMap::new(),
        held: 0,
        sessions: HashMap::new(),
        macros: HashMap::new(),
        report: Report::default(),
        failed: None,
        listing: last == 0,
    };
    replay.run(set, first, last);
    replay.finish()
}

/// A record kept until its macro ends.
struct Held {
    bytes: Vec<u8>,
    at: Lgpos,
    current: Option<u8>,
}

fn held_weight(bytes: &[u8]) -> usize {
    32 + bytes.len()
}

/// What a session is doing.
#[derive(Default)]
struct Session {
    number: u32,
    level: u8,
    /// The open transaction has changed this database.
    changed: bool,
    /// What undoing its changes needs, by version.
    undo: HashMap<u32, Saved>,
}

enum Saved {
    Data(Vec<u8>),
    Delta {
        offset: usize,
        delta: i64,
        width: usize,
    },
}

struct Replay<'a, 'e> {
    db: &'a EseDb,
    options: Options,
    events: &'e mut dyn FnMut(Event),
    pages: BTreeMap<u32, EditPage>,
    /// Bytes of pages and undo data held.
    held: usize,
    sessions: HashMap<u16, Session>,
    /// The records of the structural changes under way, by session and dbtime.
    macros: HashMap<(u16, u64), Vec<Held>>,
    report: Report,
    /// The first reason not to hand the database back. Changes are still listed after it.
    failed: Option<ReplayError>,
    /// The database was shut down cleanly: its logs are read to list their changes only.
    listing: bool,
}

/// The page `number` of `db`'s file.
fn load(db: &EseDb, number: u32) -> Option<EditPage> {
    let header = db.header();
    let offset = header.page_to_file_offset(u64::from(number)).ok()?;
    let bytes = db
        .reader()
        .read_page(usize::try_from(offset).ok()?, header.page_size as usize)
        .ok()?;
    EditPage::parse(&bytes, number, header)
}

/// Where a node's data starts, and how much of the page's prefix its key takes.
fn node_parts(flags: u8, value: &[u8]) -> Option<(usize, usize, usize)> {
    let (prefix, at) = if flags & COMPRESSED != 0 {
        (usize::from(le_u16(value, 0) & KEY_MASK), 2)
    } else {
        (0, 0)
    };
    let suffix = usize::from(le_u16(value, at) & KEY_MASK);
    let data = at + 2 + suffix;
    (data <= value.len()).then_some((prefix, at + 2, data))
}

/// A node's whole key.
fn node_key(page: &EditPage, (flags, value): (u8, &[u8])) -> Option<Vec<u8>> {
    let (prefix, suffix, data) = node_parts(flags, value)?;
    let mut key = page.external().get(..prefix)?.to_vec();
    key.extend_from_slice(value.get(suffix..data)?);
    Some(key)
}

/// The data of the node on `line`.
fn node_data(page: &EditPage, line: usize) -> Option<(u8, Vec<u8>, usize)> {
    let (flags, value) = page.line(line)?;
    let (_, _, data) = node_parts(flags, value)?;
    Some((flags, value.to_vec(), data))
}

/// Why a row record could not be applied.
enum Refused {
    Page,
    Record,
}

/// The node of a change, before and after it.
#[derive(Default)]
struct Applied {
    key: Vec<u8>,
    before: Option<Vec<u8>>,
    after: Option<Vec<u8>>,
    /// The deleted data an insert over its key wrote over: needed to undo it, not a change.
    replaced: Option<Vec<u8>>,
}

/// Applies `record` to `page`, taking what an undo needs from `saved`.
fn apply(
    page: &mut EditPage,
    record: &RowRecord<'_>,
    saved: Option<&Saved>,
    page_size: usize,
) -> Result<Applied, Refused> {
    use Refused::{Page, Record};
    let line = record.line;
    let version = if record.versioned { VERSION } else { 0 };
    let key_of = |page: &EditPage| {
        page.line(line)
            .and_then(|node| node_key(page, node))
            .unwrap_or_default()
    };
    let mut change = Applied::default();
    match record.op {
        Op::Insert {
            prefix,
            suffix,
            data,
        } => {
            let mut value = Vec::with_capacity(4 + suffix.len() + data.len());
            let mut flags = version;
            if !prefix.is_empty() {
                flags |= COMPRESSED;
                value.extend_from_slice(&(prefix.len() as u16).to_le_bytes());
            }
            value.extend_from_slice(&(suffix.len() as u16).to_le_bytes());
            value.extend_from_slice(suffix);
            value.extend_from_slice(data);
            if !page.insert(line, flags, value) {
                return Err(Page);
            }
            change.key = [prefix, suffix].concat();
            change.after = Some(data.to_vec());
        }
        Op::FlagInsert { .. }
        | Op::FlagInsertReplace { .. }
        | Op::FlagDelete
        | Op::Replace { .. }
        | Op::ReplaceDiff { .. }
        | Op::Delta { .. } => {
            let (flags, mut value, at) = node_data(page, line).ok_or(Page)?;
            let old = value.get(at..).ok_or(Page)?.to_vec();
            change.key = key_of(page);
            let mut flags = flags | version;
            match record.op {
                Op::FlagInsert { .. } => {
                    flags &= !DELETED;
                    change.after = Some(old.clone());
                }
                Op::FlagDelete => {
                    flags |= DELETED;
                    change.before = Some(old.clone());
                }
                Op::FlagInsertReplace { data, .. } => {
                    flags &= !DELETED;
                    change.replaced = Some(old.clone());
                    value.truncate(at);
                    value.extend_from_slice(data);
                    change.after = Some(data.to_vec());
                }
                Op::Replace { data } => {
                    value.truncate(at);
                    value.extend_from_slice(data);
                    change.before = Some(old.clone());
                    change.after = Some(data.to_vec());
                }
                Op::ReplaceDiff {
                    diff,
                    wide,
                    new_len,
                } => {
                    let data = after_image(diff, &old, wide, page_size)
                        .filter(|d| d.len() == new_len)
                        .ok_or(Record)?;
                    value.truncate(at);
                    value.extend_from_slice(&data);
                    change.before = Some(old.clone());
                    change.after = Some(data);
                }
                Op::Delta {
                    offset,
                    delta,
                    width,
                    ..
                } => {
                    add(&mut value, at + offset, delta, width).ok_or(Page)?;
                    change.before = Some(old.clone());
                    change.after = value.get(at..).map(<[u8]>::to_vec);
                }
                _ => return Err(Record),
            }
            if !page.set(line, flags, value) {
                return Err(Page);
            }
        }
        Op::Delete => {
            let (_, value, at) = node_data(page, line).ok_or(Page)?;
            change.key = key_of(page);
            change.before = value.get(at..).map(<[u8]>::to_vec);
            if !page.remove(line) {
                return Err(Page);
            }
        }
        Op::SetExternalHeader { data } => page.set_external(data.to_vec()),
        Op::Undo { key, of } => {
            let (flags, mut value, at) = node_data(page, line).ok_or(Page)?;
            change.key = key_of(page);
            if !change.key.starts_with(key) {
                return Err(Page);
            }
            change.before = value.get(at..).map(<[u8]>::to_vec);
            let mut flags = flags;
            match of {
                Undone::Insert => flags |= DELETED,
                Undone::FlagDelete => flags &= !DELETED,
                Undone::Replace => {
                    let Some(Saved::Data(data)) = saved else {
                        return Err(Record);
                    };
                    value.truncate(at);
                    value.extend_from_slice(data);
                }
                Undone::Delta => {
                    let Some(&Saved::Delta {
                        offset,
                        delta,
                        width,
                    }) = saved
                    else {
                        return Err(Record);
                    };
                    add(&mut value, at + offset, delta.wrapping_neg(), width).ok_or(Page)?;
                }
            }
            change.after = value.get(at..).map(<[u8]>::to_vec);
            if !page.set(line, flags, value) {
                return Err(Page);
            }
        }
        Op::UndoInfo { .. } => return Err(Record),
    }
    Ok(change)
}

/// Fuzzing: `data` as a page, then the records to apply to it, each after its length.
#[doc(hidden)]
pub fn fuzz(data: &[u8], header: &crate::ese::header::Header) {
    let size = header.page_size as usize;
    let Some((bytes, mut rest)) = data.split_at_checked(size) else {
        return;
    };
    let Some(mut page) = EditPage::parse(bytes, 1, header) else {
        return;
    };
    let mut saved = None;
    while let Some((len, tail)) = rest.split_first_chunk::<2>() {
        let Some((record, tail)) = tail.split_at_checked(usize::from(u16::from_le_bytes(*len)))
        else {
            break;
        };
        rest = tail;
        let Some(record) = RowRecord::parse(record) else {
            continue;
        };
        if let Op::UndoInfo { before } = record.op {
            saved = Some(Saved::Data(before.to_vec()));
            continue;
        }
        if apply(&mut page, &record, saved.as_ref(), size).is_ok() {
            let _ = page.to_bytes().map(|b| EditPage::parse(&b, 1, header));
        }
    }
}

/// Adds `delta` to the `width`-byte number at `at`.
fn add(value: &mut [u8], at: usize, delta: i64, width: usize) -> Option<()> {
    let field = value.get_mut(at..at.checked_add(width)?)?;
    let mut number = [0u8; 8];
    number.get_mut(..width)?.copy_from_slice(field);
    let sum = i64::from_le_bytes(number).wrapping_add(delta).to_le_bytes();
    field.copy_from_slice(sum.get(..width)?);
    Some(())
}

/// What the record says without its page.
fn unverified(record: &RowRecord<'_>) -> Applied {
    let mut change = Applied::default();
    match record.op {
        Op::Insert {
            prefix,
            suffix,
            data,
        } => {
            change.key = [prefix, suffix].concat();
            change.after = Some(data.to_vec());
        }
        Op::FlagInsert { key } => change.key = key.to_vec(),
        Op::FlagInsertReplace { key, data, .. } => {
            change.key = key.to_vec();
            change.after = Some(data.to_vec());
        }
        Op::Replace { data } => change.after = Some(data.to_vec()),
        Op::Delta { key, .. } | Op::Undo { key, .. } => change.key = key.to_vec(),
        _ => {}
    }
    change
}

fn change_kind(op: &Op<'_>) -> Option<ChangeKind> {
    Some(match op {
        Op::Insert { .. } | Op::FlagInsert { .. } | Op::FlagInsertReplace { .. } => {
            ChangeKind::Inserted
        }
        Op::Replace { .. } | Op::ReplaceDiff { .. } | Op::Delta { .. } => ChangeKind::Updated,
        Op::FlagDelete => ChangeKind::Deleted,
        Op::Delete => ChangeKind::Purged,
        Op::Undo { .. } => ChangeKind::Undone,
        Op::SetExternalHeader { .. } | Op::UndoInfo { .. } => return None,
    })
}

/// Whether a record of `kind` changes no page: transactions, the engine's start and stop,
/// backups and notes.
fn changes_no_page(kind: u8) -> bool {
    matches!(
        kind,
        0..=12 | 15 | 17..=23 | 42 | 46 | 49..=57 | 59..=61 | 67..=73 | 79 | 80 | 92 | 97 | 98
    )
}

impl Replay<'_, '_> {
    fn fail(&mut self, error: ReplayError) {
        // Nothing is applied while only listing, so what can't be applied doesn't matter.
        if self.listing && matches!(error, ReplayError::Unsupported { .. }) {
            return;
        }
        if self.failed.is_none() {
            // Nothing half applied is kept.
            self.pages.clear();
            self.failed = Some(error);
        }
    }

    fn run(&mut self, set: &EseLogSet, first: u32, last: u32) {
        let logs = set
            .generations()
            .iter()
            .filter(|&&g| g >= first)
            .map(|&g| set.open_log(g))
            .collect::<ForensicResult<Vec<LogFile>>>();
        let logs = match logs {
            Ok(logs) => logs,
            Err(error) => return self.fail(ReplayError::Open(error.to_string())),
        };
        let newest = logs.last().map_or(0, |log| log.header().generation);
        let short = logs
            .first()
            .is_none_or(|log| log.header().generation != first)
            || newest < last;
        if short && !self.listing {
            self.fail(ReplayError::MissingRequired(last));
        }
        let signature = self.db.header().database_signature.raw;
        let mut current = logs
            .first()
            .and_then(|log| log.params())
            .into_iter()
            .flat_map(|params| &params.attachments)
            .find(|a| a.database_signature.raw == signature)
            .map(|a| a.dbid);
        let mut attached = current.is_some();
        for item in RecordStream::new(logs) {
            let record = match item {
                Ok(record) => record,
                Err(error) => {
                    // A record left unfinished ends the logs. So does a damaged segment in
                    // the newest one, past what the database requires: with later logs
                    // unread it would leave a hole.
                    let torn = (error.kind == StreamErrorKind::Unfinished
                        && error.at.generation >= last)
                        || (error.kind == StreamErrorKind::BadChecksum
                            && error.at.generation > last
                            && error.at.generation == newest);
                    if torn || self.listing {
                        self.report.cut_off = Some(error.at);
                    } else {
                        self.fail(ReplayError::Stream(error));
                    }
                    break;
                }
            };
            follow_attachment(&record.bytes, &signature, &mut current);
            attached |= current.is_some();
            self.record(&record.bytes, record.at, current);
        }
        // Macros the logs end inside of never happened.
        let mut open: Vec<Vec<Held>> = std::mem::take(&mut self.macros).into_values().collect();
        open.sort_unstable_by_key(|records| records.first().map(|held| held.at));
        for records in open {
            self.close_macro(records, false);
        }
        if !attached {
            self.fail(ReplayError::NotAttached);
        }
    }

    fn record(&mut self, bytes: &[u8], at: Lgpos, current: Option<u8>) {
        let Some(&kind) = bytes.first() else {
            return;
        };
        let session = le_u16(bytes, 1);
        let third = bytes.get(3).copied().unwrap_or(0);
        match kind {
            // Begin: the level it starts from and how many it opens.
            5 | 8 | 53 => {
                let state = self.sessions.entry(session).or_default();
                state.level = (third & 0x0F).saturating_add(third >> 4);
            }
            // Commit and Commit0: the level committed to. Rollback: how many levels.
            6 | 9 | 7 => {
                let Some(state) = self.sessions.get_mut(&session) else {
                    return;
                };
                state.level = if kind == 7 {
                    state.level.saturating_sub(third)
                } else {
                    third
                };
                if state.level == 0 {
                    let outcome = if kind == 7 {
                        Outcome::RolledBack
                    } else {
                        Outcome::Committed
                    };
                    self.end(session, outcome);
                }
            }
            // MacroBegin: the records of one structural change follow, named by its dbtime.
            11 => {
                self.macros.entry((session, le_u64(bytes, 3))).or_default();
            }
            // MacroCommit and MacroAbort.
            12 | 13 => {
                if let Some(records) = self.macros.remove(&(session, le_u64(bytes, 3))) {
                    self.close_macro(records, kind == 12);
                }
            }
            29..=39 | 93 => {
                let key = (session, le_u64(bytes, 8));
                match self.macros.get_mut(&key) {
                    Some(records) => {
                        self.held += held_weight(bytes);
                        records.push(Held {
                            bytes: bytes.to_vec(),
                            at,
                            current,
                        });
                        if self.held > self.options.max_bytes {
                            // Give the macro up, and keep listing what it held.
                            let records = self.macros.remove(&key).unwrap_or_default();
                            self.fail(ReplayError::Budget);
                            self.close_macro(records, false);
                        }
                    }
                    None => self.row(bytes, at, current, true),
                }
            }
            // CreateDB of this database: every page of it is built by the logs.
            14 => {
                if Some(third) == current {
                    self.fail(ReplayError::Unsupported { kind, at });
                }
            }
            // AttachDB and DetachDB are followed above.
            16 => {}
            _ if changes_no_page(kind) => {}
            _ => {
                // Records that name their database and pages: only ours matter. Any other
                // type is refused, whoever it is about.
                if moved_pages(bytes).is_none_or(|(dbid, _)| Some(dbid) == current) {
                    self.fail(ReplayError::Unsupported { kind, at });
                }
            }
        }
    }

    /// Applies what a macro held if it committed; otherwise only lists it.
    fn close_macro(&mut self, records: Vec<Held>, committed: bool) {
        for held in records {
            self.held = self.held.saturating_sub(held_weight(&held.bytes));
            self.row(&held.bytes, held.at, held.current, committed);
        }
    }

    fn end(&mut self, session: u16, outcome: Outcome) {
        let Some(state) = self.sessions.get_mut(&session) else {
            return;
        };
        let held: usize = state.undo.values().map(Saved::weight).sum();
        state.undo.clear();
        self.held = self.held.saturating_sub(held);
        if std::mem::take(&mut state.changed) {
            (self.events)(Event::End {
                transaction: Transaction {
                    session,
                    number: state.number,
                },
                outcome,
            });
        }
        state.number = state.number.wrapping_add(1);
    }

    /// Keeps what undoing the version will need.
    fn save(&mut self, session: u16, version: u32, saved: Saved) {
        self.held += saved.weight();
        let state = self.sessions.entry(session).or_default();
        if let Some(old) = state.undo.insert(version, saved) {
            self.held = self.held.saturating_sub(old.weight());
        }
        self.check_budget();
    }

    fn check_budget(&mut self) {
        if self.held > self.options.max_bytes {
            self.fail(ReplayError::Budget);
            for state in self.sessions.values_mut() {
                state.undo.clear();
            }
            self.held = 0;
        }
    }

    /// `happened` is false for a record of a macro that never committed.
    fn row(&mut self, bytes: &[u8], at: Lgpos, current: Option<u8>, happened: bool) {
        let kind = bytes.first().copied().unwrap_or(0);
        if bytes.get(3).copied() != current {
            return;
        }
        let Some(record) = RowRecord::parse(bytes) else {
            return self.fail(ReplayError::BadRecord { kind, at });
        };
        let session = record.session;
        // Not a change: the data to go back to if the transaction is rolled back.
        if let Op::UndoInfo { before } = record.op {
            if !happened {
                return;
            }
            return self.save(session, record.version, Saved::Data(before.to_vec()));
        }
        // Recovery skips what was logged before the database was attached.
        let before_attach = at <= self.db.header().attach_position;
        // A change that never happened is part of no transaction.
        let transaction = (happened && record.level > 0).then(|| {
            let state = self.sessions.entry(session).or_default();
            state.level = state.level.max(record.level);
            state.changed = true;
            Transaction {
                session,
                number: state.number,
            }
        });
        let (mut change, mut verified, mut in_file) = (None, false, false);
        let mut rows = true;
        let apply_it = happened && self.failed.is_none() && !self.listing && !before_attach;
        if apply_it {
            match self.page(record.page) {
                None => self.fail(ReplayError::BadPage {
                    page: record.page,
                    at,
                }),
                Some((mut page, held)) => {
                    rows = page.flags() & LEAF != 0 && page.flags() & SPACE_TREE == 0;
                    let dbtime = page.dbtime();
                    if dbtime >= record.dbtime {
                        in_file = true;
                        self.report.skipped += 1;
                        // A delta can be undone without the page having held its old value.
                        if matches!(record.op, Op::Delta { .. }) {
                            self.remember(&record, &Applied::default());
                        }
                        // A page only read stays as the file has it.
                        if held {
                            self.keep(record.page, page);
                        }
                    } else if dbtime != record.dbtime_before {
                        self.fail(ReplayError::Mismatch {
                            page: record.page,
                            at,
                        });
                    } else {
                        let saved = self
                            .sessions
                            .get(&session)
                            .and_then(|s| s.undo.get(&record.version));
                        let size = self.db.header().page_size as usize;
                        match apply(&mut page, &record, saved, size) {
                            Ok(applied) if page.to_bytes().is_some() => {
                                page.set_dbtime(record.dbtime);
                                self.remember(&record, &applied);
                                self.report.applied += 1;
                                self.keep(record.page, page);
                                change = Some(applied);
                                verified = true;
                            }
                            Err(Refused::Record) => self.fail(ReplayError::BadRecord { kind, at }),
                            _ => self.fail(ReplayError::BadPage {
                                page: record.page,
                                at,
                            }),
                        }
                    }
                }
            }
        }
        let Some(kind) = change_kind(&record.op) else {
            return;
        };
        if !rows || record.space {
            return;
        }
        let change = change.unwrap_or_else(|| unverified(&record));
        let tree = Some(record.tree);
        let table = self
            .db
            .catalog()
            .tables
            .iter()
            .find(|t| Some(t.fdp_page) == tree || t.lv_fdp_page == tree);
        let long_value = table.is_some_and(|t| t.lv_fdp_page == tree);
        let table = table.map(|t| t.name.clone());
        (self.events)(Event::Change(Box::new(Change {
            at,
            transaction,
            kind,
            table,
            long_value,
            object: record.object,
            page: record.page,
            key: change.key,
            before: change.before,
            after: change.after,
            verified,
            in_file,
            record: bytes.to_vec(),
        })));
    }

    /// Saves what undoing an applied change will need.
    fn remember(&mut self, record: &RowRecord<'_>, applied: &Applied) {
        if !record.versioned {
            return;
        }
        let (version, saved) = match record.op {
            Op::Replace { .. } | Op::ReplaceDiff { .. } => {
                (record.version, applied.before.clone().map(Saved::Data))
            }
            Op::FlagInsertReplace { replaced, .. } => {
                (replaced, applied.replaced.clone().map(Saved::Data))
            }
            Op::Delta {
                offset,
                delta,
                width,
                ..
            } => (
                record.version,
                Some(Saved::Delta {
                    offset,
                    delta,
                    width,
                }),
            ),
            _ => return,
        };
        if let Some(saved) = saved {
            self.save(record.session, version, saved);
        }
    }

    /// The page as replayed so far, taken out of the store, and whether it was in it.
    fn page(&mut self, number: u32) -> Option<(EditPage, bool)> {
        if let Some(page) = self.pages.remove(&number) {
            self.held = self.held.saturating_sub(page.weight());
            return Some((page, true));
        }
        load(self.db, number).map(|page| (page, false))
    }

    fn keep(&mut self, number: u32, page: EditPage) {
        if self.failed.is_none() {
            self.held += page.weight();
            self.pages.insert(number, page);
            self.check_budget();
        }
    }

    fn finish(mut self) -> Result<(EseDb, Report), ReplayError> {
        let mut open: Vec<u16> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.changed)
            .map(|(&id, _)| id)
            .collect();
        open.sort_unstable();
        if !open.is_empty() && !self.listing {
            self.fail(ReplayError::Unfinished);
        }
        for session in open {
            self.end(session, Outcome::Unfinished);
        }
        if let Some(error) = self.failed {
            return Err(error);
        }
        let header = self.db.header();
        let mut pages = BTreeMap::new();
        for (number, page) in &self.pages {
            let offset = header
                .page_to_file_offset(u64::from(*number))
                .ok()
                .and_then(|o| usize::try_from(o).ok());
            if let (Some(offset), Some(bytes)) = (offset, page.to_bytes()) {
                pages.insert(offset, bytes);
            }
        }
        self.report.pages_changed = self.pages.keys().copied().collect();
        let reader = Arc::new(Overlay {
            base: self.db.shared_reader(),
            pages,
        });
        let db = EseDb::from_shared(reader).map_err(|e| ReplayError::Open(e.to_string()))?;
        Ok((db, self.report))
    }
}

impl Saved {
    fn weight(&self) -> usize {
        32 + match self {
            Self::Data(data) => data.len(),
            Self::Delta { .. } => 0,
        }
    }
}

/// The file with the replayed pages in place of its own.
struct Overlay {
    base: Arc<dyn PageReader>,
    /// By offset in the file.
    pages: BTreeMap<usize, Vec<u8>>,
}

impl PageReader for Overlay {
    fn read_page<'a>(&'a self, offset: usize, size: usize) -> ForensicResult<Cow<'a, [u8]>> {
        if let Some((&start, page)) = self.pages.range(..=offset).next_back()
            && let Some(slice) = (offset - start)
                .checked_add(size)
                .and_then(|end| page.get(offset - start..end))
        {
            return Ok(Cow::Borrowed(slice));
        }
        self.base.read_page(offset, size)
    }

    fn total_size(&self) -> usize {
        self.base.total_size()
    }
}

#[cfg(test)]
pub(crate) mod tst {
    use super::*;
    use crate::ese::column::ColumnType;
    use crate::fixtures::logs::LogBuilder;
    use crate::fixtures::{EseDbBuilder, FIRST_TABLE_PAGE, PAGE_SIZE, Record, TableBuilder};

    const DBID: u8 = 1;
    const PAGE: u32 = FIRST_TABLE_PAGE;
    const SIGNATURE: [u8; 28] = [7; 28];
    const SESSION: u16 = 9;

    pub(crate) struct Rec {
        pub kind: u8,
        pub dbid: u8,
        pub page: u32,
        pub before: u64,
        pub after: u64,
        pub level: u8,
        pub line: u16,
        pub versioned: bool,
        pub version: u32,
        pub body: Vec<u8>,
    }

    impl Default for Rec {
        fn default() -> Self {
            Self {
                kind: 29,
                dbid: DBID,
                page: PAGE,
                before: 5,
                after: 6,
                level: 1,
                line: 0,
                versioned: true,
                version: 1,
                body: Vec::new(),
            }
        }
    }

    pub(crate) fn row(r: Rec) -> Vec<u8> {
        let mut out = vec![0u8; 44];
        out[0] = r.kind;
        out[1..3].copy_from_slice(&SESSION.to_le_bytes());
        out[3] = r.dbid;
        out[4..8].copy_from_slice(&r.page.to_le_bytes());
        out[8..16].copy_from_slice(&r.after.to_le_bytes());
        out[16..24].copy_from_slice(&r.before.to_le_bytes());
        out[28] = r.level;
        out[29..31].copy_from_slice(&r.line.to_le_bytes());
        out[31] = u8::from(r.versioned);
        out[32..36].copy_from_slice(&r.version.to_le_bytes());
        out[36..40].copy_from_slice(&PAGE.to_le_bytes());
        out.extend(r.body);
        out
    }

    fn words(values: &[usize]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|&v| (v as u16).to_le_bytes())
            .collect()
    }

    /// A row of the table: its id and name.
    fn data(id: i32, name: &str) -> Vec<u8> {
        let columns = database(5).catalog().table("T").unwrap().columns.clone();
        Record::new()
            .long(1, id)
            .variable(128, name.as_bytes().to_vec())
            .encode(&columns)
            .unwrap()
    }

    fn insert(line: u16, before: u64, id: i32, name: &str) -> Vec<u8> {
        let (key, data) = ([0x7F, id as u8], data(id, name));
        let mut body = words(&[key.len(), 0, data.len()]);
        body.extend_from_slice(&key);
        body.extend(data);
        row(Rec {
            before,
            after: before + 1,
            line,
            body,
            ..Rec::default()
        })
    }

    fn replace(line: u16, before: u64, version: u32, id: i32, name: &str) -> Vec<u8> {
        let data = data(id, name);
        let mut body = words(&[data.len(), 0, data.len()]);
        body.extend(data);
        row(Rec {
            kind: 33,
            before,
            after: before + 1,
            line,
            version,
            body,
            ..Rec::default()
        })
    }

    fn on_line(kind: u8, line: u16, before: u64) -> Vec<u8> {
        row(Rec {
            kind,
            before,
            after: before + 1,
            line,
            ..Rec::default()
        })
    }

    fn begin() -> Vec<u8> {
        [&[5u8][..], &SESSION.to_le_bytes(), &[0x10]].concat()
    }

    fn commit() -> Vec<u8> {
        [&[6u8][..], &SESSION.to_le_bytes(), &[0]].concat()
    }

    fn rollback() -> Vec<u8> {
        [&[7u8][..], &SESSION.to_le_bytes(), &[1]].concat()
    }

    /// A table with the rows 1 "one" and 2 "two", its page at `dbtime`, requiring generation 1.
    fn database(dbtime: u64) -> EseDb {
        database_with(dbtime, |_| {})
    }

    fn database_with(dbtime: u64, change: impl FnOnce(&mut Vec<u8>)) -> EseDb {
        let table = TableBuilder::new(
            "T",
            &[(1, ColumnType::Long, "Id"), (128, ColumnType::Text, "Name")],
        )
        .with_rows([(1, "one"), (2, "two")].map(|(id, name)| {
            Record::new()
                .long(1, id)
                .variable(128, name.as_bytes().to_vec())
        }));
        let mut bytes = EseDbBuilder::new().with_table(table).build().unwrap();
        bytes[24..52].copy_from_slice(&SIGNATURE);
        bytes[296..300].copy_from_slice(&1u32.to_le_bytes());
        bytes[300..304].copy_from_slice(&1u32.to_le_bytes());
        let at = (PAGE as usize + 1) * PAGE_SIZE + 8;
        bytes[at..at + 8].copy_from_slice(&dbtime.to_le_bytes());
        change(&mut bytes);
        EseDb::from_bytes(bytes).unwrap()
    }

    fn files(records: &[Vec<u8>], sectors: u16) -> Vec<Vec<u8>> {
        let mut log = LogBuilder::new(1, sectors);
        log.attach(DBID, SIGNATURE);
        for r in records {
            log.record(r);
        }
        log.build()
    }

    fn names(db: &EseDb) -> Vec<String> {
        db.rows("T")
            .unwrap()
            .map(|row| row.get_str("Name").unwrap())
            .collect()
    }

    type Outcomes = (Result<(EseDb, Report), ReplayError>, Vec<Event>);

    fn run_files(name: &str, files: Vec<Vec<u8>>, db: &EseDb, max_bytes: usize) -> Outcomes {
        let dir = std::env::temp_dir().join(format!("esedb-replay-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(files) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut events = Vec::new();
        let result = replay(db, &set, Options { max_bytes }, &mut |e| events.push(e));
        let _ = std::fs::remove_dir_all(&dir);
        (result, events)
    }

    fn run(name: &str, records: &[Vec<u8>]) -> Outcomes {
        run_files(name, files(records, 4), &database(5), 1 << 20)
    }

    fn changes(events: &[Event]) -> Vec<&Change> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::Change(c) => Some(c.as_ref()),
                Event::End { .. } => None,
            })
            .collect()
    }

    fn outcomes(events: &[Event]) -> Vec<Outcome> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::End { outcome, .. } => Some(*outcome),
                Event::Change(_) => None,
            })
            .collect()
    }

    fn error(outcome: &Outcomes) -> ReplayError {
        outcome.0.as_ref().err().cloned().expect("replay refused")
    }

    #[test]
    fn row_changes_show_in_the_replayed_database_only() {
        let original = database(5);
        let records = [
            begin(),
            insert(2, 5, 3, "three"),
            replace(0, 6, 2, 1, "uno"),
            on_line(32, 1, 7),
            commit(),
        ];
        let (result, events) = run_files("rows", files(&records, 4), &original, 1 << 20);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["uno", "three"]);
        assert_eq!(names(&original), ["one", "two"]);
        assert_eq!((report.applied, report.pages_changed), (3, vec![PAGE]));
        let changes = changes(&events);
        assert_eq!(
            changes.iter().map(|c| c.kind).collect::<Vec<_>>(),
            [
                ChangeKind::Inserted,
                ChangeKind::Updated,
                ChangeKind::Deleted
            ]
        );
        assert!(
            changes
                .iter()
                .all(|c| c.verified && c.table.as_deref() == Some("T"))
        );
        assert_eq!(changes[1].before.as_deref(), Some(&data(1, "one")[..]));
        assert_eq!(changes[1].after.as_deref(), Some(&data(1, "uno")[..]));
        assert_eq!(changes[2].before.as_deref(), Some(&data(2, "two")[..]));
        assert_eq!(outcomes(&events), [Outcome::Committed]);
    }

    #[test]
    fn what_the_file_already_has_is_not_applied_again() {
        let records = [begin(), insert(2, 5, 3, "three"), commit()];
        let (result, events) = run_files("newer", files(&records, 4), &database(9), 1 << 20);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two"]);
        assert_eq!((report.applied, report.skipped), (0, 1));
        assert!(report.pages_changed.is_empty());
        let changes = changes(&events);
        assert_eq!(changes.len(), 1);
        assert!(changes[0].in_file && !changes[0].verified);
        assert_eq!(changes[0].record, records[1]);
    }

    #[test]
    fn a_page_behind_its_record_refuses() {
        let outcome = run("behind", &[begin(), insert(2, 8, 3, "three"), commit()]);
        assert!(matches!(
            error(&outcome),
            ReplayError::Mismatch { page: PAGE, .. }
        ));
    }

    #[test]
    fn an_unsupported_record_refuses_and_the_changes_are_still_listed() {
        let mut split = vec![0u8; 102];
        split[0] = 27;
        split[3] = DBID;
        let records = [
            begin(),
            insert(2, 5, 3, "three"),
            split,
            insert(3, 6, 4, "four"),
            commit(),
        ];
        let outcome = run("split", &records);
        assert!(matches!(
            error(&outcome),
            ReplayError::Unsupported { kind: 27, .. }
        ));
        let changes = changes(&outcome.1);
        assert_eq!(changes.len(), 2);
        assert!(changes[0].verified && !changes[1].verified);
        assert_eq!(changes[1].after.as_deref(), Some(&data(4, "four")[..]));
    }

    #[test]
    fn another_databases_pages_are_left_out() {
        let mut split = vec![0u8; 102];
        split[0] = 27;
        split[3] = DBID + 1;
        let mut other = insert(0, 70, 8, "other");
        other[3] = DBID + 1;
        let (result, events) = run("other", &[split, begin(), other, commit()]);
        assert_eq!(names(&result.unwrap().0), ["one", "two"]);
        assert!(events.is_empty());
    }

    #[test]
    fn a_transaction_never_ended_refuses() {
        let outcome = run("open", &[begin(), insert(2, 5, 3, "three")]);
        assert!(matches!(error(&outcome), ReplayError::Unfinished));
        assert_eq!(outcomes(&outcome.1), [Outcome::Unfinished]);
    }

    /// The record that undoes, on `line`, the change that left `version`.
    fn undo(line: u16, before: u64, version: u32, oper: usize, key: &[u8]) -> Vec<u8> {
        let mut body = words(&[key.len(), 0, oper]);
        body.push(1);
        body.extend_from_slice(key);
        row(Rec {
            kind: 39,
            before,
            after: before + 1,
            line,
            version,
            body,
            ..Rec::default()
        })
    }

    #[test]
    fn what_was_rolled_back_is_taken_out_again_and_listed() {
        // The fixture's rows carry their own keys; an undo asks for the node's.
        let key = |line: usize| {
            let db = database(5);
            let page = super::load(&db, PAGE).unwrap();
            super::node_key(&page, page.line(line).unwrap()).unwrap()
        };
        let records = [
            begin(),
            replace(0, 5, 2, 1, "uno"),
            on_line(32, 1, 6),
            undo(1, 7, 1, 3, &key(1)),
            undo(0, 8, 2, 2, &key(0)),
            rollback(),
        ];
        let (result, events) = run("rollback", &records);
        assert_eq!(names(&result.unwrap().0), ["one", "two"]);
        assert_eq!(
            changes(&events).iter().map(|c| c.kind).collect::<Vec<_>>(),
            [
                ChangeKind::Updated,
                ChangeKind::Deleted,
                ChangeKind::Undone,
                ChangeKind::Undone
            ]
        );
        assert_eq!(outcomes(&events), [Outcome::RolledBack]);
    }

    #[test]
    fn a_record_left_unfinished_at_the_very_end_ends_the_replay() {
        let long = insert(3, 6, 4, &"x".repeat(5000));
        let records = [begin(), insert(2, 5, 3, "three"), commit(), long];
        let mut files = files(&records, 1);
        files.truncate(1);
        let (result, _) = run_files("torn", files, &database(5), 1 << 20);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two", "three"]);
        assert!(report.cut_off.is_some());
    }

    #[test]
    fn the_budget_bounds_the_pages_held() {
        let records = [begin(), insert(2, 5, 3, "three"), commit()];
        let (result, _) = run_files("budget", files(&records, 4), &database(5), 100);
        assert_eq!(result.err(), Some(ReplayError::Budget));
    }
    /// MacroBegin (11), MacroCommit (12) or MacroAbort (13) of the change made at `dbtime`.
    fn macro_mark(kind: u8, dbtime: u64) -> Vec<u8> {
        [&[kind][..], &SESSION.to_le_bytes(), &dbtime.to_le_bytes()].concat()
    }

    #[test]
    fn a_macro_is_applied_when_it_commits() {
        let records = [
            begin(),
            macro_mark(11, 6),
            insert(2, 5, 3, "three"),
            macro_mark(12, 6),
            commit(),
        ];
        let (result, events) = run("macro", &records);
        assert_eq!(names(&result.unwrap().0), ["one", "two", "three"]);
        assert!(changes(&events)[0].verified);
    }

    #[test]
    fn a_macro_given_up_or_never_ended_changes_nothing() {
        for (name, end) in [("aborted", Some(macro_mark(13, 6))), ("cut", None)] {
            let mut records = vec![begin(), macro_mark(11, 6), insert(2, 5, 3, "three")];
            records.extend(end);
            records.push(commit());
            let (result, events) = run(name, &records);
            assert_eq!(names(&result.unwrap().0), ["one", "two"], "{name}");
            // What it would have done is still listed.
            let changes = changes(&events);
            assert_eq!(changes.len(), 1, "{name}");
            assert!(!changes[0].verified && !changes[0].in_file, "{name}");
        }
    }

    #[test]
    fn a_macro_holds_no_more_than_the_budget() {
        let mut records = vec![begin(), macro_mark(11, 6)];
        records.extend((0..50).map(|_| insert(2, 5, 3, &"x".repeat(1000))));
        let (result, _) = run_files("macro-budget", files(&records, 40), &database(5), 20_000);
        assert_eq!(result.err(), Some(ReplayError::Budget));
    }

    /// The key of the node on `line` of the table's page.
    fn key_of(line: usize) -> Vec<u8> {
        let db = database(5);
        let page = super::load(&db, PAGE).unwrap();
        super::node_key(&page, page.line(line).unwrap()).unwrap()
    }

    fn split_record() -> Vec<u8> {
        let mut split = vec![0u8; 102];
        split[0] = 27;
        split[3] = DBID;
        split
    }

    /// `record` marked as an operation on a tree's space bookkeeping.
    fn space(mut record: Vec<u8>) -> Vec<u8> {
        record[31] |= 0x08;
        record
    }

    #[test]
    fn space_operations_are_not_listed_as_rows() {
        let records = [begin(), space(insert(2, 5, 3, "three")), commit()];
        let (result, events) = run("space", &records);
        result.unwrap();
        assert!(changes(&events).is_empty());
        // Nor when a refusal leaves the pages unread.
        let records = [
            begin(),
            split_record(),
            space(insert(2, 5, 3, "three")),
            commit(),
        ];
        let (_, events) = run("space-refused", &records);
        assert!(changes(&events).is_empty());
    }

    #[test]
    fn records_from_before_the_attach_position_are_not_applied() {
        let db = database_with(5, |bytes| {
            let at = std::mem::offset_of!(crate::ese::header::HeaderRpr, attach_position);
            // Byte 0 of sector 9 of generation 1: past every record here.
            bytes[at..at + 8].copy_from_slice(&[0, 0, 9, 0, 1, 0, 0, 0]);
        });
        let records = [begin(), insert(2, 5, 3, "three"), commit()];
        let (result, events) = run_files("attach", files(&records, 4), &db, 1 << 20);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two"]);
        assert_eq!((report.applied, report.skipped), (0, 0));
        let listed = changes(&events);
        assert_eq!(listed.len(), 1);
        assert!(!listed[0].verified && !listed[0].in_file);
    }

    #[test]
    fn an_insert_over_a_deleted_key_can_be_rolled_back() {
        let key = key_of(0);
        let data = data(1, "uno");
        let mut body = words(&[key.len(), data.len()]);
        body.extend_from_slice(&7u32.to_le_bytes());
        body.extend_from_slice(&key);
        body.extend(data);
        let over = row(Rec {
            kind: 31,
            before: 6,
            after: 7,
            version: 6,
            body,
            ..Rec::default()
        });
        let records = [
            begin(),
            row(Rec {
                kind: 32,
                version: 5,
                ..Rec::default()
            }),
            over,
            undo(0, 7, 6, 1, &key),
            undo(0, 8, 7, 2, &key),
            undo(0, 9, 5, 3, &key),
            rollback(),
        ];
        let (result, events) = run("over", &records);
        assert_eq!(names(&result.unwrap().0), ["one", "two"]);
        assert_eq!(outcomes(&events), [Outcome::RolledBack]);
    }

    #[test]
    fn a_delta_the_file_holds_can_still_be_rolled_back() {
        let key = key_of(0);
        let mut body = words(&[key.len(), 0]);
        body.extend_from_slice(&5i32.to_le_bytes());
        body.extend(words(&[4]));
        body.extend_from_slice(&key);
        let delta = row(Rec {
            kind: 37,
            version: 3,
            body,
            ..Rec::default()
        });
        let records = [begin(), delta, undo(0, 6, 3, 4, &key), rollback()];
        let (result, _) = run_files("delta", files(&records, 4), &database(6), 1 << 20);
        let (_, report) = result.unwrap();
        assert_eq!((report.applied, report.skipped), (1, 1));
    }

    #[test]
    fn damage_with_logs_after_it_refuses() {
        // Each of these fills most of a log's one segment; they are another database's.
        let filler = || {
            let mut body = words(&[1, 0, 3000]);
            body.resize(6 + 3001, 0);
            row(Rec {
                dbid: DBID + 1,
                body,
                ..Rec::default()
            })
        };
        let records = [filler(), filler(), filler()];
        let mut logs = files(&records, 1);
        assert_eq!(logs.len(), 3);
        logs[1][4096 + 100] ^= 1;
        let (result, _) = run_files("damage", logs, &database(5), 1 << 20);
        assert!(matches!(result.err(), Some(ReplayError::Stream(_))));
    }

    #[test]
    fn a_clean_database_has_its_logs_listed_and_nothing_applied() {
        let db = database_with(5, |bytes| bytes[296..304].fill(0));
        let records = [begin(), insert(2, 5, 3, "three"), commit()];
        let (result, events) = run_files("clean", files(&records, 4), &db, 1 << 20);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two"]);
        assert_eq!(report.applied, 0);
        assert_eq!(changes(&events).len(), 1);
        assert!(!changes(&events)[0].verified);
        assert_eq!(outcomes(&events), [Outcome::Committed]);
    }

    #[test]
    fn long_value_changes_are_told_from_row_changes() {
        let table = TableBuilder::new("T", &[(1, ColumnType::Long, "Id")])
            .with_rows([Record::new().long(1, 1)])
            .long_value(1, &[b"chunk"]);
        let mut bytes = EseDbBuilder::new().with_table(table).build().unwrap();
        bytes[24..52].copy_from_slice(&SIGNATURE);
        bytes[296..300].copy_from_slice(&1u32.to_le_bytes());
        bytes[300..304].copy_from_slice(&1u32.to_le_bytes());
        let db = EseDb::from_bytes(bytes).unwrap();
        let def = db.catalog().table("T").unwrap();
        let in_tree = |tree: u32| {
            let mut record = split_free(tree);
            record[36..40].copy_from_slice(&tree.to_le_bytes());
            record
        };
        let records = [
            begin(),
            split_record(),
            in_tree(def.fdp_page),
            in_tree(def.lv_fdp_page.unwrap()),
            commit(),
        ];
        let (_, events) = run_files("lv", files(&records, 4), &db, 1 << 20);
        assert_eq!(
            changes(&events)
                .iter()
                .map(|c| (c.table.as_deref(), c.long_value))
                .collect::<Vec<_>>(),
            [(Some("T"), false), (Some("T"), true)]
        );
    }

    fn split_free(page: u32) -> Vec<u8> {
        row(Rec {
            page,
            body: vec![0; 6],
            ..Rec::default()
        })
    }
}
