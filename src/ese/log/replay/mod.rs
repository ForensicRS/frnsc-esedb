//! Applies the changes of a log set to pages held in memory. The database file and the logs
//! are only read.
//!
//! Row operations are redone, and the records that make databases, pages and trees, split and
//! merge pages and empty trees. What transactions the logs end inside of had changed is then
//! undone, as recovery does, and listed in [`Report::undone`]. A set that holds a record type
//! not replayed, or a change that cannot be undone, is refused, and nothing half applied is
//! handed back. The list of changes is given in either case. Unlike recovery by the engine, no
//! file is made shorter and no checksum is computed.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use forensic_rs::err::ForensicResult;

use crate::EseDb;
use crate::ese::catalog::{self, CATALOG_ROOT_PAGE, Defined};
use crate::ese::lgpos::Lgpos;
use crate::ese::log::record::{le_u16, le_u32, le_u64, type_name};
use crate::ese::log::stream::{RecordStream, StreamError, StreamErrorKind};
use crate::ese::log::survey::{follow_attachment, moved_pages, same_file};
use crate::ese::reader::PageReader;

use self::page::{EditPage, UNKNOWN};
use self::record::{Op, RowRecord, Undone, after_image};
use super::{EseLogSet, LogFile};

#[cfg(test)]
mod adversarial;
mod beside;
pub mod carve;
pub(crate) use beside::{
    Logged, held_deletes, lost_deletes, mark_record, problems, recover, removed, unreadable_deletes,
};
pub mod history;

pub use beside::logs_beside;
mod memory;
mod merge;
mod page;
mod record;
mod split;
mod structure;
mod undo;
pub use undo::UndoneNode;

/// Node flags: a version exists, the node is deleted, its key starts with the page's prefix.
const VERSION: u8 = 0x01;
const DELETED: u8 = 0x02;
const COMPRESSED: u8 = 0x04;
/// Page flags of a leaf, and of a space tree page: rows live on leaves that are not the latter.
const LEAF: u32 = 0x0002;
const PARENT_OF_LEAF: u32 = 0x0004;
const SPACE_TREE: u32 = 0x0020;
/// The low bits of a key length; large pages keep tag flags above them.
const KEY_MASK: u16 = 0x1FFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Most bytes of changed pages and undo data held before the replay is given up. Reading for
    /// history holds up to about four times this.
    pub max_bytes: usize,
}

impl Options {
    /// A budget of `mib` mebibytes, as much of it as the machine can address.
    pub fn mebibytes(mib: u32) -> Self {
        Self {
            max_bytes: (mib as usize).saturating_mul(1 << 20),
        }
    }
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
    /// The record that put `before` or `overwritten` there, when the value was remembered from
    /// the logs and not read off a page.
    pub before_from: Option<Lgpos>,
    /// Logged before the database was last attached: recovery leaves it alone.
    pub before_attach: bool,
    pub after: Option<Vec<u8>>,
    /// The change was applied to its page. If not, only what the record itself carries is here.
    pub verified: bool,
    /// The structural change it was part of was given up or never ended: this did not happen.
    pub abandoned: bool,
    /// The file's page already held this change.
    pub in_file: bool,
    /// The number of the version the change made in its transaction; a rollback names it.
    pub version: Option<u32>,
    /// The deleted data an insert wrote over, when the page was there to read it from.
    pub overwritten: Option<Vec<u8>>,
    /// The insert took a node already in the page flagged deleted.
    pub reused: bool,
    /// Read from a recycled segment: it is history only, and which database it is of rests on
    /// an id and a tree that could since have been given to another.
    pub carved: bool,
    /// For a carved change made in a transaction: the run of segments the transaction's
    /// number is counted in. Numbers of different runs, or of the logs replayed, say nothing
    /// of each other.
    pub run: Option<u32>,
    /// Part of a structural change still open where the older logs end: how it ended is read by
    /// the recovery after them, so it is not known here.
    pub unsettled: bool,
    /// For [`ChangeKind::Undone`], the kind of change taken back.
    pub takes_back: Option<ChangeKind>,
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
    /// Reading the logs stopped at `at`: a damaged or missing part. Where there are later logs
    /// and nothing is applied any more, listing goes on with them.
    Gap {
        at: Lgpos,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    /// The logs never attach the database.
    NotAttached,
    /// The logs attach a database with this signature, but from a file of another name: this
    /// one is a copy, or was renamed.
    AttachedAs(String),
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
    /// A change of a transaction never ended cannot be taken back.
    Undo {
        page: u32,
    },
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
            Self::Budget => f.write_str("it needs more memory than the replay budget allows"),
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
    /// Nodes taken back because their transaction never ended, in the order undone.
    pub undone: Vec<UndoneNode>,
    /// Numbers of the pages the replay changed, in order.
    pub pages_changed: Vec<u32>,
    /// How many pages the database has after the replay, which may be more than the file does.
    pub last_page: u32,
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
    read_through(db, set, options, events, None, false)
}

/// [`replay`]. With `older`, the logs from before those recovery needs are read first and their
/// changes listed. `memory` reads every record read, ahead of the replay.
fn read_through(
    db: &EseDb,
    set: &EseLogSet,
    options: Options,
    events: &mut dyn FnMut(Event),
    mut memory: Option<&mut Replay<'_, '_>>,
    older: bool,
) -> Result<(EseDb, Report), ReplayError> {
    let header = db.header();
    let (first, last) = (
        header.min_required_generation,
        header.max_required_generation,
    );
    // A database shut down cleanly requires none: the reading below starts at the oldest.
    let mut carried = None;
    let read_to = set.generations().into_iter().filter(|&g| g < first).max();
    if let (true, Some(read_to)) = (older, read_to) {
        let mut earlier = Replay::new(db, options, events, true);
        earlier.run(set, 0, first, 0, memory.as_deref_mut());
        let joined = read_to.checked_add(1) == Some(first);
        // Where the older logs stop short, how what was open ended is not known: its numbers
        // are still used up.
        if !joined || earlier.cut_short {
            earlier.forget_transactions();
            if let Some(memory) = memory.as_deref_mut() {
                memory.forget_across_a_gap();
            }
        }
        carried = Some(earlier.carried());
    }
    let mut replay = Replay::new(db, options, events, last == 0);
    if let Some(carried) = carried {
        replay.carry(carried);
    }
    replay.run(set, first, u32::MAX, last, memory);
    replay.finish()
}

/// What an earlier reading hands the replay: which transaction each session is in, and the
/// names it learned. Nothing that says what a page holds or how to undo it.
struct Carried {
    sessions: HashMap<u16, Session>,
    trees: HashMap<u32, (u32, bool)>,
    named: HashMap<u32, String>,
}

/// How many pages the file holds, past its header and the header's copy.
fn file_pages(db: &EseDb) -> u32 {
    let pages = db.reader().total_size() / db.header().page_size as usize;
    u32::try_from(pages.saturating_sub(2)).unwrap_or(u32::MAX)
}

/// The dbtime the file's page `number` carries, read without its tags: a page a later change
/// emptied has none to read. `None` past the end of the file.
fn file_dbtime(db: &EseDb, number: u32) -> Option<u64> {
    let header = db.header();
    let offset = header.page_to_file_offset(u64::from(number)).ok()?;
    let bytes = db
        .reader()
        .read_page(usize::try_from(offset).ok()?, header.page_size as usize)
        .ok()?;
    bytes.get(..40)?;
    Some(le_u64(&bytes, 8))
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

/// What an open macro costs before any record of it.
const MACRO_WEIGHT: usize = 64;

/// What is known of a change when it is listed; see [`Change`].
struct Standing {
    verified: bool,
    in_file: bool,
    /// The record is of a node holding what the tree stores.
    rows: bool,
    abandoned: bool,
}

/// What a session is doing.
#[derive(Default)]
struct Session {
    number: u32,
    level: u8,
    /// The level was handed on by the reading of older logs, and this one has seen nothing
    /// of the session yet: for what it keeps to undo, it knows of no open transaction.
    inherited: bool,
    /// The open transaction has changed this database.
    changed: bool,
    /// What undoing its changes needs, by version.
    undo: undo::Versions,
}

struct Replay<'a, 'e> {
    db: &'a EseDb,
    options: Options,
    events: &'e mut dyn FnMut(Event),
    pages: BTreeMap<u32, EditPage>,
    /// Bytes of pages, undo data, open macros and learned names held.
    held: usize,
    sessions: HashMap<u16, Session>,
    /// The records of the structural changes under way, by session and dbtime.
    macros: HashMap<(u16, u64), Vec<Held>>,
    /// The last dbtime the logs give the database, and versions made so far.
    last_dbtime: u64,
    seq: u64,
    /// Pages undo may still walk to the right looking for nodes.
    walked: u64,
    report: Report,
    /// The first reason not to hand the database back. Changes are still listed after it.
    failed: Option<ReplayError>,
    /// The database was shut down cleanly: its logs are read to list their changes only.
    listing: bool,
    /// The trees catalog rows of the logs define, by object id, which is never given twice,
    /// each with its table's object id and whether it holds the long values.
    trees: HashMap<u32, (u32, bool)>,
    /// The names those rows give tables, by object id.
    named: HashMap<u32, String>,
    /// Set in a replay that only remembers what the lines held: see [`memory`].
    memory: Option<memory::Memory>,
    /// The last reading ended where the logs could not be read further.
    cut_short: bool,
    /// The changes being listed are of a structural change whose end is in logs not yet read.
    unsettled: bool,
    /// What a remembering replay found for the record being read.
    told: Vec<memory::Found>,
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

/// The whole key and the data of the node at tag `tag` of page `page`, as `db` reads it.
pub(crate) fn node_at(db: &EseDb, page: u32, tag: u16) -> Option<(Vec<u8>, Vec<u8>)> {
    let page = load(db, page)?;
    let line = usize::from(tag).checked_sub(1)?;
    let key = node_key(&page, page.line(line)?)?;
    let (_, value, at) = node_data(&page, line)?;
    Some((key, value.get(at..)?.to_vec()))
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
    /// The record that put the data there, as far as the logs read say.
    before_from: Option<Lgpos>,
}

/// Whether the operation leaves a line with data the record itself gives.
fn writes_data(op: &Op<'_>) -> bool {
    matches!(
        op,
        Op::Insert { .. }
            | Op::FlagInsertReplace { .. }
            | Op::Replace { .. }
            | Op::ReplaceDiff { .. }
            | Op::Delta { .. }
            // Taking back an insert or a delete writes no data.
            | Op::Undo {
                of: Undone::Replace | Undone::Delta,
                ..
            }
    )
}

/// Applies `record` to `page`, taking what an undo needs from `saved`.
fn apply(
    page: &mut EditPage,
    record: &RowRecord<'_>,
    saved: Option<&undo::Action>,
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
    // A line nothing was told about: only a remembering replay has them.
    let unknown = !matches!(record.op, Op::Insert { .. })
        && page.line(line).is_some_and(|(f, _)| f & UNKNOWN != 0);
    let from = page.from(line);
    if unknown
        && matches!(
            record.op,
            Op::ReplaceDiff { .. } | Op::Delta { .. } | Op::Undo { .. }
        )
    {
        return Ok(change);
    }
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
            if matches!(record.op, Op::Replace { .. } | Op::FlagInsertReplace { .. }) {
                flags &= !UNKNOWN;
            }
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
                    let Some(undo::Action::Restore(data)) = saved else {
                        return Err(Record);
                    };
                    value.truncate(at);
                    value.extend_from_slice(data);
                }
                Undone::Delta => {
                    let Some(&undo::Action::Add {
                        offset,
                        delta,
                        width,
                    }) = saved
                    else {
                        return Err(Record);
                    };
                    add(&mut value, at + offset, delta, width).ok_or(Page)?;
                }
            }
            change.after = value.get(at..).map(<[u8]>::to_vec);
            if !page.set(line, flags, value) {
                return Err(Page);
            }
        }
        Op::UndoInfo { .. } => return Err(Record),
    }
    if unknown {
        (change.before, change.replaced) = (None, None);
    }
    change.before_from = from;
    Ok(change)
}

/// Fuzzing: records, each after its length, redone against `db` as one database's log would
/// have them, without the framing of a log.
#[doc(hidden)]
pub fn fuzz_records(db: &EseDb, mut data: &[u8]) {
    let mut ignore = |_: Event| {};
    let options = Options { max_bytes: 1 << 20 };
    let mut replay = Replay::new(db, options, &mut ignore, false);
    let mut unheard = |_: Event| {};
    let mut memory = Replay::memory(db, options, &mut unheard, Default::default());
    let at = Lgpos {
        generation: u32::MAX,
        sector: 0,
        byte: 0,
    };
    while let Some((len, tail)) = data.split_first_chunk::<2>() {
        let Some((record, tail)) = tail.split_at_checked(usize::from(u16::from_le_bytes(*len)))
        else {
            break;
        };
        data = tail;
        let _ = memory.feed(record, at, Some(1));
        replay.record(record, at, Some(1));
    }
    if let Ok((replayed, _)) = replay.finish() {
        if let Ok(rows) = replayed.rows("T") {
            rows.take(1000).for_each(drop);
        }
    }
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
        if let Op::UndoInfo { before, .. } = record.op {
            saved = Some(undo::Action::Restore(before.to_vec()));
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
        Op::FlagInsert { key, .. } => change.key = key.to_vec(),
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

/// Whether the insert took a node already in the page flagged deleted.
fn reuses(op: &Op<'_>) -> bool {
    matches!(op, Op::FlagInsert { .. } | Op::FlagInsertReplace { .. })
}

/// What an `Undo` takes back.
fn taken_back(op: &Op<'_>) -> Option<ChangeKind> {
    match op {
        Op::Undo { of, .. } => Some(match of {
            Undone::Insert => ChangeKind::Inserted,
            Undone::FlagDelete => ChangeKind::Deleted,
            Undone::Replace | Undone::Delta => ChangeKind::Updated,
        }),
        _ => None,
    }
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
        0..=12 | 15 | 17..=23 | 42 | 46 | 49..=57 | 59..=61 | 67 | 69..=73 | 74 | 79 | 80 | 92 | 97 | 98 | 100 | 101
    )
}

impl<'a, 'e> Replay<'a, 'e> {
    fn new(
        db: &'a EseDb,
        options: Options,
        events: &'e mut dyn FnMut(Event),
        listing: bool,
    ) -> Self {
        Self {
            db,
            options,
            events,
            pages: BTreeMap::new(),
            held: 0,
            sessions: HashMap::new(),
            macros: HashMap::new(),
            last_dbtime: 0,
            seq: 0,
            walked: 4 * u64::from(file_pages(db)) + (1 << 20),
            report: Report {
                last_page: file_pages(db),
                ..Report::default()
            },
            failed: None,
            listing,
            trees: HashMap::new(),
            named: HashMap::new(),
            memory: None,
            told: Vec::new(),
            cut_short: false,
            unsettled: false,
        }
    }

    fn fail(&mut self, error: ReplayError) {
        // A remembering replay never refuses: it forgets what it can no longer follow.
        if self.memory.is_some() {
            if let ReplayError::Mismatch { page, .. } | ReplayError::BadPage { page, .. } = error {
                self.forget_page(page);
            }
            return;
        }
        // Nothing is applied while only listing, so what can't be applied doesn't matter.
        if self.listing && matches!(error, ReplayError::Unsupported { .. }) {
            return;
        }
        if self.failed.is_none() {
            // Nothing half applied is kept.
            let freed: usize = self.pages.values().map(|page| self.weigh(page)).sum();
            self.held = self.held.saturating_sub(freed);
            self.pages.clear();
            self.failed = Some(error);
        }
    }

    /// Reads the generations from `first` to before `until`, where `last` is the newest one the
    /// database requires. `memory` reads each record before this replay does.
    fn run(
        &mut self,
        set: &EseLogSet,
        first: u32,
        until: u32,
        last: u32,
        mut memory: Option<&mut Replay<'_, '_>>,
    ) {
        let logs = set
            .generations()
            .iter()
            .filter(|&&g| g >= first && g < until)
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
        if short && !self.listing && self.memory.is_none() {
            self.fail(ReplayError::MissingRequired(last));
        }
        let signature = self.db.header().database_signature.raw;
        let db = self.db;
        // The id the database had when `log` began, as its header lists the attached ones.
        let attached_in = |log: Option<&LogFile>| {
            log.and_then(|log| log.params())
                .into_iter()
                .flat_map(|params| &params.attachments)
                .find(|a| {
                    a.database_signature.raw == signature
                        && same_file(&a.database_path, db.file_name())
                })
                .map(|a| a.dbid)
        };
        let mut current = attached_in(logs.first());
        // Where the signature was attached from, when not from a file of this name.
        let elsewhere = logs
            .first()
            .and_then(|log| log.params())
            .into_iter()
            .flat_map(|params| &params.attachments)
            .find(|a| a.database_signature.raw == signature)
            .map(|a| a.database_path.clone());
        let mut attached = current.is_some();
        let mut logs = logs;
        loop {
            let mut stopped = None;
            for item in RecordStream::new(logs) {
                let record = match item {
                    Ok(record) => record,
                    Err(error) => {
                        // A record left unfinished ends the logs. So does a damaged segment
                        // in the newest one, past what the database requires: with later
                        // logs unread it would leave a hole.
                        let torn = (error.kind == StreamErrorKind::Unfinished
                            && error.at.generation >= last)
                            || (error.kind == StreamErrorKind::BadChecksum
                                && error.at.generation > last
                                && error.at.generation == newest);
                        if torn || self.listing || self.memory.is_some() {
                            self.report.cut_off.get_or_insert(error.at);
                        } else {
                            self.fail(ReplayError::Stream(error));
                        }
                        stopped = Some(error);
                        break;
                    }
                };
                follow_attachment(&record.bytes, &signature, self.db.file_name(), &mut current);
                attached |= current.is_some();
                if let Some(memory) = memory.as_deref_mut() {
                    self.told = memory.feed(&record.bytes, record.at, current);
                }
                if self.memory.is_some() {
                    self.feed(&record.bytes, record.at, current);
                } else {
                    self.record(&record.bytes, record.at, current);
                }
                self.told.clear();
            }
            self.cut_short = stopped.is_some();
            let Some(error) = stopped else {
                break;
            };
            (self.events)(Event::Gap { at: error.at });
            // Nothing learned before a gap holds after it.
            if let Some(memory) = memory.as_deref_mut() {
                memory.forget_across_a_gap();
            }
            // With nothing applied any more, what later logs hold is still listed.
            if !self.listing && self.failed.is_none() && self.memory.is_none() {
                break;
            }
            // A missing generation is found on entering the log after it.
            let from = match error.kind {
                StreamErrorKind::MissingGeneration(_) => error.at.generation,
                _ => error.at.generation.saturating_add(1),
            };
            let later = set
                .generations()
                .iter()
                .filter(|&&g| g >= from && g < until)
                .map(|&g| set.open_log(g))
                .collect::<ForensicResult<Vec<LogFile>>>();
            match later {
                Ok(later) if !later.is_empty() => {
                    // What attached or detached in the gap, the next log's header says.
                    current = attached_in(later.first());
                    if let Some(memory) = memory.as_deref_mut() {
                        memory.broke(error.at);
                    }
                    self.broke(error.at);
                    logs = later;
                }
                _ => break,
            }
            if self.memory.is_some() {
                self.forget_across_a_gap();
            } else {
                self.forget_transactions();
            }
        }
        // The logs go on past what was to be read: a macro still open is not known to have
        // been given up, and its transaction goes on.
        if until != u32::MAX {
            self.unsettled = true;
            self.close_open_macros(true);
            self.unsettled = false;
        }
        // Macros the logs end inside of never happened.
        self.close_open_macros(false);
        if !attached {
            self.fail(match elsewhere {
                Some(path) => ReplayError::AttachedAs(path),
                None => ReplayError::NotAttached,
            });
        }
    }

    /// Closes the macros still open, in the order they began.
    fn close_open_macros(&mut self, committed: bool) {
        let mut open: Vec<Vec<Held>> = std::mem::take(&mut self.macros).into_values().collect();
        open.sort_unstable_by_key(|records| records.first().map(|held| held.at));
        for records in open {
            self.close_macro(records, committed);
        }
    }

    /// What is open across a gap can't be told how it ended: its changes get no outcome.
    fn forget_transactions(&mut self) {
        self.close_open_macros(true);
        for state in self.sessions.values_mut() {
            let freed = state.undo.clear();
            self.held = self.held.saturating_sub(freed);
            state.changed = false;
            state.level = 0;
            state.number = state.number.wrapping_add(1);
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
                state.inherited = false;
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
                // What a level committed belongs to the one below; what one rolled back
                // has had its own records to undo it.
                if kind == 7 {
                    let freed = state.undo.roll_back_to(state.level);
                    self.held = self.held.saturating_sub(freed);
                } else {
                    state.undo.commit_to(state.level);
                }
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
                let key = (session, le_u64(bytes, 3));
                if self.macros.insert(key, Vec::new()).is_none() {
                    self.held += MACRO_WEIGHT;
                    self.check_budget();
                }
            }
            // MacroCommit and MacroAbort.
            12 | 13 => {
                // Only a change the logs finish counts towards the last dbtime.
                if let Some(records) = self.macros.remove(&(session, le_u64(bytes, 3))) {
                    let ours = records.iter().any(|h| h.bytes.get(3).copied() == h.current);
                    if kind == 12 && ours {
                        self.last_dbtime = self.last_dbtime.max(le_u64(bytes, 3));
                    }
                    self.close_macro(records, kind == 12);
                }
            }
            29..=39 | 48 | 93 | 62 | 63 => {
                let key = (session, le_u64(bytes, 8));
                match self.macros.get_mut(&key) {
                    Some(records) => {
                        self.held += held_weight(bytes);
                        records.push(Held {
                            bytes: bytes.to_vec(),
                            at,
                            current,
                        });
                        self.check_budget();
                    }
                    // A split outside a macro is not something the engine writes.
                    // Its macro began before the logs read: recovery skips it, the file
                    // having it already.
                    None if kind == 62 || kind == 63 => self.orphan(bytes, at, current),
                    None if kind == 48 => self.empty_tree(bytes, at, current),
                    None => self.row(bytes, at, current, true),
                }
            }
            // CreateDB, AttachDB and DetachDB are followed above. A new database's pages
            // come from the records that make them.
            14 | 16 => {}
            24 | 25 | 58 | 95 => self.structure(bytes, at, current),
            68 => self.extend(bytes, at, current),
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

    /// Whether records at `at` are applied to pages: recovery skips what was logged before
    /// the database was attached.
    fn applies(&self, at: Lgpos) -> bool {
        self.memory.is_some()
            || (self.failed.is_none() && !self.listing && at > self.db.header().attach_position)
    }

    /// The furthest page the database may grow to: the budget bounds what it gains.
    fn page_limit(&self) -> u32 {
        let gained = self.options.max_bytes / self.db.header().page_size as usize;
        file_pages(self.db).saturating_add(u32::try_from(gained).unwrap_or(u32::MAX))
    }

    /// The dbtime of the page as replayed so far; `None` past the end of the file.
    fn dbtime_of(&self, number: u32) -> Option<u64> {
        self.pages
            .get(&number)
            .map(EditPage::dbtime)
            .or_else(|| file_dbtime(self.db, number).filter(|_| self.memory.is_none()))
    }

    /// A split or merge record of no macro: nothing to do if every page it touches is past it.
    fn orphan(&mut self, bytes: &[u8], at: Lgpos, current: Option<u8>) {
        if bytes.get(3).copied() != current || !self.applies(at) {
            return;
        }
        let kind = bytes.first().copied().unwrap_or(0);
        let parsed = if kind == 62 {
            split::Split::parse(bytes).map(|s| (s.pages(), s.dbtime))
        } else {
            merge::Merge::parse(bytes).map(|m| (m.pages().collect(), m.dbtime))
        };
        let Some((pages, after)) = parsed else {
            return self.fail(ReplayError::BadRecord { kind, at });
        };
        if self.memory.is_some() {
            for page in pages {
                self.forget_page(page);
            }
            return;
        }
        let behind = pages
            .into_iter()
            .find(|&page| self.dbtime_of(page).is_none_or(|dbtime| dbtime < after));
        if let Some(page) = behind {
            self.fail(ReplayError::Mismatch { page, at });
        }
    }

    /// Makes the pages a record creates, where the file does not already hold them newer.
    fn structure(&mut self, bytes: &[u8], at: Lgpos, current: Option<u8>) {
        let kind = bytes.first().copied().unwrap_or(0);
        if bytes.get(3).copied() != current || !self.applies(at) {
            return;
        }
        let Some(structure) = structure::parse(bytes) else {
            return self.fail(ReplayError::BadRecord { kind, at });
        };
        if structure.level > 0 {
            // Undoing it is what an open transaction would need.
            self.sessions.entry(le_u16(bytes, 1)).or_default().changed = true;
        }
        let limit = self.page_limit();
        for fresh in structure.fresh {
            let number = fresh.number;
            if number == 0 || number > limit {
                return self.fail(ReplayError::BadPage { page: number, at });
            }
            if self
                .dbtime_of(number)
                .is_some_and(|dbtime| dbtime >= structure.dbtime)
            {
                continue;
            }
            let header = self.db.header();
            let mut page =
                EditPage::fresh(header, number, fresh.object, fresh.flags, structure.dbtime);
            if let Some(external) = fresh.external {
                page.set_external(external);
                for (line, value) in fresh.lines.into_iter().enumerate() {
                    if !page.insert(line, 0, value) {
                        return self.fail(ReplayError::BadPage { page: number, at });
                    }
                }
            }
            // The page it replaces, if one was held, goes out of the count.
            if let Some(old) = self.pages.remove(&number) {
                self.held = self.held.saturating_sub(self.weigh(&old));
            }
            self.report.last_page = self.report.last_page.max(number);
            self.keep(number, page);
        }
        let Some(root) = structure.reheaded else {
            return;
        };
        let number = root.page;
        self.ensure(number, 0, root.dbtime_before, 0);
        let Some((mut page, held)) = self.page(number) else {
            return self.fail(ReplayError::BadPage { page: number, at });
        };
        if page.dbtime() >= structure.dbtime {
            if held {
                self.keep(number, page);
            }
        } else if page.dbtime() != root.dbtime_before {
            self.fail(ReplayError::Mismatch { page: number, at });
        } else {
            page.set_external(root.external);
            page.set_dbtime(structure.dbtime);
            self.keep(number, page);
        }
    }

    /// ExtendDB: the file has more pages from here on.
    fn extend(&mut self, bytes: &[u8], at: Lgpos, current: Option<u8>) {
        let Some((dbid, last)) = structure::extension(bytes) else {
            return self.fail(ReplayError::BadRecord { kind: 68, at });
        };
        if Some(dbid) != current || !self.applies(at) {
            return;
        }
        if last > self.page_limit() {
            return self.fail(ReplayError::Budget);
        }
        self.report.last_page = self.report.last_page.max(last);
    }

    /// Applies what a macro held if it committed; otherwise only lists it.
    fn close_macro(&mut self, records: Vec<Held>, committed: bool) {
        let weight: usize =
            MACRO_WEIGHT + records.iter().map(|h| held_weight(&h.bytes)).sum::<usize>();
        self.held = self.held.saturating_sub(weight);
        if records.iter().any(|h| h.bytes.first() == Some(&62)) {
            return self.close_split(&records, committed);
        }
        if records.iter().any(|h| h.bytes.first() == Some(&63)) {
            return self.close_merge(&records, committed);
        }
        for held in records {
            if held.bytes.first() != Some(&48) {
                self.row(&held.bytes, held.at, held.current, committed);
            } else if committed {
                self.empty_tree(&held.bytes, held.at, held.current);
            }
        }
    }

    /// A tree with nothing left to keep: its root becomes an empty leaf and the pages below
    /// it are emptied, as `ErrLGRIRedoFreeEmptyPages` and `NDSetEmptyTree` in Microsoft's
    /// Extensible-Storage-Engine do. Adapted from them: Copyright (c) Microsoft Corporation.
    /// MIT licence.
    fn empty_tree(&mut self, bytes: &[u8], at: Lgpos, current: Option<u8>) {
        if bytes.get(3).copied() != current || !self.applies(at) {
            return;
        }
        let listed = bytes.get(44..46).and_then(|cb| {
            let list = bytes.get(46..)?.get(..usize::from(le_u16(cb, 0)))?;
            (list.len() % 16 == 0).then_some(list)
        });
        let Some(list) = listed else {
            return self.fail(ReplayError::BadRecord { kind: 48, at });
        };
        let (root, dbtime, before) = (le_u32(bytes, 4), le_u64(bytes, 8), le_u64(bytes, 16));
        if self.memory.is_some() {
            for entry in list.chunks_exact(16) {
                self.forget_page(le_u32(entry, 8));
            }
            return self.forget_page(root);
        }
        let result = list
            .chunks_exact(16)
            .try_for_each(|entry| {
                let number = le_u32(entry, 8);
                let Some(mut page) = self.due(number, dbtime, le_u64(entry, 0), at)? else {
                    return Ok(());
                };
                if !merge::empty(&mut page) {
                    return Err(ReplayError::BadPage { page: number, at });
                }
                self.done(number, page, dbtime, at)
            })
            .and_then(|()| {
                let Some(mut page) = self.due(root, dbtime, before, at)? else {
                    return Ok(());
                };
                while page.len() > 0 && page.remove(page.len() - 1) {}
                page.set_flags(page.flags() & !PARENT_OF_LEAF | LEAF);
                self.done(root, page, dbtime, at)
            });
        if let Err(error) = result {
            self.fail(error);
        }
    }

    /// A macro that merges a page: its levels are redone together.
    fn close_merge(&mut self, records: &[Held], committed: bool) {
        let mut path = Vec::new();
        for held in records {
            if Some(held.bytes.get(3).copied()) != Some(held.current) {
                continue;
            }
            if held.bytes.first() != Some(&63) {
                // Undo data and the like take the usual way.
                self.row(&held.bytes, held.at, held.current, committed);
                continue;
            }
            match merge::Merge::parse(&held.bytes) {
                Some(level) => path.push(level),
                None => {
                    return self.fail(ReplayError::BadRecord {
                        kind: 63,
                        at: held.at,
                    });
                }
            }
        }
        let Some(first) = records.first() else {
            return;
        };
        if committed && self.applies(first.at) {
            if let Err(error) = self.merge(&path, first.at) {
                self.fail(error);
            }
        }
        if committed && first.bytes.get(28) != Some(&0) {
            // Undoing the merge is what an open transaction would need.
            let session = le_u16(&first.bytes, 1);
            self.sessions.entry(session).or_default().changed = true;
        }
    }

    /// A macro that splits a page: its levels and the row record it makes room for are redone
    /// together.
    fn close_split(&mut self, records: &[Held], committed: bool) {
        let mut levels = Vec::new();
        let (mut operation, mut others) = (None, Vec::new());
        for held in records {
            if Some(held.bytes.get(3).copied()) != Some(held.current) {
                continue;
            }
            match held.bytes.first() {
                Some(62) => match split::Split::parse(&held.bytes) {
                    Some(level) => levels.push(level),
                    None => {
                        return self.fail(ReplayError::BadRecord {
                            kind: 62,
                            at: held.at,
                        });
                    }
                },
                Some(29 | 31 | 33) if operation.is_none() => match RowRecord::parse(&held.bytes) {
                    Some(record) => operation = Some((split::Operation { record }, held)),
                    None => others.push(held),
                },
                _ => others.push(held),
            }
        }
        // Undo data and the like take the usual way.
        for held in others {
            self.row(&held.bytes, held.at, held.current, committed);
        }
        let (Some(first), false) = (records.first(), levels.is_empty()) else {
            return;
        };
        let before_attach = first.at <= self.db.header().attach_position;
        let mut applied = None;
        if committed && self.applies(first.at) {
            match self.split(&levels, operation.as_ref().map(|(o, _)| o), first.at) {
                Ok(done) => applied = done,
                Err(error) => self.fail(error),
            }
        }
        if committed && records.first().is_some_and(|h| h.bytes.get(28) != Some(&0)) {
            // Undoing the split is what an open transaction would need.
            let session = le_u16(&first.bytes, 1);
            self.sessions.entry(session).or_default().changed = true;
        }
        let Some((operation, held)) = operation else {
            return;
        };
        let record = operation.record;
        let transaction = (committed && record.level > 0).then(|| {
            let state = self.sessions.entry(record.session).or_default();
            state.level = state.level.max(record.level);
            state.inherited = false;
            state.changed = true;
            Transaction {
                session: record.session,
                number: state.number,
            }
        });
        if applied.is_some() {
            self.report.applied += 1;
        }
        if committed {
            self.remember(&record, applied.as_ref());
        }
        let verified = applied.is_some();
        // A split that found its pages newer than itself is in the file.
        let in_file =
            committed && !verified && !before_attach && self.failed.is_none() && !self.listing;
        self.list(
            &record,
            &held.bytes,
            held.at,
            transaction,
            applied,
            Standing {
                verified,
                in_file,
                rows: true,
                abandoned: !committed,
            },
        );
    }

    fn carried(mut self) -> Carried {
        for state in self.sessions.values_mut() {
            state.undo.clear();
            state.inherited = true;
        }
        Carried {
            sessions: self.sessions,
            trees: self.trees,
            named: self.named,
        }
    }

    fn carry(&mut self, carried: Carried) {
        self.held += carried
            .named
            .values()
            .map(|name| name.len() + 64)
            .sum::<usize>();
        self.held += carried.trees.len() * 64;
        (self.sessions, self.trees, self.named) = (carried.sessions, carried.trees, carried.named);
    }

    fn end(&mut self, session: u16, outcome: Outcome) {
        let Some(state) = self.sessions.get_mut(&session) else {
            return;
        };
        let held = state.undo.clear();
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

    fn check_budget(&mut self) {
        if self.held <= self.options.max_bytes {
            return;
        }
        if self.memory.is_some() {
            return self.drop_oldest();
        }
        self.fail(ReplayError::Budget);
        for state in self.sessions.values_mut() {
            let freed = state.undo.clear();
            self.held = self.held.saturating_sub(freed);
        }
        // Open macros are given up too. With nothing applied any more their records are only
        // listed, as records of a change that may yet have committed.
        if self.held > self.options.max_bytes && !self.macros.is_empty() {
            let mut open: Vec<Vec<Held>> = std::mem::take(&mut self.macros).into_values().collect();
            open.sort_unstable_by_key(|records| records.first().map(|held| held.at));
            for records in open {
                self.close_macro(records, true);
            }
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
        // A record that changes no page, as `UndoInfo`, carries no dbtime: all ones.
        if current.is_some() && happened && record.dbtime != u64::MAX {
            self.last_dbtime = self.last_dbtime.max(record.dbtime);
        }
        // Not a change: the data to go back to if the transaction is rolled back.
        if matches!(record.op, Op::UndoInfo { .. }) {
            if happened {
                self.kept(&record);
            }
            return;
        }
        let undone = matches!(record.op, Op::Undo { .. }).then_some(record.version);
        // Recovery skips what was logged before the database was attached.
        let before_attach = at <= self.db.header().attach_position;
        // A change that never happened is part of no transaction.
        let transaction = (happened && record.level > 0).then(|| {
            let state = self.sessions.entry(session).or_default();
            state.level = state.level.max(record.level);
            state.inherited = false;
            state.changed = true;
            Transaction {
                session,
                number: state.number,
            }
        });
        let (mut change, mut verified, mut in_file) = (None, false, false);
        let mut rows = true;
        let remembering = self.memory.is_some();
        let apply_it =
            happened && (remembering || (self.failed.is_none() && !self.listing && !before_attach));
        if apply_it {
            self.ensure_for(&record);
            match self.page(record.page) {
                // Unreadable and yet past the record: there is nothing to redo.
                None => match file_dbtime(self.db, record.page) {
                    Some(dbtime) if dbtime >= record.dbtime => {
                        in_file = true;
                        self.report.skipped += 1;
                        self.remember(&record, None);
                    }
                    _ => self.fail(ReplayError::BadPage {
                        page: record.page,
                        at,
                    }),
                },
                Some((mut page, held)) => {
                    let dbtime = page.dbtime();
                    // A page past the record may since hold something else: what the record
                    // was about is then told by the record alone.
                    if dbtime < record.dbtime {
                        rows = page.flags() & LEAF != 0 && page.flags() & SPACE_TREE == 0;
                    }
                    if dbtime >= record.dbtime {
                        in_file = true;
                        self.report.skipped += 1;
                        self.remember(&record, None);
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
                            .and_then(|s| s.undo.get(record.version))
                            .map(|e| &e.action);
                        let size = self.db.header().page_size as usize;
                        match apply(&mut page, &record, saved, size) {
                            Ok(applied) if page.to_bytes().is_some() => {
                                page.set_dbtime(record.dbtime);
                                if writes_data(&record.op) && page.known(record.line) {
                                    page.stamp(record.line, at);
                                }
                                self.remember(&record, Some(&applied));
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
        // What a rollback has taken back is not taken back again, wherever the logs end.
        if let (Some(version), true) = (undone, happened) {
            if let Some(state) = self.sessions.get_mut(&session) {
                let freed = state.undo.forget(version);
                self.held = self.held.saturating_sub(freed);
            }
        }
        self.list(
            &record,
            bytes,
            at,
            transaction,
            change,
            Standing {
                verified,
                in_file,
                rows,
                abandoned: !happened,
            },
        );
    }

    /// Hands the change a row record makes to whoever listens, unless it is not one of rows.
    fn list(
        &mut self,
        record: &RowRecord<'_>,
        bytes: &[u8],
        at: Lgpos,
        transaction: Option<Transaction>,
        change: Option<Applied>,
        standing: Standing,
    ) {
        let Standing {
            verified,
            in_file,
            rows,
            abandoned,
        } = standing;
        let Some(kind) = change_kind(&record.op) else {
            return;
        };
        if !rows || record.space {
            return;
        }
        let mut change = change.unwrap_or_else(|| unverified(record));
        if self.memory.is_some() {
            return self.note(record.page, at, &change);
        }
        // What the page did not give, an earlier record may.
        let mut before_from = None;
        if let Some(found) = self.told.iter().find(|found| found.at == at) {
            if change.before.is_none() && found.before.is_some() {
                (change.before, before_from) = (found.before.clone(), found.from);
            }
            if change.replaced.is_none() && found.replaced.is_some() {
                (change.replaced, before_from) = (found.replaced.clone(), found.from);
            }
        }
        // A row of a change that was given up names nothing.
        if record.tree == CATALOG_ROOT_PAGE && !abandoned {
            self.learn(change.after.as_deref());
        }
        let (table, long_value) = self.table_of(record.tree, record.object);
        let unsettled = self.unsettled;
        (self.events)(Event::Change(Box::new(Change {
            carved: false,
            run: None,
            unsettled,
            at,
            transaction,
            kind,
            table,
            long_value,
            object: record.object,
            page: record.page,
            key: change.key,
            before: change.before,
            before_from,
            before_attach: at <= self.db.header().attach_position,
            after: change.after,
            version: (record.versioned || matches!(record.op, Op::Undo { .. }))
                .then_some(record.version),
            overwritten: change.replaced,
            reused: reuses(&record.op),
            takes_back: taken_back(&record.op),
            verified,
            in_file,
            abandoned,
            record: bytes.to_vec(),
        })));
    }

    /// Takes note of the tree a new catalog row defines.
    fn learn(&mut self, row: Option<&[u8]>) {
        // Past the budget there is no room for more names.
        if self.held > self.options.max_bytes {
            return;
        }
        let held = match row.and_then(catalog::defined) {
            Some(Defined::Table { id, name }) => {
                self.trees.insert(id, (id, false));
                let held = name.len() + 64;
                self.named.insert(id, name);
                held
            }
            Some(Defined::LongValues { table, object }) => {
                self.trees.insert(object, (table, true));
                64
            }
            None => return,
        };
        self.held += held;
        self.check_budget();
    }

    /// The table whose rows or long values the tree rooted at `root`, of `object`, holds.
    /// What the logs define comes before the catalog on disk, which may be older.
    fn table_of(&self, root: u32, object: u32) -> (Option<String>, bool) {
        let tables = &self.db.catalog().tables;
        if let Some(&(id, long_value)) = self.trees.get(&object) {
            let name = self.named.get(&id).cloned().or_else(|| {
                let table = tables.iter().find(|t| t.table_id == id);
                table.map(|t| t.name.clone())
            });
            return (name, long_value);
        }
        let tree = Some(root);
        // A table's root page may since be another tree's. The catalog does not keep the
        // object id of a long-value tree, so for one the root page is all there is.
        let table = tables
            .iter()
            .find(|t| (Some(t.fdp_page) == tree && t.table_id == object) || t.lv_fdp_page == tree);
        let long_value = table.is_some_and(|t| t.lv_fdp_page == tree);
        (table.map(|t| t.name.clone()), long_value)
    }

    fn page(&mut self, number: u32) -> Option<(EditPage, bool)> {
        if let Some(page) = self.pages.remove(&number) {
            self.held = self.held.saturating_sub(self.weigh(&page));
            return Some((page, true));
        }
        if self.memory.is_some() {
            return None;
        }
        load(self.db, number).map(|page| (page, false))
    }

    fn keep(&mut self, number: u32, page: EditPage) {
        if self.failed.is_none() {
            self.last_dbtime = self.last_dbtime.max(page.dbtime());
            self.held += self.weigh(&page);
            self.pages.insert(number, page);
            self.check(number);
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
        self.undo();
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
        let base = self.db.shared_reader();
        let grown = (self.report.last_page as usize + 2).saturating_mul(header.page_size as usize);
        let reader = Arc::new(Overlay {
            size: base.total_size().max(grown),
            base,
            pages,
        });
        let db = EseDb::from_shared(reader).map_err(|e| ReplayError::Open(e.to_string()))?;
        Ok((db, self.report))
    }
}

/// The file with the replayed pages in place of its own.
struct Overlay {
    base: Arc<dyn PageReader>,
    /// By offset in the file.
    pages: BTreeMap<usize, Vec<u8>>,
    /// The file's length once grown.
    size: usize,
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
        match self.base.read_page(offset, size) {
            // Past the file's end but within what it grew to: nothing was written there.
            Err(_) if offset.checked_add(size).is_some_and(|end| end <= self.size) => {
                Ok(Cow::Owned(vec![0; size]))
            }
            read => read,
        }
    }

    fn total_size(&self) -> usize {
        self.size
    }
}

#[cfg(test)]
pub(crate) mod tst {
    use super::*;
    use crate::ese::column::ColumnType;
    use crate::fixtures::logs::LogBuilder;
    use crate::fixtures::{
        CATALOG_PAGE, EseDbBuilder, FIRST_TABLE_ID, FIRST_TABLE_PAGE, PAGE_SIZE, Record,
        TableBuilder, msys_objects_columns,
    };

    pub(crate) const DBID: u8 = 1;
    pub(crate) const PAGE: u32 = FIRST_TABLE_PAGE;
    pub(crate) const SIGNATURE: [u8; 28] = [7; 28];
    pub(crate) const SESSION: u16 = 9;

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
        out[40..44].copy_from_slice(&FIRST_TABLE_ID.to_le_bytes());
        out.extend(r.body);
        out
    }

    pub(crate) fn words(values: &[usize]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|&v| (v as u16).to_le_bytes())
            .collect()
    }

    /// A row of the table: its id and name.
    pub(crate) fn data(id: i32, name: &str) -> Vec<u8> {
        let columns = database(5).catalog().table("T").unwrap().columns.clone();
        Record::new()
            .long(1, id)
            .variable(128, name.as_bytes().to_vec())
            .encode(&columns)
            .unwrap()
    }

    pub(crate) fn insert(line: u16, before: u64, id: i32, name: &str) -> Vec<u8> {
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

    pub(crate) fn replace(line: u16, before: u64, version: u32, id: i32, name: &str) -> Vec<u8> {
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

    pub(crate) fn on_line(kind: u8, line: u16, before: u64) -> Vec<u8> {
        row(Rec {
            kind,
            before,
            after: before + 1,
            line,
            ..Rec::default()
        })
    }

    pub(crate) fn begin() -> Vec<u8> {
        [&[5u8][..], &SESSION.to_le_bytes(), &[0x10]].concat()
    }

    pub(crate) fn commit() -> Vec<u8> {
        [&[6u8][..], &SESSION.to_le_bytes(), &[0]].concat()
    }

    pub(crate) fn commit_to(level: u8) -> Vec<u8> {
        [&[6u8][..], &SESSION.to_le_bytes(), &[level]].concat()
    }

    pub(crate) fn rollback() -> Vec<u8> {
        [&[7u8][..], &SESSION.to_le_bytes(), &[1]].concat()
    }

    /// A table with the rows 1 "one" and 2 "two", its page at `dbtime`, requiring generation 1.
    pub(crate) fn database(dbtime: u64) -> EseDb {
        database_with(dbtime, |_| {})
    }

    pub(crate) fn database_with(dbtime: u64, change: impl FnOnce(&mut Vec<u8>)) -> EseDb {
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

    pub(crate) fn files(records: &[Vec<u8>], sectors: u16) -> Vec<Vec<u8>> {
        let mut log = LogBuilder::new(1, sectors);
        log.attach(DBID, SIGNATURE);
        for r in records {
            log.record(r);
        }
        log.build()
    }

    pub(crate) fn names(db: &EseDb) -> Vec<String> {
        db.rows("T")
            .unwrap()
            .map(|row| row.get_str("Name").unwrap())
            .collect()
    }

    pub(crate) type Outcomes = (Result<(EseDb, Report), ReplayError>, Vec<Event>);

    pub(crate) fn run_files(
        name: &str,
        files: Vec<Vec<u8>>,
        db: &EseDb,
        max_bytes: usize,
    ) -> Outcomes {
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

    pub(crate) fn run(name: &str, records: &[Vec<u8>]) -> Outcomes {
        run_files(name, files(records, 4), &database(5), 1 << 20)
    }

    pub(crate) fn changes(events: &[Event]) -> Vec<&Change> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::Change(c) => Some(c.as_ref()),
                Event::End { .. } | Event::Gap { .. } => None,
            })
            .collect()
    }

    pub(crate) fn outcomes(events: &[Event]) -> Vec<Outcome> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::End { outcome, .. } => Some(*outcome),
                Event::Change(_) | Event::Gap { .. } => None,
            })
            .collect()
    }

    pub(crate) fn error(outcome: &Outcomes) -> ReplayError {
        outcome.0.as_ref().err().cloned().expect("replay refused")
    }

    #[test]
    fn row_changes_show_in_the_replayed_database_only() {
        let original = database(5);
        let records = [
            begin(),
            insert(2, 5, 3, "three"),
            replace(0, 6, 2, 1, "uno"),
            versioned(32, 1, 7, 3),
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
    fn a_transaction_never_ended_is_undone() {
        let records = [
            begin(),
            insert(2, 5, 3, "three"),
            replace(0, 6, 2, 1, "uno"),
            row(Rec {
                kind: 32,
                before: 7,
                after: 8,
                line: 1,
                version: 3,
                ..Rec::default()
            }),
        ];
        let (result, events) = run("open", &records);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two"]);
        assert_eq!(outcomes(&events), [Outcome::Unfinished]);
        let undone: Vec<_> = report.undone.iter().map(|u| u.kind).collect();
        assert_eq!(
            undone,
            [
                ChangeKind::Deleted,
                ChangeKind::Updated,
                ChangeKind::Inserted
            ]
        );
        // Each node undone takes the next dbtime after the last in the logs.
        assert_eq!(shape(&replayed, PAGE).2, 8 + 3);
    }

    /// What a page flushed with an open change leaves in the logs: the data it replaced.
    pub(crate) fn undo_info_for(line: usize, version: u32, before: &[u8]) -> Vec<u8> {
        let db = database(5);
        let page = super::load(&db, PAGE).unwrap();
        let key = super::node_key(&page, page.line(line).unwrap()).unwrap();
        let mut body = words(&[key.len(), 0, 2, 0, 0, before.len()]);
        body.extend(key);
        body.extend_from_slice(before);
        row(Rec {
            kind: 36,
            // Such a record carries no dbtime.
            before: u64::MAX,
            after: u64::MAX,
            line: line as u16,
            version,
            body,
            ..Rec::default()
        })
    }

    #[test]
    fn a_change_the_file_holds_is_undone_from_the_data_the_logs_kept() {
        // The file already holds "uno", never committed.
        let db = database_with(9, |_| {});
        let records = [
            begin(),
            replace(0, 5, 2, 1, "one"),
            undo_info_for(0, 2, &data(1, "eins")),
        ];
        let (result, _) = run_files("flushed", files(&records, 4), &db, 1 << 20);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["eins", "two"]);
        assert_eq!(report.undone.len(), 1);
        assert_eq!(shape(&replayed, PAGE).2, 6 + 1);
    }

    #[test]
    fn a_change_the_file_holds_without_that_data_refuses() {
        let records = [begin(), replace(0, 5, 2, 1, "one")];
        let (result, _) = run_files("lost", files(&records, 4), &database(9), 1 << 20);
        assert!(matches!(result, Err(ReplayError::Undo { .. })));
    }

    #[test]
    fn what_the_logs_keep_after_a_commit_undoes_nothing() {
        let records = [
            begin(),
            replace(0, 5, 2, 1, "uno"),
            commit(),
            undo_info_for(0, 2, &data(1, "one")),
        ];
        let (result, _) = run("committed-first", &records);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["uno", "two"]);
        assert!(report.undone.is_empty());
    }

    #[test]
    fn a_change_never_finished_takes_no_dbtime() {
        let records = [
            begin(),
            insert(2, 5, 3, "three"),
            macro_mark(11, 40),
            insert(3, 39, 4, "four"),
        ];
        let (result, _) = run("cut-macro", &records);
        let (replayed, report) = result.unwrap();
        assert_eq!(report.undone.len(), 1);
        assert_eq!(shape(&replayed, PAGE).2, 6 + 1);
    }

    #[test]
    fn a_new_page_nothing_is_put_in_has_no_entries() {
        let (result, _) = run(
            "bare",
            &[
                extend(120),
                begin(),
                new_page(100, shape(&database(5), PAGE).1, 9),
                commit(),
            ],
        );
        let (replayed, _) = result.unwrap();
        assert_eq!(tag_count(&replayed, 100), 0);
    }

    #[test]
    fn open_versions_past_the_budget_refuse() {
        let records = std::iter::once(begin()).chain((0..100u32).map(|version| {
            row(Rec {
                kind: 32,
                version,
                ..Rec::default()
            })
        }));
        let (held, _) = held_after(records, 4_000);
        assert_eq!(held, 0);
    }

    #[test]
    fn only_the_level_rolled_back_is_forgotten() {
        let records = [
            begin(),
            replace(0, 5, 2, 1, "uno"),
            begin(),
            row(Rec {
                kind: 32,
                before: 6,
                after: 7,
                line: 1,
                level: 2,
                version: 3,
                ..Rec::default()
            }),
            undo(1, 7, 3, 3, &key_of(1)),
            rollback(),
        ];
        let (result, _) = run("nested", &records);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two"]);
        assert_eq!(report.undone.len(), 1);
    }

    #[test]
    fn a_node_that_cannot_be_found_refuses_though_its_leaf_leads_to_itself() {
        let db = database_with(9, |bytes| {
            let next = (PAGE as usize + 1) * PAGE_SIZE + 20;
            bytes[next..next + 4].copy_from_slice(&PAGE.to_le_bytes());
        });
        let mut body = words(&[1, 0, 3, 0, 0, 0]);
        body.push(0xFF);
        let kept = row(Rec {
            kind: 36,
            before: u64::MAX,
            after: u64::MAX,
            version: 2,
            body,
            ..Rec::default()
        });
        let records = [begin(), replace(0, 5, 2, 1, "uno"), kept];
        let mut deleted = records.to_vec();
        deleted[1] = row(Rec {
            kind: 32,
            version: 2,
            ..Rec::default()
        });
        let (result, _) = run_files("cycle", files(&deleted, 4), &db, 1 << 20);
        assert!(matches!(result, Err(ReplayError::Undo { .. })));
    }

    /// A record on a line of the leaf, with its own version number.
    pub(crate) fn versioned(kind: u8, line: u16, before: u64, version: u32) -> Vec<u8> {
        row(Rec {
            kind,
            before,
            after: before + 1,
            line,
            version,
            ..Rec::default()
        })
    }

    #[test]
    fn what_a_rollback_already_undid_is_not_undone_again() {
        // The logs end between the Undo record and the Rollback.
        let records = [
            begin(),
            replace(0, 5, 2, 1, "uno"),
            undo(0, 6, 2, 2, &key_of(0)),
        ];
        let (result, _) = run("mid-rollback", &records);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two"]);
        assert!(report.undone.is_empty());
        assert_eq!(shape(&replayed, PAGE).2, 7);
    }

    #[test]
    fn two_changes_under_one_version_number_refuse() {
        let records = [begin(), insert(2, 5, 3, "three"), insert(3, 6, 4, "four")];
        let (result, _) = run("same-version", &records);
        assert!(matches!(result, Err(ReplayError::Undo { .. })));
    }

    #[test]
    fn an_insert_over_a_committed_delete_says_it_reused_the_node() {
        let key = key_of(0);
        let old = data(1, "one");
        let mut body = words(&[key.len(), old.len()]);
        body.extend_from_slice(&key);
        body.extend(old);
        let again = row(Rec {
            kind: 30,
            before: 6,
            after: 7,
            version: 9,
            body,
            ..Rec::default()
        });
        let records = [begin(), versioned(32, 0, 5, 3), commit(), begin(), again];
        let (result, _) = run("reused", &records);
        let (_, report) = result.unwrap();
        assert!(report.undone[0].reused);
    }

    #[test]
    fn an_open_delete_finds_its_node_among_nodes_of_one_key() {
        // Both nodes of the page under one key, told apart by their data.
        let db = database_with(5, |bytes| give_line_one_the_key_of_line_zero(bytes));
        let records = [begin(), versioned(32, 1, 5, 3)];
        let (result, _) = run_files("repeated", files(&records, 4), &db, 1 << 20);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed).len(), 2);
        assert_eq!(report.undone.len(), 1);
    }

    #[test]
    fn another_databases_macro_gives_no_dbtime() {
        let records = [
            begin(),
            insert(2, 5, 3, "three"),
            macro_mark(11, 1000),
            macro_mark(12, 1000),
        ];
        let (result, _) = run("other-macro", &records);
        assert_eq!(shape(&result.unwrap().0, PAGE).2, 6 + 1);
    }

    #[test]
    fn nested_levels_cost_no_walk_over_what_is_open() {
        let db = database(5);
        let mut ignore = |_: Event| {};
        let options = Options { max_bytes: 1 << 26 };
        let mut replay = Replay::new(&db, options, &mut ignore, false);
        let at = Lgpos {
            generation: u32::MAX,
            sector: 0,
            byte: 0,
        };
        replay.record(&begin(), at, Some(DBID));
        for version in 0..40_000 {
            replay.record(&versioned(32, 0, 5, version), at, Some(DBID));
        }
        let started = std::time::Instant::now();
        for _ in 0..40_000 {
            replay.record(&begin(), at, Some(DBID));
            replay.record(&commit_to(1), at, Some(DBID));
        }
        assert!(started.elapsed().as_secs() < 3, "{:?}", started.elapsed());
    }

    pub(crate) fn give_line_one_the_key_of_line_zero(bytes: &mut [u8]) {
        let node = [4u8, 0, 0, 0, 0, 1, 1, 128];
        let at = bytes.windows(node.len()).position(|w| w == node).unwrap();
        bytes[at + 5] = 0;
    }

    pub(crate) fn tag_count(db: &EseDb, number: u32) -> u16 {
        let header = db.header();
        let offset = header.page_to_file_offset(u64::from(number)).unwrap() as usize;
        let size = header.page_size as usize;
        let page = db.reader().read_page(offset, size).unwrap();
        crate::ese::log::record::le_u16(&page, 34) & 0x0FFF
    }

    #[test]
    fn a_row_moved_by_a_split_is_still_undone() {
        // The vertical split with its transaction left open.
        let mut records = grow_down();
        assert_eq!(records.pop(), Some(commit()));
        let (result, _) = run("moved", &records);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two"]);
        assert_eq!(
            report.undone.iter().map(|u| u.page).collect::<Vec<_>>(),
            [100]
        );
    }

    /// The record that undoes, on `line`, the change that left `version`.
    pub(crate) fn undo(line: u16, before: u64, version: u32, oper: usize, key: &[u8]) -> Vec<u8> {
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
    pub(crate) fn macro_mark(kind: u8, dbtime: u64) -> Vec<u8> {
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
        assert!(changes(&events)[0].verified && !changes(&events)[0].abandoned);
    }

    #[test]
    fn a_macro_given_up_or_never_ended_changes_nothing() {
        for (name, end) in [("aborted", Some(macro_mark(13, 6))), ("cut", None)] {
            let mut records = vec![begin(), macro_mark(11, 6), insert(2, 5, 3, "three")];
            records.extend(end);
            records.push(commit());
            let (result, events) = run(name, &records);
            assert_eq!(names(&result.unwrap().0), ["one", "two"], "{name}");
            // What it would have done is still listed, and marked as never done.
            let changes = changes(&events);
            assert_eq!(changes.len(), 1, "{name}");
            assert!(changes[0].abandoned, "{name}");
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

    /// The fixed part a structural record starts with: who, which page, and its dbtimes.
    pub(crate) fn page_head(kind: u8, len: usize, page: u32, after: u64, before: u64) -> Vec<u8> {
        let mut out = vec![0u8; len];
        out[0] = kind;
        out[1..3].copy_from_slice(&SESSION.to_le_bytes());
        out[3] = DBID;
        out[4..8].copy_from_slice(&page.to_le_bytes());
        out[8..16].copy_from_slice(&after.to_le_bytes());
        out[16..24].copy_from_slice(&before.to_le_bytes());
        out[31] = 0x04; // unique keys
        out
    }

    pub(crate) fn put(record: &mut [u8], at: usize, values: &[u32]) {
        for (i, value) in values.iter().enumerate() {
            record[at + i * 4..at + i * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
    }

    pub(crate) fn new_page(page: u32, objid: u32, dbtime: u64) -> Vec<u8> {
        let mut out = vec![95u8, 0, 0, DBID];
        out.extend(page.to_le_bytes());
        out.extend(objid.to_le_bytes());
        out.extend(dbtime.to_le_bytes());
        out
    }

    pub(crate) fn extend(last: u32) -> Vec<u8> {
        let mut out = vec![68u8, 5, 0, 0, 0, DBID];
        out.extend(last.to_le_bytes());
        out
    }

    /// What the replayed page holds: flags, owner, dbtime, external header and lines.
    pub(crate) type Shape = (u32, u32, u64, Vec<u8>, Vec<Vec<u8>>);

    pub(crate) fn shape(db: &EseDb, page: u32) -> Shape {
        let bytes = db.page_bytes(page).unwrap();
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let dbtime = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let parsed = crate::ese::page::Page::new(Cow::Borrowed(&bytes), page, db.header()).unwrap();
        let tags: Vec<Vec<u8>> = (0..parsed.tags.len())
            .map(|n| parsed.get_tag(n).unwrap().data.to_vec())
            .collect();
        let external = tags.first().cloned().unwrap_or_default();
        let lines = tags.into_iter().skip(1).collect();
        (u32_at(36), u32_at(24), dbtime, external, lines)
    }

    pub(crate) fn space_header(primary: u32, parent: u32, flags: u8, last: [u8; 4]) -> Vec<u8> {
        let mut out = [primary.to_le_bytes(), parent.to_le_bytes()].concat();
        out.extend([flags, 0, 0, 0]);
        out.extend(last);
        out
    }

    /// A node of a space tree: the extent's last page, and how many it has.
    pub(crate) fn extent(last: u32, pages: u32) -> Vec<u8> {
        [
            &4u16.to_le_bytes()[..],
            &last.to_be_bytes(),
            &pages.to_le_bytes(),
        ]
        .concat()
    }

    pub(crate) const NEW: u32 = 0x0800;
    pub(crate) const ROOT_LEAF: u32 = 0x0003;
    pub(crate) const SPACE_ROOT: u32 = 0x0023;

    #[test]
    fn a_new_page_past_the_end_of_the_file_is_built() {
        let records = [extend(120), new_page(100, 33, 50)];
        let (result, events) = run("newpage", &records);
        let (replayed, report) = result.unwrap();
        assert_eq!(report.last_page, 120);
        assert_eq!(report.pages_changed, [100]);
        let (flags, objid, dbtime, ..) = shape(&replayed, 100);
        assert_eq!((flags, objid, dbtime), (NEW | 0x2_0000, 33, 50));
        // A page in between is as a grown file has it.
        assert!(replayed.page_bytes(90).unwrap().iter().all(|&b| b == 0));
        assert!(events.is_empty());
    }

    #[test]
    fn the_file_grows_no_further_than_the_budget() {
        let (result, _) = run("grow", &[extend(u32::MAX - 2)]);
        assert_eq!(result.err(), Some(ReplayError::Budget));
        let outcome = run("far", &[new_page(u32::MAX - 2, 1, 50)]);
        assert!(matches!(error(&outcome), ReplayError::BadPage { .. }));
    }

    #[test]
    fn a_small_tree_has_its_space_in_its_root() {
        let mut create = page_head(25, 48, 100, 50, 0);
        put(&mut create, 32, &[33, 1, 5, 0x0080]);
        let (result, _) = run("single", &[extend(120), create]);
        let (replayed, _) = result.unwrap();
        let (flags, objid, dbtime, external, lines) = shape(&replayed, 100);
        assert_eq!((flags, objid, dbtime), (NEW | ROOT_LEAF | 0x0080, 33, 50));
        // Four of the five pages are free: bits 0 to 3, the highest page first.
        assert_eq!(external, space_header(5, 1, 0, [0, 0, 0, 0x0F]));
        assert!(lines.is_empty());
    }

    #[test]
    fn a_large_tree_has_two_space_trees() {
        let mut create = page_head(24, 56, 100, 50, 0);
        put(&mut create, 32, &[33, 101, 102, 1, 40, 0]);
        create[31] = 0;
        let (result, _) = run("multiple", &[extend(160), create]);
        let (replayed, report) = result.unwrap();
        assert_eq!(report.pages_changed, [100, 101, 102]);
        let (flags, _, _, external, _) = shape(&replayed, 100);
        assert_eq!(flags, NEW | ROOT_LEAF);
        // More than one extent, keys that repeat, and where the owned extents start.
        assert_eq!(external, space_header(40, 1, 0x03, 101u32.to_le_bytes()));
        for (page, pages) in [(101, 40), (102, 37)] {
            let (flags, objid, dbtime, external, lines) = shape(&replayed, page);
            assert_eq!((flags, objid, dbtime), (NEW | SPACE_ROOT, 33, 50));
            assert_eq!(external, [0; 16]);
            assert_eq!(lines, [extent(139, pages)]);
        }
    }

    #[test]
    fn a_tree_outgrowing_its_root_moves_its_space_out() {
        let mut create = page_head(25, 48, 100, 50, 0);
        put(&mut create, 32, &[33, 1, 5, 0]);
        let mut convert = page_head(58, 68, 100, 60, 50);
        // Root, the two new trees, parent, the new extent's first page, both sizes, the
        // free pages of the old extent (102 and 101) and the root's flags.
        put(
            &mut convert,
            32,
            &[33, 105, 106, 1, 105, 5, 8, 0b0011, 0x0003],
        );
        let (result, _) = run("convert", &[extend(120), create, convert]);
        let (replayed, _) = result.unwrap();
        let (_, _, dbtime, external, _) = shape(&replayed, 100);
        assert_eq!(dbtime, 60);
        assert_eq!(external, space_header(5, 1, 0x01, 105u32.to_le_bytes()));
        // Owned: the first extent (100..=104) and the new one (105..=112).
        assert_eq!(shape(&replayed, 105).4, [extent(104, 5), extent(112, 8)]);
        // Free: two pages of the first, and the new one but for its two tree roots.
        assert_eq!(shape(&replayed, 106).4, [extent(102, 2), extent(112, 6)]);
    }

    #[test]
    fn a_database_created_in_the_logs_is_not_refused() {
        let mut create = vec![0u8; 43];
        create[0] = 14;
        create[3] = DBID;
        create[12..40].copy_from_slice(&SIGNATURE);
        let (result, _) = run("createdb", &[create, new_page(PAGE, 33, 4)]);
        assert_eq!(names(&result.unwrap().0), ["one", "two"]);
    }

    #[test]
    fn a_page_the_file_holds_newer_is_left_alone() {
        let records = [new_page(PAGE, 33, 4)];
        let (result, _) = run("held", &records);
        let (replayed, report) = result.unwrap();
        assert!(report.pages_changed.is_empty());
        assert_eq!(names(&replayed), ["one", "two"]);
    }

    /// A Split2 record. `pages` are the page split, the new one, its right neighbour and the
    /// parent; `lines` are the operation's line, the first line that moves and the line count.
    pub(crate) struct Split {
        pages: [u32; 4],
        dbtimes: (u64, u64),
        kind: u8,
        oper: u8,
        lines: [u16; 3],
        flags: [u32; 2],
        prefix_lines: [i32; 2],
        separator: Vec<u8>,
        prefix_new: Vec<u8>,
    }

    impl Default for Split {
        fn default() -> Self {
            Self {
                pages: [PAGE, 0, 0, 0],
                dbtimes: (5, 6),
                kind: 1,
                oper: 0,
                lines: [0; 3],
                flags: [0; 2],
                prefix_lines: [-1; 2],
                separator: Vec::new(),
                prefix_new: Vec::new(),
            }
        }
    }

    pub(crate) fn split(s: Split) -> Vec<u8> {
        let [page, new, right, parent] = s.pages;
        let (before, after) = s.dbtimes;
        let mut out = page_head(62, 110, page, after, before);
        out[28] = 1;
        put(&mut out, 32, &[new, right]);
        put(&mut out, 48, &[parent]);
        // The tree and the object the fixture's table is.
        put(&mut out, 60, &[PAGE, shape(&database(5), PAGE).1]);
        out[68] = s.kind;
        out[69] = s.oper;
        for (at, value) in [70, 72, 74].into_iter().zip(s.lines) {
            out[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        put(&mut out, 76, &s.flags);
        put(&mut out, 88, &s.prefix_lines.map(|line| line as u32));
        out[98..100].copy_from_slice(&(s.prefix_new.len() as u16).to_le_bytes());
        out[100..102].copy_from_slice(&(s.separator.len() as u16).to_le_bytes());
        out.extend(s.separator);
        out.extend(s.prefix_new);
        out
    }

    /// The root of the table gets the space header every real root has, then moves its two
    /// rows and a third down into page 100. The split is at dbtime 7.
    pub(crate) fn grow_down() -> Vec<Vec<u8>> {
        let root = shape(&database(5), PAGE).0;
        let header = space_header(1, 1, 0, [0; 4]);
        let mut body = words(&[header.len()]);
        body.extend(header);
        vec![
            extend(120),
            begin(),
            row(Rec {
                kind: 38,
                body,
                ..Rec::default()
            }),
            macro_mark(11, 7),
            split(Split {
                pages: [PAGE, 100, 0, 0],
                dbtimes: (6, 7),
                kind: 0,
                oper: 1,
                lines: [2, 0, 3],
                // The new leaf, and the root that stays above it.
                flags: [root & !0x0001, root & !0x0002],
                ..Split::default()
            }),
            insert(2, 6, 3, "three"),
            macro_mark(12, 7),
            commit(),
        ]
    }

    #[test]
    fn a_root_that_splits_keeps_its_rows_one_level_down() {
        let (result, events) = run("vertical", &grow_down());
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two", "three"]);
        assert_eq!(report.pages_changed, [PAGE, 100]);
        // One node with no key, naming the new page.
        let (flags, _, dbtime, _, lines) = shape(&replayed, PAGE);
        assert_eq!((flags & 0x0002, dbtime), (0, 7));
        assert_eq!(lines, [[&[0u8, 0][..], &100u32.to_le_bytes()].concat()]);
        assert_eq!(shape(&replayed, 100).4.len(), 3);
        let changes = changes(&events);
        assert_eq!(changes.len(), 1);
        assert!(changes[0].verified && changes[0].kind == ChangeKind::Inserted);
    }

    /// A root over two leaves: 100 with two rows, 101 with two, split at dbtime 9.
    pub(crate) fn two_leaves() -> Vec<Vec<u8>> {
        let third = [0x7F, 3];
        let mut records = grow_down();
        records.extend([
            begin(),
            macro_mark(11, 9),
            // The level above only gets the separator.
            split(Split {
                pages: [PAGE, 0, 0, 0],
                dbtimes: (7, 9),
                ..Split::default()
            }),
            split(Split {
                pages: [100, 101, 0, PAGE],
                dbtimes: (7, 9),
                oper: 1,
                lines: [3, 2, 4],
                flags: [shape(&database(5), PAGE).0 & !0x0001; 2],
                separator: third.to_vec(),
                ..Split::default()
            }),
            row(Rec {
                page: 100,
                before: 7,
                after: 9,
                line: 3,
                body: {
                    let (key, data) = ([0x7F, 4], data(4, "four"));
                    let mut body = words(&[key.len(), 0, data.len()]);
                    body.extend(key);
                    body.extend(data);
                    body
                },
                ..Rec::default()
            }),
            macro_mark(12, 9),
            commit(),
        ]);
        records
    }

    #[test]
    fn a_leaf_splits_to_the_right_and_its_parent_learns_of_it() {
        let third = [0x7F, 3];
        let records = two_leaves();
        let (result, _) = run("right", &records);
        let (replayed, report) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two", "three", "four"]);
        assert_eq!(report.pages_changed, [PAGE, 100, 101]);
        let links = |page| {
            let bytes = replayed.page_bytes(page).unwrap();
            [16, 20].map(|at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()))
        };
        assert_eq!((links(100), links(101)), ([0, 101], [100, 0]));
        assert_eq!(shape(&replayed, 100).4.len(), 2);
        // The separator leads to the old page, what was there before it to the new one.
        let node = |key: &[u8], page: u32| {
            [
                &(key.len() as u16).to_le_bytes()[..],
                key,
                &page.to_le_bytes(),
            ]
            .concat()
        };
        assert_eq!(
            shape(&replayed, PAGE).4,
            [node(&third, 100), node(&[], 101)]
        );
    }

    #[test]
    fn a_split_that_does_not_fit_its_page_refuses() {
        let mut records = grow_down();
        // Says five lines where the page and the operation give three.
        records[4][74] = 5;
        let outcome = run("misfit", &records);
        assert!(matches!(
            error(&outcome),
            ReplayError::BadPage { page: PAGE, .. }
        ));
    }

    /// The table's page as it was, its free space cut out as a record stores it.
    pub(crate) fn image_of_the_root() -> Vec<u8> {
        let page = database(5).page_bytes(PAGE).unwrap().into_owned();
        let tags = usize::from(u16::from_le_bytes([page[34], page[35]]) & 0x0FFF);
        let used = usize::from(u16::from_le_bytes([page[32], page[33]]));
        [&page[..40 + used], &page[PAGE_SIZE - tags * 4..]].concat()
    }

    /// A split of the root at dbtime 7 whose file page is already past it.
    pub(crate) fn late_split(kind: u8, lines: [u16; 3], image: &[u8]) -> Vec<Vec<u8>> {
        let leaf = shape(&database(5), PAGE).0 & !0x0001;
        let mut record = split(Split {
            pages: [PAGE, 100, 0, 0],
            dbtimes: (6, 7),
            kind,
            oper: 1,
            lines,
            flags: [leaf; 2],
            ..Split::default()
        });
        record[102] = 0x01; // dehydrated
        put(&mut record, 106, &[image.len() as u32]);
        record.extend(image);
        vec![
            extend(120),
            begin(),
            macro_mark(11, 7),
            record,
            insert(2, 6, 3, "three"),
            macro_mark(12, 7),
            commit(),
        ]
    }

    #[test]
    fn a_new_page_is_built_from_the_image_of_a_page_already_past_the_split() {
        let records = late_split(0, [2, 0, 3], &image_of_the_root());
        let (result, events) = run_files("image", files(&records, 8), &database(9), 1 << 20);
        let (replayed, report) = result.unwrap();
        assert_eq!(report.pages_changed, [100]);
        assert_eq!(shape(&replayed, 100).4.len(), 3);
        // The insert went to the new page, which the file did not have: it is made here.
        let changes = changes(&events);
        assert!(changes[0].verified && !changes[0].in_file);
    }

    #[test]
    fn a_page_appended_needs_nothing_from_the_page_split() {
        let records = late_split(2, [2, 2, 3], &[]);
        let (result, _) = run_files("append", files(&records, 8), &database(9), 1 << 20);
        let (replayed, _) = result.unwrap();
        let lines = shape(&replayed, 100).4;
        assert_eq!(lines.len(), 1);
        assert!(lines[0].ends_with(&data(3, "three")));
        // Without the image, a split that moves lines cannot be redone.
        let records = late_split(1, [2, 1, 3], &[]);
        let outcome = run_files("no-image", files(&records, 8), &database(9), 1 << 20);
        assert!(matches!(error(&outcome), ReplayError::BadPage { .. }));
    }

    #[test]
    fn a_split_begun_before_the_logs_read_is_skipped_if_the_file_has_it() {
        let record = split(Split {
            pages: [PAGE, 0, 0, 0],
            dbtimes: (6, 7),
            ..Split::default()
        });
        let records = [record];
        let (result, _) = run_files("orphan", files(&records, 8), &database(9), 1 << 20);
        assert!(result.unwrap().1.pages_changed.is_empty());
        let outcome = run_files("orphan-due", files(&records, 8), &database(5), 1 << 20);
        assert!(matches!(
            error(&outcome),
            ReplayError::Mismatch { page: PAGE, .. }
        ));
    }

    #[test]
    fn a_row_record_for_a_page_the_file_holds_newer_needs_no_page_to_read() {
        // A tag count no page can hold.
        let db = database_with(9, |bytes| {
            let at = (PAGE as usize + 1) * PAGE_SIZE + 34;
            bytes[at..at + 2].copy_from_slice(&0x0FFFu16.to_le_bytes());
        });
        let records = [begin(), insert(2, 5, 3, "three"), commit()];
        let (result, events) = run_files("unread", files(&records, 4), &db, 1 << 20);
        assert_eq!(result.unwrap().1.skipped, 1);
        assert!(changes(&events)[0].in_file);
    }

    #[test]
    fn a_split_skips_a_page_it_cannot_read_and_that_is_past_it() {
        let records = late_split(0, [2, 0, 3], &image_of_the_root());
        let db = database_with(9, |bytes| {
            let at = (PAGE as usize + 1) * PAGE_SIZE + 34;
            bytes[at..at + 2].copy_from_slice(&0x0FFFu16.to_le_bytes());
        });
        let (result, _) = run_files("emptied", files(&records, 8), &db, 1 << 20);
        assert_eq!(result.unwrap().1.pages_changed, [100]);
    }

    pub(crate) struct Merge {
        pub(crate) page: u32,
        /// The dbtime the page had, and the one the merge gives it.
        pub(crate) dbtimes: (u64, u64),
        /// The node a level above holds for the page below it.
        pub(crate) line: u16,
        /// 1: its key changes; 2: it goes; 4: the page is emptied.
        pub(crate) flags: u8,
        pub(crate) kind: u8,
        /// The left and right pages of the leaf, and the dbtimes they had.
        pub(crate) left: (u32, u64),
        pub(crate) right: (u32, u64),
        pub(crate) parent_before: u64,
        pub(crate) lines_from: u16,
        pub(crate) separator: Vec<u8>,
        pub(crate) image: Vec<u8>,
    }

    impl Default for Merge {
        fn default() -> Self {
            Self {
                page: PAGE,
                dbtimes: (9, 11),
                line: 0,
                flags: 0,
                kind: 0,
                left: (0, 0),
                right: (0, 0),
                parent_before: 9,
                lines_from: 0,
                separator: Vec::new(),
                image: Vec::new(),
            }
        }
    }

    pub(crate) fn merge(m: Merge) -> Vec<u8> {
        let mut out = page_head(63, 96, m.page, m.dbtimes.1, m.dbtimes.0);
        out[29..31].copy_from_slice(&m.line.to_le_bytes());
        put(&mut out, 32, &[m.right.0]);
        out[36..44].copy_from_slice(&m.right.1.to_le_bytes());
        put(&mut out, 44, &[m.left.0]);
        out[48..56].copy_from_slice(&m.left.1.to_le_bytes());
        out[60..68].copy_from_slice(&m.parent_before.to_le_bytes());
        put(&mut out, 68, &[PAGE, shape(&database(5), PAGE).1]);
        out[82..84].copy_from_slice(&m.lines_from.to_le_bytes());
        out[84] = m.flags;
        out[85] = m.kind;
        out[86..88].copy_from_slice(&(m.separator.len() as u16).to_le_bytes());
        // The image's free space is cut out.
        put(&mut out, 88, &[u32::from(!m.image.is_empty())]);
        put(&mut out, 92, &[m.image.len() as u32]);
        out.extend(m.separator);
        out.extend(m.image);
        out
    }

    /// The table grown to a root over two leaves, 100 holding "one" and "two" and 101
    /// "three" and "four", then what `macro_of` merges at dbtime 11.
    pub(crate) fn merged(macro_of: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let mut records = two_leaves();
        records.push(begin());
        records.push(macro_mark(11, 11));
        records.extend(macro_of);
        records.push(macro_mark(12, 11));
        records.push(commit());
        records
    }

    pub(crate) fn links(db: &EseDb, page: u32) -> [u32; 2] {
        let bytes = db.page_bytes(page).unwrap();
        [16, 20].map(|at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()))
    }

    /// The node of an internal page as its line stores it.
    pub(crate) fn node(key: &[u8], page: u32) -> Vec<u8> {
        [
            &(key.len() as u16).to_le_bytes()[..],
            key,
            &page.to_le_bytes(),
        ]
        .concat()
    }

    pub(crate) const EMPTIED: u32 = 0x0008;

    #[test]
    fn a_leaf_merged_whole_into_its_right_neighbour_leaves_its_parent() {
        let records = merged(vec![
            merge(Merge {
                flags: 2,
                ..Merge::default()
            }),
            merge(Merge {
                page: 100,
                flags: 4,
                kind: 2,
                right: (101, 9),
                ..Merge::default()
            }),
        ]);
        let (result, _) = run("merge-right", &records);
        let (replayed, report) = result.unwrap();
        assert_eq!(report.pages_changed, [PAGE, 100, 101]);
        assert_eq!(names(&replayed), ["one", "two", "three", "four"]);
        assert_eq!(shape(&replayed, PAGE).4, [node(&[], 101)]);
        let (flags, _, dbtime, _, lines) = shape(&replayed, 100);
        assert_eq!((flags & EMPTIED, dbtime, lines.len()), (EMPTIED, 11, 0));
        assert_eq!(shape(&replayed, 101).4.len(), 4);
        assert_eq!(links(&replayed, 101), [0, 0]);
    }

    #[test]
    fn a_partial_merge_moves_the_last_lines_and_changes_the_separator() {
        let records = merged(vec![
            merge(Merge {
                flags: 1,
                ..Merge::default()
            }),
            merge(Merge {
                page: 100,
                kind: 3,
                right: (101, 9),
                lines_from: 1,
                separator: vec![0x7F, 2],
                ..Merge::default()
            }),
        ]);
        let (result, _) = run("merge-partial", &records);
        let (replayed, _) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two", "three", "four"]);
        assert_eq!(shape(&replayed, 100).4.len(), 1);
        assert_eq!(shape(&replayed, 101).4.len(), 3);
        assert_eq!(
            shape(&replayed, PAGE).4,
            [node(&[0x7F, 2], 100), node(&[], 101)]
        );
        assert_eq!(links(&replayed, 101), [100, 0]);
    }

    #[test]
    fn a_leaf_merged_whole_into_its_left_neighbour_gives_it_its_node() {
        let records = merged(vec![
            merge(Merge {
                line: 1,
                flags: 3,
                ..Merge::default()
            }),
            merge(Merge {
                page: 101,
                flags: 4,
                kind: 5,
                left: (100, 9),
                lines_from: 1,
                ..Merge::default()
            }),
        ]);
        let (result, _) = run("merge-left", &records);
        let (replayed, _) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two", "three", "four"]);
        assert_eq!(shape(&replayed, PAGE).4, [node(&[], 100)]);
        assert_eq!(shape(&replayed, 100).4.len(), 4);
        assert_eq!(links(&replayed, 100), [0, 0]);
    }

    #[test]
    fn an_emptied_last_leaf_leaves_the_node_before_it_without_a_key() {
        let records = merged(vec![
            merge(Merge {
                line: 1,
                flags: 2,
                ..Merge::default()
            }),
            merge(Merge {
                page: 101,
                flags: 4,
                kind: 1,
                left: (100, 9),
                ..Merge::default()
            }),
        ]);
        let (result, _) = run("merge-empty", &records);
        let (replayed, _) = result.unwrap();
        assert_eq!(names(&replayed), ["one", "two"]);
        assert_eq!(shape(&replayed, PAGE).4, [node(&[], 100)]);
        assert_eq!(links(&replayed, 100), [0, 0]);
    }

    /// The table's rows moved to a page made at dbtime 6, the file's page already past it.
    pub(crate) fn late_merge(image: &[u8]) -> Vec<Vec<u8>> {
        vec![
            extend(120),
            begin(),
            new_page(100, shape(&database(5), PAGE).1, 6),
            macro_mark(11, 7),
            merge(Merge {
                dbtimes: (5, 7),
                flags: 4,
                kind: 2,
                right: (100, 6),
                image: image.to_vec(),
                ..Merge::default()
            }),
            macro_mark(12, 7),
            commit(),
        ]
    }

    #[test]
    fn lines_already_gone_from_the_file_come_from_the_record_s_image() {
        let records = late_merge(&image_of_the_root());
        let (result, _) = run_files("merge-image", files(&records, 8), &database(9), 1 << 20);
        let (replayed, report) = result.unwrap();
        assert_eq!(report.pages_changed, [100]);
        assert_eq!(shape(&replayed, 100).4.len(), 2);
        let outcome = run_files(
            "merge-no-image",
            files(&late_merge(&[]), 8),
            &database(9),
            1 << 20,
        );
        assert!(matches!(error(&outcome), ReplayError::BadPage { .. }));
    }

    #[test]
    fn a_merge_that_lacks_a_level_it_names_refuses() {
        let records = merged(vec![merge(Merge {
            page: 100,
            flags: 4,
            kind: 9,
            ..Merge::default()
        })]);
        let outcome = run("merge-kind", &records);
        assert!(matches!(
            error(&outcome),
            ReplayError::BadRecord { kind: 63, .. }
        ));
    }

    #[test]
    fn records_that_only_free_memory_or_space_bookkeeping_change_nothing() {
        for kind in [74u8, 101] {
            let mut record = vec![0u8; 32];
            record[0] = kind;
            let records = [begin(), record, insert(2, 5, 3, "three"), commit()];
            let (result, _) = run("freed", &records);
            assert_eq!(names(&result.unwrap().0), ["one", "two", "three"], "{kind}");
        }
    }

    /// The table's tree emptied at dbtime 11: its root and the leaves listed, each with the
    /// dbtime it had.
    pub(crate) fn empty_tree(pages: &[(u32, u64)]) -> Vec<u8> {
        let mut out = page_head(48, 46, PAGE, 11, 9);
        put(&mut out, 36, &[PAGE, shape(&database(5), PAGE).1]);
        out[44..46].copy_from_slice(&((pages.len() * 16) as u16).to_le_bytes());
        for (page, before) in pages {
            out.extend(before.to_le_bytes());
            out.extend(page.to_le_bytes());
            out.extend([0; 4]);
        }
        out
    }

    #[test]
    fn an_emptied_tree_leaves_its_root_an_empty_leaf() {
        for (name, records) in [
            ("alone", {
                let mut records = two_leaves();
                records.extend([begin(), empty_tree(&[(100, 9), (101, 9)]), commit()]);
                records
            }),
            ("in-macro", merged(vec![empty_tree(&[(100, 9), (101, 9)])])),
        ] {
            let (result, _) = run(name, &records);
            let (replayed, report) = result.unwrap();
            assert_eq!(names(&replayed), Vec::<String>::new(), "{name}");
            assert_eq!(report.pages_changed, [PAGE, 100, 101], "{name}");
            let (flags, _, dbtime, _, lines) = shape(&replayed, PAGE);
            assert_eq!(
                (flags & 0x0002, dbtime, lines.len()),
                (0x0002, 11, 0),
                "{name}"
            );
            for page in [100, 101] {
                let (flags, _, dbtime, _, lines) = shape(&replayed, page);
                assert_eq!(
                    (flags & EMPTIED, dbtime, lines.len()),
                    (EMPTIED, 11, 0),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn an_emptied_tree_that_lists_part_of_a_page_refuses() {
        let mut record = empty_tree(&[(100, 9)]);
        record[44] += 1;
        record.push(0);
        let records = [begin(), record, commit()];
        let outcome = run("empty-cut", &records);
        assert!(matches!(
            error(&outcome),
            ReplayError::BadRecord { kind: 48, .. }
        ));
    }

    /// A catalog row for table 7: its own, or with `kind` 4 that of its long values.
    pub(crate) fn catalog_row(kind: i16, tree: u32, name: &str) -> Vec<u8> {
        let data = Record::new()
            .long(1, 7)
            .short(2, kind)
            .long(3, if kind == 1 { 7 } else { 8 })
            .long(4, tree as i32)
            .variable(128, name.as_bytes().to_vec())
            .encode(&msys_objects_columns())
            .unwrap();
        let key = [0x7F, kind as u8];
        let mut body = words(&[key.len(), 0, data.len()]);
        body.extend(key);
        body.extend(data);
        let mut record = row(Rec {
            page: CATALOG_PAGE,
            body,
            ..Rec::default()
        });
        record[36..40].copy_from_slice(&CATALOG_PAGE.to_le_bytes());
        record
    }

    #[test]
    fn rows_of_a_table_the_logs_create_carry_its_name() {
        let in_tree = |tree: u32, object: u32| {
            let mut record = split_free(tree);
            put(&mut record, 36, &[tree, object]);
            record
        };
        let records = [
            begin(),
            catalog_row(1, 100, "Made"),
            catalog_row(4, 101, "LV"),
            in_tree(100, 7),
            in_tree(101, 8),
            commit(),
        ];
        // Listing needs no page to apply to, only dbtimes the file is past.
        let db = database(9);
        let (_, events) = run_files("made", files(&records, 8), &db, 1 << 20);
        let changes = changes(&events);
        assert_eq!(
            changes[2..]
                .iter()
                .map(|c| (c.table.as_deref(), c.long_value))
                .collect::<Vec<_>>(),
            [(Some("Made"), false), (Some("Made"), true)]
        );
    }

    #[test]
    fn a_change_the_file_holds_is_listed_though_its_page_is_no_longer_a_leaf() {
        // Since the insert the page became an internal one.
        let db = database_with(9, |bytes| {
            bytes[(PAGE as usize + 1) * PAGE_SIZE + 36] &= !0x02;
        });
        let records = [begin(), insert(2, 5, 3, "three"), commit()];
        let (result, events) = run_files("reshaped", files(&records, 4), &db, 1 << 20);
        result.unwrap();
        let changes = changes(&events);
        assert_eq!(changes.len(), 1);
        assert!(changes[0].in_file);
    }

    #[test]
    fn a_name_is_given_only_to_rows_of_the_object_it_was_given_to() {
        // The root page of a table never committed, later another tree's.
        let mut other = split_free(100);
        put(&mut other, 36, &[100, 555]);
        // And the root page of the table on disk, later another tree's.
        let mut reused = split_free(PAGE);
        put(&mut reused, 36, &[PAGE, 999]);
        let records = [
            begin(),
            catalog_row(1, 100, "Made"),
            rollback(),
            begin(),
            other,
            reused,
            commit(),
        ];
        let db = database(9);
        let (_, events) = run_files("objects", files(&records, 8), &db, 1 << 20);
        let tables: Vec<_> = changes(&events)[1..]
            .iter()
            .map(|c| c.table.as_deref())
            .collect();
        assert_eq!(tables, [None, None]);
    }

    /// What is held after `records`, given straight to a replay with room for `max_bytes`.
    pub(crate) fn held_after(
        records: impl Iterator<Item = Vec<u8>>,
        max_bytes: usize,
    ) -> (usize, usize) {
        let db = database(5);
        let mut ignore = |_: Event| {};
        let mut replay = Replay::new(&db, Options { max_bytes }, &mut ignore, false);
        let at = Lgpos {
            generation: 1,
            sector: 1,
            byte: 0,
        };
        for record in records {
            replay.record(&record, at, Some(DBID));
        }
        assert_eq!(replay.failed, Some(ReplayError::Budget));
        let kept: usize = replay.macros.values().map(|held| 1 + held.len()).sum();
        (replay.macros.len(), kept)
    }

    #[test]
    fn macros_left_open_are_held_no_further_than_the_budget() {
        let (macros, _) = held_after((0..10_000).map(|n| macro_mark(11, n)), 4_000);
        assert!(macros <= 100, "{macros}");
        // Macro records, then undo data that alone is over the budget, again and again.
        let undo_info = |n: u64| {
            let mut body = words(&[0, 0, 0, 0, 0, 2_000]);
            body.extend(vec![0; 2_000]);
            row(Rec {
                kind: 36,
                before: n,
                after: n,
                version: n as u32,
                body,
                ..Rec::default()
            })
        };
        let rounds = (0..50u64).flat_map(|round| {
            let mut records = vec![macro_mark(11, 100 + round)];
            records.extend((0..20).map(|_| insert(2, 99 + round, 3, "three")));
            records.push(undo_info(1_000 + round));
            records
        });
        let (_, kept) = held_after(rounds, 4_000);
        assert!(kept <= 100, "{kept}");
    }

    /// The table's one leaf split into itself and page 100, "two" replaced on the way, in a
    /// file already past the split but for page 100.
    pub(crate) fn split_replacing_two() -> Vec<Vec<u8>> {
        let leaf = shape(&database(5), PAGE).0 & !0x0001;
        let image = image_of_the_root();
        let mut record = split(Split {
            pages: [PAGE, 100, 0, 0],
            dbtimes: (6, 7),
            oper: 2,
            lines: [1, 1, 2],
            flags: [leaf; 2],
            ..Split::default()
        });
        record[102] = 0x01;
        put(&mut record, 106, &[image.len() as u32]);
        record.extend(image);
        let new = data(2, "zwei");
        let mut body = words(&[new.len(), 0, new.len()]);
        body.extend(new);
        let replaced = row(Rec {
            kind: 33,
            page: 100,
            before: 6,
            after: 7,
            line: 0,
            version: 4,
            body,
            ..Rec::default()
        });
        vec![
            extend(120),
            begin(),
            macro_mark(11, 7),
            record,
            replaced,
            macro_mark(12, 7),
        ]
    }

    #[test]
    fn a_change_made_on_a_new_page_rebuilt_from_the_image_is_verified() {
        let mut records = split_replacing_two();
        records.push(commit());
        let (result, events) = run_files("image-op", files(&records, 8), &database(9), 1 << 20);
        result.unwrap();
        let changes = changes(&events);
        assert!(changes[0].verified && !changes[0].in_file);
        assert_eq!(changes[0].before, Some(data(2, "two")));
    }

    #[test]
    fn a_change_the_new_page_already_holds_is_not_said_to_be_made() {
        let leaf = shape(&database(5), PAGE).0 & !0x0001;
        let records = [
            extend(120),
            begin(),
            new_page(100, shape(&database(5), PAGE).1, 9),
            macro_mark(11, 7),
            split(Split {
                pages: [PAGE, 100, 0, 0],
                dbtimes: (6, 7),
                oper: 1,
                lines: [2, 2, 3],
                flags: [leaf; 2],
                ..Split::default()
            }),
            insert(2, 6, 3, "three"),
            macro_mark(12, 7),
            commit(),
        ];
        let (result, events) = run_files("new-past", files(&records, 8), &database(6), 1 << 20);
        result.unwrap();
        let changes = changes(&events);
        assert!(!changes[0].verified && changes[0].in_file);
    }

    /// The key of the node on `line` of the table's page.
    pub(crate) fn key_of(line: usize) -> Vec<u8> {
        let db = database(5);
        let page = super::load(&db, PAGE).unwrap();
        super::node_key(&page, page.line(line).unwrap()).unwrap()
    }

    pub(crate) fn split_record() -> Vec<u8> {
        let mut split = vec![0u8; 102];
        split[0] = 27;
        split[3] = DBID;
        split
    }

    /// `record` marked as an operation on a tree's space bookkeeping.
    pub(crate) fn space(mut record: Vec<u8>) -> Vec<u8> {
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

    pub(crate) fn split_free(page: u32) -> Vec<u8> {
        row(Rec {
            page,
            body: vec![0; 6],
            ..Rec::default()
        })
    }

    /// An insert over the flagged node on `line`, whose data becomes row `id`.
    pub(crate) fn insert_over(
        line: u16,
        before: u64,
        version: u32,
        id: i32,
        name: &str,
    ) -> Vec<u8> {
        let (key, data) = ([0x7F, id as u8], data(id, name));
        let mut body = words(&[key.len(), data.len()]);
        body.extend_from_slice(&7u32.to_le_bytes());
        body.extend_from_slice(&key);
        body.extend(data);
        row(Rec {
            kind: 31,
            before,
            after: before + 1,
            line,
            version,
            body,
            ..Rec::default()
        })
    }

    #[test]
    fn an_insert_over_a_deleted_node_gives_the_data_it_wrote_over() {
        let records = [
            begin(),
            versioned(32, 0, 5, 3),
            commit(),
            begin(),
            insert_over(0, 6, 4, 1, "again"),
            commit(),
        ];
        let (_, events) = run("overwritten", &records);
        let inserted = changes(&events)[1];
        assert!(inserted.reused);
        assert_eq!(inserted.overwritten.as_deref(), Some(&data(1, "one")[..]));
        assert_eq!(inserted.before, None);
    }

    #[test]
    fn a_plain_insert_reuses_nothing() {
        let (_, events) = run("plain", &[begin(), insert(2, 5, 3, "three"), commit()]);
        let inserted = changes(&events)[0];
        assert!(!inserted.reused);
        assert_eq!((&inserted.overwritten, inserted.takes_back), (&None, None));
    }

    #[test]
    fn an_undone_change_says_what_it_took_back() {
        let records = [
            begin(),
            replace(0, 5, 2, 1, "uno"),
            insert(2, 6, 3, "three"),
            undo(2, 7, 1, 1, &[0x7F, 3]),
        ];
        let (_, events) = run("takes-back", &records);
        assert_eq!(changes(&events)[2].takes_back, Some(ChangeKind::Inserted));
    }

    /// A table with a long value, and an insert into its long-value tree.
    pub(crate) fn long_value_change() -> (EseDb, Vec<Vec<u8>>) {
        let table = TableBuilder::new("T", &[(1, ColumnType::Long, "Id")])
            .with_rows([Record::new().long(1, 1)])
            .long_value(1, &[b"chunk"]);
        let mut bytes = EseDbBuilder::new().with_table(table).build().unwrap();
        bytes[24..52].copy_from_slice(&SIGNATURE);
        bytes[296..300].copy_from_slice(&1u32.to_le_bytes());
        bytes[300..304].copy_from_slice(&1u32.to_le_bytes());
        let tree = EseDb::from_bytes(bytes.clone())
            .unwrap()
            .catalog()
            .table("T")
            .unwrap()
            .lv_fdp_page
            .unwrap();
        let at = (tree as usize + 1) * PAGE_SIZE + 8;
        bytes[at..at + 8].copy_from_slice(&5u64.to_le_bytes());
        let lines = shape(&EseDb::from_bytes(bytes.clone()).unwrap(), tree)
            .4
            .len();
        let (key, data) = ([0x7F, 0x7F], b"new chunk");
        let mut body = words(&[key.len(), 0, data.len()]);
        body.extend(key);
        body.extend(data);
        let mut record = row(Rec {
            page: tree,
            line: lines as u16,
            body,
            ..Rec::default()
        });
        record[36..40].copy_from_slice(&tree.to_le_bytes());
        (
            EseDb::from_bytes(bytes).unwrap(),
            vec![begin(), record, commit()],
        )
    }

    /// Logs that add the column `Extra` to `T` and then insert a row holding 42 in it.
    pub(crate) fn added_column() -> (EseDb, Vec<Vec<u8>>) {
        let db = database_with(5, |bytes| {
            let at = (CATALOG_PAGE as usize + 1) * PAGE_SIZE + 8;
            bytes[at..at + 8].copy_from_slice(&5u64.to_le_bytes());
        });
        let insert_at = |page: u32, tree: u32, line: u16, key: [u8; 2], data: Vec<u8>| {
            let mut body = words(&[key.len(), 0, data.len()]);
            body.extend(key);
            body.extend(data);
            let mut record = row(Rec {
                page,
                line,
                body,
                version: u32::from(line) + 10,
                ..Rec::default()
            });
            record[36..40].copy_from_slice(&tree.to_le_bytes());
            record
        };
        let column = Record::new()
            .long(1, FIRST_TABLE_ID as i32)
            .short(2, 2)
            .long(3, 2)
            .long(4, 4)
            .variable(128, b"Extra".to_vec())
            .encode(&msys_objects_columns())
            .unwrap();
        let lines = shape(&db, CATALOG_PAGE).4.len() as u16;
        let mut columns = db.catalog().table("T").unwrap().columns.clone();
        let mut extra = columns[0].clone();
        extra.id = 2;
        extra.name = "Extra".to_string();
        columns.insert(1, extra);
        let value = Record::new()
            .long(1, 3)
            .long(2, 42)
            .variable(128, b"three".to_vec())
            .encode(&columns)
            .unwrap();
        let records = vec![
            begin(),
            insert_at(CATALOG_PAGE, CATALOG_PAGE, lines, [0x7F, 0x7F], column),
            insert_at(PAGE, PAGE, 2, [0x7F, 3], value),
            commit(),
        ];
        (db, records)
    }

    /// `table` as `database` makes it: signed, dirty, its page at `dbtime`.
    pub(crate) fn dirty(table: TableBuilder, dbtime: u64) -> EseDb {
        let mut bytes = EseDbBuilder::new().with_table(table).build().unwrap();
        bytes[24..52].copy_from_slice(&SIGNATURE);
        bytes[296..300].copy_from_slice(&1u32.to_le_bytes());
        bytes[300..304].copy_from_slice(&1u32.to_le_bytes());
        let at = (PAGE as usize + 1) * PAGE_SIZE + 8;
        bytes[at..at + 8].copy_from_slice(&dbtime.to_le_bytes());
        EseDb::from_bytes(bytes).unwrap()
    }

    /// Logs that update a row of `T` and delete the table's entry from the catalog.
    pub(crate) fn dropped_table() -> (EseDb, Vec<Vec<u8>>) {
        let db = database_with(5, |bytes| {
            let at = (CATALOG_PAGE as usize + 1) * PAGE_SIZE + 8;
            bytes[at..at + 8].copy_from_slice(&5u64.to_le_bytes());
        });
        let mut dropped = row(Rec {
            kind: 32,
            page: CATALOG_PAGE,
            version: 20,
            ..Rec::default()
        });
        dropped[36..40].copy_from_slice(&CATALOG_PAGE.to_le_bytes());
        let records = vec![begin(), replace(0, 5, 2, 1, "uno"), dropped, commit()];
        (db, records)
    }

    /// A database that knows its file name is only replayed by logs that attach that name:
    /// copies of a database keep its signature.
    #[test]
    fn a_copy_under_another_name_gets_none_of_the_originals_changes() {
        let records = [begin(), insert(2, 5, 3, "three"), commit()];
        let copy = database(5).with_file_name("copy.edb");
        let (result, events) = run_files("copy", files(&records, 4), &copy, 1 << 20);
        assert_eq!(
            result.err(),
            Some(ReplayError::AttachedAs("C:\\db.edb".to_string()))
        );
        assert!(changes(&events).is_empty());
        let own = database(5).with_file_name("DB.EDB");
        let (result, events) = run_files("own", files(&records, 4), &own, 1 << 20);
        assert_eq!(names(&result.unwrap().0), ["one", "two", "three"]);
        assert_eq!(changes(&events).len(), 1);
    }

    /// [`files`] starting at generation `first`.
    pub(crate) fn files_from(first: u32, records: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut log = LogBuilder::new(first, 8);
        log.attach(DBID, SIGNATURE);
        for r in records {
            log.record(r);
        }
        log.build()
    }
}
