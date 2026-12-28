//! Changes held only by segments the engine no longer reads: what a recycled log, the `tmp` log
//! and the reserve files still carry of earlier generations.
//!
//! Nothing here is applied to a page, remembered or made a record: a segment says neither which
//! log set it was of nor what came between it and the database as it is.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use super::history::{Entry, Fate, LogRead, decode};
use super::record::{Op, RowRecord};
use super::{
    Change, ChangeKind, Transaction, change_kind, follow_attachment, reuses, same_file, taken_back,
    unverified,
};
use crate::EseDb;
use crate::ese::catalog::TableDef;
use crate::ese::column::TableSchema;
use crate::ese::db::Columns;
use crate::ese::lgpos::Lgpos;
use crate::ese::log::EseLogSet;
use crate::ese::log::header::LogFileHeader;
use crate::ese::log::record::{le_u16, le_u32, le_u64, record_len};
use crate::ese::log::segment::segment_checksum_ok;
use crate::ese::page::entries::table_value::TableValueEntry;
use crate::ese::tag::large_page_tags;

const SEGMENT: usize = 4096;
/// Bytes of a segment's header, where its records start.
const HEADER: usize = 40;
const NOP: u8 = 0;
const FRAGMENT_BEGIN: u8 = 76;
const FRAGMENT: u8 = 77;
/// Segments of one file that are looked at: more than a log of any engine has.
const MAX_SEGMENTS: usize = 1 << 17;
/// What remembering a segment, an outcome or a structural change costs.
const NOTE_WEIGHT: usize = 64;

/// What [`LogRead::carved`] found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Carved {
    /// Changes listed.
    pub listed: u64,
    /// Records left out because part of them lies in a segment that is gone.
    pub split: u64,
    /// Segments not read to their end: what followed in them is missing.
    pub unreadable_segments: u64,
    /// Files left out because their header names another log set, or could be of one.
    pub other_set_files: u64,
    /// The budget stopped the carving short, or a file could not be read.
    pub partial: bool,
}

/// A record waiting for its other pieces: where it began, its length, its bytes.
type Pieces = Option<(Lgpos, usize, Vec<u8>)>;

/// The records of one segment, joined with what `pieces` waits for. False when it could not be
/// read to its end.
fn records(
    run: u32,
    generation: u32,
    sector: u16,
    data: &[u8],
    pieces: &mut Pieces,
    split: &mut u64,
    visit: &mut dyn FnMut(u32, Lgpos, &[u8]),
) -> bool {
    let mut pos = HEADER;
    while let Some(rest) = data.get(pos..).filter(|rest| !rest.is_empty()) {
        let at = Lgpos {
            generation,
            sector,
            byte: pos as u16,
        };
        match rest[0] {
            NOP => pos += rest.iter().take_while(|&&b| b == NOP).count(),
            FRAGMENT_BEGIN => {
                let Some(head) = rest.get(..7) else {
                    return false;
                };
                let (total, size) = (le_u32(head, 1) as usize, le_u16(head, 5));
                let Some(piece) = rest.get(7..7 + usize::from(size)) else {
                    return false;
                };
                *split += u64::from(pieces.take().is_some());
                if piece.len() < total && total <= crate::ese::log::record::MAX_RECORD_LEN {
                    *pieces = Some((at, total, piece.to_vec()));
                }
                pos += 7 + usize::from(size);
            }
            FRAGMENT => {
                let Some(head) = rest.get(..3) else {
                    return false;
                };
                let size = usize::from(le_u16(head, 1));
                let Some(piece) = rest.get(3..3 + size) else {
                    return false;
                };
                pos += 3 + size;
                match pieces.as_mut() {
                    Some((_, total, bytes)) if piece.len() <= *total - bytes.len() => {
                        bytes.extend_from_slice(piece);
                        if bytes.len() == *total
                            && let Some((began, total, bytes)) = pieces.take()
                            && record_len(&bytes) == Ok(total)
                        {
                            visit(run, began, &bytes);
                        }
                    }
                    _ => {
                        *pieces = None;
                        *split += 1;
                    }
                }
            }
            _ => {
                *split += u64::from(pieces.take().is_some());
                let Some(record) = record_len(rest).ok().and_then(|len| rest.get(..len)) else {
                    return false;
                };
                visit(run, at, record);
                pos += record.len();
            }
        }
    }
    true
}

fn of_another_set(set: &EseLogSet, name: &str) -> bool {
    let Ok(reader) = set.open_scrap(name) else {
        return false;
    };
    let Ok(head) = reader.read_page(0, SEGMENT.min(reader.total_size())) else {
        return false;
    };
    LogFileHeader::from_buff(&head)
        .is_ok_and(|header| header.log_signature.raw != set.log_signature)
}

/// When a segment was written, to the second: its `logtime`.
fn written(data: &[u8]) -> [u8; 6] {
    let at = |i: usize| data.get(16 + i).copied().unwrap_or(0);
    [at(5), at(4), at(3), at(2), at(1), at(0)]
}

/// The records of the segments the retained logs do not hold, run by run: consecutive sectors of
/// one file and one generation. Gives `visit` the run, the position and the record.
fn walk(
    set: &EseLogSet,
    max_notes: usize,
    found: &mut Carved,
    visit: &mut dyn FnMut(u32, Lgpos, &[u8]),
) {
    let held = set.generations();
    let Ok(mut names) = set.scraps() else {
        found.partial = true;
        return;
    };
    // A header that names another log set: nothing of that file is this database's for certain,
    // and then neither is a reserve file, which has no header to say whose it was.
    let all = names.len();
    names.retain(|name| !of_another_set(set, name));
    if names.len() != all {
        names.retain(|name| !name.to_ascii_lowercase().ends_with(".jrs"));
        found.other_set_files = (all - names.len()) as u64;
    }
    // A segment copied to several files is read once.
    let mut seen: HashSet<(u32, u16, u64)> = HashSet::new();
    let mut run = 0u32;
    for name in names {
        let Ok(reader) = set.open_scrap(&name) else {
            found.partial = true;
            continue;
        };
        let count = (reader.total_size() / SEGMENT).min(MAX_SEGMENTS);
        let mut last: Option<(u32, usize, [u8; 6])> = None;
        let mut pieces: Pieces = None;
        for index in 1..count {
            let Ok(data) = reader.read_page(index * SEGMENT, SEGMENT) else {
                found.partial = true;
                break;
            };
            let Ok(sector) = u16::try_from(index) else {
                break;
            };
            // The position first: a retained log is then skipped without summing it.
            let generation = le_u32(&data, 12);
            if generation == 0
                || le_u16(&data, 10) != sector
                || held.binary_search(&generation).is_ok()
                || !segment_checksum_ok(&data)
            {
                continue;
            }
            if seen.len() >= max_notes {
                found.partial = true;
                return;
            }
            if !seen.insert((generation, sector, le_u64(&data, 0))) {
                continue;
            }
            // The next sector of the same log was not written before this one: an older one
            // is what a longer log left there.
            let time = written(&data);
            let follows = last.is_some_and(|(of, at, before)| {
                of == generation && at + 1 == index && before <= time
            });
            if !follows {
                run = run.wrapping_add(1);
                found.split += u64::from(pieces.take().is_some());
            }
            last = Some((generation, index, time));
            if !records(
                run,
                generation,
                sector,
                &data,
                &mut pieces,
                &mut found.split,
                visit,
            ) {
                // What follows may have lost a record that changes what it means.
                found.unreadable_segments += 1;
                found.split += u64::from(pieces.take().is_some());
                last = None;
            }
        }
        found.split += u64::from(pieces.is_some());
    }
}

/// What a session has been seen to do in the run being read.
#[derive(Default)]
struct Session {
    number: u32,
    level: u8,
    /// The run holds the transaction's beginning: how deep it is, is known.
    begun: bool,
    /// Part of the transaction was taken back: what a commit made of each change is not told.
    partly: bool,
    /// The run and start of the engine this is of.
    epoch: u64,
}

/// Follows the transactions and structural changes of the runs. Both readings take the same
/// records in the same order, so they number transactions alike.
#[derive(Default)]
struct Tracker {
    run: u32,
    /// Counts the runs and the engine's starts and stops: a session of an earlier one is over.
    epoch: u64,
    sessions: HashMap<u16, Session>,
}

/// A record's transaction, by run, session and the number counted in the run.
type Key = (u32, u16, u32);

enum Seen {
    Ended(Key, Fate),
    /// A structural change of a session, by its dbtime: begun, or ended with its commit.
    Macro((u32, u16, u64), Option<bool>),
    Nothing,
}

impl Tracker {
    fn session(&mut self, run: u32, session: u16) -> &mut Session {
        if run != self.run {
            self.run = run;
            self.epoch += 1;
        }
        let state = self.sessions.entry(session).or_default();
        if state.epoch != self.epoch {
            *state = Session {
                number: state.number.wrapping_add(1),
                epoch: self.epoch,
                ..Session::default()
            };
        }
        state
    }

    fn take(&mut self, run: u32, record: &[u8]) -> Seen {
        let Some(&kind) = record.first() else {
            return Seen::Nothing;
        };
        // The engine started or stopped, or a database came or went: no transaction goes on.
        if matches!(kind, 2 | 3 | 14 | 15 | 16 | 23) {
            self.epoch += 1;
            return Seen::Nothing;
        }
        let Some(id) = record.get(1..3).map(|b| le_u16(b, 0)) else {
            return Seen::Nothing;
        };
        let third = record.get(3).copied().unwrap_or(0);
        let state = self.session(run, id);
        // A node record says how deep its transaction is, and an `Undo` that part of it went.
        if let Some(node) = RowRecord::parse(record) {
            state.level = state.level.max(node.level);
            state.partly |= matches!(node.op, Op::Undo { .. });
        }
        let ended = |state: &mut Session, fate: Fate| {
            let key = (run, id, state.number);
            let fate = match state.partly && fate == Fate::Committed {
                true => Fate::Unknown,
                false => fate,
            };
            state.number = state.number.wrapping_add(1);
            state.level = 0;
            state.begun = false;
            state.partly = false;
            Seen::Ended(key, fate)
        };
        match kind {
            5 | 8 | 53 => {
                // Begun from no level while one is open: the end of that one was not seen.
                if third & 0x0F == 0 {
                    if state.level > 0 || state.partly {
                        state.number = state.number.wrapping_add(1);
                        state.partly = false;
                    }
                    state.begun = true;
                }
                state.level = (third & 0x0F).saturating_add(third >> 4);
                Seen::Nothing
            }
            6 | 9 => {
                state.level = third;
                match third {
                    0 => ended(state, Fate::Committed),
                    _ => Seen::Nothing,
                }
            }
            // Without its beginning, a rollback may have left levels open that nothing shows.
            7 if !state.begun => {
                state.partly = true;
                Seen::Nothing
            }
            7 => {
                state.level = state.level.saturating_sub(third);
                match state.level {
                    0 => ended(state, Fate::RolledBack),
                    _ => {
                        state.partly = true;
                        Seen::Nothing
                    }
                }
            }
            // MacroBegin, then MacroCommit and MacroAbort.
            11..=13 if record.len() >= 11 => {
                let key = (run, id, le_u64(record, 3));
                Seen::Macro(key, (kind != 11).then_some(kind == 12))
            }
            _ => Seen::Nothing,
        }
    }

    /// The transaction `session` is in.
    fn of(&mut self, run: u32, session: u16) -> Key {
        let number = self.session(run, session).number;
        (run, session, number)
    }
}

/// Whether `data` is a record the table could have written, with nothing left over: no column it
/// lacks, fixed columns of its widths, and variable and tagged data that fill the rest.
fn fits(schema: &TableSchema, data: &[u8], large: bool) -> bool {
    let Ok(entry) = TableValueEntry::from_bytes(data, large) else {
        return false;
    };
    let last = |from: u16, to: u16| {
        let ids = schema.columns.iter().map(|c| c.id);
        ids.filter(|id| (from..to).contains(id)).max()
    };
    let last_fixed = u16::from(entry.header.last_fixed_column_id);
    let fixed = schema
        .columns
        .iter()
        .filter(|c| c.is_fixed() && c.id <= last_fixed)
        .filter_map(|c| c.fixed_width())
        .fold(0, usize::saturating_add);
    let nulls = usize::from(last_fixed).div_ceil(8);
    if last_fixed > last(1, 128).unwrap_or(0)
        || entry.data.pre_tagged_data.len() != fixed.saturating_add(nulls)
        || u16::from(entry.header.last_variable_column_id) > last(128, 256).unwrap_or(127)
    {
        return false;
    }
    let mut end = 0;
    for offset in entry.data.var_column_offsets.chunks_exact(2) {
        let next = usize::from(le_u16(offset, 0) & 0x7FFF);
        if next < end {
            return false;
        }
        end = next;
    }
    if end != entry.data.var_data.len() {
        return false;
    }
    let used =
        usize::from(entry.header.variable_data_offset) + entry.data.var_column_offsets.len() + end;
    let tail = data.get(used..).unwrap_or_default();
    if tail.is_empty() {
        return true;
    }
    // The tagged descriptors: as many as the first says, their data in order to the end.
    let mask = if large { 0x7FFF } else { 0x3FFF };
    let offset = |i: usize| tail.get(i * 4 + 2..i * 4 + 4).map(|b| le_u16(b, 0) & mask);
    let Some(first) = offset(0).map(usize::from) else {
        return false;
    };
    let count = first / 4;
    let mut at = first;
    count != 0
        && first % 4 == 0
        && first <= tail.len()
        && entry.data.tagged_columns.len() == count
        && (0..count).all(|i| {
            let next = offset(i).map_or(usize::MAX, usize::from);
            let in_order = next >= at && next <= tail.len();
            at = next;
            in_order
        })
        && entry
            .data
            .tagged_columns
            .iter()
            .all(|tagged| schema.columns.iter().any(|c| c.id == tagged.id))
}

/// Reads `data` as segments of a run, for the fuzzer: nothing in it may panic or grow without
/// bound.
#[doc(hidden)]
pub fn fuzz_segments(data: &[u8]) {
    let (mut pieces, mut split, mut tracker) = (None, 0, Tracker::default());
    for (sector, segment) in (1u16..).zip(data.chunks(SEGMENT)) {
        let mut visit = |run, _, record: &[u8]| {
            tracker.take(run, record);
            if let Some(row) = RowRecord::parse(record) {
                tracker.of(run, row.session);
                unverified(&row);
            }
        };
        records(1, 1, sector, segment, &mut pieces, &mut split, &mut visit);
    }
}

/// A row record of the runs that is of a tree the database names.
struct Row<'r, 't> {
    at: Lgpos,
    bytes: &'r [u8],
    record: RowRecord<'r>,
    key: Key,
    tree: &'t Tree<'t>,
    kind: ChangeKind,
    fate: Fate,
}

/// A tree of a table: its rows, decoded with its columns, or its long values, given raw.
struct Tree<'a> {
    def: &'a TableDef,
    schema: Option<(TableSchema, Arc<Columns>)>,
    long_value: bool,
}

/// A record by where it was logged and what it says, whichever copy of its segment it is in.
type Identity = (u32, u16, u16, u64);

fn identity(at: Lgpos, record: &[u8]) -> Identity {
    let mut hasher = DefaultHasher::new();
    record.hash(&mut hasher);
    (at.generation, at.sector, at.byte, hasher.finish())
}

/// The ends the copies of a record tell of it, and which of them were listed.
#[derive(Default)]
struct Copies {
    known: u8,
    listed: u8,
}

/// The bit of `fate` in [`Copies`].
fn bit(fate: Fate) -> u8 {
    match fate {
        Fate::Committed => 1,
        Fate::RolledBack => 2,
        Fate::Unfinished => 4,
        Fate::GivenUp => 8,
        Fate::NoTransaction => 16,
        Fate::Unknown => 32,
    }
}

impl LogRead {
    /// Gives `visit` the changes of `db` only recycled segments hold, run by run. A change is
    /// taken only for a database id `db` has in the logs' headers and a tree its catalog names.
    pub fn carved(&self, db: &EseDb, set: &EseLogSet, visit: &mut dyn FnMut(Entry<'_>)) -> Carved {
        let mut found = Carved::default();
        let header = db.header();
        let signature = header.database_signature.raw;
        let ids: HashSet<u8> = set
            .entries
            .iter()
            .filter_map(|entry| entry.params.as_ref())
            .flat_map(|params| &params.attachments)
            .filter(|a| {
                a.database_signature.raw == signature && same_file(&a.database_path, db.file_name())
            })
            .map(|a| a.dbid)
            .collect();
        if ids.is_empty() {
            return found;
        }
        let catalog = self.replayed.as_ref().map_or(db, |(db, _)| db).catalog();
        // By object id and root page: a record's tree must be one of these on both.
        let mut trees: HashMap<(u32, u32), Tree<'_>> = HashMap::new();
        for def in &catalog.tables {
            let schema = def.schema();
            let columns = Columns::of(&schema);
            if let (Some(object), Some(root)) = (def.lv_object_id, def.lv_fdp_page) {
                let tree = Tree {
                    def,
                    schema: None,
                    long_value: true,
                };
                trees.insert((object, root), tree);
            }
            let tree = Tree {
                def,
                schema: Some((schema, columns)),
                long_value: false,
            };
            trees.insert((def.table_id, def.fdp_page), tree);
        }
        let large = large_page_tags(header.file_format_revision, header.page_size);
        let max_notes = self.followed.budget() / NOTE_WEIGHT;

        // How each transaction and structural change ended comes after its changes.
        let mut outcomes: HashMap<Key, Fate> = HashMap::new();
        let mut macros: HashMap<(u32, u16, u64), Option<bool>> = HashMap::new();
        // The runs in which an id was given to another database: nothing under it there is taken.
        let mut others: HashSet<(u32, u8)> = HashSet::new();
        let (mut outcomes_lost, mut macros_lost) = (false, false);
        let mut tracker = Tracker::default();
        let mut first = Carved::default();
        walk(set, max_notes, &mut first, &mut |run, _, record| {
            let room = outcomes.len() + macros.len() < max_notes;
            // AttachDB and CreateDB. There are at most 256 ids a run, and no more runs than
            // the segments the budget lets be read.
            if let (Some(14 | 15), Some(&id)) = (record.first(), record.get(3)) {
                let mut ours = None;
                follow_attachment(record, &signature, db.file_name(), &mut ours);
                if ours.is_none() {
                    others.insert((run, id));
                }
            }
            match tracker.take(run, record) {
                Seen::Ended(key, fate) if room => {
                    outcomes.insert(key, fate);
                }
                Seen::Ended(..) => outcomes_lost = true,
                Seen::Macro(key, committed) if room || macros.contains_key(&key) => {
                    macros.insert(key, committed);
                }
                Seen::Macro(..) => macros_lost = true,
                Seen::Nothing => {}
            }
        });
        // The rows taken of the runs, with what each was of and how it ended.
        let rows = |found: &mut Carved, visit: &mut dyn FnMut(Row<'_, '_>)| {
            let mut tracker = Tracker::default();
            walk(set, max_notes, found, &mut |run, at, bytes| {
                tracker.take(run, bytes);
                let Some(record) = RowRecord::parse(bytes) else {
                    return;
                };
                let key = tracker.of(run, record.session);
                if record.space
                    || !bytes
                        .get(3)
                        .is_some_and(|id| ids.contains(id) && !others.contains(&(run, *id)))
                {
                    return;
                }
                let Some(tree) = trees.get(&(record.object, record.tree)) else {
                    return;
                };
                let Some(kind) = change_kind(&record.op) else {
                    return;
                };
                let fate = match macros.get(&(run, record.session, record.dbtime)) {
                    Some(Some(false)) => Fate::GivenUp,
                    Some(None) => Fate::Unknown,
                    _ if record.level == 0 && macros_lost => Fate::Unknown,
                    _ if record.level == 0 => Fate::NoTransaction,
                    _ => outcomes.get(&key).copied().unwrap_or(Fate::Unknown),
                };
                visit(Row {
                    at,
                    bytes,
                    record,
                    key,
                    tree,
                    kind,
                    fate,
                });
            });
        };
        // A segment may be left in two versions, and a longer one tells more of the same
        // record: what each tells is seen before any is listed.
        let mut copies: HashMap<Identity, Copies> = HashMap::new();
        rows(&mut Carved::default(), &mut |row| {
            let id = identity(row.at, row.bytes);
            if copies.len() >= max_notes && !copies.contains_key(&id) {
                return;
            }
            let seen = copies.entry(id).or_default();
            if row.fate != Fate::Unknown {
                seen.known |= bit(row.fate);
            }
        });
        let mut listed = 0;
        rows(&mut found, &mut |row| {
            let Row {
                at,
                bytes,
                record,
                key,
                tree,
                kind,
                fate,
            } = row;
            // Past the budget a record is not remembered, and each copy of it is listed.
            if let Some(seen) = copies.get_mut(&identity(at, bytes)) {
                let tells_less = fate == Fate::Unknown && seen.known != 0;
                if tells_less || seen.listed & bit(fate) != 0 {
                    return;
                }
                seen.listed |= bit(fate);
            }
            let values = unverified(&record);
            let transaction = (record.level > 0).then_some(Transaction {
                session: record.session,
                number: key.2,
            });
            let change = Change {
                carved: true,
                run: transaction.map(|_| key.0),
                unsettled: false,
                at,
                transaction,
                kind,
                table: Some(tree.def.name.clone()),
                long_value: tree.long_value,
                object: record.object,
                page: record.page,
                key: values.key,
                before: None,
                before_from: None,
                before_attach: at <= header.attach_position,
                after: values.after,
                verified: false,
                abandoned: fate == Fate::GivenUp,
                in_file: false,
                version: record.versioned.then_some(record.version),
                overwritten: None,
                reused: reuses(&record.op),
                takes_back: taken_back(&record.op),
                record: bytes.to_vec(),
            };
            // Columns added since the database last changed cannot be what this was written with.
            let newer = header.time != 0 && record.dbtime > header.time;
            let after = change.after.as_ref().map(|data| {
                let schema = tree
                    .schema
                    .as_ref()
                    .filter(|(schema, _)| !newer && fits(schema, data, large));
                decode(schema, data, large)
            });
            listed += 1;
            visit(Entry {
                fate,
                before: None,
                after,
                overwritten: None,
                change: &change,
            });
        });
        found.listed = listed;
        found.partial |= outcomes_lost || macros_lost;
        found
    }
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::column::ColumnType;
    use crate::ese::log::replay::Options;
    use crate::ese::log::replay::history::{Fate, read_logs};
    use crate::ese::log::replay::tst::*;
    use crate::fixtures::logs::seal;
    use crate::fixtures::{EseDbBuilder, Record, TableBuilder};

    /// A database whose header says it was last changed at dbtime `time`.
    fn at_time(time: u64) -> EseDb {
        let db = database_with(5, |bytes| {
            bytes[16..24].copy_from_slice(&time.to_le_bytes())
        });
        assert_eq!(db.header().time, time);
        db
    }

    /// The log of generation 1 holding `records`, as a recycled file has it: no header left.
    fn recycled(records: &[Vec<u8>]) -> Vec<u8> {
        let mut file = files(records, 8).remove(0);
        file[..4096].fill(0);
        file
    }

    type Told = Vec<(ChangeKind, Fate, Option<String>, bool)>;

    /// Carves beside a current log of generation 5, from the files of `scraps`.
    fn carved_changes(
        name: &str,
        scraps: &[(&str, Vec<u8>)],
        db: &EseDb,
        visit: &mut dyn FnMut(Entry<'_>),
    ) -> Carved {
        let dir = std::env::temp_dir().join(format!("esedb-carve-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let current = files_from(5, &[begin(), commit()]).remove(0);
        std::fs::write(dir.join("log00005.log"), current).unwrap();
        for (file, bytes) in scraps {
            std::fs::write(dir.join(file), bytes).unwrap();
        }
        let sets = EseLogSet::discover(&dir).unwrap();
        let ours = |s: &EseLogSet| s.entries.iter().any(|e| e.name == "log00005.log");
        let set = sets.into_iter().find(ours).unwrap();
        let read = read_logs(db, &set, Options { max_bytes: 1 << 20 });
        let mut listed = 0;
        read.changes(db, &set, &mut |e| listed += usize::from(e.change.carved));
        assert_eq!(listed, 0, "carved changes belong to `carved` alone");
        let summary = read.carved(db, &set, &mut |e| {
            assert!(e.change.carved && !read.followed.recordable(&e));
            visit(e);
        });
        let _ = std::fs::remove_dir_all(&dir);
        summary
    }

    fn carved(name: &str, scraps: &[(&str, Vec<u8>)], db: &EseDb) -> (Told, Carved) {
        let mut told = Vec::new();
        let summary = carved_changes(name, scraps, db, &mut |e| {
            let name = e.after.as_ref().and_then(|v| v.row.as_ref());
            let name = name.and_then(|row| row.get_str("Name"));
            told.push((e.change.kind, e.fate, name, e.after.is_some()));
        });
        (told, summary)
    }

    fn inserted() -> Vec<Vec<u8>> {
        vec![begin(), insert(2, 100, 3, "three"), commit()]
    }

    const INSERTED: ChangeKind = ChangeKind::Inserted;

    fn three(fate: Fate) -> (ChangeKind, Fate, Option<String>, bool) {
        (INSERTED, fate, Some("three".to_string()), true)
    }

    #[test]
    fn a_segment_only_a_recycled_file_holds_is_carved() {
        for file in ["logtmp.log", "logres00001.jrs"] {
            let (told, summary) = carved("tmp", &[(file, recycled(&inserted()))], &at_time(500));
            assert_eq!(told, [three(Fate::Committed)], "{file}");
            assert_eq!((summary.listed, summary.split), (1, 0));
        }
    }

    #[test]
    fn a_generation_the_logs_still_hold_is_not_carved() {
        let mut copy = files_from(5, &inserted()).remove(0);
        copy[..4096].fill(0);
        let (told, _) = carved("retained", &[("logtmp.log", copy)], &at_time(500));
        assert!(told.is_empty());
    }

    #[test]
    fn a_file_of_another_name_is_not_read() {
        let (told, _) = carved(
            "foreign",
            &[("other.log", recycled(&inserted()))],
            &at_time(500),
        );
        assert!(told.is_empty());
    }

    #[test]
    fn another_databases_record_is_left_out() {
        let mut other = insert(2, 100, 3, "three");
        other[3] = DBID + 1;
        let mut tree = insert(2, 100, 3, "three");
        tree[36..40].copy_from_slice(&999u32.to_le_bytes());
        let records = vec![begin(), other, tree, commit()];
        let (told, _) = carved(
            "other",
            &[("logtmp.log", recycled(&records))],
            &at_time(500),
        );
        assert!(told.is_empty());
    }

    #[test]
    fn a_fate_is_only_what_the_same_run_says() {
        let db = at_time(500);
        let open = [begin(), insert(2, 100, 3, "three")];
        let (told, _) = carved("open", &[("logtmp.log", recycled(&open))], &db);
        assert_eq!(told, [three(Fate::Unknown)]);
        let back = [begin(), insert(2, 100, 3, "three"), rollback()];
        let (told, _) = carved("back", &[("logtmp.log", recycled(&back))], &db);
        assert_eq!(told, [three(Fate::RolledBack)]);
        // Another file's commit ends another run.
        let scraps = [
            ("logres00001.jrs", recycled(&open)),
            ("logres00002.jrs", recycled(&[commit()])),
        ];
        let (told, _) = carved("apart", &scraps, &db);
        assert_eq!(told, [three(Fate::Unknown)]);
    }

    #[test]
    fn a_rollback_whose_beginning_is_gone_says_nothing() {
        // The level it left may be one no record shows.
        let records = [insert(2, 100, 3, "three"), rollback(), commit()];
        let (told, _) = carved("lost", &[("logtmp.log", recycled(&records))], &at_time(500));
        assert_eq!(told, [three(Fate::Unknown)]);
    }

    /// `inserted` with `change` made to the row's data.
    fn inserted_as(change: impl FnOnce(&mut Vec<u8>)) -> Vec<Vec<u8>> {
        let mut record = insert(2, 100, 3, "three");
        // The row header, three sizes and the two bytes of the key.
        let mut data = record.split_off(44 + 6 + 2);
        change(&mut data);
        let size = (data.len() as u16).to_le_bytes();
        record[48..50].copy_from_slice(&size);
        record.extend(data);
        vec![begin(), record, commit()]
    }

    #[test]
    fn a_long_value_kept_apart_leaves_the_other_columns() {
        let table = TableBuilder::new(
            "T",
            &[
                (1, ColumnType::Long, "Id"),
                (128, ColumnType::Text, "Name"),
                (256, ColumnType::LongText, "Body"),
            ],
        )
        .with_rows([Record::new().long(1, 1)]);
        let mut bytes = EseDbBuilder::new().with_table(table).build().unwrap();
        bytes[16..24].copy_from_slice(&500u64.to_le_bytes());
        bytes[24..52].copy_from_slice(&SIGNATURE);
        let db = EseDb::from_bytes(bytes).unwrap();
        // Column 256 is the long value of id 9, in the table's long-value tree.
        let records = inserted_as(|data| data.extend([0, 1, 4, 0x40, 5, 9, 0, 0, 0]));
        let (told, _) = carved("long", &[("logtmp.log", recycled(&records))], &db);
        assert_eq!(told, [three(Fate::Committed)]);
    }

    #[test]
    fn data_the_table_cannot_hold_is_not_decoded() {
        let db = at_time(500);
        // More fixed columns than the table has, then a tagged column it has not.
        let changes: [fn(&mut Vec<u8>); 2] =
            [|data| data[0] = 5, |data| data.extend([0x2C, 1, 4, 0, 1])];
        for change in changes {
            let records = inserted_as(change);
            let (told, _) = carved("fits", &[("logtmp.log", recycled(&records))], &db);
            assert_eq!(told, [(INSERTED, Fate::Committed, None, true)]);
        }
    }

    #[test]
    fn a_log_of_another_log_set_is_not_carved() {
        let mut other = files(&inserted(), 8).remove(0);
        // The signature in its header.
        other[60] ^= 0xFF;
        let scraps = [
            ("log00001.log", other),
            ("logres00001.jrs", recycled(&inserted())),
        ];
        let (told, summary) = carved("set", &scraps, &at_time(500));
        assert!(told.is_empty(), "{told:?}");
        assert_eq!(summary.other_set_files, 2);
    }

    /// AttachDB of a database that is not this one, under this one's id.
    fn attach_other() -> Vec<u8> {
        let mut record = vec![0; 75];
        record[0] = 15;
        record[3] = DBID;
        record[16..44].fill(0xEE);
        record
    }

    #[test]
    fn a_run_that_attaches_another_database_under_the_id_is_left_out() {
        let mut records = vec![attach_other()];
        records.extend(inserted());
        let (told, _) = carved(
            "other-db",
            &[("logtmp.log", recycled(&records))],
            &at_time(500),
        );
        assert!(told.is_empty(), "{told:?}");
        // Also when the record that shows it comes after.
        let mut records = inserted();
        records.push(attach_other());
        let (told, _) = carved(
            "other-db2",
            &[("logtmp.log", recycled(&records))],
            &at_time(500),
        );
        assert!(told.is_empty(), "{told:?}");
    }

    /// A recycled file of one segment for each of `segments`.
    fn recycled_sectors(segments: &[Vec<Vec<u8>>]) -> Vec<u8> {
        let mut file = vec![0; 4096];
        for (sector, records) in (1u16..).zip(segments) {
            let mut part = recycled(records)[4096..8192].to_vec();
            seal(&mut part, 1, sector);
            file.extend(part);
        }
        file
    }

    #[test]
    fn a_segment_not_read_to_its_end_ends_the_run() {
        // Past an unknown record a rollback may be lost, and the commit after it another's.
        let lost = vec![
            begin(),
            insert(2, 100, 3, "three"),
            vec![102, 0, 0, 0],
            rollback(),
        ];
        let file = recycled_sectors(&[lost, vec![commit()]]);
        let (told, summary) = carved("unknown", &[("logtmp.log", file)], &at_time(500));
        assert_eq!(told, [three(Fate::Unknown)]);
        assert_eq!(summary.unreadable_segments, 1);
    }

    #[test]
    fn a_segment_written_before_the_one_ahead_of_it_is_another_run() {
        // A reused file: sector 2 is what a longer, older log left there.
        let open = vec![begin(), insert(2, 100, 3, "three")];
        let mut file = recycled_sectors(&[open, vec![commit()]]);
        for (sector, second) in [(1usize, 30u8), (2, 10)] {
            let part = &mut file[sector * 4096..(sector + 1) * 4096];
            part[16..22].copy_from_slice(&[second, 0, 1, 1, 1, 126]);
            seal(part, 1, sector as u16);
        }
        let (told, _) = carved("older", &[("logtmp.log", file)], &at_time(500));
        assert_eq!(told, [three(Fate::Unknown)]);
    }

    #[test]
    fn data_of_other_fixed_widths_is_not_decoded() {
        // The first fixed column eight bytes long.
        let records = inserted_as(|data| {
            data.splice(8..8, [0; 4]);
            data[2] += 4;
        });
        let (told, _) = carved(
            "width",
            &[("logtmp.log", recycled(&records))],
            &at_time(500),
        );
        assert_eq!(told, [(INSERTED, Fate::Committed, None, true)]);
    }

    #[test]
    fn many_sessions_and_restarts_take_no_time() {
        let began = std::time::Instant::now();
        let mut data = Vec::new();
        for session in 0..=u16::MAX {
            data.extend([&[5u8][..], &session.to_le_bytes(), &[0x10]].concat());
        }
        data.resize(data.len() + 20_000, 23);
        fuzz_segments(&data);
        assert!(began.elapsed().as_secs() < 5);
    }

    #[test]
    fn outcomes_dropped_for_the_budget_are_told() {
        let dir = std::env::temp_dir().join(format!("esedb-carve-{}-budget", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let current = files_from(5, &[begin(), commit()]).remove(0);
        std::fs::write(dir.join("log00005.log"), current).unwrap();
        let mut two = inserted();
        two.extend([begin(), commit()]);
        std::fs::write(dir.join("logtmp.log"), recycled(&two)).unwrap();
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        // Room for the segment, none for how its transaction ended.
        let db = at_time(500);
        let read = read_logs(
            &db,
            &set,
            Options {
                max_bytes: NOTE_WEIGHT,
            },
        );
        let summary = read.carved(&db, &set, &mut |_| {});
        let _ = std::fs::remove_dir_all(&dir);
        assert!(summary.partial);
    }

    #[test]
    fn what_the_record_says_of_itself_is_kept() {
        let mut again = insert(2, 100, 3, "three");
        again[0] = 30;
        let undone = undo(2, 101, 1, 1, &[0x7F, 3]);
        // Last: the insert's body framed as a flag insert's is read past its end.
        let records = [begin(), undone, again, commit()];
        let dir = [("logtmp.log", recycled(&records))];
        let mut seen = Vec::new();
        carved_changes("self", &dir, &at_time(500), &mut |e| {
            seen.push((e.change.kind, e.change.reused, e.change.takes_back));
        });
        let undone = (ChangeKind::Undone, false, Some(INSERTED));
        assert_eq!(seen, [undone, (INSERTED, true, None)]);
    }

    #[test]
    fn data_newer_than_the_database_is_not_decoded() {
        let (told, _) = carved(
            "newer",
            &[("logtmp.log", recycled(&inserted()))],
            &at_time(50),
        );
        assert_eq!(told, [(INSERTED, Fate::Committed, None, true)]);
    }

    #[test]
    fn a_segment_in_two_files_is_listed_once() {
        let scraps = [
            ("logres00001.jrs", recycled(&inserted())),
            ("logtmp.log", recycled(&inserted())),
        ];
        let (told, _) = carved("twice", &scraps, &at_time(500));
        assert_eq!(told, [three(Fate::Committed)]);
    }

    #[test]
    fn garbage_and_torn_segments_give_nothing() {
        let mut torn = recycled(&inserted());
        torn[4096 + 100] ^= 0xFF;
        let noise: Vec<u8> = (0..40_000u32).map(|i| (i * 7919 % 251) as u8).collect();
        let scraps = [
            ("logtmp.log", torn),
            ("logres00001.jrs", noise),
            ("logres00002.jrs", vec![0; 100]),
        ];
        let (told, summary) = carved("garbage", &scraps, &at_time(500));
        assert!(told.is_empty() && !summary.partial);
    }

    #[test]
    fn a_record_split_over_a_lost_segment_is_counted() {
        // The last piece of a record whose first is gone.
        let mut piece = vec![77, 4, 0];
        piece.extend([1, 2, 3, 4]);
        let mut records = vec![piece];
        records.extend(inserted());
        let (told, summary) = carved(
            "split",
            &[("logtmp.log", recycled(&records))],
            &at_time(500),
        );
        assert_eq!(told, [three(Fate::Committed)]);
        assert_eq!(summary.split, 1);
    }

    #[test]
    fn a_record_in_two_versions_of_a_segment_is_listed_once_with_its_end() {
        let whole = recycled(&inserted());
        let part = recycled(&[begin(), insert(2, 100, 3, "three")]);
        for (name, first, second) in [("grown", &part, &whole), ("shrunk", &whole, &part)] {
            let scraps = [
                ("logres00001.jrs", first.clone()),
                ("logtmp.log", second.clone()),
            ];
            let (told, summary) = carved(name, &scraps, &at_time(500));
            assert_eq!(told, [three(Fate::Committed)]);
            assert_eq!(summary.listed, 1);
        }
    }

    #[test]
    fn versions_that_end_a_change_differently_are_both_listed() {
        let undone = [begin(), insert(2, 100, 3, "three"), rollback()];
        let scraps = [
            ("logres00001.jrs", recycled(&inserted())),
            ("logtmp.log", recycled(&undone)),
        ];
        let (told, _) = carved("differ", &scraps, &at_time(500));
        assert_eq!(told, [three(Fate::Committed), three(Fate::RolledBack)]);
    }

    #[test]
    fn changes_of_one_transaction_share_its_number_and_run() {
        let records = [
            begin(),
            insert(2, 100, 3, "three"),
            insert(3, 101, 4, "four"),
            commit(),
            begin(),
            insert(4, 102, 5, "five"),
            commit(),
        ];
        let mut told = Vec::new();
        carved_changes(
            "trx",
            &[("logtmp.log", recycled(&records))],
            &at_time(500),
            &mut |e| told.push((e.change.transaction, e.change.run)),
        );
        assert!(told.iter().all(|(t, run)| t.is_some() && run.is_some()));
        assert_eq!(told[0], told[1]);
        assert_ne!(told[1].0, told[2].0);
    }

    /// A table with a long-value tree, and a record of that tree in the object `object` names.
    fn long_value_record(object: Option<u32>) -> (EseDb, Vec<Vec<u8>>) {
        let (db, mut records) = long_value_change();
        if let Some(object) = object {
            records[1][40..44].copy_from_slice(&object.to_le_bytes());
        }
        (db, records)
    }

    #[test]
    fn a_long_value_change_is_carved_raw() {
        let (db, records) = long_value_record(None);
        let mut told = Vec::new();
        carved_changes("lv", &[("logtmp.log", recycled(&records))], &db, &mut |e| {
            let after = e.after.map(|v| (v.row.is_none(), v.raw));
            told.push((e.change.long_value, e.change.table.clone(), after));
        });
        let chunk = Some((true, b"new chunk".to_vec()));
        assert_eq!(told, [(true, Some("T".to_string()), chunk)]);
    }

    #[test]
    fn a_long_value_of_another_object_is_left_out() {
        let (db, records) = long_value_record(Some(9999));
        let mut listed = 0;
        carved_changes(
            "lv-other",
            &[("logtmp.log", recycled(&records))],
            &db,
            &mut |_| listed += 1,
        );
        assert_eq!(listed, 0);
    }

    #[cfg(feature = "json")]
    #[test]
    fn history_lists_carved_changes_and_labels_them() {
        use crate::ese::log::replay::history::history;
        use crate::ese::remnants::json::history_line;
        let dir = std::env::temp_dir().join(format!("esedb-carve-{}-history", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let current = files_from(5, &[begin(), commit()]).remove(0);
        std::fs::write(dir.join("log00005.log"), current).unwrap();
        std::fs::write(dir.join("logtmp.log"), recycled(&inserted())).unwrap();
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut lines = Vec::new();
        let result = history(
            &at_time(500),
            &set,
            Options { max_bytes: 1 << 20 },
            &mut |e| {
                lines.push(history_line("db", &e));
            },
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(result.carved.listed, 1);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["carved"], true);
        assert_eq!(lines[0]["database_match"], "unverified");
        assert!(lines[0]["transaction"]["run"].is_u64());
        // Nothing was compared with the file.
        assert!(lines[0].get("in_file").is_none());
        assert_eq!(lines[0]["log"]["generation"], 1);
    }
}
