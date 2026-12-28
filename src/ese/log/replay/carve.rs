//! Changes held only by segments the engine no longer reads: what a recycled log, the `tmp` log
//! and the reserve files still carry of earlier generations.
//!
//! Nothing here is applied to a page, remembered or made a record: a segment says neither which
//! log set it was of nor what came between it and the database as it is.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::history::{Entry, Fate, LogRead, decode};
use super::record::{Op, RowRecord};
use super::{Change, change_kind, same_file, unverified};
use crate::EseDb;
use crate::ese::catalog::TableDef;
use crate::ese::column::TableSchema;
use crate::ese::db::Columns;
use crate::ese::lgpos::Lgpos;
use crate::ese::log::EseLogSet;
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
    /// The budget stopped the carving short, or a file could not be read.
    pub partial: bool,
}

/// A record waiting for its other pieces: where it began, its length, its bytes.
type Pieces = Option<(Lgpos, usize, Vec<u8>)>;

/// The records of one segment, joined with what `pieces` waits for.
fn records(
    run: u32,
    generation: u32,
    sector: u16,
    data: &[u8],
    pieces: &mut Pieces,
    split: &mut u64,
    visit: &mut dyn FnMut(u32, Lgpos, &[u8]),
) {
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
                let Some(head) = rest.get(..7) else { break };
                let (total, size) = (le_u32(head, 1) as usize, le_u16(head, 5));
                let Some(piece) = rest.get(7..7 + usize::from(size)) else {
                    break;
                };
                *split += u64::from(pieces.take().is_some());
                if piece.len() < total && total <= crate::ese::log::record::MAX_RECORD_LEN {
                    *pieces = Some((at, total, piece.to_vec()));
                }
                pos += 7 + usize::from(size);
            }
            FRAGMENT => {
                let Some(head) = rest.get(..3) else { break };
                let size = usize::from(le_u16(head, 1));
                let Some(piece) = rest.get(3..3 + size) else {
                    break;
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
                    break;
                };
                visit(run, at, record);
                pos += record.len();
            }
        }
    }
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
    let Ok(names) = set.scraps() else {
        found.partial = true;
        return;
    };
    // A segment copied to several files is read once.
    let mut seen: HashSet<(u32, u16, u64)> = HashSet::new();
    let mut run = 0u32;
    for name in names {
        let Ok(reader) = set.open_scrap(&name) else {
            found.partial = true;
            continue;
        };
        let count = (reader.total_size() / SEGMENT).min(MAX_SEGMENTS);
        let mut last: Option<(u32, usize)> = None;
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
            if last != Some((generation, index - 1)) {
                run = run.wrapping_add(1);
                found.split += u64::from(pieces.take().is_some());
            }
            last = Some((generation, index));
            records(
                run,
                generation,
                sector,
                &data,
                &mut pieces,
                &mut found.split,
                visit,
            );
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
}

/// Follows the transactions and structural changes of the runs. Both readings take the same
/// records in the same order, so they number transactions alike.
#[derive(Default)]
struct Tracker {
    run: u32,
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
            self.sessions.clear();
        }
        self.sessions.entry(session).or_default()
    }

    fn take(&mut self, run: u32, record: &[u8]) -> Seen {
        let Some(&kind) = record.first() else {
            return Seen::Nothing;
        };
        // The engine started or stopped, or a database came or went: no transaction goes on.
        if matches!(kind, 2 | 3 | 14 | 15 | 16 | 23) {
            self.session(run, 0);
            for state in self.sessions.values_mut() {
                *state = Session {
                    number: state.number.wrapping_add(1),
                    ..Session::default()
                };
            }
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

/// Whether `data` holds no column the table does not have.
fn fits(schema: &TableSchema, data: &[u8], large: bool) -> bool {
    let Ok(entry) = TableValueEntry::from_bytes(data, large) else {
        return false;
    };
    let last = |from: u16, to: u16| {
        let ids = schema.columns.iter().map(|c| c.id);
        ids.filter(|id| (from..to).contains(id)).max()
    };
    u16::from(entry.header.last_fixed_column_id) <= last(1, 128).unwrap_or(0)
        && u16::from(entry.header.last_variable_column_id) <= last(128, 256).unwrap_or(127)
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

/// A table's columns, for the rows carved of its tree.
type Table<'a> = (&'a TableDef, Option<(TableSchema, Arc<Columns>)>);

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
        let tables: HashMap<(u32, u32), Table<'_>> = catalog
            .tables
            .iter()
            .map(|def| {
                let schema = def.schema();
                let columns = Columns::of(&schema);
                ((def.table_id, def.fdp_page), (def, Some((schema, columns))))
            })
            .collect();
        let large = large_page_tags(header.file_format_revision, header.page_size);
        let max_notes = self.followed.budget() / NOTE_WEIGHT;

        // How each transaction and structural change ended comes after its changes.
        let mut outcomes: HashMap<Key, Fate> = HashMap::new();
        let mut macros: HashMap<(u32, u16, u64), Option<bool>> = HashMap::new();
        let mut tracker = Tracker::default();
        let mut first = Carved::default();
        walk(set, max_notes, &mut first, &mut |run, _, record| {
            let room = outcomes.len() + macros.len() < max_notes;
            match tracker.take(run, record) {
                Seen::Ended(key, fate) if room => {
                    outcomes.insert(key, fate);
                }
                Seen::Macro(key, committed) if room => {
                    macros.insert(key, committed);
                }
                _ => {}
            }
        });

        let mut tracker = Tracker::default();
        let mut listed = 0;
        walk(set, max_notes, &mut found, &mut |run, at, bytes| {
            tracker.take(run, bytes);
            let Some(record) = RowRecord::parse(bytes) else {
                return;
            };
            let key = tracker.of(run, record.session);
            if record.space || !bytes.get(3).is_some_and(|id| ids.contains(id)) {
                return;
            }
            let Some((def, schema)) = tables.get(&(record.object, record.tree)) else {
                return;
            };
            let Some(kind) = change_kind(&record.op) else {
                return;
            };
            let values = unverified(&record);
            let fate = match macros.get(&(run, record.session, record.dbtime)) {
                Some(Some(false)) => Fate::GivenUp,
                Some(None) => Fate::Unknown,
                _ if record.level == 0 && !record.versioned => Fate::NoTransaction,
                _ => outcomes.get(&key).copied().unwrap_or(Fate::Unknown),
            };
            let change = Change {
                carved: true,
                unsettled: false,
                at,
                transaction: None,
                kind,
                table: Some(def.name.clone()),
                long_value: false,
                object: record.object,
                page: record.page,
                key: values.key,
                before: None,
                before_from: None,
                before_attach: false,
                after: values.after,
                verified: false,
                abandoned: fate == Fate::GivenUp,
                in_file: false,
                version: record.versioned.then_some(record.version),
                overwritten: None,
                reused: false,
                takes_back: None,
                record: bytes.to_vec(),
            };
            // Columns added since the database last changed cannot be what this was written with.
            let newer = header.time != 0 && record.dbtime > header.time;
            let after = change.after.as_ref().map(|data| {
                let schema = schema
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
        found
    }
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::column::ColumnType;
    use crate::ese::log::replay::history::{Fate, read_logs};
    use crate::ese::log::replay::tst::*;
    use crate::ese::log::replay::{ChangeKind, Options};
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

    /// What is carved beside a current log of generation 5, from the files of `scraps`.
    fn carved(name: &str, scraps: &[(&str, Vec<u8>)], db: &EseDb) -> (Told, Carved) {
        let dir = std::env::temp_dir().join(format!("esedb-carve-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let current = files_from(5, &[begin(), commit()]).remove(0);
        std::fs::write(dir.join("log00005.log"), current).unwrap();
        for (file, bytes) in scraps {
            std::fs::write(dir.join(file), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let read = read_logs(db, &set, Options { max_bytes: 1 << 20 });
        let mut listed = 0;
        read.changes(db, &set, &mut |e| listed += usize::from(e.change.carved));
        assert_eq!(listed, 0, "carved changes belong to `carved` alone");
        let mut told = Vec::new();
        let summary = read.carved(db, &set, &mut |e| {
            assert!(e.change.carved && !read.followed.recordable(&e));
            let name = e.after.as_ref().and_then(|v| v.row.as_ref());
            let name = name.and_then(|row| row.get_str("Name"));
            told.push((e.change.kind, e.fate, name, e.after.is_some()));
        });
        let _ = std::fs::remove_dir_all(&dir);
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
        assert_eq!(lines[0]["log"]["generation"], 1);
    }
}
