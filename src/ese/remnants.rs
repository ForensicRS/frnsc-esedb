//! A table's current rows and its remnants in one labelled stream.
//!
//! A remnant is a row the table's pages still hold and its tree no longer offers: an entry
//! flagged deleted, or a record carved from a page's free space. A remnant is not the same as a
//! deleted row: it can share its key with a current row, so each one says how it relates to it.
//! Only pages still linked into the table are searched.

#[cfg(feature = "json")]
pub mod json;

use std::collections::{HashMap, HashSet};
use std::ops::ControlFlow;

use forensic_rs::err::{ForensicError, ForensicResult};
use forensic_rs::provenance::Locus;
use forensic_rs::traits::db::IncompleteScan;

use crate::EseDb;
use crate::ese::column::{ColumnDef, ColumnType, OwnedColumnValue};
use crate::ese::db::Row;
use crate::ese::log::replay::history::Replayed;
use crate::ese::log::replay::node_at;
use crate::ese::recovery::{
    RecoveredRow, defunct::visit_defunct, slack::visit_slack, tagged_locus,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Current,
    /// An entry still on its page, flagged deleted.
    FlaggedDeleted,
    /// A record found in free space by its shape alone: it can be a false match.
    Carved,
    /// An entry flagged deleted that only an insert which never committed left: it was never
    /// a record of the table.
    NeverCommitted,
    /// A row the file holds in a table the recovered database does not have: the logs drop it.
    FileOnly,
}

/// Which state of the database a record was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Image {
    /// The database file as it is.
    File,
    /// What recovery would make of it.
    Replayed,
}

/// Where a record of a recovered database comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub image: Image,
    /// The replay changed the record's page.
    pub replayed_page: bool,
}

/// How a remnant compares with the current rows of its key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// No current row has its key.
    NoneCurrent,
    /// A current row has every column equal, and every column was read.
    Same,
    Differs,
    /// No difference was found, but some columns of the remnant were not read.
    PartlyCompared,
    /// No key was given, the key was not read, or the current rows could not all be indexed.
    NotCompared,
}

/// What no scan reads.
pub const NOT_SEARCHED: &str = "freed pages and secondary indexes";

/// To say beside any carved record.
pub const CARVED_CAVEAT: &str =
    "carved records are found by their shape alone and can be false matches";

/// Most current rows of one key a remnant is compared with.
const MAX_PLACES: usize = 64;

/// One row, current or remnant.
pub struct Labelled<'a> {
    pub table: &'a str,
    pub state: State,
    /// `None` for a current row.
    pub relation: Option<Relation>,
    pub locus: Option<Locus>,
    pub row: &'a Row,
    /// Columns that were not read, or may not have been, so an empty one is not a stored null.
    pub not_read: &'a [String],
    /// `None` when no log was replayed.
    pub source: Option<Source>,
}

#[derive(Debug, Clone, Copy)]
pub struct Options<'a> {
    /// Yield current rows, and remnants.
    pub current: bool,
    pub remnants: bool,
    /// Columns that name a row, to relate remnants to current rows.
    pub key: &'a [&'a str],
    /// Most bytes of current keys held. Past it, a remnant with no hit is not compared.
    pub max_index_bytes: usize,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Self {
            current: true,
            remnants: true,
            key: &[],
            max_index_bytes: 64 << 20,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableScan {
    pub current: u64,
    pub flagged_deleted: u64,
    pub carved: u64,
    pub never_committed: u64,
    pub file_only: u64,
    /// Candidates the admission checks dropped.
    pub rejected: u64,
    /// What could not be read of the table.
    pub incomplete: Option<IncompleteScan>,
}

/// Where the current rows of one key are.
#[derive(Default)]
struct Places {
    at: Vec<(u32, u16)>,
    /// There are more than [`MAX_PLACES`].
    more: bool,
}

/// The current rows by key.
#[derive(Default)]
struct Index {
    rows: HashMap<Vec<String>, Places>,
    held: usize,
    /// A current row was left out for want of room.
    dropped: bool,
    /// The current rows could not all be read.
    damaged: bool,
}

impl Index {
    fn add(&mut self, key: Vec<String>, at: (u32, u16), max: usize) {
        // The strings and their headers, and the entry that holds them.
        let weight = 64 + key.iter().map(|k| k.len() + 24).sum::<usize>();
        if self.held.saturating_add(weight) > max {
            self.dropped = true;
            return;
        }
        let places = self.rows.entry(key).or_default();
        if places.at.len() == MAX_PLACES {
            places.more = true;
            return;
        }
        self.held += weight;
        places.at.push(at);
    }
}

/// The value as it is stored: how it prints can be the same for two different ones.
fn stored(value: &OwnedColumnValue) -> String {
    use OwnedColumnValue as V;
    let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
    match value {
        V::Text(t) | V::LongText(t) => hex(t),
        V::Binary(b) | V::LongBinary(b) => hex(b),
        V::DateTime(d) => d.raw().to_string(),
        V::MultiValue(m) => hex(&m.raw),
        other => other.to_string(),
    }
}

/// `None` if a key column is null or was not read.
fn key_of(row: &Row, key: &[&str]) -> Option<Vec<String>> {
    key.iter()
        .map(|name| row.get(name).filter(|v| !v.is_null()).map(stored))
        .collect()
}

fn same_value(a: &OwnedColumnValue, b: &OwnedColumnValue) -> bool {
    use OwnedColumnValue as V;
    match (a, b) {
        (V::Text(x), V::Text(y)) | (V::LongText(x), V::LongText(y)) => x[..] == y[..],
        (V::DateTime(x), V::DateTime(y)) => x.raw() == y.raw(),
        (V::MultiValue(x), V::MultiValue(y)) => x.raw == y.raw,
        _ => {
            std::mem::discriminant(a) == std::mem::discriminant(b) && a.to_string() == b.to_string()
        }
    }
}

fn compare(remnant: &Row, current: &Row, not_read: &[String]) -> Relation {
    let mut unread = false;
    for (name, value) in remnant.iter() {
        if not_read.iter().any(|n| n == name) {
            unread = true;
            continue;
        }
        if current.get(name).is_none_or(|c| !same_value(value, c)) {
            return Relation::Differs;
        }
    }
    if unread {
        Relation::PartlyCompared
    } else {
        Relation::Same
    }
}

fn is_long(column: &ColumnDef) -> bool {
    matches!(
        column.col_type,
        ColumnType::LongText | ColumnType::LongBinary
    )
}

/// A null, or several values with a null among them.
fn has_null(value: Option<&OwnedColumnValue>) -> bool {
    value.is_none_or(|v| {
        v.is_null()
            || v.as_multi_value()
                .is_some_and(|values| values.iter().any(OwnedColumnValue::is_null))
    })
}

/// Columns a remnant of this kind may hold and that were not read; for a current row, the long
/// columns that may be among what it lost.
pub(crate) fn not_read(columns: &[ColumnDef], row: &Row, state: State) -> Vec<String> {
    columns
        .iter()
        .filter(|c| match state {
            // Tagged columns of a carved record are never decoded.
            State::Carved => c.is_tagged(),
            // A long value is not followed: its id may have been reused.
            State::FlaggedDeleted => is_long(c) && has_null(row.get(&c.name)),
            State::Current | State::NeverCommitted | State::FileOnly => {
                is_long(c) && has_null(row.get(&c.name))
            }
        })
        .map(|c| c.name.clone())
        .collect()
}

/// Every current row of `table`, then its flagged entries, then its carved records, each in page
/// order, until `visit` says to stop.
pub fn scan_table(
    db: &EseDb,
    table: &str,
    options: &Options<'_>,
    visit: &mut dyn FnMut(Labelled<'_>) -> ControlFlow<()>,
) -> ForensicResult<TableScan> {
    scan(db, None, table, options, visit)
}

/// [`scan_table`] over a database and its recovery. Current rows are the recovered ones and
/// remnants are compared with them. Flagged entries come from the recovered state, and from the
/// file's pages the replay changed; carved records from the file, as a replayed page's free
/// space is no state Windows held.
pub fn scan_replayed(
    file: &EseDb,
    replayed: &Replayed,
    table: &str,
    options: &Options<'_>,
    visit: &mut dyn FnMut(Labelled<'_>) -> ControlFlow<()>,
) -> ForensicResult<TableScan> {
    scan(&replayed.db, Some((file, replayed)), table, options, visit)
}

/// Where remnants are looked for.
struct Pass<'d> {
    db: &'d EseDb,
    image: Image,
    state: State,
    changed_only: bool,
}

fn scan(
    db: &EseDb,
    recovery: Option<(&EseDb, &Replayed)>,
    table: &str,
    options: &Options<'_>,
    visit: &mut dyn FnMut(Labelled<'_>) -> ControlFlow<()>,
) -> ForensicResult<TableScan> {
    // A table may be in only one of the two: created by the logs, or dropped by them.
    let file = recovery.and_then(|(file, _)| file.table(table).ok().map(|t| (file, t)));
    let (current, handle) = match (db.table(table), &file) {
        (Ok(handle), _) => (true, handle),
        (Err(_), Some((file, _))) => (false, file.table(table)?),
        (Err(error), None) => return Err(error),
    };
    let columns = handle.columns();
    let table = handle.name();
    let changed = |page: u64| {
        recovery.is_some_and(|(_, r)| {
            u32::try_from(page).is_ok_and(|p| r.report.pages_changed.binary_search(&p).is_ok())
        })
    };
    let source = |image: Image, locus: Option<Locus>| {
        recovery.map(|_| Source {
            image,
            replayed_page: match locus {
                Some(Locus::Record { page, .. } | Locus::PageOffset { page, .. }) => changed(page),
                _ => false,
            },
        })
    };
    if let Some(missing) = options
        .key
        .iter()
        .find(|k| !columns.iter().any(|c| c.name.eq_ignore_ascii_case(k)))
    {
        return Err(ForensicError::missing_data(
            "column",
            format!("{table} has no column {missing}").into(),
        ));
    }
    let mut counts = TableScan::default();
    let index_wanted = options.remnants && !options.key.is_empty();
    let mut index = Index::default();
    // A table only the file holds has its rows there, and they are given as such.
    let (row_state, row_image) = match current {
        true => (State::Current, Image::Replayed),
        false => (State::FileOnly, Image::File),
    };
    if options.current || (index_wanted && current) {
        let mut rows = handle.iter_rows();
        let mut lost = rows.lost();
        while let Some(row) = rows.next() {
            // A null of a row that lost something is not known to be a stored one.
            let unread = match rows.lost() > lost {
                true => not_read(columns, &row, State::Current),
                false => Vec::new(),
            };
            lost = rows.lost();
            let at = rows.current_locus();
            match current {
                true => counts.current += 1,
                false => counts.file_only += 1,
            }
            if index_wanted
                && current
                && let (Some(key), Some(at)) = (key_of(&row, options.key), at)
            {
                index.add(key, at, options.max_index_bytes);
            }
            if options.current {
                let locus = at.map(|(page, tag)| tagged_locus(page, tag));
                let record = Labelled {
                    source: source(row_image, locus),
                    table,
                    state: row_state,
                    relation: None,
                    locus,
                    row: &row,
                    not_read: &unread,
                };
                if visit(record).is_break() {
                    return Ok(counts);
                }
            }
        }
        counts.incomplete = rows.incomplete_scan();
        index.damaged = counts.incomplete.is_some();
    }
    if !options.remnants {
        return Ok(counts);
    }
    // One cursor for every look-up, so the table's long values are loaded once.
    let lookup = (index_wanted && current).then(|| handle.iter_rows());
    let mut passes = Vec::new();
    let mut pass = |db, image, state, changed_only| {
        passes.push(Pass {
            db,
            image,
            state,
            changed_only,
        })
    };
    match &file {
        Some((file, _)) => {
            if current {
                pass(db, Image::Replayed, State::FlaggedDeleted, false);
            }
            pass(file, Image::File, State::FlaggedDeleted, current);
            pass(file, Image::File, State::Carved, false);
        }
        None => {
            let image = match recovery {
                Some(_) => Image::Replayed,
                None => Image::File,
            };
            pass(db, image, State::FlaggedDeleted, false);
            // A table the logs created has no free space Windows ever held.
            if recovery.is_none() {
                pass(db, image, State::Carved, false);
            }
        }
    }
    // Flagged entries given from a changed page of the recovered state, so the file's equal
    // ones are not given again. Past the index budget they are.
    let mut given: HashSet<(u64, Vec<u8>, Vec<u8>)> = HashSet::new();
    let mut given_bytes = 0usize;
    let mut stopped = false;
    for Pass {
        db: from,
        image,
        state,
        changed_only,
    } in passes
    {
        if stopped {
            break;
        }
        let columns = from.table(table)?.columns();
        let mut emit = |found: RecoveredRow| {
            let locus = found.locus();
            let at = match locus {
                Locus::Record { page, slot } => Some((page, u16::try_from(slot).ok())),
                Locus::PageOffset { page, .. } => Some((page, None)),
                _ => None,
            };
            if changed_only && !at.is_some_and(|(page, _)| changed(page)) {
                return ControlFlow::Continue(());
            }
            let node = match (recovery, state, at) {
                (Some(_), State::FlaggedDeleted, Some((page, Some(tag)))) => u32::try_from(page)
                    .ok()
                    .and_then(|number| node_at(from, number, tag))
                    .map(|(key, data)| (page, key, data)),
                _ => None,
            };
            let never = node.as_ref().is_some_and(|(_, key, data)| {
                recovery.is_some_and(|(_, r)| r.uncommitted.contains(table, key, data))
            });
            if let Some(node) = node {
                match image {
                    Image::File if given.contains(&node) => return ControlFlow::Continue(()),
                    Image::Replayed if changed(node.0) => {
                        let weight = 96 + node.1.len() + node.2.len();
                        if given_bytes.saturating_add(weight) <= options.max_index_bytes {
                            given_bytes += weight;
                            given.insert(node);
                        }
                    }
                    _ => {}
                }
            }
            let row = found.value();
            let unread = not_read(columns, row, state);
            let relation = match key_of(row, options.key).filter(|_| index_wanted) {
                None => Relation::NotCompared,
                Some(key) => match index.rows.get(&key) {
                    Some(places) => {
                        let mut relation = Relation::NotCompared;
                        for &(page, tag) in &places.at {
                            let Some(current) =
                                lookup.as_ref().and_then(|rows| db.row_at(rows, page, tag))
                            else {
                                continue;
                            };
                            relation = compare(row, &current, &unread);
                            if relation != Relation::Differs {
                                break;
                            }
                        }
                        // An equal row may be among those not compared.
                        if relation == Relation::Differs && (places.more || index.dropped) {
                            relation = Relation::NotCompared;
                        }
                        relation
                    }
                    None if index.dropped || index.damaged => Relation::NotCompared,
                    None => Relation::NoneCurrent,
                },
            };
            let state = match (never, state) {
                (true, _) => State::NeverCommitted,
                (false, state) => state,
            };
            match state {
                State::Carved => counts.carved += 1,
                State::NeverCommitted => counts.never_committed += 1,
                _ => counts.flagged_deleted += 1,
            }
            let flow = visit(Labelled {
                source: source(image, Some(found.locus())),
                table,
                state,
                relation: Some(relation),
                locus: Some(found.locus()),
                row,
                not_read: &unread,
            });
            stopped |= flow.is_break();
            flow
        };
        let stats = match state {
            State::Carved => visit_slack(from, table, &mut emit)?,
            _ => visit_defunct(from, table, &mut emit)?,
        };
        counts.rejected += stats.rows_rejected as u64;
        counts.incomplete = counts.incomplete.or(stats.incomplete);
    }
    Ok(counts)
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::column::ColumnType;
    use crate::ese::page::entries::table_value::TAGGED_LONG_VALUE;
    use crate::fixtures::{EseDbBuilder, Record, TableBuilder};

    fn table() -> TableBuilder {
        TableBuilder::new(
            "T",
            &[(1, ColumnType::Long, "Id"), (2, ColumnType::Long, "Value")],
        )
    }

    fn row(id: i32, value: i32) -> Record {
        Record::new().long(1, id).long(2, value)
    }

    fn open(table: TableBuilder) -> EseDb {
        EseDb::from_bytes(EseDbBuilder::new().with_table(table).build().unwrap()).unwrap()
    }

    type Seen = (State, Option<Relation>, Vec<String>);

    fn scan(db: &EseDb, key: &[&str], max_index_bytes: usize) -> (Vec<Seen>, TableScan) {
        let options = Options {
            key,
            max_index_bytes,
            ..Options::default()
        };
        let mut seen = Vec::new();
        let scan = scan_table(db, "T", &options, &mut |r| {
            seen.push((r.state, r.relation, r.not_read.to_vec()));
            ControlFlow::Continue(())
        })
        .unwrap();
        (seen, scan)
    }

    /// The relations of the remnants, scanned by `Id`.
    fn relations(db: &EseDb) -> Vec<Option<Relation>> {
        scan(db, &["Id"], 1 << 20)
            .0
            .into_iter()
            .filter(|(state, ..)| *state != State::Current)
            .map(|(_, relation, _)| relation)
            .collect()
    }

    #[test]
    fn a_remnant_with_no_current_row() {
        let db = open(table().with_row(row(1, 10)).deleted_row(row(2, 20)));
        let (seen, counts) = scan(&db, &["id"], 1 << 20);
        assert_eq!(
            seen,
            [
                (State::Current, None, vec![]),
                (State::FlaggedDeleted, Some(Relation::NoneCurrent), vec![]),
            ]
        );
        assert_eq!((counts.current, counts.flagged_deleted), (1, 1));
    }

    #[test]
    fn a_remnant_equal_to_its_current_row_is_same() {
        let db = open(table().with_row(row(1, 10)).deleted_row(row(1, 10)));
        assert_eq!(relations(&db), [Some(Relation::Same)]);
    }

    #[test]
    fn a_remnant_that_differs() {
        let db = open(table().with_row(row(1, 10)).deleted_row(row(1, 99)));
        assert_eq!(relations(&db), [Some(Relation::Differs)]);
    }

    #[test]
    fn any_of_several_current_rows_can_make_it_same() {
        let db = open(
            table()
                .with_row(row(1, 10))
                .with_row(row(1, 11))
                .deleted_row(row(1, 11)),
        );
        assert_eq!(relations(&db), [Some(Relation::Same)]);
    }

    #[test]
    fn an_unread_long_value_makes_it_partly_compared() {
        let with_text = |value: i32| row(1, value).tagged_with_flags(256, TAGGED_LONG_VALUE, [1u8]);
        let table = TableBuilder::new(
            "T",
            &[
                (1, ColumnType::Long, "Id"),
                (2, ColumnType::Long, "Value"),
                (256, ColumnType::LongText, "Text"),
            ],
        )
        .long_value(1, &[b"text"])
        .with_row(with_text(10))
        .deleted_row(with_text(10));
        let db = open(table);
        let (seen, _) = scan(&db, &["Id"], 1 << 20);
        assert_eq!(
            seen[1],
            (
                State::FlaggedDeleted,
                Some(Relation::PartlyCompared),
                vec!["Text".to_string()]
            )
        );
    }

    #[test]
    fn a_null_key_is_not_compared() {
        let db = open(
            table()
                .with_row(row(1, 10))
                .deleted_row(Record::new().long(1, 2)),
        );
        let (seen, _) = scan(&db, &["Value"], 1 << 20);
        assert_eq!(seen[1].1, Some(Relation::NotCompared));
    }

    #[test]
    fn a_damaged_current_tree_gives_no_none_current() {
        let db = open(
            table()
                .with_row(row(1, 10))
                .damaged_row()
                .deleted_row(row(2, 20)),
        );
        assert_eq!(relations(&db), [Some(Relation::NotCompared)]);
        assert!(scan(&db, &["Id"], 1 << 20).1.incomplete.is_some());
    }

    #[test]
    fn an_index_over_budget_gives_not_compared() {
        let db = open(table().with_row(row(1, 10)).deleted_row(row(1, 10)));
        let (seen, _) = scan(&db, &["Id"], 0);
        assert_eq!(seen[1].1, Some(Relation::NotCompared));
    }

    #[test]
    fn no_key_means_not_compared() {
        let db = open(table().with_row(row(1, 10)).deleted_row(row(1, 10)));
        assert_eq!(scan(&db, &[], 1 << 20).0[1].1, Some(Relation::NotCompared));
    }

    #[test]
    fn a_key_is_the_stored_value_not_its_text() {
        // Two FILETIMEs: read as OLE dates they print the same.
        let when = |ticks: u64| Record::new().fixed(1, ticks.to_le_bytes()).long(2, 1);
        let table = TableBuilder::new(
            "T",
            &[
                (1, ColumnType::DateTime, "When"),
                (2, ColumnType::Long, "Value"),
            ],
        )
        .with_row(when(133_000_000_000_000_000))
        .deleted_row(when(133_000_000_900_000_000));
        let (seen, _) = scan(&open(table), &["When"], 1 << 20);
        assert_eq!(seen[1].1, Some(Relation::NoneCurrent));
    }

    #[test]
    fn a_current_row_left_out_of_the_index_gives_no_differs() {
        let db = open(
            table()
                .with_row(row(1, 10))
                .with_row(row(1, 11))
                .deleted_row(row(1, 11)),
        );
        // Room for one entry only.
        let (seen, _) = scan(&db, &["Id"], 100);
        assert_eq!(seen[2].1, Some(Relation::NotCompared));
    }

    #[test]
    fn a_key_with_too_many_current_rows_is_not_compared_past_the_cap() {
        let mut t = table();
        for value in 0..=MAX_PLACES as i32 {
            t = t.with_row(row(1, value));
        }
        let db = open(t.deleted_row(row(1, MAX_PLACES as i32)));
        assert_eq!(relations(&db), [Some(Relation::NotCompared)]);
    }

    #[test]
    fn a_current_row_with_a_lost_long_value_says_so() {
        let table = TableBuilder::new(
            "T",
            &[
                (1, ColumnType::Long, "Id"),
                (256, ColumnType::LongText, "Text"),
            ],
        )
        .long_value(1, &[b"text"])
        .with_row(
            Record::new()
                .long(1, 1)
                .tagged_with_flags(256, TAGGED_LONG_VALUE, [9u8]),
        );
        let (seen, _) = scan(&open(table), &[], 0);
        assert_eq!(seen[0].2, ["Text"]);
    }

    #[test]
    fn a_carved_record_is_labelled_and_lists_what_was_not_decoded() {
        let table = TableBuilder::new(
            "T",
            &[
                (1, ColumnType::Long, "Id"),
                (2, ColumnType::Long, "Value"),
                (256, ColumnType::LongText, "Text"),
            ],
        )
        .with_row(row(1, 10))
        .carved_row(row(2, 20));
        let (seen, counts) = scan(&open(table), &["Id"], 1 << 20);
        assert_eq!(
            seen[1],
            (
                State::Carved,
                Some(Relation::NoneCurrent),
                vec!["Text".to_string()]
            )
        );
        assert_eq!(counts.carved, 1);
    }

    #[test]
    fn a_null_inside_a_flagged_multi_value_long_column_is_not_read() {
        use crate::ese::column::MultiValue;
        let columns = [ColumnDef {
            col_type: ColumnType::LongText,
            ..open(table().with_row(row(1, 1)))
                .table("T")
                .unwrap()
                .columns()[0]
                .clone()
        }];
        let value = OwnedColumnValue::MultiValue(MultiValue {
            raw: vec![],
            values: vec![OwnedColumnValue::Nil],
        });
        let row = Row::from_pairs(vec![(columns[0].name.clone(), value)]);
        assert_eq!(not_read(&columns, &row, State::FlaggedDeleted), ["Id"]);
    }

    #[test]
    fn an_unknown_table_or_key_column_is_an_error() {
        let db = open(table().with_row(row(1, 10)));
        let mut ignore = |_: Labelled<'_>| ControlFlow::Continue(());
        assert!(scan_table(&db, "Nope", &Options::default(), &mut ignore).is_err());
        let options = Options {
            key: &["Nope"],
            ..Options::default()
        };
        assert!(scan_table(&db, "T", &options, &mut ignore).is_err());
    }
}

#[cfg(test)]
mod replayed_tst {
    use super::*;
    use crate::ese::column::ColumnType;
    use crate::ese::log::EseLogSet;
    use crate::ese::log::replay::Options as Replaying;
    use crate::ese::log::replay::history::history;
    use crate::ese::log::replay::tst::*;
    use crate::fixtures::{Record, TableBuilder};

    fn row(id: i32, name: &str) -> Record {
        Record::new()
            .long(1, id)
            .variable(128, name.as_bytes().to_vec())
    }

    /// The table of `database`, without its rows.
    fn table() -> TableBuilder {
        TableBuilder::new(
            "T",
            &[(1, ColumnType::Long, "Id"), (128, ColumnType::Text, "Name")],
        )
    }

    fn two_rows() -> TableBuilder {
        table().with_rows([row(1, "one"), row(2, "two")])
    }

    type Seen = (State, Image, bool, String);

    fn scan(test: &str, file: &EseDb, records: &[Vec<u8>]) -> Vec<Seen> {
        let dir = std::env::temp_dir().join(format!("esedb-scan-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(files(records, 8)) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let replayed = history(file, &set, Replaying::default(), &mut |_| {})
            .replayed
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let mut seen = Vec::new();
        scan_replayed(file, &replayed, "T", &Options::default(), &mut |r| {
            let source = r.source.unwrap();
            seen.push((
                r.state,
                source.image,
                source.replayed_page,
                r.row.get_str("Name").unwrap(),
            ));
            ControlFlow::Continue(())
        })
        .unwrap();
        seen
    }

    fn seen(state: State, image: Image, changed: bool, name: &str) -> Seen {
        (state, image, changed, name.to_string())
    }

    const CURRENT: State = State::Current;
    const NEW: Image = Image::Replayed;

    #[test]
    fn current_rows_are_the_recovered_ones_and_say_their_page_changed() {
        let records = [begin(), replace(0, 5, 2, 1, "uno"), commit()];
        assert_eq!(
            scan("current", &dirty(two_rows(), 5), &records),
            [
                seen(CURRENT, NEW, true, "uno"),
                seen(CURRENT, NEW, true, "two")
            ]
        );
        // The file is past the record: nothing changed.
        assert!(!scan("unchanged", &dirty(two_rows(), 9), &records)[0].2);
    }

    #[test]
    fn an_uncommitted_insert_is_never_committed_not_deleted() {
        let records = [begin(), insert(2, 5, 3, "three")];
        assert_eq!(
            scan("never", &dirty(two_rows(), 5), &records)[2..],
            [seen(State::NeverCommitted, NEW, true, "three")]
        );
    }

    #[test]
    fn a_flagged_entry_the_replay_purged_is_still_given_from_the_file() {
        let file = dirty(two_rows().deleted_row(row(3, "gone")), 5);
        let records = [begin(), on_line(35, 2, 5), commit()];
        assert_eq!(
            scan("purged", &file, &records)[2..],
            [seen(State::FlaggedDeleted, Image::File, true, "gone")]
        );
    }

    #[test]
    fn carved_records_come_from_the_file() {
        // Carving reads fixed columns only, so this table has two.
        let fixed = |id: i32, value: i32| Record::new().long(1, id).long(2, value);
        let file = dirty(
            TableBuilder::new(
                "T",
                &[(1, ColumnType::Long, "Id"), (2, ColumnType::Long, "Value")],
            )
            .with_row(fixed(1, 10))
            .carved_row(fixed(2, 20)),
            5,
        );
        let records = [begin(), versioned(32, 0, 5, 1), commit()];
        let dir = std::env::temp_dir().join(format!("esedb-scan-{}-carved", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(files(&records, 8)) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let replayed = history(&file, &set, Replaying::default(), &mut |_| {})
            .replayed
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let mut found = Vec::new();
        let counts = scan_replayed(&file, &replayed, "T", &Options::default(), &mut |r| {
            found.push((r.state, r.source.map(|s| (s.image, s.replayed_page))));
            ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!((counts.current, counts.carved), (0, 1));
        assert_eq!(
            found.last(),
            Some(&(State::Carved, Some((Image::File, true))))
        );
    }

    #[test]
    fn a_table_only_the_file_holds_gives_its_rows_as_such() {
        let (file, records) = dropped_table();
        assert_eq!(
            scan("file-only", &file, &records),
            [
                seen(State::FileOnly, Image::File, true, "one"),
                seen(State::FileOnly, Image::File, true, "two"),
            ]
        );
    }

    #[test]
    fn a_flagged_entry_the_replay_left_alone_is_given_once() {
        let file = dirty(two_rows().deleted_row(row(3, "gone")), 5);
        let records = [begin(), replace(0, 5, 2, 1, "uno"), commit()];
        assert_eq!(
            scan("once", &file, &records)[2..],
            [seen(State::FlaggedDeleted, NEW, true, "gone")]
        );
    }
}
