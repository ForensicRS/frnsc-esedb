//! Every change a log set holds for a database, with its values as columns and what became of
//! the transaction that made it.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::carve::Carved;
use super::memory::Learned;
use super::{
    Change, ChangeKind, Event, Options, Outcome, Replay, ReplayError, Report, Transaction,
    read_through,
};
use crate::EseDb;
use crate::ese::catalog::TableDef;
use crate::ese::column::{OwnedColumnValue, TableSchema, Tally};
use crate::ese::db::{Columns, Row};
use crate::ese::lgpos::Lgpos;
use crate::ese::log::EseLogSet;
use crate::ese::page::entries::table_value::TableValueEntry;
use crate::ese::remnants::{State, not_read};
use crate::ese::tag::large_page_tags;

/// The columns a tree's rows are decoded with, when the catalog knows them.
type Schema = Option<(TableSchema, Arc<Columns>)>;

/// What became of a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// Its transaction committed.
    Committed,
    /// Its transaction rolled back, or one inside the transaction took the change back.
    RolledBack,
    /// The logs end with its transaction open: recovery undoes it.
    Unfinished,
    /// Part of a structural change given up or never ended: it did not happen.
    GivenUp,
    /// Made outside a transaction.
    NoTransaction,
    /// How its transaction ended was not kept: more transactions than the budget holds.
    Unknown,
}

/// A node's data at one moment.
#[derive(Debug, Clone)]
pub struct Version {
    /// The columns; `None` for a long value or an index, and for data that does not parse.
    pub row: Option<Row>,
    /// Columns that were not read, so an empty one is not a stored null.
    pub not_read: Vec<String>,
    /// The data as stored.
    pub raw: Vec<u8>,
    /// The record that logged this data, when it was remembered from the logs: the database no
    /// longer held it for the change. `None` when a page or the change itself gave it.
    pub from: Option<Lgpos>,
}

/// One logged change.
pub struct Entry<'a> {
    pub change: &'a Change,
    pub fate: Fate,
    pub before: Option<Version>,
    pub after: Option<Version>,
    /// The deleted data an insert wrote over.
    pub overwritten: Option<Version>,
}

/// The nodes, by key and data, that an insert which never committed left flagged deleted: they
/// are not deleted records.
#[derive(Debug, Default)]
pub struct Uncommitted {
    nodes: HashSet<(String, Vec<u8>, Vec<u8>)>,
    held: usize,
    /// Not every insert could be followed: a flagged node may be one of these unknown to it.
    pub partial: bool,
}

impl Uncommitted {
    pub fn contains(&self, table: &str, key: &[u8], data: &[u8]) -> bool {
        self.nodes
            .contains(&(table.to_string(), key.to_vec(), data.to_vec()))
    }

    fn follow(&mut self, change: &Change, fate: Fate, max: usize) {
        let Some(table) = change.table.as_ref().filter(|_| !change.long_value) else {
            return;
        };
        let Some(data) = change.after.as_ref() else {
            return;
        };
        let node = (table.clone(), change.key.clone(), data.clone());
        // An insert over a deleted node leaves a record's place, not a node of its own.
        let made = change.kind == ChangeKind::Inserted && !change.reused;
        match fate {
            Fate::RolledBack | Fate::Unfinished if made && !self.nodes.contains(&node) => {
                let weight = 96 + node.0.len() + node.1.len() + node.2.len();
                if self.held.saturating_add(weight) > max {
                    self.partial = true;
                    return;
                }
                self.held += weight;
                self.nodes.insert(node);
            }
            // The same bytes committed there later: flagged, they are a record's.
            Fate::Committed | Fate::NoTransaction
                if matches!(change.kind, ChangeKind::Inserted | ChangeKind::Updated) =>
            {
                self.nodes.remove(&node);
            }
            Fate::Unknown if made => self.partial = true,
            _ => {}
        }
    }
}

/// The recovered database and what reading its logs told.
pub struct Replayed {
    pub db: EseDb,
    pub report: Report,
    pub uncommitted: Uncommitted,
}

/// What an outcome, or a version a rollback took back, costs while kept.
const OUTCOME_WEIGHT: usize = 32;

/// What reading a log set for its history gave.
pub struct History {
    /// The recovered database, or why there is none.
    pub replayed: Result<Replayed, ReplayError>,
    /// Where reading stopped: what a damaged or missing part holds is not listed.
    pub stopped_at: Vec<Lgpos>,
    /// Pages where what the logs say the lines held disagrees with the file: no value is
    /// remembered from them.
    pub distrusted_pages: u64,
    /// The budget made the memory forget pages: some values it could have given are missing.
    pub values_partial: bool,
    /// What recycled segments gave.
    pub carved: Carved,
}

/// A first reading of a log set: the recovered database, and what is needed to say what became
/// of each change.
pub struct LogRead {
    /// The recovered database and what recovering it did, or why there is none.
    pub replayed: Result<(EseDb, Report), ReplayError>,
    /// Where reading stopped: what a damaged or missing part holds is not listed.
    pub stopped_at: Vec<Lgpos>,
    /// See [`History::distrusted_pages`] and [`History::values_partial`].
    pub distrusted_pages: u64,
    pub values_partial: bool,
    pub(crate) followed: Followed,
}

/// What a first reading keeps to say what became of each change.
pub(crate) struct Followed {
    outcomes: HashMap<Transaction, Outcome>,
    /// The changes a rollback inside a transaction took back, by the versions they made.
    taken_back: HashSet<(Transaction, u32)>,
    options: Options,
    /// Set when the logs older than recovery needs are read too and values remembered: what
    /// the first reading says of the database.
    remembered: Option<Learned>,
    /// Nothing is replayed onto this database, so only the logs say they are about this file.
    lists_only: bool,
}

/// Replays `set` over `db`. [`LogRead::changes`] then gives the changes the logs hold, which
/// takes a second reading: how a transaction ended comes after its changes.
pub fn read_logs(db: &EseDb, set: &EseLogSet, options: Options) -> LogRead {
    // A first pass of the memory alone: a page it gets wrong must give nothing from the start.
    let mut nothing = |_: Event| {};
    let mut memory = Replay::memory(db, options, &mut nothing, HashSet::new());
    memory.run(set, 0, u32::MAX, 0, None);
    let learned = memory.learned();
    let mut read = follow(db, set, options);
    read.distrusted_pages = learned.wrong.len() as u64;
    read.values_partial = learned.partial;
    read.followed.remembered = Some(learned);
    read
}

fn follow(db: &EseDb, set: &EseLogSet, options: Options) -> LogRead {
    let mut outcomes: HashMap<Transaction, Outcome> = HashMap::new();
    let mut taken_back: HashSet<(Transaction, u32)> = HashSet::new();
    let mut stopped_at = Vec::new();
    let mut listen = |event| {
        let room = (outcomes.len() + taken_back.len() + 1) * OUTCOME_WEIGHT <= options.max_bytes;
        match event {
            Event::End {
                transaction,
                outcome,
            } if room => {
                outcomes.insert(transaction, outcome);
            }
            Event::Change(change) if room && change.kind == ChangeKind::Undone => {
                if let (Some(t), Some(version)) = (change.transaction, change.version) {
                    taken_back.insert((t, version));
                }
            }
            Event::Gap { at } => stopped_at.push(at),
            _ => {}
        }
    };
    let replayed = read_through(db, set, options, &mut listen, None, true);
    LogRead {
        replayed,
        stopped_at,
        distrusted_pages: 0,
        values_partial: false,
        followed: Followed {
            outcomes,
            taken_back,
            options,
            remembered: None,
            lists_only: db.header().max_required_generation == 0,
        },
    }
}

impl LogRead {
    /// Gives `visit` every change the logs hold, in log order, also when the replay is refused.
    /// `db` and `set` are those [`read_logs`] was given.
    ///
    /// Rows are decoded with the recovered catalog, or the file's when there is none, and long
    /// values are not followed. Returns what an insert that never committed left behind.
    pub fn changes(
        &self,
        db: &EseDb,
        set: &EseLogSet,
        visit: &mut dyn FnMut(Entry<'_>),
    ) -> Uncommitted {
        let recovered = self.replayed.as_ref().map_or(db, |(db, _)| db);
        self.followed.changes(recovered, db, set, visit)
    }
}

impl Followed {
    /// The bytes a reading may hold.
    pub(super) fn budget(&self) -> usize {
        self.options.max_bytes
    }

    /// Whether the delete `entry` may be a record of its own, not only part of the history:
    /// it happened, to a database these logs are shown to have left as it is. Where nothing is
    /// replayed onto the database, they must also mark where its header says it was closed.
    pub(crate) fn recordable(&self, entry: &Entry<'_>) -> bool {
        // A carved change is of no database for certain.
        if entry.change.carved || !matches!(entry.fate, Fate::Committed | Fate::NoTransaction) {
            return false;
        }
        let Some(value) = entry.before.as_ref() else {
            return false;
        };
        let learned = self.remembered.as_ref();
        // Nothing unseen between the change and the database as it is now.
        let continuous =
            learned.map_or(!entry.change.before_attach, |l| entry.change.at > l.broken);
        let wrong = learned.is_some_and(|l| !l.wrong.is_empty());
        continuous
            && !(wrong && (self.lists_only || value.from.is_some()))
            && (!self.lists_only || learned.is_some_and(|l| l.closed))
    }

    /// [`LogRead::changes`] for a caller that holds the recovered database itself.
    pub(crate) fn changes(
        &self,
        recovered: &EseDb,
        db: &EseDb,
        set: &EseLogSet,
        visit: &mut dyn FnMut(Entry<'_>),
    ) -> Uncommitted {
        let options = self.options;
        let catalog = recovered.catalog();
        let header = db.header();
        let large = large_page_tags(header.file_format_revision, header.page_size);
        // By name and object id: what a row of that tree is decoded with.
        let mut schemas: HashMap<(String, u32), Schema> = HashMap::new();
        let mut uncommitted = Uncommitted::default();
        let mut nothing = |_: Event| {};
        let mut memory = self
            .remembered
            .as_ref()
            .map(|learned| Replay::memory(db, options, &mut nothing, learned.wrong.clone()));
        let older = memory.is_some();
        // The same reading again gives the same events; what it returns is already held.
        let mut listen = |event| {
            let Event::Change(change) = event else {
                return;
            };
            let fate = match change.transaction {
                _ if change.abandoned => Fate::GivenUp,
                _ if change.unsettled => Fate::Unknown,
                None => Fate::NoTransaction,
                Some(t)
                    if change.kind != ChangeKind::Undone
                        && change
                            .version
                            .is_some_and(|v| self.taken_back.contains(&(t, v))) =>
                {
                    Fate::RolledBack
                }
                Some(t) => match self.outcomes.get(&t) {
                    Some(Outcome::Committed) => Fate::Committed,
                    Some(Outcome::RolledBack) => Fate::RolledBack,
                    Some(Outcome::Unfinished) => Fate::Unfinished,
                    None => Fate::Unknown,
                },
            };
            uncommitted.follow(&change, fate, options.max_bytes);
            let schema = change
                .table
                .as_ref()
                .filter(|_| !change.long_value)
                .and_then(|name| {
                    schemas
                        .entry((name.clone(), change.object))
                        .or_insert_with(|| {
                            // A table the logs dropped is still in the file's catalog.
                            // Another object that had or has the name has other columns.
                            let own = |def: &&TableDef| def.table_id == change.object;
                            let def = catalog
                                .table(name)
                                .filter(own)
                                .or_else(|| db.catalog().table(name).filter(own));
                            def.map(|def| {
                                let schema = def.schema();
                                let columns = Columns::of(&schema);
                                (schema, columns)
                            })
                        })
                        .as_ref()
                });
            let version = |data: &Option<Vec<u8>>, from: Option<Lgpos>| {
                data.as_ref().map(|data| Version {
                    from,
                    ..decode(schema, data, large)
                })
            };
            visit(Entry {
                fate,
                before: version(&change.before, change.before_from),
                after: version(&change.after, None),
                overwritten: version(&change.overwritten, change.before_from),
                change: &change,
            });
        };
        let _ = read_through(db, set, options, &mut listen, memory.as_mut(), older);
        uncommitted
    }
}

/// [`read_logs`], [`LogRead::changes`] and [`LogRead::carved`] in one, the carved changes last. The readings and the memory beside them hold
/// pages, so up to about four times `options.max_bytes` is held.
pub fn history(
    db: &EseDb,
    set: &EseLogSet,
    options: Options,
    visit: &mut dyn FnMut(Entry<'_>),
) -> History {
    let logs = read_logs(db, set, options);
    let uncommitted = logs.changes(db, set, visit);
    let carved = logs.carved(db, set, visit);
    History {
        carved,
        replayed: logs.replayed.map(|(db, report)| Replayed {
            db,
            report,
            uncommitted,
        }),
        stopped_at: logs.stopped_at,
        distrusted_pages: logs.distrusted_pages,
        values_partial: logs.values_partial,
    }
}

pub(super) fn decode(
    schema: Option<&(TableSchema, Arc<Columns>)>,
    data: &[u8],
    large: bool,
) -> Version {
    let mut version = Version {
        row: None,
        not_read: Vec::new(),
        raw: data.to_vec(),
        from: None,
    };
    let Some((schema, columns)) = schema else {
        return version;
    };
    let Ok(record) = TableValueEntry::from_bytes(data, large) else {
        return version;
    };
    let mut tally = Tally {
        lost: 0,
        left: crate::ese::budget(data.len()),
    };
    let values: Vec<OwnedColumnValue> = schema
        .decode_values(&record, None, &mut tally)
        .into_iter()
        .map(Into::into)
        .collect();
    let row = Row::shared(columns.clone(), values);
    let state = match tally.lost {
        0 => State::FlaggedDeleted,
        _ => State::Current,
    };
    version.not_read = not_read(&schema.columns, &row, state);
    version.row = Some(row);
    version
}

/// Fuzzing: `data` decoded as a row of each table of `db`.
#[doc(hidden)]
pub fn fuzz_version(db: &EseDb, data: &[u8], large: bool) {
    for def in &db.catalog().tables {
        let schema = def.schema();
        let columns = Columns::of(&schema);
        decode(Some(&(schema, columns)), data, large);
    }
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::log::replay::adversarial::{attach_naming, mark};
    use crate::ese::log::replay::tst::*;
    use crate::ese::log::stream::RecordStream;

    /// What an entry says, by the names of its rows.
    #[derive(Debug, PartialEq, Eq)]
    struct Seen {
        kind: ChangeKind,
        fate: Fate,
        before: Option<String>,
        after: Option<String>,
    }

    fn name(version: &Option<Version>) -> Option<String> {
        version.as_ref()?.row.as_ref()?.get_str("Name")
    }

    fn seen(kind: ChangeKind, fate: Fate, before: Option<&str>, after: Option<&str>) -> Seen {
        Seen {
            kind,
            fate,
            before: before.map(str::to_string),
            after: after.map(str::to_string),
        }
    }

    fn read(test: &str, records: &[Vec<u8>], db: &EseDb, max_bytes: usize) -> (History, Vec<Seen>) {
        let dir = std::env::temp_dir().join(format!("esedb-history-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(files(records, 8)) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut entries = Vec::new();
        let result = history(db, &set, Options { max_bytes }, &mut |e| {
            entries.push(seen(
                e.change.kind,
                e.fate,
                name(&e.before).as_deref(),
                name(&e.after).as_deref(),
            ));
        });
        let _ = std::fs::remove_dir_all(&dir);
        (result, entries)
    }

    fn run(test: &str, records: &[Vec<u8>]) -> (History, Vec<Seen>) {
        read(test, records, &database(5), 1 << 20)
    }

    const INSERTED: ChangeKind = ChangeKind::Inserted;
    const UPDATED: ChangeKind = ChangeKind::Updated;
    /// The key of the row `insert` makes for id 3.
    const THREE: [u8; 2] = [0x7F, 3];

    #[test]
    fn a_committed_update_gives_both_values() {
        let (result, entries) = run("update", &[begin(), replace(0, 5, 2, 1, "uno"), commit()]);
        assert_eq!(
            entries,
            [seen(UPDATED, Fate::Committed, Some("one"), Some("uno"))]
        );
        let replayed = result.replayed.unwrap().db;
        assert_eq!(names(&replayed), ["uno", "two"]);
    }

    #[test]
    fn an_uncommitted_insert_is_unfinished() {
        let (result, entries) = run("open", &[begin(), insert(2, 5, 3, "three")]);
        assert_eq!(
            entries,
            [seen(INSERTED, Fate::Unfinished, None, Some("three"))]
        );
        let uncommitted = result.replayed.unwrap().uncommitted;
        assert!(uncommitted.contains("T", &THREE, &data(3, "three")));
        // A deleted record of the same key that held something else is a deleted record.
        assert!(!uncommitted.contains("T", &THREE, &data(3, "older")));
    }

    #[test]
    fn a_rolled_back_insert_is_rolled_back() {
        let records = [
            begin(),
            insert(2, 5, 3, "three"),
            undo(2, 6, 1, 1, &THREE),
            rollback(),
        ];
        let (result, entries) = run("rolled", &records);
        assert_eq!(entries[0].fate, Fate::RolledBack);
        assert_eq!(entries[1].kind, ChangeKind::Undone);
        let uncommitted = result.replayed.unwrap().uncommitted;
        assert!(uncommitted.contains("T", &THREE, &data(3, "three")));
    }

    #[test]
    fn an_abandoned_change_is_given_up() {
        let records = [
            begin(),
            macro_mark(11, 6),
            insert(2, 5, 3, "three"),
            macro_mark(13, 6),
            commit(),
        ];
        let (result, entries) = run("abandoned", &records);
        assert_eq!(entries[0].fate, Fate::GivenUp);
        assert!(
            !result
                .replayed
                .unwrap()
                .uncommitted
                .contains("T", &THREE, &data(3, "three"))
        );
    }

    #[test]
    fn the_recovered_database_is_there_before_the_changes_which_can_be_read_again() {
        let records = [begin(), insert(2, 5, 3, "three"), commit()];
        let dir = std::env::temp_dir().join(format!("esedb-history-{}-read", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("log00001.log"), &files(&records, 8)[0]).unwrap();
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let db = database(5);
        let logs = read_logs(&db, &set, Options::default());
        assert_eq!(
            names(&logs.replayed.as_ref().unwrap().0),
            ["one", "two", "three"]
        );
        for _ in 0..2 {
            let mut fates = Vec::new();
            logs.changes(&db, &set, &mut |e| fates.push((e.fate, name(&e.after))));
            assert_eq!(fates, [(Fate::Committed, Some("three".to_string()))]);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_refused_replay_still_lists_every_change() {
        let mut split = vec![0u8; 102];
        split[0] = 27;
        split[3] = 1;
        let records = [
            begin(),
            insert(2, 5, 3, "three"),
            split,
            insert(3, 6, 4, "four"),
            commit(),
        ];
        let (result, entries) = run("refused", &records);
        assert!(matches!(
            result.replayed,
            Err(ReplayError::Unsupported { .. })
        ));
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[1],
            seen(INSERTED, Fate::Committed, None, Some("four"))
        );
    }

    #[test]
    fn outcomes_past_the_budget_are_unknown() {
        let records = [begin(), insert(2, 5, 3, "three"), commit()];
        // Listing a clean database applies nothing, so a tiny budget still reads.
        let db = database_with(9, |bytes| bytes[296..304].fill(0));
        let (result, entries) = read("budget", &records, &db, 16);
        assert_eq!(entries[0].fate, Fate::Unknown);
        // Whether the insert committed is not known, so the labels are not whole.
        assert!(result.replayed.unwrap().uncommitted.partial);
    }

    #[test]
    fn an_insert_rolled_back_then_made_for_real_is_not_uncommitted() {
        let records = [
            begin(),
            insert(2, 5, 3, "three"),
            undo(2, 6, 1, 1, &THREE),
            rollback(),
            begin(),
            insert_over(2, 7, 4, 3, "again"),
            commit(),
        ];
        let (result, _) = run("remade", &records);
        assert!(
            !result
                .replayed
                .unwrap()
                .uncommitted
                .contains("T", &THREE, &data(3, "again"))
        );
    }

    #[test]
    fn a_long_value_change_is_given_raw() {
        let (db, records) = long_value_change();
        let dir = std::env::temp_dir().join(format!("esedb-history-{}-lv", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(files(&records, 4)) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut long = Vec::new();
        let _ = history(&db, &set, Options::default(), &mut |e| {
            if e.change.long_value {
                long.push(e.after.map(|v| (v.row.is_none(), v.raw)));
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(long, [Some((true, b"new chunk".to_vec()))]);
    }

    #[test]
    fn a_table_the_logs_drop_is_decoded_with_the_file_s_catalog() {
        let (db, records) = dropped_table();
        let (result, entries) = read("dropped", &records, &db, 1 << 20);
        assert!(result.replayed.unwrap().db.table("T").is_err());
        assert_eq!(
            entries.first(),
            Some(&seen(UPDATED, Fate::Committed, Some("one"), Some("uno")))
        );
    }

    #[test]
    fn a_deleted_record_reinserted_and_rolled_back_is_still_a_record() {
        let records = [
            begin(),
            insert(2, 5, 3, "three"),
            commit(),
            begin(),
            versioned(32, 2, 6, 2),
            commit(),
            begin(),
            insert_over(2, 7, 3, 3, "three"),
            undo(2, 8, 3, 1, &THREE),
            rollback(),
        ];
        let (result, _) = run("reinserted", &records);
        let uncommitted = result.replayed.unwrap().uncommitted;
        assert!(!uncommitted.contains("T", &THREE, &data(3, "three")));
    }

    #[test]
    fn what_a_rollback_inside_a_committed_transaction_took_back_is_rolled_back() {
        let records = [
            begin(),
            insert(2, 5, 3, "three"),
            undo(2, 6, 1, 1, &THREE),
            commit(),
        ];
        // Also when the file already has it all, so nothing is read from the page.
        for dbtime in [5, 9] {
            let (result, entries) = read("partial", &records, &database(dbtime), 1 << 20);
            assert_eq!(entries[0].fate, Fate::RolledBack, "{dbtime}");
            assert!(
                result
                    .replayed
                    .unwrap()
                    .uncommitted
                    .contains("T", &THREE, &data(3, "three"))
            );
        }
    }

    /// The history of the logs of `parts`, each with its first generation.
    fn parted(test: &str, parts: &[(u32, Vec<Vec<u8>>)]) -> (History, Vec<Seen>) {
        let dir = std::env::temp_dir().join(format!("esedb-history-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (first, records) in parts {
            for (generation, bytes) in (*first..).zip(files_from(*first, records)) {
                std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
            }
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut entries = Vec::new();
        let result = history(&database(5), &set, Options::default(), &mut |e| {
            entries.push(seen(
                e.change.kind,
                e.fate,
                name(&e.before).as_deref(),
                name(&e.after).as_deref(),
            ));
        });
        let _ = std::fs::remove_dir_all(&dir);
        (result, entries)
    }

    #[test]
    fn changes_past_a_missing_generation_are_still_listed() {
        let whole = |id, name, before| vec![begin(), insert(2, before, id, name), commit()];
        let (result, entries) = parted(
            "gap",
            &[(1, whole(3, "three", 5)), (3, whole(4, "four", 6))],
        );
        assert_eq!(
            entries,
            [
                seen(INSERTED, Fate::Committed, None, Some("three")),
                seen(INSERTED, Fate::Committed, None, Some("four")),
            ]
        );
        assert!(result.replayed.is_err());
        assert_eq!(result.stopped_at.len(), 1);
    }

    #[test]
    fn a_transaction_a_gap_cuts_has_no_known_fate() {
        let (_, entries) = parted(
            "cut",
            &[
                (1, vec![begin(), insert(2, 5, 3, "three")]),
                (3, vec![commit()]),
            ],
        );
        assert_eq!(entries[0].fate, Fate::Unknown);
    }

    #[test]
    fn a_column_the_logs_add_is_decoded() {
        let (db, records) = added_column();
        let dir = std::env::temp_dir().join(format!("esedb-history-{}-added", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(files(&records, 8)) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut extra = None;
        let result = history(&db, &set, Options::default(), &mut |e| {
            if e.change.table.as_deref() == Some("T") {
                extra = e.after.and_then(|v| v.row?.get_i64("Extra"));
            }
        });
        assert!(result.replayed.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(extra, Some(42));
    }
    use crate::ese::log::replay::{Options, replay};

    /// Each change: its kind, the name it had before, and whether that was remembered.
    type Told = Vec<(ChangeKind, Option<String>, bool, bool)>;

    fn detail(test: &str, logs: Vec<Vec<u8>>, db: &EseDb) -> (History, Told, Option<Vec<u8>>) {
        let dir =
            std::env::temp_dir().join(format!("esedb-remember-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(logs) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut told = Vec::new();
        let options = Options { max_bytes: 1 << 20 };
        let result = history(db, &set, options, &mut |e| {
            told.push((
                e.change.kind,
                name(&e.before),
                e.before.as_ref().is_some_and(|v| v.from.is_some()),
                e.change.before_attach,
            ));
        });
        let without = replay(db, &set, options, &mut |_| {})
            .ok()
            .map(|(db, _)| db.page_bytes(PAGE).unwrap().into_owned());
        let _ = std::fs::remove_dir_all(&dir);
        (result, told, without)
    }

    /// A database requiring generations `from` to `to`; both zero for a clean one.
    fn requiring(from: u32, to: u32) -> EseDb {
        database_with(5, |bytes| {
            bytes[296..300].copy_from_slice(&from.to_le_bytes());
            bytes[300..304].copy_from_slice(&to.to_le_bytes());
        })
    }

    const DELETED: ChangeKind = ChangeKind::Deleted;

    /// The fates of the changes listed.
    fn fates(name: &str, logs: Vec<Vec<u8>>, db: &EseDb) -> Vec<Fate> {
        let dir = std::env::temp_dir().join(format!("esedb-fates-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(logs) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut fates = Vec::new();
        history(db, &set, Options { max_bytes: 1 << 20 }, &mut |e| {
            fates.push(e.fate);
        });
        let _ = std::fs::remove_dir_all(&dir);
        fates
    }

    fn three_then_gone() -> Vec<Vec<u8>> {
        vec![
            begin(),
            insert(2, 100, 3, "three"),
            commit(),
            begin(),
            on_line(32, 2, 101),
            commit(),
        ]
    }

    #[test]
    fn a_delete_in_a_clean_database_has_the_values_its_insert_logged() {
        let (result, told, _) = detail("clean", files(&three_then_gone(), 8), &requiring(0, 0));
        assert_eq!(told[1], (DELETED, Some("three".into()), true, false));
        assert_eq!((result.distrusted_pages, result.values_partial), (0, false));
    }

    #[test]
    fn a_dirty_database_lists_changes_older_than_recovery_needs() {
        let mut logs = files(&three_then_gone(), 8);
        logs.extend(files_from(2, &[begin(), on_line(32, 0, 5), commit()]));
        let (result, told, without) = detail("older", logs, &requiring(2, 2));
        assert_eq!(told.len(), 3);
        assert_eq!(told[1], (DELETED, Some("three".into()), true, false));
        // The row the file holds is read off its page, not remembered.
        assert_eq!(told[2], (DELETED, Some("one".into()), false, false));
        let recovered = result.replayed.unwrap().db;
        assert_eq!(
            Some(recovered.page_bytes(PAGE).unwrap().into_owned()),
            without
        );
    }

    #[test]
    fn changes_before_the_attachment_say_so() {
        let mark = Lgpos {
            generation: 2,
            sector: 0,
            byte: 0,
        };
        let raw = u64::from(mark.generation) << 32;
        // Past the magic number and the signature.
        let at = (64..600)
            .find(|&at| {
                let db = database_with(5, |b| b[at..at + 8].copy_from_slice(&raw.to_le_bytes()));
                db.header().attach_position == mark
            })
            .unwrap();
        let db = database_with(5, |bytes| {
            bytes[at..at + 8].copy_from_slice(&raw.to_le_bytes());
        });
        let (_, told, _) = detail("attach", files(&three_then_gone(), 8), &db);
        assert!(told.iter().all(|t| t.3), "{told:?}");
    }
    #[test]
    fn a_transaction_that_spans_into_the_required_logs_keeps_its_outcome() {
        let mut logs = files(&[begin(), insert(2, 100, 3, "three")], 8);
        logs.extend(files_from(2, &[on_line(32, 0, 5), commit()]));
        let dir = std::env::temp_dir().join(format!("esedb-remember-{}-span", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(logs) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let db = requiring(2, 2);
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut fates = Vec::new();
        history(&db, &set, Options { max_bytes: 1 << 20 }, &mut |e| {
            fates.push(e.fate);
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(fates, [Fate::Committed, Fate::Committed]);
    }

    #[test]
    fn a_log_after_a_gap_says_again_which_databases_are_attached() {
        let mut detach = vec![0u8; 8];
        detach[0] = 16;
        detach[3] = DBID;
        // Generation 2 is missing: whatever attached the database again is in it.
        let mut logs: Vec<(u32, Vec<u8>)> = (1..).zip(files(&[detach], 8)).collect();
        logs.extend((3..).zip(files_from(3, &three_then_gone())));
        let dir = std::env::temp_dir().join(format!("esedb-remember-{}-regap", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in logs {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut values = Vec::new();
        history(
            &requiring(0, 0),
            &set,
            Options { max_bytes: 1 << 20 },
            &mut |e| {
                if e.change.kind == DELETED {
                    values.push(e.before.is_some());
                }
            },
        );
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(values, [true]);
    }

    #[test]
    fn a_macro_aborted_in_the_first_required_log_is_not_committed() {
        let mut logs = files(&[begin(), macro_mark(11, 6), insert(2, 5, 3, "three")], 8);
        logs.extend(files_from(2, &[macro_mark(13, 6), commit()]));
        let told = fates("aborted", logs, &requiring(2, 2));
        assert_eq!(told, [Fate::Unknown]);
    }

    /// The position of the first ShutDownMark of `logs`.
    fn marked(logs: &[Vec<u8>]) -> Lgpos {
        let dir = std::env::temp_dir().join(format!("esedb-marked-{}", std::process::id()));
        let dir = dir.join(format!("{:?}", std::thread::current().id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(logs) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let logs = set
            .generations()
            .iter()
            .map(|&g| set.open_log(g).unwrap())
            .collect();
        let at = RecordStream::new(logs)
            .map(Result::unwrap)
            .find(|record| record.bytes.first() == Some(&23))
            .map(|record| record.at);
        let _ = std::fs::remove_dir_all(&dir);
        at.unwrap()
    }

    /// A database whose header says it was attached and detached at these, requiring the
    /// generation `need`, or none for zero.
    fn closed(attached: Lgpos, detached: Lgpos, need: u32) -> EseDb {
        let raw = |p: Lgpos| {
            u64::from(p.byte) | u64::from(p.sector) << 16 | u64::from(p.generation) << 32
        };
        let probe = Lgpos {
            generation: 7,
            sector: 6,
            byte: 5,
        };
        let offset = |field: fn(&EseDb) -> Lgpos| {
            (64..600)
                .find(|&at| {
                    let db = database_with(5, |b| {
                        b[at..at + 8].copy_from_slice(&raw(probe).to_le_bytes())
                    });
                    field(&db) == probe
                })
                .unwrap()
        };
        let attach = offset(|db| db.header().attach_position);
        let detach = offset(|db| db.header().detach_position);
        database_with(5, |bytes| {
            bytes[296..300].copy_from_slice(&need.to_le_bytes());
            bytes[300..304].copy_from_slice(&need.to_le_bytes());
            bytes[attach..attach + 8].copy_from_slice(&raw(attached).to_le_bytes());
            bytes[detach..detach + 8].copy_from_slice(&raw(detached).to_le_bytes());
        })
    }

    /// Whether each delete in `logs` may be a record, with `wrong` pages added to the reading.
    fn recordable(name: &str, logs: Vec<Vec<u8>>, db: &EseDb, wrong: &[u32]) -> Vec<bool> {
        recordable_at(name, (1u32..).zip(logs).collect(), db, wrong)
    }

    /// [`recordable`] for logs of these generations.
    fn recordable_at(
        name: &str,
        logs: Vec<(u32, Vec<u8>)>,
        db: &EseDb,
        wrong: &[u32],
    ) -> Vec<bool> {
        let dir = std::env::temp_dir().join(format!("esedb-record-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in logs {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut read = read_logs(db, &set, Options { max_bytes: 1 << 20 });
        if let Some(learned) = read.followed.remembered.as_mut() {
            learned.wrong.extend(wrong);
        }
        let mut told = Vec::new();
        read.changes(db, &set, &mut |e| {
            if e.change.kind == DELETED {
                told.push(read.followed.recordable(&e));
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
        told
    }

    /// The rows of [`three_then_gone`], a clean stop, then `rest`; and where the stop is.
    fn stopped(rest: Vec<Vec<u8>>) -> (Vec<Vec<u8>>, Lgpos) {
        let mut records = three_then_gone();
        records.push(mark());
        records.extend(rest);
        let logs = files(&records, 8);
        let at = marked(&logs);
        (logs, at)
    }

    #[test]
    fn a_clean_database_closed_where_its_logs_mark_gives_its_deletes() {
        let (logs, at) = stopped(Vec::new());
        let db = closed(Lgpos::default(), at, 0);
        assert_eq!(recordable("closed", logs, &db, &[]), [true]);
    }

    #[test]
    fn a_clean_database_whose_logs_go_on_gives_no_record() {
        let (_, at) = stopped(Vec::new());
        let (logs, _) = stopped(vec![attach_naming(at)]);
        let db = closed(Lgpos::default(), at, 0);
        assert_eq!(recordable("goes-on", logs, &db, &[]), [false]);
    }

    #[test]
    fn a_clean_database_closed_elsewhere_gives_no_record() {
        let (logs, mut at) = stopped(Vec::new());
        at.generation += 1;
        let db = closed(Lgpos::default(), at, 0);
        assert_eq!(recordable("elsewhere", logs, &db, &[]), [false]);
    }

    #[test]
    fn a_distrusted_database_gives_no_remembered_value() {
        let (logs, at) = stopped(Vec::new());
        let db = closed(Lgpos::default(), at, 0);
        assert_eq!(recordable("distrusted", logs, &db, &[99]), [false]);
    }

    #[test]
    fn an_unfinished_delete_is_no_record() {
        let records = [
            begin(),
            insert(2, 100, 3, "three"),
            commit(),
            begin(),
            on_line(32, 2, 101),
        ];
        let logs = files(&records, 8);
        assert_eq!(
            recordable("unfinished", logs, &requiring(1, 1), &[]),
            [false]
        );
    }

    #[test]
    fn a_delete_from_before_an_attach_is_a_record_only_when_the_attach_vouches() {
        let (_, at) = stopped(Vec::new());
        let later = Lgpos {
            generation: 1,
            sector: 30,
            byte: 0,
        };
        // Every change is before the attachment the header names.
        let dirty = |named: Lgpos, name: &str| {
            let (logs, _) = stopped(vec![attach_naming(named)]);
            recordable(name, logs, &closed(later, at, 1), &[])
        };
        assert_eq!(dirty(at, "vouched"), [true]);
        let earlier = Lgpos {
            generation: 1,
            sector: 0,
            byte: 3,
        };
        assert_eq!(dirty(earlier, "unvouched"), [false]);
    }

    #[test]
    fn a_gap_after_a_delete_keeps_it_out_of_a_clean_databases_records() {
        // Generation 2 is missing, and the mark the header names is past it.
        let at = Lgpos {
            generation: 3,
            ..marked(&files(&[mark()], 8))
        };
        let mut logs: Vec<(u32, Vec<u8>)> = (1..).zip(files(&three_then_gone(), 8)).collect();
        logs.extend((3..).zip(files_from(3, &[mark()])));
        let db = closed(Lgpos::default(), at, 0);
        assert_eq!(recordable_at("gap", logs, &db, &[]), [false]);
    }

    #[test]
    fn a_database_that_only_lists_must_be_shown_to_be_closed_there() {
        // Not shut down cleanly, and requiring no log: nothing is replayed onto it.
        let dirty = || {
            database_with(5, |bytes| {
                bytes[52..56].copy_from_slice(&2u32.to_le_bytes());
                bytes[296..304].fill(0);
            })
        };
        assert!(dirty().header().requires_log_replay());
        let logs = files(&three_then_gone(), 8);
        assert_eq!(recordable("listed", logs, &dirty(), &[]), [false]);
    }

    #[test]
    fn a_database_closed_by_a_detach_gives_its_deletes() {
        let mut detach = vec![0u8; 8];
        detach[0] = 16;
        detach[3] = DBID;
        let mut records = three_then_gone();
        records.push(detach);
        let logs = files(&records, 8);
        let dir = std::env::temp_dir().join(format!("esedb-detach-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("log00001.log"), &logs[0]).unwrap();
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let at = RecordStream::new(vec![set.open_log(1).unwrap()])
            .map(Result::unwrap)
            .find(|record| record.bytes.first() == Some(&16))
            .unwrap()
            .at;
        let _ = std::fs::remove_dir_all(&dir);
        let db = closed(Lgpos::default(), at, 0);
        assert_eq!(recordable("detached", logs, &db, &[]), [true]);
    }
}
