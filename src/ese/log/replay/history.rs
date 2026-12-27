//! Every change a log set holds for a database, with its values as columns and what became of
//! the transaction that made it.

use std::collections::HashMap;
use std::sync::Arc;

use super::{
    Change, ChangeKind, Event, Options, Outcome, ReplayError, Report, Transaction, replay,
};
use crate::EseDb;
use crate::ese::column::{OwnedColumnValue, TableSchema, Tally};
use crate::ese::db::{Columns, Row};
use crate::ese::log::EseLogSet;
use crate::ese::page::entries::table_value::TableValueEntry;
use crate::ese::remnants::{State, not_read};
use crate::ese::tag::large_page_tags;

/// What became of a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// Its transaction committed. What a rollback inside it took back is listed as
    /// [`ChangeKind::Undone`].
    Committed,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Insert {
    /// A node no deleted record had, whose insert committed.
    Fresh,
    /// The same, taken back.
    Never,
}

/// The keys under which only an insert that never committed left a flagged node: not deleted
/// records.
#[derive(Debug, Default)]
pub struct Uncommitted {
    keys: HashMap<(String, Vec<u8>), Insert>,
    held: usize,
    /// Every insert was followed. If not, a flagged node may be one of these unknown to it.
    pub partial: bool,
}

impl Uncommitted {
    pub fn contains(&self, table: &str, key: &[u8]) -> bool {
        self.keys.get(&(table.to_string(), key.to_vec())) == Some(&Insert::Never)
    }

    fn follow(&mut self, change: &Change, fate: Fate, max: usize) {
        let Some(table) = change.table.as_ref().filter(|_| !change.long_value) else {
            return;
        };
        let committed = !matches!(fate, Fate::RolledBack | Fate::Unfinished);
        let at = (table.clone(), change.key.clone());
        let insert = match change.kind {
            _ if fate == Fate::GivenUp => return,
            ChangeKind::Inserted if change.reused => {
                // A real insert took the node: whatever is deleted there now was a record.
                if committed {
                    self.keys.remove(&at);
                }
                return;
            }
            ChangeKind::Inserted if committed => Insert::Fresh,
            ChangeKind::Inserted => Insert::Never,
            ChangeKind::Undone
                if change.takes_back == Some(ChangeKind::Inserted)
                    && self.keys.contains_key(&at) =>
            {
                Insert::Never
            }
            _ => return,
        };
        if !self.keys.contains_key(&at) {
            let weight = 64 + at.0.len() + at.1.len();
            if self.held.saturating_add(weight) > max {
                self.partial = true;
                return;
            }
            self.held += weight;
        }
        self.keys.insert(at, insert);
    }
}

/// The recovered database and what reading its logs told.
pub struct Replayed {
    pub db: EseDb,
    pub report: Report,
    pub uncommitted: Uncommitted,
}

/// What an outcome costs while kept.
const OUTCOME_WEIGHT: usize = 32;

/// Replays `set` over `db` and gives `visit` every change the logs hold, in log order, also when
/// the replay is refused.
///
/// The logs are read twice: how a transaction ended comes after its changes. Rows are decoded
/// with the recovered catalog, or the file's when there is none, and long values are not
/// followed.
pub fn history(
    db: &EseDb,
    set: &EseLogSet,
    options: Options,
    visit: &mut dyn FnMut(Entry<'_>),
) -> Result<Replayed, ReplayError> {
    let mut outcomes: HashMap<Transaction, Outcome> = HashMap::new();
    let first = replay(db, set, options, &mut |event| {
        if let Event::End {
            transaction,
            outcome,
        } = event
            && (outcomes.len() + 1) * OUTCOME_WEIGHT <= options.max_bytes
        {
            outcomes.insert(transaction, outcome);
        }
    });
    let catalog = first
        .as_ref()
        .map_or(db, |(replayed, _)| replayed)
        .catalog();
    let header = db.header();
    let large = large_page_tags(header.file_format_revision, header.page_size);
    let mut schemas: HashMap<String, Option<(TableSchema, Arc<Columns>)>> = HashMap::new();
    let mut uncommitted = Uncommitted::default();
    // The same reading again gives the same events; what it returns is already held.
    let _ = replay(db, set, options, &mut |event| {
        let Event::Change(change) = event else {
            return;
        };
        let fate = match change.transaction {
            _ if change.abandoned => Fate::GivenUp,
            None => Fate::NoTransaction,
            Some(t) => match outcomes.get(&t) {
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
                    .entry(name.clone())
                    .or_insert_with(|| {
                        catalog.table(name).map(|def| {
                            let schema = def.schema();
                            let columns = Columns::of(&schema);
                            (schema, columns)
                        })
                    })
                    .as_ref()
            });
        let version =
            |data: &Option<Vec<u8>>| data.as_ref().map(|data| decode(schema, data, large));
        visit(Entry {
            fate,
            before: version(&change.before),
            after: version(&change.after),
            overwritten: version(&change.overwritten),
            change: &change,
        });
    });
    first.map(|(db, report)| Replayed {
        db,
        report,
        uncommitted,
    })
}

fn decode(schema: Option<&(TableSchema, Arc<Columns>)>, data: &[u8], large: bool) -> Version {
    let mut version = Version {
        row: None,
        not_read: Vec::new(),
        raw: data.to_vec(),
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
    use crate::ese::log::replay::tst::*;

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

    fn read(
        test: &str,
        records: &[Vec<u8>],
        db: &EseDb,
        max_bytes: usize,
    ) -> (Result<Replayed, ReplayError>, Vec<Seen>) {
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

    fn run(test: &str, records: &[Vec<u8>]) -> (Result<Replayed, ReplayError>, Vec<Seen>) {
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
        let replayed = result.unwrap().db;
        assert_eq!(names(&replayed), ["uno", "two"]);
    }

    #[test]
    fn an_uncommitted_insert_is_unfinished() {
        let (result, entries) = run("open", &[begin(), insert(2, 5, 3, "three")]);
        assert_eq!(
            entries,
            [seen(INSERTED, Fate::Unfinished, None, Some("three"))]
        );
        assert!(result.unwrap().uncommitted.contains("T", &THREE));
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
        assert!(result.unwrap().uncommitted.contains("T", &THREE));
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
        assert!(!result.unwrap().uncommitted.contains("T", &THREE));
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
        assert!(matches!(result, Err(ReplayError::Unsupported { .. })));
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
        let (_, entries) = read("budget", &records, &db, 16);
        assert_eq!(entries[0].fate, Fate::Unknown);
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
        assert!(!result.unwrap().uncommitted.contains("T", &THREE));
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
    fn a_column_the_logs_add_is_decoded() {
        let (db, records) = added_column();
        let dir = std::env::temp_dir().join(format!("esedb-history-{}-added", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(files(&records, 8)) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let mut extra = None;
        history(&db, &set, Options::default(), &mut |e| {
            if e.change.table.as_deref() == Some("T") {
                extra = e.after.and_then(|v| v.row?.get_i64("Extra"));
            }
        })
        .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(extra, Some(42));
    }
}
