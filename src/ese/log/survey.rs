//! What a log set holds for a database, and what would stop a strict replay of it. Nothing is
//! applied to any page.

use std::collections::BTreeMap;

use forensic_rs::err::ForensicResult;

use crate::EseDb;
use crate::ese::log::record::{le_u16, le_u32, page_ref};
use crate::ese::log::stream::{RecordStream, StreamError, StreamErrorKind};

use super::{EseLogSet, LogFile};

/// Pages followed at most; past it the survey says it was truncated.
const MAX_PAGES: usize = 1_000_000;

/// What the logs hold.
#[derive(Debug)]
pub struct Survey {
    /// Every generation present in the set.
    pub generations: Vec<u32>,
    /// The generations the database says it needs.
    pub required: Option<(u32, u32)>,
    /// The id the log records call this database by, matched by its signature.
    pub attached_as: Option<u8>,
    /// Records by type, of every database, from the first required generation on.
    pub records: BTreeMap<u8, u64>,
    /// Records that change one page of this database, by type.
    pub own_records: BTreeMap<u8, u64>,
    /// Where and why the reading stopped short.
    pub end: Option<StreamError>,
    /// Pages whose dbtime was followed through the records.
    pub pages_checked: u64,
    /// Pages a record did not follow on from.
    pub pages_mismatched: u64,
    /// Pages changed by a record that moves or rewrites several, not followed past it.
    pub pages_untracked: u64,
    /// More pages were named than are followed.
    pub truncated: bool,
}

/// Why a strict replay would refuse the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No log says it has this database attached.
    NotAttached,
    /// The first required generation that is not in the set.
    MissingRequired(u32),
    /// The records stop inside the required generations.
    StreamBrokeInRequired,
    /// Pages whose dbtime a record does not follow on from.
    PageMismatch(u64),
}

impl Survey {
    pub fn strict_refusals(&self) -> Vec<Refusal> {
        if self.attached_as.is_none() {
            return vec![Refusal::NotAttached];
        }
        let mut refusals = Vec::new();
        if let Some((min, max)) = self.required {
            // Ends at the first hole, so a header claiming billions costs nothing.
            let missing = (min..=max).find(|g| self.generations.binary_search(g).is_err());
            refusals.extend(missing.map(Refusal::MissingRequired));
            let broke = self.end.is_some_and(|end| {
                !matches!(end.kind, StreamErrorKind::MissingGeneration(_))
                    && end.at.generation <= max
            });
            if broke {
                refusals.push(Refusal::StreamBrokeInRequired);
            }
        }
        if self.pages_mismatched > 0 {
            refusals.push(Refusal::PageMismatch(self.pages_mismatched));
        }
        refusals
    }
}

/// How far a page has been followed.
enum PageState {
    At(u64),
    Mismatched,
    Untracked,
}

/// The pages a record that changes several names, besides being of which database.
fn moved_pages(record: &[u8]) -> Option<(u8, Vec<u32>)> {
    let at: &[usize] = match *record.first()? {
        // CreateMultipleExtentFDP
        24 => &[4, 36, 40, 44],
        // CreateSingleExtentFDP
        25 => &[4, 36],
        // ConvertFDP
        26 | 58 => &[4, 36, 40, 44, 48],
        // Split
        27 | 62 => &[4, 32, 36, 48],
        // Merge
        28 | 63 => &[4, 32, 44, 56],
        // EmptyTree, Scrub, NewPage
        48 | 64 | 95 => &[4],
        // PageMove
        65 => &[4, 32, 36, 40, 44],
        _ => return None,
    };
    let dbid = *record.get(3)?;
    let mut pages: Vec<u32> = at.iter().map(|&at| le_u32(record, at)).collect();
    if record.first() == Some(&48) {
        // The emptied pages: 16 bytes each, the page number after its dbtime.
        let list = record.get(46..).unwrap_or_default();
        let list = list.get(..usize::from(le_u16(record, 44))).unwrap_or(list);
        pages.extend(list.chunks_exact(16).map(|entry| le_u32(entry, 8)));
    }
    pages.retain(|&page| page != 0);
    Some((dbid, pages))
}

/// Reads the records of `set` from the first generation `db` requires and follows the dbtime of
/// every page of `db` they change.
pub fn survey(db: &EseDb, set: &EseLogSet) -> ForensicResult<Survey> {
    let header = db.header();
    let required = (header.max_required_generation != 0).then_some((
        header.min_required_generation,
        header.max_required_generation,
    ));
    let generations = set.generations();
    let from = required.map_or(0, |(min, _)| min);
    let logs = generations
        .iter()
        .filter(|&&g| g >= from)
        .map(|&g| set.open_log(g))
        .collect::<ForensicResult<Vec<LogFile>>>()?;
    let attached_as = logs
        .iter()
        .rev()
        .filter_map(|log| log.params())
        .flat_map(|params| &params.attachments)
        .find(|a| a.database_signature.raw == header.database_signature.raw)
        .map(|a| a.dbid);

    let mut survey = Survey {
        generations,
        required,
        attached_as,
        records: BTreeMap::new(),
        own_records: BTreeMap::new(),
        end: None,
        pages_checked: 0,
        pages_mismatched: 0,
        pages_untracked: 0,
        truncated: false,
    };
    let mut pages: BTreeMap<u32, PageState> = BTreeMap::new();
    for item in RecordStream::new(logs) {
        let record = match item {
            Ok(record) => record.bytes,
            Err(error) => {
                survey.end = Some(error);
                break;
            }
        };
        let Some(&kind) = record.first() else {
            continue;
        };
        *survey.records.entry(kind).or_default() += 1;
        if let Some(page) = page_ref(&record) {
            if Some(page.dbid) != attached_as {
                continue;
            }
            *survey.own_records.entry(kind).or_default() += 1;
            if !pages.contains_key(&page.pgno) {
                if pages.len() >= MAX_PAGES {
                    survey.truncated = true;
                    continue;
                }
                // A page the file doesn't have yet has nothing to compare with.
                let state = db.page_dbtime(page.pgno).map_or(PageState::Untracked, |t| {
                    survey.pages_checked += 1;
                    PageState::At(t)
                });
                pages.insert(page.pgno, state);
            }
            if let Some(state) = pages.get_mut(&page.pgno)
                && let PageState::At(current) = *state
                && current < page.dbtime
            {
                if current == page.dbtime_before {
                    *state = PageState::At(page.dbtime);
                } else {
                    survey.pages_mismatched += 1;
                    *state = PageState::Mismatched;
                }
            }
        } else if let Some((dbid, named)) = moved_pages(&record) {
            if Some(dbid) != attached_as {
                continue;
            }
            for pgno in named {
                if pages.len() >= MAX_PAGES && !pages.contains_key(&pgno) {
                    survey.truncated = true;
                } else if !matches!(
                    pages.insert(pgno, PageState::Untracked),
                    Some(PageState::Untracked)
                ) {
                    survey.pages_untracked += 1;
                }
            }
        }
    }
    Ok(survey)
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::column::ColumnType;
    use crate::fixtures::logs::LogBuilder;
    use crate::fixtures::{EseDbBuilder, FIRST_TABLE_PAGE, PAGE_SIZE, Record, TableBuilder};

    const DBID: u8 = 1;
    const PAGE: u32 = FIRST_TABLE_PAGE;
    const SIGNATURE: [u8; 28] = [
        0x78, 0x56, 0x34, 0x12, 1, 8, 20, 13, 10, 120, 33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0,
    ];

    /// A database with one table, its page at `dbtime`, requiring the generations `required`.
    fn database(dbtime: u64, required: (u32, u32)) -> EseDb {
        // A page needs a row; the values don't matter here.
        let table = TableBuilder::new("T", &[(1, ColumnType::Long, "Id")]);
        let mut bytes = EseDbBuilder::new()
            .with_table(table)
            .with_row_in("T", Record::new().fixed(1, 1i32.to_le_bytes()))
            .unwrap()
            .build()
            .unwrap();
        bytes[24..52].copy_from_slice(&SIGNATURE);
        bytes[296..300].copy_from_slice(&required.0.to_le_bytes());
        bytes[300..304].copy_from_slice(&required.1.to_le_bytes());
        let at = (PAGE as usize + 1) * PAGE_SIZE + 8;
        bytes[at..at + 8].copy_from_slice(&dbtime.to_le_bytes());
        let db = EseDb::from_bytes(bytes).unwrap();
        assert_eq!(db.page_dbtime(PAGE), Some(dbtime));
        db
    }

    /// A record of `kind` on `pgno`, moving its dbtime from `before` to `after`.
    fn record(kind: u8, pgno: u32, before: u64, after: u64) -> Vec<u8> {
        let mut r = vec![0u8; if kind == 27 { 102 } else { 50 }];
        r[0] = kind;
        r[3] = DBID;
        r[4..8].copy_from_slice(&pgno.to_le_bytes());
        r[8..16].copy_from_slice(&after.to_le_bytes());
        r[16..24].copy_from_slice(&before.to_le_bytes());
        r
    }

    fn two_inserts() -> Vec<Vec<u8>> {
        vec![record(29, PAGE, 5, 6), record(29, PAGE, 6, 7)]
    }

    fn files(signature: [u8; 28], records: &[Vec<u8>], sectors: u16) -> Vec<Vec<u8>> {
        let mut log = LogBuilder::new(1, sectors);
        log.attach(DBID, signature);
        for r in records {
            log.record(r);
        }
        log.build()
    }

    /// A log set in a directory of its own, removed with it.
    struct Logs(EseLogSet, std::path::PathBuf);

    impl Drop for Logs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.1);
        }
    }

    fn set(name: &str, files: Vec<Vec<u8>>) -> Logs {
        let dir = std::env::temp_dir().join(format!("esedb-survey-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(files) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        Logs(set, dir)
    }

    fn run(name: &str, dbtime: u64, records: &[Vec<u8>]) -> Survey {
        let logs = set(name, files(SIGNATURE, records, 4));
        survey(&database(dbtime, (1, 1)), &logs.0).unwrap()
    }

    #[test]
    fn a_record_that_follows_the_page_is_not_a_mismatch() {
        let survey = run("follows", 5, &two_inserts());
        assert_eq!(survey.attached_as, Some(DBID));
        assert_eq!((survey.pages_checked, survey.pages_mismatched), (1, 0));
        assert_eq!(survey.records.get(&29), Some(&2));
        assert_eq!(survey.own_records.get(&29), Some(&2));
        assert_eq!(survey.end, None);
        assert_eq!(survey.strict_refusals(), []);
    }

    #[test]
    fn a_page_newer_than_the_logs_is_left_alone() {
        assert_eq!(run("newer", 9, &two_inserts()).pages_mismatched, 0);
    }

    #[test]
    fn a_gap_between_page_and_log_is_a_mismatch() {
        let survey = run("gap", 3, &two_inserts());
        assert_eq!(survey.strict_refusals(), [Refusal::PageMismatch(1)]);
    }

    #[test]
    fn a_page_a_split_names_is_not_tracked() {
        let records = [record(27, PAGE, 5, 6), record(29, PAGE, 8, 9)];
        let survey = run("split", 5, &records);
        assert_eq!(survey.pages_mismatched, 0);
        assert_eq!(survey.pages_untracked, 1);
    }

    #[test]
    fn logs_of_another_database_are_not_attached() {
        let mut other = SIGNATURE;
        other[0] ^= 1;
        let logs = set("other", files(other, &two_inserts(), 4));
        let survey = survey(&database(5, (1, 1)), &logs.0).unwrap();
        assert_eq!(survey.strict_refusals(), [Refusal::NotAttached]);
        assert_eq!(survey.pages_checked, 0);
        assert_eq!(survey.records.get(&29), Some(&2));
    }

    #[test]
    fn a_missing_required_generation_is_refused() {
        let logs = set("missing", files(SIGNATURE, &two_inserts(), 4));
        let survey = survey(&database(5, (1, 3)), &logs.0).unwrap();
        assert_eq!(survey.strict_refusals(), [Refusal::MissingRequired(2)]);
    }

    #[test]
    fn a_damaged_required_log_is_refused() {
        let mut files = files(SIGNATURE, &two_inserts(), 4);
        files[0][4096 + 200] ^= 1;
        let logs = set("damaged", files);
        let survey = survey(&database(5, (1, 1)), &logs.0).unwrap();
        assert_eq!(survey.strict_refusals(), [Refusal::StreamBrokeInRequired]);
    }
}
