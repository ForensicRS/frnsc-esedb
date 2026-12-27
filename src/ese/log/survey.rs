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
    /// The last id the logs attach this database under, matched by its signature.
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
    /// Pages not followed: named by a record that moves or rewrites several, or not in the file.
    pub pages_untracked: u64,
    /// More pages were named than are followed.
    pub truncated: bool,
}

/// Why a strict replay would refuse the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No log header or record attaches this database.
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
                // A record cut off by the end of the logs never reached any page.
                !matches!(
                    end.kind,
                    StreamErrorKind::MissingGeneration(_) | StreamErrorKind::Unfinished
                ) && end.at.generation <= max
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
pub(super) fn moved_pages(record: &[u8]) -> Option<(u8, Vec<u32>)> {
    let at: &[usize] = match *record.first()? {
        // CreateMultipleExtentFDP: the parent's number is kept in the new tree, its page is not
        // changed; the same for the two that follow.
        24 => &[4, 36, 40],
        // CreateSingleExtentFDP
        25 => &[4],
        // ConvertFDP
        26 | 58 => &[4, 36, 40, 48],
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

/// Whether the database attached from `path` can be the file called `name`.
pub(super) fn same_file(path: &str, name: Option<&str>) -> bool {
    let attached = path.rsplit(['\\', '/']).next().unwrap_or_default();
    name.is_none_or(|name| attached.eq_ignore_ascii_case(name))
}

/// Whether `record` names a file called `name`: a path in it ends in that, in UTF-16.
fn names_file(record: &[u8], name: &str) -> bool {
    let units: Vec<u16> = std::iter::once(u16::from(b'\\'))
        .chain(name.encode_utf16())
        .collect();
    let fold = |unit: u16| match u8::try_from(unit) {
        Ok(byte) => u16::from(byte.to_ascii_lowercase()),
        Err(_) => unit,
    };
    let length = units.len() * 2;
    record.windows(length).enumerate().any(|(at, window)| {
        // Nothing of the path follows: a NUL, or the end of the record.
        record
            .get(at + length..at + length + 2)
            .is_none_or(|next| next == [0, 0])
            && window
                .chunks_exact(2)
                .zip(&units)
                .all(|(pair, &unit)| fold(u16::from_le_bytes([pair[0], pair[1]])) == fold(unit))
    })
}

/// Keeps `current`, the id of the database with `signature`, up to date with a record that
/// attaches or detaches one. A record that names a file not called `name` is another database's.
pub(super) fn follow_attachment(
    record: &[u8],
    signature: &[u8; 28],
    name: Option<&str>,
    current: &mut Option<u8>,
) {
    let signature_at = match record.first() {
        // CreateDB, AttachDB
        Some(14) => Some(12),
        Some(15) => Some(16),
        // DetachDB
        Some(16) => None,
        _ => return,
    };
    let Some(&dbid) = record.get(3) else {
        return;
    };
    if signature_at.is_some_and(|at| {
        record.get(at..at + 28) == Some(&signature[..])
            && name.is_none_or(|name| names_file(record.get(at + 28..).unwrap_or_default(), name))
    }) {
        *current = Some(dbid);
    } else if *current == Some(dbid) {
        // The id is free or names another database now.
        *current = None;
    }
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
    let signature = header.database_signature.raw;
    // What was attached when the first log began; its records say what changes.
    let mut current = logs
        .first()
        .and_then(|log| log.params())
        .into_iter()
        .flat_map(|params| &params.attachments)
        .find(|a| {
            a.database_signature.raw == signature && same_file(&a.database_path, db.file_name())
        })
        .map(|a| a.dbid);

    let mut survey = Survey {
        generations,
        required,
        attached_as: current,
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
        follow_attachment(&record, &signature, db.file_name(), &mut current);
        survey.attached_as = current.or(survey.attached_as);
        if let Some(page) = page_ref(&record) {
            if Some(page.dbid) != current {
                continue;
            }
            *survey.own_records.entry(kind).or_default() += 1;
            if !pages.contains_key(&page.pgno) {
                if pages.len() >= MAX_PAGES {
                    survey.truncated = true;
                    continue;
                }
                // A page the file doesn't have yet has nothing to compare with.
                let state = if let Some(dbtime) = db.page_dbtime(page.pgno) {
                    survey.pages_checked += 1;
                    PageState::At(dbtime)
                } else {
                    survey.pages_untracked += 1;
                    PageState::Untracked
                };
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
            if Some(dbid) != current {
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
    fn a_record_left_unfinished_at_the_end_of_the_logs_is_not_a_refusal() {
        let records = [record(29, PAGE, 5, 6), vec![5u8, 0, 0, 0], {
            let mut long = record(29, PAGE, 6, 7);
            // Insert: a suffix longer than the one log holds.
            long[44..46].copy_from_slice(&5000u16.to_le_bytes());
            long.resize(44 + 6 + 5000, 0);
            long
        }];
        let mut files = files(SIGNATURE, &records, 1);
        files.truncate(1);
        let logs = set("unfinished", files);
        let survey = survey(&database(5, (1, 1)), &logs.0).unwrap();
        assert!(survey.end.is_some());
        assert_eq!(survey.strict_refusals(), []);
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

    /// An AttachDB, CreateDB or DetachDB record for `dbid`.
    fn attachment(kind: u8, dbid: u8, signature: [u8; 28]) -> Vec<u8> {
        let (len, signature_at) = match kind {
            14 => (43, 12),
            15 => (75, 16),
            _ => (7, 0),
        };
        let mut r = vec![0u8; len];
        r[0] = kind;
        r[3] = dbid;
        if signature_at != 0 {
            r[signature_at..signature_at + 28].copy_from_slice(&signature);
        }
        r
    }

    #[test]
    fn a_database_attached_by_a_record_is_followed() {
        let mut other = SIGNATURE;
        other[0] ^= 1;
        for kind in [14, 15] {
            let mut records = vec![attachment(kind, DBID, SIGNATURE)];
            records.extend(two_inserts());
            let logs = set("attach", files(other, &records, 4));
            let survey = survey(&database(5, (1, 1)), &logs.0).unwrap();
            assert_eq!(survey.attached_as, Some(DBID), "kind {kind}");
            assert_eq!((survey.pages_checked, survey.pages_mismatched), (1, 0));
        }
    }

    #[test]
    fn records_of_an_id_given_to_another_database_are_not_its_own() {
        let mut other = SIGNATURE;
        other[0] ^= 1;
        for gone in [attachment(16, DBID, other), attachment(15, DBID, other)] {
            let records = [record(29, PAGE, 5, 6), gone, record(29, PAGE, 40, 41)];
            let survey = run("detach", 5, &records);
            assert_eq!(survey.attached_as, Some(DBID));
            assert_eq!((survey.pages_checked, survey.pages_mismatched), (1, 0));
            assert_eq!(survey.own_records.get(&29), Some(&1));
        }
    }

    #[test]
    fn a_new_tree_does_not_untrack_its_parent() {
        for (kind, len) in [(24, 56), (25, 48), (58, 68)] {
            let mut tree = record(kind, 900, 0, 6);
            tree.resize(len, 0);
            let parent_at = if kind == 25 { 36 } else { 44 };
            tree[parent_at..parent_at + 4].copy_from_slice(&PAGE.to_le_bytes());
            let survey = run("parent", 3, &[tree, record(29, PAGE, 5, 6)]);
            assert_eq!(survey.pages_mismatched, 1, "kind {kind}");
        }
    }

    #[test]
    fn a_page_past_the_end_of_the_file_counts_as_not_followed() {
        let survey = run("beyond", 5, &[record(29, 5000, 1, 2)]);
        assert_eq!((survey.pages_checked, survey.pages_untracked), (0, 1));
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

    #[test]
    fn a_record_names_a_file_only_as_its_whole_last_part() {
        let record = |path: &str| {
            let mut bytes: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
            bytes.extend([0, 0]);
            bytes
        };
        assert!(names_file(&record("C:\\x\\DB.EDB"), "db.edb"));
        assert!(!names_file(&record("C:\\x\\db.edb.bak"), "db.edb"));
        assert!(!names_file(&record("C:\\db.edb\\other.edb"), "db.edb"));
    }
}
