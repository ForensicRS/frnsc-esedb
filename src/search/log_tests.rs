//! Windows Search read through its transaction logs.

use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, collect_run};

use super::*;
use crate::ese::log::EseLogSet;
use crate::ese::log::replay::tst::*;
use crate::fixtures::search::{file_item, gathered};
use crate::fixtures::{EseDbBuilder, FIRST_TABLE_ID, PAGE_SIZE};
use crate::search::{GATHER, GATHER_PATHS, PROPERTY_STORE};

const DIR: &str = "ProgramData/Microsoft/Search/Data/Applications/Windows";

/// The database's bytes, dirty, its pages at dbtime 5, signed for the log.
fn database(log_signature: [u8; 28], change: Change) -> Vec<u8> {
    let mut bytes = change(crate::fixtures::search::builder()).build().unwrap();
    let pages: Vec<u32> = {
        let db = EseDb::from_bytes(bytes.clone()).unwrap();
        [PROPERTY_STORE, GATHER, GATHER_PATHS]
            .map(|t| db.catalog().table(t).unwrap().fdp_page)
            .to_vec()
    };
    bytes[24..52].copy_from_slice(&SIGNATURE);
    bytes[108..136].copy_from_slice(&log_signature);
    bytes[296..300].copy_from_slice(&1u32.to_le_bytes());
    bytes[300..304].copy_from_slice(&1u32.to_le_bytes());
    for page in pages {
        let at = (page as usize + 1) * PAGE_SIZE + 8;
        bytes[at..at + 8].copy_from_slice(&5u64.to_le_bytes());
    }
    bytes
}

/// The delete of the gatherer's row of item 9: the second table's page and object.
fn delete_of_the_gathered_item() -> Vec<u8> {
    delete_in_gather(1)
}

fn delete_in_gather(line: u16) -> Vec<u8> {
    delete_in_gather_at(line, 5, 4)
}

/// A delete on the gatherer's page as it is at `dbtime`.
fn delete_in_gather_at(line: u16, dbtime: u64, version: u32) -> Vec<u8> {
    let mut record = versioned(32, line, dbtime, version);
    let next = (PAGE + 1).to_le_bytes();
    record[4..8].copy_from_slice(&next);
    record[36..40].copy_from_slice(&next);
    record[40..44].copy_from_slice(&(FIRST_TABLE_ID + 1).to_le_bytes());
    record
}

/// Each record's item, kind, name in the gatherer and deleted mark.
type Change = fn(EseDbBuilder) -> EseDbBuilder;

type Entry = (i64, String, Option<String>, bool);

fn parse(test: &str, records: &[Vec<u8>]) -> (Vec<Entry>, Vec<String>) {
    let (found, errors) = run(test, records, |b| b);
    (found.iter().map(summary).collect(), errors)
}

fn summary(data: &ForensicData) -> Entry {
    (
        data.field_as_i64("search.work_id").unwrap(),
        data.field_as_str("search.record").unwrap().to_string(),
        data.field_as_str("search.gather.name").map(str::to_string),
        data.field("ese.log.deleted").is_some(),
    )
}

fn run(test: &str, records: &[Vec<u8>], change: Change) -> (Vec<ForensicData>, Vec<String>) {
    let mut log = crate::fixtures::logs::LogBuilder::new(1, 8);
    log.attach(DBID, SIGNATURE).attached_from(
        "C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb",
    );
    for r in records {
        log.record(r);
    }
    let log = log.build().remove(0);
    let dir = std::env::temp_dir().join(format!("esedb-search-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("edb00001.log"), &log).unwrap();
    let signature = EseLogSet::discover(&dir).unwrap()[0].log_signature;
    let _ = std::fs::remove_dir_all(&dir);
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{DIR}/Windows.edb"), database(signature, change))
        .with_file(format!("{DIR}/edb00001.log"), log);
    let sources = TriageSources::builder()
        .vfs(std::sync::Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let run = WindowsSearchParserFactory::new().open(&ctx).unwrap();
    let (mut rows, mut errors) = (Vec::new(), Vec::new());
    for item in collect_run(run).unwrap() {
        match item {
            Ok(data) => rows.push(data),
            Err(e) => errors.push(e.to_string()),
        }
    }
    (rows, errors)
}

fn entry(id: i64, record: &str, name: Option<&str>, deleted: bool) -> Entry {
    (id, record.to_string(), name.map(str::to_string), deleted)
}

#[test]
fn a_deleted_item_is_a_record_with_what_the_gatherer_says_of_it() {
    let records = [begin(), versioned(32, 0, 5, 3), commit()];
    let (rows, errors) = parse("item", &records);
    assert_eq!(
        rows,
        [
            entry(2, "activity", None, false),
            entry(3, "link", None, false),
            // As the database is now: the gatherer still has item 1, with no properties.
            entry(1, "gathered", Some("notes.txt"), false),
            entry(9, "gathered", Some("gone.zip"), false),
            entry(1, "file", Some("notes.txt"), true),
        ]
    );
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn an_item_deleted_from_both_tables_is_one_record() {
    let records = [
        begin(),
        versioned(32, 0, 5, 3),
        delete_in_gather(0),
        commit(),
    ];
    let (rows, errors) = parse("both", &records);
    assert_eq!(
        rows,
        [
            entry(2, "activity", None, false),
            entry(3, "link", None, false),
            entry(9, "gathered", Some("gone.zip"), false),
            entry(1, "file", Some("notes.txt"), true),
        ]
    );
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn an_item_only_the_gatherer_had_is_a_record_once_deleted() {
    let records = [begin(), delete_of_the_gathered_item(), commit()];
    let (rows, errors) = parse("gathered", &records);
    assert_eq!(
        rows.last(),
        Some(&entry(9, "gathered", Some("gone.zip"), true)),
        "{rows:?}"
    );
    assert_eq!(rows.len(), 4, "{rows:?}");
    assert!(errors.is_empty(), "{errors:?}");
}

/// Item 1's gatherer row as it was under another name.
fn with_an_old_name(builder: EseDbBuilder) -> EseDbBuilder {
    builder
        .with_row_in(GATHER, gathered(1, 6, "old.tmp"))
        .unwrap()
}

fn twice(builder: EseDbBuilder) -> EseDbBuilder {
    builder
        .with_row_in(GATHER, gathered(1, 6, "notes.txt"))
        .unwrap()
        .with_row_in(PROPERTY_STORE, file_item())
        .unwrap()
}

fn deleted(records: &[ForensicData]) -> Vec<Entry> {
    records
        .iter()
        .map(summary)
        .filter(|entry| entry.3)
        .collect()
}

#[test]
fn a_deleted_gatherer_row_whose_id_is_in_use_is_still_a_record() {
    let records = [begin(), delete_in_gather(2), commit()];
    let (found, errors) = run("reused", &records, with_an_old_name);
    assert_eq!(
        deleted(&found),
        [entry(1, "gathered", Some("old.tmp"), true)]
    );
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn each_delete_of_one_id_has_its_own_name() {
    let records = [
        begin(),
        delete_in_gather(0),
        delete_in_gather_at(2, 6, 5),
        commit(),
    ];
    let (found, errors) = run("two-names", &records, with_an_old_name);
    assert!(errors.is_empty(), "{errors:?}");
    let names: Vec<_> = deleted(&found).into_iter().map(|e| e.2.unwrap()).collect();
    assert_eq!(names, ["notes.txt", "old.tmp"]);
}

#[test]
fn a_row_rewritten_as_it_was_is_not_reported_deleted() {
    let records = [begin(), delete_in_gather(2), commit()];
    let (found, _) = run("rewrite", &records, twice);
    assert!(deleted(&found).is_empty(), "{:?}", deleted(&found));
}

#[test]
fn a_deleted_item_still_in_the_index_says_so() {
    let records = [begin(), versioned(32, 3, 5, 3), commit()];
    let (found, _) = run("still", &records, twice);
    let gone: Vec<_> = found
        .iter()
        .filter(|r| r.field("ese.log.deleted").is_some())
        .collect();
    assert_eq!(gone.len(), 1);
    assert_eq!(
        gone[0].field("search.still_indexed"),
        Some(&Field::Bool(true))
    );
}

#[test]
fn a_deleted_item_is_not_given_another_file_s_gatherer_row() {
    // Item 1's only gatherer row is for a file of another name.
    fn renamed(builder: EseDbBuilder) -> EseDbBuilder {
        builder.without_table(GATHER).unwrap().with_table(
            crate::fixtures::TableBuilder::new(
                GATHER,
                &[
                    (1, crate::ese::column::ColumnType::UnsignedLong, "ScopeID"),
                    (
                        2,
                        crate::ese::column::ColumnType::UnsignedLong,
                        "DocumentID",
                    ),
                    (256, crate::ese::column::ColumnType::LongText, "FileName"),
                ],
            )
            .codepage(256, 1200)
            .with_row(gathered_without_time(1, "other.dll")),
        )
    }
    let records = [begin(), versioned(32, 0, 5, 3), commit()];
    let (found, _) = run("other-name", &records, renamed);
    assert_eq!(deleted(&found), [entry(1, "file", None, true)]);
}

fn gathered_without_time(id: u32, name: &str) -> crate::fixtures::Record {
    crate::fixtures::Record::new()
        .fixed(1, 6u32.to_le_bytes())
        .fixed(2, id.to_le_bytes())
        .tagged(
            256,
            name.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>(),
        )
}
