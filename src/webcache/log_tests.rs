//! WebCache read through its transaction logs.

use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, collect_run};

use super::*;
use crate::ese::column::ColumnType;
use crate::ese::log::EseLogSet;
use crate::ese::log::replay::tst::*;
use crate::fixtures::{EseDbBuilder, FIRST_TABLE_ID, PAGE_SIZE, Record as Row_, TableBuilder};

const DIR: &str = "Users/ana/AppData/Local/Microsoft/Windows/WebCache";

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// The entry table first, on the page the log records name, then the container that names it.
fn webcache() -> EseDbBuilder {
    EseDbBuilder::new()
        .with_table(
            TableBuilder::new("Container_2", &[(1, ColumnType::LongLong, "EntryId")])
                .with_rows([10, 20].map(|n| Row_::new().long_long(1, n))),
        )
        .with_table(
            TableBuilder::new(
                "Containers",
                &[
                    (1, ColumnType::LongLong, "ContainerId"),
                    (256, ColumnType::LongText, "Name"),
                ],
            )
            .with_row(Row_::new().long_long(1, 2).tagged(256, utf16("History"))),
        )
}

/// The database's bytes, dirty, its pages at dbtime 5, signed for the log.
fn database(log_signature: [u8; 28]) -> Vec<u8> {
    let mut bytes = webcache().build().unwrap();
    let pages: Vec<u32> = {
        let db = EseDb::from_bytes(bytes.clone()).unwrap();
        ["Container_2", "Containers"]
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

/// The delete of the `Containers` row: the second table's page and object.
fn delete_of_the_container() -> Vec<u8> {
    let mut record = versioned(32, 0, 5, 4);
    let next = (PAGE + 1).to_le_bytes();
    record[4..8].copy_from_slice(&next);
    record[36..40].copy_from_slice(&next);
    record[40..44].copy_from_slice(&(FIRST_TABLE_ID + 1).to_le_bytes());
    record
}

type Entry = (i64, Option<String>, bool);

/// Each record's entry id, container name and deleted mark, and the errors.
fn parse(test: &str, records: &[Vec<u8>]) -> (Vec<Entry>, Vec<String>) {
    let mut log = crate::fixtures::logs::LogBuilder::new(1, 8);
    log.attach(DBID, SIGNATURE).attached_from(
        "C:\\Users\\ana\\AppData\\Local\\Microsoft\\Windows\\WebCache\\WebCacheV01.dat",
    );
    for r in records {
        log.record(r);
    }
    let log = log.build().remove(0);
    let dir = std::env::temp_dir().join(format!("esedb-webcache-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("V0100001.log"), &log).unwrap();
    let signature = EseLogSet::discover(&dir).unwrap()[0].log_signature;
    let _ = std::fs::remove_dir_all(&dir);
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{DIR}/WebCacheV01.dat"), database(signature))
        .with_file(format!("{DIR}/V0100001.log"), log);
    let sources = TriageSources::builder()
        .vfs(std::sync::Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let run = WebCacheParserFactory::new().open(&ctx).unwrap();
    let (mut rows, mut errors) = (Vec::new(), Vec::new());
    for item in collect_run(run).unwrap() {
        match item {
            Ok(data) => rows.push((
                data.field_as_i64("webcache.entry_id").unwrap(),
                data.field_as_str("webcache.container").map(str::to_string),
                data.field("ese.log.deleted").is_some(),
            )),
            Err(e) => errors.push(e.to_string()),
        }
    }
    (rows, errors)
}

fn history(id: i64, deleted: bool) -> (i64, Option<String>, bool) {
    (id, Some("History".to_string()), deleted)
}

#[test]
fn a_committed_delete_is_a_record_of_its_container() {
    let records = [begin(), versioned(32, 0, 5, 3), commit()];
    let (rows, errors) = parse("delete", &records);
    assert_eq!(rows, [history(20, false), history(10, true)]);
    assert!(errors.is_empty(), "{errors:?}");
}

/// History containers are dropped as days pass: a deleted entry is still named after its own.
#[test]
fn a_deleted_entry_of_a_deleted_container_is_still_named() {
    let records = [
        begin(),
        versioned(32, 0, 5, 3),
        delete_of_the_container(),
        commit(),
    ];
    let (rows, errors) = parse("container", &records);
    // The current row's container is gone from the database as the logs leave it.
    assert_eq!(rows, [(20, None, false), history(10, true)]);
    assert!(errors.is_empty(), "{errors:?}");
}
