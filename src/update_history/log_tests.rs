//! The history read through its transaction logs, which Windows keeps in `Logs` beside it.

use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, collect_run};

use super::*;
use crate::ese::log::EseLogSet;
use crate::ese::log::replay::tst::*;
use crate::fixtures::update_history::{database, row, update_id};
use crate::fixtures::{PAGE_SIZE, Record};

const DIR: &str = "Windows/SoftwareDistribution/DataStore";

fn rows() -> Vec<Record> {
    vec![
        row(1, "kept", 1, 0, update_id(1)),
        row(2, "gone", 1, 0, update_id(2)),
    ]
}

/// The database's bytes, dirty, its page at dbtime 5, signed for the log.
fn bytes(log_signature: [u8; 28], rows: Vec<Record>) -> Vec<u8> {
    let mut bytes = database(rows).build().unwrap();
    let page = EseDb::from_bytes(bytes.clone())
        .unwrap()
        .catalog()
        .table("tbHistory")
        .unwrap()
        .fdp_page as usize;
    bytes[24..52].copy_from_slice(&SIGNATURE);
    bytes[108..136].copy_from_slice(&log_signature);
    bytes[296..300].copy_from_slice(&1u32.to_le_bytes());
    bytes[300..304].copy_from_slice(&1u32.to_le_bytes());
    let at = (page + 1) * PAGE_SIZE + 8;
    bytes[at..at + 8].copy_from_slice(&5u64.to_le_bytes());
    bytes
}

/// A log of `records` for the database, and the signature it carries.
fn log(records: &[Vec<u8>], test: &str) -> (Vec<u8>, [u8; 28]) {
    let mut log = crate::fixtures::logs::LogBuilder::new(1, 8);
    log.attach(DBID, SIGNATURE)
        .attached_from("C:\\Windows\\SoftwareDistribution\\DataStore\\DataStore.edb");
    for record in records {
        log.record(record);
    }
    let log = log.build().remove(0);
    let dir = std::env::temp_dir().join(format!("esedb-wu-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("edb00001.log"), &log).unwrap();
    let signature = EseLogSet::discover(&dir).unwrap()[0].log_signature;
    let _ = std::fs::remove_dir_all(&dir);
    (log, signature)
}

/// Each record's title, whether the logs removed it and whether it is there still; and the
/// errors. `files` are put beside the database, at paths under its folder.
fn run(files: &[(&str, Vec<u8>)], signature: [u8; 28]) -> (Vec<(String, bool, bool)>, Vec<String>) {
    run_rows(rows(), files, signature)
}

/// [`run`] over a history of `rows`.
fn run_rows(
    rows: Vec<Record>,
    files: &[(&str, Vec<u8>)],
    signature: [u8; 28],
) -> (Vec<(String, bool, bool)>, Vec<String>) {
    let mut fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{DIR}/DataStore.edb"), bytes(signature, rows));
    for (path, contents) in files {
        fs = fs.with_file(format!("{DIR}/{path}"), contents.clone());
    }
    let sources = TriageSources::builder()
        .vfs(std::sync::Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let run = UpdateHistoryParserFactory::new().open(&ctx).unwrap();
    let (mut found, mut errors) = (Vec::new(), Vec::new());
    for item in collect_run(run).unwrap() {
        match item {
            Ok(data) => found.push((
                data.field_as_str("update_history.title")
                    .unwrap()
                    .to_string(),
                data.field("ese.log.deleted").is_some(),
                data.field("update_history.still_present").is_some(),
            )),
            Err(e) => errors.push(e.to_string()),
        }
    }
    (found, errors)
}

fn of(title: &str, deleted: bool) -> (String, bool, bool) {
    (title.to_string(), deleted, false)
}

fn delete_second() -> Vec<Vec<u8>> {
    vec![begin(), versioned(32, 1, 5, 3), commit()]
}

#[test]
fn a_row_deleted_in_the_logs_is_still_a_record() {
    let (full, signature) = log(&delete_second(), "deleted");
    let (found, errors) = run(&[("Logs/edb00001.log", full)], signature);
    assert_eq!(found, [of("kept", false), of("gone", true)]);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn the_folder_of_the_logs_is_found_whatever_its_case() {
    let (full, signature) = log(&delete_second(), "case");
    let (found, errors) = run(&[("logs/edb00001.log", full)], signature);
    assert_eq!(found, [of("kept", false), of("gone", true)]);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn an_older_copy_beside_the_database_does_not_hide_the_logs() {
    let (full, signature) = log(&delete_second(), "two");
    let (old, _) = log(&[begin(), commit()], "old");
    let files = [("edb00001.log", old), ("Logs/edb00001.log", full)];
    let (found, errors) = run(&files, signature);
    assert_eq!(found, [of("kept", false), of("gone", true)]);
    assert!(
        errors.iter().any(|e| e.contains("two log sets")),
        "{errors:?}"
    );
}

#[test]
fn another_program_s_log_in_that_folder_is_not_missing_evidence() {
    let (_, signature) = log(&delete_second(), "foreign");
    let files = [("Logs/setupapi.log", b"text".to_vec())];
    let (_, errors) = run(&files, signature);
    assert!(!errors.iter().any(|e| e.contains("setupapi")), "{errors:?}");
}

#[test]
fn a_removed_row_that_is_also_current_says_so() {
    let (full, signature) = log(&delete_second(), "still");
    let twice = vec![
        row(2, "gone", 1, 0, update_id(2)),
        row(2, "gone", 1, 0, update_id(2)),
    ];
    let (found, _) = run_rows(twice, &[("Logs/edb00001.log", full)], signature);
    let removed: Vec<bool> = found.iter().filter(|r| r.1).map(|r| r.2).collect();
    assert_eq!(removed, [true], "{found:?}");
}
