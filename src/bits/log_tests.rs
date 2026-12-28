//! BITS read through its transaction logs.

use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, collect_run};

use super::*;
use crate::bits::{FILES, JOBS, MAX_BLOB};
use crate::ese::log::EseLogSet;
use crate::ese::log::replay::history::{Entry as HistoryEntry, Fate, Version};
use crate::ese::log::replay::tst::*;
use crate::ese::log::replay::{Change, ChangeKind};
use crate::ese::page::entries::table_value::TAGGED_LONG_VALUE;
use crate::fixtures::PAGE_SIZE;
use crate::fixtures::Record;
use crate::fixtures::bits::id;
use crate::fixtures::bits::{Job, database as queue, file_blob, row};

const DIR: &str = "ProgramData/Microsoft/Network/Downloader";

/// The database's bytes, dirty, its pages at dbtime 5, signed for the log.
fn database(log_signature: [u8; 28]) -> Vec<u8> {
    let job = |n, name| {
        Job {
            n,
            name,
            files: &[7],
            ..Job::default()
        }
        .blob()
    };
    let mut bytes = queue(
        vec![row(1, job(1, "first")), row(2, job(2, "second"))],
        vec![row(7, file_blob("C:\\a", "http://192.0.2.1/a", 0, None))],
    )
    .build()
    .unwrap();
    let pages: Vec<u32> = {
        let db = EseDb::from_bytes(bytes.clone()).unwrap();
        [JOBS, FILES]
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

/// Each job's name, its record's state and whether the logs delete it.
type Found = (String, String, bool);

fn parse(test: &str, records: &[Vec<u8>]) -> (Vec<Found>, Vec<String>) {
    let mut log = crate::fixtures::logs::LogBuilder::new(1, 8);
    log.attach(DBID, SIGNATURE)
        .attached_from("C:\\ProgramData\\Microsoft\\Network\\Downloader\\qmgr.db");
    for r in records {
        log.record(r);
    }
    let log = log.build().remove(0);
    let dir = std::env::temp_dir().join(format!("esedb-bits-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("edb00001.log"), &log).unwrap();
    let signature = EseLogSet::discover(&dir).unwrap()[0].log_signature;
    let _ = std::fs::remove_dir_all(&dir);
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{DIR}/qmgr.db"), database(signature))
        .with_file(format!("{DIR}/edb00001.log"), log);
    let sources = TriageSources::builder()
        .vfs(std::sync::Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let run = BitsParserFactory::new().open(&ctx).unwrap();
    let (mut rows, mut errors) = (Vec::new(), Vec::new());
    for item in collect_run(run).unwrap() {
        match item {
            Ok(data) => rows.push((
                data.field_as_str("bits.job.name").unwrap_or("").to_string(),
                data.field_as_str("bits.record_state").unwrap().to_string(),
                data.field("ese.log.deleted").is_some(),
            )),
            Err(e) => errors.push(e.to_string()),
        }
    }
    (rows, errors)
}

fn found(name: &str, state: &str, deleted: bool) -> Found {
    (name.to_string(), state.to_string(), deleted)
}

/// One logged change of `table`, with what it left there.
fn change(table: &str, long_value: bool, key: Vec<u8>, kind: ChangeKind) -> Change {
    Change {
        at: Lgpos {
            generation: 1,
            sector: 2,
            byte: 3,
        },
        transaction: None,
        kind,
        table: Some(table.to_string()),
        long_value,
        object: 0,
        page: 0,
        key,
        before: None,
        before_from: None,
        before_attach: false,
        after: None,
        verified: true,
        abandoned: false,
        in_file: false,
        version: None,
        reused: false,
        overwritten: None,
        record: Vec::new(),
        carved: false,
        run: None,
        unsettled: false,
        takes_back: None,
    }
}

fn entry<'a>(
    change: &'a Change,
    before: Option<Version>,
    after: Option<Version>,
) -> HistoryEntry<'a> {
    HistoryEntry {
        change,
        fate: Fate::Committed,
        before,
        after,
        overwritten: None,
    }
}

/// A `Files` row whose blob is long value `lid`, as a logged change gives it.
fn row_of_a_long_value(lid: u32) -> Version {
    row_of_a_long_value_for(7, lid)
}

fn row_of_a_long_value_for(n: u8, lid: u32) -> Version {
    let db = EseDb::from_bytes(
        queue(vec![row(1, vec![1])], vec![Record::new().fixed(1, id(n))])
            .build()
            .unwrap(),
    )
    .unwrap();
    let row = db.table(FILES).unwrap().iter_rows().next().unwrap();
    let raw = Record::new()
        .fixed(1, id(n))
        .tagged_with_flags(256, TAGGED_LONG_VALUE, lid.to_le_bytes().to_vec())
        .encode(db.table(FILES).unwrap().columns())
        .unwrap();
    Version {
        row: Some(row),
        not_read: vec!["Blob".to_string()],
        raw,
        from: None,
    }
}

fn long_value(queue: &mut Queue, lid: u32, offset: u32, bytes: &[u8]) {
    let key = [lid.to_be_bytes(), offset.to_be_bytes()].concat();
    let change = change(FILES, true, key, ChangeKind::Inserted);
    let after = Version {
        row: None,
        not_read: Vec::new(),
        raw: bytes.to_vec(),
        from: None,
    };
    queue.logged(&entry(&change, None, Some(after)), false, false);
}

fn deleted_long_value(queue: &mut Queue, lid: u32, offset: u32, bytes: &[u8]) {
    let key = [lid.to_be_bytes(), offset.to_be_bytes()].concat();
    let change = change(FILES, true, key, ChangeKind::Deleted);
    let before = Version {
        row: None,
        not_read: Vec::new(),
        raw: bytes.to_vec(),
        from: None,
    };
    queue.logged(&entry(&change, Some(before), None), false, false);
}

/// A committed delete of the row of file `n` naming long value `lid`.
fn row_deleted(queue: &mut Queue, n: u8, lid: u32) {
    let delete = change(FILES, false, vec![0x7f], ChangeKind::Deleted);
    let before = row_of_a_long_value_for(n, lid);
    queue.logged(&entry(&delete, Some(before), None), true, false);
}

fn blob_of_file(queue: &Queue, n: u8) -> Option<&[u8]> {
    queue.files.by_id.get(&id(n))?.blob.as_deref()
}

fn row_logged(queue: &mut Queue, lid: u32) {
    let insert = change(FILES, false, vec![0x7f], ChangeKind::Inserted);
    let after = row_of_a_long_value(lid);
    queue.logged(&entry(&insert, None, Some(after)), false, false);
}

#[test]
fn a_logged_row_gets_the_long_value_it_names_then() {
    let blob = file_blob("C:\\long", "http://192.0.2.1/long", 1, None);
    let later = file_blob("C:\\later", "http://192.0.2.1/later", 1, None);
    let mut found = Queue::default();
    // In two chunks.
    long_value(&mut found, 5, 0, &blob[..40]);
    long_value(&mut found, 5, 40, &blob[40..]);
    row_logged(&mut found, 5);
    // The id is used again once its value is gone: the row keeps what it had.
    long_value(&mut found, 5, 0, &later);
    assert_eq!(found.files.by_id[&id(7)].blob.as_deref(), Some(&blob[..]));
    // A value no row names is a file of its own.
    found.finish();
    assert_eq!(found.loose(), [later]);
}

#[test]
fn an_earlier_state_of_a_known_transfer_is_not_a_second_file() {
    let before = file_blob("C:\\long", "http://192.0.2.1/long", 1, None);
    let after = file_blob("C:\\long", "http://192.0.2.1/long", 2, None);
    let mut found = Queue::default();
    long_value(&mut found, 5, 0, &before);
    long_value(&mut found, 6, 0, &after);
    row_logged(&mut found, 6);
    found.finish();
    assert!(found.loose().is_empty());
}

#[test]
fn a_job_row_never_gets_another_jobs_value() {
    let other = Job {
        n: 2,
        name: "other",
        ..Job::default()
    }
    .blob();
    let mut found = Queue::default();
    let key = [5u32.to_be_bytes(), 0u32.to_be_bytes()].concat();
    let chunk = change(JOBS, true, key, ChangeKind::Inserted);
    let after = Version {
        row: None,
        not_read: Vec::new(),
        raw: other,
        from: None,
    };
    found.logged(&entry(&chunk, None, Some(after)), false, false);
    // Job 7's row names the same long value id.
    let insert = change(JOBS, false, vec![0x7f], ChangeKind::Inserted);
    found.logged(
        &entry(&insert, None, Some(row_of_a_long_value(5))),
        false,
        false,
    );
    found.finish();
    assert!(found.jobs.by_id[&id(7)].blob.is_none());
    assert!(found.jobs.by_id[&id(2)].blob.is_some());
}

#[test]
fn a_committed_delete_leaves_a_deleted_record_of_the_job() {
    let records = [begin(), versioned(32, 0, 5, 3), commit()];
    let (rows, errors) = parse("delete", &records);
    assert_eq!(errors, [""; 0]);
    assert_eq!(
        rows,
        [
            found("second", "current", false),
            found("first", "deleted", true)
        ]
    );
}

#[test]
fn a_delete_that_rolls_back_leaves_the_job_current() {
    // As ESE logs it: the delete, its undo (operation 3, a flagged delete), the rollback.
    let records = [
        begin(),
        versioned(32, 0, 5, 3),
        undo(0, 6, 3, 3, &key_of(0)),
        rollback(),
    ];
    let (rows, _) = parse("rollback", &records);
    assert_eq!(
        rows,
        [
            found("first", "current", false),
            found("second", "current", false)
        ]
    );
}

#[test]
fn a_deleted_value_is_not_given_to_another_file() {
    let blob = file_blob("C:\\a", "http://192.0.2.1/a", 1, None);
    let mut found = Queue::default();
    long_value(&mut found, 5, 0, &blob);
    row_logged(&mut found, 5);
    deleted_long_value(&mut found, 5, 0, &blob);
    // The log that gave the id to file 8 is missing.
    row_deleted(&mut found, 8, 5);
    found.finish();
    assert_eq!(blob_of_file(&found, 7), Some(&blob[..]));
    assert_eq!(blob_of_file(&found, 8), None);
}

#[test]
fn a_reused_id_keeps_no_chunk_of_the_value_before() {
    let old = file_blob("C:\\old", "http://192.0.2.1/old", 1, None);
    let new = file_blob("C:\\new", "http://192.0.2.1/new", 1, None);
    let mut found = Queue::default();
    long_value(&mut found, 5, 0, &old[..40]);
    long_value(&mut found, 5, 40, &old[40..]);
    // Only the first chunk of the next value is in the logs.
    long_value(&mut found, 5, 0, &new[..40]);
    row_logged(&mut found, 5);
    assert_eq!(blob_of_file(&found, 7), Some(&new[..40]));
}

#[test]
fn a_value_only_its_delete_carries_is_read() {
    let blob = file_blob("C:\\a", "http://192.0.2.1/a", 1, None);
    let mut found = Queue::default();
    // The row's delete comes before the value's, and nothing earlier is in the logs.
    row_deleted(&mut found, 7, 5);
    deleted_long_value(&mut found, 5, 0, &blob[..40]);
    deleted_long_value(&mut found, 5, 40, &blob[40..]);
    found.finish();
    assert_eq!(blob_of_file(&found, 7), Some(&blob[..]));
    assert!(found.loose().is_empty());
}

#[test]
fn a_value_is_cut_at_the_most_a_blob_takes() {
    let blob = file_blob("C:\\a", "http://192.0.2.1/a", 1, None);
    let mut found = Queue::default();
    long_value(&mut found, 5, 0, &blob);
    let chunk = vec![0; 1000];
    let mut at = blob.len();
    // Also many chunks: putting them together must not be done for each.
    for _ in 0..20_000 {
        long_value(&mut found, 5, u32::try_from(at).unwrap(), &chunk);
        at += chunk.len();
    }
    row_logged(&mut found, 5);
    // The same row again: the value it already has is not put together a second time.
    row_logged(&mut found, 5);
    assert_eq!(blob_of_file(&found, 7).map(<[u8]>::len), Some(MAX_BLOB));
    assert_eq!(found.cut, 1);
}

#[test]
fn progress_no_row_names_is_one_file_in_its_latest_state() {
    let mut found = Queue::default();
    let states: Vec<Vec<u8>> = (1..4)
        .map(|n| file_blob("C:\\a", "http://192.0.2.1/a", n, None))
        .collect();
    for (lid, blob) in (5..).zip(&states) {
        long_value(&mut found, lid, 0, blob);
    }
    found.finish();
    assert_eq!(found.loose(), [states[2].clone()]);
}

#[test]
fn an_insert_of_unknown_fate_does_not_hide_a_flagged_row() {
    let mut found = Queue::default();
    let insert = change(FILES, false, vec![0x7f], ChangeKind::Inserted);
    let mut unknown = entry(&insert, None, Some(row_of_a_long_value(5)));
    unknown.fate = Fate::Unknown;
    found.logged(&unknown, false, false);
    assert!(found.never.is_empty());
    let mut rolled_back = entry(&insert, None, Some(row_of_a_long_value(5)));
    rolled_back.fate = Fate::RolledBack;
    found.logged(&rolled_back, false, false);
    assert!(found.never.contains(&id(7)));
}

#[test]
fn a_deleted_row_an_insert_wrote_over_is_a_deleted_record() {
    let mut found = Queue::default();
    let insert = change(FILES, false, vec![0x7f], ChangeKind::Inserted);
    let mut over = entry(&insert, None, Some(row_of_a_long_value_for(8, 6)));
    over.overwritten = Some(row_of_a_long_value_for(7, 5));
    found.logged(&over, false, false);
    assert_eq!(found.files.by_id[&id(7)].state.name(), "deleted");
}

#[test]
fn deletes_that_give_no_record_are_counted() {
    let mut found = Queue::default();
    let delete = change(FILES, false, vec![0x7f], ChangeKind::Deleted);
    found.logged(&entry(&delete, None, None), false, false);
    let before = Some(row_of_a_long_value(5));
    found.logged(&entry(&delete, before, None), false, false);
    assert_eq!((found.lost, found.unconfirmed), (1, 1));
}
