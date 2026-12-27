//! SRUM read through its transaction logs.

use super::tests::{SRU_DIR, run, sources};
use super::*;
use crate::ese::column::ColumnType;
use crate::ese::log::EseLogSet;
use crate::ese::log::replay::tst::*;
use crate::fixtures::srum::{APP_ID_PATH, ID_MAP_TABLE, USER_ID_A, id_map_table};
use crate::fixtures::{EseDbBuilder, FIRST_TABLE_ID, PAGE_SIZE, Record, TableBuilder};
use crate::srum::tables::network_usage::TABLE_GUID as NETWORK;
use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;

/// The dbtime both tables' pages carry: a record before it is in the file.
const DBTIME: u64 = 5;

fn network_table() -> TableBuilder {
    TableBuilder::new(
        NETWORK,
        &[
            (1, ColumnType::Long, "AutoIncId"),
            (2, ColumnType::DateTime, "TimeStamp"),
            (3, ColumnType::Long, "AppId"),
            (4, ColumnType::Long, "UserId"),
        ],
    )
    .with_rows([row_of(1), row_of(2)])
}

fn row_of(id: i32) -> Record {
    Record::new()
        .long(1, id)
        .datetime(2, 45_000.0 + f64::from(id))
        .long(3, APP_ID_PATH)
        .long(4, USER_ID_A)
}

fn builder() -> EseDbBuilder {
    EseDbBuilder::new()
        .with_table(network_table())
        .with_table(id_map_table())
}

/// The database's bytes, its pages at [`DBTIME`], signed for `log`.
fn database(log_signature: [u8; 28], clean: bool) -> Vec<u8> {
    let mut bytes = builder().build().unwrap();
    let pages: Vec<u32> = {
        let db = EseDb::from_bytes(bytes.clone()).unwrap();
        [NETWORK, ID_MAP_TABLE]
            .map(|t| db.catalog().table(t).unwrap().fdp_page)
            .to_vec()
    };
    bytes[24..52].copy_from_slice(&SIGNATURE);
    bytes[108..136].copy_from_slice(&log_signature);
    if !clean {
        bytes[296..300].copy_from_slice(&1u32.to_le_bytes());
        bytes[300..304].copy_from_slice(&1u32.to_le_bytes());
    }
    for page in pages {
        let at = (page as usize + 1) * PAGE_SIZE + 8;
        bytes[at..at + 8].copy_from_slice(&DBTIME.to_le_bytes());
    }
    bytes
}

fn insert_network(line: u16, before: u64, id: i32) -> Vec<u8> {
    let columns = EseDb::from_bytes(builder().build().unwrap())
        .unwrap()
        .catalog()
        .table(NETWORK)
        .unwrap()
        .columns
        .clone();
    let (key, data) = ([0x7F, id as u8], row_of(id).encode(&columns).unwrap());
    let mut body = words(&[key.len(), 0, data.len()]);
    body.extend_from_slice(&key);
    body.extend(data);
    row(Rec {
        before,
        after: before + 1,
        line,
        body,
        ..Rec::default()
    })
}

/// A flag delete of line `line` in the table `table`.
fn delete(table: &str, line: u16, before: u64, version: u32) -> Vec<u8> {
    let db = EseDb::from_bytes(builder().build().unwrap()).unwrap();
    let def = db.catalog().table(table).unwrap();
    let mut record = versioned(32, line, before, version);
    record[4..8].copy_from_slice(&def.fdp_page.to_le_bytes());
    record[36..40].copy_from_slice(&def.fdp_page.to_le_bytes());
    let at = u32::from(table == ID_MAP_TABLE);
    record[40..44].copy_from_slice(&(FIRST_TABLE_ID + at).to_le_bytes());
    record
}

/// The records and the errors of a run over the database and the log of `records`.
fn parse(test: &str, records: &[Vec<u8>], clean: bool) -> (Vec<ForensicData>, Vec<String>) {
    parse_with(test, records, clean, &[])
}

/// [`parse`] with `others` beside the database too.
fn parse_with(
    test: &str,
    records: &[Vec<u8>],
    clean: bool,
    others: &[(&str, &[u8])],
) -> (Vec<ForensicData>, Vec<String>) {
    let mut log = crate::fixtures::logs::LogBuilder::new(1, 8);
    log.attach(DBID, SIGNATURE)
        .attached_from("C:\\Windows\\System32\\sru\\SRUDB.dat");
    for r in records {
        log.record(r);
    }
    let log = log.build().remove(0);
    let dir = std::env::temp_dir().join(format!("esedb-srum-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("SRU00001.log"), &log).unwrap();
    let signature = EseLogSet::discover(&dir).unwrap()[0].log_signature;
    let _ = std::fs::remove_dir_all(&dir);
    let mut fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{SRU_DIR}/SRUDB.dat"), database(signature, clean))
        .with_file(format!("{SRU_DIR}/SRU00001.log"), log);
    for (name, bytes) in others {
        fs = fs.with_file(format!("{SRU_DIR}/{name}"), bytes.to_vec());
    }
    let (mut records, mut errors) = (Vec::new(), Vec::new());
    for item in run(&sources(fs, true)) {
        match item {
            Ok(data) => records.push(data),
            Err(e) => errors.push(e.to_string()),
        }
    }
    (records, errors)
}

/// Each record's row id, and whether it is marked deleted.
fn rows(records: &[ForensicData]) -> Vec<(i64, bool)> {
    records
        .iter()
        .map(|r| {
            let id = r.field_as_i64("srum.auto_inc_id").unwrap();
            (id, r.field("ese.log.deleted").is_some())
        })
        .collect()
}

#[test]
fn a_row_only_the_logs_hold_is_a_record() {
    let (records, errors) = parse(
        "insert",
        &[begin(), insert_network(2, 5, 3), commit()],
        false,
    );
    assert_eq!(rows(&records), [(1, false), (2, false), (3, false)]);
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn a_row_a_committed_delete_removed_is_a_record_marked_so() {
    let (records, errors) = parse(
        "delete",
        &[begin(), delete(NETWORK, 0, 5, 3), commit()],
        false,
    );
    assert_eq!(rows(&records), [(2, false), (1, true)]);
    let gone = &records[1];
    assert_eq!(
        gone.field_as_str("srum.app.identity"),
        records[0].field_as_str("srum.app.identity")
    );
    assert!(gone.field("ese.log.generation").is_some());
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn a_delete_that_never_committed_removes_nothing() {
    let (records, _) = parse("open", &[begin(), delete(NETWORK, 0, 5, 3)], false);
    assert_eq!(rows(&records), [(1, false), (2, false)]);
}

#[test]
fn a_deleted_row_keeps_the_name_of_an_id_deleted_with_it() {
    let records = [
        begin(),
        delete(NETWORK, 0, 5, 3),
        delete(ID_MAP_TABLE, 0, 5, 4),
        commit(),
    ];
    let (records, _) = parse("ids", &records, false);
    // The live row names an id the map no longer has; the deleted row is named from the logs.
    assert_eq!(rows(&records), [(2, false), (1, true)]);
    assert!(records[0].field("srum.app.identity").is_none());
    assert!(records[1].field("srum.app.identity").is_some());
}

#[test]
fn a_delete_the_file_already_held_is_counted_not_dropped_silently() {
    // Before the page's dbtime: the file has it, and the record gives no values.
    let (records, errors) = parse(
        "flushed",
        &[begin(), delete(NETWORK, 0, 2, 3), commit()],
        false,
    );
    assert_eq!(rows(&records), [(1, false), (2, false)]);
    assert!(
        errors.iter().any(|e| e.contains("1 deleted row")),
        "{errors:?}"
    );
}

#[test]
fn a_refused_replay_gives_the_files_rows_and_says_why() {
    let mut split = vec![0u8; 102];
    split[0] = 27;
    split[3] = 1;
    let (records, errors) = parse(
        "refused",
        &[begin(), insert_network(2, 5, 3), split, commit()],
        false,
    );
    assert_eq!(rows(&records), [(1, false), (2, false)]);
    assert!(
        errors.iter().any(|e| e.contains("could not be replayed")),
        "{errors:?}"
    );
}

#[test]
fn the_logs_of_a_clean_database_change_no_record() {
    let (records, errors) = parse(
        "clean",
        &[begin(), delete(NETWORK, 0, 5, 3), commit()],
        true,
    );
    assert_eq!(rows(&records), [(1, false), (2, false)]);
    assert!(errors.is_empty(), "{errors:?}");
}

/// A later log that does not open is not taken for a log that was never there.
#[test]
fn a_log_that_cannot_be_read_is_said() {
    let records = [begin(), insert_network(2, 5, 3), commit()];
    let others: [(&str, &[u8]); 2] = [("SRU00002.log", &[1; 10]), ("SRUtmp.log", &[0; 10])];
    let (rows_, errors) = parse_with("unread", &records, false, &others);
    assert_eq!(rows(&rows_).len(), 3);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("SRU00002.log"), "{errors:?}");
    // With no log left to read, the file that was there is still named.
    let db = database([0; 28], false);
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{SRU_DIR}/SRUDB.dat"), db)
        .with_file(format!("{SRU_DIR}/SRU00001.log"), vec![1; 10]);
    let errors: Vec<String> = run(&sources(fs, true))
        .into_iter()
        .filter_map(Result::err)
        .map(|e| e.to_string())
        .collect();
    assert!(
        errors.iter().any(|e| e.contains("SRU00001.log")),
        "{errors:?}"
    );
}

/// A deleted row without a column every event has is said, not dropped.
#[test]
fn a_deleted_row_that_makes_no_event_is_counted() {
    let lame = Record::new()
        .long(1, 3)
        .datetime(2, 45_003.0)
        .long(3, APP_ID_PATH);
    let columns = EseDb::from_bytes(builder().build().unwrap())
        .unwrap()
        .catalog()
        .table(NETWORK)
        .unwrap()
        .columns
        .clone();
    let (key, data) = ([0x7F, 3u8], lame.encode(&columns).unwrap());
    let mut body = words(&[key.len(), 0, data.len()]);
    body.extend_from_slice(&key);
    body.extend(data);
    let insert = row(Rec {
        before: 5,
        after: 6,
        line: 2,
        body,
        ..Rec::default()
    });
    let records = [
        begin(),
        insert,
        commit(),
        begin(),
        delete(NETWORK, 2, 6, 3),
        commit(),
    ];
    let (rows_, errors) = parse("lame", &records, false);
    assert_eq!(rows(&rows_), [(1, false), (2, false)]);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("1 deleted row(s) could not be read")),
        "{errors:?}"
    );
}
