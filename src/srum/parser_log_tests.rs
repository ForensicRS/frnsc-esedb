//! SRUM read through its transaction logs.

use super::tests::{SRU_DIR, run, run_by, sources};
use super::*;
use crate::ese::column::ColumnType;
use crate::ese::lgpos::Lgpos;
use crate::ese::log::EseLogSet;
use crate::ese::log::replay::tst::*;
use crate::ese::log::stream::RecordStream;
use crate::fixtures::srum::{APP_ID_PATH, APP_ID_UNMAPPED, ID_MAP_TABLE, USER_ID_A, id_map_table};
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

/// The record of a clean stop.
fn mark() -> Vec<u8> {
    vec![23]
}

/// Writes `at` into the header of `file` as where the database was last detached.
fn closed_at(file: &mut [u8], at: Lgpos) {
    let raw = |p: Lgpos| {
        (u64::from(p.byte) | u64::from(p.sector) << 16 | u64::from(p.generation) << 32)
            .to_le_bytes()
    };
    let probe = Lgpos {
        generation: 7,
        sector: 6,
        byte: 5,
    };
    let field = (64..600)
        .find(|&i| {
            let mut tried = file.to_vec();
            tried[i..i + 8].copy_from_slice(&raw(probe));
            EseDb::from_bytes(tried).is_ok_and(|db| db.header().detach_position == probe)
        })
        .unwrap();
    file[field..field + 8].copy_from_slice(&raw(at));
}

/// An insert into the id map saying the app id of the rows is another program.
fn insert_app(line: u16, before: u64) -> Vec<u8> {
    let db = EseDb::from_bytes(builder().build().unwrap()).unwrap();
    let def = db.catalog().table(ID_MAP_TABLE).unwrap();
    let blob: Vec<u8> = "other.exe\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = Record::new()
        .long(1, 0)
        .long(2, APP_ID_PATH)
        .tagged_with_flags(256, 1, blob)
        .encode(&def.columns)
        .unwrap();
    let key = [0x7F, 9];
    let mut body = words(&[key.len(), 0, data.len()]);
    body.extend_from_slice(&key);
    body.extend(data);
    let mut record = row(Rec {
        before,
        after: before + 1,
        line,
        body,
        ..Rec::default()
    });
    record[4..8].copy_from_slice(&def.fdp_page.to_le_bytes());
    record[36..40].copy_from_slice(&def.fdp_page.to_le_bytes());
    record[40..44].copy_from_slice(&(FIRST_TABLE_ID + 1).to_le_bytes());
    record
}

/// An insert into the id map saying app `id` is `path`.
fn map_app(line: u16, before: u64, id: i32, path: &str) -> Vec<u8> {
    let db = EseDb::from_bytes(builder().build().unwrap()).unwrap();
    let def = db.catalog().table(ID_MAP_TABLE).unwrap();
    let blob: Vec<u8> = format!("{path}\0")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let data = Record::new()
        .long(1, 0)
        .long(2, id)
        .tagged_with_flags(256, 1, blob)
        .encode(&def.columns)
        .unwrap();
    let key = [0x7F, 9];
    let mut body = words(&[key.len(), 0, data.len()]);
    body.extend_from_slice(&key);
    body.extend(data);
    let mut record = row(Rec {
        before,
        after: before + 1,
        line,
        body,
        ..Rec::default()
    });
    record[4..8].copy_from_slice(&def.fdp_page.to_le_bytes());
    record[36..40].copy_from_slice(&def.fdp_page.to_le_bytes());
    record[40..44].copy_from_slice(&(FIRST_TABLE_ID + 1).to_le_bytes());
    record
}

/// An insert of network row 3, of app `app`, both before what the file holds.
fn insert_network_of(app: i32) -> Vec<u8> {
    let columns = EseDb::from_bytes(builder().build().unwrap())
        .unwrap()
        .catalog()
        .table(NETWORK)
        .unwrap()
        .columns
        .clone();
    let row3 = Record::new()
        .long(1, 3)
        .datetime(2, 45_003.0)
        .long(3, app)
        .long(4, USER_ID_A);
    let (key, data) = ([0x7F, 3u8], row3.encode(&columns).unwrap());
    let mut body = words(&[key.len(), 0, data.len()]);
    body.extend_from_slice(&key);
    body.extend(data);
    row(Rec {
        before: 1,
        after: 2,
        line: 2,
        body,
        ..Rec::default()
    })
}

/// Row 3 inserted and deleted again, both before what the file holds.
fn come_and_gone() -> Vec<Vec<u8>> {
    vec![
        begin(),
        insert_network(2, 1, 3),
        commit(),
        begin(),
        delete(NETWORK, 2, 2, 4),
        commit(),
    ]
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
    parse_by(&SrumParserFactory::new(), test, records, clean, others)
}

/// [`parse_with`] by `parser`.
fn parse_by(
    parser: &SrumParserFactory,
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
    let set = EseLogSet::discover(&dir).unwrap().remove(0);
    let signature = set.log_signature;
    let mut file = database(signature, clean);
    // A database shut down cleanly says in its header where the logs mark it.
    let marked = RecordStream::new(vec![set.open_log(1).unwrap()])
        .map(Result::unwrap)
        .find(|r| r.bytes.first() == Some(&23));
    if let Some(mark) = marked.filter(|_| clean) {
        closed_at(&mut file, mark.at);
    }
    let _ = std::fs::remove_dir_all(&dir);
    let mut fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{SRU_DIR}/SRUDB.dat"), file)
        .with_file(format!("{SRU_DIR}/SRU00001.log"), log);
    for (name, bytes) in others {
        fs = fs.with_file(format!("{SRU_DIR}/{name}"), bytes.to_vec());
    }
    let (mut records, mut errors) = (Vec::new(), Vec::new());
    for item in run_by(parser, &sources(fs, true)) {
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
fn a_replay_past_the_callers_budget_is_refused_and_said() {
    let parser =
        SrumParserFactory::new().with_replay(crate::ese::log::replay::Options { max_bytes: 0 });
    let (records, errors) = parse_by(
        &parser,
        "budget",
        &[begin(), delete(NETWORK, 0, 5, 3), commit()],
        false,
        &[],
    );
    assert_eq!(rows(&records), [(1, false), (2, false)]);
    assert!(
        errors.iter().any(|e| e.contains("replay budget")),
        "{errors:?}"
    );
}

#[test]
fn the_rows_of_a_clean_database_are_the_files() {
    let (records, errors) = parse(
        "clean",
        &[begin(), delete(NETWORK, 0, 5, 3), commit()],
        true,
    );
    assert_eq!(rows(&records), [(1, false), (2, false)]);
    // Nothing earlier in the logs says what the deleted row held.
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].contains("1 deleted row"), "{errors:?}");
}

#[test]
fn a_clean_database_gives_the_deletes_its_logs_hold_values_for() {
    let mut records = come_and_gone();
    records.push(mark());
    let (records, errors) = parse("clean-gone", &records, true);
    assert_eq!(rows(&records), [(1, false), (2, false), (3, true)]);
    let gone = &records[2];
    let from = gone.field_as_str("ese.log.values_from").unwrap();
    assert!(from.starts_with("1:"), "{from}");
    assert!(gone.field("srum.app.identity").is_some());
    assert!(gone.field("ese.log.before_attach").is_none());
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn a_clean_database_the_logs_are_not_shown_to_end_at_says_why_there_is_no_record() {
    let (records, errors) = parse("clean-unclosed", &come_and_gone(), true);
    assert_eq!(rows(&records), [(1, false), (2, false)]);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("1 deleted row(s) have values")),
        "{errors:?}"
    );
}

#[test]
fn an_id_the_logs_map_twice_is_not_named() {
    let records = [
        begin(),
        insert_app(4, 1),
        delete(NETWORK, 0, 5, 3),
        commit(),
    ];
    let (records, _) = parse("twice", &records, false);
    assert_eq!(rows(&records), [(2, false), (1, true)]);
    assert!(records[0].field("srum.app.identity").is_some());
    assert!(records[1].field("srum.app.identity").is_none());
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

#[test]
fn an_id_reused_after_a_meaning_the_logs_do_not_say_is_not_named() {
    // The map entry goes before the logs say what it was, and one like the file's is written
    // after: the deleted row may be of the first.
    let records = [
        begin(),
        delete(ID_MAP_TABLE, 0, 2, 4),
        map_app(4, 5, APP_ID_PATH, crate::fixtures::srum::APP_PATH),
        delete(NETWORK, 0, 5, 3),
        commit(),
    ];
    let (records, _) = parse("reused-unknown", &records, false);
    assert_eq!(rows(&records), [(2, false), (1, true)]);
    assert!(records[1].field("srum.app.identity").is_none());
}

#[test]
fn a_mapping_that_was_rolled_back_names_nothing() {
    let records = [
        begin(),
        map_app(4, 1, APP_ID_UNMAPPED, "never.exe"),
        rollback(),
        begin(),
        insert_network_of(APP_ID_UNMAPPED),
        commit(),
        begin(),
        delete(NETWORK, 2, 2, 5),
        commit(),
    ];
    let (records, _) = parse("rolled-mapping", &records, false);
    assert_eq!(rows(&records), [(1, false), (2, false), (3, true)]);
    assert!(records[2].field("srum.app.identity").is_none());
}

#[test]
fn a_delete_without_values_is_not_blamed_on_the_file() {
    let records = [begin(), delete(NETWORK, 0, 5, 3), commit()];
    let (_, errors) = parse("no-blame", &records, true);
    assert!(
        errors.iter().any(|e| e.contains("1 deleted row")),
        "{errors:?}"
    );
    assert!(
        !errors.iter().any(|e| e.contains("already held")),
        "{errors:?}"
    );
}

#[test]
fn a_clean_database_whose_own_logs_cannot_be_read_through_says_so() {
    // A well framed record that says it takes back an operation there is none of.
    let mut records = come_and_gone();
    records.extend([
        begin(),
        crate::ese::log::replay::tst::undo(0, 3, 9, 7, &[0x7F, 1]),
        commit(),
        mark(),
    ]);
    let (rows_, errors) = parse("clean-bad", &records, true);
    assert_eq!(rows(&rows_), [(1, false), (2, false)]);
    assert!(
        errors.iter().any(|e| e.contains("could not be replayed")),
        "{errors:?}"
    );
}
