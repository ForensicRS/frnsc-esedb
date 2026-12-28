//! UAL read through its transaction logs.

use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, collect_run};

use super::*;
use crate::ese::column::ColumnType;
use crate::ese::log::EseLogSet;
use crate::ese::log::replay::tst::*;
use crate::fixtures::{EseDbBuilder, PAGE_SIZE, Record as Row_, TableBuilder};

const SUM: &str = "Windows/System32/LogFiles/Sum";

fn clients() -> EseDbBuilder {
    EseDbBuilder::new().with_table(
        TableBuilder::new("CLIENTS", &[(1, ColumnType::Long, "TotalAccesses")])
            .with_rows([10, 20].map(|n| Row_::new().long(1, n))),
    )
}

/// The database's bytes: dirty unless `clean`, its page at dbtime 5, signed `signature` for the log.
fn database(signature: u8, log_signature: [u8; 28], clean: bool) -> Vec<u8> {
    let mut bytes = clients().build().unwrap();
    let page = EseDb::from_bytes(bytes.clone())
        .unwrap()
        .catalog()
        .table("CLIENTS")
        .unwrap()
        .fdp_page;
    let mut own = SIGNATURE;
    own[0] = signature;
    bytes[24..52].copy_from_slice(&own);
    bytes[108..136].copy_from_slice(&log_signature);
    if !clean {
        bytes[296..300].copy_from_slice(&1u32.to_le_bytes());
        bytes[300..304].copy_from_slice(&1u32.to_le_bytes());
    }
    let at = (page as usize + 1) * PAGE_SIZE + 8;
    bytes[at..at + 8].copy_from_slice(&5u64.to_le_bytes());
    bytes
}

/// The `ual.total_accesses` and deleted mark of each record of each database, and the errors.
fn parse(test: &str, records: &[Vec<u8>]) -> (Vec<(String, i64, bool)>, Vec<String>) {
    parse_named(test, records, true)
}

/// [`parse`] with `Other.mdb` a copy of `Current.mdb`, shut down cleanly or not.
fn parse_named(
    test: &str,
    records: &[Vec<u8>],
    other_clean: bool,
) -> (Vec<(String, i64, bool)>, Vec<String>) {
    parse_by(&UalParserFactory::new(), test, records, other_clean)
}

/// [`parse_named`] by `parser`.
fn parse_by(
    parser: &UalParserFactory,
    test: &str,
    records: &[Vec<u8>],
    other_clean: bool,
) -> (Vec<(String, i64, bool)>, Vec<String>) {
    let mut log = crate::fixtures::logs::LogBuilder::new(1, 8);
    log.attach(DBID, SIGNATURE)
        .attached_from("C:\\Windows\\system32\\LogFiles\\Sum\\Current.mdb");
    for r in records {
        log.record(r);
    }
    let log = log.build().remove(0);
    let dir = std::env::temp_dir().join(format!("esedb-ual-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("SVC00001.log"), &log).unwrap();
    let signature = EseLogSet::discover(&dir).unwrap()[0].log_signature;
    let _ = std::fs::remove_dir_all(&dir);
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(
            format!("{SUM}/Current.mdb"),
            database(SIGNATURE[0], signature, false),
        )
        .with_file(
            format!("{SUM}/Other.mdb"),
            database(SIGNATURE[0], signature, other_clean),
        )
        .with_file(format!("{SUM}/SVC00001.log"), log);
    let sources = TriageSources::builder()
        .vfs(std::sync::Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let run = parser.open(&ctx).unwrap();
    let (mut rows, mut errors) = (Vec::new(), Vec::new());
    for item in collect_run(run).unwrap() {
        match item {
            Ok(data) => rows.push((
                data.field_as_str("ual.database")
                    .unwrap()
                    .rsplit('/')
                    .next()
                    .unwrap()
                    .to_string(),
                data.field_as_i64("ual.total_accesses").unwrap(),
                data.field("ese.log.deleted").is_some(),
            )),
            Err(e) => errors.push(e.to_string()),
        }
    }
    (rows, errors)
}

fn record(database: &str, total: i64, deleted: bool) -> (String, i64, bool) {
    (database.to_string(), total, deleted)
}

#[test]
fn a_committed_delete_is_a_record_of_its_own_database_only() {
    let records = [begin(), versioned(32, 0, 5, 3), commit()];
    let (rows, errors) = parse("delete", &records);
    assert_eq!(
        rows,
        [
            record("Current.mdb", 20, false),
            record("Current.mdb", 10, true),
            record("Other.mdb", 10, false),
            record("Other.mdb", 20, false),
        ]
    );
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn a_replay_past_the_callers_budget_is_refused_and_said() {
    let parser =
        UalParserFactory::new().with_replay(crate::ese::log::replay::Options { max_bytes: 0 });
    let records = [begin(), versioned(32, 0, 5, 3), commit()];
    let (rows, errors) = parse_by(&parser, "budget", &records, true);
    assert!(rows.iter().all(|(_, _, deleted)| !deleted), "{rows:?}");
    assert_eq!(rows.iter().filter(|r| r.0 == "Current.mdb").count(), 2);
    assert!(
        errors.iter().any(|e| e.contains("replay budget")),
        "{errors:?}"
    );
}

/// UAL copies Current.mdb into the yearly files, signature and all.
#[test]
fn a_yearly_copy_of_current_gets_none_of_its_changes() {
    let records = [begin(), versioned(32, 0, 5, 3), commit()];
    let (rows, errors) = parse_named("copy", &records, false);
    assert_eq!(
        rows,
        [
            record("Current.mdb", 20, false),
            record("Current.mdb", 10, true),
            record("Other.mdb", 10, false),
            record("Other.mdb", 20, false),
        ]
    );
    // Dirty and not the file the logs attach: said, and read as it is.
    assert!(
        errors
            .iter()
            .any(|e| e.contains("Other.mdb") && e.contains("AttachedAs")),
        "{errors:?}"
    );
}

/// A row of 30 inserted and deleted again, both before what the file holds.
#[test]
fn a_delete_of_a_row_the_logs_inserted_is_a_record_with_its_values() {
    let columns = EseDb::from_bytes(clients().build().unwrap())
        .unwrap()
        .catalog()
        .table("CLIENTS")
        .unwrap()
        .columns
        .clone();
    let (key, data) = (
        [0x7F, 30],
        Row_::new().long(1, 30).encode(&columns).unwrap(),
    );
    let mut body = words(&[key.len(), 0, data.len()]);
    body.extend_from_slice(&key);
    body.extend(data);
    let insert = row(Rec {
        before: 1,
        after: 2,
        line: 2,
        body,
        ..Rec::default()
    });
    let records = [
        begin(),
        insert,
        commit(),
        begin(),
        versioned(32, 2, 2, 4),
        commit(),
    ];
    let (rows, errors) = parse("gone", &records);
    assert!(rows.contains(&record("Current.mdb", 30, true)), "{rows:?}");
    assert_eq!(rows.len(), 5, "{rows:?}");
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn a_delete_the_file_already_held_is_counted() {
    let records = [begin(), versioned(32, 0, 2, 3), commit()];
    let (rows, errors) = parse("flushed", &records);
    assert_eq!(rows.len(), 4);
    assert!(
        errors.iter().any(|e| e.contains("1 deleted row")),
        "{errors:?}"
    );
}
