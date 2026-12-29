//! The history read through its transaction logs, which Windows keeps in `Logs` beside it.

use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, collect_run};

use super::*;
use crate::ese::log::EseLogSet;
use crate::ese::log::replay::tst::*;
use crate::fixtures::PAGE_SIZE;
use crate::fixtures::update_history::{database, row, update_id};

const DIR: &str = "Windows/SoftwareDistribution/DataStore";

/// The database's bytes, dirty, its page at dbtime 5, signed for the log.
fn bytes(log_signature: [u8; 28]) -> Vec<u8> {
    let rows = vec![
        row(1, "kept", 1, 0, update_id(1)),
        row(2, "gone", 1, 0, update_id(2)),
    ];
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

#[test]
fn a_row_deleted_in_the_logs_is_still_a_record() {
    let mut log = crate::fixtures::logs::LogBuilder::new(1, 8);
    log.attach(DBID, SIGNATURE)
        .attached_from("C:\\Windows\\SoftwareDistribution\\DataStore\\DataStore.edb");
    for record in [begin(), versioned(32, 1, 5, 3), commit()] {
        log.record(&record);
    }
    let log = log.build().remove(0);
    let dir = std::env::temp_dir().join(format!("esedb-wu-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("edb00001.log"), &log).unwrap();
    let signature = EseLogSet::discover(&dir).unwrap()[0].log_signature;
    let _ = std::fs::remove_dir_all(&dir);
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{DIR}/DataStore.edb"), bytes(signature))
        .with_file(format!("{DIR}/Logs/edb00001.log"), log);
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
            )),
            Err(e) => errors.push(e.to_string()),
        }
    }
    assert_eq!(
        found,
        [("kept".to_string(), false), ("gone".to_string(), true)]
    );
    assert!(errors.is_empty(), "{errors:?}");
}
