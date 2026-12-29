use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, collect_run};
use forensic_rs::{dictionary, prelude::*};

use super::*;
use crate::ese::column::ColumnType;
use crate::fixtures::update_history::{DAY_UNIX, sample};
use crate::fixtures::{EseDbBuilder, Record, TableBuilder};

const PATH: &str = "Windows/SoftwareDistribution/DataStore/DataStore.edb";

fn parse(bytes: Vec<u8>) -> (Vec<ForensicData>, Vec<String>) {
    let fs = InMemoryVirtualFileSystem::new().with_file(PATH, bytes);
    let sources = TriageSources::builder()
        .vfs(std::sync::Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let run = UpdateHistoryParserFactory::new().open(&ctx).unwrap();
    let (mut rows, mut errors) = (Vec::new(), Vec::new());
    for item in collect_run(run).unwrap() {
        match item {
            Ok(data) => rows.push(data),
            Err(e) => errors.push(e.to_string()),
        }
    }
    (rows, errors)
}

fn text<'a>(data: &'a ForensicData, field: &str) -> &'a str {
    data.field_as_str(field).unwrap_or("<none>")
}

#[test]
fn an_update_says_what_when_and_who_asked() {
    let (found, errors) = parse(sample().unwrap());
    assert_eq!(errors, [""; 0]);
    assert_eq!(found.len(), 3);
    let first = &found[0];
    for (field, value) in [
        ("update_history.title", "Invented update A"),
        (
            "update_history.update_id",
            "04030201-0605-0807-090a-0b0c0d0e0f10",
        ),
        ("update_history.result", "succeeded"),
        ("update_history.client", "Windows Defender"),
        ("update_history.description", "an invented update"),
    ] {
        assert_eq!(text(first, field), value, "{field}");
    }
    assert_eq!(
        first.field("update_history.revision"),
        Some(&Field::U64(200))
    );
    assert_eq!(first.field("update_history.flags"), Some(&Field::I64(1)));
    assert_eq!(first.field("update_history.error_code"), None);
    let Some(Field::Date(time)) = first.field(dictionary::TIMESTAMP) else {
        panic!("no time");
    };
    let unix = time.to_win_filetime().unwrap() / 10_000_000 - 11_644_473_600;
    assert_eq!(unix as i64, DAY_UNIX);
}

#[test]
fn a_failure_gives_its_error_and_an_unknown_status_no_result() {
    let (found, _) = parse(sample().unwrap());
    assert_eq!(text(&found[1], "update_history.result"), "failed");
    assert_eq!(text(&found[1], "update_history.error_code"), "0x80240016");
    let odd = &found[2];
    assert_eq!(odd.field("update_history.result"), None);
    assert_eq!(odd.field("update_history.status"), Some(&Field::I64(3)));
    assert_eq!(odd.field("update_history.update_id"), None);
    assert_eq!(text(odd, "update_history.update_id_raw"), "ababab");
}

#[test]
fn a_database_without_the_history_table_says_so() {
    let other = TableBuilder::new("tbOther", &[(1, ColumnType::Long, "Id")])
        .with_row(Record::new().long(1, 1));
    let (found, errors) = parse(EseDbBuilder::new().with_table(other).build().unwrap());
    assert!(found.is_empty());
    assert!(errors.iter().any(|e| e.contains("tbHistory")), "{errors:?}");
}
