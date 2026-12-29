use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, collect_run};
use forensic_rs::{dictionary, prelude::*};

use super::*;
use crate::ese::column::ColumnType;
use crate::ese::page::entries::table_value::TAGGED_MULTI_VALUE;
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

/// A history of one row, its columns as `columns` types them.
fn one(columns: &[(u16, ColumnType, &str)], row: Record) -> Vec<u8> {
    let mut table = TableBuilder::new("tbHistory", columns);
    for &(id, kind, _) in columns {
        if kind == ColumnType::LongText {
            table = table.codepage(id, 1200);
        }
    }
    EseDbBuilder::new()
        .with_table(table.with_row(row))
        .build()
        .unwrap()
}

#[test]
fn a_date_that_is_none_is_no_time_and_is_still_given() {
    let columns = [
        (1, ColumnType::Long, "IdEvent"),
        (256, ColumnType::DateTime, "Date"),
    ];
    for stored in [0.0f64, f64::NAN] {
        let row = Record::new().long(1, 1).tagged(256, stored.to_le_bytes());
        let (found, _) = parse(one(&columns, row));
        assert_eq!(found[0].field(dictionary::TIMESTAMP), None, "{stored}");
        assert!(
            found[0].field("update_history.column.Date").is_some(),
            "{stored}"
        );
    }
}

#[test]
fn a_column_of_another_type_or_name_is_not_dropped() {
    let columns = [
        (1, ColumnType::Long, "IdEvent"),
        (256, ColumnType::LongBinary, "Title"),
        (257, ColumnType::LongLong, "MappedResult"),
        (258, ColumnType::Long, "Unheard"),
        (259, ColumnType::Bit, "IsServiceIsAdditional"),
    ];
    let row = Record::new()
        .long(1, 1)
        .tagged(256, vec![0xAA, 0xBB])
        .tagged(257, (1i64 << 32).to_le_bytes())
        .tagged(258, 7i32.to_le_bytes())
        .tagged(259, vec![0xFF]);
    let (found, _) = parse(one(&columns, row));
    let found = &found[0];
    assert_eq!(text(found, "update_history.column.Title"), "aabb");
    assert_eq!(found.field("update_history.error_code"), None);
    assert_eq!(
        found.field("update_history.column.MappedResult"),
        Some(&Field::I64(1 << 32))
    );
    assert_eq!(
        found.field("update_history.column.Unheard"),
        Some(&Field::I64(7))
    );
    assert_eq!(
        found.field("update_history.service_is_additional"),
        Some(&Field::Bool(true))
    );
}

#[test]
fn a_text_that_was_cut_says_so() {
    let (text, cut) = super::parser::cut("a".repeat(9000));
    assert!(cut && text.len() == 8192);
    assert!(!super::parser::cut("a\0".to_string()).1);
}

#[test]
fn several_categories_are_each_given() {
    let columns = [(256, ColumnType::LongText, "Categories")];
    // Two values: where each starts, then their UTF-16 text.
    let mut several = vec![4, 0, 6, 0];
    several.extend([b'a', 0, b'b', 0]);
    let row = Record::new().tagged_with_flags(256, TAGGED_MULTI_VALUE, several);
    let (found, _) = parse(one(&columns, row));
    assert_eq!(
        found[0].field("update_history.categories"),
        Some(&Field::Array(vec!["a".into(), "b".into()]))
    );
}
