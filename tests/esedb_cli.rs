//! The `esedb` binary, run on a synthetic database.
#![cfg(feature = "json")]

use std::path::PathBuf;
use std::process::Command;

use frnsc_esedb::ColumnType;
use frnsc_esedb::fixtures::{EseDbBuilder, Record, TableBuilder};
use serde_json::{Value, json};

/// A table with one current row, a flagged version of it that differs, and a flagged row of
/// another key.
fn database(name: &str) -> PathBuf {
    let row = |id: i32, value: i32| Record::new().long(1, id).long(2, value);
    let table = TableBuilder::new(
        "T",
        &[(1, ColumnType::Long, "Id"), (2, ColumnType::Long, "Value")],
    )
    .with_row(row(1, 10))
    .deleted_row(row(1, 99))
    .deleted_row(row(2, 20));
    let bytes = EseDbBuilder::new().with_table(table).build().unwrap();
    let path = std::env::temp_dir().join(format!("esedb-cli-{}-{name}", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    path
}

fn run(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_esedb"))
        .args(args)
        .output()
        .unwrap();
    (out.status.code(), String::from_utf8(out.stdout).unwrap())
}

fn lines(args: &[&str]) -> Vec<Value> {
    let (code, out) = run(args);
    assert_eq!(code, Some(0), "{out}");
    out.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn export_labels_every_line() {
    let db = database("export");
    let db = db.to_str().unwrap();
    let out = lines(&["export", db, "T", "--remnants", "--key", "Id"]);
    let labels: Vec<_> = out[..3]
        .iter()
        .map(|l| {
            (
                l["state"].clone(),
                l["relation"].clone(),
                l["columns"]["Value"].clone(),
            )
        })
        .collect();
    assert_eq!(
        labels,
        [
            (json!("current"), Value::Null, json!(10)),
            (json!("flagged_deleted"), json!("differs"), json!(99)),
            (json!("flagged_deleted"), json!("none_current"), json!(20)),
        ]
    );
    assert_eq!(out[0]["database"], db);
    assert_eq!(out[0]["table"], "T");
    assert!(out[0]["page"].is_u64() && out[0]["tag"].is_u64());
    // Without --remnants only current rows come out.
    assert_eq!(lines(&["export", db, "T"]).len(), 2);
}

#[test]
fn row_shows_current_and_remnant_side_by_side() {
    let db = database("row");
    let out = lines(&["row", db.to_str().unwrap(), "T", "Id=1"]);
    let states: Vec<_> = out[..out.len() - 1].iter().map(|l| &l["state"]).collect();
    assert_eq!(states, ["current", "flagged_deleted"]);
}

#[test]
fn the_summary_says_what_was_not_searched() {
    let db = database("summary");
    let out = lines(&["export", db.to_str().unwrap(), "T", "--remnants"]);
    let summary = &out.last().unwrap()["summary"];
    assert_eq!(summary["not_searched"], "freed pages and secondary indexes");
    assert_eq!(summary["current"], 1);
    assert_eq!(summary["flagged_deleted"], 2);
    assert_eq!(summary["dirty"], false);
}

#[test]
fn tables_lists_every_table_with_its_counts() {
    let db = database("tables");
    let out = lines(&["tables", db.to_str().unwrap()]);
    assert_eq!(out[0]["table"], "T");
    assert_eq!(out[0]["rows"], 1);
    assert_eq!(out[0]["remnants"]["flagged_deleted"], 2);
    assert_eq!(out[0]["parser"], Value::Null);
}

#[test]
fn an_unknown_table_fails() {
    let db = database("unknown");
    let db = db.to_str().unwrap();
    assert_eq!(run(&["export", db, "Nope"]).0, Some(1));
    assert_eq!(run(&["row", db, "T", "Nope=1"]).0, Some(1));
    assert_eq!(run(&["row", db, "T"]).0, Some(2));
    assert_eq!(run(&[]).0, Some(2));
}

#[test]
fn an_export_without_remnants_says_they_were_not_looked_for() {
    let db = database("nolook");
    let out = lines(&["export", db.to_str().unwrap(), "T"]);
    let summary = &out.last().unwrap()["summary"];
    assert_eq!(summary["remnants_searched"], false);
    assert!(summary["flagged_deleted"].is_null() && summary["carved"].is_null());
    assert!(summary["rejected"].is_null());
}

#[test]
fn a_carved_record_comes_out_with_its_offset_and_a_caveat() {
    let row = |id: i32, value: i32| Record::new().long(1, id).long(2, value);
    let table = TableBuilder::new(
        "T",
        &[(1, ColumnType::Long, "Id"), (2, ColumnType::Long, "Value")],
    )
    .with_row(row(1, 10))
    .carved_row(row(2, 20));
    let bytes = EseDbBuilder::new().with_table(table).build().unwrap();
    let path = std::env::temp_dir().join(format!("esedb-cli-{}-carved", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    let out = lines(&["export", path.to_str().unwrap(), "T", "--remnants"]);
    assert_eq!(out[1]["state"], "carved");
    assert!(out[1]["offset"].is_u64() && out[1]["tag"].is_null());
    assert!(
        out[2]["summary"]["carved_note"]
            .as_str()
            .unwrap()
            .contains("false match")
    );
}

#[test]
fn a_remnant_that_cannot_be_matched_is_counted_in_the_row_view() {
    let db = database("nokey");
    let out = lines(&["row", db.to_str().unwrap(), "T", "Id=1"]);
    assert_eq!(out.last().unwrap()["summary"]["remnants_without_key"], 0);
    let table = TableBuilder::new(
        "T",
        &[(1, ColumnType::Long, "Id"), (2, ColumnType::Long, "Value")],
    )
    .with_row(Record::new().long(1, 1).long(2, 10))
    .deleted_row(Record::new().long(1, 1));
    let bytes = EseDbBuilder::new().with_table(table).build().unwrap();
    std::fs::write(&db, bytes).unwrap();
    let out = lines(&["row", db.to_str().unwrap(), "T", "Value=10"]);
    assert_eq!(out.last().unwrap()["summary"]["remnants_without_key"], 1);
}

#[test]
fn a_srum_database_is_keyed_by_auto_inc_id_in_every_table() {
    let row = |id: i32, value: i32| Record::new().long(1, id).long(2, value);
    let table = TableBuilder::new(
        "{NEW-TABLE}",
        &[
            (1, ColumnType::Long, "AutoIncId"),
            (2, ColumnType::Long, "Value"),
        ],
    )
    .with_row(row(1, 10))
    .deleted_row(row(1, 99));
    let bytes = frnsc_esedb::fixtures::srum::srum_builder()
        .with_table(table)
        .build()
        .unwrap();
    let path = std::env::temp_dir().join(format!("esedb-cli-{}-srum", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    let out = lines(&[
        "export",
        path.to_str().unwrap(),
        "{NEW-TABLE}",
        "--remnants",
    ]);
    assert_eq!(out[1]["relation"], "differs");
}

#[test]
fn a_row_is_found_by_the_time_the_tool_prints() {
    // FILETIMEs, which print alike when read as OLE dates.
    let when = |ticks: u64| Record::new().fixed(1, ticks.to_le_bytes()).long(2, 1);
    let table = TableBuilder::new(
        "T",
        &[
            (1, ColumnType::DateTime, "When"),
            (2, ColumnType::Long, "Value"),
        ],
    )
    .with_row(when(133_000_000_000_000_000))
    .with_row(when(133_000_000_900_000_000));
    let bytes = EseDbBuilder::new().with_table(table).build().unwrap();
    let path = std::env::temp_dir().join(format!("esedb-cli-{}-when", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    let out = lines(&[
        "row",
        path.to_str().unwrap(),
        "T",
        "When=2022-06-18T04:26:40.0000000Z",
    ]);
    assert_eq!(out.last().unwrap()["summary"]["matched"], 1);
}

#[test]
fn output_is_the_same_twice() {
    let db = database("twice");
    let args = [
        "export",
        db.to_str().unwrap(),
        "T",
        "--remnants",
        "--key",
        "Id",
    ];
    let first = run(&args);
    assert_eq!(first.0, Some(0));
    assert!(first.1.lines().count() > 1);
    assert_eq!(first, run(&args));
}
