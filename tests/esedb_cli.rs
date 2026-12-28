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

mod logs {
    //! A dirty database and the log records that change it.
    use std::path::PathBuf;

    use frnsc_esedb::ese::log::EseLogSet;
    use frnsc_esedb::fixtures::logs::LogBuilder;
    use frnsc_esedb::fixtures::{
        EseDbBuilder, FIRST_TABLE_ID, FIRST_TABLE_PAGE, PAGE_SIZE, Record, TableBuilder,
    };
    use frnsc_esedb::{ColumnType, EseDb};

    const SIGNATURE: [u8; 28] = [7; 28];
    const SESSION: [u8; 2] = 9u16.to_le_bytes();

    fn record(id: i32, value: i32) -> Record {
        Record::new().long(1, id).long(2, value)
    }

    fn table() -> TableBuilder {
        TableBuilder::new(
            "T",
            &[(1, ColumnType::Long, "Id"), (2, ColumnType::Long, "Value")],
        )
        .with_rows([record(1, 10), record(2, 20)])
    }

    /// A directory holding `db`, with the rows (1, 10) and (2, 20), and `log`, its logs.
    pub struct Case {
        pub dir: PathBuf,
        pub db: String,
        pub log: String,
    }

    /// `clean` leaves the database shut down cleanly; `foreign` gives it another log set's
    /// signature.
    pub fn case(name: &str, records: &[Vec<u8>], clean: bool, foreign: bool) -> Case {
        let dir = std::env::temp_dir().join(format!("esedb-logs-{}-{name}", std::process::id()));
        let log = dir.join("log");
        std::fs::create_dir_all(&log).unwrap();
        let mut bytes = EseDbBuilder::new().with_table(table()).build().unwrap();
        bytes[24..52].copy_from_slice(&SIGNATURE);
        if !clean {
            bytes[296..300].copy_from_slice(&1u32.to_le_bytes());
            bytes[300..304].copy_from_slice(&1u32.to_le_bytes());
        }
        let at = (FIRST_TABLE_PAGE as usize + 1) * PAGE_SIZE + 8;
        bytes[at..at + 8].copy_from_slice(&5u64.to_le_bytes());
        let mut builder = LogBuilder::new(1, 8);
        builder.attach(1, SIGNATURE);
        for r in records {
            builder.record(r);
        }
        for (generation, file) in (1u32..).zip(builder.build()) {
            std::fs::write(log.join(format!("log{generation:05X}.log")), file).unwrap();
        }
        // The database names the log set it belongs to.
        let signature = EseLogSet::discover(&log).unwrap()[0].log_signature;
        bytes[108..136].copy_from_slice(&if foreign { [3; 28] } else { signature });
        let db = dir.join("db.edb");
        std::fs::write(&db, bytes).unwrap();
        Case {
            db: db.to_str().unwrap().to_string(),
            log: log.to_str().unwrap().to_string(),
            dir,
        }
    }

    impl Drop for Case {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    pub fn begin() -> Vec<u8> {
        [&[5u8][..], &SESSION, &[0x10]].concat()
    }

    pub fn commit() -> Vec<u8> {
        [&[6u8][..], &SESSION, &[0]].concat()
    }

    /// A record of kind `kind` on line `line` of the table's page.
    fn change(kind: u8, line: u16, before: u64, version: u32, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 44];
        out[0] = kind;
        out[1..3].copy_from_slice(&SESSION);
        out[3] = 1;
        out[4..8].copy_from_slice(&FIRST_TABLE_PAGE.to_le_bytes());
        out[8..16].copy_from_slice(&(before + 1).to_le_bytes());
        out[16..24].copy_from_slice(&before.to_le_bytes());
        out[28] = 1;
        out[29..31].copy_from_slice(&line.to_le_bytes());
        out[31] = 1;
        out[32..36].copy_from_slice(&version.to_le_bytes());
        out[36..40].copy_from_slice(&FIRST_TABLE_PAGE.to_le_bytes());
        out[40..44].copy_from_slice(&FIRST_TABLE_ID.to_le_bytes());
        out.extend(body);
        out
    }

    fn encoded(id: i32, value: i32) -> Vec<u8> {
        let bytes = EseDbBuilder::new().with_table(table()).build().unwrap();
        let db = EseDb::from_bytes(bytes).unwrap();
        record(id, value)
            .encode(db.table("T").unwrap().columns())
            .unwrap()
    }

    fn words(values: &[usize]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|&v| (v as u16).to_le_bytes())
            .collect()
    }

    /// Row `line` becomes (`id`, `value`).
    pub fn replace(line: u16, before: u64, version: u32, id: i32, value: i32) -> Vec<u8> {
        let data = encoded(id, value);
        let body = [words(&[data.len(), 0, data.len()]), data].concat();
        change(33, line, before, version, &body)
    }

    pub fn insert(line: u16, before: u64, version: u32, id: i32, value: i32) -> Vec<u8> {
        let (key, data) = ([0x7F, id as u8], encoded(id, value));
        let body = [words(&[2, 0, data.len()]), key.to_vec(), data].concat();
        change(29, line, before, version, &body)
    }

    /// Row `line` is blanked to one byte, as the engine does before removing a node.
    pub fn blank(line: u16, before: u64, version: u32) -> Vec<u8> {
        let body = [words(&[1, 0, 1]), vec![0]].concat();
        change(33, line, before, version, &body)
    }

    /// A record type the replay does not know.
    pub fn unknown() -> Vec<u8> {
        let mut out = vec![0u8; 102];
        out[0] = 27;
        out[3] = 1;
        out
    }
}

/// Row 1 goes from 10 to 11 and commits; row 3 is inserted and never committed.
fn changes() -> Vec<Vec<u8>> {
    vec![
        logs::begin(),
        logs::replace(0, 5, 1, 1, 11),
        logs::commit(),
        logs::begin(),
        logs::insert(2, 6, 2, 3, 30),
    ]
}

fn values(out: &[Value]) -> Vec<(Value, Value, Value)> {
    out.iter()
        .filter(|l| l["state"].is_string())
        .map(|l| {
            let columns = &l["columns"];
            (
                l["state"].clone(),
                columns["Id"].clone(),
                columns["Value"].clone(),
            )
        })
        .collect()
}

#[test]
fn without_logs_the_output_is_unchanged() {
    let case = logs::case("unchanged", &changes(), false, false);
    let out = lines(&["export", &case.db, "T"]);
    assert_eq!(out.len(), 3);
    assert!(out[0].get("image").is_none());
    assert!(out[2]["summary"].get("replay").is_none());
}

#[test]
fn export_with_logs_gives_the_recovered_rows() {
    let case = logs::case("export", &changes(), false, false);
    let out = lines(&["export", &case.db, "T", "--logs", &case.log, "--remnants"]);
    assert_eq!(
        values(&out),
        [
            (json!("current"), json!(1), json!(11)),
            (json!("current"), json!(2), json!(20)),
            (json!("never_committed"), json!(3), json!(30)),
        ]
    );
    assert_eq!(out[0]["image"], "replayed");
    assert_eq!(out[0]["replayed_page"], true);
    let replay = &out.last().unwrap()["summary"]["replay"];
    assert_eq!(replay["applied"], 2);
    assert_eq!(replay["undone"], 1);
}

#[test]
fn history_says_where_a_value_came_from() {
    // Row 3 is inserted and then blanked before it goes: the blank's earlier value is the
    // insert's, which a clean database no longer has.
    let records = [
        logs::begin(),
        logs::insert(2, 100, 1, 3, 30),
        logs::commit(),
        logs::begin(),
        logs::blank(2, 101, 2),
        logs::commit(),
    ];
    let case = logs::case("from", &records, true, false);
    let out = lines(&["history", &case.db, "--logs", &case.log]);
    assert_eq!(out[1]["before"]["columns"]["Value"], json!(30));
    assert_eq!(out[1]["before_from"]["generation"], 1);
    assert!(out[0].get("before_from").is_none());
    assert!(out[1].get("before_attach").is_none());
}

#[test]
fn history_gives_each_change_with_its_fate() {
    let case = logs::case("history", &changes(), false, false);
    let out = lines(&["history", &case.db, "--logs", &case.log]);
    let seen: Vec<_> = out[..out.len() - 1]
        .iter()
        .map(|l| {
            (
                l["change"].clone(),
                l["fate"].clone(),
                l["before"]["columns"]["Value"].clone(),
                l["after"]["columns"]["Value"].clone(),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (json!("updated"), json!("committed"), json!(10), json!(11)),
            (
                json!("inserted"),
                json!("unfinished"),
                Value::Null,
                json!(30)
            ),
        ]
    );
    assert_eq!(out[0]["table"], "T");
    assert_eq!(out[0]["log"]["generation"], 1);
    assert_eq!(out.last().unwrap()["summary"]["changes"], 2);
}

#[test]
fn row_shows_every_state_of_a_row() {
    let case = logs::case("row", &changes(), false, false);
    let out = lines(&["row", &case.db, "T", "Id=1", "--logs", &case.log]);
    assert_eq!(out[0]["change"], "updated");
    assert_eq!(out[0]["before"]["columns"]["Value"], 10);
    assert_eq!(values(&out), [(json!("current"), json!(1), json!(11))]);
    assert_eq!(out.len(), 3);
}

#[test]
fn a_refused_replay_falls_back_to_the_file_and_says_why() {
    let records = [
        logs::begin(),
        logs::replace(0, 5, 1, 1, 11),
        logs::unknown(),
        logs::commit(),
    ];
    let case = logs::case("refused", &records, false, false);
    let out = lines(&["export", &case.db, "T", "--logs", &case.log]);
    assert_eq!(values(&out)[0], (json!("current"), json!(1), json!(10)));
    assert!(out[0].get("image").is_none());
    let refused = out.last().unwrap()["summary"]["replay"]["refused"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(refused.contains("not replayed"), "{refused}");
    assert_eq!(
        out.last().unwrap()["summary"]["replay"]["stopped_at"],
        json!([])
    );
    let history = lines(&["history", &case.db, "--logs", &case.log]);
    assert_eq!(history[0]["change"], "updated");
}

#[test]
fn the_replay_budget_is_set_by_the_analyst() {
    let case = logs::case("budget", &changes(), false, false);
    let export = |budget: &str| {
        lines(&[
            "export",
            &case.db,
            "T",
            "--logs",
            &case.log,
            "--replay-budget",
            budget,
        ])
    };
    let small = export("0");
    let refused = small.last().unwrap()["summary"]["replay"]["refused"]
        .as_str()
        .unwrap();
    assert!(refused.contains("replay budget"), "{refused}");
    assert!(refused.contains("--replay-budget"), "{refused}");
    let enough = export("1");
    assert_eq!(
        enough.last().unwrap()["summary"]["replay"]["refused"],
        Value::Null
    );
}

#[test]
fn a_replay_budget_that_means_nothing_is_a_usage_error() {
    let case = logs::case("budget-usage", &changes(), false, false);
    let base = ["tables", case.db.as_str()];
    for more in [
        &["--replay-budget", "64"][..],
        &["--logs", &case.log, "--replay-budget"],
        &["--logs", &case.log, "--replay-budget", "lots"],
        &["--logs", &case.log, "--replay-budget", "-1"],
    ] {
        assert_eq!(run(&[&base[..], more].concat()).0, Some(2), "{more:?}");
    }
}

#[test]
fn logs_named_jtx_are_replayed_as_log_ones_are() {
    let case = logs::case("jtx", &changes(), false, false);
    for entry in std::fs::read_dir(&case.log).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "log") {
            std::fs::rename(&path, path.with_extension("jtx")).unwrap();
        }
    }
    let out = lines(&["export", &case.db, "T", "--logs", &case.log]);
    assert_eq!(values(&out)[0], (json!("current"), json!(1), json!(11)));
}

/// A null of a current row is a stored one unless `not_read` names its column.
#[test]
fn a_current_row_names_only_what_could_not_be_read() {
    let table = TableBuilder::new(
        "T",
        &[
            (1, ColumnType::Long, "Id"),
            (256, ColumnType::LongText, "Lost"),
            (257, ColumnType::LongText, "Empty"),
        ],
    )
    // A long-value id in a table with no long values.
    .with_row(
        Record::new()
            .long(1, 1)
            .tagged_with_flags(256, 0x04, 7u32.to_le_bytes()),
    );
    let bytes = EseDbBuilder::new().with_table(table).build().unwrap();
    let path = std::env::temp_dir().join(format!("esedb-cli-{}-unread", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    let db = path.to_str().unwrap();
    let out = lines(&["export", db, "T"]);
    assert_eq!(out[0]["not_read"], json!(["Lost"]), "{}", out[0]);
    // Asked for a row by a value that was not read, the row may be the one.
    let out = lines(&["row", db, "T", "Lost=x"]);
    let summary = &out.last().unwrap()["summary"];
    assert_eq!(summary["matched"], 0);
    assert_eq!(summary["rows_not_compared"], 1, "{summary}");
    let out = lines(&["row", db, "T", "Empty=x"]);
    assert_eq!(out.last().unwrap()["summary"]["rows_not_compared"], 0);
}

#[test]
fn a_directory_without_this_database_s_logs_is_an_error() {
    let case = logs::case("foreign", &changes(), false, true);
    assert_eq!(
        run(&["export", &case.db, "T", "--logs", &case.log]).0,
        Some(1)
    );
    assert_eq!(run(&["history", &case.db]).0, Some(2));
}

#[test]
fn a_clean_database_lists_its_logs_changes_unverified() {
    let case = logs::case("clean", &changes(), true, false);
    let out = lines(&["history", &case.db, "--logs", &case.log]);
    assert_eq!(out[0]["verified"], false);
    assert_eq!(out.last().unwrap()["summary"]["replay"]["needed"], false);
    let rows = lines(&["export", &case.db, "T", "--logs", &case.log]);
    assert_eq!(values(&rows)[0], (json!("current"), json!(1), json!(10)));
}

#[test]
fn tables_with_logs_counts_what_was_never_committed() {
    let case = logs::case("tables", &changes(), false, false);
    let out = lines(&["tables", &case.db, "--logs", &case.log]);
    assert_eq!(out[0]["rows"], 2);
    assert_eq!(out[0]["remnants"]["never_committed"], 1);
}

#[test]
fn a_log_that_cannot_be_read_is_named_in_the_summary() {
    let case = logs::case("unread", &changes(), false, false);
    std::fs::write(
        std::path::Path::new(&case.log).join("log00002.log"),
        [1; 10],
    )
    .unwrap();
    let out = lines(&["history", &case.db, "--logs", &case.log]);
    let summary = &out.last().unwrap()["summary"];
    assert_eq!(
        summary["replay"]["unread_logs"][0], "log00002.log",
        "{summary}"
    );
}

#[test]
fn the_history_of_a_table_nobody_holds_is_an_error() {
    let case = logs::case("no-table", &changes(), false, false);
    assert_eq!(
        run(&["history", &case.db, "Nope", "--logs", &case.log]).0,
        Some(1)
    );
    let held = lines(&["history", &case.db, "T", "--logs", &case.log]);
    assert_eq!(held.len(), 3);
}

#[test]
fn row_counts_the_changes_it_cannot_compare() {
    let records = [
        logs::begin(),
        logs::blank(0, 5, 1),
        logs::blank(0, 6, 2),
        logs::commit(),
    ];
    let case = logs::case("blank", &records, false, false);
    let out = lines(&["row", &case.db, "T", "Id=1", "--logs", &case.log]);
    assert_eq!(out.last().unwrap()["summary"]["changes_not_compared"], 1);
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
