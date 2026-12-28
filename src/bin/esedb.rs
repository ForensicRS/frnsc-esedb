//! `esedb`: the tables of any ESE database, their rows and their remnants, as JSON lines. With
//! `--logs` the rows are those recovery would make of the database and its transaction logs, and
//! `history` lists every change the logs hold. It only reads.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::ops::ControlFlow;
use std::process::ExitCode;

use forensic_rs::traits::db::IncompleteScan;
use frnsc_esedb::EseDb;
use frnsc_esedb::ese::coverage::{default_key, parser_of};
use frnsc_esedb::ese::log::EseLogSet;
use frnsc_esedb::ese::log::replay::history::{Entry, Replayed, history};
use frnsc_esedb::ese::log::replay::{Options as Replaying, ReplayError};
use frnsc_esedb::ese::remnants::{
    CARVED_CAVEAT, Labelled, NOT_SEARCHED, Options, State, TableScan,
    json::{history_line, line, matches},
    scan_replayed, scan_table,
};
use serde_json::{Value, json};

const USAGE: &str = "usage:
  esedb tables <db> [--logs <dir>]
  esedb export <db> <table> [--remnants] [--key <col>]... [--logs <dir>]
  esedb row <db> <table> <col>=<value>... [--logs <dir>]
  esedb history <db> [<table>] --logs <dir>
with --logs, --replay-budget <MiB> (default 256) is the most changed pages a replay holds;
reading for history holds up to about four times that";

enum Command {
    Tables,
    Export { remnants: bool, key: Vec<String> },
    Row { wanted: Vec<(String, String)> },
    History,
}

struct Args {
    database: String,
    table: String,
    command: Command,
    /// The directory of the database's transaction logs.
    logs: Option<String>,
    replaying: Replaying,
}

fn parse(args: &[String]) -> Option<Args> {
    let mut args = args.to_vec();
    let mut logs = None;
    if let Some(at) = args.iter().position(|a| a == "--logs") {
        if at + 1 >= args.len() {
            return None;
        }
        logs = Some(args.remove(at + 1));
        args.remove(at);
    }
    let mut replaying = Replaying::default();
    if let Some(at) = args.iter().position(|a| a == "--replay-budget") {
        // Only logs are replayed.
        if at + 1 >= args.len() || logs.is_none() {
            return None;
        }
        replaying = Replaying::mebibytes(args.remove(at + 1).parse().ok()?);
        args.remove(at);
    }
    let mut args = args.iter();
    let name = args.next()?.as_str();
    let database = args.next()?.clone();
    let mut table = String::new();
    let command = match name {
        "tables" => Command::Tables,
        "history" if logs.is_some() => {
            table = args.next().cloned().unwrap_or_default();
            Command::History
        }
        "export" => {
            table = args.next()?.clone();
            let (mut remnants, mut key) = (false, Vec::new());
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--remnants" => remnants = true,
                    "--key" => key.push(args.next()?.clone()),
                    _ => return None,
                }
            }
            Command::Export { remnants, key }
        }
        "row" => {
            table = args.next()?.clone();
            let wanted = args
                .by_ref()
                .map(|a| {
                    a.split_once('=')
                        .map(|(c, v)| (c.to_string(), v.to_string()))
                })
                .collect::<Option<Vec<_>>>()?;
            if wanted.is_empty() {
                return None;
            }
            Command::Row { wanted }
        }
        _ => return None,
    };
    args.next().is_none().then_some(Args {
        database,
        table,
        command,
        logs,
        replaying,
    })
}

fn incomplete(table: &str, note: Option<IncompleteScan>) -> Option<Value> {
    note.map(|n| json!({"table": table, "skipped": n.skipped, "truncated": n.truncated}))
}

#[derive(Default)]
struct Totals {
    scan: TableScan,
    incomplete: Vec<Value>,
    extra: BTreeMap<&'static str, u64>,
}

impl Totals {
    fn add(&mut self, table: &str, scan: &TableScan) {
        self.scan.current += scan.current;
        self.scan.flagged_deleted += scan.flagged_deleted;
        self.scan.carved += scan.carved;
        self.scan.never_committed += scan.never_committed;
        self.scan.file_only += scan.file_only;
        self.scan.rejected += scan.rejected;
        self.incomplete.extend(incomplete(table, scan.incomplete));
    }
}

/// What replaying the logs gave.
struct Recovery {
    /// `None` when the replay was refused: the file is then read as it is.
    replayed: Option<Replayed>,
    said: Value,
}

/// Replays the logs of `dir` over `db`, giving `visit` each change.
fn recover(
    db: &EseDb,
    dir: &str,
    replaying: Replaying,
    visit: &mut dyn FnMut(Entry<'_>),
) -> Result<Recovery, String> {
    let set = EseLogSet::for_database(db, dir)
        .map_err(|e| format!("{dir}: {e}"))?
        .ok_or_else(|| format!("{dir} holds no log set of this database"))?;
    let needed = db.header().requires_log_replay();
    let read = history(db, &set, replaying, visit);
    let stopped_at: Vec<String> = read.stopped_at.iter().map(|at| format!("{at:?}")).collect();
    let mut recovery = match read.replayed {
        Ok(replayed) => {
            let report = &replayed.report;
            let said = json!({
                "needed": needed,
                "applied": report.applied,
                "skipped": report.skipped,
                "undone": report.undone.len(),
                "pages_changed": report.pages_changed.len(),
                "cut_off": report.cut_off.map(|at| format!("{at:?}")),
                "stopped_at": stopped_at,
                "uncommitted_partial": replayed.uncommitted.partial,
            });
            Recovery {
                replayed: Some(replayed),
                said,
            }
        }
        Err(error) => Recovery {
            replayed: None,
            said: json!({
                "needed": needed,
                "refused": refusal(&error),
                "stopped_at": stopped_at,
            }),
        },
    };
    // Values remembered from earlier records: what was left out of them.
    if read.distrusted_pages != 0 {
        recovery.said["distrusted_pages"] = json!(read.distrusted_pages);
    }
    if read.values_partial {
        recovery.said["values_partial"] = json!(true);
    }
    if read.carved != Default::default() {
        recovery.said["carved"] = json!({
            "listed": read.carved.listed,
            "split_records": read.carved.split,
            "unreadable_segments": read.carved.unreadable_segments,
            "other_set_files": read.carved.other_set_files,
            "partial": read.carved.partial,
        });
    }
    // What an unread log holds is in neither the changes nor the rows.
    if !set.unread.is_empty() {
        recovery.said["unread_logs"] = json!(set.unread);
    }
    Ok(recovery)
}

/// Why the logs were not replayed, and what the analyst can do about it.
fn refusal(error: &ReplayError) -> String {
    match error {
        ReplayError::Budget => format!("{error}; raise it with --replay-budget"),
        _ => error.to_string(),
    }
}

/// The scan of one table, over the recovered state when there is one.
fn scan(
    db: &EseDb,
    recovery: Option<&Recovery>,
    table: &str,
    options: &Options<'_>,
    visit: &mut dyn FnMut(Labelled<'_>) -> ControlFlow<()>,
) -> Result<TableScan, String> {
    match recovery.and_then(|r| r.replayed.as_ref()) {
        Some(replayed) => scan_replayed(db, replayed, table, options, visit),
        None => scan_table(db, table, options, visit),
    }
    .map_err(|e| e.to_string())
}

/// Whether the columns `wanted` of one version of a row hold those values.
fn holds(entry: &Entry<'_>, wanted: &[(String, String)]) -> bool {
    [&entry.before, &entry.after, &entry.overwritten]
        .into_iter()
        .filter_map(|version| version.as_ref()?.row.as_ref())
        .any(|row| {
            wanted
                .iter()
                .all(|(c, w)| row.get(c).is_some_and(|v| matches(v, w)))
        })
}

fn run(args: &Args, out: &mut dyn Write) -> Result<(), String> {
    let db = EseDb::open(&args.database).map_err(|e| e.to_string())?;
    let mut totals = Totals::default();
    let mut failed = None;
    let mut put = |out: &mut dyn Write, value: &Value| match writeln!(out, "{value}") {
        Ok(()) => ControlFlow::Continue(()),
        Err(e) => {
            failed = Some(e);
            ControlFlow::Break(())
        }
    };
    // The changes of the logs come first, as they are read: `history` lists them, and `row`
    // those of its row.
    let mut listed = 0u64;
    let mut open = true;
    // Whether any change names the table, and `row`'s changes with no columns to compare.
    let (mut named, mut uncompared) = (false, 0u64);
    let recovery = match &args.logs {
        None => None,
        Some(dir) => Some(recover(&db, dir, args.replaying, &mut |entry| {
            let of_table = entry
                .change
                .table
                .as_ref()
                .is_some_and(|t| t.eq_ignore_ascii_case(&args.table));
            named |= of_table;
            let no_row = [&entry.before, &entry.after, &entry.overwritten]
                .iter()
                .all(|v| v.as_ref().is_none_or(|v| v.row.is_none()));
            if matches!(args.command, Command::Row { .. })
                && of_table
                && !entry.change.long_value
                && no_row
            {
                uncompared += 1;
            }
            let wanted = match &args.command {
                Command::History => args.table.is_empty() || of_table,
                Command::Row { wanted } => of_table && holds(&entry, wanted),
                _ => false,
            };
            if wanted && open {
                listed += 1;
                open = put(out, &history_line(&args.database, &entry)).is_continue();
            }
        })?),
    };
    let recovered = recovery.as_ref().and_then(|r| r.replayed.as_ref());
    // What the logs make of the database, else the file.
    let current = recovered.map_or(&db, |r| &r.db);
    if matches!(args.command, Command::History) {
        if let Some(e) = failed {
            return written(e);
        }
        // A mistyped name would read as a table nothing happened to.
        if !args.table.is_empty()
            && !named
            && db.table(&args.table).is_err()
            && current.table(&args.table).is_err()
        {
            return Err(format!("no table {}", args.table));
        }
        let mut summary = json!({"database": args.database, "changes": listed});
        if let Some(recovery) = &recovery {
            summary["replay"] = recovery.said.clone();
        }
        return writeln!(out, "{}", json!({ "summary": summary }))
            .and_then(|()| out.flush())
            .map_err(|e| e.to_string());
    }
    match &args.command {
        Command::Tables => {
            let mut tables = current.table_names();
            // A table the logs dropped is still in the file.
            for table in db.table_names() {
                if !tables.contains(&table) {
                    tables.push(table);
                }
            }
            for table in tables {
                let scan = scan(
                    &db,
                    recovery.as_ref(),
                    table,
                    &Options::default(),
                    &mut |_| ControlFlow::Continue(()),
                )?;
                totals.add(table, &scan);
                let mut entry = json!({
                    "table": table,
                    "rows": scan.current,
                    "remnants": {
                        "flagged_deleted": scan.flagged_deleted,
                        "carved": scan.carved,
                    },
                    "parser": parser_of(current, table),
                    "incomplete": incomplete(table, scan.incomplete),
                });
                if recovered.is_some() {
                    entry["remnants"]["never_committed"] = json!(scan.never_committed);
                    entry["file_only_rows"] = json!(scan.file_only);
                }
                if put(out, &entry).is_break() {
                    break;
                }
            }
        }
        Command::Export { remnants, key } => {
            let key: Vec<&str> = match key.is_empty() {
                true => default_key(current, &args.table).to_vec(),
                false => key.iter().map(String::as_str).collect(),
            };
            let options = Options {
                remnants: *remnants,
                key: &key,
                ..Options::default()
            };
            let scan = scan(
                &db,
                recovery.as_ref(),
                &args.table,
                &options,
                &mut |record| put(out, &line(&args.database, &record)),
            )?;
            totals.add(&args.table, &scan);
        }
        Command::Row { wanted } => {
            let key: Vec<&str> = wanted.iter().map(|(c, _)| c.as_str()).collect();
            let options = Options {
                key: &key,
                ..Options::default()
            };
            let (mut matched, mut unread, mut not_compared) = (0, 0, 0);
            let scan = scan(
                &db,
                recovery.as_ref(),
                &args.table,
                &options,
                &mut |record| {
                    let values: Vec<_> = wanted
                        .iter()
                        .map(|(c, _)| record.row.get(c).filter(|v| !v.is_null()))
                        .collect();
                    // A remnant whose column was not read may be this row: counted, not dropped.
                    let is_row = matches!(record.state, State::Current | State::FileOnly);
                    if !is_row && values.iter().any(Option::is_none) {
                        unread += 1;
                    }
                    let hit = values
                        .iter()
                        .zip(wanted)
                        .all(|(v, (_, w))| v.is_some_and(|v| matches(v, w)));
                    if !hit {
                        // A live row with an asked-for value that was not read may be it.
                        let lost =
                            |c: &str| record.not_read.iter().any(|n| n.eq_ignore_ascii_case(c));
                        not_compared += u64::from(is_row && wanted.iter().any(|(c, _)| lost(c)));
                        return ControlFlow::Continue(());
                    }
                    matched += 1;
                    put(out, &line(&args.database, &record))
                },
            )?;
            totals.add(&args.table, &scan);
            totals.extra.insert("matched", matched);
            totals.extra.insert("remnants_without_key", unread);
            totals.extra.insert("rows_not_compared", not_compared);
        }
        // Handled above.
        Command::History => {}
    }
    if let Some(e) = failed {
        return written(e);
    }
    // Counts of what was not looked for are unknown, not zero.
    let searched = !matches!(
        args.command,
        Command::Export {
            remnants: false,
            ..
        }
    );
    let counted = |n: u64| searched.then_some(n);
    let mut summary = json!({
        "database": args.database,
        "current": totals.scan.current,
        "remnants_searched": searched,
        "flagged_deleted": counted(totals.scan.flagged_deleted),
        "carved": counted(totals.scan.carved),
        "rejected": counted(totals.scan.rejected),
        "carved_note": CARVED_CAVEAT,
        "incomplete": totals.incomplete,
        "catalog_incomplete": current.catalog_incomplete().is_some(),
        "dirty": db.header().requires_log_replay(),
        "not_searched": NOT_SEARCHED,
    });
    if let Some(recovery) = &recovery {
        summary["replay"] = recovery.said.clone();
        summary["never_committed"] = json!(counted(totals.scan.never_committed));
        summary["file_only"] = json!(totals.scan.file_only);
        if matches!(args.command, Command::Row { .. }) {
            summary["changes_not_compared"] = json!(uncompared);
        }
    }
    for (name, count) in totals.extra {
        summary[name] = json!(count);
    }
    writeln!(out, "{}", json!({ "summary": summary }))
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

/// Output that could not be written: a reader that went away is not an error.
fn written(e: io::Error) -> Result<(), String> {
    match e.kind() {
        io::ErrorKind::BrokenPipe => Ok(()),
        _ => Err(e.to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(args) = parse(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let mut out = io::BufWriter::new(io::stdout().lock());
    match run(&args, &mut out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("esedb: {e}");
            ExitCode::FAILURE
        }
    }
}
