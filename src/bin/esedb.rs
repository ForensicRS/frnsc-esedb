//! `esedb`: the tables of any ESE database, their rows and their remnants, as JSON lines. It
//! only reads.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::ops::ControlFlow;
use std::process::ExitCode;

use forensic_rs::traits::db::IncompleteScan;
use frnsc_esedb::EseDb;
use frnsc_esedb::ese::coverage::parser_of;
use frnsc_esedb::ese::remnants::{Options, State, TableScan, json::line, scan_table};
use serde_json::{Value, json};

const USAGE: &str = "usage:
  esedb tables <db>
  esedb export <db> <table> [--remnants] [--key <col>]...
  esedb row <db> <table> <col>=<value>...";

const NOT_SEARCHED: &str = "freed pages and secondary indexes";

enum Command {
    Tables,
    Export { remnants: bool, key: Vec<String> },
    Row { wanted: Vec<(String, String)> },
}

struct Args {
    database: String,
    table: String,
    command: Command,
}

fn parse(args: &[String]) -> Option<Args> {
    let mut args = args.iter();
    let name = args.next()?.as_str();
    let database = args.next()?.clone();
    let mut table = String::new();
    let command = match name {
        "tables" => Command::Tables,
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
        self.scan.rejected += scan.rejected;
        self.incomplete.extend(incomplete(table, scan.incomplete));
    }
}

/// A column the table holds as `SRUM` numbers its rows, when the analyst named none.
fn default_key(db: &EseDb, table: &str) -> Vec<String> {
    let srum = parser_of(db, table) == Some(frnsc_esedb::srum::parser::PARSER_ID);
    let numbered = db
        .table(table)
        .is_ok_and(|t| t.columns().iter().any(|c| c.name == "AutoIncId"));
    if srum && numbered {
        vec!["AutoIncId".to_string()]
    } else {
        Vec::new()
    }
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
    match &args.command {
        Command::Tables => {
            for table in db.table_names() {
                let scan = scan_table(&db, table, &Options::default(), &mut |_| {
                    ControlFlow::Continue(())
                })
                .map_err(|e| e.to_string())?;
                totals.add(table, &scan);
                let entry = json!({
                    "table": table,
                    "rows": scan.current,
                    "remnants": {
                        "flagged_deleted": scan.flagged_deleted,
                        "carved": scan.carved,
                    },
                    "parser": parser_of(&db, table),
                    "incomplete": incomplete(table, scan.incomplete),
                });
                if put(out, &entry).is_break() {
                    break;
                }
            }
        }
        Command::Export { remnants, key } => {
            let key = match key.is_empty() {
                true => default_key(&db, &args.table),
                false => key.clone(),
            };
            let key: Vec<&str> = key.iter().map(String::as_str).collect();
            let options = Options {
                remnants: *remnants,
                key: &key,
                ..Options::default()
            };
            let scan = scan_table(&db, &args.table, &options, &mut |record| {
                put(out, &line(&args.database, &record))
            })
            .map_err(|e| e.to_string())?;
            totals.add(&args.table, &scan);
        }
        Command::Row { wanted } => {
            let key: Vec<&str> = wanted.iter().map(|(c, _)| c.as_str()).collect();
            let options = Options {
                key: &key,
                ..Options::default()
            };
            let (mut matched, mut unread) = (0, 0);
            let scan = scan_table(&db, &args.table, &options, &mut |record| {
                let values: Vec<_> = wanted
                    .iter()
                    .map(|(c, _)| record.row.get(c).filter(|v| !v.is_null()))
                    .collect();
                // A remnant whose column was not read may be this row: counted, not dropped.
                if record.state != State::Current && values.iter().any(Option::is_none) {
                    unread += 1;
                }
                let hit = values
                    .iter()
                    .zip(wanted)
                    .all(|(v, (_, w))| v.is_some_and(|v| v.to_string() == *w));
                if !hit {
                    return ControlFlow::Continue(());
                }
                matched += 1;
                put(out, &line(&args.database, &record))
            })
            .map_err(|e| e.to_string())?;
            totals.add(&args.table, &scan);
            totals.extra.insert("matched", matched);
            totals.extra.insert("remnants_without_key", unread);
        }
    }
    if let Some(e) = failed {
        return match e.kind() {
            // The reader of the output went away.
            io::ErrorKind::BrokenPipe => Ok(()),
            _ => Err(e.to_string()),
        };
    }
    let mut summary = json!({
        "database": args.database,
        "current": totals.scan.current,
        "flagged_deleted": totals.scan.flagged_deleted,
        "carved": totals.scan.carved,
        "rejected": totals.scan.rejected,
        "incomplete": totals.incomplete,
        "catalog_incomplete": db.catalog_incomplete().is_some(),
        "dirty": db.header().requires_log_replay(),
        "not_searched": NOT_SEARCHED,
    });
    for (name, count) in totals.extra {
        summary[name] = json!(count);
    }
    writeln!(out, "{}", json!({ "summary": summary }))
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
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
