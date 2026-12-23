//! What the transaction logs beside a database hold, and whether they could be replayed strictly.
//!
//! Usage: `cargo run --example log_survey -- <path/to/db.dat> <log directory>`
//!
//! Nothing is changed: the database and its logs are only read.

use std::collections::BTreeMap;

use frnsc_esedb::EseDb;
use frnsc_esedb::ese::log::EseLogSet;
use frnsc_esedb::ese::log::record::type_name;
use frnsc_esedb::ese::log::survey::survey;

fn print_counts(title: &str, counts: &BTreeMap<u8, u64>) {
    println!("{title}: {}", counts.values().sum::<u64>());
    for (&kind, count) in counts {
        println!("  {:<28} {count}", type_name(kind));
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let (Some(database), Some(logs)) = (args.next(), args.next()) else {
        eprintln!("Usage: log_survey <path/to/db.dat> <log directory>");
        std::process::exit(2);
    };
    let db = EseDb::open(database)?;
    let Some(set) = EseLogSet::for_database(&db, logs)? else {
        println!("no log set with this database's log signature");
        return Ok(());
    };
    let survey = survey(&db, &set)?;
    println!(
        "generations: {} ({:?}..{:?})",
        survey.generations.len(),
        survey.generations.first(),
        survey.generations.last()
    );
    println!("required: {:?}", survey.required);
    println!("attached as: {:?}", survey.attached_as);
    print_counts("records", &survey.records);
    print_counts("own page records", &survey.own_records);
    println!("ended early: {:?}", survey.end);
    println!(
        "pages: {} checked, {} mismatched, {} untracked{}",
        survey.pages_checked,
        survey.pages_mismatched,
        survey.pages_untracked,
        if survey.truncated { " (truncated)" } else { "" }
    );
    println!("strict refusals: {:?}", survey.strict_refusals());
    Ok(())
}
