//! Replay a log set over its database and write the pages out, to compare with Windows' recovery.
//!
//!     cargo run --example replay_logs -- <database> <log directory> [out database]

use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;

use frnsc_esedb::EseDb;
use frnsc_esedb::ese::log::EseLogSet;
use frnsc_esedb::ese::log::replay::{Event, Options, Outcome, replay};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let (Some(database), Some(logs)) = (args.first(), args.get(1)) else {
        return Err("usage: replay_logs <database> <log directory> [out database]".into());
    };
    let list = std::env::var_os("REPLAY_LIST").is_some();
    let db = EseDb::from_bytes(std::fs::read(database)?)?;
    let set = EseLogSet::discover(logs)?
        .into_iter()
        .next()
        .ok_or("no log set")?;
    let (mut changes, mut unverified, mut ends) = (0u64, 0u64, Vec::new());
    let result = replay(&db, &set, Options::default(), &mut |event| match event {
        Event::Change(change) => {
            if list {
                println!(
                    "{:?} {:?} file={} abandoned={} long_value={} key={:?}",
                    change.table,
                    change.kind,
                    change.in_file,
                    change.abandoned,
                    change.long_value,
                    change.key
                );
            }
            changes += 1;
            unverified += u64::from(!change.verified);
        }
        Event::End { outcome, .. } => ends.push(outcome),
        Event::Gap { at } => println!("reading stopped at {at:?}"),
    });
    println!(
        "changes: {changes} ({unverified} unverified), transactions: {}",
        ends.len()
    );
    for outcome in [Outcome::Committed, Outcome::RolledBack, Outcome::Unfinished] {
        println!(
            "  {outcome:?}: {}",
            ends.iter().filter(|&&o| o == outcome).count()
        );
    }
    let (replayed, report) = match result {
        Ok(done) => done,
        Err(error) => {
            println!("refused: {error}");
            std::process::exit(1);
        }
    };
    println!("{report:?}");
    if let Some(out) = args.get(2) {
        std::fs::copy(database, out)?;
        let mut file = std::fs::OpenOptions::new().write(true).open(out)?;
        let size = u64::from(replayed.header().page_size);
        if u64::from(report.last_page) > file.metadata()?.len() / size - 2 {
            file.set_len((u64::from(report.last_page) + 2) * size)?;
        }
        for &number in &report.pages_changed {
            // The header takes the first two pages; page N follows at (N + 1) pages in.
            file.seek(SeekFrom::Start((u64::from(number) + 1) * size))?;
            file.write_all(&replayed.page_bytes(number)?)?;
        }
    }
    Ok(())
}
