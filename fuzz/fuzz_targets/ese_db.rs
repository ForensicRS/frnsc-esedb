//! `cargo +nightly fuzz run ese_db`: a hostile ESE database opened from bytes, its catalog walked,
//! and every table read to the end through the public API: the native row iterator (data tree,
//! long-value tree, tagged columns), the forensic-rs `ForensicDb` cursor, and both recovery
//! sources. No input may panic, hang or allocate without bound: a timeout or an out-of-memory
//! report from libFuzzer is a finding, like a crash.
//!
//! Seeds: the synthetic databases of `frnsc_esedb::fixtures` (see `AGENTS.md`), never a real one.
#![no_main]

use std::ops::ControlFlow;

use forensic_rs::prelude::testing::InMemoryVirtualFileSystem;
use forensic_rs::prelude::*;
use forensic_rs::traits::db::ForensicDb;
use frnsc_esedb::EseDb;
use frnsc_esedb::ese::remnants::{Options, json::line, scan_table};
use libfuzzer_sys::fuzz_target;

/// More `next()` calls than any fuzz-sized database holds rows: a stream still going past this
/// never ends.
const MAX_CALLS: usize = 1_000_000;
/// Tables read per input.
const MAX_TABLES: usize = 64;

fuzz_target!(|data: &[u8]| {
    // The on-demand reader over a `VirtualFile`: open and catalog only.
    let fs = InMemoryVirtualFileSystem::new().with_file("db", data.to_vec());
    if let Ok(file) = fs.open(FPath::new("db")) {
        if let Ok(db) = EseDb::from_virtual_file(file) {
            let _ = db.table_names();
        }
    }

    let Ok(db) = EseDb::from_bytes(data.to_vec()) else {
        return;
    };
    let _ = db.header();
    let names: Vec<String> = db.table_names().into_iter().map(str::to_owned).collect();
    for name in names.iter().take(MAX_TABLES) {
        let Ok(table) = db.table(name) else {
            continue;
        };
        let columns: Vec<String> = table.columns().iter().map(|c| c.name.clone()).collect();
        // The native iterator: every row, every column value.
        let mut rows = table.iter_rows();
        let mut ended = false;
        for _ in 0..MAX_CALLS {
            match rows.next() {
                Some(row) => {
                    for (_, value) in row.iter() {
                        std::hint::black_box(value);
                    }
                }
                None => {
                    ended = true;
                    break;
                }
            }
        }
        assert!(
            ended,
            "the row stream of {name} did not end after {MAX_CALLS} calls"
        );
        let _ = rows.stats();

        // The forensic-rs cursor: every row, every column read by index.
        if let Ok(table) = ForensicDb::table(&db, name) {
            if let Ok(mut cursor) = table.iter_rows() {
                drain(cursor.as_mut(), name);
            }
        }
        // Both recovery sources, and the history that groups them with the live rows.
        if let Some(recovery) = db.as_recovery() {
            if let Ok(mut rows) = recovery.recovered_rows(name) {
                drain(rows.as_mut(), name);
            }
            if let Ok(mut rows) = recovery.slack_rows(name) {
                drain(rows.as_mut(), name);
            }
        }
        if let Some(first) = columns.first() {
            let _ = db.row_history(name, &[first.as_str()]);
            let key = [first.as_str()];
            let options = Options {
                key: &key,
                max_index_bytes: 1 << 20,
                ..Options::default()
            };
            let _ = scan_table(&db, name, &options, &mut |record| {
                std::hint::black_box(line("db", &record));
                ControlFlow::Continue(())
            });
        }
        std::hint::black_box(frnsc_esedb::ese::coverage::parser_of(&db, name));
    }
});

fn drain(rows: &mut dyn ForensicRows, name: &str) {
    let count = rows.column_count();
    for _ in 0..MAX_CALLS {
        match rows.next() {
            Ok(true) => {
                for i in 0..count {
                    let _ = rows.read_ref(i);
                }
                let _ = rows.locus();
            }
            Ok(false) | Err(_) => return,
        }
    }
    panic!("the cursor over {name} did not end after {MAX_CALLS} calls");
}
