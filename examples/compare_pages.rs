//! Lists where two copies of a database differ, page by page.
//!
//!     cargo run --release --example compare_pages -- <a.edb> <b.edb>
//!
//! Exits 0 when the pages are equal, 1 when they differ.

use std::collections::BTreeMap;

use frnsc_esedb::ese::compare::{Difference, Side, compare};

fn kind(difference: &Difference) -> &'static str {
    match difference {
        Difference::OnlyIn(Side::A, _) => "only in the first",
        Difference::OnlyIn(Side::B, _) => "only in the second",
        Difference::Unreadable(..) => "unreadable",
        Difference::TagCount(..) => "tag count",
        Difference::Tag(..) => "tag",
        Difference::Links(_) => "neighbours",
        Difference::Dbtime(..) => "dbtime",
        Difference::Flags(..) => "page flags",
        Difference::Owner(..) => "owning tree",
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [a, b] = args.as_slice() else {
        eprintln!("usage: compare_pages <a.edb> <b.edb>");
        std::process::exit(2);
    };
    // Whole files in memory: this is a development aid for test databases.
    let differences = compare(&std::fs::read(a)?, &std::fs::read(b)?)?;
    let mut counts = BTreeMap::new();
    for difference in &differences {
        *counts.entry(kind(difference)).or_insert(0usize) += 1;
    }
    println!("{} differences", differences.len());
    for (kind, count) in counts {
        println!("{count:>8}  {kind}");
    }
    for difference in differences.iter().take(50) {
        println!("{difference:?}");
    }
    if !differences.is_empty() {
        std::process::exit(1);
    }
    Ok(())
}
