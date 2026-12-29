//! List a directory database's records, read through the logs beside it.
//!
//! Usage: `cargo run --example read_ntds -- <directory holding ntds.dit>`
//!
//! The output holds secrets and case data: keep it out of the repository.

use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};
use frnsc_esedb::ntds::NtdsParserFactory;

const DIR: &str = "Windows/NTDS";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args()
        .nth(1)
        .ok_or("usage: read_ntds <directory holding ntds.dit>")?;
    let mut fs = InMemoryVirtualFileSystem::new();
    for file in std::fs::read_dir(&dir)? {
        let file = file?;
        if file.file_type()?.is_file() {
            let name = file.file_name().to_string_lossy().into_owned();
            fs = fs.with_file(format!("{DIR}/{name}"), std::fs::read(file.path())?);
        }
    }
    let sources = TriageSources::builder()
        .vfs(Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("host", "example");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);

    for item in collect_run(NtdsParserFactory::new().open(&ctx)?)? {
        match item {
            Ok(data) => {
                println!("---");
                for (name, value) in data.iter() {
                    match value {
                        Field::Bytes(b) => println!("{name}: {} bytes", b.len()),
                        other => println!("{name}: {other:?}"),
                    }
                }
            }
            Err(e) => println!("error: {e}"),
        }
    }
    Ok(())
}
