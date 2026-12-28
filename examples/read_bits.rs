//! List a BITS queue's records, read through the logs beside it.
//!
//! Usage: `cargo run --example read_bits -- <directory holding qmgr.db>`
//!
//! The output is case data: keep it out of the repository.

use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};
use frnsc_esedb::bits::BitsParserFactory;

const DIR: &str = "ProgramData/Microsoft/Network/Downloader";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args()
        .nth(1)
        .ok_or("usage: read_bits <directory holding qmgr.db>")?;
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

    for item in collect_run(BitsParserFactory::new().open(&ctx)?)? {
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
