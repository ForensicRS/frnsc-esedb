//! Summarize a Windows Search database, read through the logs beside it.
//!
//! Usage: `cargo run --example read_search -- <directory holding Windows.edb>`
//!
//! The output is case data: keep it out of the repository.

use std::collections::BTreeMap;
use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};
use frnsc_esedb::search::WindowsSearchParserFactory;

const DIR: &str = "ProgramData/Microsoft/Search/Data/Applications/Windows";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args()
        .nth(1)
        .ok_or("usage: read_search <directory holding Windows.edb>")?;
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

    // kind: records, timed, with a path, with a summary, deleted
    let mut kinds: BTreeMap<String, [u64; 5]> = BTreeMap::new();
    let mut fields: BTreeMap<String, u64> = BTreeMap::new();
    for item in collect_run(WindowsSearchParserFactory::new().open(&ctx)?)? {
        let data = match item {
            Ok(data) => data,
            Err(e) => {
                println!("error: {e}");
                continue;
            }
        };
        let kind = data
            .field_as_str("search.record")
            .unwrap_or("?")
            .to_string();
        let counts = kinds.entry(kind).or_default();
        let has = |field: &str| u64::from(data.field(field).is_some());
        counts[0] += 1;
        counts[1] += has("@timestamp");
        counts[2] += has("file.path");
        counts[3] += has("search.summary");
        counts[4] += has("ese.log.deleted");
        for (name, _) in data.iter() {
            *fields.entry(name.to_string()).or_default() += 1;
        }
    }
    println!("record: records, timed, with path, with summary, deleted");
    for (kind, counts) in kinds {
        println!("{kind}: {counts:?}");
    }
    for (field, count) in fields {
        println!("{count} {field}");
    }
    Ok(())
}
