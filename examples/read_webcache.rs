//! Summarize a WebCache database, read through the logs beside it, and list its downloads.
//!
//! Usage: `cargo run --example read_webcache -- <directory holding WebCacheV01.dat>`
//!
//! The output is case data: keep it out of the repository.

use std::collections::BTreeMap;
use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};
use frnsc_esedb::webcache::WebCacheParserFactory;

const DIR: &str = "Users/u/AppData/Local/Microsoft/Windows/WebCache";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args()
        .nth(1)
        .ok_or("usage: read_webcache <directory holding WebCacheV01.dat>")?;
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

    let mut kinds: BTreeMap<String, [u64; 5]> = BTreeMap::new();
    for item in collect_run(WebCacheParserFactory::new().open(&ctx)?)? {
        let data = match item {
            Ok(data) => data,
            Err(e) => {
                println!("error: {e}");
                continue;
            }
        };
        let kind = data
            .field_as_str("webcache.kind")
            .unwrap_or("?")
            .to_string();
        let counts = kinds.entry(kind.clone()).or_default();
        let has = |field: &str| u64::from(data.field(field).is_some());
        counts[0] += 1;
        counts[1] += has("@timestamp");
        counts[2] += has("url.full") + has("url.domain");
        counts[3] += has("webcache.title");
        counts[4] += has("ese.log.deleted");
        if kind == "download" {
            let text = |field: &str| data.field_as_str(field).unwrap_or("-").to_string();
            println!(
                "download url={} path={} referrer={} mime={}",
                text("url.full"),
                text("file.path"),
                text("webcache.download.referrer"),
                text("webcache.download.mime_type"),
            );
        }
    }
    println!("kind: records, timed, with url, titled, deleted");
    for (kind, counts) in kinds {
        println!("{kind}: {counts:?}");
    }
    Ok(())
}
