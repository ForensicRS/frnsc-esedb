//! `cargo +nightly fuzz run ese_webcache`: a hostile `WebCacheV01.dat` run through the WebCache
//! `ArtifactParserFactory` to the last record, and the same bytes through the decoders of its
//! blobs. No input may panic, hang or allocate without bound: a timeout or an out-of-memory
//! report from libFuzzer is a finding, like a crash.
//!
//! Seeds: `frnsc_esedb::fixtures::webcache` (see `AGENTS.md`), never a real one.
#![no_main]

use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{collect_run, InMemoryVirtualFileSystem};
use frnsc_esedb::webcache::{self, WebCacheParserFactory};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = webcache::download(data);
    let _ = webcache::page_title(data);
    let _ = webcache::http_headers(data);
    let _ = webcache::parse_url(&String::from_utf8_lossy(data));

    let fs = InMemoryVirtualFileSystem::new().with_file(
        "Users/a/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat",
        data.to_vec(),
    );
    let sources = TriageSources::builder()
        .vfs(Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("host", "fuzz");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = WebCacheParserFactory::new();
    if !parser.can_parse(&ctx) {
        return;
    }
    if let Ok(run) = parser.open(&ctx) {
        let _ = collect_run(run);
    }
});
