//! `cargo +nightly fuzz run ese_search`: a hostile `Windows.edb` run through the Windows Search
//! `ArtifactParserFactory` to the last record. No input may panic, hang or allocate without
//! bound: a timeout or an out-of-memory report from libFuzzer is a finding, like a crash.
//!
//! Seeds: `frnsc_esedb::fixtures::search` (see `AGENTS.md`), never a real one.
#![no_main]

use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{collect_run, InMemoryVirtualFileSystem};
use frnsc_esedb::search::WindowsSearchParserFactory;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let fs = InMemoryVirtualFileSystem::new().with_file(
        "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb",
        data.to_vec(),
    );
    let sources = TriageSources::builder()
        .vfs(Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("host", "fuzz");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = WindowsSearchParserFactory::new();
    if !parser.can_parse(&ctx) {
        return;
    }
    if let Ok(run) = parser.open(&ctx) {
        let _ = collect_run(run);
    }
});
