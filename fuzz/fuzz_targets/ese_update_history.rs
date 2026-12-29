//! `cargo +nightly fuzz run ese_update_history`: a hostile `DataStore.edb` run through the update history
//! `ArtifactParserFactory` to the last record. No input may panic, hang or allocate without
//! bound: a timeout or an out-of-memory report from libFuzzer is a finding, like a crash.
//!
//! Seeds: `frnsc_esedb::fixtures::update_history` (see `AGENTS.md`), never a real one.
#![no_main]

use std::sync::Arc;

use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{collect_run, InMemoryVirtualFileSystem};
use frnsc_esedb::update_history::UpdateHistoryParserFactory;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let fs = InMemoryVirtualFileSystem::new().with_file(
        "Windows/SoftwareDistribution/DataStore/DataStore.edb",
        data.to_vec(),
    );
    let sources = TriageSources::builder()
        .vfs(Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("host", "fuzz");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = UpdateHistoryParserFactory::new();
    if !parser.can_parse(&ctx) {
        return;
    }
    if let Ok(run) = parser.open(&ctx) {
        let _ = collect_run(run);
    }
});
