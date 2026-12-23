//! `cargo +nightly fuzz run ese_log_records`: the record stream over one hostile log. The target
//! gives every segment its position and checksum first, or mutations would never get past them.
//! No input may panic, hang or allocate without bound.
//!
//! Seeds: synthetic logs (see `AGENTS.md`), never a real log set.
#![no_main]

use frnsc_esedb::LogFile;
use frnsc_esedb::ese::log::record::page_ref;
use frnsc_esedb::ese::log::stream::RecordStream;
use frnsc_esedb::fixtures::logs::seal;
use libfuzzer_sys::fuzz_target;

/// More records than any fuzz-sized log holds: a stream still going past this never ends.
const MAX_CALLS: usize = 1_000_000;

fuzz_target!(|data: &[u8]| {
    let mut data = data.to_vec();
    if let Some(generation) = data.get(4..8).and_then(|b| b.first_chunk()) {
        let generation = u32::from_le_bytes(*generation);
        for (segment, sector) in data.chunks_exact_mut(4096).skip(1).zip(1u16..) {
            seal(segment, generation, sector);
        }
    }
    let Ok(log) = LogFile::from_bytes(data) else {
        return;
    };
    let mut records = RecordStream::new(vec![log]);
    for _ in 0..MAX_CALLS {
        match records.next() {
            Some(Ok(record)) => {
                let _ = page_ref(&record.bytes);
            }
            Some(Err(_)) => {}
            None => return,
        }
    }
    panic!("the stream did not end");
});
