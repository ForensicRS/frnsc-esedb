//! `cargo +nightly fuzz run ese_log`: the files around an ESE database, each parsed from the same
//! hostile bytes: a transaction log (header, parameters, every sector, write frontier, residual
//! spans), a checkpoint and a flush map. No input may panic, hang or allocate without bound: a
//! timeout or an out-of-memory report from libFuzzer is a finding, like a crash.
//!
//! Seeds: synthetic logs and checkpoints (see `AGENTS.md`), never a real log set.
#![no_main]

use frnsc_esedb::ese::log::checkpoint::CheckpointFile;
use frnsc_esedb::ese::log::flushmap::FlushMap;
use frnsc_esedb::ese::log::probe_log_file;
use frnsc_esedb::LogFile;
use libfuzzer_sys::fuzz_target;

/// More sectors than any fuzz-sized log holds: a stream still going past this never ends.
const MAX_CALLS: usize = 1_000_000;

fuzz_target!(|data: &[u8]| {
    let _ = probe_log_file(data);
    if let Ok(log) = LogFile::from_bytes(data.to_vec()) {
        let header = log.header();
        let _ = log.params();
        let _ = log.header_checksum();
        let mut ended = false;
        let mut sectors = log.sectors();
        for _ in 0..MAX_CALLS {
            match sectors.next() {
                Some(Ok(sector)) => {
                    let _ = sector.classify(header);
                    let _ = sector.checksum_status();
                    let _ = sector.payload();
                }
                Some(Err(_)) => {}
                None => {
                    ended = true;
                    break;
                }
            }
        }
        assert!(
            ended,
            "the sector stream did not end after {MAX_CALLS} calls"
        );
        let _ = log.sector(1);
        let _ = log.write_frontier();
        let _ = log.residual_spans();
    }
    if let Ok(checkpoint) = CheckpointFile::from_buff(data) {
        let _ = checkpoint.resolve(512);
        let _ = checkpoint.resolve(4096);
    }
    if let Ok(flush_map) = FlushMap::from_buff(data) {
        let _ = flush_map.checksum_status();
    }
});
