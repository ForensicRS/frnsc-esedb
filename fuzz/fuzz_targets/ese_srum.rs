//! `cargo +nightly fuzz run ese_srum`: a hostile `SRUDB.dat` opened from bytes and every SRUM
//! table read to the end, one by one and through the cross-table timeline. No input may panic,
//! hang or allocate without bound: a timeout or an out-of-memory report from libFuzzer is a
//! finding, like a crash.
//!
//! Seeds: `frnsc_esedb::fixtures::srum::srum_database()` (see `AGENTS.md`), never a real one.
#![no_main]

use frnsc_esedb::srum::SrumDatabase;
use frnsc_esedb::EseDb;
use libfuzzer_sys::fuzz_target;

/// More items than any fuzz-sized database holds: a stream still going past this never ends.
const MAX_CALLS: usize = 1_000_000;

fn drain<I: Iterator>(iter: I, what: &str) {
    let mut iter = iter;
    for _ in 0..MAX_CALLS {
        match iter.next() {
            Some(item) => {
                std::hint::black_box(item);
            }
            None => return,
        }
    }
    panic!("{what} did not end after {MAX_CALLS} calls");
}

fuzz_target!(|data: &[u8]| {
    let Ok(db) = EseDb::from_bytes(data.to_vec()) else {
        return;
    };
    let Ok(srum) = SrumDatabase::from_db(db) else {
        return;
    };
    if let Ok(it) = srum.app_resource_usage() {
        drain(it, "app_resource_usage");
    }
    if let Ok(it) = srum.app_timeline() {
        drain(it, "app_timeline");
    }
    if let Ok(it) = srum.network_usage() {
        drain(it, "network_usage");
    }
    if let Ok(it) = srum.network_connectivity() {
        drain(it, "network_connectivity");
    }
    if let Ok(it) = srum.energy_usage() {
        drain(it, "energy_usage");
    }
    if let Ok(it) = srum.energy_usage_lt() {
        drain(it, "energy_usage_lt");
    }
    if let Ok(it) = srum.energy_estimation() {
        drain(it, "energy_estimation");
    }
    if let Ok(it) = srum.vfu() {
        drain(it, "vfu");
    }
    if let Ok(it) = srum.push_notifications() {
        drain(it, "push_notifications");
    }
    let timeline = srum.timeline().with_all().iter();
    if let Ok(it) = timeline {
        drain(it, "timeline");
    }
});
