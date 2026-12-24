pub mod catalog;
pub mod checksum;
pub mod column;
#[doc(hidden)]
pub mod compare;
#[cfg(test)]
mod compat_tests;
pub mod compression;
pub mod coverage;
pub mod db;
pub mod forensic_db;
pub mod format;
pub mod header;
pub mod lgpos;
pub mod log;
#[cfg(test)]
mod long_value_tests;
#[cfg(test)]
mod loss_tests;
pub mod lv;
#[cfg(test)]
mod memory_tests;
pub mod page;
pub mod reader;
pub mod recovery;
pub mod remnants;
#[cfg(test)]
mod shape_tests;
pub mod signature;
pub mod tag;
pub mod time;
pub mod tree;

#[cfg(test)]
pub mod tst;

/// How much a file of `input_len` bytes may make the reader hold or hand out, for the things
/// that could otherwise grow without regard to it: decompressed long values, long-value stores
/// kept between scans, and long or decompressed values copied into rows. Small files get a floor.
pub(crate) fn budget(input_len: usize) -> u64 {
    (input_len as u64).saturating_mul(8).max(4 << 20)
}
