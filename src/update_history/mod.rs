//! Windows Update's history (`DataStore.edb`, table `tbHistory`): one record per update the
//! computer tried to apply.

pub mod parser;

pub use parser::{DEFINITION, PARSER_ID, UpdateHistoryParserFactory, locate_databases};

/// The table the history is in.
pub(crate) const HISTORY: &str = "tbHistory";

#[cfg(test)]
#[path = "tests.rs"]
mod tst;
