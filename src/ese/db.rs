//! High-level entry point for reading ESE databases.
//!
//! # Example
//!
//! ```rust,no_run
//! use frnsc_esedb::ese::db::EseDb;
//!
//! let db = EseDb::open("path/to/file.mdb").unwrap();
//! for name in db.table_names() {
//!     println!("{name}");
//! }
//! if let Ok(table) = db.table("CLIENTS") {
//!     for row in table.iter_rows() {
//!         if let Some(v) = row.get("Address") {
//!             println!("{v}");
//!         }
//!     }
//! }
//! ```

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use forensic_rs::err::{ForensicError, ForensicResult};
use forensic_rs::traits::db::IncompleteScan;
use forensic_rs::utils::time::ForensicTimestamp;

use crate::ese::{
    catalog::{Catalog, TableDef},
    column::{ColumnDef, OwnedColumnValue, TableSchema, Tally},
    header::Header,
    lv::LongValueStore,
    page::entries::PageEntry,
    reader::{FileReader, PageReader, SliceReader},
    tree::{self, TreeStats, TreeWalker},
};

/// An open ESE database.  Holds a page reader, parsed header, and catalog.
///
/// `Send + Sync`: `forensic_rs::traits::db::ForensicDb` requires it, since a
/// mounted database is cached and shared across parallel pipeline workers.
/// `PageReader` implementations are `Send + Sync` (see `reader.rs`), `Header`/
/// `Catalog` are plain data, and `lv_cache` is an `RwLock`, so `EseDb` gets
/// this for free.
pub struct EseDb {
    reader: Arc<dyn PageReader>,
    pub(crate) header: Header,
    pub(crate) catalog: Catalog,
    /// Long-value B-trees, memoized per LV root page. Without this, every
    /// `iter_rows()` call on a table with long text/binary columns re-walked
    /// the entire LV B-tree from scratch.
    lv_cache: RwLock<HashMap<u32, Arc<LongValueStore>>>,
    /// The name of the file it was read from, when known.
    file_name: Option<String>,
}

impl EseDb {
    /// Open an ESE database file from disk and parse its header and catalog.
    ///
    /// Pages are read on demand — the entire file is never loaded into memory.
    pub fn open(path: impl AsRef<Path>) -> ForensicResult<Self> {
        let reader = FileReader::open(path.as_ref())
            .map_err(|e| ForensicError::io_error_with_source(e, "Cannot open ESE file"))?;
        let db = Self::from_reader(Box::new(reader))?;
        Ok(match path.as_ref().file_name() {
            Some(name) => db.with_file_name(name.to_string_lossy()),
            None => db,
        })
    }

    /// Says which file the database was read from. Log replay then asks the logs to attach that
    /// name, since copies of a database keep its signature. [`Self::open`] says it itself.
    pub fn with_file_name(mut self, name: impl Into<String>) -> Self {
        self.file_name = Some(name.into());
        self
    }

    pub fn file_name(&self) -> Option<&str> {
        self.file_name.as_deref()
    }

    /// Parse an ESE database from an in-memory byte vector.
    pub fn from_bytes(data: Vec<u8>) -> ForensicResult<Self> {
        Self::from_reader(Box::new(SliceReader::new(data)))
    }

    /// Parse an ESE database from an already-open `forensic_rs` `VirtualFile`
    /// (used by [`crate::ese::format::EseFormatFactory`]).
    pub fn from_virtual_file(
        file: Box<dyn forensic_rs::traits::vfs::VirtualFile>,
    ) -> ForensicResult<Self> {
        Self::from_reader(Box::new(crate::ese::reader::VirtualFileReader::new(file)?))
    }

    /// Shared constructor: parse the header (from the first
    /// `min(4096, total_size)` bytes — enough for the fixed-size header
    /// struct without reading the whole file) and the catalog, then wrap
    /// them with the given page reader.
    pub(crate) fn from_reader(reader: Box<dyn PageReader>) -> ForensicResult<Self> {
        Self::from_shared(Arc::from(reader))
    }

    /// [`Self::from_reader`] over a reader that another database may also be reading.
    pub(crate) fn from_shared(reader: Arc<dyn PageReader>) -> ForensicResult<Self> {
        let header = {
            let buf = reader.read_page(0, 4096.min(reader.total_size()))?;
            Header::from_buff(&buf)?
        };
        let catalog = Catalog::from_db(reader.as_ref(), &header)?;
        Ok(Self {
            file_name: None,
            reader,
            header,
            catalog,
            lv_cache: RwLock::new(HashMap::new()),
        })
    }

    /// Reference to the parsed file header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Reference to the parsed catalog.
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// The underlying page reader. Crate-internal: lets sibling modules
    /// (currently [`crate::ese::recovery`]) drive their own B-tree walks
    /// with [`crate::ese::tree::TreeWalker`] the same way [`RowIter`] does,
    /// without duplicating `EseDb`'s construction logic.
    pub(crate) fn reader(&self) -> &dyn PageReader {
        self.reader.as_ref()
    }

    /// The reader itself, for a database built over this one's pages.
    pub(crate) fn shared_reader(&self) -> Arc<dyn PageReader> {
        Arc::clone(&self.reader)
    }

    /// The dbtime a page was last written with, or `None` if the file has no such page.
    pub(crate) fn page_dbtime(&self, pgno: u32) -> Option<u64> {
        let offset = self.header.page_to_file_offset(u64::from(pgno)).ok()?;
        let head = self.reader.read_page(offset as usize, 16).ok()?;
        Some(u64::from_le_bytes(*head.get(8..)?.first_chunk()?))
    }

    /// Page `number` as this database reads it. For comparing a replayed database with another.
    #[doc(hidden)]
    pub fn page_bytes(&self, number: u32) -> ForensicResult<Cow<'_, [u8]>> {
        let offset = self.header.page_to_file_offset(u64::from(number))?;
        self.reader
            .read_page(offset as usize, self.header.page_size as usize)
    }

    /// Names of all user tables found in the catalog.
    pub fn table_names(&self) -> Vec<&str> {
        self.catalog
            .tables
            .iter()
            .map(|t| t.name.as_str())
            .collect()
    }

    /// Get a table by name (case-insensitive).
    pub fn table(&self, name: &str) -> ForensicResult<Table<'_>> {
        let def = self.catalog.table(name).ok_or_else(|| {
            ForensicError::missing_data("table", "table not found in ESE database".into())
        })?;
        Ok(Table { db: self, def })
    }

    /// Row cursor for `name`, bound to the database's own lifetime rather
    /// than to any intermediate `Table` handle — this is what lets
    /// `SrumDatabase`'s per-table accessors (and any `Box<dyn ForensicRows>`
    /// caller) return just a cursor.
    pub fn rows(&self, name: &str) -> ForensicResult<RowIter<'_>> {
        Ok(self.table(name)?.iter_rows())
    }

    /// Rows for `table` still addressable via the page tag array but marked
    /// deleted (`TAG_DEFUNCT`). See [`crate::ese::recovery`] for the scope
    /// and soundness policy, and [`Self::recovered_slack_rows`] for the
    /// second (riskier) recovery source.
    pub fn recovered_rows(
        &self,
        table: &str,
    ) -> ForensicResult<(
        Vec<crate::ese::recovery::RecoveredRow>,
        crate::ese::recovery::RecoveryStats,
    )> {
        crate::ese::recovery::defunct::recover_defunct_rows(self, table)
    }

    /// Candidate rows for `table` found in live pages' unallocated slack
    /// (the region between a page's used data and its tag array). See
    /// [`crate::ese::recovery::slack`] for why this source applies a
    /// stricter admission bar than [`Self::recovered_rows`].
    pub fn recovered_slack_rows(
        &self,
        table: &str,
    ) -> ForensicResult<(
        Vec<crate::ese::recovery::RecoveredRow>,
        crate::ese::recovery::RecoveryStats,
    )> {
        crate::ese::recovery::slack::recover_slack_rows(self, table)
    }

    /// Group `table`'s live and recovered rows by `key_columns`, so every
    /// version of "the same" logical row (current, deleted, slack-carved)
    /// is visible together, with disagreement surfaced rather than
    /// resolved. See [`crate::ese::recovery::history`] for why the key is
    /// caller-supplied rather than auto-detected, and for the scan
    /// diagnostics and per-source skip counts the returned report carries
    /// alongside the groupings themselves.
    pub fn row_history(
        &self,
        table: &str,
        key_columns: &[&str],
    ) -> ForensicResult<crate::ese::recovery::history::RowHistoryReport> {
        crate::ese::recovery::history::row_history(self, table, key_columns)
    }

    /// The row of `rows`' table at `(page, tag)`, as that cursor decodes it.
    pub(crate) fn row_at(&self, rows: &RowIter<'_>, page: u32, tag: u16) -> Option<Row> {
        let offset = self.header.page_to_file_offset(u64::from(page)).ok()?;
        let bytes = self
            .reader
            .read_page(
                usize::try_from(offset).ok()?,
                self.header.page_size as usize,
            )
            .ok()?;
        let parsed = crate::ese::page::Page::new(bytes, page, &self.header).ok()?;
        let entry = crate::ese::page::leaf::LeafPageEntry::new(usize::from(tag), &parsed).ok()?;
        let PageEntry::TableValue(value) = &entry.data else {
            return None;
        };
        let mut tally = Tally {
            unread: Vec::new(),
            lost: 0,
            left: crate::ese::budget(self.reader.total_size()),
        };
        Some(RowIter::decode_tv(
            &rows.schema,
            rows.lv_store.as_deref(),
            value,
            &mut tally,
            &rows.columns,
        ))
    }

    /// Damage to the catalog: entries or pages that could not be read, so whole tables or
    /// columns may be missing.
    pub fn catalog_incomplete(&self) -> Option<IncompleteScan> {
        self.catalog.damage
    }

    /// Look up (or build and cache) the long-value store rooted at `lv_page`.
    /// The error a parser reports for a database that needs its transaction logs, which this
    /// reader does not replay.
    pub(crate) fn unreplayed_logs(
        &self,
        artifact: &'static str,
        path: &str,
    ) -> Option<ForensicError> {
        self.header.requires_log_replay().then(|| {
            ForensicError::invalid_format(
                artifact,
                format!(
                    "{path}: the database was not cleanly shut down and its transaction logs are \
                     not replayed: what only they hold is not in these records"
                ),
            )
        })
    }

    fn long_values(&self, lv_page: u32) -> Option<Arc<LongValueStore>> {
        if let Some(store) = self
            .lv_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&lv_page)
        {
            return Some(store.clone());
        }
        let store = match LongValueStore::from_db(self.reader.as_ref(), &self.header, lv_page) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                forensic_rs::warn!(
                    "ESE: long-value tree at page {lv_page} unreadable ({e}); LongText/LongBinary columns for this table will be NULL"
                );
                // Empty, not absent: an id must still be taken for an id, and counted as lost.
                return Some(Arc::new(LongValueStore::empty(crate::ese::budget(
                    self.reader.total_size(),
                ))));
            }
        };
        let mut cache = self.lv_cache.write().unwrap_or_else(|e| e.into_inner());
        // Kept only within the budget: tables beyond it rebuild theirs when scanned.
        let held: u64 = cache.values().map(|s| s.held()).sum();
        if held + store.held() <= store.budget() {
            cache.insert(lv_page, store.clone());
        }
        Some(store)
    }

    #[cfg(test)]
    pub(crate) fn lv_cached_bytes(&self) -> u64 {
        let cache = self.lv_cache.read().unwrap_or_else(|e| e.into_inner());
        cache.values().map(|s| s.held()).sum()
    }
}

// ─── Table ───────────────────────────────────────────────────────────────────

/// A handle to one table within an [`EseDb`].
pub struct Table<'db> {
    db: &'db EseDb,
    def: &'db TableDef,
}

impl<'db> Table<'db> {
    /// The table name.
    pub fn name(&self) -> &str {
        &self.def.name
    }

    /// Column definitions for this table.
    pub fn columns(&self) -> &'db [ColumnDef] {
        &self.def.columns
    }

    /// `forensic_rs`-shaped column definitions, precomputed in
    /// `Catalog::from_db` and index-aligned with [`Table::columns`].
    pub(crate) fn forensic_columns(&self) -> &'db [forensic_rs::traits::db::ForensicColumnDef] {
        &self.def.forensic_columns
    }

    /// Iterate over all rows in this table.
    ///
    /// Long-value columns (LongText, LongBinary) are automatically resolved
    /// from the table's LV B-tree when one exists (cached across calls — see
    /// `EseDb`'s internal long-value cache).
    ///
    /// The returned [`RowIter`] borrows from the underlying [`EseDb`] (`'db`),
    /// not from this `Table` handle, so the iterator remains valid even after
    /// the `Table` value is dropped.
    pub fn iter_rows(&self) -> RowIter<'db> {
        let lv_store = self
            .def
            .lv_fdp_page
            .and_then(|lv_page| self.db.long_values(lv_page));
        let schema = self.def.schema();
        let columns = Columns::of(&schema);
        RowIter {
            db: self.db,
            schema,
            columns,
            lv_store,
            walker: TreeWalker::new(self.def.fdp_page),
            pending: Vec::new(),
            current_locus: None,
            tally: Tally {
                unread: Vec::new(),
                lost: 0,
                left: crate::ese::budget(self.db.reader.total_size()),
            },
            rejected: 0,
        }
    }
}

// ─── RowIter ─────────────────────────────────────────────────────────────────

/// Iterator that traverses a table's B-tree and yields decoded [`Row`]s.
///
/// Cycle-safe: driven by [`TreeWalker`], which tracks visited page numbers
/// directly rather than bounding recursion depth, so a branch page that
/// (accidentally or adversarially) points back at an already-visited page
/// terminates instead of looping.
pub struct RowIter<'db> {
    db: &'db EseDb,
    schema: TableSchema,
    lv_store: Option<Arc<LongValueStore>>,
    walker: TreeWalker,
    /// Rows decoded from the current leaf page, waiting to be yielded, each
    /// with the `(page, tag)` it was decoded from.
    pending: Vec<(Row, u32, u16)>,
    /// `(page, tag)` of the row most recently returned by `next()`.
    current_locus: Option<(u32, u16)>,
    /// The column names every row shares.
    columns: Arc<Columns>,
    /// Values this scan could not return, and the bytes it may still copy into rows.
    tally: Tally,
    /// Rows the caller could not use. See [`Self::reject`].
    rejected: u64,
}

impl<'db> Iterator for RowIter<'db> {
    type Item = Row;

    fn next(&mut self) -> Option<Row> {
        loop {
            // Yield any buffered rows first.
            if let Some((row, page, tag)) = self.pending.pop() {
                self.current_locus = Some((page, tag));
                return Some(row);
            }

            let page = self
                .walker
                .next_page(self.db.reader.as_ref(), &self.db.header)?;
            let page_number = page.page_number;
            match page.process_page() {
                Ok(tree) => {
                    self.walker.push_children(&tree);
                    self.walker.record_entries(&page, &tree);
                    self.process_tree_page(&tree, page_number);
                }
                Err(e) => {
                    forensic_rs::debug!("ESE: cannot process page {}: {e}", page.page_number);
                    self.walker.record_unparsable();
                }
            }
        }
    }
}

impl<'db> RowIter<'db> {
    /// Diagnostic counters for this cursor's traversal so far (pages skipped
    /// as unreadable/invalid/revisited/unparsable).
    pub fn stats(&self) -> TreeStats {
        self.walker.stats()
    }

    /// What this walk has lost so far: pages and entries of the table's tree, of its
    /// long-value tree, and long values that are missing or not whole. Ask after the last row.
    pub fn incomplete_scan(&self) -> Option<IncompleteScan> {
        let lv = self.lv_store.as_ref().map(|s| s.damage());
        let lv_lost = lv.and_then(|d| d.incomplete(0)).map_or(0, |n| n.skipped);
        self.walker
            .stats()
            .incomplete(self.tally.lost + lv_lost + self.rejected)
    }

    /// Count a row this cursor returned that the caller had to drop, so the note includes it.
    pub(crate) fn reject(&mut self) {
        self.rejected += 1;
    }

    /// The page of the row most recently returned.
    pub(crate) fn current_page(&self) -> Option<u32> {
        self.current_locus.map(|(page, _)| page)
    }

    /// `(page, tag)` the row most recently returned by `next()` was decoded
    /// from — the address a `Locus::Record` needs. `None` before the first
    /// `next()`.
    pub fn current_locus(&self) -> Option<(u32, u16)> {
        self.current_locus
    }

    fn decode_tv(
        schema: &TableSchema,
        lv_store: Option<&LongValueStore>,
        tv: &crate::ese::page::entries::table_value::TableValueEntry<'_>,
        tally: &mut Tally,
        columns: &Arc<Columns>,
    ) -> Row {
        let values = schema
            .decode_values(tv, lv_store, tally)
            .into_iter()
            .map(Into::into)
            .collect();
        Row::shared(columns.clone(), values).with_unread(std::mem::take(&mut tally.unread))
    }

    fn process_tree_page(&mut self, tree: &crate::ese::page::TreePage<'_>, page_number: u32) {
        // Leaf entries decode in reverse so `pending.pop()` yields them in
        // forward (on-disk) order.
        let mut decoded = Vec::new();
        tree::for_each_leaf_page_entry(tree, |entry| {
            // Defunct-tagged entries are deleted rows the engine has not yet
            // reclaimed. `leaf_entries()` still decodes them (the recovery
            // sources need exactly these), but ordinary iteration must be an
            // allocated-only view: yielding them here would let a
            // `ForensicRows` cursor report `allocated() == true` for a
            // deleted row, which grades it as trustworthy as a live read.
            // Reach them through `EseDb::as_recovery()` instead.
            if entry.defunct {
                return;
            }
            if let PageEntry::TableValue(tv) = &entry.data {
                decoded.push((
                    Self::decode_tv(
                        &self.schema,
                        self.lv_store.as_deref(),
                        tv,
                        &mut self.tally,
                        &self.columns,
                    ),
                    page_number,
                    entry.tag_index,
                ));
            }
        });
        decoded.reverse();
        self.pending.extend(decoded);
    }
}

// ─── Row ─────────────────────────────────────────────────────────────────────

/// The column names of a row and where each is, shared by the rows of one scan.
#[derive(Debug)]
pub(crate) struct Columns {
    names: Vec<String>,
    /// Maps lowercased column name → index into `names` and a row's values.
    index: HashMap<String, usize>,
}

impl Columns {
    pub(crate) fn of(schema: &TableSchema) -> Arc<Self> {
        Arc::new(Self::new(
            schema.columns.iter().map(|c| c.name.clone()).collect(),
        ))
    }

    fn new(names: Vec<String>) -> Self {
        let index = names
            .iter()
            .enumerate()
            .map(|(i, name)| (name.to_lowercase(), i))
            .collect();
        Columns { names, index }
    }
}

/// A single decoded table row with owned column values.
///
/// Column values are stored in insertion order (matching the schema) and indexed
/// by lowercased column name for O(1) case-insensitive lookups.
#[derive(Debug, Clone)]
pub struct Row {
    columns: Arc<Columns>,
    values: Vec<OwnedColumnValue>,
    /// See [`Row::not_read`].
    unread: Vec<usize>,
}

impl Row {
    /// A row whose names are shared with the others of its scan.
    pub(crate) fn shared(columns: Arc<Columns>, values: Vec<OwnedColumnValue>) -> Self {
        Row {
            columns,
            values,
            unread: Vec::new(),
        }
    }

    pub(crate) fn with_unread(mut self, unread: Vec<usize>) -> Self {
        self.unread = unread;
        self
    }

    /// The columns whose value could not be read, or not whole. A NULL in any other column is
    /// the one the record stores.
    pub fn not_read(&self) -> impl Iterator<Item = &str> {
        self.unread.iter().filter_map(|&i| self.column_name(i))
    }

    /// Build a `Row` from an ordered list of `(name, value)` pairs.
    #[cfg(test)]
    pub(crate) fn from_pairs(pairs: Vec<(String, OwnedColumnValue)>) -> Self {
        let (names, values) = pairs.into_iter().unzip();
        Row {
            columns: Arc::new(Columns::new(names)),
            values,
            unread: Vec::new(),
        }
    }

    /// Look up a column value by name (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&OwnedColumnValue> {
        self.columns
            .index
            .get(&name.to_lowercase())
            .map(|&i| &self.values[i])
    }

    /// Number of columns in this row.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` if the row has no columns.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Iterate over `(column_name, value)` pairs in schema order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &OwnedColumnValue)> {
        self.columns
            .names
            .iter()
            .zip(self.values.iter())
            .map(|(n, v)| (n.as_str(), v))
    }

    /// Look up a column value by position (0-based, schema order).
    pub fn get_by_index(&self, i: usize) -> Option<&OwnedColumnValue> {
        self.values.get(i)
    }

    /// Return the column name at the given position.
    pub fn column_name(&self, i: usize) -> Option<&str> {
        self.columns.names.get(i).map(|s| s.as_str())
    }

    // ── Typed accessors ──────────────────────────────────────────────────────

    /// Get a text column's decoded string value (case-insensitive lookup).
    ///
    /// Returns `Some` for `Text` and `LongText` variants; returns `None` for
    /// all other types or if the column is absent.
    pub fn get_str(&self, name: &str) -> Option<String> {
        self.get(name).and_then(|v| v.as_string())
    }

    /// Get a column as `i64`, coercing from any integer type (case-insensitive).
    pub fn get_i64(&self, name: &str) -> Option<i64> {
        self.get(name).and_then(|v| v.as_i64())
    }

    /// Get a column as `f64`, coercing from float types (case-insensitive).
    pub fn get_f64(&self, name: &str) -> Option<f64> {
        self.get(name).and_then(|v| v.as_f64())
    }

    /// Get raw bytes from a `Binary` or `LongBinary` column (case-insensitive).
    pub fn get_bytes(&self, name: &str) -> Option<&[u8]> {
        self.get(name).and_then(|v| v.as_bytes())
    }

    /// Get a boolean value from a `Bit` column (case-insensitive).
    pub fn get_bool(&self, name: &str) -> Option<bool> {
        self.get(name).and_then(|v| v.as_bool())
    }

    /// Get a `ForensicTimestamp` from a `DateTime` column (case-insensitive).
    pub fn get_datetime(&self, name: &str) -> Option<ForensicTimestamp> {
        self.get(name).and_then(|v| v.as_datetime())
    }

    /// Get a 16-byte GUID from a `GUID` column (case-insensitive).
    pub fn get_guid(&self, name: &str) -> Option<[u8; 16]> {
        self.get(name).and_then(|v| v.as_guid())
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::tst::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn esedb_is_send_sync() {
        assert_send_sync::<EseDb>();
    }

    #[test]
    fn esedb_from_system_identity() {
        let Some((data, _)) = get_mdb_and_header() else {
            return;
        };
        let db = EseDb::from_bytes(data).expect("EseDb::from_bytes should succeed");
        let names = db.table_names();
        assert!(!names.is_empty(), "expected at least one table");
        for name in &names {
            let table = db
                .table(name)
                .expect("table() should find table from table_names()");
            assert_eq!(*name, table.name());
        }
        assert!(db.table("does-not-exist-anywhere").is_err());
    }

    #[test]
    fn esedb_iterate_ual_clients() {
        let Some((data, _)) = get_mdb_and_header_ual() else {
            return;
        };
        let db = EseDb::from_bytes(data).expect("EseDb::from_bytes should succeed for UAL");
        let names = db.table_names();
        assert!(!names.is_empty());
        // Iterate the first table to confirm the iterator works without panic.
        let first = db.table(names[0]).expect("first table should exist");
        let rows: Vec<Row> = first.iter_rows().take(10).collect();
        // We just need the iterator to not panic; a table may be empty.
        let _ = rows;
    }

    #[test]
    fn long_value_store_is_cached_across_iter_rows_calls() {
        let Some(bytes) = get_srum_bytes() else {
            return;
        };
        let db = EseDb::from_bytes(bytes).expect("SRUDB.dat should parse");
        // Find any table with an LV tree.
        let Some(def) = db.catalog.tables.iter().find(|t| t.lv_fdp_page.is_some()) else {
            return;
        };
        let lv_page = def.lv_fdp_page.unwrap();
        assert!(db.lv_cache.read().unwrap().is_empty());
        let table = db.table(&def.name).unwrap();
        let _ = table.iter_rows().count();
        assert!(db.lv_cache.read().unwrap().contains_key(&lv_page));
        let cached = db.lv_cache.read().unwrap().get(&lv_page).unwrap().clone();
        let _ = table.iter_rows().count();
        // Second call must reuse the same Arc, not rebuild.
        assert!(Arc::ptr_eq(
            &cached,
            db.lv_cache.read().unwrap().get(&lv_page).unwrap()
        ));
    }
}
