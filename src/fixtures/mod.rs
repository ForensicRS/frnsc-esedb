//! Synthetic ESE databases, built byte by byte from the on-disk layout this crate parses.
//!
//! Hidden from docs and not part of the stable API. Modelled on `frnsc-ntfs::fixtures`: every
//! structure is assembled from the documented layout, never copied out of a real case.
//!
//! # Why this exists
//!
//! [`crate::srum::SrumDatabase`] is built from a concrete [`crate::EseDb`], so there is no test
//! double to inject — the only way to give [`crate::srum::SrumParserFactory`] a database that
//! actually yields events is to hand it real ESE bytes. Before this module the crate's only such
//! bytes were the gitignored `artifacts/sru/SRUDB.dat`, which made the whole SRUM happy path a
//! `SKIP` wherever that file is absent. [`srum::srum_database`] closes that gap.
//!
//! # What this is *not*
//!
//! A database this module builds is a **reader fixture**, not a byte-for-byte reproduction of what
//! `esent.dll` writes. It deliberately omits everything this crate's reader never looks at, and
//! takes the simplest shape each structure allows:
//!
//! * One page per table, flagged `ROOT | LEAF`, so there are no branch pages and no multi-page
//!   trees. [`crate::ese::page::Page::process_page`] tests `is_branch` before `is_leaf` before
//!   `is_root`, so such a page is dispatched as a leaf and its tag 0 is read as a leaf page's
//!   common page key rather than as a [`crate::ese::page::root::RootHeader`].
//! * No space tree, no long-value tree, no secondary indexes, and no transaction-log set.
//! * Records use the real layout (fixed data, its null bitmap, the variable offset array, the
//!   variable data, the tagged region), with every bitmap bit clear: a fixture expresses an
//!   absent fixed column by ending the fixed region before it, never by a NULL bit.
//! * Page and file-header checksums are left zero: nothing in this crate verifies either, so
//!   forging them would assert nothing.
//!
//! So this module proves the *reader* and everything above it (`Catalog` → `EseDb` → `Row` →
//! `SrumDatabase` → `SrumParserFactory`) agree end to end on real bytes. It does not prove this
//! crate agrees with Microsoft; only a real sample can do that, which is why the fixture-gated
//! tests over `artifacts/` stay exactly where they are.

pub mod bits;
pub mod logs;
pub mod ntds;
pub mod search;
pub mod shapes;
pub mod srum;
pub mod ual;
pub mod update_history;
pub mod webcache;

use std::collections::BTreeMap;

use forensic_rs::err::{ForensicError, ForensicResult};

use crate::ese::column::{ColumnDef, ColumnType};
use crate::ese::header::{ESE_HEADER_SIGNATURE, HeaderRpr};
use crate::ese::page::{LEAF_PAGE_FLAG, LONG_VALUE_PAGE_FLAG, PARENT_PAGE_FLAG, ROOT_PAGE_FLAG};
use crate::ese::tag::{TAG_COMMON_KEY, TAG_DEFUNCT};

/// Page size every fixture uses. 4096 keeps the page header at 40 bytes and the tag array on the
/// 13-bit offset/size mask — the 16 KiB and 32 KiB sizes switch both
/// (see [`crate::ese::tag::Tag::from_buff`] and `PageHeader::from_buff`'s Win7 extension).
pub const PAGE_SIZE: usize = 4096;

/// `version` in the file header: the one real ESE value, checked byte-exactly against
/// `artifacts/sru/SRUDB.dat` in `PageHeader::from_buff`'s comment.
pub const VERSION: u32 = 0x620;

/// `file_format_revision`: Exchange 2013 / AD 2016, the revision every Windows SRUM database in
/// this crate's fixtures carries. Revision >= 0x11 selects the Win7 8-byte page checksum.
pub const REVISION: u32 = 20;

/// The catalog B-tree root. Fixed by the ESE engine, and hardcoded in
/// [`crate::ese::catalog::Catalog::from_db`].
pub const CATALOG_PAGE: u32 = 4;

/// First page a fixture puts a user table on. Pages 1..=3 are left zero-filled: a real database
/// uses them for the database-time page and space trees, none of which this crate reads.
pub const FIRST_TABLE_PAGE: u32 = 5;

/// `MSysObjects.ObjidTable` on a *table* row. Kept distinct from every table id a fixture hands
/// out (those start at [`FIRST_TABLE_ID`]) so the catalog's second pass, which looks a row's
/// `ObjidTable` up among the tables, never matches a table row to itself.
const CATALOG_OBJID: i32 = 1;

/// First `MSysObjects.Id` a fixture assigns to a table.
pub const FIRST_TABLE_ID: u32 = 2;

// ---------------------------------------------------------------------------
// Record
// ---------------------------------------------------------------------------

/// One row's cell values, keyed by column id, ready to be encoded into an ESE data record.
///
/// A column simply left out is **absent**, which is not the same as zero — that distinction is the
/// whole point of the fixture:
///
/// * a *fixed* column is absent when its id is above the record's `last_fixed_column_id`, so only
///   a trailing run of fixed columns can be dropped (exactly the constraint the on-disk format
///   imposes: the fixed region is a bare concatenation with no per-column presence bit here);
/// * a *tagged* column is absent when it has no descriptor, which any tagged column can be.
#[derive(Debug, Clone, Default)]
pub struct Record {
    fixed: BTreeMap<u16, Vec<u8>>,
    variable: BTreeMap<u16, Vec<u8>>,
    tagged: BTreeMap<u16, Vec<u8>>,
    /// Data-type flags bytes of tagged columns that carry one (see [`Self::tagged_with_flags`]).
    tagged_flags: BTreeMap<u16, u8>,
}

impl Record {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set fixed column `id` (1..=127) to `bytes`. The length must match the column's type, which
    /// [`Self::encode`] checks against the schema.
    pub fn fixed(mut self, id: u16, bytes: impl Into<Vec<u8>>) -> Self {
        self.fixed.insert(id, bytes.into());
        self
    }

    /// Set variable column `id` (128..=255) to `bytes`.
    pub fn variable(mut self, id: u16, bytes: impl Into<Vec<u8>>) -> Self {
        self.variable.insert(id, bytes.into());
        self
    }

    /// Set tagged column `id` (>= 256) to `bytes`.
    pub fn tagged(mut self, id: u16, bytes: impl Into<Vec<u8>>) -> Self {
        self.tagged.insert(id, bytes.into());
        self
    }

    /// Set tagged column `id` to `bytes`, preceded by the data-type flags byte `flags` and with
    /// the descriptor's bit 14 set, as a real record writes e.g. UAL's long text (`flags` 0x01).
    pub fn tagged_with_flags(mut self, id: u16, flags: u8, bytes: impl Into<Vec<u8>>) -> Self {
        self.tagged_flags.insert(id, flags);
        self.tagged(id, bytes)
    }

    pub fn long(self, id: u16, value: i32) -> Self {
        self.fixed(id, value.to_le_bytes())
    }

    pub fn long_long(self, id: u16, value: i64) -> Self {
        self.fixed(id, value.to_le_bytes())
    }

    pub fn short(self, id: u16, value: i16) -> Self {
        self.fixed(id, value.to_le_bytes())
    }

    /// An ESE `DateTime` column: an OLE Automation date (days since 1899-12-30) as an IEEE-754
    /// double, which is what `JET_coltypDateTime` really stores — see
    /// [`crate::ese::column::ColumnValue::from_fixed`].
    pub fn datetime(self, id: u16, ole_days: f64) -> Self {
        self.fixed(id, ole_days.to_le_bytes())
    }

    /// Encode this record in the layout [`crate::ese::page::entries::table_value::TableValueEntry`]
    /// parses:
    ///
    /// ```text
    /// [0]    last_fixed_column_id
    /// [1]    last_variable_column_id   (127 = none)
    /// [2..4] variable_data_offset      (offset of the variable offset array)
    /// [4..]  fixed data, null bitmap, variable offset array, variable data, tagged region
    /// ```
    ///
    /// Fails rather than producing a record whose columns are silently shifted: a fixed column
    /// below `last_fixed_column_id` that is missing, or present with the wrong byte length, would
    /// move every later column's offset.
    pub fn encode(&self, columns: &[ColumnDef]) -> ForensicResult<Vec<u8>> {
        // An id in the wrong band would raise the record header's `last_*_column_id` without
        // contributing any bytes, which shifts or truncates every column after it.
        for &id in self.fixed.keys() {
            if !(1..=127).contains(&id) {
                return Err(ForensicError::invalid_format(
                    "ESE fixture",
                    format!("id {id} was set as a fixed column, but fixed ids are 1..=127"),
                ));
            }
            if !columns.iter().any(|c| c.id == id) {
                return Err(ForensicError::invalid_format(
                    "ESE fixture",
                    format!("fixed column id {id} is not in this table's schema"),
                ));
            }
        }
        for &id in self.variable.keys() {
            if !(128..=255).contains(&id) {
                return Err(ForensicError::invalid_format(
                    "ESE fixture",
                    format!("id {id} was set as a variable column, but variable ids are 128..=255"),
                ));
            }
        }

        let last_fixed = self.fixed.keys().copied().max().unwrap_or(0);
        let mut fixed_data = Vec::new();
        for col in columns
            .iter()
            .filter(|c| c.is_fixed() && c.id <= last_fixed)
        {
            let size = col.fixed_width().ok_or_else(|| {
                ForensicError::invalid_format(
                    "ESE fixture",
                    format!(
                        "column '{}' has no fixed size but a fixed id {}",
                        col.name, col.id
                    ),
                )
            })?;
            let bytes = self.fixed.get(&col.id).ok_or_else(|| {
                ForensicError::invalid_format(
                    "ESE fixture",
                    format!(
                        "fixed column '{}' (id {}) is below last_fixed_column_id {last_fixed} but \
                         has no value: the fixed region is a bare concatenation, so only a \
                         trailing run of fixed columns can be omitted",
                        col.name, col.id
                    ),
                )
            })?;
            if bytes.len() != size {
                return Err(ForensicError::invalid_format(
                    "ESE fixture",
                    format!(
                        "fixed column '{}' (id {}) needs {size} bytes, got {}",
                        col.name,
                        col.id,
                        bytes.len()
                    ),
                ));
            }
            fixed_data.extend_from_slice(bytes);
        }

        let last_variable = self.variable.keys().copied().max().unwrap_or(127);
        let num_var = if last_variable >= 128 {
            (last_variable - 127) as usize
        } else {
            0
        };
        let mut var_data = Vec::new();
        let mut var_offsets = Vec::with_capacity(num_var * 2);
        // Empty when there are no variable columns: `last_variable` is then 127.
        for id in 128..=last_variable {
            let bytes = self.variable.get(&id).ok_or_else(|| {
                ForensicError::invalid_format(
                    "ESE fixture",
                    format!(
                        "variable column id {id} is below last_variable_column_id \
                         {last_variable} but has no value: the offset array is cumulative, so \
                         only a trailing run of variable columns can be omitted"
                    ),
                )
            })?;
            var_data.extend_from_slice(bytes);
            let end = u16::try_from(var_data.len()).map_err(|_| {
                ForensicError::invalid_format(
                    "ESE fixture",
                    "variable data exceeds the 15-bit cumulative offset the format allows",
                )
            })?;
            var_offsets.extend_from_slice(&end.to_le_bytes());
        }

        let tagged = encode_tagged(&self.tagged, &self.tagged_flags)?;

        // One bit per fixed column up to `last_fixed`, all clear: every present column has a value.
        let null_bitmap = vec![0u8; (last_fixed as usize).div_ceil(8)];
        let variable_data_offset = 4 + fixed_data.len() + null_bitmap.len();
        let offset = u16::try_from(variable_data_offset).map_err(|_| {
            ForensicError::invalid_format("ESE fixture", "record is too large for one page")
        })?;

        let mut out = Vec::with_capacity(
            variable_data_offset + var_offsets.len() + var_data.len() + tagged.len(),
        );
        out.push(u8::try_from(last_fixed).map_err(|_| {
            ForensicError::invalid_format("ESE fixture", "fixed column ids must be <= 127")
        })?);
        out.push(u8::try_from(last_variable).map_err(|_| {
            ForensicError::invalid_format("ESE fixture", "variable column ids must be <= 255")
        })?);
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&fixed_data);
        out.extend_from_slice(&null_bitmap);
        out.extend_from_slice(&var_offsets);
        out.extend_from_slice(&var_data);
        out.extend_from_slice(&tagged);
        Ok(out)
    }
}

/// The tagged region: `n` four-byte descriptors (`[column id u16][flags << 14 | data offset u16]`)
/// followed by each column's bytes, contiguously. The first descriptor's offset field is what
/// `parse_tagged_columns` derives `n` from, so it must equal `n * 4`.
fn encode_tagged(
    tagged: &BTreeMap<u16, Vec<u8>>,
    flags: &BTreeMap<u16, u8>,
) -> ForensicResult<Vec<u8>> {
    if tagged.is_empty() {
        return Ok(Vec::new());
    }
    let n = tagged.len();
    let mut descriptors = Vec::with_capacity(n * 4);
    let mut data = Vec::new();
    for (&id, bytes) in tagged {
        if id < 256 {
            return Err(ForensicError::invalid_format(
                "ESE fixture",
                format!("tagged column id {id} must be >= 256"),
            ));
        }
        let data_offset = n * 4 + data.len();
        let raw = u16::try_from(data_offset)
            .ok()
            .filter(|&o| o <= 0x3FFF)
            .ok_or_else(|| {
                ForensicError::invalid_format(
                    "ESE fixture",
                    "tagged data exceeds the 14-bit descriptor offset the format allows",
                )
            })?;
        let raw = if flags.contains_key(&id) {
            raw | 0x4000
        } else {
            raw
        };
        descriptors.extend_from_slice(&id.to_le_bytes());
        descriptors.extend_from_slice(&raw.to_le_bytes());
        if let Some(&byte) = flags.get(&id) {
            data.push(byte);
        }
        data.extend_from_slice(bytes);
    }
    descriptors.extend_from_slice(&data);
    Ok(descriptors)
}

// ---------------------------------------------------------------------------
// TableBuilder
// ---------------------------------------------------------------------------

/// One value of a table's long-value tree.
#[derive(Debug, Clone)]
pub struct LongValue {
    pub lvid: u32,
    /// The size the root entry declares.
    pub size: u32,
    /// `(length of the value the chunk covers, stored bytes)`.
    pub chunks: Vec<(u32, Vec<u8>)>,
}

/// One table: its name, its column definitions, and its rows.
#[derive(Debug, Clone)]
pub struct TableBuilder {
    pub name: String,
    pub columns: Vec<ColumnDef>,
    pub rows: Vec<Record>,
    /// When set, the catalog still lists this table but points its root data page past the end of
    /// the file. See [`Self::unreadable`].
    pub unreadable: bool,
    /// The long-value tree's entries. See [`Self::long_value`].
    pub long_values: Vec<LongValue>,
    /// Entries written after the rows that are too short to be records. See
    /// [`Self::damaged_row`].
    pub damaged_rows: usize,
    /// Rows tagged as deleted, written after the live ones. See [`Self::deleted_row`].
    pub deleted_rows: Vec<Record>,
    pub carved_rows: Vec<Record>,
    /// See [`Self::deep`].
    pub deep: bool,
    /// See [`Self::stale_branch`].
    pub stale_branch: bool,
    /// See [`Self::deleted_long_value_chunk`].
    pub deleted_long_chunks: Vec<(u8, u32, Vec<u8>)>,
    /// See [`Self::long_value_64`].
    pub wide_long_values: Vec<(u64, Vec<Vec<u8>>)>,
    /// See [`Self::undeclared`].
    pub undeclared: Vec<u16>,
}

impl TableBuilder {
    /// `columns` is `(id, type, name)` per column; it is sorted by id, matching what
    /// [`crate::ese::catalog::Catalog::from_db`] produces.
    pub fn new(name: &str, columns: &[(u16, ColumnType, &str)]) -> Self {
        let mut columns: Vec<ColumnDef> = columns
            .iter()
            .map(|&(id, col_type, name)| ColumnDef {
                id,
                col_type,
                name: name.to_owned(),
                flags: 0,
                // 1252 on text columns, matching what the catalog reports for `MSysObjects.Name`;
                // 0 elsewhere, where ESE leaves it unset.
                codepage: match col_type {
                    ColumnType::Text | ColumnType::LongText => 1252,
                    _ => 0,
                },
                size: 0,
            })
            .collect();
        columns.sort_by_key(|c| c.id);
        Self {
            name: name.to_owned(),
            columns,
            rows: Vec::new(),
            unreadable: false,
            long_values: Vec::new(),
            damaged_rows: 0,
            deleted_rows: Vec::new(),
            carved_rows: Vec::new(),
            deep: false,
            stale_branch: false,
            undeclared: Vec::new(),
            deleted_long_chunks: Vec::new(),
            wide_long_values: Vec::new(),
        }
    }

    /// Declare column `id` `bytes` wide, as the catalog does for fixed `Binary` and `Text`
    /// columns.
    pub fn width(mut self, id: u16, bytes: u32) -> Self {
        for col in self.columns.iter_mut().filter(|c| c.id == id) {
            col.size = bytes;
        }
        self
    }

    /// Declare `codepage` for column `id` (text columns default to 1252).
    pub fn codepage(mut self, id: u16, codepage: u32) -> Self {
        for col in self.columns.iter_mut().filter(|c| c.id == id) {
            col.codepage = codepage;
        }
        self
    }

    /// Leave column `id` out of the catalog while records still carry it, as a reader that does not
    /// know a column (a newer `MSysObjects`, say) sees them.
    pub fn undeclared(mut self, id: u16) -> Self {
        self.undeclared.push(id);
        self
    }

    /// Store long value `lvid` under an 8-byte id, as databases with large ids do. Its top bit is
    /// set. A row refers to it with the 8 bytes in little-endian order.
    pub fn long_value_64(mut self, lvid: u64, chunks: &[&[u8]]) -> Self {
        self.wide_long_values
            .push((lvid, chunks.iter().map(|c| c.to_vec()).collect()));
        self
    }

    /// A [`Self::deep`] table as a crash can leave it: the internal page does not yet point at the
    /// second leaf nor at the last one, which only their left neighbours' links reach.
    pub fn stale_branch(mut self) -> Self {
        self.deep = true;
        self.stale_branch = true;
        self
    }

    /// Lay the table's rows, and its long values, out as trees of three levels with prefix-
    /// compressed keys, as ESE does once they outgrow a page. Rows added with
    /// [`Self::deleted_row`] are not written in such a tree.
    pub fn deep(mut self) -> Self {
        self.deep = true;
        self
    }

    /// Add a deleted segment of long value `lvid` at `offset`: still on the page, tagged gone.
    pub fn deleted_long_value_chunk(mut self, lvid: u8, offset: u32, chunk: &[u8]) -> Self {
        self.deleted_long_chunks
            .push((lvid, offset, chunk.to_vec()));
        self
    }

    /// Add `row` as a deleted one: its bytes are on the page and its tag says it is gone.
    pub fn deleted_row(mut self, row: Record) -> Self {
        self.deleted_rows.push(row);
        self
    }

    /// Leave `row`'s bytes in the free space of the leaf page, with no tag: only carving finds it.
    /// Not for a [`deep`](Self::deep) table.
    pub fn carved_row(mut self, row: Record) -> Self {
        self.carved_rows.push(row);
        self
    }

    /// Store long value `lvid` (below 256) in the table's long-value tree, one entry per chunk.
    /// A row refers to it with a tagged column flagged
    /// [`TAGGED_LONG_VALUE`](crate::ese::page::entries::table_value::TAGGED_LONG_VALUE)
    /// holding `lvid` in little-endian order.
    pub fn long_value(self, lvid: u8, chunks: &[&[u8]]) -> Self {
        let size = chunks.iter().map(|c| c.len()).sum::<usize>() as u32;
        self.long_value_declaring(lvid, size, chunks)
    }

    /// Long value `lvid` with compressed chunks, each given as `(length once decompressed, stored
    /// bytes)`: offsets and the root's size count decompressed bytes, as ESE does.
    pub fn long_value_compressed(mut self, lvid: u8, chunks: &[(u32, &[u8])]) -> Self {
        self.long_values.push(LongValue {
            lvid: u32::from(lvid),
            size: chunks.iter().map(|c| c.0).sum(),
            chunks: chunks.iter().map(|c| (c.0, c.1.to_vec())).collect(),
        });
        self
    }

    /// [`Self::long_value`] whose root entry gives `size` as the value's size, whatever the
    /// chunks add up to: a lost tail, or chunks stored compressed.
    pub fn long_value_declaring(mut self, lvid: u8, size: u32, chunks: &[&[u8]]) -> Self {
        self.long_values.push(LongValue {
            lvid: u32::from(lvid),
            size,
            chunks: chunks
                .iter()
                .map(|c| (c.len() as u32, c.to_vec()))
                .collect(),
        });
        self
    }

    /// Add a leaf entry that can't be decoded as a record: a row the page lists and no reader
    /// can return.
    pub fn damaged_row(mut self) -> Self {
        self.damaged_rows += 1;
        self
    }

    pub fn with_row(mut self, row: Record) -> Self {
        self.rows.push(row);
        self
    }

    pub fn with_rows(mut self, rows: impl IntoIterator<Item = Record>) -> Self {
        self.rows.extend(rows);
        self
    }

    /// Keep this table in the catalog but make its rows unreachable, by pointing its root data page
    /// past the end of the file — a truncated or scribbled-on catalog pointer.
    ///
    /// This is the "present but unreadable" case, which is *not* the same evidential situation as a
    /// table a Windows build never created, and which the fixture has to be able to produce for
    /// anyone testing whether the two are told apart. `EseDb::table` still finds it, so it never
    /// reports `DataAccess(Missing)`.
    pub fn unreadable(mut self) -> Self {
        self.unreadable = true;
        self
    }
}

// ---------------------------------------------------------------------------
// EseDbBuilder
// ---------------------------------------------------------------------------

/// Builds a complete, readable ESE database file: header page, catalog page, and one data page per
/// table.
#[derive(Debug, Clone, Default)]
pub struct EseDbBuilder {
    tables: Vec<TableBuilder>,
    damaged_catalog_rows: usize,
    dropped_tables: Vec<String>,
    dirty: bool,
}

impl EseDbBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_table(mut self, table: TableBuilder) -> Self {
        self.tables.push(table);
        self
    }

    /// Add an `MSysObjects` entry that can't be decoded as a record.
    /// Mark the database as not cleanly shut down: what its transaction logs hold is not in it.
    pub fn dirty(mut self) -> Self {
        self.dirty = true;
        self
    }

    /// Add the catalog entry of a dropped table called `name`: still on the page, tagged deleted.
    pub fn with_dropped_table(mut self, name: &str) -> Self {
        self.dropped_tables.push(name.to_owned());
        self
    }

    pub fn with_damaged_catalog_row(mut self) -> Self {
        self.damaged_catalog_rows += 1;
        self
    }

    /// Every table this builder will emit, in page order.
    pub fn table_names(&self) -> Vec<&str> {
        self.tables.iter().map(|t| t.name.as_str()).collect()
    }

    /// Drop the table called `name` (case-insensitive), so a caller can build the same database
    /// *minus* one table. Returns `Err` when no such table was configured, rather than silently
    /// producing an unchanged database and a test that asserts nothing.
    pub fn without_table(mut self, name: &str) -> ForensicResult<Self> {
        let before = self.tables.len();
        self.tables.retain(|t| !t.name.eq_ignore_ascii_case(name));
        if self.tables.len() == before {
            return Err(ForensicError::missing_data(
                "ESE fixture",
                format!("no table named '{name}' to remove").into(),
            ));
        }
        Ok(self)
    }

    /// Mark the table called `name` (case-insensitive) [`TableBuilder::unreadable`]. `Err` when no
    /// such table was configured.
    pub fn with_unreadable_table(mut self, name: &str) -> ForensicResult<Self> {
        let table = self
            .tables
            .iter_mut()
            .find(|t| t.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                ForensicError::missing_data(
                    "ESE fixture",
                    format!("no table named '{name}' to make unreadable").into(),
                )
            })?;
        table.unreadable = true;
        Ok(self)
    }

    /// [`TableBuilder::damaged_row`] on the table called `name` (case-insensitive).
    pub fn with_damaged_row(mut self, name: &str) -> ForensicResult<Self> {
        self.table_mut(name)?.damaged_rows += 1;
        Ok(self)
    }

    /// Append `row` to the table called `name` (case-insensitive).
    pub fn with_row_in(mut self, name: &str, row: Record) -> ForensicResult<Self> {
        self.table_mut(name)?.rows.push(row);
        Ok(self)
    }

    fn table_mut(&mut self, name: &str) -> ForensicResult<&mut TableBuilder> {
        self.tables
            .iter_mut()
            .find(|t| t.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| {
                ForensicError::missing_data(
                    "ESE fixture",
                    format!("no table named '{name}'").into(),
                )
            })
    }

    /// Serialize the database.
    pub fn build(&self) -> ForensicResult<Vec<u8>> {
        let mut catalog_rows: Vec<Record> = Vec::new();
        let mut pages: Vec<Vec<u8>> = Vec::new();
        // One past the last page this file will contain, so a table pointed here is listed in the
        // catalog but its root page cannot be read.
        let lv_tables = self
            .tables
            .iter()
            .filter(|t| !t.long_values.is_empty() || !t.wide_long_values.is_empty())
            .count();
        // Where the pages below the root of deep trees go.
        let first_child = FIRST_TABLE_PAGE + (self.tables.len() + lv_tables) as u32;
        let mut children: Vec<Vec<u8>> = Vec::new();
        // Far enough past any file the builder writes.
        let past_the_end = first_child + 0x0010_0000;
        let mut lv_pages: Vec<Vec<u8>> = Vec::new();

        for (i, table) in self.tables.iter().enumerate() {
            let table_id = FIRST_TABLE_ID + i as u32;
            let data_page = FIRST_TABLE_PAGE + i as u32;
            let fdp_page = if table.unreadable {
                past_the_end
            } else {
                data_page
            };
            catalog_rows.push(catalog_table_row(table_id, fdp_page, &table.name)?);
            for col in table
                .columns
                .iter()
                .filter(|c| !table.undeclared.contains(&c.id))
            {
                catalog_rows.push(catalog_column_row(table_id, col)?);
            }
            if !table.long_values.is_empty() || !table.wide_long_values.is_empty() {
                let page_number = FIRST_TABLE_PAGE + (self.tables.len() + lv_pages.len()) as u32;
                catalog_rows.push(catalog_long_value_row(table_id, page_number)?);
                lv_pages.push(if table.deep {
                    let (root, below) = deep_tree(
                        page_number,
                        first_child + children.len() as u32,
                        LONG_VALUE_PAGE_FLAG,
                        SHARED_ID,
                        &long_value_entries(&table.long_values),
                        false,
                    )?;
                    children.extend(below);
                    root
                } else {
                    long_value_page(page_number, table)?
                });
            }
            let mut records = table
                .rows
                .iter()
                .map(|r| r.encode(&table.columns))
                .collect::<ForensicResult<Vec<_>>>()?;
            records.extend(vec![vec![0u8]; table.damaged_rows]);
            let deleted = table
                .deleted_rows
                .iter()
                .map(|r| r.encode(&table.columns))
                .collect::<ForensicResult<Vec<_>>>()?;
            // The page is still written even for an unreadable table, so every other table keeps
            // its page number: what is broken is the catalog's pointer, not the file's shape.
            pages.push(if table.deep {
                let entries: Vec<_> = records
                    .iter()
                    .enumerate()
                    .map(|(i, r)| {
                        let mut key = vec![0; SHARED_ROW_KEY + 1 - 4];
                        key.extend_from_slice(&(i as u32).to_be_bytes());
                        (key, r.clone())
                    })
                    .collect();
                let (root, below) = deep_tree(
                    data_page,
                    first_child + children.len() as u32,
                    0,
                    SHARED_ROW_KEY,
                    &entries,
                    table.stale_branch,
                )?;
                children.extend(below);
                root
            } else {
                let mut bytes = leaf_page(data_page, &records, &deleted)?;
                let carved = table
                    .carved_rows
                    .iter()
                    .map(|r| r.encode(&table.columns))
                    .collect::<ForensicResult<Vec<_>>>()?;
                leave_in_free_space(&mut bytes, records.len() + deleted.len() + 1, &carved)?;
                bytes
            });
        }

        let mut catalog_records = catalog_rows
            .iter()
            .map(|r| r.encode(&msys_objects_columns()))
            .collect::<ForensicResult<Vec<_>>>()?;
        catalog_records.extend(vec![vec![0u8]; self.damaged_catalog_rows]);

        let dropped = self
            .dropped_tables
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let table_id = FIRST_TABLE_ID + (self.tables.len() + i) as u32;
                catalog_table_row(table_id, past_the_end, name)?.encode(&msys_objects_columns())
            })
            .collect::<ForensicResult<Vec<_>>>()?;

        // The header page is at file offset 0; page N is at `(N + 1) * PAGE_SIZE`, so page 0 is the
        // shadow header and pages 1..=3 are the engine's own bookkeeping — all left zero-filled.
        let mut out = file_header();
        if self.dirty {
            let at = std::mem::offset_of!(HeaderRpr, state);
            out[at..at + 4]
                .copy_from_slice(&crate::ese::header::DAABASE_DIRTY_SHUTDOWN.to_le_bytes());
        }
        out.resize(PAGE_SIZE * (CATALOG_PAGE as usize + 1), 0);
        out.extend_from_slice(&leaf_page(CATALOG_PAGE, &catalog_records, &dropped)?);
        for page in pages.into_iter().chain(lv_pages).chain(children) {
            out.extend_from_slice(&page);
        }
        Ok(out)
    }
}

/// `MSysObjects`' schema, as far as a fixture writes it. Must stay byte-compatible with the
/// hardcoded copy in [`crate::ese::catalog`]: ids 1..=7 are the fixed prefix a fixture fills, and
/// 128 is `Name`.
pub(crate) fn msys_objects_columns() -> Vec<ColumnDef> {
    TableBuilder::new(
        "MSysObjects",
        &[
            (1, ColumnType::Long, "ObjidTable"),
            (2, ColumnType::Short, "Type"),
            (3, ColumnType::Long, "Id"),
            (4, ColumnType::Long, "ColtypOrPgnoFDP"),
            (5, ColumnType::Long, "SpaceUsage"),
            (6, ColumnType::Long, "Flags"),
            (7, ColumnType::Long, "PagesOrLocale"),
            (128, ColumnType::Text, "Name"),
        ],
    )
    .columns
}

/// A `Type == 1` catalog row: this table's own object id, its root data page, and its name.
fn catalog_table_row(table_id: u32, fdp_page: u32, name: &str) -> ForensicResult<Record> {
    Ok(Record::new()
        .long(1, CATALOG_OBJID)
        .short(2, 1)
        .long(3, i32::try_from(table_id).map_err(too_large("table id"))?)
        .long(
            4,
            i32::try_from(fdp_page).map_err(too_large("page number"))?,
        )
        .long(5, 0)
        .long(6, 0)
        .long(7, 0)
        .variable(128, name.as_bytes().to_vec()))
}

/// A `Type == 2` catalog row: one column of `table_id`. `ColtypOrPgnoFDP` carries the column's type
/// byte here, and `PagesOrLocale` its code page.
fn catalog_column_row(table_id: u32, col: &ColumnDef) -> ForensicResult<Record> {
    Ok(Record::new()
        .long(1, i32::try_from(table_id).map_err(too_large("table id"))?)
        .short(2, 2)
        .long(3, i32::from(col.id))
        .long(4, i32::from(col.col_type as u8))
        .long(
            5,
            i32::try_from(col.size).map_err(too_large("column size"))?,
        )
        .long(
            6,
            i32::try_from(col.flags).map_err(too_large("column flags"))?,
        )
        .long(
            7,
            i32::try_from(col.codepage).map_err(too_large("code page"))?,
        )
        .variable(128, col.name.as_bytes().to_vec()))
}

/// A `Type == 4` catalog row: the root page of `table_id`'s long-value tree.
fn catalog_long_value_row(table_id: u32, fdp_page: u32) -> ForensicResult<Record> {
    Ok(catalog_table_row(table_id, fdp_page, "LV")?
        .long(1, i32::try_from(table_id).map_err(too_large("table id"))?)
        .short(2, 4))
}

/// A long-value tree of one page, keyed as ESE does it: each value has a root entry (key: id;
/// data: reference count and size) and segment entries (key: id and offset; data: bytes), and
/// segment keys share their first three bytes with the page's common key.
fn long_value_page(page_number: u32, table: &TableBuilder) -> ForensicResult<Vec<u8>> {
    let (values, wide) = (&table.long_values, &table.wide_long_values);
    let mut tags: Vec<(u8, Vec<u8>)> = vec![(0, vec![0, 0, 0])];
    for LongValue { lvid, size, chunks } in values {
        let id = lvid.to_be_bytes();
        let mut root = 4u16.to_le_bytes().to_vec();
        root.extend_from_slice(&id);
        root.extend_from_slice(&1u32.to_le_bytes());
        root.extend_from_slice(&size.to_le_bytes());
        tags.push((0, root));
        let mut offset = 0u32;
        for (covers, chunk) in chunks {
            let mut entry = 3u16.to_le_bytes().to_vec();
            entry.extend_from_slice(&5u16.to_le_bytes());
            entry.push(id[3]);
            entry.extend_from_slice(&offset.to_be_bytes());
            entry.extend_from_slice(chunk);
            tags.push((TAG_COMMON_KEY, entry));
            offset += covers;
        }
    }
    for (lvid, offset, chunk) in &table.deleted_long_chunks {
        let mut entry = 3u16.to_le_bytes().to_vec();
        entry.extend_from_slice(&5u16.to_le_bytes());
        entry.push(*lvid);
        entry.extend_from_slice(&offset.to_be_bytes());
        entry.extend_from_slice(chunk);
        tags.push((TAG_COMMON_KEY | TAG_DEFUNCT, entry));
    }
    // [key size u16][whole key][data], with no shared bytes.
    let whole = |key: &[u8], data: &[u8]| {
        let mut entry = (key.len() as u16).to_le_bytes().to_vec();
        entry.extend_from_slice(key);
        entry.extend_from_slice(data);
        (0, entry)
    };
    for (lvid, chunks) in wide {
        let id = lvid.to_be_bytes();
        let size = chunks.iter().map(Vec::len).sum::<usize>() as u32;
        let mut root = 1u32.to_le_bytes().to_vec();
        root.extend_from_slice(&size.to_le_bytes());
        tags.push(whole(&id, &root));
        let mut offset = 0u32;
        for chunk in chunks {
            let mut key = id.to_vec();
            key.extend_from_slice(&offset.to_be_bytes());
            tags.push(whole(&key, chunk));
            offset += chunk.len() as u32;
        }
    }
    page(
        page_number,
        ROOT_PAGE_FLAG | LEAF_PAGE_FLAG | LONG_VALUE_PAGE_FLAG,
        &tags,
    )
}

/// The entries of a long-value tree for [`deep_tree`]: every key, root entries included, shares
/// its first three bytes with its page's common key.
fn long_value_entries(values: &[LongValue]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut entries = Vec::new();
    for LongValue { lvid, size, chunks } in values {
        let id = lvid.to_be_bytes();
        let mut root = 1u32.to_le_bytes().to_vec();
        root.extend_from_slice(&size.to_le_bytes());
        entries.push((id.to_vec(), root));
        let mut offset = 0u32;
        for (covers, chunk) in chunks {
            let mut key = id.to_vec();
            key.extend_from_slice(&offset.to_be_bytes());
            entries.push((key, chunk.clone()));
            offset += covers;
        }
    }
    entries
}

/// Offsets of the sibling links in a page header.
const PREVIOUS_PAGE: usize = 16;
const NEXT_PAGE: usize = 20;
/// Offset of the owning tree's id in a page header.
const FATHER_DATA_PAGE: usize = 24;
/// Entries in each leaf of a [`deep_tree`].
const DEEP_LEAF_ENTRIES: usize = 2;
/// Bytes of each long-value key that a [`deep_tree`] page holds once, as its common key: the
/// id but for its last byte.
const SHARED_ID: usize = 3;
/// The same for a row key, here 14 bytes of which the last differs: the sizes seen in a real
/// `SRUDB.dat`. They matter. With 3 shared bytes and 1 local one, a reader that took the shared
/// size for the key size would still find the child page, by coincidence.
const SHARED_ROW_KEY: usize = 13;

/// A tree of three levels, laid out as ESE lays out a tree that has outgrown one page: a root
/// with one child, an internal page pointing at every leaf, and the leaves. The internal page and
/// the leaves hold the first `shared_len` key bytes once, as the page's common key, and each entry
/// only the rest. Returns the root page and the others, numbered from `first_child`.
///
/// `entries` are (key, data), ascending, all sharing their first `shared_len` bytes.
fn deep_tree(
    root_page: u32,
    first_child: u32,
    kind: u32,
    shared_len: usize,
    entries: &[(Vec<u8>, Vec<u8>)],
    stale_branch: bool,
) -> ForensicResult<(Vec<u8>, Vec<Vec<u8>>)> {
    let prefix: Vec<u8> = entries
        .first()
        .and_then(|(key, _)| key.get(..shared_len))
        .ok_or_else(|| ForensicError::invalid_format("ESE fixture", "a deep tree needs entries"))?
        .to_vec();
    let number = |i: usize| {
        u32::try_from(i)
            .ok()
            .and_then(|i| first_child.checked_add(i))
            .ok_or_else(|| ForensicError::invalid_format("ESE fixture", "too many pages"))
    };
    // [common key size][local key size][rest of the key][data]
    let shared = |key: &[u8], data: &[u8]| {
        let local = &key[shared_len..];
        let mut entry = (shared_len as u16).to_le_bytes().to_vec();
        entry.extend_from_slice(&(local.len() as u16).to_le_bytes());
        entry.extend_from_slice(local);
        entry.extend_from_slice(data);
        (TAG_COMMON_KEY, entry)
    };

    let internal_page = first_child;
    let mut leaves = Vec::new();
    let mut pointers = vec![(0, prefix.clone())];
    let count = entries.len().div_ceil(DEEP_LEAF_ENTRIES);
    for (i, chunk) in entries.chunks(DEEP_LEAF_ENTRIES).enumerate() {
        let leaf = number(i + 1)?;
        let mut tags = vec![(0, prefix.clone())];
        tags.extend(chunk.iter().map(|(key, data)| shared(key, data)));
        let mut bytes = page(leaf, LEAF_PAGE_FLAG | kind, &tags)?;
        // Leaves are chained to their neighbours, as ESE chains them.
        let previous = if i == 0 { 0 } else { number(i)? };
        let next = if i + 1 == count { 0 } else { number(i + 2)? };
        bytes[PREVIOUS_PAGE..PREVIOUS_PAGE + 4].copy_from_slice(&previous.to_le_bytes());
        bytes[NEXT_PAGE..NEXT_PAGE + 4].copy_from_slice(&next.to_le_bytes());
        bytes[FATHER_DATA_PAGE..FATHER_DATA_PAGE + 4].copy_from_slice(&root_page.to_le_bytes());
        leaves.push(bytes);
        let last_key = &chunk[chunk.len() - 1].0;
        if !(stale_branch && (i == 1 || i + 1 == count)) {
            pointers.push(shared(last_key, &leaf.to_le_bytes()));
        }
    }
    let mut children = vec![page(internal_page, PARENT_PAGE_FLAG | kind, &pointers)?];
    children.append(&mut leaves);

    // The root's tag 0 is the space header, not a common key: its entry holds a whole key.
    let last_key = &entries[entries.len() - 1].0;
    let mut pointer = (last_key.len() as u16).to_le_bytes().to_vec();
    pointer.extend_from_slice(last_key);
    pointer.extend_from_slice(&internal_page.to_le_bytes());
    let root = page(
        root_page,
        ROOT_PAGE_FLAG | PARENT_PAGE_FLAG | kind,
        &[(0, vec![0; 16]), (0, pointer)],
    )?;
    Ok((root, children))
}

fn too_large(what: &'static str) -> impl Fn(std::num::TryFromIntError) -> ForensicError {
    move |_| ForensicError::invalid_format("ESE fixture", format!("{what} does not fit in an i32"))
}

// ---------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------

/// A `ROOT | LEAF` page carrying `records` as leaf entries.
///
/// Tag 0 is the leaf page's common page key, empty here so every entry carries its whole key. Each
/// entry is `[key size u16][key bytes][record]` with no `TAG_COMMON_KEY` flag, which is the branch
/// of [`crate::ese::page::leaf::LeafPageEntry::new`] that reads the leading `u16` as the local key
/// size. Keys are the entry's ordinal, big-endian, so they ascend the way a real primary key does;
/// nothing in a table-value record's decoding reads the key.
fn leaf_page(
    page_number: u32,
    records: &[Vec<u8>],
    deleted: &[Vec<u8>],
) -> ForensicResult<Vec<u8>> {
    let mut tags: Vec<(u8, Vec<u8>)> = Vec::with_capacity(records.len() + deleted.len() + 1);
    tags.push((0, Vec::new()));
    let live = records.iter().map(|r| (0, r));
    let gone = deleted.iter().map(|r| (TAG_DEFUNCT, r));
    for (i, (flags, record)) in live.chain(gone).enumerate() {
        let key = u32::try_from(i)
            .map_err(|_| ForensicError::invalid_format("ESE fixture", "too many rows"))?
            .to_be_bytes();
        let mut entry = Vec::with_capacity(2 + key.len() + record.len());
        entry.extend_from_slice(&(key.len() as u16).to_le_bytes());
        entry.extend_from_slice(&key);
        entry.extend_from_slice(record);
        tags.push((flags, entry));
    }
    page(page_number, ROOT_PAGE_FLAG | LEAF_PAGE_FLAG, &tags)
}

/// Copy each record into the free space of a page holding `tags` tags, 8 zero bytes before each.
fn leave_in_free_space(page: &mut [u8], tags: usize, records: &[Vec<u8>]) -> ForensicResult<()> {
    let tag_array = PAGE_SIZE - tags * 4;
    let mut at = 40
        + (0..tags)
            .map(|i| {
                let slot = PAGE_SIZE - (i + 1) * 4;
                let field = |at: usize| usize::from(u16::from_le_bytes([page[at], page[at + 1]]));
                field(slot) + (field(slot + 2) & 0x1FFF)
            })
            .max()
            .unwrap_or(0);
    for record in records {
        at += 8;
        let end = at + record.len();
        if end > tag_array {
            return Err(ForensicError::invalid_format(
                "ESE fixture",
                "no room left in the page's free space",
            ));
        }
        page[at..end].copy_from_slice(record);
        at = end;
    }
    Ok(())
}

/// Assemble one page: a 40-byte header, each tag's bytes in order right after it, and the tag array
/// growing backwards from the end of the page.
fn page(page_number: u32, flags: u32, tags: &[(u8, Vec<u8>)]) -> ForensicResult<Vec<u8>> {
    const HEADER_SIZE: usize = 40;
    if tags.len() < 2 {
        // `Page::new` only reads the tag array when `available_page_tag > 1`; a page with fewer
        // tags would parse as having no entries at all.
        return Err(ForensicError::invalid_format(
            "ESE fixture",
            "a page needs tag 0 (the common page key) plus at least one entry",
        ));
    }
    let tag_array_size = tags.len() * 4;
    let mut body = Vec::new();
    let mut tag_array = vec![0u8; tag_array_size];
    for (i, (tag_flags, data)) in tags.iter().enumerate() {
        // `Page::get_tag_data` reads at `header_size + value_offset`, so the offset is relative to
        // the end of the page header, not to the page.
        let value_offset = u16::try_from(body.len())
            .ok()
            .filter(|&o| o <= 0x1FFF)
            .ok_or_else(|| {
                ForensicError::invalid_format(
                    "ESE fixture",
                    "tag offset exceeds the 13-bit field a 4 KiB page has",
                )
            })?;
        let value_size = u16::try_from(data.len())
            .ok()
            .filter(|&s| s <= 0x1FFF)
            .ok_or_else(|| {
                ForensicError::invalid_format("ESE fixture", "tag value is too large for one page")
            })?;
        body.extend_from_slice(data);
        // Tag n lives at `PAGE_SIZE - (n + 1) * 4`, i.e. the array grows backwards from the page's
        // last four bytes. High three bits of the offset field are the tag flags.
        let slot = tag_array_size - (i + 1) * 4;
        tag_array[slot..slot + 2].copy_from_slice(&value_size.to_le_bytes());
        tag_array[slot + 2..slot + 4]
            .copy_from_slice(&(value_offset | (u16::from(*tag_flags) << 13)).to_le_bytes());
    }

    let used = HEADER_SIZE + body.len() + tag_array_size;
    if used > PAGE_SIZE {
        return Err(ForensicError::invalid_format(
            "ESE fixture",
            format!("page {page_number} needs {used} bytes, but a page holds {PAGE_SIZE}"),
        ));
    }
    let available_data_size = PAGE_SIZE - used;

    let mut out = vec![0u8; PAGE_SIZE];
    // checksum (0..8) and last_modification_time (8..16) stay zero: nothing verifies either.
    // previous/next page number (16..24) stay zero: there is only one page per tree.
    out[24..28].copy_from_slice(&page_number.to_le_bytes()); // father_data_page_id
    out[28..30].copy_from_slice(&(available_data_size as u16).to_le_bytes());
    // available_uncommited_data_size (30..32) stays zero.
    out[32..34].copy_from_slice(&(body.len() as u16).to_le_bytes()); // available_data_offset
    out[34..36].copy_from_slice(&(tags.len() as u16).to_le_bytes()); // available_page_tag
    out[36..40].copy_from_slice(&flags.to_le_bytes());
    out[HEADER_SIZE..HEADER_SIZE + body.len()].copy_from_slice(&body);
    out[PAGE_SIZE - tag_array_size..].copy_from_slice(&tag_array);
    Ok(out)
}

/// Every field [`file_header`] writes is at a `HeaderRpr` offset, so the whole struct has to fit in
/// the page — checked here at compile time rather than left to an index panic at run time.
/// `EseDb::from_reader` also parses the header out of the first `min(4096, total_size)` bytes.
const _: () = assert!(std::mem::size_of::<HeaderRpr>() <= PAGE_SIZE);

/// The file header page. Only the fields [`crate::ese::header::Header::from_buff`] validates or a
/// caller reads are set; the rest stay zero, which is also what `Signature::from_buff` reads as a
/// never-written signature and `LogTimestamp` as `Unset`.
fn file_header() -> Vec<u8> {
    file_header_with(PAGE_SIZE as u32, REVISION)
}

/// [`file_header`] for another page size and format revision, for tests of a single page (the
/// rest of this module writes 4 KiB pages only).
pub(crate) fn file_header_with(page_size: u32, revision: u32) -> Vec<u8> {
    let mut out = vec![0u8; PAGE_SIZE];
    // In bounds for every field by the assertion above.
    let put = |out: &mut Vec<u8>, offset: usize, value: u32| {
        out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    put(
        &mut out,
        std::mem::offset_of!(HeaderRpr, file_signature),
        ESE_HEADER_SIGNATURE,
    );
    put(&mut out, std::mem::offset_of!(HeaderRpr, version), VERSION);
    put(
        &mut out,
        std::mem::offset_of!(HeaderRpr, file_format_revision),
        revision,
    );
    put(
        &mut out,
        std::mem::offset_of!(HeaderRpr, creation_file_format_version),
        VERSION,
    );
    put(
        &mut out,
        std::mem::offset_of!(HeaderRpr, creation_file_format_revision),
        revision,
    );
    put(
        &mut out,
        std::mem::offset_of!(HeaderRpr, page_size),
        page_size,
    );
    // A clean shutdown with no required generations, so `requires_log_replay()` is false: a
    // fixture has no log set, and claiming it needs replay would be a lie about its own state.
    put(
        &mut out,
        std::mem::offset_of!(HeaderRpr, state),
        crate::ese::header::DATABASE_CLEAN_SHUTDOWN,
    );
    put(&mut out, std::mem::offset_of!(HeaderRpr, dbid), 1);
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tst {
    use super::*;
    use crate::EseDb;

    #[test]
    fn a_column_id_in_the_wrong_band_is_refused() {
        let columns = TableBuilder::new("Widgets", &[(1, ColumnType::Long, "Id")]).columns;
        // 200 is a variable id; setting it as a fixed one would raise last_fixed_column_id to 200
        // while contributing no bytes.
        let err = Record::new()
            .long(200, 1)
            .encode(&columns)
            .expect_err("must be refused");
        assert!(err.to_string().contains("fixed ids are 1..=127"), "{err}");
        // An id the schema does not have at all.
        let err = Record::new()
            .long(1, 1)
            .long(9, 2)
            .encode(&columns)
            .expect_err("must be refused");
        assert!(
            err.to_string().contains("not in this table's schema"),
            "{err}"
        );
        // A variable id above the 128..=255 band.
        let err = Record::new()
            .variable(300, b"x".to_vec())
            .encode(&columns)
            .expect_err("must be refused");
        assert!(
            err.to_string().contains("variable ids are 128..=255"),
            "{err}"
        );
        // A tagged id below the >= 256 band.
        let err = Record::new()
            .tagged(100, vec![0u8])
            .encode(&columns)
            .expect_err("must be refused");
        assert!(err.to_string().contains("must be >= 256"), "{err}");
    }

    /// A one-table database with one fixed, one variable and one tagged column: the whole record
    /// encoder in a single round trip, so a fixture bug is diagnosed here rather than three layers
    /// up in a SRUM assertion.
    #[test]
    fn a_minimal_database_round_trips_through_the_real_reader() {
        let bytes = EseDbBuilder::new()
            .with_table(
                TableBuilder::new(
                    "Widgets",
                    &[
                        (1, ColumnType::Long, "Id"),
                        (2, ColumnType::LongLong, "Size"),
                        (128, ColumnType::Text, "Label"),
                        (256, ColumnType::Binary, "Blob"),
                    ],
                )
                .with_row(
                    Record::new()
                        .long(1, 7)
                        .long_long(2, -9)
                        .variable(128, b"first".to_vec())
                        .tagged(256, vec![0xDE, 0xAD]),
                )
                .with_row(
                    Record::new()
                        .long(1, 8)
                        .long_long(2, i64::MAX)
                        .variable(128, b"second".to_vec())
                        .tagged(256, vec![0xBE, 0xEF, 0x01]),
                ),
            )
            .build()
            .expect("the fixture must build");

        let db = EseDb::from_bytes(bytes).expect("the fixture must parse as an ESE database");
        assert_eq!(db.table_names(), vec!["Widgets"]);
        let table = db
            .table("widgets")
            .expect("table lookup is case-insensitive");
        assert_eq!(
            table
                .columns()
                .iter()
                .map(|c| c.name.as_str())
                .collect::<Vec<_>>(),
            vec!["Id", "Size", "Label", "Blob"]
        );

        let rows: Vec<_> = table.iter_rows().collect();
        assert_eq!(rows.len(), 2, "both rows must come back");
        // On-disk (tag) order, not reversed.
        assert_eq!(rows[0].get_i64("Id"), Some(7));
        assert_eq!(rows[0].get_i64("Size"), Some(-9));
        assert_eq!(rows[0].get_str("Label").as_deref(), Some("first"));
        assert_eq!(rows[0].get_bytes("Blob"), Some(&[0xDEu8, 0xAD][..]));
        assert_eq!(rows[1].get_i64("Id"), Some(8));
        assert_eq!(rows[1].get_i64("Size"), Some(i64::MAX));
        assert_eq!(rows[1].get_str("Label").as_deref(), Some("second"));
        assert_eq!(rows[1].get_bytes("Blob"), Some(&[0xBEu8, 0xEF, 0x01][..]));
    }

    /// A trailing fixed column left out of a record must read back as absent, and a tagged column
    /// left out likewise — neither may decode to a zero value.
    #[test]
    fn an_omitted_column_reads_back_absent_not_zero() {
        let bytes = EseDbBuilder::new()
            .with_table(
                TableBuilder::new(
                    "Widgets",
                    &[
                        (1, ColumnType::Long, "Id"),
                        (2, ColumnType::LongLong, "Size"),
                        (256, ColumnType::Binary, "Blob"),
                    ],
                )
                .with_row(
                    Record::new()
                        .long(1, 1)
                        .long_long(2, 5)
                        .tagged(256, vec![0xAA]),
                )
                // `Size` is the highest fixed id, so dropping it lowers last_fixed_column_id;
                // `Blob` simply gets no tagged descriptor.
                .with_row(Record::new().long(1, 2)),
            )
            .build()
            .expect("the fixture must build");

        let db = EseDb::from_bytes(bytes).expect("the fixture must parse");
        let rows: Vec<_> = db.table("Widgets").unwrap().iter_rows().collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].get_i64("Size"), Some(5));
        assert_eq!(rows[0].get_bytes("Blob"), Some(&[0xAAu8][..]));
        assert_eq!(rows[1].get_i64("Id"), Some(2));
        assert!(
            rows[1].get("Size").is_some_and(|v| v.is_null()),
            "an omitted trailing fixed column must be Nil, never a zero: {:?}",
            rows[1].get("Size")
        );
        assert_eq!(rows[1].get_i64("Size"), None);
        assert!(
            rows[1].get("Blob").is_some_and(|v| v.is_null()),
            "an omitted tagged column must be Nil: {:?}",
            rows[1].get("Blob")
        );
    }

    /// A fixed column below `last_fixed_column_id` cannot be omitted: the fixed region has no
    /// per-column presence bit, so the encoder must refuse rather than shift every later column.
    #[test]
    fn a_gap_in_the_fixed_region_is_refused_rather_than_shifting_later_columns() {
        let columns = TableBuilder::new(
            "Widgets",
            &[
                (1, ColumnType::Long, "Id"),
                (2, ColumnType::LongLong, "Size"),
            ],
        )
        .columns;
        // `Size` present but `Id` missing: `Id` is below last_fixed_column_id = 2.
        let err = Record::new()
            .long_long(2, 1)
            .encode(&columns)
            .expect_err("must be refused");
        assert!(err.to_string().contains("Id"), "{err}");
    }

    /// A fixed value whose length disagrees with its column type would shift every later column by
    /// the difference, which is exactly the kind of fixture bug that looks like a parser bug.
    #[test]
    fn a_wrong_length_fixed_value_is_refused() {
        let columns = TableBuilder::new("Widgets", &[(1, ColumnType::LongLong, "Size")]).columns;
        let err = Record::new()
            .fixed(1, vec![0u8; 4])
            .encode(&columns)
            .expect_err("a 4-byte value in an 8-byte column must be refused");
        assert!(err.to_string().contains("8 bytes"), "{err}");
    }

    #[test]
    fn removing_a_table_that_was_never_there_is_an_error() {
        let builder = EseDbBuilder::new()
            .with_table(TableBuilder::new("Widgets", &[(1, ColumnType::Long, "Id")]));
        assert!(builder.clone().without_table("Gadgets").is_err());
        let smaller = builder
            .without_table("widgets")
            .expect("case-insensitive removal");
        assert!(smaller.table_names().is_empty());
    }

    #[test]
    fn a_page_needs_more_than_the_common_page_key() {
        // `Page::new` ignores the tag array entirely when `available_page_tag <= 1`, so a table
        // with no rows would silently parse as a table that could not be read.
        assert!(page(1, ROOT_PAGE_FLAG | LEAF_PAGE_FLAG, &[(0, Vec::new())]).is_err());
    }

    #[test]
    fn a_page_that_does_not_fit_is_an_error_not_a_truncated_page() {
        let records = vec![vec![0u8; 1024]; 8];
        let err =
            leaf_page(5, &records, &[]).expect_err("8 KiB of records cannot fit a 4 KiB page");
        assert!(err.to_string().contains("4096"), "{err}");
    }
}
