use forensic_rs::traits::db::ForensicColumnType;
use forensic_rs::utils::time::ForensicTimestamp;
use std::fmt;

/// ESE column type identifiers as defined in the JET API specification.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnType {
    Nil = 0x00,
    Bit = 0x01,
    UnsignedByte = 0x02,
    Short = 0x03,
    Long = 0x04,
    Currency = 0x05,
    IEEESingle = 0x06,
    IEEEDouble = 0x07,
    DateTime = 0x08,
    Binary = 0x09,
    Text = 0x0a,
    LongBinary = 0x0b,
    LongText = 0x0c,
    UnsignedLong = 0x0e,
    LongLong = 0x0f,
    GUID = 0x10,
    UnsignedShort = 0x11,
}

impl ColumnType {
    /// Returns the fixed byte size for fixed-size column types, or `None` for
    /// variable-length types (Binary, Text, LongBinary, LongText).
    pub fn fixed_size(self) -> Option<usize> {
        match self {
            ColumnType::Nil => Some(0),
            ColumnType::Bit => Some(1),
            ColumnType::UnsignedByte => Some(1),
            ColumnType::Short => Some(2),
            ColumnType::Long => Some(4),
            ColumnType::Currency => Some(8),
            ColumnType::IEEESingle => Some(4),
            ColumnType::IEEEDouble => Some(8),
            ColumnType::DateTime => Some(8),
            ColumnType::Binary => None,
            ColumnType::Text => None,
            ColumnType::LongBinary => None,
            ColumnType::LongText => None,
            ColumnType::UnsignedLong => Some(4),
            ColumnType::LongLong => Some(8),
            ColumnType::GUID => Some(16),
            ColumnType::UnsignedShort => Some(2),
        }
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(ColumnType::Nil),
            0x01 => Some(ColumnType::Bit),
            0x02 => Some(ColumnType::UnsignedByte),
            0x03 => Some(ColumnType::Short),
            0x04 => Some(ColumnType::Long),
            0x05 => Some(ColumnType::Currency),
            0x06 => Some(ColumnType::IEEESingle),
            0x07 => Some(ColumnType::IEEEDouble),
            0x08 => Some(ColumnType::DateTime),
            0x09 => Some(ColumnType::Binary),
            0x0a => Some(ColumnType::Text),
            0x0b => Some(ColumnType::LongBinary),
            0x0c => Some(ColumnType::LongText),
            0x0e => Some(ColumnType::UnsignedLong),
            0x0f => Some(ColumnType::LongLong),
            0x10 => Some(ColumnType::GUID),
            0x11 => Some(ColumnType::UnsignedShort),
            _ => None,
        }
    }

    /// Map to `forensic_rs`'s column-type vocabulary.
    ///
    /// A fidelity upgrade over the pre-0.14 SQL bridge, which flattened
    /// `DateTime` and `GUID` into `Binary`: `ForensicColumnType` carries both
    /// natively.
    pub fn forensic_type(self) -> ForensicColumnType {
        match self {
            ColumnType::Nil => ForensicColumnType::Null,
            ColumnType::Bit => ForensicColumnType::Bool,
            ColumnType::UnsignedByte => ForensicColumnType::U8,
            ColumnType::Short => ForensicColumnType::I16,
            ColumnType::Long => ForensicColumnType::I32,
            ColumnType::Currency => ForensicColumnType::I64,
            ColumnType::IEEESingle => ForensicColumnType::F32,
            ColumnType::IEEEDouble => ForensicColumnType::F64,
            ColumnType::DateTime => ForensicColumnType::DateTime,
            ColumnType::Binary => ForensicColumnType::Binary,
            ColumnType::Text => ForensicColumnType::Text,
            ColumnType::LongBinary => ForensicColumnType::Binary,
            ColumnType::LongText => ForensicColumnType::Text,
            ColumnType::UnsignedLong => ForensicColumnType::U32,
            ColumnType::LongLong => ForensicColumnType::I64,
            ColumnType::GUID => ForensicColumnType::Guid,
            ColumnType::UnsignedShort => ForensicColumnType::U16,
        }
    }
}

/// A typed column value decoded from an ESE data record.
/// A `JET_coltypDateTime` value: the 8 bytes as stored, and their readings.
///
/// ESE defines the type as an OLE Automation date (an IEEE-754 double of days since 1899-12-30),
/// which is [`Self::ole`]. Some databases store a Win32 `FILETIME` in the column instead (User
/// Access Logging does), which [`Self::filetime`] reads. The bytes are kept either way, so a value
/// whose OLE reading is out of range is still there, not absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EseDateTime {
    raw: u64,
}

impl EseDateTime {
    pub fn from_raw(raw: u64) -> Self {
        Self { raw }
    }

    /// The 8 bytes as stored, little-endian.
    pub fn raw(&self) -> u64 {
        self.raw
    }

    /// The OLE Automation date the ESE specification defines; `None` when the double is not a
    /// representable date.
    pub fn ole(&self) -> Option<ForensicTimestamp> {
        ForensicTimestamp::try_from_ole_date(f64::from_bits(self.raw)).ok()
    }

    /// The same bytes read as a Win32 `FILETIME`, for a database that stores one in a `DateTime`
    /// column; `None` for zero.
    pub fn filetime(&self) -> Option<ForensicTimestamp> {
        (self.raw != 0).then(|| ForensicTimestamp::from_win_filetime(self.raw))
    }
}

impl fmt::Display for EseDateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ole() {
            Some(ts) => write!(f, "{ts}"),
            None => write!(f, "0x{:016x}", self.raw),
        }
    }
}

/// A text value: the bytes as stored, and the code page its column declares. Reads as a byte
/// slice; `Display` decodes it (see [`decode_text`]).
#[derive(Debug, Clone)]
pub struct TextBytes<B = Vec<u8>> {
    pub bytes: B,
    /// 1200 is UTF-16LE and 1252 Windows-1252; 0 when unknown.
    pub codepage: u32,
}

impl<B: AsRef<[u8]>> TextBytes<B> {
    pub fn decode(&self) -> String {
        decode_text(self.bytes.as_ref(), self.codepage)
    }

    fn to_owned(&self) -> TextBytes {
        TextBytes {
            bytes: self.bytes.as_ref().to_vec(),
            codepage: self.codepage,
        }
    }
}

/// Bytes of a code page nobody declared.
impl<B> From<B> for TextBytes<B> {
    fn from(bytes: B) -> Self {
        TextBytes { bytes, codepage: 0 }
    }
}

impl<B: AsRef<[u8]>> std::ops::Deref for TextBytes<B> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl<B: AsRef<[u8]>> fmt::Display for TextBytes<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.decode())
    }
}

/// The values of a column that holds several.
#[derive(Debug, Clone)]
pub struct MultiValue {
    /// The column's bytes as stored. Offsets and long-value ids are not resolved in them.
    pub raw: Vec<u8>,
    /// The values, in order.
    pub values: Vec<OwnedColumnValue>,
}

impl fmt::Display for MultiValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, value) in self.values.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            value.fmt(f)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub enum ColumnValue<'a> {
    Nil,
    Bit(bool),
    UnsignedByte(u8),
    Short(i16),
    Long(i32),
    Currency(i64),
    IEEESingle(f32),
    IEEEDouble(f64),
    DateTime(EseDateTime),
    /// Variable-length binary data stored inline (≤255 bytes).
    Binary(&'a [u8]),
    /// Variable-length text stored inline (≤255 bytes).
    Text(TextBytes<&'a [u8]>),
    /// Long binary value reassembled from long-value pages.
    LongBinary(Vec<u8>),
    /// Long text value reassembled from long-value pages.
    LongText(TextBytes),
    /// Several values in one column.
    MultiValue(MultiValue),
    UnsignedLong(u32),
    LongLong(i64),
    GUID([u8; 16]),
    UnsignedShort(u16),
}

impl<'a> ColumnValue<'a> {
    /// Record the code page of the column a text value came from.
    fn in_codepage(mut self, codepage: u32) -> Self {
        match &mut self {
            ColumnValue::Text(t) => t.codepage = codepage,
            ColumnValue::LongText(t) => t.codepage = codepage,
            ColumnValue::MultiValue(many) => {
                for value in &mut many.values {
                    if let OwnedColumnValue::Text(t) | OwnedColumnValue::LongText(t) = value {
                        t.codepage = codepage;
                    }
                }
            }
            _ => {}
        }
        self
    }

    /// Decode a fixed-size column value from a raw byte slice.
    pub fn from_fixed(coltyp: ColumnType, data: &'a [u8]) -> Option<Self> {
        match coltyp {
            ColumnType::Nil => Some(ColumnValue::Nil),
            ColumnType::Bit => data.first().map(|&b| ColumnValue::Bit(b != 0)),
            ColumnType::UnsignedByte => data.first().map(|&b| ColumnValue::UnsignedByte(b)),
            ColumnType::Short => data
                .get(..2)
                .map(|b| ColumnValue::Short(i16::from_le_bytes(b.try_into().unwrap()))),
            ColumnType::Long => data
                .get(..4)
                .map(|b| ColumnValue::Long(i32::from_le_bytes(b.try_into().unwrap()))),
            ColumnType::Currency => data
                .get(..8)
                .map(|b| ColumnValue::Currency(i64::from_le_bytes(b.try_into().unwrap()))),
            ColumnType::IEEESingle => data
                .get(..4)
                .map(|b| ColumnValue::IEEESingle(f32::from_le_bytes(b.try_into().unwrap()))),
            ColumnType::IEEEDouble => data
                .get(..8)
                .map(|b| ColumnValue::IEEEDouble(f64::from_le_bytes(b.try_into().unwrap()))),
            // JET_coltypDateTime stores an 8-byte IEEE-754 double: an OLE
            // Automation date (days since 1899-12-30, per the JET/ESE
            // specification) — *not* a raw Win32 FILETIME integer. Verified
            // against `artifacts/sru/SRUDB.dat`: reinterpreting a real
            // AppResourceUsage.TimeStamp value's bit pattern as f64 yields
            // ~44117.84 (≈ 2020-10-29), matching the fixture's known era;
            // reading the same bytes as a raw FILETIME u64 (the pre-existing,
            // and until now unnoticed, decoder bug) yields year 16419. An
            // out-of-range double degrades to `None` (column reads as absent)
            // rather than fabricating an epoch substitute.
            // The bytes are kept: `EseDateTime::ole` reads them as the OLE date, and is `None`
            // when that is out of range rather than the column reading as absent.
            ColumnType::DateTime => data.get(..8).map(|b| {
                ColumnValue::DateTime(EseDateTime::from_raw(u64::from_le_bytes(
                    b.try_into().unwrap(),
                )))
            }),
            ColumnType::UnsignedLong => data
                .get(..4)
                .map(|b| ColumnValue::UnsignedLong(u32::from_le_bytes(b.try_into().unwrap()))),
            ColumnType::LongLong => data
                .get(..8)
                .map(|b| ColumnValue::LongLong(i64::from_le_bytes(b.try_into().unwrap()))),
            ColumnType::GUID => data.get(..16).map(|b| {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(b);
                ColumnValue::GUID(arr)
            }),
            ColumnType::UnsignedShort => data
                .get(..2)
                .map(|b| ColumnValue::UnsignedShort(u16::from_le_bytes(b.try_into().unwrap()))),
            _ => None,
        }
    }

    /// Decode an inline variable-length column value.
    pub fn from_variable(coltyp: ColumnType, data: &'a [u8]) -> Self {
        match coltyp {
            ColumnType::Text => ColumnValue::Text(data.into()),
            ColumnType::Binary => ColumnValue::Binary(data),
            ColumnType::LongText => ColumnValue::LongText(data.to_vec().into()),
            ColumnType::LongBinary => ColumnValue::LongBinary(data.to_vec()),
            // A fixed-size type stored as a tagged column (UAL's `Day1`..`Day366` are tagged
            // UnsignedShorts) is still that type when its data has that size. Any other size is
            // kept as bytes, never coerced.
            _ => match coltyp.fixed_size() {
                Some(size) if size == data.len() => {
                    Self::from_fixed(coltyp, data).unwrap_or(ColumnValue::Binary(data))
                }
                _ => ColumnValue::Binary(data),
            },
        }
    }
}

impl fmt::Display for ColumnValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ColumnValue::Nil => write!(f, "<nil>"),
            ColumnValue::Bit(v) => write!(f, "{v}"),
            ColumnValue::UnsignedByte(v) => write!(f, "{v}"),
            ColumnValue::Short(v) => write!(f, "{v}"),
            ColumnValue::Long(v) => write!(f, "{v}"),
            ColumnValue::Currency(v) => write!(f, "{v}"),
            ColumnValue::IEEESingle(v) => write!(f, "{v}"),
            ColumnValue::IEEEDouble(v) => write!(f, "{v}"),
            ColumnValue::DateTime(v) => write!(f, "{v}"),
            ColumnValue::UnsignedLong(v) => write!(f, "{v}"),
            ColumnValue::LongLong(v) => write!(f, "{v}"),
            ColumnValue::UnsignedShort(v) => write!(f, "{v}"),
            ColumnValue::GUID(b) => write!(f, "{}", format_guid(b)),
            ColumnValue::Binary(b) => write!(f, "{}", bytes_to_hex(b)),
            ColumnValue::Text(b) => b.fmt(f),
            ColumnValue::LongBinary(b) => write!(f, "{}", bytes_to_hex(b)),
            ColumnValue::LongText(b) => b.fmt(f),
            ColumnValue::MultiValue(v) => v.fmt(f),
        }
    }
}

/// Metadata for a single ESE column, typically obtained from the catalog.
#[derive(Debug, Clone)]
pub struct ColumnDef {
    /// Column ID (fixed: 1–127, variable: 128–255, tagged: ≥ 256).
    pub id: u16,
    pub col_type: ColumnType,
    pub name: String,
    /// ESE column flags (cbMax, fNotNull, fVersion, fAutoIncrement, …).
    pub flags: u32,
    /// Code page (relevant for Text / LongText columns; 1200 = UTF-16LE, 1252 = Windows-1252).
    pub codepage: u32,
    /// The catalog's `SpaceUsage`: the column's maximum size in bytes, and for a fixed
    /// `Binary` or `Text` column the width it takes in every record. 0 when unknown.
    pub size: u32,
}

impl ColumnDef {
    /// The bytes this column takes in a record's fixed data, when its type or the catalog says.
    pub fn fixed_width(&self) -> Option<usize> {
        match self.col_type {
            ColumnType::Binary | ColumnType::Text if self.is_fixed() && self.size > 0 => {
                Some(self.size as usize)
            }
            other => other.fixed_size(),
        }
    }

    pub fn is_fixed(&self) -> bool {
        self.id >= 1 && self.id <= 127
    }
    pub fn is_variable(&self) -> bool {
        self.id >= 128 && self.id <= 255
    }
    pub fn is_tagged(&self) -> bool {
        self.id >= 256
    }
}

/// What a scan has lost, and how many bytes of long or decompressed values it may still copy
/// into rows.
pub(crate) struct Tally {
    pub(crate) lost: u64,
    pub(crate) left: u64,
    /// Where in the schema the columns of the last record decoded that could not be read, or
    /// not whole, are.
    pub(crate) unread: Vec<usize>,
}

impl Tally {
    /// Take `len` bytes from what is left, if they are there.
    fn affords(&mut self, len: usize) -> bool {
        let len = len as u64;
        let fits = len <= self.left;
        if fits {
            self.left -= len;
        }
        fits
    }
}

/// Schema for one ESE table: its name and an ordered list of column definitions.
#[derive(Debug, Clone)]
pub struct TableSchema {
    pub name: String,
    /// All columns sorted by `id` ascending.
    pub columns: Vec<ColumnDef>,
}

impl TableSchema {
    /// Decode a data record into `(column_name, value)` pairs.
    ///
    /// Pass an `lv_store` to resolve `LongText`/`LongBinary` columns whose
    /// values are stored in the table's long-value B-tree.  Pass `None` when
    /// iterating the catalog itself (MSysObjects has no LV tree).
    ///
    /// Columns not present in this schema are silently skipped. A fixed column with an id beyond
    /// `last_fixed_column_id`, or flagged in the null bitmap, is `Nil`; so is a variable column
    /// beyond `last_variable_column_id` or flagged NULL in its offset, and a tagged column the
    /// record has no descriptor for.
    pub fn decode_record<'a>(
        &self,
        entry: &'a crate::ese::page::entries::table_value::TableValueEntry<'a>,
        lv_store: Option<&crate::ese::lv::LongValueStore>,
    ) -> Vec<(String, ColumnValue<'a>)> {
        let mut tally = Tally {
            unread: Vec::new(),
            lost: 0,
            left: lv_store.map_or_else(|| crate::ese::budget(0), |s| s.budget()),
        };
        self.columns
            .iter()
            .map(|c| c.name.clone())
            .zip(self.decode_values(entry, lv_store, &mut tally))
            .collect()
    }

    /// The values of [`Self::decode_record`] in column order, without the names, charging
    /// `tally` for what it copies and counting there what it could not return.
    pub(crate) fn decode_values<'a>(
        &self,
        entry: &'a crate::ese::page::entries::table_value::TableValueEntry<'a>,
        lv_store: Option<&crate::ese::lv::LongValueStore>,
        tally: &mut Tally,
    ) -> Vec<ColumnValue<'a>> {
        use crate::ese::compression::decompress;
        use crate::ese::page::entries::table_value::{
            TAGGED_COMPRESSED, TAGGED_LONG_VALUE, TAGGED_MULTI_VALUE, TAGGED_TWO_VALUES,
        };

        let hdr = &entry.header;
        let rec = &entry.data;
        let last_fixed = hdr.last_fixed_column_id as u16;

        // The fixed data is the present fixed columns' bytes, back to back, followed by the null
        // bitmap: one bit per fixed column up to `last_fixed_column_id`.
        let fixed_data_size: usize = self
            .columns
            .iter()
            .filter(|c| c.is_fixed() && c.id <= last_fixed)
            .filter_map(|c| c.fixed_width())
            .fold(0, usize::saturating_add);
        let fixed_data = &rec.pre_tagged_data[..fixed_data_size.min(rec.pre_tagged_data.len())];
        // The bitmap is the last bytes before the variable offset array, not what follows the
        // columns this schema knows: a record can carry more.
        let bitmap_len = usize::from(last_fixed).div_ceil(8);
        let null_bitmap =
            &rec.pre_tagged_data[rec.pre_tagged_data.len().saturating_sub(bitmap_len)..];
        let fixed_is_null = |id: u16| {
            let bit = (id - 1) as usize;
            null_bitmap
                .get(bit / 8)
                .is_some_and(|byte| byte & (1 << (bit % 8)) != 0)
        };

        let mut fixed_offset = 0usize;
        let mut fixed_offsets: std::collections::BTreeMap<u16, usize> =
            std::collections::BTreeMap::new();
        for col in self.columns.iter().filter(|c| c.is_fixed()) {
            fixed_offsets.insert(col.id, fixed_offset);
            if let Some(sz) = col.fixed_width() {
                // Widths come from the catalog: a hostile one must not overflow.
                fixed_offset = fixed_offset.saturating_add(sz);
            }
        }

        let offsets = rec.var_column_offsets;
        let num_var = offsets.len() / 2;
        let var_offset = |idx: usize| u16::from_le_bytes([offsets[idx * 2], offsets[idx * 2 + 1]]);

        let mut result = Vec::with_capacity(self.columns.len());
        tally.unread.clear();

        for (index, col) in self.columns.iter().enumerate() {
            let lost = tally.lost;
            let value = if col.is_fixed() {
                if col.id > last_fixed || fixed_is_null(col.id) {
                    ColumnValue::Nil
                } else {
                    let off = fixed_offsets.get(&col.id).copied().unwrap_or(usize::MAX);
                    let sz = col.fixed_width().unwrap_or(0);
                    match fixed_data.get(off..off.saturating_add(sz)) {
                        Some(bytes) => match col.col_type {
                            ColumnType::Binary | ColumnType::Text => {
                                ColumnValue::from_variable(col.col_type, bytes)
                            }
                            other => ColumnValue::from_fixed(other, bytes).unwrap_or_else(|| {
                                tally.lost += 1;
                                ColumnValue::Nil
                            }),
                        },
                        // The record ends before a value it says it holds.
                        None => {
                            tally.lost += 1;
                            ColumnValue::Nil
                        }
                    }
                }
            } else if col.is_variable() {
                // Variable column index within the offset array (0-based, col ID 128 = index 0).
                let idx = (col.id - 128) as usize;
                if col.id > hdr.last_variable_column_id as u16 || idx >= num_var {
                    ColumnValue::Nil
                } else {
                    let raw = var_offset(idx);
                    let end = (raw & 0x7FFF) as usize;
                    let start = if idx == 0 {
                        0
                    } else {
                        (var_offset(idx - 1) & 0x7FFF) as usize
                    };
                    match rec.var_data.get(start..end) {
                        _ if raw & 0x8000 != 0 => ColumnValue::Nil,
                        Some([]) => ColumnValue::Nil,
                        Some(bytes) => ColumnValue::from_variable(col.col_type, bytes),
                        // The offsets point outside the record.
                        None => {
                            tally.lost += 1;
                            ColumnValue::Nil
                        }
                    }
                }
            } else {
                match rec.tagged_columns.iter().find(|tc| tc.id == col.id) {
                    Some(tc) => {
                        let flags = tc.type_flags.unwrap_or(0);
                        let is_lv_type =
                            matches!(col.col_type, ColumnType::LongText | ColumnType::LongBinary);
                        let in_lv_tree = flags & TAGGED_LONG_VALUE != 0
                            || (tc.type_flags.is_none()
                                && is_lv_type
                                && tc.data.len() == 4
                                && lv_store.is_some());
                        if flags & (TAGGED_MULTI_VALUE | TAGGED_TWO_VALUES) != 0 {
                            multi_value(col.col_type, flags, tc.data, lv_store, tally)
                        } else if in_lv_tree {
                            // The data is a long-value id: the value is in the table's LV tree.
                            // An id that can't be followed (not 4 or 8 bytes, on a column that has no
                            // long values, or not in the tree) is no value: never the id itself.
                            let lvid = long_value_id(tc.data).filter(|_| is_lv_type);
                            let found = lvid.and_then(|id| lv_store?.get(id));
                            let complete =
                                lvid.is_some_and(|id| lv_store.is_some_and(|s| s.is_complete(id)));
                            let found = found.filter(|data| tally.affords(data.len()));
                            if found.is_none() || !complete {
                                tally.lost += 1;
                            }
                            match found {
                                Some(lv_data)
                                    if col.col_type == ColumnType::LongText && complete =>
                                {
                                    ColumnValue::LongText(lv_data.to_vec().into())
                                }
                                Some(lv_data) => ColumnValue::LongBinary(lv_data.to_vec()),
                                None => ColumnValue::Nil,
                            }
                        } else if flags & TAGGED_COMPRESSED != 0 {
                            // What isn't decompressed stays bytes, never text
                            // read out of compressed data.
                            let out = is_lv_type.then(|| decompress(tc.data)).flatten();
                            match out {
                                Some(out) if !tally.affords(out.len()) => {
                                    tally.lost += 1;
                                    ColumnValue::Nil
                                }
                                Some(out) if col.col_type == ColumnType::LongText => {
                                    ColumnValue::LongText(out.into())
                                }
                                Some(out) => ColumnValue::LongBinary(out),
                                None => {
                                    tally.lost += 1;
                                    ColumnValue::Binary(tc.data)
                                }
                            }
                        } else {
                            ColumnValue::from_variable(col.col_type, tc.data)
                        }
                    }
                    None => ColumnValue::Nil,
                }
            };
            if tally.lost > lost {
                tally.unread.push(index);
            }
            result.push(value.in_codepage(col.codepage));
        }
        result
    }
}

/// The entries of a multi-value: `(is a long-value id, bytes)` each. `None` when the sizes or
/// offsets don't fit the data.
///
/// The two-value form is the first value's size in one byte, then both values. Otherwise the data
/// starts with a 16-bit offset per value, the first one saying how long that array is; bit 15 of
/// an offset marks a value kept in the long-value tree.
fn multi_value_entries(flags: u8, data: &[u8]) -> Option<Vec<(bool, &[u8])>> {
    use crate::ese::page::entries::table_value::TAGGED_TWO_VALUES;

    if flags & TAGGED_TWO_VALUES != 0 {
        let (&size, rest) = data.split_first()?;
        let (first, second) = rest.split_at_checked(usize::from(size))?;
        return Some(vec![(false, first), (false, second)]);
    }
    let raw: Vec<u16> = {
        let array = usize::from(u16::from_le_bytes(*data.first_chunk::<2>()?) & 0x7FFF);
        if array < 2 || !array.is_multiple_of(2) {
            return None;
        }
        data.get(..array)?
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect()
    };
    let ends = raw
        .iter()
        .skip(1)
        .map(|next| usize::from(next & 0x7FFF))
        .chain([data.len()]);
    // Offsets ascend, so the entries are disjoint slices: together no longer than the data.
    raw.iter()
        .zip(ends)
        .map(|(&start, end)| {
            let bytes = data.get(usize::from(start & 0x7FFF)..end)?;
            Some((start & 0x8000 != 0, bytes))
        })
        .collect()
}

/// A long-value id as a record holds it: 4 or 8 bytes, little-endian.
fn long_value_id(bytes: &[u8]) -> Option<u64> {
    matches!(bytes.len(), 4 | 8).then(|| {
        bytes
            .iter()
            .rev()
            .fold(0u64, |id, &byte| (id << 8) | u64::from(byte))
    })
}

/// Decode a column holding several values. What can't be taken apart stays bytes; a value that
/// can't be resolved is NULL; both are counted as lost.
fn multi_value<'a>(
    col_type: ColumnType,
    flags: u8,
    data: &'a [u8],
    lv_store: Option<&crate::ese::lv::LongValueStore>,
    tally: &mut Tally,
) -> ColumnValue<'a> {
    use crate::ese::page::entries::table_value::TAGGED_COMPRESSED;

    let Some(entries) = multi_value_entries(flags, data) else {
        tally.lost += 1;
        return ColumnValue::Binary(data);
    };
    let is_lv_type = matches!(col_type, ColumnType::LongText | ColumnType::LongBinary);
    let values = entries
        .into_iter()
        .enumerate()
        .map(|(i, (separated, bytes))| {
            if separated {
                let id = long_value_id(bytes).filter(|_| is_lv_type);
                let found = id.and_then(|id| lv_store?.get(id));
                let complete = id.is_some_and(|id| lv_store.is_some_and(|s| s.is_complete(id)));
                let found = found.filter(|value| tally.affords(value.len()));
                if found.is_none() || !complete {
                    tally.lost += 1;
                }
                return match found {
                    Some(value) if col_type == ColumnType::LongText && complete => {
                        OwnedColumnValue::LongText(value.to_vec().into())
                    }
                    Some(value) => OwnedColumnValue::LongBinary(value.to_vec()),
                    None => OwnedColumnValue::Nil,
                };
            }
            if i == 0 && flags & TAGGED_COMPRESSED != 0 {
                let out = is_lv_type
                    .then(|| crate::ese::compression::decompress(bytes))
                    .flatten()
                    .filter(|out| tally.affords(out.len()));
                return match out {
                    Some(out) if col_type == ColumnType::LongText => {
                        OwnedColumnValue::LongText(out.into())
                    }
                    Some(out) => OwnedColumnValue::LongBinary(out),
                    None => {
                        tally.lost += 1;
                        OwnedColumnValue::Binary(bytes.to_vec())
                    }
                };
            }
            ColumnValue::from_variable(col_type, bytes).into()
        })
        .collect();
    ColumnValue::MultiValue(MultiValue {
        raw: data.to_vec(),
        values,
    })
}

// ─── OwnedColumnValue ────────────────────────────────────────────────────────

/// Owned variant of `ColumnValue`, suitable for use in long-lived structures
/// (e.g. `Row`) that outlive any individual page buffer.
#[derive(Debug, Clone)]
pub enum OwnedColumnValue {
    Nil,
    Bit(bool),
    UnsignedByte(u8),
    Short(i16),
    Long(i32),
    Currency(i64),
    IEEESingle(f32),
    IEEEDouble(f64),
    DateTime(EseDateTime),
    Binary(Vec<u8>),
    /// Text bytes as stored; `Display` decodes them.
    Text(TextBytes),
    LongBinary(Vec<u8>),
    /// Long-text bytes as stored; `Display` decodes them.
    LongText(TextBytes),
    /// Several values in one column; [`Self::as_multi_value`] gives them.
    MultiValue(MultiValue),
    UnsignedLong(u32),
    LongLong(i64),
    GUID([u8; 16]),
    UnsignedShort(u16),
}

impl<'a> From<ColumnValue<'a>> for OwnedColumnValue {
    fn from(cv: ColumnValue<'a>) -> Self {
        match cv {
            ColumnValue::Nil => OwnedColumnValue::Nil,
            ColumnValue::Bit(v) => OwnedColumnValue::Bit(v),
            ColumnValue::UnsignedByte(v) => OwnedColumnValue::UnsignedByte(v),
            ColumnValue::Short(v) => OwnedColumnValue::Short(v),
            ColumnValue::Long(v) => OwnedColumnValue::Long(v),
            ColumnValue::Currency(v) => OwnedColumnValue::Currency(v),
            ColumnValue::IEEESingle(v) => OwnedColumnValue::IEEESingle(v),
            ColumnValue::IEEEDouble(v) => OwnedColumnValue::IEEEDouble(v),
            ColumnValue::DateTime(v) => OwnedColumnValue::DateTime(v),
            ColumnValue::Binary(b) => OwnedColumnValue::Binary(b.to_vec()),
            ColumnValue::Text(b) => OwnedColumnValue::Text(b.to_owned()),
            ColumnValue::LongBinary(v) => OwnedColumnValue::LongBinary(v),
            ColumnValue::LongText(v) => OwnedColumnValue::LongText(v),
            ColumnValue::MultiValue(v) => OwnedColumnValue::MultiValue(v),
            ColumnValue::UnsignedLong(v) => OwnedColumnValue::UnsignedLong(v),
            ColumnValue::LongLong(v) => OwnedColumnValue::LongLong(v),
            ColumnValue::GUID(b) => OwnedColumnValue::GUID(b),
            ColumnValue::UnsignedShort(v) => OwnedColumnValue::UnsignedShort(v),
        }
    }
}

impl OwnedColumnValue {
    /// Returns `true` if this value is `Nil`.
    pub fn is_null(&self) -> bool {
        matches!(self, OwnedColumnValue::Nil)
    }

    /// Decode and return text for `Text` or `LongText` variants.
    ///
    /// Returns `None` for all other types.
    pub fn as_string(&self) -> Option<String> {
        match self {
            OwnedColumnValue::Text(b) | OwnedColumnValue::LongText(b) => Some(b.decode()),
            _ => None,
        }
    }

    /// Coerce any integer variant to `i64`.
    ///
    /// Maps `UnsignedByte`, `Short`, `Long`, `Currency`, `LongLong`,
    /// `UnsignedLong`, `UnsignedShort`, and `Bit` (0/1). Returns `None` for
    /// non-integer types.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            OwnedColumnValue::Bit(v) => Some(*v as i64),
            OwnedColumnValue::UnsignedByte(v) => Some(*v as i64),
            OwnedColumnValue::Short(v) => Some(*v as i64),
            OwnedColumnValue::Long(v) => Some(*v as i64),
            OwnedColumnValue::Currency(v) => Some(*v),
            OwnedColumnValue::LongLong(v) => Some(*v),
            OwnedColumnValue::UnsignedLong(v) => Some(*v as i64),
            OwnedColumnValue::UnsignedShort(v) => Some(*v as i64),
            _ => None,
        }
    }

    /// Coerce a float variant to `f64`.
    ///
    /// Maps `IEEESingle` and `IEEEDouble`. Returns `None` for other types.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            OwnedColumnValue::IEEESingle(v) => Some(*v as f64),
            OwnedColumnValue::IEEEDouble(v) => Some(*v),
            _ => None,
        }
    }

    /// Return raw bytes for `Binary` or `LongBinary` variants.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            OwnedColumnValue::Binary(b) | OwnedColumnValue::LongBinary(b) => Some(b),
            _ => None,
        }
    }

    /// The values of a column that holds several.
    pub fn as_multi_value(&self) -> Option<&[OwnedColumnValue]> {
        match self {
            OwnedColumnValue::MultiValue(v) => Some(&v.values),
            _ => None,
        }
    }

    /// Return the boolean value of a `Bit` column.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            OwnedColumnValue::Bit(v) => Some(*v),
            _ => None,
        }
    }

    /// The OLE Automation date of a `DateTime` column (see [`EseDateTime::ole`]).
    pub fn as_datetime(&self) -> Option<ForensicTimestamp> {
        self.as_ese_datetime().and_then(|v| v.ole())
    }

    /// A `DateTime` column's value, with its raw bytes and both readings.
    pub fn as_ese_datetime(&self) -> Option<EseDateTime> {
        match self {
            OwnedColumnValue::DateTime(v) => Some(*v),
            _ => None,
        }
    }

    /// Return the 16-byte GUID.
    pub fn as_guid(&self) -> Option<[u8; 16]> {
        match self {
            OwnedColumnValue::GUID(b) => Some(*b),
            _ => None,
        }
    }
}

impl fmt::Display for OwnedColumnValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OwnedColumnValue::Nil => write!(f, "<nil>"),
            OwnedColumnValue::Bit(v) => write!(f, "{v}"),
            OwnedColumnValue::UnsignedByte(v) => write!(f, "{v}"),
            OwnedColumnValue::Short(v) => write!(f, "{v}"),
            OwnedColumnValue::Long(v) => write!(f, "{v}"),
            OwnedColumnValue::Currency(v) => write!(f, "{v}"),
            OwnedColumnValue::IEEESingle(v) => write!(f, "{v}"),
            OwnedColumnValue::IEEEDouble(v) => write!(f, "{v}"),
            OwnedColumnValue::DateTime(v) => write!(f, "{v}"),
            OwnedColumnValue::UnsignedLong(v) => write!(f, "{v}"),
            OwnedColumnValue::LongLong(v) => write!(f, "{v}"),
            OwnedColumnValue::UnsignedShort(v) => write!(f, "{v}"),
            OwnedColumnValue::GUID(b) => write!(f, "{}", format_guid(b)),
            OwnedColumnValue::Binary(b) => write!(f, "{}", bytes_to_hex(b)),
            OwnedColumnValue::Text(b) => b.fmt(f),
            OwnedColumnValue::LongBinary(b) => write!(f, "{}", bytes_to_hex(b)),
            OwnedColumnValue::LongText(b) => b.fmt(f),
            OwnedColumnValue::MultiValue(v) => v.fmt(f),
        }
    }
}

// ─── Text / binary helpers ───────────────────────────────────────────────────

/// Decode text in the code page its column declares.
///
/// 1200 is UTF-16LE and 1252 Windows-1252. Some 1252 columns hold UTF-16 (Windows Search's
/// `CatalogName`), so bytes that plainly are UTF-16 are read as such. An odd number of bytes under
/// 1200, and any other code page, go to [`bytes_to_string`].
pub fn decode_text(bytes: &[u8], codepage: u32) -> String {
    match codepage {
        1200 if bytes.len().is_multiple_of(2) => utf16le(bytes),
        1252 if !is_likely_utf16le(bytes) => bytes.iter().map(|&b| windows_1252(b)).collect(),
        _ => bytes_to_string(bytes),
    }
}

/// The terminator a long value carries is not part of the text; a NUL inside it is kept.
fn utf16le(bytes: &[u8]) -> String {
    let units = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    let mut text: String = char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    text.truncate(text.trim_end_matches('\0').len());
    text
}

/// Windows-1252 differs from Latin-1 only in 0x80..0xA0; the five bytes it leaves undefined stay
/// the control characters.
fn windows_1252(byte: u8) -> char {
    const HIGH: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    match byte {
        0x80..=0x9F => HIGH[usize::from(byte - 0x80)],
        _ => char::from(byte),
    }
}

/// Decode a byte slice of unknown code page: UTF-16LE when the data looks like it
/// (>50 % of second bytes in consecutive u16 pairs are zero), otherwise
/// interprets as UTF-8 with lossy replacement.
pub fn bytes_to_string(bytes: &[u8]) -> String {
    if is_likely_utf16le(bytes) {
        utf16le(bytes)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn is_likely_utf16le(bytes: &[u8]) -> bool {
    if bytes.len() < 4 || !bytes.len().is_multiple_of(2) {
        return false;
    }
    let zero_second = bytes.chunks_exact(2).filter(|c| c[1] == 0).count();
    zero_second * 2 > bytes.len() / 2 // >50 % of pairs have zero high byte
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

fn format_guid(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-\
         {:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[3],
        b[2],
        b[1],
        b[0],
        b[5],
        b[4],
        b[7],
        b[6],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

/// Decode the `var_idx`-th variable column from the overflow region.
///
// ─── Tests ───────────────────────────────────────────────────────────────────
#[cfg(test)]
mod tst {
    use super::ColumnType;

    #[test]
    fn a_tagged_fixed_size_column_decodes_as_its_type() {
        let day = super::ColumnValue::from_variable(ColumnType::UnsignedShort, &[59, 0]);
        assert!(
            matches!(day, super::ColumnValue::UnsignedShort(59)),
            "{day:?}"
        );
        // The wrong size stays bytes: nothing is coerced.
        let odd = super::ColumnValue::from_variable(ColumnType::UnsignedShort, &[1, 2, 3]);
        assert!(matches!(odd, super::ColumnValue::Binary(_)), "{odd:?}");
    }

    #[test]
    fn fixed_sizes_are_correct() {
        assert_eq!(Some(0), ColumnType::Nil.fixed_size());
        assert_eq!(Some(1), ColumnType::Bit.fixed_size());
        assert_eq!(Some(1), ColumnType::UnsignedByte.fixed_size());
        assert_eq!(Some(2), ColumnType::Short.fixed_size());
        assert_eq!(Some(4), ColumnType::Long.fixed_size());
        assert_eq!(Some(8), ColumnType::Currency.fixed_size());
        assert_eq!(Some(4), ColumnType::IEEESingle.fixed_size());
        assert_eq!(Some(8), ColumnType::IEEEDouble.fixed_size());
        assert_eq!(Some(8), ColumnType::DateTime.fixed_size());
        assert_eq!(None, ColumnType::Binary.fixed_size());
        assert_eq!(None, ColumnType::Text.fixed_size());
        assert_eq!(None, ColumnType::LongBinary.fixed_size());
        assert_eq!(None, ColumnType::LongText.fixed_size());
        assert_eq!(Some(4), ColumnType::UnsignedLong.fixed_size());
        assert_eq!(Some(8), ColumnType::LongLong.fixed_size());
        assert_eq!(Some(16), ColumnType::GUID.fixed_size());
        assert_eq!(Some(2), ColumnType::UnsignedShort.fixed_size());
    }

    #[test]
    fn from_u8_roundtrip() {
        for v in [
            0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0e,
            0x0f, 0x10, 0x11,
        ] {
            assert!(ColumnType::from_u8(v).is_some(), "missing {v:#04x}");
        }
        assert!(ColumnType::from_u8(0x0d).is_none()); // SLV reserved
        assert!(ColumnType::from_u8(0xff).is_none());
    }

    #[test]
    fn datetime_column_decodes_as_ole_automation_date_not_filetime() {
        // Real bytes from `artifacts/sru/SRUDB.dat`'s AppResourceUsage
        // TimeStamp column (verified against the fixture directly): the
        // raw 8 bytes, read as an OLE Automation date (the JET/ESE
        // JET_coltypDateTime encoding), decode to 2020-10-13 — plausible
        // for this fixture's known era. Reading the same bytes as a raw
        // Win32 FILETIME integer (the pre-existing bug) produced year 16419.
        let raw: u64 = 4676296323666758133;
        let bytes = raw.to_le_bytes();
        let value = super::ColumnValue::from_fixed(ColumnType::DateTime, &bytes)
            .expect("DateTime column should decode");
        let super::ColumnValue::DateTime(dt) = value else {
            panic!("expected DateTime variant");
        };
        let ts = dt.ole().expect("an in-range OLE date");
        assert_eq!(2020, ts.year());
        assert_eq!(10, ts.month());
        assert_eq!(13, ts.day());
    }

    #[test]
    fn datetime_column_keeps_an_out_of_range_ole_date_as_its_bytes() {
        // A bit pattern whose f64 interpretation is out of Timestamp128's
        // representable range has no OLE reading -- never a clamped/epoch
        // timestamp -- but the value itself is kept, not dropped.
        let bytes = f64::MAX.to_le_bytes();
        let Some(super::ColumnValue::DateTime(dt)) =
            super::ColumnValue::from_fixed(ColumnType::DateTime, &bytes)
        else {
            panic!("the column must decode to its bytes");
        };
        assert_eq!(dt.ole(), None);
        assert_eq!(dt.raw(), f64::MAX.to_bits());
    }

    #[test]
    fn a_filetime_in_a_datetime_column_is_readable_as_one() {
        // User Access Logging stores FILETIMEs in DateTime columns: read as an
        // OLE double they are a denormal near zero, i.e. 1899-12-30.
        let filetime: u64 = 133_514_430_235_959_706; // 2024-02-03T14:10:23.5959706Z
        let dt = super::EseDateTime::from_raw(filetime);
        assert_eq!(dt.ole().map(|t| t.year()), Some(1899));
        let ts = dt.filetime().unwrap();
        assert_eq!((ts.year(), ts.month(), ts.day()), (2024, 2, 3));
        assert_eq!(super::EseDateTime::from_raw(0).filetime(), None);
    }
}
