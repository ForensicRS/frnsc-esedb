//! A synthetic `Windows.edb`: the tables the Windows Search parser reads, with a few of their
//! columns. The numbers before a property's name differ between real databases.

use super::{EseDbBuilder, Record, TableBuilder};
use crate::ese::column::ColumnType;
use forensic_rs::err::ForensicResult;

/// 2020-10-13T14:00:00Z as a `FILETIME`.
pub const MODIFIED: u64 = 132_470_712_000_000_000;
const HOUR: u64 = 3600 * 10_000_000;
/// A day earlier.
pub const CREATED: u64 = MODIFIED - 24 * HOUR;
/// An hour later.
pub const ACCESSED: u64 = MODIFIED + HOUR;
/// Two hours later: when the index took the item in.
pub const GATHERED: u64 = MODIFIED + 2 * HOUR;
/// Three hours later: when the activity started.
pub const STARTED: u64 = MODIFIED + 3 * HOUR;
/// Four hours later: when the link was visited.
pub const VISITED: u64 = MODIFIED + 4 * HOUR;
/// What the gatherer keeps as an item's modified time.
pub const CRAWLED: u64 = MODIFIED - HOUR;

pub const PROPERTY_STORE: &str = "SystemIndex_PropertyStore";
pub const GATHER: &str = "SystemIndex_Gthr";
pub const GATHER_PATHS: &str = "SystemIndex_GthrPth";

const PROPERTIES: &[(u16, ColumnType, &str)] = &[
    (1, ColumnType::UnsignedLong, "WorkID"),
    (256, ColumnType::LongText, "33-System_ItemUrl"),
    (257, ColumnType::LongText, "4447-System_ItemPathDisplay"),
    (258, ColumnType::Binary, "13F-System_Size"),
    (259, ColumnType::Binary, "15F-System_DateModified"),
    (260, ColumnType::Binary, "16F-System_DateCreated"),
    (261, ColumnType::Binary, "17F-System_DateAccessed"),
    (262, ColumnType::Binary, "4631F-System_Search_GatherTime"),
    (263, ColumnType::LongText, "4625-System_Search_AutoSummary"),
    (264, ColumnType::LongBinary, "4456-System_Kind"),
    (265, ColumnType::Long, "99-System_Odd_Number"),
    (266, ColumnType::LongBinary, "98-System_Odd_Blob"),
    (
        267,
        ColumnType::Binary,
        "4130-System_ActivityHistory_StartTime",
    ),
    (
        268,
        ColumnType::Binary,
        "4137-System_ActivityHistory_LocalStartTime",
    ),
    (
        269,
        ColumnType::LongText,
        "4115-System_Activity_DisplayText",
    ),
    (270, ColumnType::LongText, "4112-System_Activity_ContentUri"),
    (271, ColumnType::LongText, "4468-System_Link_TargetUrl"),
    (272, ColumnType::Binary, "4462-System_Link_DateVisited"),
];

const GTHR: &[(u16, ColumnType, &str)] = &[
    (1, ColumnType::UnsignedLong, "ScopeID"),
    (2, ColumnType::UnsignedLong, "DocumentID"),
    (3, ColumnType::Binary, "LastModified"),
    (256, ColumnType::LongText, "FileName"),
];

const PATHS: &[(u16, ColumnType, &str)] = &[
    (1, ColumnType::UnsignedLong, "Scope"),
    (2, ColumnType::UnsignedLong, "Parent"),
    (256, ColumnType::LongText, "Name"),
];

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn work_id(id: u32) -> Record {
    Record::new().fixed(1, id.to_le_bytes())
}

/// A file with its properties: item 1.
pub fn file_item() -> Record {
    work_id(1)
        .tagged(256, utf16("file:C:/Users/ana/Documents/notes.txt"))
        .tagged(257, utf16("C:\\Usuarios\\ana\\Documentos\\notes.txt"))
        .tagged(258, 2657u64.to_le_bytes())
        .tagged(259, MODIFIED.to_le_bytes())
        .tagged(260, CREATED.to_le_bytes())
        .tagged(261, ACCESSED.to_le_bytes())
        .tagged(262, GATHERED.to_le_bytes())
        .tagged(263, utf16("the password is in the drawer"))
        .tagged(264, utf16("document\0program"))
        .tagged(265, 7i32.to_le_bytes())
        .tagged(266, [1u8, 2, 3])
}

/// An activity of the Windows timeline: item 2.
pub fn activity_item() -> Record {
    work_id(2)
        .tagged(262, GATHERED.to_le_bytes())
        .tagged(267, STARTED.to_le_bytes())
        .tagged(268, (STARTED + 2 * HOUR).to_le_bytes())
        .tagged(269, utf16("cve-2020-0787"))
        .tagged(270, utf16("https://www.example.com/search?q=cve-2020-0787"))
}

/// A visited link: item 3. Its size is not eight bytes and its modified time is unset.
pub fn link_item() -> Record {
    work_id(3)
        .tagged(258, [1u8, 2, 3])
        .tagged(259, 0u64.to_le_bytes())
        .tagged(271, utf16("https://example.com/page"))
        .tagged(272, VISITED.to_le_bytes())
}

/// The gatherer's row of an item.
pub fn gathered(id: u32, scope: u32, name: &str) -> Record {
    Record::new()
        .fixed(1, scope.to_le_bytes())
        .fixed(2, id.to_le_bytes())
        .fixed(3, CRAWLED.to_be_bytes())
        .tagged(256, utf16(name))
}

fn path(scope: u32, parent: u32, name: &str) -> Record {
    Record::new()
        .fixed(1, scope.to_le_bytes())
        .fixed(2, parent.to_le_bytes())
        .tagged(256, utf16(name))
}

fn fixed_binary(table: TableBuilder) -> TableBuilder {
    table.width(3, 8)
}

pub fn builder() -> EseDbBuilder {
    EseDbBuilder::new()
        .with_table(
            [256, 257, 263, 269, 270, 271]
                .into_iter()
                .fold(TableBuilder::new(PROPERTY_STORE, PROPERTIES), |t, id| {
                    t.codepage(id, 1200)
                })
                .with_rows([file_item(), activity_item(), link_item()]),
        )
        .with_table(
            fixed_binary(TableBuilder::new(GATHER, GTHR).codepage(256, 1200)).with_rows([
                gathered(1, 6, "notes.txt"),
                // No properties: item 9.
                gathered(9, 6, "gone.zip"),
            ]),
        )
        .with_table(
            TableBuilder::new(GATHER_PATHS, PATHS)
                .codepage(256, 1200)
                .with_rows([
                    path(2, 1, "file:"),
                    path(3, 2, "C:"),
                    path(4, 3, "/"),
                    path(5, 4, "[7c0d10f7-c9e1-4a61-b992-08989d9741cd]/"),
                    path(6, 5, "Users/"),
                ]),
        )
        .with_table(
            TableBuilder::new("SystemIndex_1", &[(1, ColumnType::Long, "Id")]).with_row(work_id(1)),
        )
}

/// The database's bytes.
pub fn database() -> ForensicResult<Vec<u8>> {
    builder().build()
}
