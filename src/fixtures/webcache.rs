//! A synthetic `WebCacheV01.dat`: one container of each kind the parser tells apart, with a table
//! no container names. Shaped on real databases (column names, the download record's header and
//! string order, the property store history keeps the page title in); every value is invented.

use forensic_rs::err::ForensicResult;

use super::{EseDbBuilder, Record, TableBuilder};
use crate::ese::column::ColumnType;

/// 2018-09-18T14:00:00Z as a `FILETIME`.
pub const ACCESSED: u64 = 131_817_528_000_000_000;
/// Two hours later: the local time of a daily history entry accessed at [`ACCESSED`].
pub const ACCESSED_LOCAL: u64 = ACCESSED + 2 * 3600 * 10_000_000;
/// 2018-09-17T14:00:00Z.
pub const CREATED: u64 = ACCESSED - 24 * 3600 * 10_000_000;

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// A download's `ResponseHeaders`: a 344-byte header, then `strings`, one after another.
pub fn download_record(strings: &[&str]) -> Vec<u8> {
    let mut bytes = vec![0u8; 344];
    bytes[0] = 0x8c;
    for s in strings {
        bytes.extend(utf16(s));
    }
    bytes
}

/// A history entry's `ResponseHeaders`: a serialized property store holding the page title.
pub fn title_store(title: &str) -> Vec<u8> {
    let text = utf16(title);
    let mut value = Vec::new();
    let size = 4 + 4 + 1 + 4 + 4 + text.len();
    value.extend((size as u32).to_le_bytes());
    value.extend(16u32.to_le_bytes());
    value.push(0);
    value.extend(0x1Fu32.to_le_bytes());
    value.extend(((text.len() / 2) as u32).to_le_bytes());
    value.extend(text);
    let mut storage = b"1SPS".to_vec();
    // {000214A1-0000-0000-C000-000000000046}, the internet shortcut property set.
    storage.extend([
        0xa1, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
    ]);
    storage.extend(value);
    storage.extend(0u32.to_le_bytes());
    let mut store = ((storage.len() + 4) as u32).to_le_bytes().to_vec();
    store.extend(storage);
    store.extend(0u32.to_le_bytes());
    let mut bytes = ((store.len() + 4) as u32).to_le_bytes().to_vec();
    bytes.extend(store);
    bytes
}

const CONTAINERS: &[(u16, ColumnType, &str)] = &[
    (1, ColumnType::LongLong, "ContainerId"),
    (256, ColumnType::LongText, "Name"),
    (257, ColumnType::LongText, "Directory"),
    (258, ColumnType::LongText, "PartitionId"),
];

fn text(record: Record, id: u16, s: &str) -> Record {
    record.tagged(id, utf16(s))
}

fn container(id: i64, name: &str) -> Record {
    let record = Record::new().long_long(1, id);
    let record = text(record, 256, name);
    let record = text(record, 257, "C:\\Users\\ana\\AppData\\Local\\Cache\\");
    text(record, 258, "M")
}

// Only the columns the tests read: the catalog of a fixture is one page.
const ENTRIES: &[(u16, ColumnType, &str)] = &[
    (1, ColumnType::LongLong, "EntryId"),
    (2, ColumnType::LongLong, "ContainerId"),
    (3, ColumnType::LongLong, "CreationTime"),
    (4, ColumnType::LongLong, "ModifiedTime"),
    (5, ColumnType::LongLong, "AccessedTime"),
    (256, ColumnType::LongText, "Url"),
    (257, ColumnType::LongBinary, "ResponseHeaders"),
];

/// One entry of a `Container_<n>` table. Its creation time is unset when `created` is 0.
pub struct Entry<'a> {
    pub id: i64,
    pub container: i64,
    pub url: &'a str,
    pub modified: u64,
    pub headers: Option<Vec<u8>>,
}

impl Entry<'_> {
    pub fn record(&self) -> Record {
        let record = Record::new()
            .long_long(1, self.id)
            .long_long(2, self.container)
            .long_long(3, 0)
            .long_long(4, self.modified as i64)
            .long_long(5, ACCESSED as i64);
        let record = text(record, 256, self.url);
        match &self.headers {
            Some(headers) => record.tagged(257, headers.clone()),
            None => record,
        }
    }
}

fn entries(container: i64, url: &str, modified: u64, headers: Option<Vec<u8>>) -> TableBuilder {
    let columns = match headers {
        Some(_) => ENTRIES,
        None => &ENTRIES[..ENTRIES.len() - 1],
    };
    let entry = Entry {
        id: container * 10,
        container,
        url,
        modified,
        headers,
    };
    TableBuilder::new(&format!("Container_{container}"), columns).with_row(entry.record())
}

const COOKIES: &[(u16, ColumnType, &str)] = &[
    (1, ColumnType::LongLong, "EntryId"),
    (2, ColumnType::LongLong, "Expires"),
    (3, ColumnType::LongLong, "LastModified"),
    (4, ColumnType::Long, "Flags"),
    (256, ColumnType::LongText, "RDomain"),
    (257, ColumnType::LongText, "Path"),
    (258, ColumnType::LongBinary, "Name"),
    (259, ColumnType::LongBinary, "Value"),
];

/// The cookie's value, which no record may carry.
pub const SECRET: &str = "SESSION-SECRET";

fn cookies() -> TableBuilder {
    let record = Record::new()
        .long_long(1, 1)
        .long_long(2, ACCESSED as i64)
        .long_long(3, CREATED as i64)
        .long(4, 1);
    let record = text(text(record, 256, "com.example.www"), 257, "/")
        .tagged(258, b"sid\0".to_vec())
        .tagged(259, SECRET.as_bytes().to_vec());
    TableBuilder::new("CookieEntryEx_1", COOKIES).with_row(record)
}

pub const DOWNLOAD: [&str; 5] = [
    "http://192.0.2.1/page.html",
    "application/x-msdownload",
    "C:\\Users\\ana\\AppData\\Local\\Temp\\tool.exe.partial",
    "http://192.0.2.1/tool.exe",
    "C:\\Users\\ana\\Downloads\\tool.exe",
];

pub const RESPONSE: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: sid=SESSION-SECRET\r\n\r\n";

pub fn builder() -> EseDbBuilder {
    let containers = [
        (1, "Content"),
        (2, "History"),
        (3, "MSHist012018091820180919"),
        (4, "iedownload"),
        (5, "MicrosoftEdge_iecompat"),
        (6, "Cookies"),
    ];
    EseDbBuilder::new()
        .with_table(
            TableBuilder::new("Containers", CONTAINERS)
                .with_rows(containers.map(|(id, name)| container(id, name))),
        )
        .with_table(entries(
            1,
            "https://www.example.com/index.html",
            0,
            Some(RESPONSE.as_bytes().to_vec()),
        ))
        .with_table(entries(
            2,
            "Visited: ana@https://www.example.com/",
            0,
            Some(title_store("Example Domain")),
        ))
        .with_table(entries(
            3,
            ":2018091820180919: ana@file:///C:/notes.txt",
            ACCESSED_LOCAL,
            None,
        ))
        .with_table(entries(
            4,
            "iedownload:{00000000-0000-0000-0000-000000000001}",
            0,
            Some(download_record(&DOWNLOAD)),
        ))
        .with_table(entries(
            5,
            "MicrosoftEdge_iecompat:example.com|EngineBoth",
            0,
            None,
        ))
        .with_table(entries(6, "Cookie:ana@www.example.com/", 0, None))
        // No row of `Containers` names it: read all the same.
        .with_table(entries(99, "https://orphan.example/", 0, None))
        .with_table(cookies())
}

/// The database's bytes.
pub fn database() -> ForensicResult<Vec<u8>> {
    builder().build()
}
