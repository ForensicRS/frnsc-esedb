//! The WebCache parser over the synthetic database in `frnsc_esedb::fixtures::webcache`.

use std::sync::Arc;

use forensic_rs::dictionary;
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};
use frnsc_esedb::ese::column::ColumnType;
use frnsc_esedb::fixtures::webcache::{ACCESSED, CREATED, SECRET, database};
use frnsc_esedb::fixtures::{EseDbBuilder, Record, TableBuilder};
use frnsc_esedb::webcache::WebCacheParserFactory;

const PATH: &str = "Users/ana/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat";

fn records() -> Vec<ForensicData> {
    parse(database().unwrap())
}

fn parse(bytes: Vec<u8>) -> Vec<ForensicData> {
    let fs = InMemoryVirtualFileSystem::new().with_file(PATH, bytes);
    let sources = TriageSources::builder()
        .vfs(Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("PC", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = WebCacheParserFactory::new();
    assert!(parser.can_parse(&ctx));
    collect_run(parser.open(&ctx).unwrap())
        .unwrap()
        .into_iter()
        .map(|item| item.unwrap())
        .collect()
}

fn of<'a>(records: &'a [ForensicData], kind: &str) -> &'a ForensicData {
    let found: Vec<_> = records
        .iter()
        .filter(|r| r.field_as_str("webcache.kind") == Some(kind))
        .collect();
    assert_eq!(found.len(), 1, "{kind}: {found:?}");
    found[0]
}

fn time(data: &ForensicData, field: &str) -> Option<ForensicTimestamp> {
    data.field_as_date(field).copied()
}

fn filetime(raw: u64) -> Option<ForensicTimestamp> {
    Some(ForensicTimestamp::from_win_filetime(raw))
}

#[test]
fn each_entry_is_a_record_of_its_container_s_kind() {
    let records = records();
    let kinds: Vec<_> = records
        .iter()
        .map(|r| r.field_as_str("webcache.kind").unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "cache",
            "history",
            "daily_history",
            "download",
            "compat_list",
            "cookies",
            "unknown",
            "cookie",
        ]
    );
}

#[test]
fn a_history_entry_has_its_url_user_title_and_time() {
    let records = records();
    let data = of(&records, "history");
    assert_eq!(
        data.field_as_str(dictionary::URL_FULL),
        Some("https://www.example.com/")
    );
    assert_eq!(data.field_as_str(dictionary::USER_NAME), Some("ana"));
    assert_eq!(data.field_as_str("webcache.title"), Some("Example Domain"));
    assert_eq!(data.field_as_str("webcache.container"), Some("History"));
    assert_eq!(time(data, dictionary::TIMESTAMP), filetime(ACCESSED));
    assert_eq!(time(data, "webcache.creation_time"), None, "0 is no time");
}

#[test]
fn a_daily_history_s_local_time_is_never_a_timestamp() {
    let records = records();
    let data = of(&records, "daily_history");
    assert_eq!(time(data, "webcache.modified_time"), None);
    assert_eq!(
        data.field_as_str("webcache.modified_time_local"),
        Some("2018-09-18T16:00:00.0000000")
    );
    assert_eq!(time(data, dictionary::TIMESTAMP), filetime(ACCESSED));
    assert_eq!(
        data.field_as_str("webcache.period_from"),
        Some("2018-09-18")
    );
    assert_eq!(data.field_as_str("webcache.period_to"), Some("2018-09-19"));
    assert_eq!(
        data.field_as_str(dictionary::URL_FULL),
        Some("file:///C:/notes.txt")
    );
}

#[test]
fn a_download_says_where_it_came_from_and_went() {
    let records = records();
    let data = of(&records, "download");
    assert_eq!(
        data.field_as_str(dictionary::URL_FULL),
        Some("http://192.0.2.1/tool.exe")
    );
    assert_eq!(
        data.field_as_str(dictionary::FILE_PATH),
        Some("C:\\Users\\ana\\Downloads\\tool.exe")
    );
    assert_eq!(
        data.field_as_str("webcache.download.referrer"),
        Some("http://192.0.2.1/page.html")
    );
    assert_eq!(
        data.field_as_str("webcache.download.temp_path"),
        Some("C:\\Users\\ana\\AppData\\Local\\Temp\\tool.exe.partial")
    );
    assert_eq!(
        data.field_as_str("webcache.download.mime_type"),
        Some("application/x-msdownload")
    );
    assert!(
        data.field("webcache.response_data").is_some(),
        "the bytes are kept"
    );
}

#[test]
fn a_cookie_is_named_but_its_value_is_in_no_record() {
    let records = records();
    let data = of(&records, "cookie");
    assert_eq!(
        data.field_as_str(dictionary::URL_DOMAIN),
        Some("www.example.com")
    );
    assert_eq!(data.field_as_str("webcache.cookie.name"), Some("sid"));
    assert_eq!(data.field_as_str("webcache.cookie.path"), Some("/"));
    assert_eq!(
        data.field_as_i64("webcache.cookie.value_size"),
        Some(SECRET.len() as i64)
    );
    assert_eq!(time(data, dictionary::TIMESTAMP), filetime(CREATED));
    assert_eq!(time(data, "webcache.expiry_time"), filetime(ACCESSED));
    for record in &records {
        assert!(!format!("{record:?}").contains(SECRET), "{record:?}");
    }
}

#[test]
fn response_headers_keep_everything_but_cookie_values() {
    let records = records();
    let headers = of(&records, "cache")
        .field_as_str("webcache.response_headers")
        .unwrap();
    assert!(headers.contains("Content-Type: text/html"), "{headers}");
    assert!(headers.contains("Set-Cookie: <not shown>"), "{headers}");
}

#[test]
fn an_entry_no_container_names_is_still_read() {
    let records = records();
    let data = of(&records, "unknown");
    assert_eq!(data.field_as_i64("webcache.container_id"), Some(99));
    assert_eq!(
        data.field_as_str(dictionary::URL_FULL),
        Some("https://orphan.example/")
    );
}

#[test]
fn extra_data_holding_a_credential_is_redacted_and_long_names_are_cut() {
    let utf16 = |s: &str| {
        s.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>()
    };
    let bytes = EseDbBuilder::new()
        .with_table(
            TableBuilder::new(
                "Containers",
                &[
                    (1, ColumnType::LongLong, "ContainerId"),
                    (256, ColumnType::LongText, "Name"),
                ],
            )
            .with_row(
                Record::new()
                    .long_long(1, 1)
                    .tagged(256, utf16(&"n".repeat(1500))),
            ),
        )
        .with_table(
            TableBuilder::new(
                "Container_1",
                &[
                    (1, ColumnType::LongLong, "EntryId"),
                    (256, ColumnType::LongBinary, "ExtraData"),
                ],
            )
            .with_row(
                Record::new()
                    .long_long(1, 1)
                    .tagged(256, format!("Cookie: sid={SECRET}\r\n").into_bytes()),
            ),
        )
        .build()
        .unwrap();
    let records = parse(bytes);
    let record = &records[0];
    assert!(!format!("{record:?}").contains(SECRET), "{record:?}");
    assert_eq!(
        record.field_as_str("webcache.extra_headers"),
        Some("Cookie: <not shown>")
    );
    assert_eq!(
        record.field_as_str("webcache.container").map(str::len),
        Some(1024)
    );
    assert!(record.field("webcache.container_cut").is_some());
}
