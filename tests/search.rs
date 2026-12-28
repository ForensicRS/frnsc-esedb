//! The Windows Search parser over the synthetic database in `frnsc_esedb::fixtures::search`.

use std::sync::Arc;

use forensic_rs::dictionary;
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};
use frnsc_esedb::fixtures::search::*;
use frnsc_esedb::fixtures::{EseDbBuilder, Record};
use frnsc_esedb::search::WindowsSearchParserFactory;

const PATH: &str = "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb";

fn records() -> Vec<ForensicData> {
    parse(builder())
}

/// The records; the errors a run may also give are left out.
fn parse(database: EseDbBuilder) -> Vec<ForensicData> {
    let fs = InMemoryVirtualFileSystem::new().with_file(PATH, database.build().unwrap());
    let sources = TriageSources::builder()
        .vfs(Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("PC", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = WindowsSearchParserFactory::new();
    assert!(parser.can_parse(&ctx));
    collect_run(parser.open(&ctx).unwrap())
        .unwrap()
        .into_iter()
        .filter_map(Result::ok)
        .collect()
}

fn item(id: i64) -> ForensicData {
    let found: Vec<_> = records()
        .into_iter()
        .filter(|r| r.field_as_i64("search.work_id") == Some(id))
        .collect();
    assert_eq!(found.len(), 1, "{id}: {found:?}");
    found[0].clone()
}

fn text<'a>(data: &'a ForensicData, field: &str) -> Option<&'a str> {
    data.field_as_str(field)
}

fn time(data: &ForensicData, field: &str) -> Option<ForensicTimestamp> {
    data.field_as_date(field).copied()
}

fn filetime(raw: u64) -> Option<ForensicTimestamp> {
    Some(ForensicTimestamp::from_win_filetime(raw))
}

#[test]
fn there_is_one_record_per_item() {
    let ids: Vec<_> = records()
        .iter()
        .map(|r| {
            (
                r.field_as_i64("search.work_id").unwrap(),
                r.field_as_str("search.record").unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        ids,
        [
            (1, "file".to_string()),
            (2, "activity".to_string()),
            (3, "link".to_string()),
            (9, "gathered".to_string()),
        ]
    );
}

#[test]
fn a_file_has_the_path_of_its_url_and_its_times() {
    let data = item(1);
    assert_eq!(
        text(&data, dictionary::FILE_PATH),
        Some("C:\\Users\\ana\\Documents\\notes.txt")
    );
    assert_eq!(
        text(&data, "search.path_display"),
        Some("C:\\Usuarios\\ana\\Documentos\\notes.txt")
    );
    assert_eq!(data.field_as_i64(dictionary::FILE_SIZE), Some(2657));
    assert_eq!(time(&data, dictionary::TIMESTAMP), filetime(MODIFIED));
    assert_eq!(text(&data, "search.timestamp_from"), Some("modified"));
    assert_eq!(time(&data, "search.modified_time"), filetime(MODIFIED));
    assert_eq!(time(&data, "search.created_time"), filetime(CREATED));
    assert_eq!(time(&data, "search.accessed_time"), filetime(ACCESSED));
    assert_eq!(time(&data, "search.gather_time"), filetime(GATHERED));
    assert_eq!(
        text(&data, "search.summary"),
        Some("the password is in the drawer")
    );
    assert_eq!(
        data.field("search.kind"),
        Some(&Field::Array(vec!["document".into(), "program".into()]))
    );
}

#[test]
fn a_property_with_no_field_of_its_own_is_kept_under_its_name() {
    let data = item(1);
    assert_eq!(
        data.field_as_i64("search.property.System_Odd_Number"),
        Some(7)
    );
    assert_eq!(
        data.field("search.property.System_Odd_Blob"),
        Some(&Field::Bytes(vec![1, 2, 3]))
    );
}

#[test]
fn the_gatherer_s_modified_time_is_its_own_field() {
    let data = item(1);
    assert_eq!(
        time(&data, "search.gather.modified_time"),
        filetime(CRAWLED)
    );
    assert_eq!(text(&data, "search.gather.name"), Some("notes.txt"));
}

#[test]
fn an_activity_is_timed_by_its_start_and_its_local_time_has_no_zone() {
    let data = item(2);
    assert_eq!(time(&data, dictionary::TIMESTAMP), filetime(STARTED));
    assert_eq!(text(&data, "search.timestamp_from"), Some("activity_start"));
    assert_eq!(
        text(&data, "search.activity.display_text"),
        Some("cve-2020-0787")
    );
    assert_eq!(
        text(&data, dictionary::URL_FULL),
        Some("https://www.example.com/search?q=cve-2020-0787")
    );
    assert_eq!(
        text(&data, "search.activity.local_start_time"),
        Some("2020-10-13T19:00:00.0000000")
    );
    assert_eq!(time(&data, "search.activity.local_start_time"), None);
}

#[test]
fn a_link_is_timed_by_its_visit_and_an_unreadable_value_is_kept_as_stored() {
    let data = item(3);
    assert_eq!(time(&data, dictionary::TIMESTAMP), filetime(VISITED));
    assert_eq!(text(&data, "search.timestamp_from"), Some("visited"));
    assert_eq!(
        text(&data, dictionary::URL_FULL),
        Some("https://example.com/page")
    );
    assert_eq!(data.field(dictionary::FILE_SIZE), None);
    assert_eq!(
        data.field("search.property.System_Size"),
        Some(&Field::Bytes(vec![1, 2, 3]))
    );
    assert_eq!(data.field("search.modified_time"), None, "0 is no time");
}

#[test]
fn an_item_only_the_gatherer_has_is_placed_by_its_scopes_and_has_no_event_time() {
    let data = item(9);
    assert_eq!(
        text(&data, dictionary::FILE_PATH),
        Some("C:\\Users\\gone.zip")
    );
    assert_eq!(
        text(&data, "search.gather.url"),
        Some("file:C:/Users/gone.zip")
    );
    assert_eq!(
        text(&data, "search.gather.volume"),
        Some("7c0d10f7-c9e1-4a61-b992-08989d9741cd")
    );
    assert_eq!(data.field(dictionary::TIMESTAMP), None);
}

#[test]
fn two_gatherer_rows_of_one_document_are_both_kept() {
    let records = parse(
        builder()
            .with_row_in(GATHER, gathered(9, 6, "second.exe"))
            .unwrap(),
    );
    let names: Vec<_> = records
        .iter()
        .filter(|r| r.field_as_i64("search.work_id") == Some(9))
        .map(|r| r.field_as_str("search.gather.name").unwrap())
        .collect();
    assert_eq!(names, ["gone.zip", "second.exe"]);
}

#[test]
fn an_item_with_no_id_is_not_taken_for_item_zero() {
    let no_id = Record::new();
    let database = builder()
        .with_row_in(PROPERTY_STORE, no_id)
        .unwrap()
        .with_row_in(GATHER, gathered(0, 6, "zero.txt"))
        .unwrap();
    let records = parse(database);
    let unnamed: Vec<_> = records
        .iter()
        .filter(|r| r.field("search.work_id").is_none())
        .collect();
    assert_eq!(unnamed.len(), 1);
    assert_eq!(unnamed[0].field("search.gather.name"), None);
}

#[test]
fn a_gatherer_name_that_cannot_be_read_gives_no_path() {
    let lost = Record::new()
        .fixed(1, 6u32.to_le_bytes())
        .fixed(2, 40u32.to_le_bytes())
        .tagged_with_flags(256, 0x05, 77u32.to_le_bytes());
    let records = parse(builder().with_row_in(GATHER, lost).unwrap());
    let found = records
        .iter()
        .find(|r| r.field_as_i64("search.work_id") == Some(40))
        .unwrap();
    assert_eq!(found.field(dictionary::FILE_PATH), None);
    assert_eq!(
        found.field("search.gather.not_read"),
        Some(&Field::Array(vec!["FileName".into()]))
    );
}
