use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, collect_run};
use forensic_rs::{dictionary, prelude::*};

use super::*;
use crate::fixtures::EseDbBuilder;
use crate::fixtures::bits::{COMPLETED, CREATED, MODIFIED};
use crate::fixtures::bits::{Job, database, file_blob, row};

const DIR: &str = "ProgramData/Microsoft/Network/Downloader";

fn parse_files(files: Vec<(&str, Vec<u8>)>) -> (Vec<ForensicData>, Vec<String>) {
    let mut fs = InMemoryVirtualFileSystem::new();
    for (name, bytes) in files {
        fs = fs.with_file(format!("{DIR}/{name}"), bytes);
    }
    let sources = TriageSources::builder()
        .vfs(std::sync::Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let run = BitsParserFactory::new().open(&ctx).unwrap();
    let (mut rows, mut errors) = (Vec::new(), Vec::new());
    for item in collect_run(run).unwrap() {
        match item {
            Ok(data) => rows.push(data),
            Err(e) => errors.push(e.to_string()),
        }
    }
    (rows, errors)
}

fn parse(builder: EseDbBuilder) -> (Vec<ForensicData>, Vec<String>) {
    parse_files(vec![("qmgr.db", builder.build().unwrap())])
}

fn str_of<'a>(data: &'a ForensicData, field: &str) -> &'a str {
    data.field_as_str(field).unwrap_or("<none>")
}

fn date(data: &ForensicData, field: &str) -> Option<u64> {
    match data.field(field) {
        Some(Field::Date(t)) => t.to_win_filetime().ok(),
        _ => None,
    }
}

fn done() -> Job<'static> {
    Job {
        name: "updater",
        description: "nightly",
        command: "C:\\Windows\\System32\\cmd.exe",
        arguments: "cmd.exe /c run",
        priority: 1,
        state: 6,
        files: &[7],
        completed: COMPLETED,
        ..Job::default()
    }
}

fn download() -> Vec<u8> {
    file_blob("C:\\Temp\\a.exe", "http://192.0.2.1/a.exe", 22, Some(22))
}

#[test]
fn a_transfer_record_joins_its_job_and_file() {
    let (rows, errors) = parse(database(
        vec![row(1, done().blob())],
        vec![row(7, download())],
    ));
    assert_eq!(errors, [""; 0]);
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    for (field, value) in [
        ("bits.record", "transfer"),
        ("bits.record_state", "current"),
        ("bits.job_id", "01010101-0101-0101-0101-010101010101"),
        ("bits.file_id", "07070707-0707-0707-0707-070707070707"),
        ("bits.job.name", "updater"),
        ("bits.job.description", "nightly"),
        ("bits.job.owner_sid", "S-1-5-21-1-2-3-1001"),
        ("bits.job.type", "download"),
        ("bits.job.priority", "high"),
        ("bits.job.state", "transferred"),
        ("bits.notify_command", "C:\\Windows\\System32\\cmd.exe"),
        ("bits.notify_arguments", "cmd.exe /c run"),
        (dictionary::URL_FULL, "http://192.0.2.1/a.exe"),
        (dictionary::FILE_PATH, "C:\\Temp\\a.exe"),
        ("bits.temp_path", "C:\\Temp\\a.exe.tmp"),
        ("bits.timestamp_from", "completed"),
    ] {
        assert_eq!(str_of(r, field), value, "{field}");
    }
    assert_eq!(r.field_as_u64("bits.bytes_transferred"), Some(22));
    assert_eq!(r.field_as_u64("bits.bytes_total"), Some(22));
    assert_eq!(date(r, "bits.job.created_time"), Some(CREATED));
    assert_eq!(date(r, "bits.job.modified_time"), Some(MODIFIED));
    assert_eq!(date(r, "bits.job.completed_time"), Some(COMPLETED));
    assert_eq!(date(r, dictionary::TIMESTAMP), Some(COMPLETED));
}

#[test]
fn an_unfinished_job_is_dated_by_its_creation_and_an_unknown_size_is_not_given() {
    let job = Job {
        files: &[7],
        ..Job::default()
    };
    let file = file_blob("C:\\b", "http://192.0.2.1/b", 0, None);
    let (rows, _) = parse(database(vec![row(1, job.blob())], vec![row(7, file)]));
    let r = &rows[0];
    assert_eq!(str_of(r, "bits.job.state"), "suspended");
    assert_eq!(str_of(r, "bits.timestamp_from"), "created");
    assert_eq!(date(r, dictionary::TIMESTAMP), Some(CREATED));
    assert!(r.field("bits.job.completed_time").is_none());
    assert!(r.field("bits.bytes_total").is_none());
    assert!(r.field("bits.notify_command").is_none());
}

#[test]
fn a_job_with_no_files_and_a_file_with_no_job_are_records() {
    let job = Job {
        files: &[8],
        ..Job::default()
    };
    let lone = Job {
        n: 2,
        ..Job::default()
    };
    let (rows, _) = parse(database(
        vec![row(1, job.blob()), row(2, lone.blob())],
        vec![row(7, download())],
    ));
    let found: Vec<(&str, &str, &str)> = rows
        .iter()
        .map(|r| {
            (
                str_of(r, "bits.record"),
                str_of(r, "bits.job_id").get(..2).unwrap(),
                str_of(r, "bits.file_id").get(..2).unwrap(),
            )
        })
        .collect();
    // Job 1 names file 8, which is nowhere.
    assert_eq!(
        found,
        [
            ("transfer", "01", "08"),
            ("job", "02", "<n"),
            ("file", "<n", "07")
        ]
    );
    assert!(rows[0].field(dictionary::URL_FULL).is_none());
    assert!(rows[2].field(dictionary::TIMESTAMP).is_none());
}

#[test]
fn an_error_is_given_and_leaves_the_times_in_their_place() {
    let job = Job {
        state: 5,
        error: Some((0x8007_2ee2, 5)),
        ..Job::default()
    };
    let (rows, _) = parse(database(vec![row(1, job.blob())], vec![row(9, download())]));
    let r = &rows[0];
    assert_eq!(str_of(r, "bits.job.state"), "transient_error");
    assert_eq!(str_of(r, "bits.job.error_code"), "0x80072ee2");
    assert_eq!(r.field_as_u64("bits.job.error_context"), Some(5));
    assert_eq!(r.field_as_u64("bits.job.error_count"), Some(1));
    assert_eq!(date(r, "bits.job.created_time"), Some(CREATED));
}

#[test]
fn encrypted_headers_are_given_as_bytes() {
    let job = Job {
        headers: Some(b"sealed"),
        ..Job::default()
    };
    let (rows, _) = parse(database(vec![row(1, job.blob())], vec![row(9, download())]));
    let Some(Field::Bytes(bytes)) = rows[0].field("bits.custom_headers_encrypted") else {
        panic!("no headers");
    };
    assert!(bytes.ends_with(b"sealed"));
    assert_eq!(bytes[..4], [1, 0, 0, 0]);
}

#[test]
fn a_job_lists_each_file_once_and_no_more_than_it_keeps() {
    let job = Job {
        files: &[7, 7],
        ..Job::default()
    };
    let (rows, _) = parse(database(vec![row(1, job.blob())], vec![row(7, download())]));
    assert_eq!(rows.len(), 1);
    assert!(rows[0].field("bits.partial").is_none());

    // 5000 ids, each its own.
    let mut blob = Job::default().blob();
    let marker = Job::default().blob();
    let list = [0x36u8, 0xda, 0x56, 0x77];
    let at = marker.windows(4).position(|w| w == list).unwrap() + 16;
    let ids: Vec<u8> = (0..5000u128).flat_map(|n| n.to_le_bytes()).collect();
    blob.splice(at..at + 4, 5000u32.to_le_bytes().into_iter().chain(ids));
    let parsed = super::job(&blob).unwrap();
    assert_eq!(
        (parsed.files.len(), parsed.partial),
        (super::MAX_FILES, true)
    );
    assert!(parsed.created.is_some());
}

#[test]
fn encrypted_bytes_are_cut_at_the_most_kept() {
    let headers = vec![1; super::MAX_SEALED + 1];
    let job = Job {
        headers: Some(&headers),
        ..Job::default()
    };
    let parsed = super::job(&job.blob()).unwrap();
    assert_eq!(parsed.sealed.map(|s| s.0.len()), Some(super::MAX_SEALED));
    assert!(parsed.partial);
}

#[test]
fn a_blob_of_an_unknown_layout_is_given_as_bytes() {
    let (rows, _) = parse(database(
        vec![row(1, vec![9; 80])],
        vec![row(7, vec![8; 40])],
    ));
    let found: Vec<(&str, usize)> = rows
        .iter()
        .map(|r| match r.field("bits.blob") {
            Some(Field::Bytes(b)) => (str_of(r, "bits.record"), b.len()),
            _ => (str_of(r, "bits.record"), 0),
        })
        .collect();
    assert_eq!(found, [("job", 80), ("file", 40)]);
}

#[test]
fn a_cut_blob_gives_no_time_it_does_not_hold() {
    let whole = Job {
        error: Some((1, 2)),
        headers: Some(b"x"),
        ..done()
    }
    .blob();
    for end in 0..whole.len() {
        let (rows, _) = parse(database(
            vec![row(1, whole[..end].to_vec())],
            vec![row(9, download())],
        ));
        for r in &rows {
            for field in ["bits.job.created_time", "bits.job.completed_time"] {
                if let Some(t) = date(r, field) {
                    assert!(t == CREATED || t == COMPLETED, "{end}: {field} {t}");
                }
            }
        }
    }
    let file = download();
    for end in 0..file.len() {
        parse(database(
            vec![row(1, done().blob())],
            vec![row(7, file[..end].to_vec())],
        ));
    }
}

#[test]
fn a_time_that_cannot_be_one_is_not_given() {
    let mut blob = Job::default().blob();
    let at = blob
        .windows(8)
        .position(|w| w == CREATED.to_le_bytes())
        .unwrap();
    blob[at..at + 8].copy_from_slice(&1u64.to_le_bytes());
    let (rows, _) = parse(database(vec![row(1, blob)], vec![row(9, download())]));
    assert!(rows[0].field("bits.job.created_time").is_none());
    assert!(rows[0].field(dictionary::TIMESTAMP).is_none());
    assert!(rows[0].field("bits.partial").is_some());
}

#[test]
fn flagged_rows_are_deleted_records() {
    use crate::ese::column::ColumnType;
    use crate::fixtures::TableBuilder;
    let columns: &[(u16, ColumnType, &str)] = &[
        (1, ColumnType::GUID, "Id"),
        (256, ColumnType::LongBinary, "Blob"),
    ];
    let builder = EseDbBuilder::new()
        .with_table(TableBuilder::new("Jobs", columns).deleted_row(row(1, done().blob())))
        .with_table(TableBuilder::new("Files", columns).deleted_row(row(7, download())));
    let (rows, errors) = parse(builder);
    assert_eq!(errors, [""; 0]);
    assert_eq!(rows.len(), 1);
    assert_eq!(str_of(&rows[0], "bits.record_state"), "deleted");
    assert_eq!(
        str_of(&rows[0], dictionary::URL_FULL),
        "http://192.0.2.1/a.exe"
    );
}

#[test]
fn the_older_format_is_named_as_not_read() {
    let (rows, errors) = parse_files(vec![("qmgr0.dat", vec![1; 64])]);
    assert_eq!(rows.len(), 0);
    assert!(errors.iter().any(|e| e.contains("qmgr0.dat")), "{errors:?}");
}
