//! A directory database read through its transaction logs.

use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, collect_run};

use super::*;
use crate::ese::log::EseLogSet;
use crate::ese::log::replay::tst::*;
use crate::fixtures::ntds::{Object, database, link, objects, schema};
use crate::fixtures::{FIRST_TABLE_ID, PAGE_SIZE};

const DIR: &str = "Windows/NTDS";

/// The schema rows these objects need, then a user and two groups: few enough for one page.
fn rows() -> Vec<Object> {
    const NEEDED: &[&str] = &[
        "lDAPDisplayName",
        "attributeID",
        "governsID",
        "name",
        "objectClass",
        "sAMAccountName",
        "member",
        "user",
        "group",
    ];
    let mut rows: Vec<Object> = schema()
        .into_iter()
        .filter(|o| NEEDED.iter().any(|n| o.named(n)))
        .collect();
    let wanted = [2, 3, 4, 5, 10, 11];
    rows.extend(objects().into_iter().filter(|o| wanted.contains(&o.dnt)));
    rows
}

/// The database's bytes, dirty, its pages at dbtime 5, signed for the log.
fn bytes(log_signature: [u8; 28], rows: &[Object], second: i32) -> Vec<u8> {
    let mut bytes = database(rows, vec![link(11, 10, 0), link(11, second, 0)])
        .build()
        .unwrap();
    let pages: Vec<u32> = {
        let db = EseDb::from_bytes(bytes.clone()).unwrap();
        ["datatable", "link_table"]
            .map(|t| db.catalog().table(t).unwrap().fdp_page)
            .to_vec()
    };
    bytes[24..52].copy_from_slice(&SIGNATURE);
    bytes[108..136].copy_from_slice(&log_signature);
    bytes[296..300].copy_from_slice(&1u32.to_le_bytes());
    bytes[300..304].copy_from_slice(&1u32.to_le_bytes());
    for page in pages {
        let at = (page as usize + 1) * PAGE_SIZE + 8;
        bytes[at..at + 8].copy_from_slice(&5u64.to_le_bytes());
    }
    bytes
}

/// A delete of line `line` of the second table.
fn delete_link(line: u16) -> Vec<u8> {
    let mut record = versioned(32, line, 5, 4);
    let page = (PAGE + 1).to_le_bytes();
    record[4..8].copy_from_slice(&page);
    record[36..40].copy_from_slice(&page);
    record[40..44].copy_from_slice(&(FIRST_TABLE_ID + 1).to_le_bytes());
    record
}

fn run(test: &str, records: &[Vec<u8>]) -> (Vec<ForensicData>, Vec<String>) {
    run_with(test, records, 5)
}

/// [`run`], the group's second member being `second`.
fn run_with(test: &str, records: &[Vec<u8>], second: i32) -> (Vec<ForensicData>, Vec<String>) {
    let mut log = crate::fixtures::logs::LogBuilder::new(1, 8);
    log.attach(DBID, SIGNATURE)
        .attached_from("C:\\Windows\\NTDS\\ntds.dit");
    for r in records {
        log.record(r);
    }
    let log = log.build().remove(0);
    let dir = std::env::temp_dir().join(format!("esedb-ntds-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("edb00001.log"), &log).unwrap();
    let signature = EseLogSet::discover(&dir).unwrap()[0].log_signature;
    let _ = std::fs::remove_dir_all(&dir);
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{DIR}/ntds.dit"), bytes(signature, &rows(), second))
        .with_file(format!("{DIR}/edb00001.log"), log);
    let sources = TriageSources::builder()
        .vfs(std::sync::Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let run = NtdsParserFactory::new().open(&ctx).unwrap();
    let (mut found, mut errors) = (Vec::new(), Vec::new());
    for item in collect_run(run).unwrap() {
        match item {
            Ok(data) => found.push(data),
            Err(e) => errors.push(e.to_string()),
        }
    }
    (found, errors)
}

/// The records a committed delete removed: their kind and member or account.
fn removed(found: &[ForensicData]) -> Vec<(&str, &str)> {
    found
        .iter()
        .filter(|d| d.field("ese.log.deleted").is_some())
        .map(|d| {
            (
                d.field_as_str("ntds.record").unwrap(),
                d.field_as_str("ntds.member.sam_account_name")
                    .or_else(|| d.field_as_str("ntds.sam_account_name"))
                    .unwrap_or("<none>"),
            )
        })
        .collect()
}

/// The errors other than the schema rows these few leave out.
fn unexpected(errors: &[String]) -> Vec<&String> {
    errors
        .iter()
        .filter(|e| !e.contains("no schema row for"))
        .collect()
}

#[test]
fn a_deleted_link_is_a_removed_membership() {
    let (found, errors) = run("link", &[begin(), delete_link(0), commit()]);
    assert_eq!(removed(&found), [("membership", "ana")]);
    assert!(unexpected(&errors).is_empty(), "{errors:?}");
}

#[test]
fn a_deleted_row_is_still_an_account_and_names_its_links() {
    // The user is the table's row after the schema rows and four containers.
    let line = rows().iter().position(|o| o.dnt == 10).unwrap() as u16;
    let delete = versioned(32, line, 5, 3);
    let (found, errors) = run("row", &[begin(), delete, delete_link(0), commit()]);
    assert_eq!(removed(&found), [("user", "ana"), ("membership", "ana")]);
    assert!(unexpected(&errors).is_empty(), "{errors:?}");
}

#[test]
fn a_removed_link_that_is_also_current_says_so() {
    let (found, _) = run_with("again", &[begin(), delete_link(0), commit()], 10);
    let marked: Vec<bool> = found
        .iter()
        .filter(|d| d.field("ese.log.deleted").is_some())
        .map(|d| d.field("ntds.still_present").is_some())
        .collect();
    assert_eq!(marked, [true]);
}

#[test]
fn a_delete_that_never_committed_removes_nothing() {
    let (found, _) = run("open", &[begin(), delete_link(0)]);
    assert!(removed(&found).is_empty());
}
