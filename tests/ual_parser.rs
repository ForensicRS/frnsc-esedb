//! The UAL parser over the synthetic pair in `frnsc_esedb::fixtures::ual`.

use std::borrow::Cow;
use std::sync::Arc;

use forensic_rs::catalog::{
    ArtifactCatalog, ArtifactDefinition, ArtifactSource, Os, Separator, SliceCatalog, SourceEntry,
};
use forensic_rs::dictionary;
use forensic_rs::prelude::*;
use forensic_rs::utils::testing::{InMemoryVirtualFileSystem, collect_run};
use frnsc_esedb::ese::column::ColumnType;
use frnsc_esedb::fixtures::ual::{
    CREATION_TIME, INSERT_DATE, LAST_ACCESS, ROLE_AD_DS_TEXT, client_database,
    system_identity_database,
};
use frnsc_esedb::fixtures::{EseDbBuilder, Record, TableBuilder};
use frnsc_esedb::ual::{self, UalParserFactory, decode_address};

const SUM: &str = "Windows/System32/LogFiles/Sum";

fn run(sources: TriageSources) -> Vec<ForensicResult<ForensicData>> {
    let triage = TriageContext::new("DC-1", "t");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let parser = UalParserFactory::new();
    assert!(parser.can_parse(&ctx));
    collect_run(parser.open(&ctx).unwrap()).unwrap()
}

fn records(items: &[ForensicResult<ForensicData>]) -> Vec<&ForensicData> {
    assert!(
        items.iter().all(Result::is_ok),
        "{:?}",
        items
            .iter()
            .filter_map(|i| i.as_ref().err())
            .collect::<Vec<_>>()
    );
    items.iter().filter_map(|i| i.as_ref().ok()).collect()
}

fn of<'a>(records: &[&'a ForensicData], table: &str) -> Vec<&'a ForensicData> {
    records
        .iter()
        .copied()
        .filter(|r| r.field_as_str("ual.table") == Some(table))
        .collect()
}

fn both() -> InMemoryVirtualFileSystem {
    InMemoryVirtualFileSystem::new()
        .with_file(
            format!("{SUM}/SystemIdentity.mdb"),
            system_identity_database().unwrap(),
        )
        .with_file(
            format!("{SUM}/{{C519A76A-D9B5-4F85-B667-5FAC08E0E1B4}}.mdb"),
            client_database().unwrap(),
        )
}

#[test]
fn addresses_decode_by_length_and_nothing_else_is_guessed() {
    assert_eq!(
        decode_address(&[10, 0, 10, 10]).as_deref(),
        Some("10.0.10.10")
    );
    let mut loopback = [0u8; 16];
    loopback[15] = 1;
    assert_eq!(decode_address(&loopback).as_deref(), Some("::1"));
    let mut mapped = [0u8; 16];
    mapped[10] = 0xff;
    mapped[11] = 0xff;
    mapped[12..].copy_from_slice(&[192, 168, 1, 20]);
    assert_eq!(decode_address(&mapped).as_deref(), Some("192.168.1.20"));
    assert_eq!(decode_address(&[1, 2, 3]), None);
}

#[test]
fn every_table_s_rows_are_records_with_filetime_dates() {
    let items = run(TriageSources::builder()
        .vfs(Arc::new(both()))
        .acquisition(Acquisition::ImageRead)
        .build());
    let records = records(&items);
    let count = |t: &str| of(&records, t).len();
    assert_eq!(
        (
            count("SYSTEM_IDENTITY"),
            count("ROLE_IDS"),
            count("CHAINED_DATABASES"),
            count("ROLE_ACCESS"),
            count("CLIENTS"),
            count("DNS")
        ),
        (1, 1, 1, 2, 2, 1)
    );
    let identity = of(&records, "SYSTEM_IDENTITY")[0];
    assert_eq!(
        identity.field_as_str(dictionary::HOST_HOSTNAME),
        Some("DC-1")
    );
    assert_eq!(identity.field_as_str("ual.domain"), Some("ual.lab"));
    assert_eq!(
        identity.field_as_date(dictionary::TIMESTAMP).copied(),
        Some(ForensicTimestamp::from_win_filetime(CREATION_TIME)),
        "a FILETIME, not the 1899 OLE reading of its bytes"
    );
    let chained = of(&records, "CHAINED_DATABASES")[0];
    assert_eq!(chained.field_as_u64("ual.year"), Some(2022));
    assert_eq!(
        chained.field_as_str("ual.file_name"),
        Some("{C519A76A-D9B5-4F85-B667-5FAC08E0E1B4}.mdb")
    );
}

#[test]
fn a_client_carries_its_user_address_role_name_and_days() {
    let items = run(TriageSources::builder()
        .vfs(Arc::new(both()))
        .acquisition(Acquisition::ImageRead)
        .build());
    let records = records(&items);
    let clients = of(&records, "CLIENTS");
    let alice = clients
        .iter()
        .find(|r| r.field_as_str(dictionary::USER_NAME).is_some())
        .unwrap();
    assert_eq!(
        alice.field_as_str(dictionary::USER_NAME),
        Some(r"UAL\alice")
    );
    assert_eq!(
        alice.field_as_str(dictionary::SOURCE_ADDRESS),
        Some("192.168.1.20")
    );
    assert_eq!(alice.field_as_str("ual.role_guid"), Some(ROLE_AD_DS_TEXT));
    assert_eq!(
        alice.field_as_str("ual.role_name"),
        Some("Active Directory Domain Services"),
        "named from SystemIdentity.mdb"
    );
    assert_eq!(alice.field_as_u64("ual.total_accesses"), Some(62));
    assert_eq!(
        alice.field_as_date(dictionary::TIMESTAMP).copied(),
        Some(ForensicTimestamp::from_win_filetime(INSERT_DATE))
    );
    assert_eq!(
        alice.field_as_date("ual.last_access").copied(),
        Some(ForensicTimestamp::from_win_filetime(LAST_ACCESS))
    );
    assert_eq!(
        alice.field("ual.daily_accesses"),
        Some(&Field::Array(vec![
            Text::Borrowed("1:3"),
            Text::Borrowed("197:59")
        ]))
    );
    let anonymous = clients
        .iter()
        .find(|r| r.field_as_str(dictionary::USER_NAME).is_none())
        .unwrap();
    assert_eq!(
        anonymous.field_as_str(dictionary::SOURCE_ADDRESS),
        Some("::1")
    );
    assert!(
        anonymous.field("ual.last_access").is_none(),
        "absent, not a made-up time"
    );
    assert!(anonymous.field("ual.daily_accesses").is_none());
    // A role ROLE_IDS doesn't name stays unnamed.
    let unnamed = of(&records, "ROLE_ACCESS")
        .into_iter()
        .find(|r| r.field_as_str("ual.role_guid") != Some(ROLE_AD_DS_TEXT))
        .unwrap();
    assert!(unnamed.field("ual.role_name").is_none());
}

#[test]
fn a_client_database_alone_reads_with_unnamed_roles() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(format!("{SUM}/Current.mdb"), client_database().unwrap());
    let items = run(TriageSources::builder().vfs(Arc::new(fs)).build());
    let records = records(&items);
    assert_eq!(of(&records, "CLIENTS").len(), 2);
    assert!(records.iter().all(|r| r.field("ual.role_name").is_none()));
}

fn catalog() -> Arc<dyn ArtifactCatalog> {
    Arc::new(
        SliceCatalog::new(vec![ArtifactDefinition {
            name: Cow::Borrowed(ual::DEFINITION),
            aliases: Cow::Borrowed(&[]),
            doc: Cow::Borrowed(""),
            sources: Cow::Owned(vec![SourceEntry {
                source: ArtifactSource::File {
                    paths: Cow::Borrowed(&[Cow::Borrowed(
                        r"%%environ_systemroot%%\System32\LogFiles\SUM\*.mdb",
                    )]),
                    separator: Separator::Backslash,
                },
                supported_os: Cow::Borrowed(&[]),
            }]),
            supported_os: Cow::Borrowed(&[Os::Windows]),
            urls: Cow::Borrowed(&[]),
        }])
        .unwrap(),
    )
}

#[test]
fn a_collection_is_searched_by_name_and_an_access_database_is_skipped() {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file(
            "CopiedFiles/ual/SystemIdentity.mdb",
            system_identity_database().unwrap(),
        )
        .with_file("CopiedFiles/ual/Current.mdb", client_database().unwrap())
        // Same extension, not ESE: Jet 4 (Access) starts with a different header.
        .with_file(
            "Documents/inventory.mdb",
            b"\x00\x01\x00\x00Standard Jet DB\x00".to_vec(),
        );
    let items = run(TriageSources::builder()
        .vfs(Arc::new(fs))
        .catalog(catalog())
        .build());
    let records = records(&items);
    assert_eq!(records.len(), 8);
    assert!(
        records
            .iter()
            .all(|r| r.field_as_str(dictionary::ARTIFACT_LOCATED_BY) == Some("file_name"))
    );
    assert!(
        records
            .iter()
            .all(|r| r.field_as_str(dictionary::ARTIFACT_DEFINITION) == Some(ual::DEFINITION))
    );
    // Same folder, so the client roles are still named.
    assert!(
        of(&records, "CLIENTS")
            .iter()
            .all(|r| r.field_as_str("ual.role_name").is_some())
    );
}

#[test]
fn a_damaged_table_or_catalog_is_an_error_beside_the_rows_that_were_read() {
    let clients = TableBuilder::new("CLIENTS", &[(3, ColumnType::Long, "TotalAccesses")])
        .with_row(Record::new().fixed(3, 1i32.to_le_bytes()));
    let bytes = EseDbBuilder::new()
        .with_table(clients.damaged_row())
        .with_damaged_catalog_row()
        .build()
        .unwrap();
    let items = run(TriageSources::builder()
        .vfs(Arc::new(
            InMemoryVirtualFileSystem::new().with_file(format!("{SUM}/Current.mdb"), bytes),
        ))
        .acquisition(Acquisition::ImageRead)
        .build());
    let errors: Vec<String> = items
        .iter()
        .filter_map(|i| i.as_ref().err())
        .map(ToString::to_string)
        .collect();
    assert_eq!(items.len() - errors.len(), 1, "{errors:?}");
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors[0].contains("catalog"), "{errors:?}");
    assert!(errors[1].contains("CLIENTS"), "{errors:?}");
    assert!(
        errors
            .iter()
            .all(|e| e.contains("Current.mdb") && e.contains("incomplete scan")),
        "{errors:?}"
    );
}
