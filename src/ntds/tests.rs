use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, collect_run};
use forensic_rs::{dictionary, prelude::*};

use super::*;
use crate::fixtures::EseDbBuilder;
use crate::fixtures::ntds::{
    CHANGED, CREATED, Object, REMOVED, Value, database, inactive_link, link, objects, schema,
};

fn parse(builder: EseDbBuilder) -> (Vec<ForensicData>, Vec<String>) {
    let fs = InMemoryVirtualFileSystem::new()
        .with_file("Windows/NTDS/ntds.dit", builder.build().unwrap());
    let sources = TriageSources::builder()
        .vfs(std::sync::Arc::new(fs))
        .acquisition(Acquisition::ImageRead)
        .build();
    let triage = TriageContext::new("TEST-HOST", "default");
    let cancellation = CancellationToken::new();
    let ctx = ParseContext::new(&sources, &triage, &cancellation);
    let run = NtdsParserFactory::new().open(&ctx).unwrap();
    let (mut rows, mut errors) = (Vec::new(), Vec::new());
    for item in collect_run(run).unwrap() {
        match item {
            Ok(data) => rows.push(data),
            Err(e) => errors.push(e.to_string()),
        }
    }
    (rows, errors)
}

fn sample() -> Vec<ForensicData> {
    let mut rows = schema();
    rows.extend(objects());
    let (found, errors) = parse(database(
        &rows,
        vec![link(11, 10, 0), link(11, 14, REMOVED)],
    ));
    assert_eq!(errors, [""; 0]);
    found
}

fn text<'a>(data: &'a ForensicData, field: &str) -> &'a str {
    data.field_as_str(field).unwrap_or("<none>")
}

/// The seconds since 1601 a date field says.
fn seconds(data: &ForensicData, field: &str) -> Option<u64> {
    match data.field(field) {
        Some(Field::Date(t)) => t.to_win_filetime().ok().map(|t| t / 10_000_000),
        _ => None,
    }
}

fn list(data: &ForensicData, field: &str) -> Vec<String> {
    match data.field(field) {
        Some(Field::Array(v)) => v.iter().map(|t| t.to_string()).collect(),
        _ => Vec::new(),
    }
}

fn of<'a>(rows: &'a [ForensicData], kind: &str) -> Vec<&'a ForensicData> {
    rows.iter()
        .filter(|r| text(r, "ntds.record") == kind)
        .collect()
}

#[test]
fn a_user_gives_its_account_and_when_it_changed() {
    let rows = sample();
    let users = of(&rows, "user");
    let ana = users
        .iter()
        .find(|r| text(r, "ntds.sam_account_name") == "ana")
        .unwrap();
    for (field, value) in [
        ("ntds.dn", "CN=Ana,CN=Users,DC=corp,DC=test"),
        ("ntds.sid", "S-1-5-21-1-2-3-1104"),
        ("ntds.guid", "04030201-0605-0807-090a-0b0c0d0e0f10"),
        (dictionary::USER_NAME, "ana"),
        ("ntds.changed.password.controller", "DC1"),
        ("ntds.timestamp_from", "created"),
        ("ntds.object_class", "user"),
    ] {
        assert_eq!(text(ana, field), value, "{field}");
    }
    assert_eq!(
        list(ana, "ntds.account_flags"),
        ["NORMAL_ACCOUNT", "DONT_EXPIRE_PASSWORD"]
    );
    assert_eq!(
        list(ana, "ntds.service_principal_names"),
        ["http/web", "cifs/files"]
    );
    assert_eq!(seconds(ana, "ntds.created_time"), Some(CREATED));
    assert_eq!(seconds(ana, "ntds.last_logon_time"), Some(CHANGED));
    assert_eq!(seconds(ana, "ntds.password_last_set"), Some(CHANGED));
    assert_eq!(seconds(ana, "ntds.changed.password.time"), Some(CHANGED));
    assert_eq!(
        seconds(ana, "ntds.changed.service_names.time"),
        Some(REMOVED)
    );
    assert_eq!(ana.field("ntds.account_expires"), None, "never is no time");
    assert_eq!(
        ana.field("ntds.account_never_expires"),
        Some(&Field::Bool(true))
    );
    assert_eq!(ana.field("ntds.admin_count"), Some(&Field::I64(1)));
}

#[test]
fn encrypted_values_are_given_as_their_bytes_and_labelled() {
    let rows = sample();
    let ana = of(&rows, "user")[0];
    assert_eq!(
        ana.field("ntds.encrypted.unicode_pwd"),
        Some(&Field::Bytes(vec![0x11; 40]))
    );
    let domain = of(&rows, "domain");
    assert_eq!(
        domain[0].field("ntds.encrypted.pek_list"),
        Some(&Field::Bytes(vec![0x5E; 24]))
    );
}

#[test]
fn a_membership_says_who_what_when_and_where() {
    let rows = sample();
    let links = of(&rows, "membership");
    assert_eq!(links.len(), 2);
    for (field, value) in [
        ("ntds.group.sam_account_name", "Admins"),
        ("ntds.group.sid", "S-1-5-21-1-2-3-512"),
        ("ntds.member.sam_account_name", "ana"),
        ("ntds.member.dn", "CN=Ana,CN=Users,DC=corp,DC=test"),
        ("ntds.controller", "DC1"),
        ("ntds.timestamp_from", "added"),
    ] {
        assert_eq!(text(links[0], field), value, "{field}");
    }
    assert_eq!(seconds(links[0], "ntds.member_added_time"), Some(CREATED));
    assert_eq!(links[0].field("ntds.member_removed_time"), None);
    assert_eq!(seconds(links[1], "ntds.member_removed_time"), Some(REMOVED));
    assert_eq!(text(links[1], "ntds.timestamp_from"), "removed");
}

#[test]
fn a_recovery_entry_gives_its_password_and_computer() {
    let rows = sample();
    let entry = of(&rows, "bitlocker")[0];
    assert_eq!(
        text(entry, "ntds.bitlocker.recovery_password"),
        "111111-222222-333333"
    );
    assert_eq!(
        text(entry, "ntds.bitlocker.computer"),
        "CN=PC1,DC=corp,DC=test"
    );
    assert_eq!(of(&rows, "computer").len(), 1);
}

#[test]
fn a_deleted_object_says_when_it_was_deleted() {
    let rows = sample();
    let bob = of(&rows, "user")
        .into_iter()
        .find(|r| text(r, "ntds.sam_account_name") == "bob")
        .unwrap();
    assert_eq!(bob.field("ntds.deleted"), Some(&Field::Bool(true)));
    assert_eq!(
        text(bob, "ntds.dn"),
        "CN=bob\\0ADEL:0000,CN=Users,DC=corp,DC=test"
    );
    assert_eq!(text(bob, "ntds.timestamp_from"), "deleted");
    assert_eq!(seconds(bob, dictionary::TIMESTAMP), Some(REMOVED));
}

#[test]
fn trusts_and_group_policies_are_records() {
    let rows = sample();
    let trust = of(&rows, "trust")[0];
    assert_eq!(text(trust, "ntds.trust.partner"), "other.test");
    assert_eq!(text(trust, "ntds.trust.direction"), "bidirectional");
    let policy = of(&rows, "group_policy")[0];
    assert_eq!(text(policy, "ntds.policy.name"), "Logon script");
    assert_eq!(text(policy, "ntds.policy.path"), "\\\\corp.test\\sysvol\\P");
}

#[test]
fn hostile_trees_and_metadata_end() {
    let mut rows = schema();
    let looping = Object::new(30, 31, 3, "a");
    let other = Object::new(31, 30, 3, "b");
    let user = Object::new(32, 30, 3, "c")
        .with("objectClass", Value::Ints(vec![655369]))
        .with("replPropertyMetaData", Value::Bytes(vec![0xFF; 70]));
    rows.extend([looping, other, user]);
    let (found, _) = parse(database(&rows, vec![link(999, 998, 0)]));
    let user = of(&found, "user")[0];
    assert_eq!(user.field("ntds.dn_partial"), Some(&Field::Bool(true)));
}

/// The fixture's rows with `change` made to them.
fn changed(change: impl FnOnce(&mut Vec<Object>)) -> Vec<Object> {
    let mut rows = schema();
    rows.extend(objects());
    change(&mut rows);
    rows
}

#[test]
fn an_inactive_link_is_not_a_current_membership() {
    let (found, _) = parse(database(
        &changed(|_| {}),
        vec![inactive_link(11, 10, REMOVED)],
    ));
    let link = of(&found, "membership")[0];
    assert_eq!(seconds(link, "ntds.member_deactivated_time"), Some(REMOVED));
    assert_eq!(text(link, "ntds.timestamp_from"), "deactivated");
}

#[test]
fn a_deleted_recovery_entry_names_the_computer_it_was_under() {
    let (found, _) = parse(database(
        &changed(|rows| {
            let entry = rows.iter_mut().find(|o| o.dnt == 13).unwrap();
            entry.parent = 5;
            *entry = entry
                .clone()
                .with("isDeleted", Value::Int(1))
                .with("lastKnownParent", Value::Int(12));
        }),
        vec![link(11, 10, 0)],
    ));
    let entry = of(&found, "bitlocker")[0];
    assert_eq!(
        text(entry, "ntds.bitlocker.computer"),
        "CN=PC1,DC=corp,DC=test"
    );
}

#[test]
fn a_schema_row_that_is_missing_is_said() {
    let (_, errors) = parse(database(
        &changed(|rows| rows.retain(|o| !o.named("user") && !o.named("isDeleted"))),
        vec![link(11, 10, 0)],
    ));
    let said = errors.join("\n");
    assert!(
        said.contains("user") && said.contains("isDeleted"),
        "{said}"
    );
}

#[test]
fn an_end_of_a_link_that_is_not_there_keeps_its_number() {
    let (found, _) = parse(database(&changed(|_| {}), vec![link(11, 9999, 0)]));
    let link = of(&found, "membership")[0];
    assert_eq!(link.field("ntds.member.dnt"), Some(&Field::I64(9999)));
    assert_eq!(link.field("ntds.member.dn"), None);
    assert_eq!(
        link.field("ntds.member.dn_partial"),
        Some(&Field::Bool(true))
    );
    assert_eq!(link.field("ntds.group.dn_partial"), None);
}

#[test]
fn a_name_cannot_end_a_distinguished_name() {
    let (found, _) = parse(database(
        &changed(|rows| {
            let users = rows.iter_mut().find(|o| o.dnt == 5).unwrap();
            users.values[0].1 = Value::Text("$ROOT_OBJECT$".into());
        }),
        vec![link(11, 10, 0)],
    ));
    assert_eq!(
        text(of(&found, "user")[0], "ntds.dn"),
        "CN=Ana,CN=$ROOT_OBJECT$,DC=corp,DC=test"
    );
}

#[test]
fn a_distinguished_name_escapes_what_would_change_it() {
    let (found, _) = parse(database(
        &changed(|rows| {
            let ana = rows.iter_mut().find(|o| o.dnt == 10).unwrap();
            ana.values[0].1 = Value::Text("#a,DC=x+b\"<c>;".into());
        }),
        vec![link(11, 10, 0)],
    ));
    assert_eq!(
        text(of(&found, "user")[0], "ntds.dn"),
        "CN=\\#a\\,DC=x\\+b\\\"\\<c\\>\\;,CN=Users,DC=corp,DC=test"
    );
}

#[test]
fn replication_metadata_that_is_not_whole_is_marked() {
    let (found, _) = parse(database(
        &changed(|rows| {
            let ana = rows.iter_mut().find(|o| o.dnt == 10).unwrap();
            ana.values.retain(|v| v.0 != "replPropertyMetaData");
            *ana = ana
                .clone()
                .with("replPropertyMetaData", Value::Bytes(vec![0xFF; 70]));
        }),
        vec![link(11, 10, 0)],
    ));
    let ana = of(&found, "user")[0];
    assert_eq!(
        ana.field("ntds.replication_metadata_incomplete"),
        Some(&Field::Bool(true))
    );
}

#[test]
fn a_cut_name_keeps_no_more_than_it_counts() {
    let text = super::parser::cut("a".repeat(1 << 20));
    assert!(text.capacity() <= 4 * 1024, "{}", text.capacity());
}

#[test]
fn a_database_that_is_not_a_directory_says_so() {
    let row = Object::new(2, 1, 3, "x");
    let (found, errors) = parse(database(&[row], vec![link(1, 2, 0)]));
    assert!(found.is_empty());
    assert!(errors.iter().any(|e| e.contains("schema")), "{errors:?}");
}
