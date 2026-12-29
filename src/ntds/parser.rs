//! [`ArtifactParserFactory`] over every `ntds.dit`: one record per account, computer, group,
//! trust, group policy, recovery entry and deleted object, one per group member link, then what
//! a committed delete in the logs removed.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use forensic_rs::traits::db::IncompleteScan;
use forensic_rs::{dictionary, prelude::*};

use super::{
    ATTRIBUTE_ID, DATA, GOVERNS_ID, INT_ID, LDAP_NAME, LINK_ID, LINKS, account_flags,
    column_number, filetime, guid, link_metadata, metadata, metadata_whole, sid,
};
use crate::ese::column::OwnedColumnValue;
use crate::ese::db::{EseDb, Row};
use crate::ese::log::replay::history::Entry as HistoryEntry;
use crate::ese::log::replay::{
    Logged, Options as Replaying, held_deletes, lost_deletes, mark_record,
    problems as log_problems, recover, removed, unreadable_deletes,
};

/// Registration id of [`NtdsParserFactory`].
pub const PARSER_ID: &str = "windows.ntds";
/// The ForensicArtifacts definition this parser reads.
pub const DEFINITION: &str = "WindowsActiveDirectoryDatabaseFile";
/// The definition's files, for a run with no artifact catalog.
const BUILTIN_GLOB: &str = "Windows/NTDS/ntds.dit";
/// What messages call the artifact.
const ARTIFACT: &str = "NTDS";

/// What the names, SIDs and parents of the objects may take: every record names others.
const MAX_HELD: usize = 512 << 20;
/// The most parents one distinguished name is built from, and its most characters.
const MAX_DEPTH: usize = 128;
const MAX_DN: usize = 4096;
/// The most characters one name is kept to.
const MAX_NAME: usize = 1024;
/// The number of the root of the tree, which no name is taken from.
const ROOT_DNT: i64 = 2;
/// The most removed objects and links looked for among the current ones.
const MAX_REMOVED: usize = 1 << 20;

/// The attributes read, by their LDAP name.
const ATTRIBUTES: &[&str] = &[
    "name",
    "objectClass",
    "objectSid",
    "objectGUID",
    "sAMAccountName",
    "userPrincipalName",
    "displayName",
    "description",
    "userAccountControl",
    "whenCreated",
    "whenChanged",
    "lastLogon",
    "lastLogonTimestamp",
    "pwdLastSet",
    "accountExpires",
    "badPasswordTime",
    "badPwdCount",
    "logonCount",
    "servicePrincipalName",
    "adminCount",
    "primaryGroupID",
    "sIDHistory",
    "scriptPath",
    "msDS-AllowedToDelegateTo",
    "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "nTSecurityDescriptor",
    "dNSHostName",
    "operatingSystem",
    "operatingSystemVersion",
    "isDeleted",
    "lastKnownParent",
    "replPropertyMetaData",
    "member",
    "invocationId",
    "trustPartner",
    "trustDirection",
    "trustType",
    "trustAttributes",
    "gPCFileSysPath",
    "versionNumber",
    "msFVE-RecoveryPassword",
    "msFVE-RecoveryGuid",
    "msFVE-VolumeGuid",
    "msFVE-KeyPackage",
    "unicodePwd",
    "dBCSPwd",
    "ntPwdHistory",
    "lmPwdHistory",
    "supplementalCredentials",
    "trustAuthIncoming",
    "trustAuthOutgoing",
    "pekList",
];

/// The classes told apart, by their LDAP name.
const CLASSES: &[&str] = &[
    "computer",
    "user",
    "group",
    "domainDNS",
    "trustedDomain",
    "groupPolicyContainer",
    "msFVE-RecoveryInformation",
    "nTDSDSA",
];

/// The most classes of the schema that are named: a large forest has a few thousand.
const MAX_CLASSES: usize = 1 << 16;

/// Values kept encrypted, and their fields.
const ENCRYPTED: &[(&str, &str)] = &[
    ("unicodePwd", "ntds.encrypted.unicode_pwd"),
    ("dBCSPwd", "ntds.encrypted.dbcs_pwd"),
    ("ntPwdHistory", "ntds.encrypted.nt_pwd_history"),
    ("lmPwdHistory", "ntds.encrypted.lm_pwd_history"),
    (
        "supplementalCredentials",
        "ntds.encrypted.supplemental_credentials",
    ),
    ("trustAuthIncoming", "ntds.encrypted.trust_auth_incoming"),
    ("trustAuthOutgoing", "ntds.encrypted.trust_auth_outgoing"),
    ("pekList", "ntds.encrypted.pek_list"),
];

/// Times stored as a `FILETIME`.
const FILETIMES: &[(&str, &str)] = &[
    ("lastLogon", "ntds.last_logon_time"),
    ("lastLogonTimestamp", "ntds.last_logon_replicated_time"),
    ("pwdLastSet", "ntds.password_last_set"),
    ("accountExpires", "ntds.account_expires"),
    ("badPasswordTime", "ntds.bad_password_time"),
];

/// Attributes whose last change is told, and the name it is told under.
const HISTORY: &[(&str, &str)] = &[
    ("unicodePwd", "password"),
    ("userAccountControl", "account_control"),
    ("servicePrincipalName", "service_names"),
    ("adminCount", "admin_count"),
    ("primaryGroupID", "primary_group"),
    ("sIDHistory", "sid_history"),
    ("scriptPath", "script_path"),
    ("msDS-AllowedToDelegateTo", "delegation"),
    (
        "msDS-AllowedToActOnBehalfOfOtherIdentity",
        "delegation_to_it",
    ),
    ("nTSecurityDescriptor", "permissions"),
    ("gPCFileSysPath", "policy_path"),
    ("versionNumber", "policy_version"),
    ("isDeleted", "deletion"),
];

const TEXTS: &[(&str, &str)] = &[
    ("userPrincipalName", "ntds.user_principal_name"),
    ("displayName", "ntds.display_name"),
    ("description", "ntds.description"),
    ("scriptPath", "ntds.script_path"),
    ("dNSHostName", "ntds.dns_host_name"),
    ("operatingSystem", "ntds.os.name"),
    ("operatingSystemVersion", "ntds.os.version"),
];

const NUMBERS: &[(&str, &str)] = &[
    ("badPwdCount", "ntds.bad_password_count"),
    ("logonCount", "ntds.logon_count"),
    ("adminCount", "ntds.admin_count"),
    ("primaryGroupID", "ntds.primary_group_id"),
];

/// Where the database keeps the attributes and classes read, as its schema rows say.
#[derive(Default)]
struct Schema {
    columns: HashMap<&'static str, String>,
    numbers: HashMap<&'static str, u32>,
    /// Every class, by its number.
    classes: HashMap<i64, String>,
    /// The `link_base` of the links from a group to its members.
    member_base: Option<i64>,
    /// Names looked for that no schema row has.
    missing: Vec<&'static str>,
    /// Names looked for that two schema rows number differently.
    conflicting: Vec<&'static str>,
}

/// A column's values, one or several.
fn values(value: &OwnedColumnValue) -> Vec<&OwnedColumnValue> {
    match value {
        OwnedColumnValue::Nil => Vec::new(),
        OwnedColumnValue::MultiValue(many) => many.values.iter().collect(),
        one => vec![one],
    }
}

pub(super) fn cut(mut text: String) -> String {
    text.truncate(text.trim_end_matches('\0').len());
    if let Some((end, _)) = text.char_indices().nth(MAX_NAME) {
        text.truncate(end);
    }
    // What is kept is what is counted.
    text.shrink_to_fit();
    text
}

impl Schema {
    fn read(db: &EseDb) -> ForensicResult<(Self, Option<IncompleteScan>)> {
        let handle = db.table(DATA)?;
        let present: HashMap<u32, String> = db
            .catalog()
            .table(DATA)
            .map(|t| {
                t.columns
                    .iter()
                    .filter_map(|c| Some((column_number(&c.name)?, c.name.clone())))
                    .collect()
            })
            .unwrap_or_default();
        let mut schema = Schema::default();
        let name_column = present.get(&LDAP_NAME);
        let mut member_link = None;
        // The number each name looked for has, as the first row with it says.
        let mut said: HashMap<&'static str, u32> = HashMap::new();
        let mut rows = handle.iter_rows();
        for row in rows.by_ref() {
            let Some(name) = name_column.and_then(|c| row.get_str(c)) else {
                continue;
            };
            let name = name.trim_end_matches('\0');
            let number = |attribute: u32| {
                present
                    .get(&attribute)
                    .and_then(|c| row.get_i64(c))
                    .map(|n| n as u32)
            };
            let wanted = ATTRIBUTES.iter().chain(CLASSES).find(|w| **w == name);
            if let (Some(&wanted), Some(own)) =
                (wanted, number(GOVERNS_ID).or(number(ATTRIBUTE_ID)))
            {
                if *said.entry(wanted).or_insert(own) != own {
                    if !schema.conflicting.contains(&wanted) {
                        schema.conflicting.push(wanted);
                    }
                    continue;
                }
            }
            if let Some(governs) = number(GOVERNS_ID) {
                if schema.classes.len() < MAX_CLASSES {
                    schema
                        .classes
                        .insert(i64::from(governs), cut(name.to_string()));
                }
            }
            let Some(&attribute) = ATTRIBUTES.iter().find(|a| **a == name) else {
                continue;
            };
            // An attribute added later has its column under `msDS-IntId`.
            let found = [number(INT_ID), number(ATTRIBUTE_ID)]
                .into_iter()
                .flatten()
                .find_map(|n| Some((n, present.get(&n)?.clone())));
            if attribute == "member" {
                member_link = present.get(&LINK_ID).and_then(|c| row.get_i64(c));
            }
            match found {
                Some((n, column)) => {
                    schema.numbers.insert(attribute, n);
                    schema.columns.insert(attribute, column);
                }
                // `member` has no column: its values are links.
                None => {
                    if let Some(n) = number(ATTRIBUTE_ID) {
                        schema.numbers.insert(attribute, n);
                    }
                }
            }
        }
        schema.member_base = member_link.map(|id| id / 2);
        let names = ATTRIBUTES.iter().chain(CLASSES);
        schema.missing = names.filter(|n| !said.contains_key(**n)).copied().collect();
        Ok((schema, rows.incomplete_scan()))
    }

    fn get<'r>(&self, row: &'r Row, attribute: &str) -> Option<&'r OwnedColumnValue> {
        row.get(self.columns.get(attribute)?)
            .filter(|v| !matches!(v, OwnedColumnValue::Nil))
    }

    fn text(&self, row: &Row, attribute: &str) -> Option<String> {
        let value = values(self.get(row, attribute)?).into_iter().next()?;
        value.as_string().map(cut).filter(|t| !t.is_empty())
    }

    fn texts(&self, row: &Row, attribute: &str) -> Vec<String> {
        self.get(row, attribute)
            .map(values)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| v.as_string().map(cut))
            .collect()
    }

    fn number(&self, row: &Row, attribute: &str) -> Option<i64> {
        self.get(row, attribute)?.as_i64()
    }

    fn bytes<'r>(&self, row: &'r Row, attribute: &str) -> Option<&'r [u8]> {
        self.get(row, attribute)?
            .as_bytes()
            .filter(|b| !b.is_empty())
    }

    /// The names of the row's classes, the structural one first, as they are stored.
    fn classes_of(&self, row: &Row) -> Vec<&str> {
        self.get(row, "objectClass")
            .map(values)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| self.classes.get(&v.as_i64()?).map(String::as_str))
            .collect()
    }

    fn deleted(&self, row: &Row) -> bool {
        self.number(row, "isDeleted").is_some_and(|v| v != 0)
    }

    /// Which record a row makes, if any.
    fn kind(&self, row: &Row) -> Option<&'static str> {
        let classes = self.classes_of(row);
        let is = |c: &str| classes.contains(&c);
        let mangled = || self.text(row, "name").is_some_and(|n| n.contains("\nDEL:"));
        if is("msFVE-RecoveryInformation") {
            Some("bitlocker")
        } else if is("computer") {
            Some("computer")
        } else if is("user") {
            Some("user")
        } else if is("group") {
            Some("group")
        } else if is("trustedDomain") {
            Some("trust")
        } else if is("groupPolicyContainer") {
            Some("group_policy")
        } else if is("domainDNS") && self.bytes(row, "pekList").is_some() {
            Some("domain")
        } else {
            (self.deleted(row) && mangled()).then_some("object")
        }
    }
}

/// What is kept of an object to name it from other records.
struct Node {
    parent: i64,
    rdn: i64,
    name: String,
    sid: Option<String>,
    account: Option<String>,
}

/// Every object's place in the directory, and the controllers by their invocation id.
#[derive(Default)]
struct Tree {
    nodes: HashMap<i64, Node>,
    controllers: HashMap<[u8; 16], String>,
    held: usize,
    full: bool,
}

/// A name as a part of a distinguished name (RFC 4514), its newline as ESE shows a deleted one.
fn escaped(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let last = name.chars().count().saturating_sub(1);
    for (i, c) in name.chars().enumerate() {
        match c {
            '\n' => out.push_str("\\0A"),
            '\r' => out.push_str("\\0D"),
            '\\' | ',' | '+' | '"' | '<' | '>' | ';' => out.extend(['\\', c]),
            '#' if i == 0 => out.push_str("\\#"),
            ' ' if i == 0 || i == last => out.push_str("\\ "),
            c => out.push(c),
        }
    }
    out
}

/// A distinguished name, and whether part of it is missing.
struct Dn {
    text: String,
    partial: bool,
}

fn rdn_prefix(attribute: i64) -> Option<&'static str> {
    Some(match attribute {
        3 => "CN",
        6 => "C",
        7 => "L",
        8 => "ST",
        10 => "O",
        11 => "OU",
        1376281 => "DC",
        _ => return None,
    })
}

impl Tree {
    fn read(db: &EseDb, schema: &Schema) -> ForensicResult<Self> {
        let mut tree = Tree::default();
        // A controller's settings object: its invocation id, and the server it is under.
        let mut settings: Vec<([u8; 16], i64)> = Vec::new();
        let rows = db.table(DATA)?.iter_rows();
        for row in rows {
            let invocation = schema
                .bytes(&row, "invocationId")
                .and_then(|b| <[u8; 16]>::try_from(b).ok());
            if let Some(invocation) = invocation.filter(|_| settings.len() < 1 << 16) {
                // A deleted settings object is no longer under its server.
                let server = match schema.deleted(&row) {
                    true => schema.number(&row, "lastKnownParent"),
                    false => row.get_i64("PDNT_col"),
                };
                settings.push((invocation, server.unwrap_or_default()));
            }
            tree.add(&row, schema);
        }
        for (invocation, server) in settings {
            if let Some(node) = tree.nodes.get(&server) {
                tree.controllers.insert(invocation, node.name.clone());
            }
        }
        Ok(tree)
    }

    /// Takes note of the object of `row`, keeping what is already known of its number.
    fn add(&mut self, row: &Row, schema: &Schema) {
        let Some(dnt) = row.get_i64("DNT_col") else {
            return;
        };
        if self.nodes.contains_key(&dnt) {
            return;
        }
        let node = Node {
            parent: row.get_i64("PDNT_col").unwrap_or_default(),
            rdn: row.get_i64("RDNtyp_col").unwrap_or_default(),
            name: schema.text(row, "name").unwrap_or_default(),
            sid: schema.bytes(row, "objectSid").and_then(sid),
            account: schema.text(row, "sAMAccountName"),
        };
        let text = |s: &Option<String>| s.as_ref().map_or(0, String::len);
        let weight = 128 + node.name.len() + text(&node.sid) + text(&node.account);
        if self.held + weight > MAX_HELD {
            self.full = true;
            return;
        }
        self.held += weight;
        self.nodes.insert(dnt, node);
    }

    /// The name of the object `dnt`, whose own parts are `leaf` when it is not in the tree.
    fn dn(&self, leaf: Option<(&str, i64, i64)>, dnt: i64) -> Dn {
        let mut parts: Vec<String> = Vec::new();
        let mut length = 0;
        let mut seen = HashSet::new();
        let mut partial = false;
        let mut next = leaf.or_else(|| {
            let node = self.nodes.get(&dnt)?;
            Some((node.name.as_str(), node.rdn, node.parent))
        });
        partial |= next.is_none();
        let mut current = dnt;
        seen.insert(dnt);
        while let Some((name, rdn, parent)) = next {
            if current == ROOT_DNT {
                break;
            }
            let part = match rdn_prefix(rdn) {
                Some(prefix) => format!("{prefix}={}", escaped(name)),
                None => format!("ATT{rdn}={}", escaped(name)),
            };
            length += part.len() + 1;
            if parts.len() >= MAX_DEPTH || length > MAX_DN {
                partial = true;
                break;
            }
            parts.push(part);
            if !seen.insert(parent) {
                partial = true;
                break;
            }
            current = parent;
            next = self
                .nodes
                .get(&parent)
                .map(|n| (n.name.as_str(), n.rdn, n.parent));
            // The tree's top is the root object; anything else that ends it is missing.
            partial |= next.is_none() && parent != ROOT_DNT;
        }
        Dn {
            text: parts.join(","),
            partial,
        }
    }

    fn controller(&self, invocation: &[u8; 16]) -> String {
        self.controllers
            .get(invocation)
            .cloned()
            .or_else(|| guid(invocation))
            .unwrap_or_default()
    }
}

/// What every record of one database shares.
struct Context<'a> {
    host: &'a str,
    path: &'a str,
    found_by: FoundBy,
}

fn date(data: &mut ForensicData, field: &'static str, time: u64) {
    data.set(field, ForensicTimestamp::from_win_filetime(time));
}

/// The record's time, and what it is the time of.
fn timestamp(data: &mut ForensicData, event: Option<(u64, &'static str)>) {
    if let Some((time, from)) = event {
        data.set(
            dictionary::TIMESTAMP,
            ForensicTimestamp::from_win_filetime(time),
        );
        data.set("ntds.timestamp_from", from);
    }
}

fn array(data: &mut ForensicData, field: &'static str, values: Vec<String>) {
    if !values.is_empty() {
        let values = values.into_iter().map(Text::from).collect();
        data.insert(Text::Borrowed(field), Field::Array(values));
    }
}

impl Context<'_> {
    fn lost(&self, note: IncompleteScan, what: &str) -> ForensicError {
        note.into_error(ARTIFACT, &format!("{}: {what}", self.path))
    }

    fn error(&self, what: &str) -> ForensicError {
        ForensicError::other(ARTIFACT, format!("{}: {what}", self.path))
    }

    fn base(&self, provenance: ProvenanceId, record: &'static str) -> ForensicData {
        let artifact = Artifact::from(WindowsArtifacts::Other(ARTIFACT.into()));
        let mut data = ForensicData::new(self.host, artifact, provenance);
        data.set(dictionary::ARTIFACT_PATH, self.path.to_string());
        data.set(dictionary::ARTIFACT_LOCATED_BY, self.found_by.as_str());
        data.set(dictionary::ARTIFACT_DEFINITION, DEFINITION);
        data.set("ntds.record", record);
        data.set(dictionary::EVENT_ACTION, format!("ntds-{record}"));
        data
    }

    fn object(
        &self,
        provenance: ProvenanceId,
        kind: &'static str,
        row: &Row,
        schema: &Schema,
        tree: &Tree,
    ) -> ForensicData {
        let mut data = self.base(provenance, kind);
        let dnt = row.get_i64("DNT_col").unwrap_or_default();
        data.set("ntds.dnt", dnt);
        let name = schema.text(row, "name").unwrap_or_default();
        let parent = row.get_i64("PDNT_col").unwrap_or_default();
        let rdn = row.get_i64("RDNtyp_col").unwrap_or_default();
        let dn = tree.dn(Some((&name, rdn, parent)), dnt);
        data.set("ntds.dn", dn.text);
        if dn.partial {
            data.set("ntds.dn_partial", true);
        }
        data.set("ntds.name", name);
        if let Some(class) = schema.classes_of(row).first() {
            data.set("ntds.object_class", class.to_string());
        }
        let account = schema.text(row, "sAMAccountName");
        if let Some(account) = &account {
            data.set("ntds.sam_account_name", account.clone());
            if matches!(kind, "user" | "computer") {
                data.set(dictionary::USER_NAME, account.clone());
            }
        }
        if let Some(sid) = schema.bytes(row, "objectSid").and_then(sid) {
            if matches!(kind, "user" | "computer") {
                data.set(dictionary::USER_ID, sid.clone());
            }
            data.set("ntds.sid", sid);
        }
        if let Some(guid) = schema.bytes(row, "objectGUID").and_then(guid) {
            data.set("ntds.guid", guid);
        }
        if let Some(control) = schema.number(row, "userAccountControl") {
            let control = control as u32;
            data.set("ntds.account_control", i64::from(control));
            let flags = account_flags(control).into_iter().map(str::to_string);
            array(&mut data, "ntds.account_flags", flags.collect());
        }
        for &(attribute, field) in TEXTS {
            if let Some(value) = schema.text(row, attribute) {
                data.set(field, value);
            }
        }
        for &(attribute, field) in NUMBERS {
            if let Some(value) = schema.number(row, attribute) {
                data.set(field, value);
            }
        }
        for &(attribute, field) in FILETIMES {
            match schema.number(row, attribute) {
                Some(i64::MAX) if attribute == "accountExpires" => {
                    data.set("ntds.account_never_expires", true);
                }
                Some(time) if time > 0 && time != i64::MAX => date(&mut data, field, time as u64),
                _ => {}
            }
        }
        array(
            &mut data,
            "ntds.service_principal_names",
            schema.texts(row, "servicePrincipalName"),
        );
        array(
            &mut data,
            "ntds.allowed_to_delegate_to",
            schema.texts(row, "msDS-AllowedToDelegateTo"),
        );
        let history = schema
            .get(row, "sIDHistory")
            .map(values)
            .unwrap_or_default();
        let history = history.iter().filter_map(|v| v.as_bytes().and_then(sid));
        array(&mut data, "ntds.sid_history", history.collect());

        let time = |attribute| {
            let seconds = schema.number(row, attribute)?;
            filetime(u64::try_from(seconds).ok()?)
        };
        let created = time("whenCreated");
        if let Some(time) = created {
            date(&mut data, "ntds.created_time", time);
        }
        if let Some(time) = time("whenChanged") {
            date(&mut data, "ntds.changed_time", time);
        }

        let deleted = self.history(&mut data, row, schema, tree);
        for &(attribute, field) in ENCRYPTED {
            if let Some(bytes) = schema.bytes(row, attribute) {
                data.insert(Text::Borrowed(field), Field::Bytes(bytes.to_vec()));
            }
        }
        match kind {
            "trust" => trust(&mut data, row, schema),
            "group_policy" => policy(&mut data, row, schema),
            "bitlocker" => {
                // A deleted entry has been moved: its parent is then not its computer.
                let computer = match schema.deleted(row) {
                    true => schema.number(row, "lastKnownParent"),
                    false => Some(parent),
                };
                if let Some(computer) = computer {
                    let fields = ("ntds.bitlocker.computer", "ntds.bitlocker.computer_partial");
                    name_of(&mut data, fields, tree.dn(None, computer));
                }
                recovery(&mut data, row, schema);
            }
            _ => {}
        }
        if schema.deleted(row) {
            data.set("ntds.deleted", true);
            if let Some(last) = schema.number(row, "lastKnownParent") {
                let fields = ("ntds.last_known_parent", "ntds.last_known_parent_partial");
                name_of(&mut data, fields, tree.dn(None, last));
            }
            timestamp(&mut data, deleted.map(|t| (t, "deleted")));
        } else {
            timestamp(&mut data, created.map(|t| (t, "created")));
        }
        let unread: Vec<String> = row.not_read().map(str::to_string).collect();
        if !unread.is_empty() {
            let unread = unread.into_iter().map(|column| {
                let known = schema.columns.iter().find(|(_, c)| **c == column);
                known.map_or(column.clone(), |(name, _)| (*name).to_string())
            });
            array(&mut data, "ntds.not_read", unread.collect());
        }
        data
    }

    /// When the attributes that matter last changed. The time of the deletion, if there is one.
    fn history(
        &self,
        data: &mut ForensicData,
        row: &Row,
        schema: &Schema,
        tree: &Tree,
    ) -> Option<u64> {
        let mut deleted = None;
        let bytes = schema.bytes(row, "replPropertyMetaData")?;
        if !metadata_whole(bytes) {
            data.set("ntds.replication_metadata_incomplete", true);
        }
        for change in metadata(bytes) {
            let known = HISTORY
                .iter()
                .find(|(a, _)| schema.numbers.get(a) == Some(&change.attribute));
            let Some(&(attribute, name)) = known else {
                continue;
            };
            let Some(time) = filetime(change.seconds) else {
                continue;
            };
            if attribute == "isDeleted" {
                deleted = Some(time);
            }
            data.insert(
                Text::Owned(format!("ntds.changed.{name}.time")),
                Field::Date(ForensicTimestamp::from_win_filetime(time)),
            );
            data.insert(
                Text::Owned(format!("ntds.changed.{name}.version")),
                Field::I64(i64::from(change.version)),
            );
            data.insert(
                Text::Owned(format!("ntds.changed.{name}.controller")),
                Field::Text(tree.controller(&change.controller).into()),
            );
        }
        deleted
    }

    /// One link from a group to a member, current or removed.
    fn membership(&self, provenance: ProvenanceId, row: &Row, tree: &Tree) -> ForensicData {
        let mut data = self.base(provenance, "membership");
        let ends = [
            (
                "link_DNT",
                "ntds.group.dnt",
                ("ntds.group.dn", "ntds.group.dn_partial"),
                ["ntds.group.sid", "ntds.group.sam_account_name"],
            ),
            (
                "backlink_DNT",
                "ntds.member.dnt",
                ("ntds.member.dn", "ntds.member.dn_partial"),
                ["ntds.member.sid", "ntds.member.sam_account_name"],
            ),
        ];
        for (column, dnt_field, dn_fields, [sid_field, account_field]) in ends {
            let Some(dnt) = row.get_i64(column) else {
                continue;
            };
            data.set(dnt_field, dnt);
            name_of(&mut data, dn_fields, tree.dn(None, dnt));
            let node = tree.nodes.get(&dnt);
            if let Some(sid) = node.and_then(|n| n.sid.clone()) {
                data.set(sid_field, sid);
            }
            if let Some(account) = node.and_then(|n| n.account.clone()) {
                data.set(account_field, account);
            }
        }
        let change = row.get_bytes("link_metadata").and_then(link_metadata);
        let added = change.as_ref().and_then(|c| filetime(c.created));
        if change.is_none() && row.get_bytes("link_metadata").is_some() {
            data.set("ntds.replication_metadata_incomplete", true);
        }
        if let Some(change) = &change {
            data.set("ntds.version", i64::from(change.version));
            data.set("ntds.controller", tree.controller(&change.controller));
            if let Some(time) = filetime(change.changed) {
                date(&mut data, "ntds.changed_time", time);
            }
        }
        if let Some(time) = added {
            date(&mut data, "ntds.member_added_time", time);
        }
        let time = |column| {
            row.get_i64(column)
                .and_then(|t| filetime(u64::try_from(t).ok()?))
        };
        let removed = time("link_deltime");
        if let Some(time) = removed {
            date(&mut data, "ntds.member_removed_time", time);
        }
        // Set on a link of an object that was deleted and can be restored.
        let inactive = time("link_deactivetime");
        if let Some(time) = inactive {
            date(&mut data, "ntds.member_deactivated_time", time);
        }
        timestamp(
            &mut data,
            removed
                .map(|t| (t, "removed"))
                .or_else(|| inactive.map(|t| (t, "deactivated")))
                .or_else(|| added.map(|t| (t, "added"))),
        );
        data
    }
}

/// A name read for another record, and whether it is whole.
fn name_of(data: &mut ForensicData, fields: (&'static str, &'static str), dn: Dn) {
    if !dn.text.is_empty() {
        data.set(fields.0, dn.text);
    }
    if dn.partial {
        data.set(fields.1, true);
    }
}

fn trust(data: &mut ForensicData, row: &Row, schema: &Schema) {
    if let Some(partner) = schema.text(row, "trustPartner") {
        data.set("ntds.trust.partner", partner);
    }
    if let Some(direction) = schema.number(row, "trustDirection") {
        let name = match direction {
            0 => "disabled",
            1 => "inbound",
            2 => "outbound",
            3 => "bidirectional",
            _ => "unknown",
        };
        data.set("ntds.trust.direction", name);
    }
    for (attribute, field) in [
        ("trustType", "ntds.trust.type"),
        ("trustAttributes", "ntds.trust.attributes"),
    ] {
        if let Some(value) = schema.number(row, attribute) {
            data.set(field, value);
        }
    }
}

fn policy(data: &mut ForensicData, row: &Row, schema: &Schema) {
    if let Some(name) = schema.text(row, "displayName") {
        data.set("ntds.policy.name", name);
    }
    if let Some(path) = schema.text(row, "gPCFileSysPath") {
        data.set("ntds.policy.path", path);
    }
    if let Some(version) = schema.number(row, "versionNumber") {
        data.set("ntds.policy.version", version);
    }
}

fn recovery(data: &mut ForensicData, row: &Row, schema: &Schema) {
    if let Some(password) = schema.text(row, "msFVE-RecoveryPassword") {
        data.set("ntds.bitlocker.recovery_password", password);
    }
    for (attribute, field) in [
        ("msFVE-RecoveryGuid", "ntds.bitlocker.recovery_id"),
        ("msFVE-VolumeGuid", "ntds.bitlocker.volume_id"),
    ] {
        if let Some(id) = schema.bytes(row, attribute).and_then(guid) {
            data.set(field, id);
        }
    }
    if let Some(bytes) = schema.bytes(row, "msFVE-KeyPackage") {
        data.insert(
            Text::Borrowed("ntds.bitlocker.key_package"),
            Field::Bytes(bytes.to_vec()),
        );
    }
}

/// Whether a logged change removed a row of `table`.
fn of_table(entry: &HistoryEntry, table: &str) -> bool {
    removed(entry)
        && entry
            .change
            .table
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case(table))
}

/// Emits every record of one database. `true` once the run wants no more.
fn database_records(
    db: &EseDb,
    logs: &ForensicResult<Option<Logged>>,
    context: &Context<'_>,
    said: Vec<ForensicError>,
    mint: &mut dyn FnMut(Recovery) -> ProvenanceId,
    out: &mut dyn ParserOutput,
) -> bool {
    for e in said {
        if out.emit(Err(e)).is_stop() {
            return true;
        }
    }
    if let Some(note) = db.catalog_incomplete() {
        if out.emit(Err(context.lost(note, "catalog"))).is_stop() {
            return true;
        }
    }
    let logs = logs.as_ref().ok().and_then(Option::as_ref);
    let replayed = |page: Option<u32>| {
        let changed = logs
            .zip(page)
            .is_some_and(|(logs, page)| logs.changed.binary_search(&page).is_ok());
        match changed {
            true => Recovery::LogReplayed,
            false => Recovery::Allocated,
        }
    };

    let read = Schema::read(db).and_then(|(schema, note)| {
        let tree = Tree::read(db, &schema)?;
        Ok((schema, note, tree))
    });
    let (schema, note, tree) = match read {
        Ok(read) => read,
        Err(e) => return out.emit(Err(e)).is_stop(),
    };
    if let Some(note) = note {
        if out.emit(Err(context.lost(note, DATA))).is_stop() {
            return true;
        }
    }
    if !schema.columns.contains_key("name") || !schema.columns.contains_key("objectClass") {
        let said = context.error("no directory schema was found: nothing can be named");
        return out.emit(Err(said)).is_stop();
    }
    for (names, what) in [
        (&schema.missing, "no schema row for"),
        (&schema.conflicting, "schema rows disagree about"),
    ] {
        if !names.is_empty() {
            let said = context.error(&format!(
                "{what} {}: records and fields that need them may be missing",
                names.join(", ")
            ));
            if out.emit(Err(said)).is_stop() {
                return true;
            }
        }
    }
    if tree.full {
        let said = context.error("too many objects to name: some distinguished names are partial");
        if out.emit(Err(said)).is_stop() {
            return true;
        }
    }

    match db.table(DATA) {
        Ok(handle) => {
            let mut rows = handle.iter_rows();
            while let Some(row) = rows.next() {
                // A phantom only names an object of another partition.
                if row.get_i64("OBJ_col") == Some(0) {
                    continue;
                }
                let Some(kind) = schema.kind(&row) else {
                    continue;
                };
                let provenance = mint(replayed(rows.current_page()));
                let data = context.object(provenance, kind, &row, &schema, &tree);
                if out.emit(Ok(data)).is_stop() {
                    return true;
                }
            }
            if let Some(note) = rows.incomplete_scan() {
                if out.emit(Err(context.lost(note, DATA))).is_stop() {
                    return true;
                }
            }
        }
        Err(e) => {
            if out.emit(Err(e)).is_stop() {
                return true;
            }
        }
    }

    let mut tree = tree;
    let member =
        |row: &Row| schema.member_base.is_some() && row.get_i64("link_base") == schema.member_base;
    match db.table(LINKS) {
        Ok(handle) => {
            let mut rows = handle.iter_rows();
            while let Some(row) = rows.next() {
                if !member(&row) {
                    continue;
                }
                let provenance = mint(replayed(rows.current_page()));
                let data = context.membership(provenance, &row, &tree);
                if out.emit(Ok(data)).is_stop() {
                    return true;
                }
            }
            if let Some(note) = rows.incomplete_scan() {
                if out.emit(Err(context.lost(note, LINKS))).is_stop() {
                    return true;
                }
            }
        }
        Err(e) => {
            if out.emit(Err(e)).is_stop() {
                return true;
            }
        }
    }
    if schema.member_base.is_none() {
        let said = context.error("the schema does not say which links are group members");
        if out.emit(Err(said)).is_stop() {
            return true;
        }
    }

    // Deletes are only taken from logs that could be replayed.
    match logs.filter(|l| l.refused.is_none()) {
        Some(logs) => deleted(db, logs, context, &schema, &mut tree, &member, mint, out),
        None => false,
    }
}

/// The group and member of a link row.
fn ends(row: &Row) -> Option<(i64, i64)> {
    Some((row.get_i64("link_DNT")?, row.get_i64("backlink_DNT")?))
}

/// Emits what a committed delete in the logs removed. `true` once the run wants no more.
#[allow(clippy::too_many_arguments)]
fn deleted(
    db: &EseDb,
    logs: &Logged,
    context: &Context<'_>,
    schema: &Schema,
    tree: &mut Tree,
    member: &dyn Fn(&Row) -> bool,
    mint: &mut dyn FnMut(Recovery) -> ProvenanceId,
    out: &mut dyn ParserOutput,
) -> bool {
    let (mut without, mut unread, mut held) = (0u64, 0u64, 0u64);
    // First the removed objects are named: links and other objects may point at them.
    let mut gone_objects: HashSet<i64> = HashSet::new();
    let mut gone_links: HashSet<(i64, i64)> = HashSet::new();
    let mut here: HashSet<i64> = HashSet::new();
    logs.changes(db, &mut |entry| {
        if !of_table(&entry, DATA) && !of_table(&entry, LINKS) {
            return;
        }
        match entry.before.as_ref().and_then(|v| v.row.as_ref()) {
            Some(row) if logs.is_record(&entry) => {
                if of_table(&entry, DATA) {
                    if let Some(dnt) = row.get_i64("DNT_col") {
                        // Known before it was added for a removed row: a current object.
                        if tree.nodes.contains_key(&dnt) && !gone_objects.contains(&dnt) {
                            here.insert(dnt);
                        }
                        if gone_objects.len() < MAX_REMOVED {
                            gone_objects.insert(dnt);
                        }
                    }
                    tree.add(row, schema);
                } else if let Some(ends) = ends(row).filter(|_| gone_links.len() < MAX_REMOVED) {
                    gone_links.insert(ends);
                }
            }
            Some(_) => held += 1,
            None if entry.before.is_some() => unread += 1,
            None => without += 1,
        }
    });

    let mut linked: HashSet<(i64, i64)> = HashSet::new();
    if !gone_links.is_empty() {
        // What kept this scan from being whole was said by the first one.
        if let Ok(handle) = db.table(LINKS) {
            let current = handle.iter_rows().filter(|row| member(row));
            linked.extend(
                current
                    .filter_map(|row| ends(&row))
                    .filter(|e| gone_links.contains(e)),
            );
        }
    }

    let mut stopped = false;
    logs.changes(db, &mut |entry| {
        let data_row = of_table(&entry, DATA);
        if stopped || (!data_row && !of_table(&entry, LINKS)) || !logs.is_record(&entry) {
            return;
        }
        let Some(version) = entry.before.as_ref() else {
            return;
        };
        let Some(row) = version.row.as_ref() else {
            return;
        };
        let mut data = if data_row {
            let Some(kind) = schema.kind(row) else {
                return;
            };
            context.object(mint(Recovery::LogReplayed), kind, row, schema, tree)
        } else if member(row) {
            context.membership(mint(Recovery::LogReplayed), row, tree)
        } else {
            return;
        };
        let still = match data_row {
            true => row.get_i64("DNT_col").is_some_and(|d| here.contains(&d)),
            false => ends(row).is_some_and(|e| linked.contains(&e)),
        };
        if still {
            data.set("ntds.still_present", true);
        }
        mark_record(&mut data, &entry, version);
        stopped = out.emit(Ok(data)).is_stop();
    });
    for (count, say) in [
        (
            without,
            lost_deletes as fn(&str, &str, u64) -> ForensicError,
        ),
        (held, held_deletes),
        (unread, unreadable_deletes),
    ] {
        if count > 0 && !stopped {
            stopped = out.emit(Err(say(ARTIFACT, context.path, count))).is_stop();
        }
    }
    stopped
}

type Located = (Vec<(FPathBuf, FoundBy)>, Vec<ForensicError>);

fn located(ctx: &ParseContext<'_>) -> ForensicResult<Located> {
    let fs = ctx.vfs().ok_or_else(|| {
        ForensicError::missing_data(
            "FileSystem source required",
            CompactString::const_new(PARSER_ID),
        )
    })?;
    let has_definition = ctx
        .sources()
        .catalog()
        .is_some_and(|catalog| catalog.get(DEFINITION).is_some());
    if !has_definition {
        let mut found = fs.glob(BUILTIN_GLOB)?;
        found.sort();
        let found = found.into_iter().map(|p| (p, FoundBy::Location)).collect();
        return Ok((found, Vec::new()));
    }
    let located = ctx.locate_artifact_files(&[DEFINITION])?;
    let mut problems = located.errors;
    problems.extend(located.unresolved.into_iter().map(|u| {
        ForensicError::other(
            "catalog",
            format!(
                "{DEFINITION}: source {:?} was not searched: {}",
                u.source, u.reason
            ),
        )
    }));
    let files = located
        .files
        .into_iter()
        .map(|f| (f.path, f.found_by))
        .collect();
    Ok((files, problems))
}

/// The directory databases of a source, as the parser finds them, and what kept the search from
/// being whole.
pub fn locate_databases(
    ctx: &ParseContext<'_>,
) -> ForensicResult<(Vec<FPathBuf>, Vec<ForensicError>)> {
    let (files, problems) = located(ctx)?;
    Ok((files.into_iter().map(|(path, _)| path).collect(), problems))
}

/// The database at `path` as its logs leave it.
fn open_database(
    fs: &Arc<dyn FileSystem>,
    path: &FPath,
    replay: Replaying,
) -> ForensicResult<(EseDb, ForensicResult<Option<Logged>>)> {
    let db = fs
        .open(path)
        .and_then(EseDb::from_virtual_file)
        .map_err(|e| e.with_path(FPathBuf::from(path.as_str())))?;
    Ok(recover(db, fs, path, replay))
}

/// The accounts, groups, memberships and recovery entries of every directory database of the
/// source.
pub struct NtdsParserFactory {
    descriptor: ParserDescriptor,
    /// What reading a database through its logs may hold.
    replay: Replaying,
}

impl Default for NtdsParserFactory {
    fn default() -> Self {
        Self {
            replay: Replaying::default(),
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "Active Directory",
                "Active Directory (ntds.dit): users, computers, groups and members, trusts, \
                 group policies, BitLocker recovery entries and deleted objects. Holds secrets: \
                 password hashes as encrypted bytes and recovery passwords",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::Other(
                ARTIFACT.into(),
            ))])
            .with_requirements(vec![Requirement::Artifact(ArtifactRef::from_static(
                DEFINITION,
            ))]),
        }
    }
}

impl NtdsParserFactory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads databases through their logs with these limits instead of the defaults.
    pub fn with_replay(mut self, options: Replaying) -> Self {
        self.replay = options;
        self
    }
}

impl ArtifactParserFactory for NtdsParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx.vfs().cloned().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new(PARSER_ID),
            )
        })?;
        let (files, problems) = located(ctx)?;
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let cancellation = ctx.cancellation().clone();
        let replay = self.replay;
        let targets: Vec<(FPathBuf, FoundBy, SourceHandle)> = files
            .into_iter()
            .map(|(path, found_by)| {
                let source = ctx.register_source(SourceKey::Path(path.to_string()));
                (path, found_by, source)
            })
            .collect();
        Ok(ParserRun::push(move |out| {
            for problem in problems {
                if out.emit(Err(problem)).is_stop() {
                    return Ok(());
                }
            }
            for (path, found_by, source) in targets {
                if cancellation.is_cancelled() {
                    break;
                }
                let (db, logs) = match open_database(&fs, path.as_path(), replay) {
                    Ok(opened) => opened,
                    Err(e) => {
                        if out.emit(Err(e)).is_stop() {
                            break;
                        }
                        continue;
                    }
                };
                let path_str = path.to_string();
                let context = Context {
                    host: &host,
                    path: &path_str,
                    found_by,
                };
                let mut mint = |recovery| source.mint(acquisition, recovery);
                let said = log_problems(&logs, &db, &fs, ARTIFACT, path.as_path());
                if database_records(&db, &logs, &context, said, &mut mint, out) {
                    break;
                }
            }
            Ok(())
        }))
    }
}

#[cfg(test)]
#[path = "log_tests.rs"]
mod log_tests;
