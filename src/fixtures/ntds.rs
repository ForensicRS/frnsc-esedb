//! A synthetic `ntds.dit`: a few directory objects and the schema rows that name their
//! columns. Every value is invented; the attribute and class numbers are Active Directory's own.

use forensic_rs::err::ForensicResult;

use super::{EseDbBuilder, Record, TableBuilder};
use crate::ese::column::ColumnType;
use crate::ese::page::entries::table_value::TAGGED_MULTI_VALUE;

/// 2020-10-13T14:00:00Z in seconds since 1601, as the directory keeps generalized times.
pub const CREATED: u64 = 13_247_071_200;
/// A day later.
pub const CHANGED: u64 = CREATED + 86_400;
/// Two days later.
pub const REMOVED: u64 = CREATED + 2 * 86_400;
/// [`CHANGED`] as a `FILETIME`.
pub const LOGON: i64 = (CHANGED * 10_000_000) as i64;

/// The invocation id of the fixture's domain controller.
pub const DSA: [u8; 16] = [0xAB; 16];

/// `(lDAPDisplayName, ATTRTYP, column letter, column type)`.
pub const ATTRIBUTES: &[(&str, u32, char, ColumnType)] = &[
    ("lDAPDisplayName", 131532, 'm', ColumnType::LongText),
    ("attributeID", 131102, 'c', ColumnType::Long),
    ("governsID", 131094, 'c', ColumnType::Long),
    ("msDS-IntId", 591540, 'j', ColumnType::Long),
    ("linkID", 131122, 'j', ColumnType::Long),
    ("name", 589825, 'm', ColumnType::LongText),
    ("objectClass", 0, 'c', ColumnType::Long),
    ("objectSid", 589970, 'r', ColumnType::LongBinary),
    ("objectGUID", 589826, 'k', ColumnType::LongBinary),
    ("sAMAccountName", 590045, 'm', ColumnType::LongText),
    ("userAccountControl", 589832, 'j', ColumnType::Long),
    ("whenCreated", 131074, 'l', ColumnType::Currency),
    ("whenChanged", 131075, 'l', ColumnType::Currency),
    ("lastLogon", 589876, 'q', ColumnType::Currency),
    ("pwdLastSet", 589920, 'q', ColumnType::Currency),
    ("accountExpires", 589983, 'q', ColumnType::Currency),
    ("servicePrincipalName", 590595, 'm', ColumnType::LongText),
    ("adminCount", 589974, 'j', ColumnType::Long),
    ("unicodePwd", 589914, 'k', ColumnType::LongBinary),
    ("pekList", 590689, 'k', ColumnType::LongBinary),
    ("replPropertyMetaData", 589827, 'k', ColumnType::LongBinary),
    ("isDeleted", 131120, 'i', ColumnType::Long),
    ("lastKnownParent", 590605, 'b', ColumnType::Long),
    ("member", 31, 'b', ColumnType::Long),
    ("invocationId", 131187, 'k', ColumnType::LongBinary),
    ("trustPartner", 589957, 'm', ColumnType::LongText),
    ("trustDirection", 589956, 'j', ColumnType::Long),
    ("gPCFileSysPath", 590718, 'm', ColumnType::LongText),
    ("displayName", 131085, 'm', ColumnType::LongText),
    ("userPrincipalName", 590480, 'm', ColumnType::LongText),
    ("description", 13, 'm', ColumnType::LongText),
    ("lastLogonTimestamp", 591520, 'q', ColumnType::Currency),
    ("badPasswordTime", 589873, 'q', ColumnType::Currency),
    ("badPwdCount", 589836, 'j', ColumnType::Long),
    ("logonCount", 589993, 'j', ColumnType::Long),
    ("primaryGroupID", 589922, 'j', ColumnType::Long),
    ("sIDHistory", 590433, 'r', ColumnType::LongBinary),
    ("scriptPath", 589886, 'm', ColumnType::LongText),
    (
        "msDS-AllowedToDelegateTo",
        591611,
        'm',
        ColumnType::LongText,
    ),
    (
        "msDS-AllowedToActOnBehalfOfOtherIdentity",
        592006,
        'p',
        ColumnType::Long,
    ),
    ("nTSecurityDescriptor", 131353, 'p', ColumnType::Long),
    ("dNSHostName", 590443, 'm', ColumnType::LongText),
    ("operatingSystem", 590187, 'm', ColumnType::LongText),
    ("operatingSystemVersion", 590188, 'm', ColumnType::LongText),
    ("trustType", 589960, 'j', ColumnType::Long),
    ("trustAttributes", 590294, 'j', ColumnType::Long),
    ("versionNumber", 589965, 'j', ColumnType::Long),
    ("msFVE-RecoveryGuid", 591788, 'k', ColumnType::LongBinary),
    ("msFVE-VolumeGuid", 591822, 'k', ColumnType::LongBinary),
    ("msFVE-KeyPackage", 591823, 'k', ColumnType::LongBinary),
    ("dBCSPwd", 589879, 'k', ColumnType::LongBinary),
    ("ntPwdHistory", 589918, 'k', ColumnType::LongBinary),
    ("lmPwdHistory", 589984, 'k', ColumnType::LongBinary),
    (
        "supplementalCredentials",
        589949,
        'k',
        ColumnType::LongBinary,
    ),
    ("trustAuthIncoming", 589953, 'k', ColumnType::LongBinary),
    ("trustAuthOutgoing", 589959, 'k', ColumnType::LongBinary),
    // Added to the schema after the forest was made: its column has the msDS-IntId.
    (
        "msFVE-RecoveryPassword",
        0x9F00_0001,
        'm',
        ColumnType::LongText,
    ),
];

/// `(lDAPDisplayName, governsID)`.
pub const CLASSES: &[(&str, u32)] = &[
    ("computer", 196638),
    ("user", 655369),
    ("group", 655368),
    ("domainDNS", 655427),
    ("trustedDomain", 655394),
    ("groupPolicyContainer", 655517),
    ("msFVE-RecoveryInformation", 655613),
    ("nTDSDSA", 1507375),
];

pub const CN: u32 = 3;
pub const DC: u32 = 1376281;

/// The ATTRTYP of the class `name`.
pub fn class(name: &str) -> i32 {
    CLASSES
        .iter()
        .find(|c| c.0 == name)
        .map_or(0, |c| c.1 as i32)
}

#[derive(Clone)]
pub enum Value {
    Int(i32),
    Big(i64),
    Text(String),
    Bytes(Vec<u8>),
    Ints(Vec<i32>),
    Texts(Vec<String>),
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn several(values: Vec<Vec<u8>>) -> Vec<u8> {
    let mut at = values.len() * 2;
    let mut out = Vec::new();
    for v in &values {
        out.extend((at as u16).to_le_bytes());
        at += v.len();
    }
    out.extend(values.into_iter().flatten());
    out
}

/// A row of `datatable`.
#[derive(Clone)]
pub struct Object {
    pub dnt: i32,
    pub parent: i32,
    pub rdn: u32,
    pub values: Vec<(&'static str, Value)>,
}

impl Object {
    pub fn new(dnt: i32, parent: i32, rdn: u32, name: &str) -> Self {
        Self {
            dnt,
            parent,
            rdn,
            values: vec![("name", Value::Text(name.to_string()))],
        }
    }

    /// Whether the row's `name` is `name`.
    pub fn named(&self, name: &str) -> bool {
        self.values
            .iter()
            .any(|(a, v)| *a == "name" && matches!(v, Value::Text(t) if t == name))
    }

    pub fn with(mut self, attribute: &'static str, value: Value) -> Self {
        self.values.push((attribute, value));
        self
    }

    fn of(self, class_name: &str) -> Self {
        // As stored: the structural class first, then what it descends from.
        self.with("objectClass", Value::Ints(vec![class(class_name), 65536]))
    }

    fn record(&self) -> Record {
        let mut record = Record::new()
            .long(1, self.dnt)
            .long(2, self.parent)
            .long(3, 1)
            .long(4, self.rdn as i32);
        for (attribute, value) in &self.values {
            let Some(index) = ATTRIBUTES.iter().position(|a| a.0 == *attribute) else {
                continue;
            };
            let id = 256 + index as u16;
            record = match value {
                Value::Int(v) => record.tagged(id, v.to_le_bytes()),
                Value::Big(v) => record.tagged(id, v.to_le_bytes()),
                Value::Text(v) => record.tagged(id, utf16(v)),
                Value::Bytes(v) => record.tagged(id, v.clone()),
                Value::Ints(v) => record.tagged_with_flags(
                    id,
                    TAGGED_MULTI_VALUE,
                    several(v.iter().map(|n| n.to_le_bytes().to_vec()).collect()),
                ),
                Value::Texts(v) => record.tagged_with_flags(
                    id,
                    TAGGED_MULTI_VALUE,
                    several(v.iter().map(|s| utf16(s)).collect()),
                ),
            };
        }
        record
    }
}

/// `replPropertyMetaData`: `(attribute, version, when)` for each, from [`DSA`].
pub fn metadata(entries: &[(&str, u32, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    for v in [1u32, 0, entries.len() as u32, 0] {
        out.extend(v.to_le_bytes());
    }
    for &(attribute, version, when) in entries {
        let number = ATTRIBUTES
            .iter()
            .find(|a| a.0 == attribute)
            .map_or(0, |a| a.1);
        out.extend(number.to_le_bytes());
        out.extend(version.to_le_bytes());
        out.extend(when.to_le_bytes());
        out.extend(DSA);
        out.extend([0u8; 16]);
    }
    out
}

/// A SID of the fixture's domain, its last part big-endian as the database has it.
pub fn sid(rid: u32) -> Vec<u8> {
    let mut out = vec![1, 5, 0, 0, 0, 0, 0, 5];
    for part in [21u32, 1, 2, 3] {
        out.extend(part.to_le_bytes());
    }
    out.extend(rid.to_be_bytes());
    out
}

/// The schema rows, numbered from 1000.
pub fn schema() -> Vec<Object> {
    let attributes = ATTRIBUTES.iter().map(|&(name, number, _, _)| {
        let row = Object::new(0, 2, CN, name).with("lDAPDisplayName", Value::Text(name.into()));
        match number {
            // An added attribute: its own number is not the column's.
            0x8000_0000.. => row
                .with("attributeID", Value::Int(131_999))
                .with("msDS-IntId", Value::Int(number as i32)),
            _ => row.with("attributeID", Value::Int(number as i32)),
        }
    });
    let attributes = attributes.map(|row| {
        match row
            .values
            .iter()
            .any(|v| matches!(&v.1, Value::Text(n) if n == "member"))
        {
            true => row.with("linkID", Value::Int(2)),
            false => row,
        }
    });
    let classes = CLASSES.iter().map(|&(name, number)| {
        Object::new(0, 2, CN, name)
            .with("lDAPDisplayName", Value::Text(name.into()))
            .with("governsID", Value::Int(number as i32))
    });
    attributes
        .chain(classes)
        .zip(1000..)
        .map(|(mut row, dnt)| {
            row.dnt = dnt;
            row
        })
        .collect()
}

fn created(o: Object) -> Object {
    o.with("whenCreated", Value::Big(CREATED as i64))
        .with("whenChanged", Value::Big(CHANGED as i64))
}

/// The domain `DC=corp,DC=test`: a user, a group, a computer with a BitLocker recovery entry, a
/// deleted user, a trust, a group policy and one domain controller.
pub fn objects() -> Vec<Object> {
    let root = Object::new(2, 1, CN, "$ROOT_OBJECT$");
    let top = Object::new(3, 2, DC, "test");
    let domain = created(Object::new(4, 3, DC, "corp").of("domainDNS"))
        .with("pekList", Value::Bytes(vec![0x5E; 24]));
    let users = Object::new(5, 4, CN, "Users");
    let ana = created(Object::new(10, 5, CN, "Ana").of("user"))
        .with("sAMAccountName", Value::Text("ana".into()))
        .with("objectSid", Value::Bytes(sid(1104)))
        .with("objectGUID", Value::Bytes((1..=16).collect()))
        .with("userAccountControl", Value::Int(0x10200))
        .with("lastLogon", Value::Big(LOGON))
        .with("pwdLastSet", Value::Big(LOGON))
        .with("accountExpires", Value::Big(i64::MAX))
        .with(
            "servicePrincipalName",
            Value::Texts(vec!["http/web".into(), "cifs/files".into()]),
        )
        .with("adminCount", Value::Int(1))
        .with("unicodePwd", Value::Bytes(vec![0x11; 40]))
        .with(
            "replPropertyMetaData",
            Value::Bytes(metadata(&[
                ("unicodePwd", 3, CHANGED),
                ("servicePrincipalName", 2, REMOVED),
            ])),
        );
    let admins = created(Object::new(11, 5, CN, "Admins").of("group"))
        .with("sAMAccountName", Value::Text("Admins".into()))
        .with("objectSid", Value::Bytes(sid(512)));
    let computer = created(Object::new(12, 4, CN, "PC1").of("computer"))
        .with("sAMAccountName", Value::Text("PC1$".into()))
        .with("userAccountControl", Value::Int(0x1000));
    let recovery =
        created(Object::new(13, 12, CN, "2020-10-13{R}").of("msFVE-RecoveryInformation")).with(
            "msFVE-RecoveryPassword",
            Value::Text("111111-222222-333333".into()),
        );
    let bob = created(Object::new(14, 5, CN, "bob\nDEL:0000").of("user"))
        .with("sAMAccountName", Value::Text("bob".into()))
        .with("isDeleted", Value::Int(1))
        .with(
            "replPropertyMetaData",
            Value::Bytes(metadata(&[("isDeleted", 1, REMOVED)])),
        );
    let trust = created(Object::new(15, 4, CN, "other.test").of("trustedDomain"))
        .with("trustPartner", Value::Text("other.test".into()))
        .with("trustDirection", Value::Int(3));
    let policy = created(Object::new(16, 4, CN, "{P}").of("groupPolicyContainer"))
        .with("displayName", Value::Text("Logon script".into()))
        .with(
            "gPCFileSysPath",
            Value::Text("\\\\corp.test\\sysvol\\P".into()),
        );
    let server = Object::new(20, 4, CN, "DC1");
    let dsa = Object::new(21, 20, CN, "NTDS Settings")
        .of("nTDSDSA")
        .with("invocationId", Value::Bytes(DSA.to_vec()));
    vec![
        root, top, domain, users, ana, admins, computer, recovery, bob, trust, policy, server, dsa,
    ]
}

/// [`link`], marked inactive at `at` as when one end of it is deleted.
pub fn inactive_link(group: i32, member: i32, at: u64) -> Record {
    link(group, member, 0).tagged(258, at.to_le_bytes())
}

/// A link of `group` to `member`, removed at `removed` when that is not zero.
pub fn link(group: i32, member: i32, removed: u64) -> Record {
    let mut meta = Vec::new();
    meta.extend(CREATED.to_le_bytes());
    meta.extend([1u32, 0].iter().flat_map(|v| v.to_le_bytes()));
    meta.extend(CHANGED.to_le_bytes());
    meta.extend(DSA);
    meta.extend([0u8; 8]);
    let record = Record::new()
        .long(1, group)
        .long(2, member)
        .long(3, 1)
        .tagged(256, meta);
    match removed {
        0 => record,
        at => record.tagged(257, at.to_le_bytes()),
    }
}

pub fn data_table(objects: &[Object]) -> TableBuilder {
    let mut columns: Vec<(u16, ColumnType, String)> =
        ["DNT_col", "PDNT_col", "OBJ_col", "RDNtyp_col"]
            .iter()
            .zip(1..)
            .map(|(name, id)| (id, ColumnType::Long, (*name).to_string()))
            .collect();
    for (index, &(_, number, letter, kind)) in ATTRIBUTES.iter().enumerate() {
        columns.push((
            256 + index as u16,
            kind,
            format!("ATT{letter}{}", number as i32),
        ));
    }
    let borrowed: Vec<(u16, ColumnType, &str)> = columns
        .iter()
        .map(|(id, kind, name)| (*id, *kind, name.as_str()))
        .collect();
    let mut table = TableBuilder::new("datatable", &borrowed);
    for &(id, kind, _) in &columns {
        if kind == ColumnType::LongText {
            table = table.codepage(id, 1200);
        }
    }
    let table = table.with_rows(objects.iter().map(Object::record));
    // More rows than these outgrow a page.
    match objects.len() > 16 {
        true => table.deep(),
        false => table,
    }
}

pub fn link_table(links: Vec<Record>) -> TableBuilder {
    TableBuilder::new(
        "link_table",
        &[
            (1, ColumnType::Long, "link_DNT"),
            (2, ColumnType::Long, "backlink_DNT"),
            (3, ColumnType::Long, "link_base"),
            (256, ColumnType::LongBinary, "link_metadata"),
            (257, ColumnType::Currency, "link_deltime"),
            (258, ColumnType::Currency, "link_deactivetime"),
        ],
    )
    .with_rows(links)
}

pub fn database(objects: &[Object], links: Vec<Record>) -> EseDbBuilder {
    EseDbBuilder::new()
        .with_table(data_table(objects))
        .with_table(link_table(links))
}

/// The whole fixture, as bytes.
pub fn sample() -> ForensicResult<Vec<u8>> {
    let mut rows = schema();
    rows.extend(objects());
    database(&rows, vec![link(11, 10, 0), link(11, 14, REMOVED)]).build()
}
