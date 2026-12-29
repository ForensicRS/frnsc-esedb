//! Active Directory (`ntds.dit`): accounts, computers, groups and their members, trusts, group
//! policies, BitLocker recovery entries and deleted objects.
//!
//! A column of `datatable` is `ATT<syntax letter><number>`; the database's own schema rows say
//! which attribute each number is, so an attribute is found by its LDAP name. Secrets the
//! directory keeps encrypted are given as their stored bytes: nothing is decrypted.

pub mod parser;

pub use parser::{DEFINITION, NtdsParserFactory, PARSER_ID, locate_databases};

/// The table of objects, and the table of the links between them.
pub(crate) const DATA: &str = "datatable";
pub(crate) const LINKS: &str = "link_table";

/// The attribute numbers the schema rows themselves are read with, which are fixed.
pub(crate) const LDAP_NAME: u32 = 131532;
pub(crate) const ATTRIBUTE_ID: u32 = 131102;
pub(crate) const GOVERNS_ID: u32 = 131094;
pub(crate) const INT_ID: u32 = 591540;
pub(crate) const LINK_ID: u32 = 131122;

/// The ATTRTYP a column named `ATT<letter><number>` holds. The number is stored signed.
pub(crate) fn column_number(column: &str) -> Option<u32> {
    let rest = column.strip_prefix("ATT")?;
    let mut chars = rest.chars();
    chars.next()?.is_ascii_lowercase().then_some(())?;
    chars.as_str().parse::<i64>().ok().map(|n| n as u32)
}

/// A SID as the database stores it: the last sub-authority is big-endian.
pub(crate) fn sid(bytes: &[u8]) -> Option<String> {
    let (&[revision, count], rest) = bytes.split_first_chunk::<2>()?;
    let (authority, parts) = rest.split_first_chunk::<6>()?;
    let count = usize::from(count);
    if count == 0 || count > 15 || parts.len() != count * 4 {
        return None;
    }
    let authority = authority.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
    let mut out = format!("S-{revision}-{authority}");
    for (i, part) in parts.chunks_exact(4).enumerate() {
        let part = [part[0], part[1], part[2], part[3]];
        let value = match i + 1 == count {
            true => u32::from_be_bytes(part),
            false => u32::from_le_bytes(part),
        };
        out.push_str(&format!("-{value}"));
    }
    Some(out)
}

pub(crate) fn guid(bytes: &[u8]) -> Option<String> {
    let b: &[u8; 16] = bytes.try_into().ok()?;
    let mut out = format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-",
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u16::from_le_bytes([b[4], b[5]]),
        u16::from_le_bytes([b[6], b[7]]),
        b[8],
        b[9]
    );
    for byte in &b[10..] {
        out.push_str(&format!("{byte:02x}"));
    }
    Some(out)
}

/// A generalized time, seconds since 1601, as a `FILETIME`. Zero is no time.
pub(crate) fn filetime(seconds: u64) -> Option<u64> {
    let time = seconds.checked_mul(10_000_000)?;
    (time != 0 && i64::try_from(time).is_ok()).then_some(time)
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

/// When an attribute last changed, how often it had, and on which controller.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Changed {
    pub attribute: u32,
    pub version: u32,
    pub seconds: u64,
    pub controller: [u8; 16],
}

const METADATA_HEADER: usize = 16;
const METADATA_ENTRY: usize = 48;

/// `replPropertyMetaData`: the entries of version 1 that are whole.
pub(crate) fn metadata(bytes: &[u8]) -> impl Iterator<Item = Changed> + '_ {
    let count = match u32_at(bytes, 0) {
        Some(1) => u32_at(bytes, 8).unwrap_or(0) as usize,
        _ => 0,
    };
    bytes
        .get(METADATA_HEADER..)
        .unwrap_or_default()
        .chunks_exact(METADATA_ENTRY)
        .take(count)
        .filter_map(|entry| {
            Some(Changed {
                attribute: u32_at(entry, 0)?,
                version: u32_at(entry, 4)?,
                seconds: u64_at(entry, 8)?,
                controller: *entry.get(16..)?.first_chunk()?,
            })
        })
}

/// Whether the metadata is of the version read and holds the entries it counts.
pub(crate) fn metadata_whole(bytes: &[u8]) -> bool {
    u32_at(bytes, 0) == Some(1)
        && u32_at(bytes, 8).is_some_and(|count| {
            let held = bytes.len().saturating_sub(METADATA_HEADER) / METADATA_ENTRY;
            usize::try_from(count).is_ok_and(|count| count <= held)
        })
}

/// `link_metadata`: when the link was made and last changed, its version, and where.
pub(crate) struct LinkChange {
    pub created: u64,
    pub version: u32,
    pub changed: u64,
    pub controller: [u8; 16],
}

pub(crate) fn link_metadata(bytes: &[u8]) -> Option<LinkChange> {
    Some(LinkChange {
        created: u64_at(bytes, 0)?,
        version: u32_at(bytes, 8)?,
        changed: u64_at(bytes, 16)?,
        controller: *bytes.get(24..)?.first_chunk()?,
    })
}

/// The names of the bits of `userAccountControl`.
const ACCOUNT_FLAGS: &[(u32, &str)] = &[
    (0x1, "SCRIPT"),
    (0x2, "ACCOUNTDISABLE"),
    (0x8, "HOMEDIR_REQUIRED"),
    (0x10, "LOCKOUT"),
    (0x20, "PASSWD_NOTREQD"),
    (0x40, "PASSWD_CANT_CHANGE"),
    (0x80, "ENCRYPTED_TEXT_PASSWORD_ALLOWED"),
    (0x100, "TEMP_DUPLICATE_ACCOUNT"),
    (0x200, "NORMAL_ACCOUNT"),
    (0x800, "INTERDOMAIN_TRUST_ACCOUNT"),
    (0x1000, "WORKSTATION_TRUST_ACCOUNT"),
    (0x2000, "SERVER_TRUST_ACCOUNT"),
    (0x1_0000, "DONT_EXPIRE_PASSWORD"),
    (0x2_0000, "MNS_LOGON_ACCOUNT"),
    (0x4_0000, "SMARTCARD_REQUIRED"),
    (0x8_0000, "TRUSTED_FOR_DELEGATION"),
    (0x10_0000, "NOT_DELEGATED"),
    (0x20_0000, "USE_DES_KEY_ONLY"),
    (0x40_0000, "DONT_REQUIRE_PREAUTH"),
    (0x80_0000, "PASSWORD_EXPIRED"),
    (0x100_0000, "TRUSTED_TO_AUTHENTICATE_FOR_DELEGATION"),
    (0x400_0000, "PARTIAL_SECRETS_ACCOUNT"),
];

pub(crate) fn account_flags(value: u32) -> Vec<&'static str> {
    ACCOUNT_FLAGS
        .iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|&(_, name)| name)
        .collect()
}

#[cfg(test)]
#[path = "tests.rs"]
mod tst;
