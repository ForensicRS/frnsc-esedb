//! A synthetic User Access Logging pair: a `SystemIdentity.mdb` and one year's client database.
//!
//! Shaped on plaso's real UAL samples (column names and types, `FILETIME`s in `DateTime` columns,
//! long text as UTF-16LE behind a `0x01` tagged-data flags byte), so that what [`crate::ual::UalParserFactory`]
//! claims is observable on it:
//!
//! * a role named only in `SystemIdentity.mdb`'s `ROLE_IDS`, so naming across files is testable;
//! * an IPv4 and an IPv6 client, one with a user and a last access, one with neither (absent, not
//!   empty), and per-day counts on one;
//! * a role in `ROLE_ACCESS` that `ROLE_IDS` doesn't name, which must stay unnamed.
//!
//! Column ids are this fixture's own choice; see [`super`] on what a reader fixture proves.

use forensic_rs::err::ForensicResult;

use super::{EseDbBuilder, Record, TableBuilder};
use crate::ese::column::ColumnType;

/// 2022-07-16T14:50:27.0773450Z as a `FILETIME`.
pub const INSERT_DATE: u64 = 133_024_566_270_773_450;
/// 2022-07-16T15:03:00Z.
pub const LAST_ACCESS: u64 = 133_024_573_800_000_000;
/// 2022-07-16T14:52:31.7300000Z.
pub const CREATION_TIME: u64 = 133_024_567_517_300_000;

/// Active Directory Domain Services, as UAL stores its GUID (little-endian fields).
pub const ROLE_AD_DS: [u8; 16] = [
    0xc3, 0x5f, 0x49, 0xad, 0xaa, 0x0e, 0x3d, 0x41, 0xba, 0x7d, 0x8b, 0x13, 0xfa, 0x7e, 0xc5, 0x98,
];
/// `ad495fc3-0eaa-413d-ba7d-8b13fa7ec598`, how [`ROLE_AD_DS`] reads.
pub const ROLE_AD_DS_TEXT: &str = "ad495fc3-0eaa-413d-ba7d-8b13fa7ec598";
/// A role no `ROLE_IDS` row names.
pub const ROLE_UNNAMED: [u8; 16] = [0x11; 16];
const TENANT: [u8; 16] = [
    0xdc, 0xd7, 0xac, 0x3f, 0xcc, 0x85, 0x5b, 0x49, 0x82, 0x3f, 0x6c, 0x96, 0xa9, 0xe1, 0xc4, 0x0c,
];

/// Long text as UAL writes it, after the flags byte: UTF-16LE and a NUL.
fn long_text(s: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
    bytes.extend([0, 0]);
    bytes
}

/// The tagged-data flags byte real UAL long text carries (variable size).
const VARIABLE_SIZE: u8 = 0x01;

fn filetime(raw: u64) -> [u8; 8] {
    raw.to_le_bytes()
}

/// `SystemIdentity.mdb`: the server, its roles, and the one chained database.
pub fn system_identity_database() -> ForensicResult<Vec<u8>> {
    EseDbBuilder::new()
        .with_table(
            TableBuilder::new(
                "SYSTEM_IDENTITY",
                &[
                    (1, ColumnType::DateTime, "CreationTime"),
                    (256, ColumnType::LongText, "SystemDNSHostName"),
                    (257, ColumnType::LongText, "SystemDomainName"),
                ],
            )
            .with_row(
                Record::new()
                    .fixed(1, filetime(CREATION_TIME))
                    .tagged_with_flags(256, VARIABLE_SIZE, long_text("DC-1"))
                    .tagged_with_flags(257, VARIABLE_SIZE, long_text("ual.lab")),
            ),
        )
        .with_table(
            TableBuilder::new(
                "ROLE_IDS",
                &[
                    (1, ColumnType::GUID, "RoleGuid"),
                    (256, ColumnType::LongText, "ProductName"),
                    (257, ColumnType::LongText, "RoleName"),
                ],
            )
            .with_row(
                Record::new()
                    .fixed(1, ROLE_AD_DS)
                    .tagged_with_flags(
                        256,
                        VARIABLE_SIZE,
                        long_text("Windows Server 2019 Datacenter"),
                    )
                    .tagged_with_flags(
                        257,
                        VARIABLE_SIZE,
                        long_text("Active Directory Domain Services"),
                    ),
            ),
        )
        .with_table(
            TableBuilder::new(
                "CHAINED_DATABASES",
                &[
                    (1, ColumnType::UnsignedShort, "Year"),
                    (128, ColumnType::Text, "FileName"),
                ],
            )
            .with_row(
                Record::new().fixed(1, 2022u16.to_le_bytes()).variable(
                    128,
                    "{C519A76A-D9B5-4F85-B667-5FAC08E0E1B4}.mdb"
                        .encode_utf16()
                        .flat_map(u16::to_le_bytes)
                        .collect::<Vec<u8>>(),
                ),
            ),
        )
        .build()
}

/// One year's client database: `CLIENTS`, `ROLE_ACCESS` and `DNS`.
pub fn client_database() -> ForensicResult<Vec<u8>> {
    EseDbBuilder::new()
        .with_table(
            TableBuilder::new(
                "CLIENTS",
                &[
                    (1, ColumnType::GUID, "RoleGuid"),
                    (2, ColumnType::GUID, "TenantId"),
                    (3, ColumnType::UnsignedLong, "TotalAccesses"),
                    (4, ColumnType::DateTime, "InsertDate"),
                    // Highest fixed id, so a record can leave it absent.
                    (5, ColumnType::DateTime, "LastAccess"),
                    (128, ColumnType::Binary, "Address"),
                    (256, ColumnType::LongText, "AuthenticatedUserName"),
                    (257, ColumnType::LongText, "ClientName"),
                    (258, ColumnType::UnsignedShort, "Day1"),
                    (259, ColumnType::UnsignedShort, "Day197"),
                ],
            )
            .with_rows([
                Record::new()
                    .fixed(1, ROLE_AD_DS)
                    .fixed(2, TENANT)
                    .fixed(3, 62u32.to_le_bytes())
                    .fixed(4, filetime(INSERT_DATE))
                    .fixed(5, filetime(LAST_ACCESS))
                    .variable(128, vec![192, 168, 1, 20])
                    .tagged_with_flags(256, VARIABLE_SIZE, long_text(r"UAL\alice"))
                    .tagged(258, 3u16.to_le_bytes())
                    .tagged(259, 59u16.to_le_bytes()),
                // No user, no last access, no day counts: absent, never empty or zero.
                Record::new()
                    .fixed(1, ROLE_AD_DS)
                    .fixed(2, TENANT)
                    .fixed(3, 29u32.to_le_bytes())
                    .fixed(4, filetime(INSERT_DATE))
                    .variable(128, {
                        let mut v6 = vec![0u8; 16];
                        v6[15] = 1;
                        v6
                    }),
            ]),
        )
        .with_table(
            TableBuilder::new(
                "ROLE_ACCESS",
                &[
                    (1, ColumnType::GUID, "RoleGuid"),
                    (2, ColumnType::DateTime, "FirstSeen"),
                    (3, ColumnType::DateTime, "LastSeen"),
                ],
            )
            .with_rows([
                Record::new()
                    .fixed(1, ROLE_AD_DS)
                    .fixed(2, filetime(INSERT_DATE))
                    .fixed(3, filetime(LAST_ACCESS)),
                Record::new()
                    .fixed(1, ROLE_UNNAMED)
                    .fixed(2, filetime(INSERT_DATE))
                    .fixed(3, filetime(INSERT_DATE)),
            ]),
        )
        .with_table(
            TableBuilder::new(
                "DNS",
                &[
                    (1, ColumnType::DateTime, "LastSeen"),
                    (256, ColumnType::LongText, "Address"),
                    (257, ColumnType::LongText, "HostName"),
                ],
            )
            .with_row(
                Record::new()
                    .fixed(1, filetime(LAST_ACCESS))
                    .tagged_with_flags(256, VARIABLE_SIZE, long_text("192.168.1.20"))
                    .tagged_with_flags(257, VARIABLE_SIZE, long_text("ws-07.ual.lab")),
            ),
        )
        .build()
}
