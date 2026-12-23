//! Transaction log records: what each type is called, how long it is, and which page it changes.
//!
//! Lengths follow `CbLGSizeOfRec` (`dev/ese/src/ese/_log/logread.cxx`) and the record classes of
//! `dev/ese/src/inc/logapi.hxx` in Microsoft's Extensible-Storage-Engine, commit `7030fe7`.
//! Adapted from it: Copyright (c) Microsoft Corporation. MIT licence.

/// No record is longer than this: a page image is at most 32 KiB.
pub const MAX_RECORD_LEN: usize = 4 << 20;

/// Why a record's length can't be given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LenError {
    /// The bytes end before the fields that give the length.
    Truncated,
    /// Not a record type.
    UnknownType(u8),
    /// An obsolete type, which has no length.
    Unsupported(u8),
    /// Longer than [`MAX_RECORD_LEN`].
    TooLong(usize),
}

/// A length field of a record, by its offset.
#[derive(Clone, Copy)]
enum Field {
    U16(usize),
    /// The low 15 bits; the top one says how a replace is encoded.
    U15(usize),
    U32(usize),
}

/// The fixed size of a record type and the fields that add to it.
fn shape(kind: u8) -> Option<(usize, &'static [Field])> {
    use Field::{U15, U16, U32};
    Some(match kind {
        0 | 4 | 17 | 23 => (1, &[]),
        97 => (2, &[]),
        55 | 57 => (3, &[]),
        5..=7 | 21 | 79 => (4, &[]),
        10 => (7, &[]),
        8 | 9 | 53 => (8, &[]),
        3 | 51 => (9, &[]),
        78 | 81 | 94 => (10, &[]),
        11..=13 | 100 => (11, &[]),
        92 => (14, &[]),
        96 => (16, &[]),
        2 | 18 | 99 => (18, &[]),
        101 => (19, &[]),
        95 => (20, &[]),
        50 | 52 | 80 => (26, &[]),
        98 => (27, &[]),
        32 | 35 => (44, &[]),
        66 => (46, &[]),
        25 => (48, &[]),
        24 => (56, &[]),
        26 => (60, &[]),
        58 => (68, &[]),
        1 => (568, &[]),
        49 => (576, &[]),
        // CreateDB also carries a version when flagged: see `record_len`.
        14 => (43, &[U16(40)]),
        15 => (75, &[U16(72)]),
        16 => (7, &[U16(4)]),
        22 | 61 => (5, &[U16(3)]),
        19 | 20 | 45 | 59 => (3, &[U16(1)]),
        46 => (5, &[U16(3)]),
        60 => (35, &[U16(33)]),
        27 => (102, &[U16(96), U16(98), U16(100)]),
        62 => (110, &[U16(96), U16(98), U16(100), U32(106)]),
        28 => (88, &[U16(86)]),
        63 => (96, &[U16(86), U32(92)]),
        29 => (50, &[U16(44), U16(46), U16(48)]),
        30 => (48, &[U16(44), U16(46)]),
        31 => (52, &[U16(44), U16(46)]),
        33 | 34 => (50, &[U15(44)]),
        36 => (56, &[U16(44), U16(46), U16(54)]),
        37 => (54, &[U16(44), U16(46)]),
        93 => (58, &[U16(44), U16(46)]),
        38 => (46, &[U16(44)]),
        39 => (51, &[U16(44), U16(46)]),
        48 => (46, &[U16(44)]),
        64 => (54, &[U16(52)]),
        65 => (96, &[U32(88), U32(92)]),
        54 => (7, &[U32(3)]),
        67..=75 | 82..=91 => (5, &[U32(1)]),
        76 => (7, &[U16(5)]),
        77 => (3, &[U16(1)]),
        _ => return None,
    })
}

/// The length of the record that starts at `buf[0]`, which may be more than `buf` holds.
pub fn record_len(buf: &[u8]) -> Result<usize, LenError> {
    let &kind = buf.first().ok_or(LenError::Truncated)?;
    let Some((fixed, fields)) = shape(kind) else {
        return Err(if kind < TYPES {
            LenError::Unsupported(kind)
        } else {
            LenError::UnknownType(kind)
        });
    };
    let mut len = fixed;
    if !fields.is_empty() {
        let head = buf.get(..fixed).ok_or(LenError::Truncated)?;
        for &field in fields {
            let add = match field {
                Field::U16(at) => usize::from(le_u16(head, at)),
                Field::U15(at) => usize::from(le_u16(head, at) & 0x7FFF),
                Field::U32(at) => le_u32(head, at) as usize,
            };
            len = len.saturating_add(add);
        }
        if kind == 14 && head.get(42).is_some_and(|flags| flags & 0x04 != 0) {
            len = len.saturating_add(4);
        }
    } else if buf.len() < fixed {
        return Err(LenError::Truncated);
    }
    if len > MAX_RECORD_LEN {
        return Err(LenError::TooLong(len));
    }
    Ok(len)
}

/// One more than the highest record type.
const TYPES: u8 = 102;

/// The name of a record type, as `logapi.hxx` has it.
pub fn type_name(kind: u8) -> &'static str {
    const NAMES: [&str; TYPES as usize] = [
        "NOP",
        "Init",
        "Term",
        "MS",
        "End",
        "Begin",
        "Commit",
        "Rollback",
        "Begin0",
        "Commit0",
        "Refresh",
        "MacroBegin",
        "MacroCommit",
        "MacroAbort",
        "CreateDB",
        "AttachDB",
        "DetachDB",
        "RecoveryUndo",
        "RecoveryQuit",
        "FullBackup",
        "IncBackup",
        "JetOp",
        "Trace",
        "ShutDownMark",
        "CreateMultipleExtentFDP",
        "CreateSingleExtentFDP",
        "ConvertFDP",
        "Split",
        "Merge",
        "Insert",
        "FlagInsert",
        "FlagInsertAndReplaceData",
        "FlagDelete",
        "Replace",
        "ReplaceD",
        "Delete",
        "UndoInfo",
        "Delta",
        "SetExternalHeader",
        "Undo",
        "SLVPageAppend",
        "SLVSpace",
        "Checksum",
        "SLVPageMove",
        "ForceDetachDB",
        "ExtRestore",
        "Backup",
        "UpgradeDB",
        "EmptyTree",
        "Init2",
        "Term2",
        "RecoveryUndo2",
        "RecoveryQuit2",
        "BeginDT",
        "PrepCommit",
        "PrepRollback",
        "DbList",
        "ForceWriteLog",
        "ConvertFDP2",
        "ExtRestore2",
        "Backup2",
        "ForceLogRollover",
        "Split2",
        "Merge2",
        "Scrub",
        "PageMove",
        "PagePatchRequest",
        "MacroInfo",
        "ExtendDB",
        "CommitCtx",
        "ScanCheck",
        "NOP2",
        "ReAttach",
        "MacroInfo2",
        "FreeFDP",
        "Ignored9",
        "FragmentBegin",
        "Fragment",
        "ShrinkDB",
        "CreateDBFinish",
        "RecoveryQuitKeepAttachments",
        "TrimDB",
        "Ignored10",
        "Ignored11",
        "Ignored12",
        "Ignored13",
        "Ignored14",
        "Ignored15",
        "Ignored16",
        "Ignored17",
        "Ignored18",
        "Ignored19",
        "SetDbVersion",
        "Delta64",
        "ShrinkDB2",
        "NewPage",
        "RootPageMove",
        "SignalAttachDb",
        "ScanCheck2",
        "ShrinkDB3",
        "ExtentFreed",
        "ExtentFreed2",
    ];
    NAMES.get(usize::from(kind)).copied().unwrap_or("unknown")
}

/// The page a record changes, and the page's dbtime before and after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRef {
    pub dbid: u8,
    pub pgno: u32,
    pub dbtime: u64,
    pub dbtime_before: u64,
}

/// The page of a record that changes one node or one page's external header. `None` for every
/// other type, the ones that change several pages included.
pub fn page_ref(record: &[u8]) -> Option<PageRef> {
    if !matches!(record.first(), Some(29..=35 | 37..=39 | 93)) {
        return None;
    }
    let head = record.get(..24)?;
    Some(PageRef {
        dbid: head[3],
        pgno: le_u32(head, 4),
        dbtime: le_u64(head, 8),
        dbtime_before: le_u64(head, 16),
    })
}

/// Little-endian integers at `at`; 0 past the end.
pub(crate) fn le_u16(buf: &[u8], at: usize) -> u16 {
    buf.get(at..)
        .and_then(|b| b.first_chunk())
        .map_or(0, |b| u16::from_le_bytes(*b))
}

pub(crate) fn le_u32(buf: &[u8], at: usize) -> u32 {
    buf.get(at..)
        .and_then(|b| b.first_chunk())
        .map_or(0, |b| u32::from_le_bytes(*b))
}

pub(crate) fn le_u64(buf: &[u8], at: usize) -> u64 {
    buf.get(at..)
        .and_then(|b| b.first_chunk())
        .map_or(0, |b| u64::from_le_bytes(*b))
}

#[cfg(test)]
mod tst {
    use super::*;

    /// A record of `kind` with its length fields set, long enough to hold its fixed part.
    fn record(kind: u8, u16s: &[(usize, u16)], u32s: &[(usize, u32)]) -> Vec<u8> {
        let mut r = vec![0u8; 600];
        r[0] = kind;
        for &(at, v) in u16s {
            r[at..at + 2].copy_from_slice(&v.to_le_bytes());
        }
        for &(at, v) in u32s {
            r[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        r
    }

    #[test]
    fn an_insert_is_as_long_as_its_key_and_data() {
        let r = record(29, &[(44, 3), (46, 2), (48, 10)], &[]);
        assert_eq!(record_len(&r), Ok(65));
    }

    #[test]
    fn a_cut_or_unknown_record_is_an_error() {
        assert_eq!(record_len(&[]), Err(LenError::Truncated));
        assert_eq!(record_len(&[29, 0, 0]), Err(LenError::Truncated));
        assert_eq!(record_len(&[102]), Err(LenError::UnknownType(102)));
        assert_eq!(record_len(&[40]), Err(LenError::Unsupported(40)));
        let mut ignored = vec![67, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(
            record_len(&ignored),
            Err(LenError::TooLong(0xffff_ffff + 5))
        );
        ignored[1..5].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(record_len(&ignored), Ok(9));
    }

    #[test]
    fn every_type_has_the_length_its_structure_gives() {
        // (type, u16 fields, u32 fields, length)
        type Case<'a> = (u8, &'a [(usize, u16)], &'a [(usize, u32)], usize);
        let cases: &[Case] = &[
            (0, &[], &[], 1),
            (1, &[], &[], 568),
            (49, &[], &[], 576),
            (2, &[], &[], 18),
            (18, &[], &[], 18),
            (50, &[], &[], 26),
            (52, &[], &[], 26),
            (80, &[], &[], 26),
            (3, &[], &[], 9),
            (4, &[], &[], 1),
            (17, &[], &[], 1),
            (51, &[], &[], 9),
            (5, &[], &[], 4),
            (6, &[], &[], 4),
            (7, &[], &[], 4),
            (8, &[], &[], 8),
            (9, &[], &[], 8),
            (10, &[], &[], 7),
            (11, &[], &[], 11),
            (12, &[], &[], 11),
            (13, &[], &[], 11),
            (53, &[], &[], 8),
            (57, &[], &[], 3),
            (14, &[(40, 20)], &[], 63),
            (15, &[(72, 20)], &[], 95),
            (16, &[(4, 20)], &[], 27),
            (19, &[(1, 9)], &[], 12),
            (20, &[(1, 9)], &[], 12),
            (45, &[(1, 9)], &[], 12),
            (46, &[(3, 9)], &[], 14),
            (59, &[(1, 9)], &[], 12),
            (60, &[(33, 9)], &[], 44),
            (21, &[], &[], 4),
            (22, &[(3, 7)], &[], 12),
            (61, &[(3, 7)], &[], 12),
            (23, &[], &[], 1),
            (24, &[], &[], 56),
            (25, &[], &[], 48),
            (26, &[], &[], 60),
            (58, &[], &[], 68),
            (27, &[(96, 1), (98, 2), (100, 3)], &[], 108),
            (62, &[(96, 1), (98, 2), (100, 3)], &[(106, 4096)], 4212),
            (28, &[(86, 5)], &[], 93),
            (63, &[(86, 5)], &[(92, 100)], 201),
            (29, &[(44, 1), (46, 2), (48, 3)], &[], 56),
            (30, &[(44, 1), (46, 2)], &[], 51),
            (31, &[(44, 1), (46, 2)], &[], 55),
            (32, &[], &[], 44),
            (35, &[], &[], 44),
            (33, &[(44, 0x8009)], &[], 59),
            (34, &[(44, 9)], &[], 59),
            (36, &[(44, 1), (46, 2), (54, 3)], &[], 62),
            (37, &[(44, 1), (46, 2)], &[], 57),
            (93, &[(44, 1), (46, 2)], &[], 61),
            (38, &[(44, 9)], &[], 55),
            (39, &[(44, 1), (46, 2)], &[], 54),
            (48, &[(44, 9)], &[], 55),
            (64, &[(52, 9)], &[], 63),
            (65, &[], &[(88, 40), (92, 8)], 144),
            (54, &[], &[(3, 9)], 16),
            (55, &[], &[], 3),
            (66, &[], &[], 46),
            (67, &[], &[(1, 9)], 14),
            (75, &[], &[(1, 9)], 14),
            (82, &[], &[(1, 9)], 14),
            (91, &[], &[(1, 9)], 14),
            (76, &[(5, 9)], &[], 16),
            (77, &[(1, 9)], &[], 12),
            (78, &[], &[], 10),
            (81, &[], &[], 10),
            (94, &[], &[], 10),
            (79, &[], &[], 4),
            (92, &[], &[], 14),
            (95, &[], &[], 20),
            (96, &[], &[], 16),
            (97, &[], &[], 2),
            (98, &[], &[], 27),
            (99, &[], &[], 18),
            (100, &[], &[], 11),
            (101, &[], &[], 19),
        ];
        for &(kind, u16s, u32s, len) in cases {
            assert_eq!(
                record_len(&record(kind, u16s, u32s)),
                Ok(len),
                "{}",
                type_name(kind)
            );
        }
        for kind in [40, 41, 42, 43, 44, 47, 56] {
            assert_eq!(record_len(&[kind]), Err(LenError::Unsupported(kind)));
        }
        // A created database carries its version after the path when flagged.
        let mut created = record(14, &[(40, 20)], &[]);
        created[42] = 0x04;
        assert_eq!(record_len(&created), Ok(67));
    }

    #[test]
    fn a_node_record_names_its_page() {
        let mut r = record(29, &[], &[]);
        r[3] = 1;
        r[4..8].copy_from_slice(&77u32.to_le_bytes());
        r[8..16].copy_from_slice(&600u64.to_le_bytes());
        r[16..24].copy_from_slice(&500u64.to_le_bytes());
        let page = PageRef {
            dbid: 1,
            pgno: 77,
            dbtime: 600,
            dbtime_before: 500,
        };
        assert_eq!(page_ref(&r), Some(page));
        // A deferred before-image changes no page, and a commit names none.
        r[0] = 36;
        assert_eq!(page_ref(&r), None);
        assert_eq!(page_ref(&[6, 0, 0, 0]), None);
    }
}
