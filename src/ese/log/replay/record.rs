//! The log records that change one node of one page.
//!
//! Layouts and the difference format of `ReplaceD` are adapted from Microsoft's
//! Extensible-Storage-Engine (`dev/ese/src/inc/logapi.hxx`, `ese/logdiff.cxx`), Copyright (c)
//! Microsoft Corporation, MIT License.

use crate::ese::log::record::{le_u16, le_u32, le_u64};

/// Bytes every node record starts with.
const NODE: usize = 44;

/// Page flag of a record that left a version behind, to be undone if never committed.
const VERSIONED: u8 = 0x01;
/// Page flag of an operation on a tree's space bookkeeping, not on what the tree stores.
const SPACE: u8 = 0x08;

/// What was being undone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Undone {
    Insert,
    Replace,
    FlagDelete,
    Delta,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Op<'a> {
    Insert {
        prefix: &'a [u8],
        suffix: &'a [u8],
        data: &'a [u8],
    },
    FlagInsert {
        key: &'a [u8],
        data: &'a [u8],
    },
    FlagInsertReplace {
        key: &'a [u8],
        data: &'a [u8],
        replaced: u32,
    },
    FlagDelete,
    Replace {
        data: &'a [u8],
    },
    ReplaceDiff {
        diff: &'a [u8],
        wide: bool,
        new_len: usize,
    },
    Delete,
    Delta {
        key: &'a [u8],
        offset: usize,
        delta: i64,
        width: usize,
    },
    SetExternalHeader {
        data: &'a [u8],
    },
    /// Not a change: the data a node held before a transaction not yet ended replaced it.
    UndoInfo {
        key: &'a [u8],
        data: &'a [u8],
        oper: u16,
        before: &'a [u8],
    },
    Undo {
        key: &'a [u8],
        of: Undone,
    },
}

/// A node record taken apart.
pub(crate) struct RowRecord<'a> {
    pub session: u16,
    pub page: u32,
    pub dbtime: u64,
    pub dbtime_before: u64,
    /// Transaction level the change was made at; 0 outside a transaction.
    pub level: u8,
    pub line: usize,
    pub versioned: bool,
    pub space: bool,
    /// Names the version the change left, which undoing it asks for.
    pub version: u32,
    /// First page of the tree the node belongs to.
    pub tree: u32,
    pub object: u32,
    pub op: Op<'a>,
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, len: usize) -> Option<&'a [u8]> {
    let slice = bytes.get(*at..at.checked_add(len)?)?;
    *at += len;
    Some(slice)
}

impl<'a> RowRecord<'a> {
    /// `None` for a record of another type, or one too short for what it says it holds.
    pub(crate) fn parse(r: &'a [u8]) -> Option<Self> {
        let kind = *r.first()?;
        if r.len() < NODE {
            return None;
        }
        let field = |n: usize| usize::from(le_u16(r, NODE + 2 * n));
        let op = match kind {
            29 => {
                let mut at = NODE + 6;
                Op::Insert {
                    prefix: take(r, &mut at, field(1))?,
                    suffix: take(r, &mut at, field(0))?,
                    data: take(r, &mut at, field(2))?,
                }
            }
            30 => {
                let mut at = NODE + 4;
                Op::FlagInsert {
                    key: take(r, &mut at, field(0))?,
                    data: take(r, &mut at, field(1))?,
                }
            }
            31 => {
                let mut at = NODE + 8;
                Op::FlagInsertReplace {
                    key: take(r, &mut at, field(0))?,
                    data: take(r, &mut at, field(1))?,
                    replaced: le_u32(r, NODE + 4),
                }
            }
            32 => Op::FlagDelete,
            33 => Op::Replace {
                data: take(r, &mut (NODE + 6), field(0) & 0x7FFF)?,
            },
            34 => Op::ReplaceDiff {
                diff: take(r, &mut (NODE + 6), field(0) & 0x7FFF)?,
                wide: field(0) & 0x8000 != 0,
                new_len: field(2),
            },
            35 => Op::Delete,
            36 => {
                let mut at = NODE + 12;
                Op::UndoInfo {
                    key: take(r, &mut at, field(0))?,
                    data: take(r, &mut at, field(1))?,
                    oper: le_u16(r, NODE + 4),
                    before: take(r, &mut at, field(5))?,
                }
            }
            37 | 93 => {
                let width = if kind == 37 { 4 } else { 8 };
                let delta = if width == 4 {
                    i64::from(le_u32(r, NODE + 4) as i32)
                } else {
                    le_u64(r, NODE + 4) as i64
                };
                let offset = field((4 + width) / 2);
                let mut at = NODE + 6 + width;
                Op::Delta {
                    key: take(r, &mut at, field(0))?,
                    offset: usize::from(u16::try_from(offset).ok()?),
                    delta,
                    width,
                }
            }
            38 => Op::SetExternalHeader {
                data: take(r, &mut (NODE + 2), field(0))?,
            },
            39 => {
                let of = match field(2) {
                    1 => Undone::Insert,
                    2 => Undone::Replace,
                    3 => Undone::FlagDelete,
                    4 | 9 => Undone::Delta,
                    _ => return None,
                };
                Op::Undo {
                    key: take(r, &mut (NODE + 7), field(0))?,
                    of,
                }
            }
            _ => return None,
        };
        Some(Self {
            session: le_u16(r, 1),
            page: le_u32(r, 4),
            dbtime: le_u64(r, 8),
            dbtime_before: le_u64(r, 16),
            level: *r.get(28)?,
            line: usize::from(le_u16(r, 29)),
            versioned: r.get(31)? & VERSIONED != 0,
            space: r.get(31)? & SPACE != 0,
            version: le_u32(r, 32),
            tree: le_u32(r, 36),
            object: le_u32(r, 40),
            op,
        })
    }
}

/// The data after a `ReplaceD`: `old` with the differences applied, no longer than `max`.
/// `None` if a difference reaches outside either.
pub(crate) fn after_image(diff: &[u8], old: &[u8], wide: bool, max: usize) -> Option<Vec<u8>> {
    const SAME_LENGTH: u8 = 0x20;
    const INSERT: u8 = 0x40;
    const TWO_BYTES: u8 = 0x80;
    let (mut at, mut taken) = (0usize, 0usize);
    let mut new = Vec::new();
    while at < diff.len() {
        let head = take(diff, &mut at, 2)?;
        let word = u16::from_le_bytes([head[0], head[1]]);
        let (offset, flags) = if wide {
            (usize::from(word), take(diff, &mut at, 1)?[0])
        } else {
            (usize::from(word & 0x1FFF), (word >> 8) as u8 & 0xE0)
        };
        let length = |at: &mut usize| {
            let bytes = take(diff, at, if flags & TWO_BYTES != 0 { 2 } else { 1 })?;
            Some(usize::from(bytes[0]) + usize::from(*bytes.get(1).unwrap_or(&0)) * 256)
        };
        let new_len = length(&mut at)?;
        let replaced = if flags & INSERT != 0 {
            0
        } else if flags & SAME_LENGTH != 0 {
            new_len
        } else {
            length(&mut at)?
        };
        new.extend_from_slice(old.get(taken..offset)?);
        new.extend_from_slice(take(diff, &mut at, new_len)?);
        taken = offset.checked_add(replaced)?;
        if taken > old.len() || new.len() > max {
            return None;
        }
    }
    new.extend_from_slice(old.get(taken..)?);
    (new.len() <= max).then_some(new)
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::log::replay::tst::{Rec, row};

    #[test]
    fn a_difference_is_applied_to_the_old_data() {
        // Offset 2, same length, one byte: replace. Then offset 5: insert two.
        let diff = [0x02, 0x20, 1, b'X', 0x05, 0x40, 2, b'Y', b'Z'];
        assert_eq!(
            after_image(&diff, b"abcdefg", false, 100).unwrap(),
            b"abXdeYZfg"
        );
        // Offset 1, three old bytes replaced by none.
        assert_eq!(
            after_image(&[0x01, 0x00, 0, 3], b"abcdefg", false, 100).unwrap(),
            b"aefg"
        );
        // The three-byte header form.
        assert_eq!(
            after_image(&[0x02, 0x00, 0x20, 1, b'X'], b"abc", true, 100).unwrap(),
            b"abX"
        );
    }

    #[test]
    fn a_difference_that_leaves_the_data_is_refused() {
        for diff in [
            &[0x09, 0x20, 1, b'X'][..],
            &[0x02, 0x20, 9, b'X'],
            &[0x01, 0x00, 0, 30],
            &[0x02, 0x20],
        ] {
            assert_eq!(after_image(diff, b"abc", false, 100), None, "{diff:?}");
        }
        assert_eq!(
            after_image(&[0x00, 0x40, 4, 1, 2, 3, 4], b"abc", false, 5),
            None
        );
    }

    #[test]
    fn an_insert_record_gives_the_key_and_the_data() {
        let bytes = row(Rec {
            kind: 29,
            versioned: true,
            body: [&[2u8, 0, 1, 0, 3, 0][..], b"p", b"sf", b"dat"].concat(),
            ..Rec::default()
        });
        let record = RowRecord::parse(&bytes).unwrap();
        assert!(record.versioned);
        assert_eq!(
            record.op,
            Op::Insert {
                prefix: b"p",
                suffix: b"sf",
                data: b"dat"
            }
        );
    }

    #[test]
    fn a_record_cut_short_is_not_read() {
        let bytes = row(Rec {
            kind: 29,
            body: vec![200, 0, 0, 0, 3, 0],
            ..Rec::default()
        });
        assert!(RowRecord::parse(&bytes).is_none());
        assert!(RowRecord::parse(&bytes[..20]).is_none());
    }
}
