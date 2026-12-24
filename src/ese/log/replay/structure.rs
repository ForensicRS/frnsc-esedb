//! The records that make pages and trees, and what each page they make holds.
//!
//! Layouts follow `dev/ese/src/inc/logapi.hxx`, and the pages built from them
//! `dev/ese/src/ese/_log/logredo.cxx` and `dev/ese/src/ese/space.cxx`, in Microsoft's
//! Extensible-Storage-Engine, commit `7030fe7`. Adapted from it: Copyright (c) Microsoft
//! Corporation. MIT licence.

use crate::ese::log::record::{le_u32, le_u64};

const ROOT: u32 = 0x0001;
const LEAF: u32 = 0x0002;
const SPACE_TREE: u32 = 0x0020;
const NEW_RECORD_FORMAT: u32 = 0x0800;
const PRE_INIT: u32 = 0x2_0000;
/// Flags of a tree's space header.
const MULTIPLE_EXTENT: u8 = 0x01;
const NON_UNIQUE: u8 = 0x02;
/// Most pages a tree counts off in its root before it keeps trees of them.
const SMALL_SPACE: u32 = 32;
/// The record flag saying the tree's keys do not repeat.
const UNIQUE: u8 = 0x04;

/// A page as a record makes it, from nothing.
pub(super) struct FreshPage {
    pub number: u32,
    pub object: u32,
    pub flags: u32,
    /// `None` for a page given no tags yet.
    pub external: Option<Vec<u8>>,
    pub lines: Vec<Vec<u8>>,
}

/// A tree's root given a new space header.
pub(super) struct Reheaded {
    pub page: u32,
    pub dbtime_before: u64,
    pub external: Vec<u8>,
}

pub(super) struct Structure {
    pub dbtime: u64,
    /// The transaction level, zero outside one.
    pub level: u8,
    pub fresh: Vec<FreshPage>,
    pub reheaded: Option<Reheaded>,
}

/// The pages of the record of `kind` in `bytes`; `None` if it is too short or says what no
/// tree can hold.
pub(super) fn parse(bytes: &[u8]) -> Option<Structure> {
    let word = |at: usize| bytes.get(at..at + 4).map(|_| le_u32(bytes, at));
    let kind = *bytes.first()?;
    // NewPage has a shorter head than the records of a tree.
    if kind == 95 {
        let fresh = FreshPage {
            number: word(4)?,
            object: word(8)?,
            flags: NEW_RECORD_FORMAT | PRE_INIT,
            external: None,
            lines: Vec::new(),
        };
        bytes.get(..20)?;
        return Some(Structure {
            dbtime: le_u64(bytes, 12),
            level: 0,
            fresh: vec![fresh],
            reheaded: None,
        });
    }
    let page = word(4)?;
    let &level = bytes.get(28)?;
    let &flags = bytes.get(31)?;
    let unique = if flags & UNIQUE != 0 { 0 } else { NON_UNIQUE };
    let object = word(32)?;
    let dbtime = le_u64(bytes, 8);
    let tree = |number, flags: u32, external, lines| FreshPage {
        number,
        object,
        flags: flags | ROOT | LEAF | NEW_RECORD_FORMAT,
        external: Some(external),
        lines,
    };
    let space = |number, page_flags, extents: Vec<(u32, u32)>| {
        let lines = extents.into_iter().map(extent_node).collect();
        // An empty split buffer.
        tree(number, page_flags | SPACE_TREE, vec![0; 16], lines)
    };
    let (fresh, reheaded) = match kind {
        // CreateMultipleExtentFDP
        24 => {
            let (owned, free) = (word(36)?, word(40)?);
            let (parent, pages, page_flags) = (word(44)?, word(48)?, word(52)?);
            let last = page.checked_add(pages.checked_sub(1)?)?;
            let header = space_header(pages, parent, MULTIPLE_EXTENT | unique, owned.to_le_bytes());
            // The root and the two space trees take a page each.
            let left = pages.checked_sub(3)?;
            let free_extents = (left != 0).then_some((last, left));
            let fresh = vec![
                tree(page, page_flags, header, Vec::new()),
                space(owned, page_flags, vec![(last, pages)]),
                space(free, page_flags, free_extents.into_iter().collect()),
            ];
            (fresh, None)
        }
        // CreateSingleExtentFDP
        25 => {
            let (parent, pages, page_flags) = (word(36)?, word(40)?, word(44)?);
            let free: u32 = match pages {
                0 => return None,
                n if n > SMALL_SPACE => u32::MAX,
                n => ((1u64 << (n - 1)) - 1) as u32,
            };
            let header = space_header(pages, parent, unique, free.to_be_bytes());
            (vec![tree(page, page_flags, header, Vec::new())], None)
        }
        // ConvertFDP2: a tree's single extent becomes two space trees.
        58 => {
            let (owned, free) = (word(36)?, word(40)?);
            let (parent, second) = (word(44)?, word(48)?);
            let (pages, more, available, page_flags) = (word(52)?, word(56)?, word(60)?, word(64)?);
            let last = page.checked_add(pages.checked_sub(1)?)?;
            let second_last = second.checked_add(more.checked_sub(1)?)?;
            let mut left = free_extents(page, pages, available)?;
            let spare = more.checked_sub(2)?;
            if spare != 0 {
                left.push((second_last, spare));
            }
            left.sort_unstable();
            let mut held = vec![(last, pages), (second_last, more)];
            held.sort_unstable();
            let fresh = vec![
                space(owned, page_flags, held),
                space(free, page_flags, left),
            ];
            let header = space_header(
                pages,
                parent,
                MULTIPLE_EXTENT | unique,
                second.to_le_bytes(),
            );
            let reheaded = Reheaded {
                page,
                dbtime_before: le_u64(bytes, 16),
                external: header,
            };
            (fresh, Some(reheaded))
        }
        _ => return None,
    };
    Some(Structure {
        dbtime,
        level,
        fresh,
        reheaded,
    })
}

/// How many pages the database has after an ExtendDB record, and which database that is.
pub(super) fn extension(bytes: &[u8]) -> Option<(u8, u32)> {
    bytes.get(..10)?;
    Some((*bytes.get(5)?, le_u32(bytes, 6)))
}

fn space_header(pages: u32, parent: u32, flags: u8, last: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.extend(pages.to_le_bytes());
    out.extend(parent.to_le_bytes());
    out.extend([flags, 0, 0, 0]);
    out.extend(last);
    out
}

/// The node of an extent: keyed by its last page, big endian, holding how many it has.
fn extent_node((last, pages): (u32, u32)) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.extend(4u16.to_le_bytes());
    out.extend(last.to_be_bytes());
    out.extend(pages.to_le_bytes());
    out
}

/// The free pages of a single extent, as (last page, count). Bit `n` of `available` is the page
/// `n + 1` after the root; past those, the extent's remaining pages are all free.
fn free_extents(root: u32, pages: u32, available: u32) -> Option<Vec<(u32, u32)>> {
    let mut extents: Vec<(u32, u32)> = Vec::new();
    if pages.checked_sub(1)? > SMALL_SPACE {
        extents.push((root.checked_add(pages - 1)?, pages - SMALL_SPACE - 1));
    }
    for bit in (0..SMALL_SPACE).rev() {
        if available & (1 << bit) == 0 {
            continue;
        }
        let page = root.checked_add(bit + 1)?;
        match extents.last_mut() {
            Some((last, count)) if *last - *count == page => *count += 1,
            _ => extents.push((page, 1)),
        }
    }
    Some(extents)
}
