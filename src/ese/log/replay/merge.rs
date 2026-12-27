//! Redo of a merge: a page gives its lines, or some of them, to a neighbour, and the levels
//! above follow.
//!
//! Follows `ErrLGRIRedoMerge` (`dev/ese/src/ese/_log/logredo.cxx`) and `BTIPerformOneMerge`
//! (`dev/ese/src/ese/bt.cxx`) in Microsoft's Extensible-Storage-Engine, commit `7030fe7`.
//! Adapted from it: Copyright (c) Microsoft Corporation. MIT licence.

use crate::ese::lgpos::Lgpos;
use crate::ese::log::record::{le_u16, le_u32, le_u64};

use super::page::{EditPage, UNKNOWN};
use super::split::{Line, lines_of, unpack};
use super::{DELETED, Replay, ReplayError};

const EMPTY_PAGE: u8 = 1;
const FULL_RIGHT: u8 = 2;
const PARTIAL_RIGHT: u8 = 3;
const FULL_LEFT: u8 = 5;
const PARTIAL_LEFT: u8 = 6;

const KEY_CHANGE: u8 = 0x01;
const DELETE_NODE: u8 = 0x02;
const EMPTY_THE_PAGE: u8 = 0x04;

/// The page flag of a page with nothing left in it.
const EMPTIED: u32 = 0x0008;

/// One level of a merge, as its record says. Only the leaf's, the last, names neighbours.
pub(super) struct Merge<'a> {
    page: u32,
    pub(super) dbtime: u64,
    dbtime_before: u64,
    /// The node of this level that leads to the level below.
    line: usize,
    right: u32,
    right_before: u64,
    left: u32,
    left_before: u64,
    /// The dbtime the level above had.
    parent_before: u64,
    /// The first line that moves right, or the last that moves left.
    lines_from: usize,
    flags: u8,
    kind: u8,
    /// The key the level above files a page under afterwards.
    separator: &'a [u8],
    /// The merged page as it was, when the record carries it, and how it is packed.
    image: &'a [u8],
    packed: u32,
}

impl<'a> Merge<'a> {
    pub(super) fn parse(bytes: &'a [u8]) -> Option<Self> {
        bytes.get(..96)?;
        let separator = usize::from(le_u16(bytes, 86));
        let image = bytes
            .get(96 + separator..)?
            .get(..le_u32(bytes, 92) as usize)?;
        Some(Self {
            page: le_u32(bytes, 4),
            dbtime: le_u64(bytes, 8),
            dbtime_before: le_u64(bytes, 16),
            line: usize::from(le_u16(bytes, 29)),
            right: le_u32(bytes, 32),
            right_before: le_u64(bytes, 36),
            left: le_u32(bytes, 44),
            left_before: le_u64(bytes, 48),
            parent_before: le_u64(bytes, 60),
            lines_from: usize::from(le_u16(bytes, 82)),
            flags: bytes[84],
            kind: bytes[85],
            separator: bytes.get(96..96 + separator)?,
            image,
            packed: le_u32(bytes, 88),
        })
    }

    /// The pages of this level the merge changes.
    pub(super) fn pages(&self) -> impl Iterator<Item = u32> {
        [self.page, self.left, self.right]
            .into_iter()
            .filter(|&page| page != 0)
    }
}

impl Replay<'_, '_> {
    /// Redoes a merge, its levels in the order logged: the root's end first, the leaf last.
    pub(super) fn merge(&mut self, path: &[Merge<'_>], at: Lgpos) -> Result<(), ReplayError> {
        let Some((leaf, above)) = path.split_last() else {
            return Ok(());
        };
        let bad = ReplayError::BadRecord { kind: 63, at };
        let (left, right) = (leaf.left, leaf.right);
        let neighbour_twice =
            left == leaf.page || right == leaf.page || (left != 0 && left == right);
        let destination = match leaf.kind {
            EMPTY_PAGE => None,
            FULL_RIGHT | PARTIAL_RIGHT => Some(right),
            FULL_LEFT | PARTIAL_LEFT => Some(left),
            _ => return Err(bad),
        };
        if neighbour_twice || destination == Some(0) {
            return Err(bad);
        }
        // A leftward merge moves the lines up to and with `lines_from`.
        let had = match leaf.kind {
            FULL_LEFT | PARTIAL_LEFT => leaf.lines_from.saturating_add(1),
            _ => leaf.lines_from,
        };
        self.ensure(leaf.page, 0, leaf.dbtime_before, had);
        self.ensure(left, 0, leaf.left_before, 0);
        self.ensure(right, 0, leaf.right_before, 0);
        for (level, child) in above.iter().zip(&path[1..]) {
            self.ensure(
                level.page,
                0,
                child.parent_before,
                level.line.saturating_add(1),
            );
            match self.merge_above(level, child, leaf, at) {
                Err(_) if self.memory.is_some() => self.forget_page(level.page),
                done => done?,
            }
        }
        match self.merge_leaf(leaf, destination, at) {
            Err(_) if self.memory.is_some() => {
                for page in leaf.pages() {
                    self.forget_page(page);
                }
                Ok(())
            }
            done => done,
        }
    }

    /// A level above the leaf: its node for the level below goes, or gets another key.
    fn merge_above(
        &mut self,
        level: &Merge<'_>,
        child: &Merge<'_>,
        leaf: &Merge<'_>,
        at: Lgpos,
    ) -> Result<(), ReplayError> {
        let number = level.page;
        let bad = || ReplayError::BadPage { page: number, at };
        let Some(mut page) = self.due(number, leaf.dbtime, child.parent_before, at)? else {
            return Ok(());
        };
        let mut lines = lines_of(&page).ok_or_else(bad)?;
        let line = level.line;
        let prefix = page.external().to_vec();
        let put = |page: &mut EditPage, at: usize, node: &Line| {
            let (flags, value) = node.encode(&prefix);
            page.set(at, flags, value)
        };
        let done = if level.flags & (DELETE_NODE | KEY_CHANGE) == DELETE_NODE | KEY_CHANGE
            && leaf.kind == FULL_LEFT
        {
            // The node before now leads to what this one led to.
            let before = line.checked_sub(1).ok_or_else(bad)?;
            let node = lines.get_mut(line).ok_or_else(bad)?;
            if node.data != child.page.to_le_bytes() {
                return Err(bad());
            }
            node.data = leaf.left.to_le_bytes().to_vec();
            put(&mut page, line, node) && page.remove(before)
        } else if level.flags & DELETE_NODE != 0 {
            // The last node of the last page has no key: the one before it takes that over.
            let last = lines.get(line).ok_or_else(bad)?.key.is_empty();
            let mut done = page.remove(line);
            if last {
                let before = line.checked_sub(1).ok_or_else(bad)?;
                let node = lines.get_mut(before).ok_or_else(bad)?;
                node.key.clear();
                done &= put(&mut page, before, node);
            }
            done
        } else if level.flags & KEY_CHANGE != 0 {
            let which = match leaf.kind {
                PARTIAL_LEFT => line.checked_sub(1).ok_or_else(bad)?,
                _ => line,
            };
            let node = lines.get_mut(which).ok_or_else(bad)?;
            node.key = leaf.separator.to_vec();
            put(&mut page, which, node)
        } else {
            true
        };
        if !done || (level.flags & EMPTY_THE_PAGE != 0 && !empty(&mut page)) {
            return Err(bad());
        }
        self.done(number, page, leaf.dbtime, at)
    }

    /// The leaf and its neighbours.
    fn merge_leaf(
        &mut self,
        leaf: &Merge<'_>,
        destination: Option<u32>,
        at: Lgpos,
    ) -> Result<(), ReplayError> {
        let number = leaf.page;
        let bad = || ReplayError::BadPage { page: number, at };
        let source = self.due(number, leaf.dbtime, leaf.dbtime_before, at)?;
        let partial = matches!(leaf.kind, PARTIAL_RIGHT | PARTIAL_LEFT);
        let rightward = matches!(leaf.kind, FULL_RIGHT | PARTIAL_RIGHT);
        if let Some(destination) = destination {
            self.taint(number, destination);
        }
        for (neighbour, before) in [
            (leaf.left, leaf.left_before),
            (leaf.right, leaf.right_before),
        ] {
            if neighbour == 0 {
                continue;
            }
            let Some(mut page) = self.due(neighbour, leaf.dbtime, before, at)? else {
                continue;
            };
            if destination == Some(neighbour) {
                // What moves: from the page itself, or the image the record carries when the
                // page is already past the merge.
                let image = source
                    .is_none()
                    .then(|| unpack(leaf.image, leaf.packed, self.db.header().page_size as usize))
                    .flatten()
                    .and_then(|bytes| EditPage::parse(&bytes, number, self.db.header()));
                let mut lines = source
                    .as_ref()
                    .or(image.as_ref())
                    .and_then(lines_of)
                    .ok_or_else(bad)?;
                if rightward {
                    if leaf.lines_from > lines.len() {
                        return Err(bad());
                    }
                    lines.drain(..leaf.lines_from);
                } else {
                    lines.truncate(leaf.lines_from + 1);
                }
                let prefix = page.external().to_vec();
                let first = if rightward { 0 } else { page.len() };
                // Which lines go over, and past how many, must both be known to say where
                // each of them lands.
                // Rightward, the number that goes depends on how many the page had; leftward,
                // where they land depends on how many the neighbour has.
                let counted = if rightward { number } else { neighbour };
                let guessed = lines.iter().any(|l| l.flags & UNKNOWN != 0) || !self.counts(counted);
                if self.memory.is_some() && guessed {
                    self.forget_page(neighbour);
                    continue;
                }
                // A line flagged deleted is not carried over.
                for (to, line) in (first..).zip(lines.iter().filter(|l| l.flags & DELETED == 0)) {
                    let (flags, value) = line.encode(&prefix);
                    if !page.insert(to, flags, value) {
                        return Err(bad());
                    }
                    if let Some(from) = line.from {
                        page.stamp(to, from);
                    }
                }
            }
            if !partial {
                if neighbour == leaf.left {
                    page.set_next(leaf.right);
                } else {
                    page.set_previous(leaf.left);
                }
            }
            self.done(neighbour, page, leaf.dbtime, at)?;
        }
        let Some(mut page) = source else {
            return Ok(());
        };
        if partial {
            let (first, end) = if rightward {
                (leaf.lines_from, page.len())
            } else {
                (0, leaf.lines_from + 1)
            };
            if first > end || end > page.len() {
                return Err(bad());
            }
            for line in (first..end).rev() {
                if !page.remove(line) {
                    return Err(bad());
                }
            }
        }
        if leaf.flags & EMPTY_THE_PAGE != 0 && !empty(&mut page) {
            return Err(bad());
        }
        self.done(number, page, leaf.dbtime, at)
    }
}

/// Takes every line and the key prefix off `page` and marks it empty.
pub(super) fn empty(page: &mut EditPage) -> bool {
    while page.len() > 0 {
        if !page.remove(page.len() - 1) {
            return false;
        }
    }
    page.set_external(Vec::new());
    page.set_flags(page.flags() | EMPTIED);
    true
}
