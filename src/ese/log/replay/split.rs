//! Redo of a page split: the lines of the page split, with the operation that caused it, are
//! divided between that page and a new one, and the level above learns of the new one.
//!
//! Follows `ErrLGRIRedoSplit` (`dev/ese/src/ese/_log/logredo.cxx`) and `BTIPerformSplit`
//! (`dev/ese/src/ese/bt.cxx`) in Microsoft's Extensible-Storage-Engine, commit `7030fe7`.
//! Adapted from it: Copyright (c) Microsoft Corporation. MIT licence.

use crate::ese::log::record::{le_u16, le_u32, le_u64};

use super::page::{EditPage, UNKNOWN};
use super::record::{Op, RowRecord};
use super::{Applied, COMPRESSED, DELETED, LEAF, Replay, ReplayError, VERSION, node_parts};
use crate::ese::lgpos::Lgpos;

const VERTICAL: u8 = 0;
const APPEND: u8 = 2;
const OPER_NONE: u8 = 0;
const OPER_INSERT: u8 = 1;
const OPER_REPLACE: u8 = 2;
const OPER_FLAG_INSERT_REPLACE: u8 = 3;
const NEW_RECORD_FORMAT: u32 = 0x0800;
/// A key shares the page's prefix only past this many common bytes.
const PREFIX_OVERHEAD: usize = 2;

/// One level of a split, as its record says.
pub(super) struct Split<'a> {
    page: u32,
    /// Zero for a level that only learns of the split below it.
    new: u32,
    right: u32,
    pub(super) dbtime: u64,
    dbtime_before: u64,
    right_before: u64,
    kind: u8,
    oper: u8,
    line_oper: usize,
    line_split: usize,
    lines: usize,
    new_flags: u32,
    split_flags: u32,
    prefix_line_split: i32,
    prefix_line_new: i32,
    object: u32,
    /// The key the level above files the split page under.
    separator: &'a [u8],
    /// The key prefix the split page has afterwards.
    prefix: &'a [u8],
    /// The split page as it was, when the record carries it, and how it is packed.
    image: &'a [u8],
    packed: u32,
}

impl<'a> Split<'a> {
    /// The pages of this level the split changes.
    pub(super) fn pages(&self) -> Vec<u32> {
        [self.page, self.new, self.right]
            .into_iter()
            .filter(|&page| page != 0)
            .collect()
    }

    pub(super) fn parse(bytes: &'a [u8]) -> Option<Self> {
        bytes.get(..110)?;
        let (parent_key, old, new) = (
            usize::from(le_u16(bytes, 100)),
            usize::from(le_u16(bytes, 96)),
            usize::from(le_u16(bytes, 98)),
        );
        let separator = bytes.get(110..110 + parent_key)?;
        let at = 110 + parent_key + old;
        let prefix = bytes.get(at..at + new)?;
        let image = bytes.get(at + new..)?.get(..le_u32(bytes, 106) as usize)?;
        Some(Self {
            page: le_u32(bytes, 4),
            dbtime: le_u64(bytes, 8),
            dbtime_before: le_u64(bytes, 16),
            new: le_u32(bytes, 32),
            right: le_u32(bytes, 36),
            right_before: le_u64(bytes, 40),
            object: le_u32(bytes, 64),
            kind: bytes[68],
            oper: bytes[69],
            line_oper: usize::from(le_u16(bytes, 70)),
            line_split: usize::from(le_u16(bytes, 72)),
            lines: usize::from(le_u16(bytes, 74)),
            new_flags: le_u32(bytes, 76),
            split_flags: le_u32(bytes, 80),
            prefix_line_split: le_u32(bytes, 88) as i32,
            prefix_line_new: le_u32(bytes, 92) as i32,
            separator,
            prefix,
            image,
            packed: le_u32(bytes, 102),
        })
    }
}

/// A line with its whole key.
#[derive(Clone)]
pub(super) struct Line {
    pub(super) flags: u8,
    pub(super) key: Vec<u8>,
    pub(super) data: Vec<u8>,
    pub(super) from: Option<Lgpos>,
}

impl Line {
    /// The node of an internal page: a key and the page below.
    fn node(key: &[u8], page: u32) -> Self {
        Self {
            flags: 0,
            key: key.to_vec(),
            data: page.to_le_bytes().to_vec(),
            from: None,
        }
    }

    /// The line as the page stores it, sharing as much of `prefix` as is worth it.
    pub(super) fn encode(&self, prefix: &[u8]) -> (u8, Vec<u8>) {
        let common = self
            .key
            .iter()
            .zip(prefix)
            .take_while(|(a, b)| a == b)
            .count();
        let shared = if common > PREFIX_OVERHEAD { common } else { 0 };
        let mut value = Vec::with_capacity(4 + self.key.len() - shared + self.data.len());
        let mut flags = self.flags & !COMPRESSED;
        if shared > 0 {
            flags |= COMPRESSED;
            value.extend((shared as u16).to_le_bytes());
        }
        value.extend(((self.key.len() - shared) as u16).to_le_bytes());
        value.extend(&self.key[shared..]);
        value.extend(&self.data);
        (flags, value)
    }
}

/// Every line of `page`, its key made whole.
pub(super) fn lines_of(page: &EditPage) -> Option<Vec<Line>> {
    (0..page.len())
        .map(|line| {
            let (flags, value) = page.line(line)?;
            let (shared, suffix, data) = node_parts(flags, value)?;
            let mut key = page.external().get(..shared)?.to_vec();
            key.extend_from_slice(value.get(suffix..data)?);
            Some(Line {
                flags,
                key,
                data: value.get(data..)?.to_vec(),
                from: page.from(line),
            })
        })
        .collect()
}

/// Puts `lines` in place of the page's own.
fn set_lines(page: &mut EditPage, lines: &[Line], prefix: &[u8]) -> bool {
    while page.len() > 0 {
        if !page.remove(page.len() - 1) {
            return false;
        }
    }
    lines.iter().enumerate().all(|(at, line)| {
        let (flags, value) = line.encode(prefix);
        let done = page.insert(at, flags, value);
        if let (true, Some(from)) = (done, line.from) {
            page.stamp(at, from);
        }
        done
    })
}

/// The row record a split makes room for.
pub(super) struct Operation<'a> {
    pub(super) record: RowRecord<'a>,
}

impl Operation<'_> {
    /// Puts the operation into the lines of the leaf, giving what it did to its node.
    fn apply(&self, lines: &mut Vec<Line>, split: &Split<'_>, logged: Lgpos) -> Option<Applied> {
        let at = split.line_oper;
        let version = if self.record.versioned { VERSION } else { 0 };
        let mut applied = Applied::default();
        match (split.oper, &self.record.op) {
            (
                OPER_INSERT,
                &Op::Insert {
                    prefix,
                    suffix,
                    data,
                },
            ) => {
                if at > lines.len() {
                    return None;
                }
                applied.key = [prefix, suffix].concat();
                applied.after = Some(data.to_vec());
                lines.insert(
                    at,
                    Line {
                        flags: version,
                        key: applied.key.clone(),
                        data: data.to_vec(),
                        from: Some(logged),
                    },
                );
            }
            (OPER_REPLACE, &Op::Replace { data }) => {
                let left = at < split.line_split;
                let line = lines.get_mut(at)?;
                applied.key = line.key.clone();
                let known = line.flags & UNKNOWN == 0;
                let before = std::mem::replace(&mut line.data, data.to_vec());
                applied.before = known.then_some(before);
                applied.before_from = line.from.replace(logged);
                applied.after = Some(data.to_vec());
                line.flags &= !UNKNOWN;
                // The page that keeps the line writes it anew, without its old flags.
                line.flags = if left { version } else { line.flags | version };
            }
            (OPER_FLAG_INSERT_REPLACE, &Op::FlagInsertReplace { data, .. }) => {
                let line = lines.get_mut(at)?;
                applied.key = line.key.clone();
                let known = line.flags & UNKNOWN == 0;
                let replaced = std::mem::replace(&mut line.data, data.to_vec());
                applied.replaced = known.then_some(replaced);
                applied.before_from = line.from.replace(logged);
                applied.after = Some(data.to_vec());
                line.flags = (line.flags & !(DELETED | UNKNOWN)) | version;
            }
            _ => return None,
        }
        Some(applied)
    }
}

impl Replay<'_, '_> {
    /// Redoes the levels of one split, the root-most first. Each page follows its own dbtime.
    /// The node `operation` changed comes back when its page needed the change.
    pub(super) fn split(
        &mut self,
        levels: &[Split<'_>],
        operation: Option<&Operation<'_>>,
        at: Lgpos,
    ) -> Result<Option<Applied>, ReplayError> {
        let mut applied = None;
        for split in levels {
            let adds = split.new_flags & LEAF != 0 && split.oper == OPER_INSERT;
            let lines = split.lines.saturating_sub(usize::from(adds));
            self.ensure(split.page, split.object, split.dbtime_before, lines);
            if split.new != 0 {
                self.ensure(split.right, split.object, split.right_before, 0);
            }
        }
        for (level, split) in levels.iter().enumerate() {
            let child = levels.get(level + 1).filter(|child| child.new != 0);
            let done = if split.new == 0 {
                self.add_separator(split, child, at).map(|()| None)
            } else {
                self.split_page(split, child, operation, at)
            };
            match done {
                Ok(done) => applied = applied.or(done),
                // What is only remembered forgets a level it cannot follow, and goes on.
                Err(_) if self.memory.is_some() => {
                    for page in split.pages() {
                        self.forget_page(page);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(applied)
    }

    /// The page at `number` if the record still has to change it: `before` is its dbtime then.
    pub(super) fn due(
        &mut self,
        number: u32,
        dbtime: u64,
        before: u64,
        at: Lgpos,
    ) -> Result<Option<EditPage>, ReplayError> {
        let Some((page, held)) = self.page(number) else {
            // A page a later change emptied has no tags to read, and nothing to redo.
            return match self.dbtime_of(number) {
                Some(newer) if newer >= dbtime => Ok(None),
                _ => Err(ReplayError::BadPage { page: number, at }),
            };
        };
        if page.dbtime() >= dbtime {
            if held {
                self.keep(number, page);
            }
            Ok(None)
        } else if page.dbtime() != before {
            Err(ReplayError::Mismatch { page: number, at })
        } else {
            Ok(Some(page))
        }
    }

    /// Keeps a changed page, stamped with the record's dbtime.
    pub(super) fn done(
        &mut self,
        number: u32,
        mut page: EditPage,
        dbtime: u64,
        at: Lgpos,
    ) -> Result<(), ReplayError> {
        if page.to_bytes().is_none() {
            return Err(ReplayError::BadPage { page: number, at });
        }
        page.set_dbtime(dbtime);
        self.report.last_page = self.report.last_page.max(number);
        self.keep(number, page);
        Ok(())
    }

    /// A level above the split: the separator goes in, naming the old page, and the node that
    /// named it now names the new one.
    fn add_separator(
        &mut self,
        split: &Split<'_>,
        child: Option<&Split<'_>>,
        at: Lgpos,
    ) -> Result<(), ReplayError> {
        let number = split.page;
        let bad = || ReplayError::BadPage { page: number, at };
        let Some(mut page) = self.due(number, split.dbtime, split.dbtime_before, at)? else {
            return Ok(());
        };
        let child = child.ok_or_else(bad)?;
        let mut lines = lines_of(&page).ok_or_else(bad)?;
        let old = child.page.to_le_bytes();
        let found = lines.iter().position(|l| l.data == old).ok_or_else(bad)?;
        lines[found].data = child.new.to_le_bytes().to_vec();
        let (flags, value) = Line::node(child.separator, child.page).encode(page.external());
        if !page.set(found, lines[found].flags, {
            lines[found].encode(page.external()).1
        }) || !page.insert(found, flags, value)
        {
            return Err(bad());
        }
        self.done(number, page, split.dbtime, at)
    }

    fn split_page(
        &mut self,
        split: &Split<'_>,
        child: Option<&Split<'_>>,
        operation: Option<&Operation<'_>>,
        at: Lgpos,
    ) -> Result<Option<Applied>, ReplayError> {
        let number = split.page;
        let bad = || ReplayError::BadPage { page: number, at };
        let size = self.db.header().page_size as usize;
        if split.new == 0 || split.new > self.page_limit() {
            return Err(ReplayError::BadPage {
                page: split.new,
                at,
            });
        }
        let source = self.due(number, split.dbtime, split.dbtime_before, at)?;
        let new_due = self
            .dbtime_of(split.new)
            .is_none_or(|dbtime| dbtime < split.dbtime);
        let due = source.is_some() || new_due;
        if !due && split.right == 0 {
            return Ok(None);
        }
        // What the split page held: itself if the change is still to come, or the image the
        // record carries when only the new page is behind.
        let image = (source.is_none() && new_due)
            .then(|| unpack(split.image, split.packed, size))
            .flatten()
            .and_then(|bytes| EditPage::parse(&bytes, number, self.db.header()));
        let mut lines = match source.as_ref().or(image.as_ref()) {
            Some(page) => lines_of(page).ok_or_else(bad)?,
            // Nothing to build from it.
            None if !new_due => return self.relink(split, at).map(|()| None),
            // A new page that only takes what the operation adds past the old one's end: the
            // lines that stay are of no account.
            None if split.new_flags & LEAF != 0
                && split.oper == OPER_INSERT
                && split.line_oper == split.line_split
                && split.line_split + 1 == split.lines =>
            {
                vec![Line::node(&[], 0); split.line_split]
            }
            None => return Err(bad()),
        };
        // The operation is made by rebuilding the page its line ends up on.
        let landed = if split.kind == VERTICAL || split.line_oper >= split.line_split {
            new_due
        } else {
            source.is_some()
        };
        let mut applied = None;
        if split.new_flags & LEAF != 0 && split.oper != OPER_NONE {
            let operation = operation.ok_or_else(bad)?;
            applied = Some(operation.apply(&mut lines, split, at).ok_or_else(bad)?);
        } else if let Some(child) = child {
            if split.oper == OPER_INSERT {
                if split.line_oper > lines.len() {
                    return Err(bad());
                }
                lines.insert(split.line_oper, Line::node(child.separator, child.page));
            }
            // The node after the separator leads to the new page below.
            lines.get_mut(split.line_oper + 1).ok_or_else(bad)?.data =
                child.new.to_le_bytes().to_vec();
        }
        if lines.len() != split.lines || split.line_split > lines.len() {
            return Err(bad());
        }
        let (left, right) = lines.split_at(split.line_split);
        let leaf = split.new_flags & LEAF != 0;
        let vertical = split.kind == VERTICAL;

        if new_due {
            let prefix = match usize::try_from(split.prefix_line_new) {
                Ok(line) => right.get(line).ok_or_else(bad)?.key.clone(),
                Err(_) => Vec::new(),
            };
            let mut page = EditPage::fresh(
                self.db.header(),
                split.new,
                split.object,
                split.new_flags | NEW_RECORD_FORMAT,
                split.dbtime,
            );
            page.set_external(prefix.clone());
            if !set_lines(&mut page, right, &prefix) {
                return Err(bad());
            }
            if leaf && !vertical {
                page.set_links(split.page, split.right);
            }
            if let Some(old) = self.pages.remove(&split.new) {
                self.held = self.held.saturating_sub(old.weight());
            }
            self.done(split.new, page, split.dbtime, at)?;
            self.counted(split.new);
            self.taint(number, split.new);
        }

        if let Some(mut page) = source {
            if vertical {
                let root = [Line::node(&[], split.new)];
                page.set_flags(split.split_flags);
                if !set_lines(&mut page, &root, &[]) {
                    return Err(bad());
                }
            } else if split.kind == APPEND {
                // Nothing moves but what the operation adds past the page's end.
                while page.len() > split.line_split {
                    if !page.remove(page.len() - 1) {
                        return Err(bad());
                    }
                }
            } else {
                // A line of the left side keeps the old keys' prefix only if it is chosen anew.
                let prefix = if split.prefix_line_split >= 0 {
                    split.prefix
                } else {
                    &[]
                };
                if !set_lines(&mut page, left, prefix) {
                    return Err(bad());
                }
                page.set_external(split.prefix.to_vec());
            }
            if leaf && !vertical {
                page.set_next(split.new);
            }
            self.done(number, page, split.dbtime, at)?;
            self.counted(number);
        }

        self.relink(split, at)?;
        Ok(applied.filter(|_| landed))
    }

    /// The page to the right of the one split now follows the new page.
    fn relink(&mut self, split: &Split<'_>, at: Lgpos) -> Result<(), ReplayError> {
        if split.right == 0 || split.kind == VERTICAL {
            return Ok(());
        }
        let Some(mut page) = self.due(split.right, split.dbtime, split.right_before, at)? else {
            return Ok(());
        };
        if split.new_flags & LEAF != 0 {
            page.set_previous(split.new);
        }
        self.done(split.right, page, split.dbtime, at)
    }
}

/// The page image of a record: packed with XPRESS, its free space cut out, both or neither.
pub(super) fn unpack(image: &[u8], packed: u32, size: usize) -> Option<Vec<u8>> {
    const DEHYDRATED: u32 = 0x1;
    const XPRESS: u32 = 0x2;
    let mut bytes = if packed & XPRESS != 0 {
        crate::ese::compression::decompress(image)?
    } else {
        image.to_vec()
    };
    if packed & DEHYDRATED != 0 {
        // The tag array moves back to the end of the page.
        let table = usize::from(le_u16(bytes.get(..40)?, 34) & 0x0FFF) * 4;
        let kept = bytes.len().checked_sub(table).filter(|&kept| kept >= 40)?;
        if bytes.len() > size {
            return None;
        }
        let tags = bytes.split_off(kept);
        bytes.resize(size - table, 0);
        bytes.extend(tags);
    }
    (bytes.len() == size).then_some(bytes)
}
