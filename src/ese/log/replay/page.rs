//! A page taken apart into its tags, changed, and written back. The values are packed together
//! again, so a written page holds what the engine's holds, not where it put it.

use std::borrow::Cow;

use crate::ese::header::Header;
use crate::ese::lgpos::Lgpos;
use crate::ese::page::Page;

/// Page flag saying the free space was overwritten; a change to the page ends it.
const SCRUBBED: u32 = 0x4000;
/// Page flag saying which checksum the page carries.
const NEW_CHECKSUM_FORMAT: u32 = 0x2000;
/// The tag count's low bits; the top four count the reserved tags on new enough databases.
const COUNT_MASK: u16 = 0x0FFF;
/// A line flag no page stores: the line is there and nothing has said what it holds.
pub(crate) const UNKNOWN: u8 = 0x80;
/// The most lines padding gives a page: its tags, less the external header.
pub(crate) const MAX_LINES: usize = COUNT_MASK as usize;

#[derive(Clone)]
pub(crate) struct EditPage {
    /// The page header, extended one included.
    head: Vec<u8>,
    /// Flags and value of every tag; tag 0 is the external header.
    tags: Vec<(u8, Vec<u8>, Option<Lgpos>)>,
    /// How many tags come before line 0.
    reserved: usize,
    large: bool,
    size: usize,
}

impl EditPage {
    /// `None` for a page whose tags can't all be read.
    pub(crate) fn parse(bytes: &[u8], number: u32, header: &Header) -> Option<Self> {
        let page = Page::new(Cow::Borrowed(bytes), number, header).ok()?;
        let raw = u16::from_le_bytes(*bytes.get(34..)?.first_chunk()?);
        let declared = usize::from(page.header.available_page_tag);
        if page.tags.len() != declared || page.header.is_empty_flag() {
            return None;
        }
        let tags = (0..declared)
            .map(|n| {
                page.get_tag(n)
                    .ok()
                    .map(|t| (t.flags, t.data.to_vec(), None))
            })
            .collect::<Option<Vec<_>>>()?;
        let reserved = if usize::from(raw & COUNT_MASK) == declared {
            usize::from(raw >> 12).max(1)
        } else {
            1
        };
        if reserved > tags.len() {
            return None;
        }
        Some(Self {
            head: bytes.get(..page.header.header_size as usize)?.to_vec(),
            tags,
            reserved,
            large: crate::ese::tag::large_page_tags(header.file_format_revision, header.page_size),
            size: bytes.len(),
        })
    }

    /// A page made from nothing: no tags, no neighbours.
    pub(crate) fn fresh(
        header: &Header,
        number: u32,
        object: u32,
        flags: u32,
        dbtime: u64,
    ) -> Self {
        let size = header.page_size as usize;
        let extended = size >= 16 << 10 && header.file_format_revision >= 0x11;
        let mut page = Self {
            head: vec![0; if extended { 80 } else { 40 }],
            // A page nothing was put in has no entries at all.
            tags: Vec::new(),
            reserved: 1,
            large: crate::ese::tag::large_page_tags(header.file_format_revision, header.page_size),
            size,
        };
        page.put(8, &dbtime.to_le_bytes());
        page.put(24, &object.to_le_bytes());
        page.put(36, &flags.to_le_bytes());
        // Large pages name themselves past the first forty bytes.
        page.put(64, &u64::from(number).to_le_bytes());
        page
    }

    #[cfg(test)]
    pub(crate) fn empty(size: usize, header_size: usize, large: bool) -> Self {
        Self {
            head: vec![0; header_size],
            tags: vec![(0, Vec::new(), None)],
            reserved: 1,
            large,
            size,
        }
    }

    /// Lines on the page: the tags past the reserved ones.
    pub(crate) fn len(&self) -> usize {
        self.tags.len().saturating_sub(self.reserved)
    }

    pub(crate) fn line(&self, line: usize) -> Option<(u8, &[u8])> {
        let (flags, value, _) = self.tags.get(self.reserved.checked_add(line)?)?;
        Some((*flags, value))
    }

    /// Whether the line is there and what it holds was told.
    pub(crate) fn known(&self, line: usize) -> bool {
        self.line(line)
            .is_some_and(|(flags, _)| flags & UNKNOWN == 0)
    }

    /// The record that put the line's data there, when a log record did.
    pub(crate) fn from(&self, line: usize) -> Option<Lgpos> {
        self.tags.get(self.reserved.checked_add(line)?)?.2
    }

    pub(crate) fn stamp(&mut self, line: usize, at: Lgpos) {
        if let Some(tag) = self.tags.get_mut(self.reserved.saturating_add(line)) {
            tag.2 = Some(at);
        }
    }

    /// Lines of which nothing is known, up to `lines` of them: a key and data of no length.
    pub(crate) fn pad(&mut self, lines: usize) {
        while self.len() < lines.min(MAX_LINES) {
            if !self.insert(self.len(), UNKNOWN, vec![0, 0]) {
                return;
            }
        }
    }

    pub(crate) fn insert(&mut self, line: usize, flags: u8, value: Vec<u8>) -> bool {
        if line > self.len() {
            return false;
        }
        // The first line brings the external header with it, empty until something sets it.
        while self.tags.len() < self.reserved {
            self.tags.push((0, Vec::new(), None));
        }
        self.tags.insert(self.reserved + line, (flags, value, None));
        true
    }

    pub(crate) fn set(&mut self, line: usize, flags: u8, value: Vec<u8>) -> bool {
        match self.tags.get_mut(self.reserved.saturating_add(line)) {
            Some(tag) => {
                *tag = (flags, value, tag.2);
                true
            }
            None => false,
        }
    }

    pub(crate) fn remove(&mut self, line: usize) -> bool {
        if line >= self.len() {
            return false;
        }
        self.tags.remove(self.reserved + line);
        true
    }

    /// The external header: on a leaf, the key prefix its lines share.
    pub(crate) fn external(&self) -> &[u8] {
        self.tags.first().map_or(&[], |(_, value, _)| value)
    }

    pub(crate) fn set_external(&mut self, value: Vec<u8>) {
        match self.tags.first_mut() {
            Some(tag) => tag.1 = value,
            None => self.tags.push((0, value, None)),
        }
    }

    fn head_u32(&self, at: usize) -> u32 {
        self.head
            .get(at..)
            .and_then(|b| b.first_chunk())
            .map_or(0, |b| u32::from_le_bytes(*b))
    }

    fn put(&mut self, at: usize, bytes: &[u8]) {
        if let Some(field) = self.head.get_mut(at..at + bytes.len()) {
            field.copy_from_slice(bytes);
        }
    }

    pub(crate) fn dbtime(&self) -> u64 {
        u64::from(self.head_u32(8)) | (u64::from(self.head_u32(12)) << 32)
    }

    /// The page was changed at `dbtime`.
    pub(crate) fn set_dbtime(&mut self, dbtime: u64) {
        self.put(8, &dbtime.to_le_bytes());
        let flags = self.head_u32(36) & !SCRUBBED;
        self.put(36, &flags.to_le_bytes());
    }

    pub(crate) fn flags(&self) -> u32 {
        self.head_u32(36)
    }

    /// Gives the page other flags. How its checksum is made stays as it was.
    pub(crate) fn set_flags(&mut self, flags: u32) {
        let kept = self.flags() & NEW_CHECKSUM_FORMAT;
        self.put(36, &(flags | kept).to_le_bytes());
    }

    /// The page to the right of this one in its tree; 0 for none.
    pub(crate) fn next(&self) -> u32 {
        self.head_u32(20)
    }

    pub(crate) fn set_previous(&mut self, page: u32) {
        self.put(16, &page.to_le_bytes());
    }

    pub(crate) fn set_next(&mut self, page: u32) {
        self.put(20, &page.to_le_bytes());
    }

    pub(crate) fn set_links(&mut self, previous: u32, next: u32) {
        self.set_previous(previous);
        self.set_next(next);
    }

    /// Bytes the page takes in memory, for a budget.
    pub(crate) fn weight(&self) -> usize {
        self.size
    }

    /// The page as bytes, or `None` if what it holds no longer fits. The checksum is not
    /// recomputed: nothing reads it from a page held in memory.
    pub(crate) fn to_bytes(&self) -> Option<Vec<u8>> {
        let (offset_max, count) = (if self.large { 0x7FFF } else { 0x1FFF }, self.tags.len());
        let used: usize = self.tags.iter().map(|(_, v, _)| v.len()).sum();
        let table = count.checked_mul(4)?;
        let free = self
            .size
            .checked_sub(self.head.len().checked_add(used)?.checked_add(table)?)?;
        if count > usize::from(COUNT_MASK) {
            return None;
        }
        let mut page = vec![0u8; self.size];
        page.get_mut(..self.head.len())?.copy_from_slice(&self.head);
        let mut offset = 0usize;
        for (n, (flags, value, _)) in self.tags.iter().enumerate() {
            if value.len() > offset_max || offset > offset_max {
                return None;
            }
            let start = self.head.len() + offset;
            page.get_mut(start..start + value.len())?
                .copy_from_slice(value);
            let mut word = offset as u16;
            if !self.large {
                word |= u16::from(*flags & 7) << 13;
            } else if n > 0 && value.len() >= 2 {
                // The top three bits of the value's first word.
                *page.get_mut(start + 1)? |= (*flags & 7) << 5;
            }
            let entry = self.size - (n + 1) * 4;
            page.get_mut(entry..entry + 2)?
                .copy_from_slice(&(value.len() as u16).to_le_bytes());
            page.get_mut(entry + 2..entry + 4)?
                .copy_from_slice(&word.to_le_bytes());
            offset += value.len();
        }
        let reserved_bits = u16::from_le_bytes(*self.head.get(34..)?.first_chunk()?) & !COUNT_MASK;
        for (at, field) in [
            (28, free as u16),
            (32, used as u16),
            (34, count as u16 | reserved_bits),
        ] {
            page.get_mut(at..at + 2)?
                .copy_from_slice(&field.to_le_bytes());
        }
        Some(page)
    }
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::column::ColumnType;
    use crate::fixtures::{EseDbBuilder, FIRST_TABLE_PAGE, PAGE_SIZE, Record, TableBuilder};

    fn small() -> (Header, Vec<u8>) {
        let table = TableBuilder::new("T", &[(1, ColumnType::Long, "Id")])
            .with_rows([1i32, 2].map(|i| Record::new().long(1, i)));
        let file = EseDbBuilder::new().with_table(table).build().unwrap();
        let header = Header::from_buff(&file).unwrap();
        let start = (FIRST_TABLE_PAGE as usize + 1) * PAGE_SIZE;
        (header, file[start..start + PAGE_SIZE].to_vec())
    }

    #[test]
    fn a_page_made_from_nothing_takes_lines() {
        let (header, _) = small();
        let mut page = EditPage::fresh(&header, 7, 3, 0x2, 1);
        assert_eq!(page.len(), 0);
        assert!(page.insert(0, 0, b"line".to_vec()));
        assert_eq!(lines(&page), [(0, b"line".to_vec())]);
        assert!(page.external().is_empty());
    }

    fn lines(page: &EditPage) -> Vec<(u8, Vec<u8>)> {
        (0..page.len())
            .map(|i| page.line(i).map(|(f, v)| (f, v.to_vec())).unwrap())
            .collect()
    }

    #[test]
    fn a_page_written_again_reads_the_same() {
        let (header, bytes) = small();
        let page = EditPage::parse(&bytes, FIRST_TABLE_PAGE, &header).unwrap();
        let again = page.to_bytes().unwrap();
        let back = EditPage::parse(&again, FIRST_TABLE_PAGE, &header).unwrap();
        assert_eq!(lines(&back), lines(&page));
        assert_eq!(back.external(), page.external());
        assert_eq!(back.dbtime(), page.dbtime());
    }

    #[test]
    fn lines_are_inserted_replaced_flagged_and_removed() {
        let (header, bytes) = small();
        let mut page = EditPage::parse(&bytes, FIRST_TABLE_PAGE, &header).unwrap();
        let before = lines(&page);
        assert!(page.insert(1, 4, b"new".to_vec()));
        assert!(page.set(0, 2, b"first".to_vec()));
        assert!(page.remove(2));
        assert!(!page.insert(9, 0, Vec::new()));
        assert!(!page.remove(9));
        page.set_external(b"prefix".to_vec());
        page.set_dbtime(77);
        let again = page.to_bytes().unwrap();
        let back = EditPage::parse(&again, FIRST_TABLE_PAGE, &header).unwrap();
        assert_eq!(lines(&back), [(2, b"first".to_vec()), (4, b"new".to_vec())]);
        assert_eq!(before.len(), 2);
        assert_eq!(back.external(), b"prefix");
        assert_eq!(back.dbtime(), 77);
    }

    #[test]
    fn large_pages_keep_their_flags_in_the_values() {
        let (mut header, _) = small();
        header.page_size = 32_768;
        let mut page = EditPage::empty(32_768, 80, true);
        assert!(page.insert(0, 5, vec![3, 0, b'a', b'b']));
        let bytes = page.to_bytes().unwrap();
        let back = EditPage::parse(&bytes, 1, &header).unwrap();
        assert_eq!(lines(&back), [(5, vec![3, 0, b'a', b'b'])]);
    }

    #[test]
    fn a_page_claiming_more_reserved_tags_than_it_has_is_not_edited() {
        let (mut header, mut bytes) = small();
        header.file_format_revision = 0x122;
        bytes[35] |= 0xF0;
        let parsed = EditPage::parse(&bytes, FIRST_TABLE_PAGE, &header);
        assert!(parsed.is_none_or(|mut page| {
            page.insert(0, 0, Vec::new());
            false
        }));
    }

    #[test]
    fn a_page_holds_no_more_than_its_size() {
        let (header, bytes) = small();
        let mut page = EditPage::parse(&bytes, FIRST_TABLE_PAGE, &header).unwrap();
        assert!(page.insert(0, 0, vec![1; 5000]));
        assert!(page.to_bytes().is_none());
    }
    #[test]
    fn padding_makes_unknown_lines_and_keeps_the_known_ones() {
        let db = crate::ese::log::replay::tst::database(5);
        let header = db.header();
        let mut page = EditPage::fresh(header, 1, 2, 0, 3);
        assert!(page.insert(0, 1, vec![1, 0, 9]));
        page.pad(3);
        assert_eq!(page.len(), 3);
        assert!(page.known(0) && !page.known(1) && !page.known(2) && !page.known(3));
        page.pad(100_000);
        assert_eq!(page.len(), MAX_LINES);
    }

    #[test]
    fn a_line_keeps_where_it_came_from_until_stamped_again() {
        let db = crate::ese::log::replay::tst::database(5);
        let header = db.header();
        let mut page = EditPage::fresh(header, 1, 2, 0, 3);
        let at = Lgpos {
            generation: 4,
            sector: 5,
            byte: 6,
        };
        assert!(page.insert(0, 1, vec![0, 0]));
        assert_eq!(page.from(0), None);
        page.stamp(0, at);
        assert!(page.set(0, 2, vec![0, 0, 7]));
        assert_eq!(page.from(0), Some(at));
    }
}
