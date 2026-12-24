//! Where two copies of a database differ, page by page: how a replay is held against what
//! Windows' own recovery makes of the same files. Hidden from docs, not part of the stable API.
//!
//! Pages are equal when they have the same page flags, owning tree, neighbours and dbtime, and
//! hold the same tags in the same order with the same flags and bytes. Where the values sit
//! within the page, the free space and the checksum are not compared: two engines applying the
//! same change need not agree on them.
//!
//! Only pages are compared. The database header and its copy are not: whether the file says it
//! was shut down cleanly, and at which log positions, has to be checked apart.

use std::borrow::Cow;

use forensic_rs::err::{ForensicError, ForensicResult};

use crate::ese::header::Header;
use crate::ese::page::Page;

/// Which of the two files.
/// Page flag bits that count writes to disk: two copies with the same content need not agree.
const FLUSH_COUNT: u32 = 0x18000;
/// Says which checksum the page carries; checksums are not compared.
const CHECKSUM_FORMAT: u32 = 0x2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    A,
    B,
}

/// One way a page differs, with its page number first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// Only one file is long enough to hold the page.
    OnlyIn(Side, u32),
    /// The page does not parse in that file, so nothing about it was compared.
    Unreadable(Side, u32),
    /// The number of tags in each file.
    TagCount(u32, usize, usize),
    /// The flags or bytes of one tag.
    Tag(u32, usize),
    /// The previous or next page.
    Links(u32),
    /// The dbtime in each file.
    Dbtime(u32, u64, u64),
    /// The page flags in each file: root, leaf, index, long values, space tree and the rest.
    Flags(u32, u32, u32),
    /// The id of the tree that owns the page, in each file.
    Owner(u32, u32, u32),
}

/// Every difference between two database files, in page order. Pages are numbered from 1.
pub fn compare(a: &[u8], b: &[u8]) -> ForensicResult<Vec<Difference>> {
    let (header_a, header_b) = (Header::from_buff(a)?, Header::from_buff(b)?);
    if header_a.page_size != header_b.page_size {
        return Err(ForensicError::invalid_format("ESE", "page sizes differ"));
    }
    let size = header_a.page_size as usize;
    // The first two pages of the file are the header and its copy.
    let pages = |file: &[u8]| (file.len() / size).saturating_sub(2);
    let (pages_a, pages_b) = (pages(a), pages(b));
    let mut found = Vec::new();
    for index in 0..pages_a.max(pages_b) {
        let number = index as u32 + 1;
        let at = (index + 2) * size;
        // Recovery cuts a file after its last page in use: what it cuts holds nothing.
        let holds = |file: &[u8]| file[at..at + size].iter().any(|&byte| byte != 0);
        if index >= pages_a {
            if holds(b) {
                found.push(Difference::OnlyIn(Side::B, number));
            }
        } else if index >= pages_b {
            if holds(a) {
                found.push(Difference::OnlyIn(Side::A, number));
            }
        } else {
            compare_page(
                (&a[at..at + size], &header_a),
                (&b[at..at + size], &header_b),
                number,
                &mut found,
            );
        }
    }
    Ok(found)
}

/// The page, or `None` if it does not parse or some of its tags could not be read.
fn parse<'a>(bytes: &'a [u8], header: &Header, number: u32) -> Option<Page<'a>> {
    let page = Page::new(Cow::Borrowed(bytes), number, header).ok()?;
    let declared = usize::from(page.header.available_page_tag);
    // An emptied page keeps its tag count and none of its tags is read. All ones reads as an
    // empty page too, with more tags than any page holds.
    let fits = page.header.header_size as usize + declared * 4 <= bytes.len();
    let complete = page.tags.len() == declared || (page.header.is_empty_flag() && fits);
    (complete && (0..page.tags.len()).all(|n| page.get_tag(n).is_ok())).then_some(page)
}

fn compare_page(
    (a, header_a): (&[u8], &Header),
    (b, header_b): (&[u8], &Header),
    number: u32,
    found: &mut Vec<Difference>,
) {
    // Never written: all zeros.
    if a == b && a.iter().all(|&byte| byte == 0) {
        return;
    }
    let (page_a, page_b) = (parse(a, header_a, number), parse(b, header_b, number));
    for (side, page) in [(Side::A, &page_a), (Side::B, &page_b)] {
        if page.is_none() {
            found.push(Difference::Unreadable(side, number));
        }
    }
    let (Some(a), Some(b)) = (page_a, page_b) else {
        return;
    };
    let dbtimes = (
        a.header.last_modification_time,
        b.header.last_modification_time,
    );
    if dbtimes.0 != dbtimes.1 {
        found.push(Difference::Dbtime(number, dbtimes.0, dbtimes.1));
    }
    let flags = (
        a.header.page_flags & !(FLUSH_COUNT | CHECKSUM_FORMAT),
        b.header.page_flags & !(FLUSH_COUNT | CHECKSUM_FORMAT),
    );
    if flags.0 != flags.1 {
        found.push(Difference::Flags(number, flags.0, flags.1));
    }
    let owners = (a.header.father_data_page_id, b.header.father_data_page_id);
    if owners.0 != owners.1 {
        found.push(Difference::Owner(number, owners.0, owners.1));
    }
    let links = |p: &Page| (p.header.previous_page_number, p.header.next_page_number);
    if links(&a) != links(&b) {
        found.push(Difference::Links(number));
    }
    if a.tags.len() != b.tags.len() {
        found.push(Difference::TagCount(number, a.tags.len(), b.tags.len()));
        return;
    }
    for n in 0..a.tags.len() {
        if a.get_tag(n).ok() != b.get_tag(n).ok() {
            found.push(Difference::Tag(number, n));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ese::column::ColumnType;
    use crate::fixtures::{EseDbBuilder, FIRST_TABLE_PAGE, PAGE_SIZE, Record, TableBuilder};

    fn database() -> Vec<u8> {
        let rows = [
            Record::new()
                .long(1, 10)
                .variable(128, b"first row".to_vec()),
            Record::new()
                .long(1, 11)
                .variable(128, b"second row".to_vec()),
        ];
        let table = TableBuilder::new(
            "t",
            &[(1, ColumnType::Long, "id"), (128, ColumnType::Text, "s")],
        )
        .with_rows(rows);
        EseDbBuilder::new().with_table(table).build().unwrap()
    }

    fn start(page: u32) -> usize {
        (page as usize + 1) * PAGE_SIZE
    }

    fn page(file: &[u8], number: u32) -> Page<'_> {
        let header = Header::from_buff(file).unwrap();
        let bytes = &file[start(number)..start(number) + PAGE_SIZE];
        Page::new(Cow::Borrowed(bytes), number, &header).unwrap()
    }

    /// The offset in the file of the first byte of `needle`.
    fn find(file: &[u8], needle: &[u8]) -> usize {
        file.windows(needle.len())
            .position(|w| w == needle)
            .unwrap()
    }

    #[test]
    fn identical_files_give_nothing() {
        let db = database();
        assert_eq!(compare(&db, &db).unwrap(), []);
    }

    #[test]
    fn a_changed_byte_of_a_row_names_its_tag() {
        let a = database();
        let mut b = a.clone();
        let at = find(&b, b"second row");
        b[at] = b'S';
        let number = (at / PAGE_SIZE - 1) as u32;
        assert_eq!(compare(&a, &b).unwrap(), [Difference::Tag(number, 2)]);
    }

    #[test]
    fn a_value_moved_within_its_page_is_no_difference() {
        let a = database();
        let mut b = a.clone();
        let parsed = page(&a, FIRST_TABLE_PAGE);
        let tag = parsed.tags[1].clone();
        let header_size = parsed.header.header_size as usize;
        // Copy the value into the middle of the free space and point its tag there.
        let moved: u16 = 2000;
        let base = start(FIRST_TABLE_PAGE);
        let from = base + header_size + usize::from(tag.value_offset);
        let to = base + header_size + usize::from(moved);
        b.copy_within(from..from + usize::from(tag.value_size), to);
        b[from..from + usize::from(tag.value_size)].fill(0);
        let entry = base + PAGE_SIZE - 2 * 4;
        let flags = u16::from(tag.tag_flags) << 13;
        b[entry + 2..entry + 4].copy_from_slice(&(moved | flags).to_le_bytes());
        assert_eq!(compare(&a, &b).unwrap(), []);
    }

    #[test]
    fn a_changed_dbtime_is_reported() {
        let a = database();
        let mut b = a.clone();
        let at = start(FIRST_TABLE_PAGE) + 8;
        let before = page(&a, FIRST_TABLE_PAGE).header.last_modification_time;
        b[at..at + 8].copy_from_slice(&(before + 1).to_le_bytes());
        assert_eq!(
            compare(&a, &b).unwrap(),
            [Difference::Dbtime(FIRST_TABLE_PAGE, before, before + 1)]
        );
    }

    #[test]
    fn a_changed_neighbour_is_reported() {
        let a = database();
        let mut b = a.clone();
        b[start(FIRST_TABLE_PAGE) + 20] ^= 1;
        assert_eq!(
            compare(&a, &b).unwrap(),
            [Difference::Links(FIRST_TABLE_PAGE)]
        );
    }

    #[test]
    fn a_page_of_another_tree_is_reported() {
        let a = database();
        let mut b = a.clone();
        // The id of the tree that owns the page, at offset 24 of its header.
        let at = start(FIRST_TABLE_PAGE) + 24;
        let owner = page(&a, FIRST_TABLE_PAGE).header.father_data_page_id;
        b[at..at + 4].copy_from_slice(&(owner + 1).to_le_bytes());
        assert_eq!(
            compare(&a, &b).unwrap(),
            [Difference::Owner(FIRST_TABLE_PAGE, owner, owner + 1)]
        );
    }

    #[test]
    fn changed_page_flags_are_reported() {
        let a = database();
        let mut b = a.clone();
        // Bit 6 of the page flags says the page belongs to an index.
        b[start(FIRST_TABLE_PAGE) + 36] ^= 0x40;
        let flags = page(&a, FIRST_TABLE_PAGE).header.page_flags;
        assert_eq!(
            compare(&a, &b).unwrap(),
            [Difference::Flags(FIRST_TABLE_PAGE, flags, flags ^ 0x40)]
        );
    }

    #[test]
    fn the_count_of_flushes_is_not_a_difference() {
        let a = database();
        let mut b = a.clone();
        // Bits 15 and 16 cycle every time the page is written to disk.
        b[start(FIRST_TABLE_PAGE) + 37] ^= 0x80;
        b[start(FIRST_TABLE_PAGE) + 38] ^= 0x01;
        assert_eq!(compare(&a, &b).unwrap(), []);
    }

    #[test]
    fn how_a_checksum_is_made_is_not_a_difference() {
        let a = database();
        let mut b = a.clone();
        b[start(FIRST_TABLE_PAGE) + 37] ^= 0x20;
        assert_eq!(compare(&a, &b).unwrap(), []);
    }

    #[test]
    fn pages_past_the_other_end_that_hold_nothing_are_no_difference() {
        let a = database();
        let mut b = a.clone();
        b.resize(a.len() + 2 * PAGE_SIZE, 0);
        assert_eq!(compare(&a, &b).unwrap(), []);
        assert_eq!(compare(&b, &a).unwrap(), []);
        // One byte written, and the page counts again.
        b[a.len() + PAGE_SIZE] = 1;
        let number = (a.len() / PAGE_SIZE) as u32;
        assert_eq!(
            compare(&a, &b).unwrap(),
            [Difference::OnlyIn(Side::B, number)]
        );
    }

    #[test]
    fn a_tag_less_is_reported_as_a_count() {
        let a = database();
        let mut b = a.clone();
        // The number of tags is the 16-bit field at offset 34 of the page header.
        let at = start(FIRST_TABLE_PAGE) + 34;
        let count = u16::from_le_bytes([b[at], b[at + 1]]);
        b[at..at + 2].copy_from_slice(&(count - 1).to_le_bytes());
        assert_eq!(
            compare(&a, &b).unwrap(),
            [Difference::TagCount(
                FIRST_TABLE_PAGE,
                usize::from(count),
                usize::from(count - 1)
            )]
        );
    }

    #[test]
    fn pages_only_one_file_has_are_listed() {
        let a = database();
        let mut b = a.clone();
        let pages = (a.len() / PAGE_SIZE - 2) as u32;
        b.extend(vec![1; PAGE_SIZE * 2]);
        assert_eq!(
            compare(&a, &b).unwrap(),
            [
                Difference::OnlyIn(Side::B, pages + 1),
                Difference::OnlyIn(Side::B, pages + 2)
            ]
        );
        assert_eq!(
            compare(&b, &a).unwrap()[0],
            Difference::OnlyIn(Side::A, pages + 1)
        );
    }

    #[test]
    fn a_page_that_cannot_be_read_is_a_difference_even_in_both_files() {
        let a = database();
        let mut b = a.clone();
        b[start(FIRST_TABLE_PAGE)..start(FIRST_TABLE_PAGE) + PAGE_SIZE].fill(0xFF);
        assert_eq!(
            compare(&a, &b).unwrap(),
            [Difference::Unreadable(Side::B, FIRST_TABLE_PAGE)]
        );
        assert_eq!(
            compare(&b, &b).unwrap(),
            [
                Difference::Unreadable(Side::A, FIRST_TABLE_PAGE),
                Difference::Unreadable(Side::B, FIRST_TABLE_PAGE)
            ]
        );
    }

    #[test]
    fn a_page_the_engine_has_emptied_can_still_be_read() {
        let mut a = database();
        // The empty flag is bit 3 of the page flags, at offset 36 of the header. The engine
        // leaves the tag count behind.
        a[start(FIRST_TABLE_PAGE) + 36] |= 0x08;
        assert_eq!(compare(&a, &a).unwrap(), []);
    }

    #[test]
    fn pages_never_written_are_equal() {
        let mut a = database();
        a.extend(vec![0; PAGE_SIZE]);
        assert_eq!(compare(&a, &a).unwrap(), []);
    }

    #[test]
    fn a_file_without_a_header_is_an_error() {
        assert!(compare(&database(), &[0u8; 100]).is_err());
    }
}
