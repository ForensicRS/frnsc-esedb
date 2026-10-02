use forensic_rs::err::{ForensicError, ForensicResult};

use super::{Page, branch::BranchPageEntry, leaf::LeafPageEntry};

#[derive(Clone, Debug)]
pub struct RootPage<'a> {
    pub header: RootHeader,
    pub entries: Vec<RootEntry<'a>>,
}

#[derive(Clone, Debug)]
pub enum RootEntry<'a> {
    Branch(BranchPageEntry<'a>),
    Leaf(LeafPageEntry<'a>),
}

#[derive(Clone, Debug)]
pub struct RootHeader {
    pub header_size: u16,
    pub number_of_pages: u32,
    pub parent_father_data_page: u32,
    pub extent_space: u32,
    pub space_tree_page_number: u32,
}

impl RootHeader {
    pub fn new(page: &Page<'_>) -> ForensicResult<Self> {
        let data = page.get_tag_data(0)?;
        let (header_size, mut offset) = if page.header.revision >= 0x14 && data.len() == 25 {
            (25, 1)
        } else if data.len() == 16 {
            (16, 0)
        } else {
            return Err(ForensicError::invalid_format(
                "ESE",
                format!("Invalid Root Header size: {}", data.len()),
            ));
        };
        if header_size > data.len() {
            return Err(ForensicError::invalid_format(
                "ESE",
                format!(
                    "Invalid Root Header size: {} vs expected={}",
                    data.len(),
                    header_size
                ),
            ));
        }
        // `offset` already accounts for the leading alignment byte present on
        // revision >= 0x14 (25-byte) headers; every field, `number_of_pages`
        // included, must be read starting from it — reading from a hardcoded
        // `0` here shifted every field on 25-byte headers by one byte.
        let number_of_pages =
            u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap_or_default());
        offset += 4;
        let parent_father_data_page =
            u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap_or_default());
        offset += 4;
        let extent_space =
            u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap_or_default());
        offset += 4;
        let space_tree_page_number =
            u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap_or_default());
        Ok(Self {
            header_size: header_size as u16,
            number_of_pages,
            parent_father_data_page,
            extent_space,
            space_tree_page_number,
        })
    }
}

impl<'a> RootPage<'a> {
    pub fn new(page: &'a Page<'_>) -> ForensicResult<RootPage<'a>> {
        let entries = if page.tags.len() > 1 {
            if page.is_leaf() {
                LeafPageEntry::leaf_entries(page)?
                    .into_iter()
                    .map(RootEntry::Leaf)
                    .collect()
            } else {
                BranchPageEntry::branch_entries(page)?
                    .into_iter()
                    .map(RootEntry::Branch)
                    .collect()
            }
        } else {
            Vec::new()
        };
        Ok(RootPage {
            header: RootHeader::new(page)?,
            entries,
        })
    }
}
