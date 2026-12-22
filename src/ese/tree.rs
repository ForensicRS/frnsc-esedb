//! Shared B-tree traversal for ESE databases.
//!
//! Every ESE B-tree (the catalog, a table's data tree, a table's long-value
//! tree) is walked the same way: load a page, dispatch on `Root`/`Branch`/
//! `Leaf`, and recurse into branch children. This module implements that walk
//! exactly once, with cycle protection a naive recursive implementation
//! cannot have: a `depth` counter (as the original three copies each had)
//! bounds the *recursion depth* but not the *number of pages visited* — a
//! branch page that points back at an already-visited page within the depth
//! bound still causes exponential-time re-exploration of the same subtree.
//! [`TreeWalker`] tracks visited pages directly, so each page is loaded and
//! processed at most once.

use std::collections::{HashMap, HashSet};

use forensic_rs::err::ForensicResult;
use forensic_rs::traits::db::IncompleteScan;

use super::{
    header::Header,
    page::{Page, TreePage, entries::PageEntry, leaf::LeafPageEntry, root::RootEntry},
    reader::PageReader,
    tag::TAG_DEFUNCT,
};

/// Load a single page via the reader. Shared by every B-tree consumer
/// (catalog, table data, long-value store).
pub fn load_page<'r>(
    reader: &'r dyn PageReader,
    header: &Header,
    page_n: u32,
) -> ForensicResult<Page<'r>> {
    let offset = header.page_to_file_offset(page_n as u64)? as usize;
    let size = header.page_size as usize;
    let data = reader.read_page(offset, size)?;
    Page::new(data, page_n, header)
}

/// Diagnostic counters accumulated while walking one B-tree. Not fatal on
/// their own — surfaced via `forensic_rs::debug!`/`warn!` at the call sites
/// that drive a [`TreeWalker`], rather than through a dedicated diagnostics
/// type.
#[derive(Debug, Default, Clone, Copy)]
pub struct TreeStats {
    /// Pages that failed to load (I/O error, corrupt header, wrong size).
    pub pages_unreadable: u64,
    /// Pages that loaded but failed `Page::valid_page()`, or were empty.
    pub pages_invalid: u64,
    /// Pages that were about to be visited again — the cycle guard fired.
    pub pages_revisited: u64,
    /// Pages whose `process_page()` (branch/leaf/root dispatch) failed.
    pub pages_unparsable: u64,
    /// Entries a readable page announces in its tag array but that could not be read.
    pub entries_lost: u64,
}

impl TreeStats {
    /// The note for a walk with these counters, `lost_values` being the values the caller
    /// could not resolve on top of them. A lost page takes its whole subtree, so it makes the
    /// walk truncated.
    pub fn incomplete(&self, lost_values: u64) -> Option<IncompleteScan> {
        let pages = self.pages_unreadable
            + self.pages_invalid
            + self.pages_revisited
            + self.pages_unparsable;
        IncompleteScan::from_counts(pages + self.entries_lost + lost_values, pages > 0)
    }
}

/// Entries of `page` that `tree`, its parse, does not have: tags the page announces and could
/// not be read, and entries that did not decode. Defunct entries are deleted rows, so one that
/// does not decode is no loss to a live read.
fn lost_entries(page: &Page<'_>, tree: &TreePage<'_>) -> u64 {
    let announced = usize::from(page.header.available_page_tag).saturating_sub(1);
    let unread = announced.saturating_sub(page.tags.len().saturating_sub(1));
    let live_tags = page
        .tags
        .iter()
        .skip(1)
        .filter(|t| t.tag_flags & TAG_DEFUNCT == 0)
        .count();
    let live = |count: usize| live_tags.saturating_sub(count);
    let unparsed = match tree {
        TreePage::Leaf(leaf) => live(leaf.entries.iter().filter(|e| !e.defunct).count()),
        TreePage::Branch(branch) => page
            .tags
            .len()
            .saturating_sub(1)
            .saturating_sub(branch.entries.len()),
        TreePage::Root(root) => {
            let leaves = root.entries.iter().filter_map(|e| match e {
                RootEntry::Leaf(leaf) => Some(leaf),
                RootEntry::Branch(_) => None,
            });
            if page.is_leaf() {
                live(leaves.filter(|e| !e.defunct).count())
            } else {
                page.tags
                    .len()
                    .saturating_sub(1)
                    .saturating_sub(root.entries.len())
            }
        }
    };
    (unread + unparsed) as u64
}

/// The leaf a sibling link was read from: what the page it names must agree with.
#[derive(Debug, Clone, Copy)]
struct Link {
    from: u32,
    father_data_page_id: u32,
}

/// Cycle-safe DFS cursor over one B-tree.
///
/// Every page number is pushed onto `stack` at most once: a page number is
/// recorded into `visited` the moment it is queued (`push`/`push_children`),
/// not when it is popped, so a branch page that names an already-queued
/// child (including itself) never gets queued twice.
///
/// Leaves are also followed along their right-sibling links: a database left dirty can hold
/// branch pages older than the leaves below them, which then point at only some of them.
pub struct TreeWalker {
    stack: Vec<u32>,
    visited: HashSet<u32>,
    /// Pages queued from a sibling link and not named by a branch page (so far), with the leaf
    /// that linked to each.
    linked: HashMap<u32, Link>,
    stats: TreeStats,
}

impl TreeWalker {
    /// Start a walk rooted at `root_page`.
    pub fn new(root_page: u32) -> Self {
        let mut visited = HashSet::new();
        visited.insert(root_page);
        Self {
            stack: vec![root_page],
            visited,
            linked: HashMap::new(),
            stats: TreeStats::default(),
        }
    }

    /// Queue `page_n` for a future visit, unless it has already been queued.
    fn push(&mut self, page_n: u32) {
        if self.visited.insert(page_n) {
            self.stack.push(page_n);
        } else if self.linked.remove(&page_n).is_none() {
            // A page reached through its sibling first is named once by its branch: no loss.
            self.stats.pages_revisited += 1;
        }
    }

    /// Queue every child page number named by an already-parsed branch/root
    /// page. Call this after dispatching on the page returned by
    /// [`TreeWalker::next_page`].
    pub fn push_children(&mut self, tree: &TreePage<'_>) {
        match tree {
            TreePage::Branch(branch) => {
                // The stack pops the last push first: queue the children right to left.
                for entry in branch.entries.iter().rev() {
                    self.push(entry.child_page_number);
                }
            }
            TreePage::Root(root) => {
                for entry in root.entries.iter().rev() {
                    if let RootEntry::Branch(b) = entry {
                        self.push(b.child_page_number);
                    }
                }
            }
            TreePage::Leaf(_) => {}
        }
    }

    /// Queue `page`'s right sibling, to be read next unless a branch already queued it.
    fn follow_link(&mut self, page: &Page<'_>) {
        let next = page.header.next_page_number;
        if page.is_leaf() && next != 0 && self.visited.insert(next) {
            self.stack.push(next);
            self.linked.insert(
                next,
                Link {
                    from: page.page_number,
                    father_data_page_id: page.header.father_data_page_id,
                },
            );
        }
    }

    /// Pop and load the next unvisited, valid page, skipping (and counting)
    /// any page that fails to load or fails structural validation. Returns
    /// `None` once the walk is exhausted.
    pub fn next_page<'r>(
        &mut self,
        reader: &'r dyn PageReader,
        header: &Header,
    ) -> Option<Page<'r>> {
        loop {
            let Some(page_n) = self.stack.pop() else {
                // What is still marked as linked was never named by a branch page.
                if !self.linked.is_empty() {
                    forensic_rs::warn!(
                        "ESE: {} pages are reached only through sibling links: the branch \
                         pages above them are older than the leaves",
                        self.linked.len()
                    );
                    self.linked.clear();
                }
                return None;
            };
            let page = match load_page(reader, header, page_n) {
                Ok(p) => p,
                Err(e) => {
                    forensic_rs::debug!("ESE: cannot load page {page_n}: {e}");
                    self.stats.pages_unreadable += 1;
                    continue;
                }
            };
            // A link is followed only to a leaf of the same tree that links back: a stale one can
            // name a page since freed or reused, whose old rows are not live ones. A branch page
            // may still name it, so it stays unvisited.
            if let Some(link) = self.linked.get(&page_n) {
                let header = &page.header;
                if !page.is_leaf()
                    || header.previous_page_number != link.from
                    || header.father_data_page_id != link.father_data_page_id
                {
                    self.linked.remove(&page_n);
                    self.visited.remove(&page_n);
                    continue;
                }
            }
            // A page flagged empty holds nothing: not a loss. Its link still leads on.
            self.follow_link(&page);
            if page.empty_page() {
                continue;
            }
            if !page.valid_page() {
                self.stats.pages_invalid += 1;
                continue;
            }
            return Some(page);
        }
    }

    pub fn stats(&self) -> TreeStats {
        self.stats
    }

    /// Count what `page` lists and `tree`, its parse, could not read. Call once per parsed page.
    pub fn record_entries(&mut self, page: &Page<'_>, tree: &TreePage<'_>) {
        self.stats.entries_lost += lost_entries(page, tree);
    }

    /// Record that `page`'s `process_page()` call failed, for diagnostics.
    pub fn record_unparsable(&mut self) {
        self.stats.pages_unparsable += 1;
    }
}

/// Invoke `f` once per leaf entry found in `tree` — collapses the
/// `TreePage::Leaf` and `TreePage::Root`-with-leaf-entries arms that every
/// consumer previously duplicated.
///
/// Yields the whole [`LeafPageEntry`], so a caller can see each entry's
/// `tag_index`/`defunct` alongside its decoded data. Callers that only need
/// the payload should use [`for_each_leaf_entry`].
pub fn for_each_leaf_page_entry<'e>(tree: &TreePage<'e>, mut f: impl FnMut(&LeafPageEntry<'e>)) {
    match tree {
        TreePage::Leaf(leaf) => {
            for entry in &leaf.entries {
                f(entry);
            }
        }
        TreePage::Root(root) => {
            for entry in &root.entries {
                if let RootEntry::Leaf(leaf_entry) = entry {
                    f(leaf_entry);
                }
            }
        }
        TreePage::Branch(_) => {}
    }
}

/// Invoke `f` once per leaf entry's decoded payload. See
/// [`for_each_leaf_page_entry`] when the entry's tag index or defunct flag
/// matters.
pub fn for_each_leaf_entry<'e>(tree: &TreePage<'e>, mut f: impl FnMut(&PageEntry<'e>)) {
    for_each_leaf_page_entry(tree, |entry| f(&entry.data));
}

/// Eagerly walk every leaf entry of the B-tree rooted at `root_page`,
/// invoking `visit` for each. Used by the two consumers (catalog, long-value
/// store) that need the whole tree collected up front rather than streamed
/// lazily (`EseDb`'s row cursor stays lazy and drives a [`TreeWalker`]
/// directly instead).
pub fn visit_leaves(
    reader: &dyn PageReader,
    header: &Header,
    root_page: u32,
    mut visit: impl FnMut(&LeafPageEntry<'_>),
) -> ForensicResult<TreeStats> {
    let mut walker = TreeWalker::new(root_page);
    while let Some(page) = walker.next_page(reader, header) {
        match page.process_page() {
            Ok(tree) => {
                walker.push_children(&tree);
                walker.record_entries(&page, &tree);
                for_each_leaf_page_entry(&tree, &mut visit);
            }
            Err(e) => {
                forensic_rs::debug!("ESE: cannot process page {}: {e}", page.page_number);
                walker.record_unparsable();
            }
        }
    }
    Ok(walker.stats())
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::page::branch::{BranchPage, BranchPageEntry, BranchPageHeader};

    #[test]
    fn self_referencing_branch_page_terminates() {
        // A single page whose only child is itself. Without cycle protection
        // this would push the same page number forever.
        let mut walker = TreeWalker::new(1);
        let page_n = walker_pop_page_n(&mut walker);
        assert_eq!(Some(1), page_n);

        let entry = BranchPageEntry {
            page_key_size: 0,
            page_key: &[],
            child_page_number: 1, // points back at itself
        };
        let branch = BranchPage {
            header: BranchPageHeader::new(&[]),
            entries: vec![entry],
        };
        let tree = TreePage::Branch(branch);
        walker.push_children(&tree);

        // The self-reference must be rejected as a revisit, not re-queued.
        assert!(
            walker.stack.is_empty(),
            "self-referencing child must not be queued"
        );
        assert_eq!(1, walker.stats().pages_revisited);
    }

    #[test]
    fn two_page_cycle_terminates() {
        let mut walker = TreeWalker::new(1);
        walker.push(2);
        walker.push(1); // cycle back to the root — must not be re-queued
        assert_eq!(1, walker.stats().pages_revisited);
        assert_eq!(
            vec![1u32, 2u32],
            walker.stack,
            "page 1 must appear only once"
        );
    }

    fn walker_pop_page_n(walker: &mut TreeWalker) -> Option<u32> {
        walker.stack.pop()
    }
}
