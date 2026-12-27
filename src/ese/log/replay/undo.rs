//! Taking out again what transactions the logs end inside of had changed, as recovery does
//! after its last record.

use std::collections::HashMap;

use super::page::EditPage;
use super::record::{Op, RowRecord};
use super::{Applied, ChangeKind, DELETED, LEAF, Replay, ReplayError, add, node_data, node_key};
use crate::ese::log::record::le_u32;

/// The operation an `UndoInfo` record says it kept the data of.
const OPER_REPLACE: u16 = 2;
const OPER_FLAG_DELETE: u16 = 3;

/// No tree is deeper.
const MAX_DEPTH: usize = 32;

/// How one version is reversed.
pub(super) enum Action {
    /// An insert: the node is left in its page, flagged deleted.
    FlagDelete,
    Unflag,
    Restore(Vec<u8>),
    /// Takes back what was added to a number inside the data.
    Add {
        offset: usize,
        delta: i64,
        width: usize,
    },
    /// The page had the change and the logs have not yet given what it replaced.
    Pending,
}

/// A version of an open transaction: what reversing it needs.
pub(super) struct Entry {
    /// Order of creation: the newest is undone first.
    seq: u64,
    level: u8,
    /// Root page of the tree the node is in.
    tree: u32,
    page: u32,
    /// The node's key, empty while nothing has given it.
    key: Vec<u8>,
    /// Tells apart nodes of the same key.
    data: Option<Vec<u8>>,
    kind: ChangeKind,
    /// The insert took a node already there, flagged deleted.
    reused: bool,
    pub(super) action: Action,
}

impl Entry {
    pub(super) fn weight(&self) -> usize {
        let action = match &self.action {
            Action::Restore(data) => data.len(),
            _ => 0,
        };
        100 + self.key.len() + self.data.as_ref().map_or(0, Vec::len) + action
    }
}

/// The versions of a session still open, by the level they belong to, so that ending a level
/// costs what it holds and not all that is open.
#[derive(Default)]
pub(super) struct Versions {
    entries: HashMap<u32, Entry>,
    levels: Vec<Vec<u32>>,
}

impl Versions {
    pub(super) fn get(&self, version: u32) -> Option<&Entry> {
        self.entries.get(&version)
    }

    fn insert(&mut self, version: u32, entry: Entry) -> Option<Entry> {
        let level = usize::from(entry.level);
        if self.levels.len() <= level {
            self.levels.resize_with(level + 1, Vec::new);
        }
        let old = self.entries.insert(version, entry);
        if old.is_none() {
            self.levels[level].push(version);
        }
        old
    }

    /// Drops a version already undone, giving back what it weighed.
    pub(super) fn forget(&mut self, version: u32) -> usize {
        self.entries.remove(&version).map_or(0, |e| e.weight())
    }

    /// What levels above `level` committed now belongs to it.
    pub(super) fn commit_to(&mut self, level: u8) {
        let level = usize::from(level);
        while self.levels.len() > level + 1 {
            let mut top = self.levels.pop().unwrap_or_default();
            if let Some(below) = self.levels.last_mut() {
                below.append(&mut top);
            }
        }
    }

    /// Drops what levels above `level` still held when they were rolled back.
    pub(super) fn roll_back_to(&mut self, level: u8) -> usize {
        let mut freed = 0;
        while self.levels.len() > usize::from(level) + 1 {
            for version in self.levels.pop().unwrap_or_default() {
                freed += self.forget(version);
            }
        }
        freed
    }

    /// Everything, leaving nothing open.
    pub(super) fn take(&mut self) -> Vec<Entry> {
        self.levels.clear();
        std::mem::take(&mut self.entries).into_values().collect()
    }

    pub(super) fn clear(&mut self) -> usize {
        self.take().iter().map(Entry::weight).sum()
    }
}

/// A node the replay took back, because the transaction that changed it never ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoneNode {
    pub page: u32,
    /// Root page of its tree.
    pub tree: u32,
    pub key: Vec<u8>,
    /// What had been done to it. An inserted node stays in its page flagged deleted, though
    /// nothing was ever committed: it is not a deleted record.
    pub kind: ChangeKind,
    /// The insert took a node already in the page flagged deleted: that one may well be a record
    /// that was deleted.
    pub reused: bool,
}

impl Replay<'_, '_> {
    /// Keeps what undoing the record's versions will need. `applied` is `None` if the file's
    /// page already had the change.
    pub(super) fn remember(&mut self, record: &RowRecord<'_>, applied: Option<&Applied>) {
        if !record.versioned || record.space || record.level == 0 {
            return;
        }
        let before = applied.and_then(|a| a.before.clone());
        let restore = |data: Option<Vec<u8>>| data.map_or(Action::Pending, Action::Restore);
        let known = applied.map(|a| a.key.clone()).unwrap_or_default();
        let entry = |key: Vec<u8>, data: Option<&[u8]>, kind, action| Entry {
            seq: 0,
            level: record.level,
            tree: record.tree,
            page: record.page,
            key,
            data: data.map(<[u8]>::to_vec),
            kind,
            reused: false,
            action,
        };
        use Action::FlagDelete;
        match record.op {
            Op::Insert {
                prefix,
                suffix,
                data,
            } => {
                let key = [prefix, suffix].concat();
                let made = entry(key, Some(data), ChangeKind::Inserted, FlagDelete);
                self.save(record.session, record.version, made);
            }
            Op::FlagInsert { key, data } => {
                let mut made = entry(key.to_vec(), Some(data), ChangeKind::Inserted, FlagDelete);
                made.reused = true;
                self.save(record.session, record.version, made);
            }
            // Two versions: the node inserted again, then its data replaced.
            Op::FlagInsertReplace {
                key,
                data,
                replaced,
            } => {
                let mut made = entry(key.to_vec(), Some(data), ChangeKind::Inserted, FlagDelete);
                made.reused = true;
                self.save(record.session, record.version, made);
                let old = restore(applied.and_then(|a| a.replaced.clone()));
                let made = entry(key.to_vec(), Some(data), ChangeKind::Updated, old);
                self.save(record.session, replaced, made);
            }
            Op::Replace { .. } | Op::ReplaceDiff { .. } => {
                let made = entry(known, None, ChangeKind::Updated, restore(before));
                self.save(record.session, record.version, made);
            }
            Op::FlagDelete => {
                let action = if applied.is_some() {
                    Action::Unflag
                } else {
                    Action::Pending
                };
                let data = applied.and_then(|a| a.before.as_deref());
                let made = entry(known, data, ChangeKind::Deleted, action);
                self.save(record.session, record.version, made);
            }
            Op::Delta {
                key,
                offset,
                delta,
                width,
            } => {
                let action = Action::Add {
                    offset,
                    delta: delta.wrapping_neg(),
                    width,
                };
                let made = entry(key.to_vec(), None, ChangeKind::Updated, action);
                self.save(record.session, record.version, made);
            }
            _ => {}
        }
    }

    /// An `UndoInfo` record: a page was written with an open change, and this is its way back.
    pub(super) fn kept(&mut self, record: &RowRecord<'_>) {
        let Op::UndoInfo {
            key,
            data,
            oper,
            before,
        } = record.op
        else {
            return;
        };
        let (kind, action) = match oper {
            OPER_REPLACE => (ChangeKind::Updated, Action::Restore(before.to_vec())),
            OPER_FLAG_DELETE => (ChangeKind::Deleted, Action::Unflag),
            _ => return,
        };
        // Once the transaction has ended there is nothing to take back, though the page may
        // be written, and this logged, only then.
        let open = self
            .sessions
            .get(&record.session)
            .filter(|s| !s.inherited)
            .map_or(0, |s| s.level);
        if record.level == 0 || open == 0 {
            return;
        }
        let known = self
            .sessions
            .get(&record.session)
            .and_then(|s| s.undo.get(record.version));
        let entry = match known {
            // The data it had before the change is the one already held.
            Some(e) if !matches!(e.action, Action::Pending) => return,
            Some(e) => Entry {
                key: key.to_vec(),
                data: (!data.is_empty()).then(|| data.to_vec()),
                action,
                seq: e.seq,
                level: e.level,
                tree: e.tree,
                page: e.page,
                kind: e.kind,
                reused: e.reused,
            },
            None => Entry {
                seq: 0,
                level: record.level,
                tree: record.tree,
                page: record.page,
                key: key.to_vec(),
                data: (!data.is_empty()).then(|| data.to_vec()),
                kind,
                reused: false,
                action,
            },
        };
        self.save(record.session, record.version, entry);
    }

    fn save(&mut self, session: u16, version: u32, mut entry: Entry) {
        // Nothing is undone once nothing is applied.
        if self.failed.is_some() || self.listing {
            return;
        }
        if entry.seq == 0 {
            // The engine gives every change its own number: a second one is damage, and the
            // first could no longer be undone.
            let known = self.sessions.get(&session);
            if known.is_some_and(|s| s.undo.get(version).is_some()) {
                return self.fail(ReplayError::Undo { page: entry.page });
            }
            self.seq += 1;
            entry.seq = self.seq;
        }
        self.held += entry.weight();
        let state = self.sessions.entry(session).or_default();
        state.changed = true;
        if let Some(old) = state.undo.insert(version, entry) {
            self.held = self.held.saturating_sub(old.weight());
        }
        self.check_budget();
    }

    /// Recovery ends the sessions one after the other, each undoing its newest change first;
    /// every node taken back gives its page the next dbtime.
    pub(super) fn undo(&mut self) {
        let mut ids: Vec<u16> = self.sessions.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            if self.failed.is_some() || self.listing {
                return;
            }
            let Some(state) = self.sessions.get_mut(&id) else {
                continue;
            };
            let mut entries = state.undo.take();
            let freed: usize = entries.iter().map(Entry::weight).sum();
            self.held = self.held.saturating_sub(freed);
            entries.sort_unstable_by_key(|e| std::cmp::Reverse(e.seq));
            for entry in entries {
                if let Err(error) = self.undo_one(entry) {
                    return self.fail(error);
                }
            }
        }
    }

    fn undo_one(&mut self, entry: Entry) -> Result<(), ReplayError> {
        let refused = ReplayError::Undo { page: entry.page };
        if matches!(entry.action, Action::Pending) || entry.key.is_empty() {
            return Err(refused);
        }
        let (number, line) = self
            .seek(entry.tree, &entry.key, entry.data.as_deref())
            .ok_or(refused.clone())?;
        let (mut page, _) = self.page(number).ok_or(refused.clone())?;
        let (mut flags, mut value, at) = node_data(&page, line).ok_or(refused.clone())?;
        match &entry.action {
            Action::FlagDelete => flags |= DELETED,
            Action::Unflag => flags &= !DELETED,
            Action::Restore(data) => {
                value.truncate(at);
                value.extend_from_slice(data);
            }
            &Action::Add {
                offset,
                delta,
                width,
            } => add(&mut value, at + offset, delta, width).ok_or(refused.clone())?,
            Action::Pending => return Err(refused),
        }
        if !page.set(line, flags, value) || page.to_bytes().is_none() {
            return Err(refused);
        }
        self.last_dbtime = self.last_dbtime.saturating_add(1);
        page.set_dbtime(self.last_dbtime);
        self.keep(number, page);
        self.report.undone.push(UndoneNode {
            page: number,
            tree: entry.tree,
            key: entry.key,
            kind: entry.kind,
            reused: entry.reused,
        });
        Ok(())
    }

    /// A page as replayed so far, left where it is.
    fn look(&mut self, number: u32) -> Option<EditPage> {
        let (page, held) = self.page(number)?;
        if held {
            let copy = page.clone();
            self.keep(number, page);
            return Some(copy);
        }
        Some(page)
    }

    /// The leaf node of the tree rooted at `tree` with this key, wherever splits and merges
    /// have put it. Where several nodes share the key, `data` picks one.
    fn seek(&mut self, tree: u32, key: &[u8], data: Option<&[u8]>) -> Option<(u32, usize)> {
        // Where keys repeat the separators carry the data too, which leads straight to the
        // node instead of along every page its key spans.
        if let Some(data) = data {
            let target = [key, data].concat();
            if let Some((found, true)) = self.walk(tree, &target, key, Some(data)) {
                return Some(found);
            }
        }
        self.walk(tree, key, key, data).map(|(found, _)| found)
    }

    /// Descends to where `target` would be and walks right until past `key`. The flag says the
    /// node found has the data asked for.
    fn walk(
        &mut self,
        tree: u32,
        target: &[u8],
        key: &[u8],
        data: Option<&[u8]>,
    ) -> Option<((u32, usize), bool)> {
        let mut number = tree;
        let mut page = self.look(number)?;
        for _ in 0..MAX_DEPTH {
            if page.flags() & LEAF != 0 {
                break;
            }
            // Each node leads to the keys below its own; one without a key to all the rest.
            let mut child = None;
            for line in 0..page.len() {
                let node = page.line(line)?;
                let separator = node_key(&page, node)?;
                let (_, value, at) = node_data(&page, line)?;
                child = Some(le_u32(value.get(at..)?, 0));
                if separator.is_empty() || separator.as_slice() > target {
                    break;
                }
            }
            number = child?;
            page = self.look(number)?;
        }
        if page.flags() & LEAF == 0 {
            return None;
        }
        // One match of the key is kept, and how many there were: nothing grows with them.
        let (mut first, mut matches) = (None, 0usize);
        // No more pages are walked than the database has, over one seek or all of them.
        for _ in 0..self.page_limit() {
            for line in 0..page.len() {
                let node_key = node_key(&page, page.line(line)?)?;
                if node_key.as_slice() > key {
                    return first
                        .filter(|_| matches == 1 && data.is_none())
                        .map(|f| (f, false));
                }
                if node_key.as_slice() == key {
                    let (_, value, at) = node_data(&page, line)?;
                    if data.is_some_and(|d| value.get(at..) == Some(d)) {
                        return Some(((number, line), true));
                    }
                    first.get_or_insert((number, line));
                    matches += 1;
                    // Nothing tells them apart.
                    if matches > 1 && data.is_none() {
                        return None;
                    }
                }
            }
            number = page.next();
            if number == 0 {
                return first
                    .filter(|_| matches == 1 && data.is_none())
                    .map(|f| (f, false));
            }
            self.walked = self.walked.checked_sub(1)?;
            page = self.look(number)?;
        }
        None
    }
}
