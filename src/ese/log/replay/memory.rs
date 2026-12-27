//! What the logs say each line held: a second replay over stand-in pages that start empty of
//! knowledge and learn from every record, so that a delete or an update whose earlier value the
//! database no longer holds can be told from the insert or the replace that logged it.
//!
//! The database's pages are never built from. They only check what was learned: a stand-in that
//! reaches the dbtime of the file's page must agree with it.

use std::collections::{HashMap, HashSet};

use super::page::{EditPage, MAX_LINES};
use super::record::{Op, RowRecord};
use super::{Applied, Event, LEAF, Options, Replay, file_dbtime, load, node_data};
use crate::EseDb;
use crate::ese::lgpos::Lgpos;
use crate::ese::log::record::{le_u16, le_u32};

/// What a record found on its line.
#[derive(Debug, Clone)]
pub(super) struct Found {
    pub(super) at: Lgpos,
    pub(super) before: Option<Vec<u8>>,
    /// The deleted data an insert wrote over.
    pub(super) replaced: Option<Vec<u8>>,
    /// The record that put that data there.
    pub(super) from: Option<Lgpos>,
}

/// What a replay keeps when it only remembers.
#[derive(Default)]
pub(super) struct Memory {
    pub(super) found: Vec<Found>,
    /// Pages that disagreed with the file: they give no value.
    pub(super) distrusted: HashSet<u32>,
    /// Pages were dropped to stay within the budget.
    pub(super) partial: bool,
    /// When each page was last kept.
    used: HashMap<u32, u64>,
    /// Pages whose number of lines is known: a split built them.
    pub(super) whole: HashSet<u32>,
    clock: u64,
    attached: Option<u8>,
    /// Where the engine last stopped cleanly with the database attached, until an attach.
    stopped: Option<Lgpos>,
    /// The last place the database may have changed out of sight: an attach or detach nothing
    /// vouched for, or a gap in the logs.
    broken: Lgpos,
    /// The file was last closed at a place these logs mark, and nothing touched it after.
    closed: bool,
}

/// What a first reading of all the logs says of a database.
#[derive(Default)]
pub(super) struct Learned {
    /// Pages where what the logs say the lines held disagrees with the file.
    pub wrong: HashSet<u32>,
    /// The budget made the memory forget pages.
    pub partial: bool,
    /// See [`Memory::broken`].
    pub broken: Lgpos,
    /// See [`Memory::closed`].
    pub closed: bool,
}

/// Where a log record starts in a sector of its own, past the segment header.
const SECTOR_START: u16 = 40;

/// Whether the AttachDB record `attach` says the database was last left consistent where the
/// engine stopped at `stopped`: that the database attached is the one these logs left, not a copy
/// put back or one changed elsewhere. The engine names the first record of a sector by no byte.
fn names(attach: &[u8], stopped: Lgpos) -> bool {
    attach.get(8..16).is_some_and(|named| {
        let (byte, sector) = (le_u16(named, 0), le_u16(named, 2));
        le_u32(named, 4) == stopped.generation
            && sector == stopped.sector
            && (byte == stopped.byte || (byte == 0 && stopped.byte == SECTOR_START))
    })
}

/// A tag and its few bytes, as a page holds them in memory.
const LINE_WEIGHT: usize = 80;

impl<'a, 'e> Replay<'a, 'e> {
    /// A replay that only remembers. `distrusted` are pages an earlier reading found wrong.
    pub(super) fn memory(
        db: &'a EseDb,
        options: Options,
        events: &'e mut dyn FnMut(Event),
        distrusted: HashSet<u32>,
    ) -> Self {
        let mut replay = Self::new(db, options, events, false);
        replay.memory = Some(Memory {
            distrusted,
            ..Memory::default()
        });
        replay
    }

    /// The pages it was wrong about, and whether the budget made it forget any.
    pub(super) fn learned(self) -> Learned {
        self.memory.map_or_else(Default::default, |m| Learned {
            wrong: m.distrusted,
            partial: m.partial,
            broken: m.broken,
            closed: m.closed,
        })
    }

    /// The logs have a gap before `at`.
    pub(super) fn broke(&mut self, at: Lgpos) {
        if let Some(memory) = self.memory.as_mut() {
            memory.broken = memory.broken.max(at);
            memory.closed = false;
        }
    }

    /// Takes one record, giving what it found if it is a delete or a change of a line.
    pub(super) fn feed(&mut self, bytes: &[u8], at: Lgpos, current: Option<u8>) -> Vec<Found> {
        // Attaching and detaching: what was learned of the database ends there, unless it is
        // shown that nothing touched it in between.
        let ours = bytes.get(3).copied() == current;
        let detached = self.db.header().detach_position;
        if let Some(memory) = self.memory.as_mut() {
            match bytes.first() {
                // DetachDB or ShutDownMark where the file says it was last closed.
                Some(16 | 23) if at == detached => memory.closed = true,
                // An attach, or a change to a page, of the database after that.
                Some(14 | 15 | 29..=39 | 48 | 62 | 63 | 93 | 95) if current.is_some() && ours => {
                    memory.closed = false;
                }
                _ => {}
            }
        }
        match (bytes.first(), self.memory.as_mut()) {
            // ShutDownMark: the engine stopped cleanly.
            (Some(23), Some(memory)) if current.is_some() => memory.stopped = Some(at),
            (Some(&(14..=16)), Some(memory)) if ours || memory.attached != current => {
                let same = bytes.first() == Some(&15) && ours && memory.attached == current;
                let stopped = memory.stopped.take();
                // Versions and macros left open mean nothing afterwards either.
                self.forget_transactions();
                if !(same && stopped.is_some_and(|stopped| names(bytes, stopped))) {
                    self.forget_pages();
                    // The detach the file was closed with is the end, not a break.
                    if !(bytes.first() == Some(&16) && at == detached) {
                        self.broke(at);
                    }
                }
            }
            _ => {}
        }
        if let Some(memory) = self.memory.as_mut() {
            memory.attached = current;
        }
        self.record(bytes, at, current);
        self.take_found()
    }

    pub(super) fn take_found(&mut self) -> Vec<Found> {
        self.memory
            .as_mut()
            .map(|memory| std::mem::take(&mut memory.found))
            .unwrap_or_default()
    }

    /// A part of the logs is missing: what is open and what the pages held is not known.
    pub(super) fn forget_across_a_gap(&mut self) {
        self.forget_transactions();
        self.forget_pages();
        self.told.clear();
        if let Some(memory) = self.memory.as_mut() {
            memory.found.clear();
            memory.stopped = None;
        }
    }

    pub(super) fn forget_pages(&mut self) {
        let numbers: Vec<u32> = self.pages.keys().copied().collect();
        for number in numbers {
            self.forget_page(number);
        }
    }

    pub(super) fn forget_page(&mut self, number: u32) {
        if let Some(page) = self.pages.remove(&number) {
            self.held = self.held.saturating_sub(self.weigh(&page));
        }
        if let Some(memory) = self.memory.as_mut() {
            memory.used.remove(&number);
            memory.whole.remove(&number);
        }
    }

    /// Makes sure a remembering replay has page `number` as it was at dbtime `before`, with at
    /// least `lines` lines. A page it has at another dbtime changed unseen: it starts again.
    pub(super) fn ensure(&mut self, number: u32, object: u32, before: u64, lines: usize) {
        if self.memory.is_none() || number == 0 || before == u64::MAX {
            return;
        }
        if self.pages.get(&number).is_none_or(|p| p.dbtime() != before) {
            self.forget_page(number);
            let page = EditPage::fresh(self.db.header(), number, object, LEAF, before);
            self.keep(number, page);
        }
        if let Some(mut page) = self.pages.remove(&number) {
            self.held = self.held.saturating_sub(self.weigh(&page));
            if page.len() < lines {
                // It was not the whole page after all.
                if let Some(memory) = self.memory.as_mut() {
                    memory.whole.remove(&number);
                }
                page.pad(lines);
            }
            self.held += self.weigh(&page);
            self.pages.insert(number, page);
            self.check_budget();
        }
    }

    /// What a page counts for against the budget. A remembering replay's stand-ins can be all
    /// lines and no bytes, so their lines count too.
    pub(super) fn weigh(&self, page: &EditPage) -> usize {
        let lines = if self.memory.is_some() { page.len() } else { 0 };
        page.weight()
            .saturating_add(lines.saturating_mul(LINE_WEIGHT))
    }

    /// Lines of `from` went to `to`: if the first is not to be believed, nor is the second.
    pub(super) fn taint(&mut self, from: u32, to: u32) {
        if let Some(memory) = self.memory.as_mut()
            && memory.distrusted.contains(&from)
        {
            memory.distrusted.insert(to);
        }
    }

    /// Notes that the page's number of lines is known.
    pub(super) fn counted(&mut self, number: u32) {
        if let Some(memory) = self.memory.as_mut()
            && self.pages.contains_key(&number)
        {
            memory.whole.insert(number);
        }
    }

    pub(super) fn counts(&self, number: u32) -> bool {
        self.memory
            .as_ref()
            .is_some_and(|memory| memory.whole.contains(&number))
    }

    /// The stand-in a row record is about to change.
    pub(super) fn ensure_for(&mut self, record: &RowRecord<'_>) {
        let lines = match record.op {
            Op::Insert { .. } => record.line,
            Op::SetExternalHeader { .. } => 0,
            _ => record.line.saturating_add(1),
        };
        self.ensure(
            record.page,
            record.object,
            record.dbtime_before,
            lines.min(MAX_LINES),
        );
        let prefix = match record.op {
            Op::Insert { prefix, .. } => prefix,
            _ => return,
        };
        if let Some(page) = self.pages.get_mut(&record.page)
            && page.external().len() < prefix.len()
        {
            page.set_external(prefix.to_vec());
        }
    }

    /// Notes that the page was kept, and holds it against the file's once they are of one time.
    pub(super) fn check(&mut self, number: u32) {
        let Some(memory) = self.memory.as_mut() else {
            return;
        };
        memory.clock += 1;
        memory.used.insert(number, memory.clock);
        let Some(page) = self.pages.get(&number) else {
            return;
        };
        if file_dbtime(self.db, number) != Some(page.dbtime()) {
            return;
        }
        let Some(file) = load(self.db, number) else {
            return;
        };
        // A page whose every line was counted is the file's line for line.
        let counted = !memory.whole.contains(&number) || page.len() == file.len();
        let agrees = counted
            && (0..page.len())
                .filter(|&line| page.known(line))
                .all(|line| {
                    let data = |page: &EditPage| {
                        node_data(page, line)
                            .map(|(_, value, at)| value.get(at..).map(<[u8]>::to_vec))
                    };
                    data(page) == data(&file)
                });
        if !agrees {
            memory.distrusted.insert(number);
        }
    }

    /// Over budget: the half of the pages used longest ago go.
    pub(super) fn drop_oldest(&mut self) {
        let Some(memory) = self.memory.as_mut() else {
            return;
        };
        memory.partial = true;
        let mut used: Vec<(u64, u32)> = memory.used.iter().map(|(&n, &t)| (t, n)).collect();
        used.sort_unstable();
        let half = used.len().div_ceil(2);
        for (_, number) in used.into_iter().take(half) {
            self.forget_page(number);
        }
        if self.held > self.options.max_bytes {
            self.forget_pages();
            self.macros.clear();
            for state in self.sessions.values_mut() {
                state.undo.clear();
            }
            self.held = 0;
        }
    }

    /// Keeps what a record found, unless its page is not to be believed.
    pub(super) fn note(&mut self, page: u32, at: Lgpos, change: &Applied) {
        if let Some(memory) = self.memory.as_mut()
            && !memory.distrusted.contains(&page)
            && (change.before.is_some() || change.replaced.is_some())
        {
            memory.found.push(Found {
                at,
                before: change.before.clone(),
                replaced: change.replaced.clone(),
                from: change.before_from,
            });
        }
    }
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::log::EseLogSet;
    use crate::ese::log::replay::follow_attachment;
    use crate::ese::log::replay::tst::*;
    use crate::ese::log::stream::RecordStream;

    /// What each delete or change found: the data, and whether it says where from.
    fn recall(
        name: &str,
        records: &[Vec<u8>],
        db: &EseDb,
        max_bytes: usize,
    ) -> (Recalled, bool, u64) {
        let dir = std::env::temp_dir().join(format!("esedb-memory-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (generation, bytes) in (1u32..).zip(files(records, 40)) {
            std::fs::write(dir.join(format!("log{generation:05X}.log")), bytes).unwrap();
        }
        let set = EseLogSet::discover(&dir).unwrap().remove(0);
        let logs: Vec<_> = set
            .generations()
            .iter()
            .map(|&g| set.open_log(g).unwrap())
            .collect();
        let mut nothing = |_| {};
        let mut memory = Replay::memory(db, Options { max_bytes }, &mut nothing, HashSet::new());
        // The builder names the database in the logs' headers, not in a record.
        let mut current = Some(DBID);
        let mut recalled = Vec::new();
        for record in RecordStream::new(logs) {
            let record = record.unwrap();
            follow_attachment(&record.bytes, &SIGNATURE, None, &mut current);
            for found in memory.feed(&record.bytes, record.at, current) {
                assert!(found.from.is_some() || found.before.is_none());
                recalled.extend(found.before);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
        let state = memory.memory.take().unwrap();
        (recalled, state.partial, state.distrusted.len() as u64)
    }

    type Recalled = Vec<Vec<u8>>;

    fn told(name: &str, records: &[Vec<u8>]) -> Recalled {
        recall(name, records, &database(5), 1 << 20).0
    }

    #[test]
    fn an_insert_then_a_delete_gives_the_inserted_data() {
        let records = [
            begin(),
            insert(0, 100, 3, "three"),
            on_line(32, 0, 101),
            commit(),
        ];
        assert_eq!(told("kept", &records), [data(3, "three")]);
    }

    #[test]
    fn a_delete_of_a_line_never_seen_gives_nothing() {
        let records = [
            begin(),
            insert(0, 100, 3, "three"),
            on_line(32, 1, 101),
            commit(),
        ];
        assert!(told("unseen", &records).is_empty());
    }

    #[test]
    fn a_replace_teaches_a_line_never_seen() {
        let records = [
            begin(),
            replace(3, 100, 1, 4, "four"),
            on_line(32, 3, 101),
            commit(),
        ];
        assert_eq!(told("taught", &records), [data(4, "four")]);
    }

    #[test]
    fn a_whole_page_with_another_count_than_the_files_is_distrusted() {
        let db = database(5);
        let mut nothing = |_: Event| {};
        let mut memory = Replay::memory(&db, Options::default(), &mut nothing, HashSet::new());
        // The file's page holds its two rows at dbtime 5: nine lines is not that page.
        memory.ensure(PAGE, 2, 5, 9);
        memory.counted(PAGE);
        memory.check(PAGE);
        assert_eq!(memory.learned().wrong, HashSet::from([PAGE]));
    }

    #[test]
    fn a_dbtime_step_forgets_the_page() {
        let records = [
            begin(),
            insert(0, 100, 3, "three"),
            on_line(32, 0, 200),
            commit(),
        ];
        assert!(told("step", &records).is_empty());
    }

    #[test]
    fn a_line_past_the_page_is_refused_without_panic() {
        let records = [
            begin(),
            on_line(32, u16::MAX, 100),
            insert(u16::MAX, 101, 3, "three"),
            on_line(32, 0, 102),
            commit(),
        ];
        assert!(told("far", &records).is_empty());
    }

    #[test]
    fn a_split_carries_values_to_the_new_page() {
        let delete = |page| {
            row(Rec {
                kind: 32,
                page,
                before: 9,
                after: 10,
                ..Rec::default()
            })
        };
        let mut records = two_leaves();
        records.extend([begin(), delete(101), delete(100), commit()]);
        // Lines one and two were in the file before the logs: nothing told what they held.
        assert_eq!(told("moved", &records), [data(3, "three")]);
    }

    #[test]
    fn a_split_that_cannot_be_followed_forgets_its_pages() {
        let mut records = two_leaves();
        // The leaf split says it had more lines than it did.
        let leaf = records.iter().rposition(|r| r[0] == 62).unwrap();
        records[leaf][74] = 9;
        records.extend([begin(), on_line_of(100, 9, 0), commit()]);
        assert!(told("lost", &records).is_empty());
    }

    fn on_line_of(page: u32, before: u64, line: u16) -> Vec<u8> {
        row(Rec {
            kind: 32,
            page,
            before,
            after: before + 1,
            line,
            ..Rec::default()
        })
    }

    #[test]
    fn nothing_is_carried_across_a_detach() {
        let mut detach = vec![0u8; 8];
        detach[0] = 16;
        detach[3] = DBID;
        let records = [
            begin(),
            insert(0, 100, 3, "three"),
            commit(),
            detach,
            begin(),
            on_line(32, 0, 101),
            commit(),
        ];
        assert!(told("detach", &records).is_empty());
    }

    #[test]
    fn past_the_budget_pages_are_forgotten_and_said() {
        let records = [
            begin(),
            insert(0, 100, 3, "three"),
            on_line_of(50, 100, 0),
            on_line_of(51, 100, 0),
            on_line(32, 0, 101),
            commit(),
        ];
        let (told, partial, _) = recall("budget", &records, &database(5), 2 * PAGE_BYTES);
        assert!(told.is_empty() && partial);
    }

    const PAGE_BYTES: usize = crate::fixtures::PAGE_SIZE;

    #[test]
    fn a_page_that_disagrees_with_the_file_gives_nothing() {
        // The logs say line 0 holds "seven" at the dbtime of the file's page, which has "one".
        let records = [
            begin(),
            insert(0, 4, 7, "seven"),
            on_line(32, 0, 5),
            commit(),
        ];
        let (told, _, wrong) = recall("disagrees", &records, &database(5), 1 << 20);
        assert_eq!((told.len(), wrong), (0, 1));
    }
}
