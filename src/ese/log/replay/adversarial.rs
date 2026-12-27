//! Logs built to make the memory and the older-log reading say something that is not so.

use super::history::{Fate, history};
use super::tst::*;
use super::*;
use crate::ese::log::EseLogSet;
use std::collections::HashSet;

type Told = Vec<(Option<Vec<u8>>, Option<Lgpos>)>;
fn pos(n: usize) -> Lgpos {
    Lgpos {
        generation: 9,
        sector: 1,
        byte: n as u16,
    }
}
fn tell(records: &[Vec<u8>], distrusted: &[u32]) -> Told {
    let db = database(5);
    let mut nothing = |_: Event| {};
    let mut m = Replay::memory(
        &db,
        Options { max_bytes: 1 << 20 },
        &mut nothing,
        distrusted.iter().copied().collect::<HashSet<u32>>(),
    );
    let mut out = Vec::new();
    for (n, r) in records.iter().enumerate() {
        for f in m.feed(r, pos(n), Some(DBID)) {
            out.push((f.before, f.from));
        }
    }
    out
}
fn on(mut r: Vec<u8>, page: u32) -> Vec<u8> {
    r[4..8].copy_from_slice(&page.to_le_bytes());
    r
}
fn full(
    page: u32,
    before: u64,
    after: u64,
    kind: u8,
    left: (u32, u64),
    right: (u32, u64),
    from: u16,
) -> Vec<Vec<u8>> {
    vec![
        macro_mark(11, after),
        merge(Merge {
            page,
            dbtimes: (before, after),
            flags: 4,
            kind,
            left,
            right,
            lines_from: from,
            ..Merge::default()
        }),
        macro_mark(12, after),
    ]
}

#[test]
fn a_rightward_merge_from_a_page_never_seen_gives_nothing() {
    let mut r = vec![begin(), on(insert(0, 20, 9, "right"), 101)];
    r.extend(full(100, 8, 30, 2, (0, 0), (101, 21), 0));
    r.push(on(on_line(32, 0, 30), 101));
    // Line 0 of 101 is now whatever 100 held.
    assert_eq!(tell(&r, &[]), []);
}
#[test]
fn a_rightward_merge_from_a_page_partly_known_gives_nothing() {
    let mut r = vec![
        begin(),
        on(insert(0, 20, 9, "right"), 101),
        on(insert(0, 8, 1, "first"), 100),
    ];
    r.extend(full(100, 9, 30, 2, (0, 0), (101, 21), 0));
    // 100 held "first" and lines nobody told of: line 1 of 101 is the second of them.
    r.push(on(on_line(32, 1, 30), 101));
    assert_eq!(tell(&r, &[]), []);
}
#[test]
fn a_leftward_merge_counts_every_line_it_moves() {
    let mut r = two_leaves();
    r.extend([
        begin(),
        on(insert(0, 8, 5, "a"), 102),
        on(insert(0, 8, 6, "b"), 103),
    ]);
    // 102 has two lines, the logs told of one. 101 (whole, two lines) has four after this.
    r.extend(full(102, 9, 30, 5, (101, 9), (0, 0), 1));
    // 103's one line lands on line 4.
    r.extend(full(103, 9, 40, 5, (101, 30), (0, 0), 0));
    r.push(on(on_line(32, 3, 40), 101));
    assert_eq!(tell(&r, &[]), []);
}
#[test]
fn undo_data_does_not_survive_an_attach() {
    let mut attach = vec![0u8; 60];
    attach[0] = 15;
    attach[3] = DBID;
    attach[16..44].copy_from_slice(&SIGNATURE);
    let key = |id: u8| [0x7F, id];
    let r = [
        begin(),
        insert(0, 100, 3, "oldrow"),
        replace(0, 101, 7, 3, "changed"),
        attach,
        begin(),
        on(insert(0, 200, 4, "newrow"), 60),
        on(replace(0, 201, 7, 4, "newer"), 60),
        on(undo(0, 202, 7, 2, &key(4)), 60),
        on(on_line(32, 0, 203), 60),
    ];
    let last = tell(&r, &[]).pop().unwrap().0;
    assert!(
        last.is_none() || last == Some(data(4, "newrow")),
        "{:?}",
        last.map(|v| String::from_utf8_lossy(&v).into_owned())
    );
}
#[test]
fn lines_split_off_a_distrusted_page_give_nothing() {
    let mut r = two_leaves();
    r.extend([begin(), on(on_line(32, 0, 9), 101)]);
    assert_eq!(tell(&r, &[100]), []);
}
#[test]
fn from_names_the_record_that_holds_the_value() {
    let r = [
        begin(),
        insert(0, 100, 3, "three"),
        versioned(32, 0, 101, 2),
        undo(0, 102, 2, 3, &[0x7F, 3]),
        on_line(32, 0, 103),
    ];
    let told = tell(&r, &[]);
    assert_eq!(told.last().unwrap().1, Some(pos(1)));
}

/// The names `replay` and `history` leave in the table, and the fates `history` gave.
type Both = (
    Result<Vec<String>, ReplayError>,
    Result<Vec<String>, ReplayError>,
    Vec<Fate>,
);

fn needing(dbtime: u64) -> EseDb {
    database_with(dbtime, |b| {
        b[296..300].copy_from_slice(&2u32.to_le_bytes());
        b[300..304].copy_from_slice(&2u32.to_le_bytes());
    })
}
fn both(name: &str, logs: Vec<Vec<u8>>, db: &EseDb) -> Both {
    let dir = std::env::temp_dir().join(format!("esedb-review-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (g, b) in (1u32..).zip(logs) {
        std::fs::write(dir.join(format!("log{g:05X}.log")), b).unwrap();
    }
    let set = EseLogSet::discover(&dir).unwrap().remove(0);
    let before = replay(db, &set, Options::default(), &mut |_| {}).map(|(d, _)| names(&d));
    let mut fates = Vec::new();
    let h = history(db, &set, Options::default(), &mut |e| fates.push(e.fate));
    let _ = std::fs::remove_dir_all(&dir);
    (before, h.replayed.map(|r| names(&r.db)), fates)
}
/// Generation 1 with its second segment damaged: what is in `records` is read, the rest is lost.
fn cut(records: &[Vec<u8>]) -> Vec<u8> {
    let mut body = words(&[1, 0, 3900]);
    body.resize(6 + 3901, 0);
    let filler = row(Rec {
        dbid: DBID + 1,
        body,
        ..Rec::default()
    });
    let mut all = records.to_vec();
    all.extend([filler.clone(), filler, commit()]);
    let mut logs = files(&all, 8);
    assert_eq!(logs.len(), 1);
    logs[0][2 * 4096 + 100] ^= 1;
    logs.remove(0)
}
#[test]
fn older_logs_cut_short_leave_the_recovered_database_alone() {
    // The file holds the committed update; its commit was in the damaged part.
    let db = needing(9);
    let logs = vec![
        cut(&[begin(), replace(0, 5, 2, 1, "one")]),
        files_from(2, &[undo_info_for(0, 2, &data(1, "stale"))]).remove(0),
    ];
    let (before, after, _) = both("same", logs, &db);
    assert_eq!(before, after);
}
#[test]
fn a_transaction_cut_by_damage_takes_no_later_fate() {
    let db = needing(5);
    let logs = vec![
        cut(&[begin(), insert(2, 100, 3, "three")]),
        files_from(2, &[begin(), on_line(32, 0, 5), commit()]).remove(0),
    ];
    let (_, _, fates) = both("fate", logs, &db);
    assert_eq!(fates, [Fate::Unknown, Fate::Committed]);
}
#[test]
fn another_table_of_the_same_name_is_not_decoded_as_it() {
    // Object 7 is named "T" by the logs; the catalog's T is another object.
    let db = database_with(9, |b| b[296..304].fill(0));
    let mut other = on(insert(0, 100, 3, "three"), 100);
    put(&mut other, 36, &[100, 7]);
    let dir = std::env::temp_dir().join(format!("esedb-review-{}-name", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("log00001.log"),
        files(&[begin(), catalog_row(1, 100, "T"), other, commit()], 8).remove(0),
    )
    .unwrap();
    let set = EseLogSet::discover(&dir).unwrap().remove(0);
    let mut seen = Vec::new();
    history(&db, &set, Options::default(), &mut |e| {
        if e.change.object == 7 {
            seen.push(e.after.is_some_and(|v| v.row.is_some()))
        }
    });
    let _ = std::fs::remove_dir_all(&dir);
    assert_ne!(db.catalog().table("T").unwrap().table_id, 7);
    assert_eq!(seen, [false]);
}
#[test]
fn the_budget_counts_the_lines_a_page_holds() {
    let db = database(5);
    let mut nothing = |_: Event| {};
    let max = 4 << 20;
    let mut m = Replay::memory(
        &db,
        Options { max_bytes: max },
        &mut nothing,
        HashSet::new(),
    );
    for page in 1000..1900 {
        m.feed(&on(on_line(32, 640, 100), page), pos(0), Some(DBID));
    }
    // Each line costs what its tag and its bytes take in memory, not only the page's size.
    assert!(m.pages.len() * 640 * 72 < 2 * max, "{}", m.pages.len());
}

/// ShutDownMark.
pub(super) fn mark() -> Vec<u8> {
    vec![23]
}

/// AttachDB of the database, saying it was last left consistent at `consistent`.
pub(super) fn attach_naming(consistent: Lgpos) -> Vec<u8> {
    let mut r = vec![0u8; 60];
    r[0] = 15;
    r[3] = DBID;
    r[8..10].copy_from_slice(&consistent.byte.to_le_bytes());
    r[10..12].copy_from_slice(&consistent.sector.to_le_bytes());
    r[12..16].copy_from_slice(&consistent.generation.to_le_bytes());
    r[16..44].copy_from_slice(&SIGNATURE);
    r
}

/// A row inserted, the records of `between`, then the row deleted: what the delete is told.
fn across(between: Vec<Vec<u8>>) -> Told {
    let mut r = vec![begin(), insert(0, 100, 3, "three"), commit()];
    r.extend(between);
    r.extend([begin(), on_line(32, 0, 101), commit()]);
    tell(&r, &[])
}

fn kept(told: &Told) -> bool {
    told.first().is_some_and(|t| t.0 == Some(data(3, "three")))
}

#[test]
fn a_restart_the_attach_record_vouches_for_keeps_what_was_learned() {
    // The mark is the fourth record: byte 3 of the test's positions.
    assert!(kept(&across(vec![mark(), attach_naming(pos(3))])));
}

#[test]
fn a_mark_that_starts_its_sector_is_named_with_no_byte() {
    // Positions of the test's records count in the byte, so the mark is put first in its
    // sector by hand: it is at byte 40, past the segment header, and named at 0.
    let db = database(5);
    let mut nothing = |_: Event| {};
    let mut m = Replay::memory(&db, Options::default(), &mut nothing, HashSet::new());
    let at = |sector: u16, byte: u16| Lgpos {
        generation: 9,
        sector,
        byte,
    };
    let records = [
        (begin(), at(1, 40)),
        (insert(0, 100, 3, "three"), at(1, 60)),
        (commit(), at(1, 90)),
        (mark(), at(2, 40)),
        (attach_naming(at(2, 0)), at(4, 616)),
        (begin(), at(5, 40)),
        (on_line(32, 0, 101), at(5, 60)),
    ];
    let found: Vec<_> = records
        .iter()
        .flat_map(|(r, at)| m.feed(r, *at, Some(DBID)))
        .collect();
    assert_eq!(found.len(), 1);
}

#[test]
fn an_attach_naming_an_earlier_shutdown_forgets() {
    // A copy put back from before: it names a consistent point older than the last mark.
    let earlier = Lgpos {
        generation: 8,
        sector: 1,
        byte: 3,
    };
    assert_eq!(across(vec![mark(), attach_naming(earlier)]), []);
}

#[test]
fn an_attach_with_no_shutdown_read_before_it_forgets() {
    assert_eq!(across(vec![attach_naming(pos(3))]), []);
}

#[test]
fn a_detach_still_forgets_whatever_the_next_attach_names() {
    let mut detach = vec![0u8; 8];
    detach[0] = 16;
    detach[3] = DBID;
    assert_eq!(across(vec![detach, mark(), attach_naming(pos(4))]), []);
}

#[test]
fn a_shutdown_vouches_for_one_attach_only() {
    let between = vec![mark(), attach_naming(pos(3)), attach_naming(pos(3))];
    assert_eq!(across(between), []);
}
