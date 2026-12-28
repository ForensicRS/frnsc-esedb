//! What each scenario does to its databases. Data comes from fixed rules, so two runs do the
//! same operations.
//!
//! Every scenario first creates its schema and shuts the engine down cleanly, so that recovery
//! starts from a known state. It then works in two rounds, with a pause between them where a
//! live copy takes the database, and leaves the engine running.

use windows_sys::Win32::Storage::Jet as j;

use crate::jet::{Engine, Table};

pub const NAMES: &[&str] = &[
    "rows",
    "values",
    "structure",
    "open",
    "two",
    "space",
    "emptied",
    "longlog",
    "large",
    "inplace",
    "inplace-large",
    "circular",
];

/// Bytes that do not compress, from a fixed rule.
fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2_654_435_761) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 8) as u8
        })
        .collect()
}

fn text(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Calls `each` for `range`, committing every `batch` items.
fn batched(engine: &Engine, range: std::ops::Range<u32>, batch: u32, mut each: impl FnMut(u32)) {
    engine.begin();
    for (done, i) in range.enumerate() {
        each(i);
        if (done as u32 + 1) % batch == 0 {
            engine.commit();
            engine.begin();
        }
    }
    engine.commit();
}

/// Visits every row, committing every `batch` rows.
fn each_row(engine: &Engine, table: &Table, batch: u32, mut each: impl FnMut(u32)) {
    engine.begin();
    let mut more = table.first();
    let mut index = 0;
    while more {
        each(index);
        index += 1;
        if index % batch == 0 {
            engine.commit();
            engine.begin();
        }
        more = table.step(1);
    }
    engine.commit();
}

/// The columns of the plain table.
#[derive(Clone, Copy)]
struct Plain {
    id: u32,
    name: u32,
    number: u32,
    hits: u32,
    total: u32,
}

fn create_plain(engine: &Engine, database: u32, name: &str) -> Plain {
    let table = engine.create_table(database, name);
    let fixed = j::JET_bitColumnFixed;
    let escrow = fixed | j::JET_bitColumnEscrowUpdate;
    let plain = Plain {
        id: table.add_column("id", j::JET_coltypLong, fixed, None),
        hits: table.add_column("hits", j::JET_coltypLong, escrow, Some(&[0; 4])),
        total: table.add_column("total", j::JET_coltypLongLong, escrow, Some(&[0; 8])),
        number: table.add_column("number", j::JET_coltypLongLong, fixed, None),
        name: table.add_column("name", j::JET_coltypText, 0, None),
    };
    table.add_index("pk", &["+id"], true, true);
    // A table with an open cursor cannot be dropped.
    table.close();
    plain
}

fn insert_plain(table: &Table, c: Plain, i: u32) {
    table.insert();
    table.set(c.id, &i.to_le_bytes());
    table.set(c.number, &(u64::from(i) * 1_000_003).to_le_bytes());
    table.set(
        c.name,
        &text(&format!("row {i} {}", "x".repeat(i as usize % 40))),
    );
    table.save();
}

/// Inserts, replacements, in-place changes, deletions and escrow updates.
fn plain_work(engine: &Engine, database: u32, name: &str, c: Plain, round: u32) {
    let table = engine.open_table(database, name);
    let first = 200 + (round - 1) * 100;
    batched(engine, first..first + 100, 20, |i| {
        insert_plain(&table, c, i)
    });
    each_row(engine, &table, 25, |i| match (i + round) % 9 {
        // A longer value: the row is replaced.
        0 => {
            table.replace();
            table.set(
                c.name,
                &text(&format!("renamed in round {round}: {}", "y".repeat(60))),
            );
            table.save();
        }
        // A few bytes of a fixed column: the engine logs only the difference.
        1 => {
            table.replace();
            table.set(c.number, &u64::from(i + round).to_le_bytes());
            table.save();
        }
        2 => table.delete(),
        3 => table.escrow(c.hits, &1i32.to_le_bytes()),
        4 => table.escrow(c.total, &(1i64 << 33).to_le_bytes()),
        _ => {}
    });
}

fn rows(dir: &str, page_size: u32, pause: &mut dyn FnMut()) -> Engine {
    let path = format!("{dir}db.edb");
    let engine = Engine::start(dir, page_size);
    let database = engine.create_database(&path);
    let columns = create_plain(&engine, database, "rows");
    let table = engine.open_table(database, "rows");
    batched(&engine, 0..200, 50, |i| insert_plain(&table, columns, i));
    engine.close();

    let engine = Engine::start(dir, page_size);
    let database = engine.open_database(&path);
    plain_work(&engine, database, "rows", columns, 1);
    pause();
    plain_work(&engine, database, "rows", columns, 2);
    engine
}

#[derive(Clone, Copy)]
struct Wide {
    id: u32,
    text: u32,
    blob: u32,
    many: u32,
    bytes: u32,
}

fn create_wide(engine: &Engine, database: u32) -> Wide {
    let table = engine.create_table(database, "wide");
    let tagged = j::JET_bitColumnTagged;
    let wide = Wide {
        id: table.add_column("id", j::JET_coltypLong, j::JET_bitColumnFixed, None),
        bytes: table.add_column("bytes", j::JET_coltypBinary, 0, None),
        text: table.add_column("text", j::JET_coltypLongText, tagged, None),
        blob: table.add_column("blob", j::JET_coltypLongBinary, tagged, None),
        many: table.add_column(
            "many",
            j::JET_coltypLong,
            tagged | j::JET_bitColumnMultiValued,
            None,
        ),
    };
    table.add_index("pk", &["+id"], true, true);
    wide
}

fn insert_wide(table: &Table, c: Wide, i: u32) {
    table.insert();
    table.set(c.id, &i.to_le_bytes());
    table.set(c.bytes, &noise(i, i as usize % 200));
    table.set(c.text, &text(&"compressible ".repeat(1 + i as usize % 30)));
    let blob = match i % 4 {
        0 => noise(i, 100),
        1 => noise(i, 3_000),
        2 => noise(i, 40_000),
        _ => b"abc".repeat(5_000),
    };
    let grbit = if i % 4 == 1 {
        j::JET_bitSetSeparateLV
    } else {
        0
    };
    table.set_at(c.blob, &blob, 1, grbit);
    for value in 0..i % 5 {
        table.set_at(c.many, &value.to_le_bytes(), 0, 0);
    }
    table.save();
}

fn wide_work(engine: &Engine, database: u32, c: Wide, round: u32) {
    let table = engine.open_table(database, "wide");
    let first = 40 * round;
    batched(engine, first..first + 40, 8, |i| insert_wide(&table, c, i));
    each_row(engine, &table, 8, |i| {
        let kind = (i + round) % 7;
        if kind == 2 {
            table.delete();
            return;
        }
        if kind > 4 {
            return;
        }
        table.replace();
        match kind {
            0 => table.set_at(c.blob, &noise(i + round, 700), 1, j::JET_bitSetAppendLV),
            1 => table.overwrite(c.blob, &noise(round, 16), 10),
            3 => table.set_at(c.blob, &noise(i + 9, 9_000), 1, 0),
            _ => table.set_at(c.many, &(100 + round).to_le_bytes(), 0, 0),
        }
        table.save();
    });
}

fn values(dir: &str, page_size: u32, pause: &mut dyn FnMut()) -> Engine {
    let path = format!("{dir}db.edb");
    let engine = Engine::start(dir, page_size);
    let database = engine.create_database(&path);
    let columns = create_wide(&engine, database);
    let table = engine.open_table(database, "wide");
    batched(&engine, 0..40, 8, |i| insert_wide(&table, columns, i));
    engine.close();

    let engine = Engine::start(dir, page_size);
    let database = engine.open_database(&path);
    wide_work(&engine, database, columns, 1);
    pause();
    wide_work(&engine, database, columns, 2);
    engine
}

#[derive(Clone, Copy)]
struct Indexed {
    id: u32,
    name: u32,
    number: u32,
}

fn insert_indexed(table: &Table, c: Indexed, i: u32) {
    // Scattered over the key space, so that pages split in the middle as well as at the end.
    let id = i.wrapping_mul(7_919) % 100_003;
    table.insert();
    table.set(c.id, &id.to_le_bytes());
    table.set(c.number, &i.to_le_bytes());
    table.set(
        c.name,
        &text(&format!(
            "{:08x} {}",
            id.wrapping_mul(2_654_435_761),
            "n".repeat(60)
        )),
    );
    table.save();
}

/// Splits, merges, secondary indexes, and tables and indexes made while logging.
fn structure(dir: &str, pause: &mut dyn FnMut()) -> Engine {
    let path = format!("{dir}db.edb");
    let engine = Engine::start(dir, 4096);
    let database = engine.create_database(&path);
    let table = engine.create_table(database, "indexed");
    let fixed = j::JET_bitColumnFixed;
    let c = Indexed {
        id: table.add_column("id", j::JET_coltypLong, fixed, None),
        number: table.add_column("number", j::JET_coltypLong, fixed, None),
        name: table.add_column("name", j::JET_coltypText, 0, None),
    };
    table.add_index("pk", &["+id"], true, true);
    table.add_index("by_name", &["+name"], false, false);
    batched(&engine, 0..2_000, 200, |i| insert_indexed(&table, c, i));
    engine.close();

    let engine = Engine::start(dir, 4096);
    let database = engine.open_database(&path);
    let table = engine.open_table(database, "indexed");
    batched(&engine, 2_000..12_000, 200, |i| {
        insert_indexed(&table, c, i)
    });
    // Whole runs of neighbouring keys go, so that pages empty and merge.
    each_row(&engine, &table, 200, |i| {
        if (i / 500) % 3 != 0 {
            table.delete();
        }
    });
    let late = create_plain(&engine, database, "made_later");
    let made = engine.open_table(database, "made_later");
    batched(&engine, 0..500, 100, |i| insert_plain(&made, late, i));
    std::thread::sleep(std::time::Duration::from_secs(3));
    pause();
    table.add_index("by_number", &["-number"], true, false);
    batched(&engine, 12_000..15_000, 200, |i| {
        insert_indexed(&table, c, i)
    });
    each_row(&engine, &made, 100, |i| {
        if i < 400 {
            made.delete();
        }
    });
    std::thread::sleep(std::time::Duration::from_secs(3));
    engine
}

/// A committed transaction, a rolled back one, and one still open when the engine is left.
fn open(dir: &str, pause: &mut dyn FnMut()) -> Engine {
    let path = format!("{dir}db.edb");
    let engine = Engine::start(dir, 4096);
    let database = engine.create_database(&path);
    let c = create_plain(&engine, database, "rows");
    create_plain(&engine, database, "other");
    let table = engine.open_table(database, "rows");
    batched(&engine, 0..200, 50, |i| insert_plain(&table, c, i));
    engine.close();

    let engine = Engine::start(dir, 4096);
    let database = engine.open_database(&path);
    let table = engine.open_table(database, "rows");
    plain_work(&engine, database, "rows", c, 1);

    engine.begin();
    for i in 1_000..1_400 {
        insert_plain(&table, c, i);
    }
    let mut more = table.first();
    while more {
        table.delete();
        more = table.step(5);
    }
    engine.rollback();
    pause();

    // Left open: the second session's commit writes these records out without ending them.
    engine.begin();
    for i in 2_000..2_300 {
        insert_plain(&table, c, i);
    }
    let mut more = table.first();
    while more {
        table.replace();
        table.set(c.name, &text("never committed"));
        table.save();
        more = table.step(7);
    }
    let second = engine.session();
    let same = second.open_database(&path);
    let other = second.open_table(same, "other");
    batched(&second, 0..50, 10, |i| insert_plain(&other, c, i));
    // Neither the open transaction nor the cursors are ever closed.
    std::mem::forget(second);
    engine
}

/// Two databases in one log set, the second created after logging started.
fn two(dir: &str, pause: &mut dyn FnMut()) -> Engine {
    let first = format!("{dir}db.edb");
    let engine = Engine::start(dir, 4096);
    let database = engine.create_database(&first);
    let c = create_plain(&engine, database, "rows");
    let table = engine.open_table(database, "rows");
    batched(&engine, 0..200, 50, |i| insert_plain(&table, c, i));
    engine.close();

    let engine = Engine::start(dir, 4096);
    let database = engine.open_database(&first);
    plain_work(&engine, database, "rows", c, 1);
    let second = engine.create_database(&format!("{dir}db2.edb"));
    let other = create_plain(&engine, second, "rows");
    let table = engine.open_table(second, "rows");
    batched(&engine, 0..300, 50, |i| insert_plain(&table, other, i));
    pause();
    plain_work(&engine, database, "rows", c, 2);
    plain_work(&engine, second, "rows", other, 2);
    engine
}

/// Growth, and dropped tables whose space is used again.
fn space(dir: &str, pause: &mut dyn FnMut()) -> Engine {
    let path = format!("{dir}db.edb");
    let engine = Engine::start(dir, 4096);
    let database = engine.create_database(&path);
    create_plain(&engine, database, "rows");
    engine.close();

    let engine = Engine::start(dir, 4096);
    let database = engine.open_database(&path);
    for round in 0..4 {
        let name = format!("temporary{round}");
        let c = create_plain(&engine, database, &name);
        let table = engine.open_table(database, &name);
        batched(&engine, 0..1_500, 100, |i| insert_plain(&table, c, i));
        table.close();
        if round % 2 == 0 {
            // Every cursor on a table has to be closed before it can be dropped.
            engine.delete_table(database, &name);
        }
        if round == 1 {
            pause();
        }
    }
    // Makes the file longer than its tables need.
    engine.resize(database, 2_000);
    std::thread::sleep(std::time::Duration::from_secs(3));
    engine
}

/// A table of many pages, and its index, lose every row: the last page to empty takes the
/// whole tree with it.
fn emptied(dir: &str, pause: &mut dyn FnMut()) -> Engine {
    let path = format!("{dir}db.edb");
    let engine = Engine::start(dir, 4096);
    let database = engine.create_database(&path);
    // Trees of two leaves and of many, emptied from either end.
    let sizes = [("two", 90), ("few", 200), ("many", 600), ("back", 200)];
    let columns: Vec<Plain> = sizes
        .iter()
        .map(|&(name, rows)| {
            let c = create_plain(&engine, database, name);
            let table = engine.open_table(database, name);
            batched(&engine, 0..rows, 100, |i| insert_plain(&table, c, i));
            table.close();
            c
        })
        .collect();
    engine.close();

    let engine = Engine::start(dir, 4096);
    let database = engine.open_database(&path);
    for &(name, _) in &sizes {
        let table = engine.open_table(database, name);
        if name == "back" {
            engine.begin();
            let mut more = table.last();
            while more {
                table.delete();
                more = table.step(-1);
            }
            engine.commit();
        } else {
            each_row(&engine, &table, 50, |_| table.delete());
        }
        table.close();
        // The pages are cleaned up behind the deletes.
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    pause();
    for (&(name, _), c) in sizes.iter().zip(columns) {
        let table = engine.open_table(database, name);
        batched(&engine, 1_000..1_020, 10, |i| insert_plain(&table, c, i));
    }
    std::thread::sleep(std::time::Duration::from_secs(3));
    engine
}

/// Enough work for several log generations.
fn longlog(dir: &str, pause: &mut dyn FnMut()) -> Engine {
    let path = format!("{dir}db.edb");
    let engine = Engine::start(dir, 4096);
    let database = engine.create_database(&path);
    let c = create_wide(&engine, database);
    engine.close();

    let engine = Engine::start(dir, 4096);
    let database = engine.open_database(&path);
    let table = engine.open_table(database, "wide");
    batched(&engine, 0..400, 10, |i| insert_wide(&table, c, i));
    pause();
    batched(&engine, 400..800, 10, |i| insert_wide(&table, c, i));
    engine
}

/// Rows inserted and deleted again in waves, between work that pushes each wave's logs out of
/// the set: what is left of them is in recycled segments only. Row `i` is as `insert_plain`
/// makes it, so what is read back can be checked from its id alone.
fn circular(dir: &str, pause: &mut dyn FnMut()) -> Engine {
    let path = format!("{dir}db.edb");
    let engine = Engine::start_circular(dir, 4096);
    let database = engine.create_database(&path);
    let plain = create_plain(&engine, database, "waves");
    let wide = create_wide(&engine, database);
    engine.close();

    let engine = Engine::start_circular(dir, 4096);
    let database = engine.open_database(&path);
    let table = engine.open_table(database, "waves");
    let filler = engine.open_table(database, "wide");
    // Little filler a wave: the tail of a reused log then holds several waves.
    for wave in 0..96 {
        batched(&engine, wave * 1000..wave * 1000 + 60, 20, |i| {
            insert_plain(&table, plain, i)
        });
        each_row(&engine, &table, 20, |_| table.delete());
        batched(&engine, wave * 4..wave * 4 + 4, 2, |i| {
            insert_wide(&filler, wide, i)
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    pause();
    std::thread::sleep(std::time::Duration::from_secs(3));
    engine
}

/// Row changes that need no new page: what a replay of row records alone can do. Each operation
/// on the plain table is written to `ops.txt`, to hold a list of changes against.
///
/// The base leaves room on the pages and then fills more than a log with another database, so
/// that recovery starts after everything that built the schema.
fn inplace(dir: &str, page_size: u32, pause: &mut dyn FnMut()) -> Engine {
    let path = format!("{dir}db.edb");
    let engine = Engine::start(dir, page_size);
    let database = engine.create_database(&path);
    let c = create_plain(&engine, database, "rows");
    let table = engine.open_table(database, "rows");
    batched(&engine, 0..200, 50, |i| insert_plain(&table, c, i));
    each_row(&engine, &table, 50, |i| {
        if i % 4 == 3 {
            table.delete();
        }
    });
    let w = create_wide(&engine, database);
    let long = engine.open_table(database, "wide");
    batched(&engine, 0..12, 4, |i| insert_wide(&long, w, i));
    let fill_path = format!("{dir}fill.edb");
    let fill = engine.create_database(&fill_path);
    let f = create_wide(&engine, fill);
    let filler = engine.open_table(fill, "wide");
    batched(&engine, 0..200, 10, |i| insert_wide(&filler, f, i));
    filler.close();
    engine.detach(fill, &fill_path);
    engine.close();
    let _ = std::fs::remove_file(&fill_path);

    let engine = Engine::start(dir, page_size);
    let database = engine.open_database(&path);
    let mut ops = String::new();
    inplace_round(&engine, database, c, w, 1, &mut ops);
    pause();
    inplace_round(&engine, database, c, w, 2, &mut ops);
    if let Err(error) = std::fs::write(format!("{dir}ops.txt"), ops) {
        eprintln!("ops.txt: {error}");
        std::process::exit(1);
    }
    engine
}

fn inplace_round(engine: &Engine, database: u32, c: Plain, w: Wide, round: u32, ops: &mut String) {
    let table = engine.open_table(database, "rows");
    let first = 200 + (round - 1) * 6;
    batched(engine, first..first + 6, 3, |i| {
        insert_plain(&table, c, i);
        ops.push_str(&format!("insert {i}\n"));
    });
    each_row(engine, &table, 10, |index| {
        let row = table.number(c.id);
        match (index + round * 7) % 31 {
            0 => {
                table.replace();
                table.set(c.name, &text(&format!("renamed {round}")));
                table.save();
                ops.push_str(&format!("replace {row}\n"));
            }
            1 => {
                table.replace();
                table.set(c.number, &u64::from(index + round).to_le_bytes());
                table.save();
                ops.push_str(&format!("replace {row}\n"));
            }
            2 => {
                table.delete();
                ops.push_str(&format!("delete {row}\n"));
            }
            3 => {
                table.escrow(c.hits, &1i32.to_le_bytes());
                ops.push_str(&format!("escrow {row}\n"));
            }
            4 => {
                table.escrow(c.total, &(1i64 << 33).to_le_bytes());
                ops.push_str(&format!("escrow {row}\n"));
            }
            _ => {}
        }
    });

    // The same row changed several times: only a list of changes keeps the values between.
    for step in 0..3 {
        engine.begin();
        table.first();
        table.replace();
        table.set(c.number, &u64::from(round * 100 + step).to_le_bytes());
        table.save();
        engine.commit();
        ops.push_str("replace 0\n");
    }

    // Undone before it commits: it never happened to the database.
    engine.begin();
    let gone = 900 + round;
    insert_plain(&table, c, gone);
    table.first();
    table.replace();
    table.set(c.name, &text("rolled back"));
    table.save();
    table.step(1);
    table.delete();
    table.step(1);
    table.escrow(c.hits, &5i32.to_le_bytes());
    engine.rollback();
    ops.push_str(&format!("rollback insert {gone}\n"));
    table.close();

    let long = engine.open_table(database, "wide");
    engine.begin();
    long.first();
    long.replace();
    long.overwrite(w.blob, &noise(round, 8), 4);
    long.save();
    long.step(1);
    long.replace();
    long.set_at(w.blob, &noise(round, 40), 1, j::JET_bitSetAppendLV);
    long.save();
    engine.commit();
    long.close();
}

/// Runs `name` in `dir` and hands back the engine still running, or `None` for an unknown name.
pub fn run(name: &str, dir: &str, pause: &mut dyn FnMut()) -> Option<Engine> {
    Some(match name {
        "rows" => rows(dir, 4096, pause),
        "values" => values(dir, 4096, pause),
        "structure" => structure(dir, pause),
        "open" => open(dir, pause),
        "two" => two(dir, pause),
        "space" => space(dir, pause),
        "emptied" => emptied(dir, pause),
        "longlog" => longlog(dir, pause),
        // Large pages keep their tag flags in the data.
        "large" => values(dir, 32_768, pause),
        "inplace" => inplace(dir, 4096, pause),
        "inplace-large" => inplace(dir, 32_768, pause),
        "circular" => circular(dir, pause),
        _ => return None,
    })
}
