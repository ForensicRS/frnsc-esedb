# ForensicRS EseDB

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-2024-orange.svg)](https://www.rust-lang.org)
[![Status](https://img.shields.io/badge/status-work%20in%20progress-yellow.svg)]()

A fully native Rust library for forensic parsing of Microsoft ESE (Extensible Storage Engine) databases (`.mdb`/`.edb`/`.dat` files). Built from scratch with **zero C dependencies**, it runs on Windows, Linux, and macOS — enabling forensic analysis workflows across platforms without relying on platform-specific bindings.

Target Windows artifacts: **SRUM** (System Resource Usage Monitor), **UAL** (User Access Logging), **WebCache** (Internet Explorer and legacy Edge), **Windows Search** and **BITS** jobs.

Implements [`forensic-rs`](https://github.com/ForensicRS/forensic-rs)'s `ForensicDb`/`ForensicTable`/`ForensicRows` traits and `FormatFactory` (see [Framework Integration](#framework-integration) below), so any tool built on the framework can read an ESE database without knowing this crate exists — the same analyzer runs unmodified against a live file, an in-memory buffer, or a mounted evidence item.

> **Work in Progress** — This library is under active development (v0.3.0). The core parsing engine is functional and well-tested, but the API may evolve before reaching a stable 1.0 release. It will be published to [crates.io](https://crates.io) once stable.

Beyond the database file itself, `frnsc_esedb::ese::log` parses the surrounding **file set** — transaction logs (`.log`/`.jrs`), the checkpoint (`.chk`), and the flush map (`.jfm`) — and aggregates them into a log-set integrity report (`EseLogSet::report()`): which generations are present, whether the database needs log replay, and any anomalies found, each paired with the benign explanation an examiner should rule out first. `frnsc_esedb::ese::recovery` recovers rows absent from ordinary iteration — rows still addressable via a page's tag array but marked deleted, and candidates carved from a live page's unallocated slack — each citing the exact bytes it came from, and can group a table's live and recovered rows into a per-key history (`EseDb::row_history`) or export recovered rows to an opt-in JSONL sidecar. See `docs/internals.md` §11 and `examples/log_set.rs`/`examples/recover_rows.rs`/`examples/row_history.rs`.

The logs' records can be read (`ese::log::stream::RecordStream`) and surveyed against a database (`ese::log::survey`): what record types they hold and whether a strict replay could apply them. See `examples/log_survey.rs`.

### WebCache

`webcache::WebCacheParserFactory` (`windows.webcache`) reads every `WebCacheV*.dat`: one record per entry, with `webcache.kind` saying which container it came from (`history`, `daily_history`, `weekly_history`, `cache`, `cookies`, `cookie`, `download`, `dom_storage`, `compat_list`, `other`, `unknown`). `@timestamp` is the entry's last access (for a `cookie`, its last change).

* `compat_list` entries are Microsoft's lists of sites needing compatibility settings, not anything the user did. They are often most of the database.
* A daily or weekly history entry's `ModifiedTime` is the machine's **local** time: it is `webcache.modified_time_local`, without a zone, never a timestamp.
* A download's URL, saved path, temporary path, media type and referrer come from a record with no public description; one of another shape gives none of them. The bytes are kept in `webcache.response_data`.
* No record carries a cookie's value or the credentials in cached HTTP headers: those are `<not shown>`, and `esedb export` shows them.
* A container name or folder longer than 1024 characters is cut, and the record says so (`webcache.container_cut`).
* Other tables (HSTS, AppCache, blobs, dependencies) are not parsed: `esedb export` reads them.

### BITS

`windows.bits` reads `ProgramData/Microsoft/Network/Downloader/qmgr.db`: one record per transfer (URL, destination, bytes, the job's name, owner, state, times, error and notify command), one per job with no file and one per file no job names. `bits.record_state` is `current`, `deleted` (a flagged row, or a delete in the logs: a completed or cancelled job) or `log_only` (the logs show it, the database does not have it, and no delete of it is confirmed; the errors say how many deletes could not be).

* **The database lags behind the service.** A job's settings are on disk from when the service saved them. In the sample, a job that was never started had lost its description, notify command and headers, and failing jobs were saved as `queued`.
* **Keep the logs.** Jobs are often only in them.
* A deleted record does not say whether the job was completed or cancelled unless its saved state does.
* Custom HTTP headers are DPAPI-encrypted: given as bytes (`bits.custom_headers_encrypted`), not decrypted.
* Earlier progress of a transfer is not repeated as a record; `esedb history` shows it.
* Taken from one job at most 4096 files and 16 KiB of encrypted data, and from the logs at most 256 KiB as one blob: a record or an error says when something was cut.
* The blob layout is undocumented: it was taken from a Windows 11 sample and checked against what the service listed. A blob of another layout is given as bytes (`bits.blob`).
* `qmgr0.dat`/`qmgr1.dat`, of Windows before 10 1809, are not ESE and are not read.

### Active Directory

`ntds::NtdsParserFactory` (`windows.ntds`) reads `Windows/NTDS/ntds.dit`: one record per user, computer, group, trust, group policy, BitLocker recovery entry and deleted object (`ntds.record`), and one per group member link (`membership`).

**The output holds secrets.** Password hashes and other values the directory keeps encrypted are given as their stored bytes (`ntds.encrypted.*`): nothing is decrypted, but with the controller's SYSTEM hive the hashes can be, so treat the output as the database itself. BitLocker recovery passwords (`ntds.bitlocker.recovery_password`) are given as they are stored.

* Attributes are found by the names the database's own schema rows give, so numbers that differ between forests do not matter.
* `ntds.changed.<what>.{time,version,controller}`: when the password, account flags, service names, permissions and other attributes last changed, from the replication metadata. Only the last change is kept by the directory.
* A membership says when it was added and, where the forest keeps removed links, removed. A user's primary group is not a link: see `ntds.primary_group_id`.
* `last_logon_time` is this controller's own; `last_logon_replicated_time` is shared between controllers and can be two weeks old.
* `@timestamp` is when an object was created or deleted, or a member added or removed; `ntds.timestamp_from` says which.
* A link the database marks inactive (`ntds.member_deactivated_time`), as happens when one end is deleted with the Recycle Bin on, is not a current membership. Not seen in a sample.
* Rows a committed delete in the logs removed are records too (`ese.log.deleted`); `ntds.still_present` marks one the database has again or still.
* Names the schema has no row for, or numbers in two ways, are reported: what needs them is missing from the records.
* Tried on one domain controller, where account values and member links matched a second ESE reader. It has no trust, BitLocker entry or removed member: those are tested on invented data only.
* The names and places of all objects are held in memory, at most 512 MiB; past it some names are partial and an error says so.

### Windows Update history

`update_history::UpdateHistoryParserFactory` (`windows.update_history`) reads `Windows/SoftwareDistribution/DataStore/DataStore.edb`: one record per row of the history, with the update's title, id and revision, result, error code, time and who asked for it.

* It holds more than Windows' own history list shows: in the sample, 74 rows against 21 listed. The 21 matched in title, id, requester, result, error code and time.
* `update_history.result` is `succeeded` or `failed` for the two `status` values seen; any other is left as `status`.
* **An install is not told apart from an uninstall.** No column is known to say which; the sample had only installs. `update_history.flags` is given as stored.
* The history is the computer's record of what its update client did. Updates installed some other way (`wusa`, DISM) may not be in it.
* Its logs are in the `Logs` folder beside it: collect that too. Where the database's own folder also holds a set for it, the one that reaches further is read and an error names the other.
* Columns with no field of their own are given as `update_history.column.<Name>`.
* Tried on one Windows 11 machine.

### Windows Search

`search::WindowsSearchParserFactory` (`windows.search`) reads `Windows.edb`: one record per indexed item, with `search.record` saying what it is (`file`, which includes folders, `link`, `activity`, `item`, or `gathered`: seen by the indexer's crawler, with no properties read).

* `@timestamp` is an activity's start, else a link's last visit, else the item's modified time; `search.timestamp_from` says which. When the item was indexed (`search.gather_time`) is never the time.
* `file.path` comes from the item's `file:` URL. `search.path_display` is what Explorer showed, with folder names in the user's language.
* Every property with a value is in the record: those with no field of their own as `search.property.<Name>`.
* `search.summary` is text taken from the file's content. It can hold anything the file held, passwords included.
* The `local_start_time` and `local_end_time` of an activity are the machine's local time, without a zone, never a timestamp.
* `search.gather.modified_time` is the crawler's own modified time, which often differs from the file's.
* The index is a snapshot: a file may have changed or gone since it was indexed.
* A deleted record (`ese.log.deleted`) is a row the index removed, **not proof that a file was deleted**: the indexer also removes and rewrites rows of files that are still there. `search.still_indexed` marks a removed item the database still has at the same URL. A removed row of the crawler that was renamed, moved or whose id went to another item is a record of its own, so names that are gone show.
* `search.gather.partial_path` marks a path with a part missing (`path_cut`: one longer than 4096 characters).
* Only `Windows.edb` is read. Windows 11's `Windows.db` is SQLite. The obfuscated values of Windows 7 databases are not decoded.

### Reading a dirty database as recovered

`ese::log::replay` applies a log set to pages held in memory; the database and its logs are only read. Changes of transactions the logs end inside of are undone, as Windows recovery does. A log set that cannot be replayed is refused with the reason, never applied in part.

```sh
esedb export <db> <table> --logs <dir> [--remnants]  # rows as recovery would leave them
esedb history <db> [<table>] --logs <dir>            # every logged change, before and after
esedb row <db> <table> <col>=<value> --logs <dir>    # every state of one row
```

(`cargo install --features json`.) Each row lists in `not_read` the columns that could not be read, or not whole; a NULL in any other column of a current row is the stored one. Each row says which image it is from (`file` or `replayed`) and whether the replay changed its page. A flagged entry that only an uncommitted insert left is `never_committed`, not a deleted row. A table the logs drop still gives the file's rows, as `file_only`. Where a log is damaged or missing the replay is refused, later logs are still listed, and `stopped_at` says where reading stopped. Changes are listed from the oldest log there is, not only from where recovery starts; `before_attach` marks those logged before the database was last attached. Where the database no longer holds what a delete or update changed, the value is taken from the earlier record that logged it, and `before_from` says which; where the logs never said, there is no value. What the logs said is dropped at a gap and when the database is attached or detached, except across a clean restart where the attach record itself names the shutdown these logs hold. A page on which the logs and the file disagree gives none (`distrusted_pages` in the summary), and `values_partial` says the budget made the replay forget some. The replay budget, the most changed pages held, is 256 MiB; `--replay-budget <MiB>` raises it for a set that is refused for it or whose values are partial. Reading for history holds up to about four times the budget. After those come the changes only recycled segments hold (`carved`): what reused log files, the `tmp` log and the `.jrs` reserves still carry of generations that are gone. They are history only, never records or recovered rows. A segment does not say which log set it was of, so each is labelled `database_match: "unverified"`, taken only for a database id and a tree this database has, and given as hex when its data does not parse against the table; changes to long values are hex, marked `long_value`. A record found in two copies of its segment is listed once, as the copy that says how it ended has it, and twice if the copies end it differently. A change made in a transaction carries `transaction` (session, number and `run`): the number counts within that run of segments only, so it is not comparable with another run's or with the replayed logs'. Its `fate` is known only when the transaction ends in the same run of segments; a run ends at a segment that cannot be read whole (`unreadable_segments`) or that was written before the one ahead of it. A file whose header names another log set is left out, and with it the reserve files (`other_set_files`), as are a database id the run itself gives to another database, and tables the catalog no longer has. Each history line carries a `fate`: `committed`, `rolled_back`, `unfinished`, `given_up`, `no_transaction` or `unknown`. From Rust: `replay::history::history` and `remnants::scan_replayed`.

The `srum`, `ual`, `webcache`, `search`, `bits`, `ntds` and `update_history` parsers read a database that was not shut down cleanly through the logs beside it. Their records are what recovery would leave, marked `Recovery::LogReplayed` on changed pages, plus the rows a committed delete removed (`ese.log.deleted`). A delete record in a log holds no values: they come from the page the replay deletes from, or from an earlier record that logged them (`ese.log.values_from`). Logs beside a database that was shut down cleanly are read for their deletes too. A removed row is a record only when the logs are shown to have left this database as it is: nothing unseen since the delete (`ese.log.before_attach` marks one from before the last attachment), no page disagreeing with the file, and for a clean database logs that mark where its header says it was last closed. An id the logs give two meanings names nothing in these records. Deletes that are left out are counted in error items, and `esedb history` lists them. Where the logs cannot be replayed, the records are the file's and say why.

## Installation

The library is not yet published to crates.io. Add it as a git dependency in your `Cargo.toml`:

```toml
[dependencies]
frnsc-esedb = { git = "https://github.com/ForensicRS/frnsc-esedb" }
```

The only runtime dependency is [`forensic-rs`](https://crates.io/crates/forensic-rs) (v0.14), which provides shared forensic types (`ForensicError`, `ForensicTimestamp`, the `ForensicDb`/`FormatFactory` traits, etc.).

## Quick Start

### List tables and columns

```rust
use frnsc_esedb::EseDb;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = EseDb::open("path/to/database.mdb")?;

    // Inspect the database header
    println!("Format: {:?}", db.header().fingerprint());
    println!("State:  {:?}", db.header().state());
    println!("Page size: {} bytes", db.header().page_size);

    // Enumerate all tables and their columns
    for name in db.table_names() {
        let table = db.table(name)?;
        println!("── {} ({} columns) ──", name, table.columns().len());
        for col in table.columns() {
            println!("  {:>4}  {:20} {:?}", col.id, col.name, col.col_type);
        }
    }
    Ok(())
}
```

### Read rows with typed accessors

```rust
use frnsc_esedb::EseDb;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = EseDb::open("path/to/ual.mdb")?;
    let table = db.table("CLIENTS")?;

    for (i, row) in table.iter_rows().enumerate() {
        let user     = row.get_str("AuthenticatedUserName").unwrap_or_default();
        let addr     = row.get_str("Address").unwrap_or_default();
        let accesses = row.get_i64("TotalAccesses").unwrap_or(0);
        let inserted = row.get_datetime("InsertDate")
            .map(|ts| format!("{:04}-{:02}-{:02}", ts.year(), ts.month(), ts.day()))
            .unwrap_or_else(|| "-".into());

        println!("[{i}] user={user} addr={addr} accesses={accesses} inserted={inserted}");
    }
    Ok(())
}
```

### SRUM

```rust
use frnsc_esedb::srum::SrumDatabase;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = SrumDatabase::open(r"C:\Windows\System32\sru\SRUDB.dat")?;

    for record in db.app_resource_usage()? {
        if let Some(app) = db.index.resolve_app(record.app_id) {
            println!("{}: cpu_fg={:?}", app.name(), record.foreground_cycle_time);
        }
    }

    // Cross-table timeline, sorted by timestamp:
    for event in db.timeline().with_all().sorted()? {
        println!("{:?} app_id={:?}", event.timestamp(), event.app_id());
    }
    Ok(())
}
```

> See the [`examples/`](examples/) directory for runnable versions of these snippets.

## Command line

```sh
cargo install frnsc-esedb --features json

esedb tables SRUDB.dat                       # every table, with row and remnant counts
esedb export SRUDB.dat <table> --remnants    # current rows, then remnants
esedb row SRUDB.dat <table> AutoIncId=42     # every state of one row
```

The output is JSON lines. Each record has a `state` (`current`, `flagged_deleted`, `carved`) and,
for remnants, a `relation` to the current row of its key (`none_current`, `same`, `differs`,
`partly_compared`, `not_compared`) and `not_read`, the columns that were not read. A `carved`
record was found by its shape alone and can be a false match. The last line is a summary.

Only pages still linked into a table are searched: freed pages and secondary indexes are not. A
database that was not cleanly shut down is read as it is on disk, without its transaction logs. A
table's long values are held in memory while it is scanned, so memory grows with them on databases
such as Windows Search. A remnant is compared with at most 64 current rows of its key, and the
current keys are indexed up to 64 MiB: past either, `not_compared` replaces `differs` and
`none_current`.

## Framework integration

`EseDb` implements three `forensic-rs` traits, so it plugs directly into a triage pipeline or any tool written against the framework rather than against this crate:

- **`ForensicDb` / `ForensicTable` / `ForensicRows`** (`forensic_rs::traits::db`) — the unified database-access trait. `db.list_tables()`, `db.table(name)?.iter_rows()?`, and `row.read_ref(i)` work exactly as they would for any other `ForensicDb` implementor (e.g. a SQLite backend).
- **`RecoverRows`** (`forensic_rs::traits::db`) — `db.as_recovery()` always returns `Some(self)`; `recovered_rows(table)`/`slack_rows(table)` return an ordinary `ForensicRows` cursor whose rows report `allocated() == false` and a real `recovery()`/`locus()`, so recovered rows are reachable without knowing `EseDb`'s concrete type.
- **`FormatFactory`** ([`EseFormatFactory`], `forensic_rs::traits::format`) — content-sniffs a file (checking the ESE magic signature and a sanity-checked header) and mounts it as `Mounted::Database`, without the caller needing to know in advance that a given file is an ESE database. Small files are slurped into memory for zero-copy page access; files larger than the resolver's in-memory budget stream pages on demand instead. [`EseLogSetFactory`] is a second, independent `FormatFactory` over the same file, yielding `Mounted::FileSet` — the database's transaction logs, checkpoint, flush map, and reserved logs grouped by filename shape.

## API Overview

All key types are re-exported at the crate root:

```rust
use frnsc_esedb::{EseDb, Table, Row, RowIter, ColumnDef, ColumnType, ColumnValue, OwnedColumnValue, EseFormatFactory, EseLogSetFactory};
```

### `EseDb` — Database Handle

| Method | Description |
|--------|-------------|
| `open(path)` | Open an ESE database from disk |
| `from_bytes(data)` | Parse from an in-memory byte buffer |
| `from_virtual_file(file)` | Parse from a `forensic_rs::traits::vfs::VirtualFile` |
| `table(name)` | Get a table by name (case-insensitive); `ForensicResult<Table<'_>>` |
| `rows(name)` | Row cursor for a table, without an intermediate `Table` handle |
| `table_names()` | List all user table names |
| `header()` | Access the parsed file header (format, state, page size) |
| `catalog()` | Access the parsed MSysObjects catalog |

### `Table` — Table Handle

| Method | Description |
|--------|-------------|
| `name()` | Table name |
| `columns()` | Column definitions (`&[ColumnDef]`) |
| `iter_rows()` | Iterate all rows as `RowIter` |

### `Row` — Decoded Table Row

Column lookups are **case-insensitive**. The `get()` method returns `Option<&OwnedColumnValue>`, and typed accessors provide convenient direct access:

| Accessor | Returns | Matches column types |
|----------|---------|---------------------|
| `get(name)` | `Option<&OwnedColumnValue>` | Any |
| `get_str(name)` | `Option<String>` | Text, LongText |
| `get_i64(name)` | `Option<i64>` | All integer types |
| `get_f64(name)` | `Option<f64>` | IEEESingle, IEEEDouble |
| `get_bytes(name)` | `Option<&[u8]>` | Binary, LongBinary |
| `get_bool(name)` | `Option<bool>` | Bit |
| `get_datetime(name)` | `Option<ForensicTimestamp>` | DateTime |
| `get_guid(name)` | `Option<[u8; 16]>` | GUID |

Additional methods: `len()`, `is_empty()`, `iter()`, `get_by_index(i)`, `column_name(i)`.

### `ColumnDef` — Column Metadata

Each column exposes: `id` (u16), `col_type` (`ColumnType`), `name` (String), `flags` (u32), `codepage` (u32).
Helpers: `is_fixed()`, `is_variable()`, `is_tagged()`.

### `OwnedColumnValue` / `ColumnValue`

Enum with 17 variants matching all ESE column types. `OwnedColumnValue` owns its data (for long-lived `Row` structs); `ColumnValue` borrows from page buffers. Both implement `Display` for human-readable output.

Conversion methods on `OwnedColumnValue`: `as_string()`, `as_i64()`, `as_f64()`, `as_bytes()`, `as_bool()`, `as_datetime()`, `as_guid()`, `is_null()`.

**A note on `DateTime` columns:** ESE's `JET_coltypDateTime` stores an 8-byte IEEE-754 double — an *OLE Automation date* (days since 1899-12-30) per the JET/ESE specification, not a raw Win32 `FILETIME` integer. This crate decodes it correctly via `ForensicTimestamp::try_from_ole_date`; an out-of-range value degrades to an absent column rather than fabricating a substitute timestamp.

## Supported Column Types

| Type | Rust mapping |
|------|-------------|
| `Nil` | Unit (null) |
| `Bit` | `bool` |
| `UnsignedByte` | `u8` |
| `Short` | `i16` |
| `UnsignedShort` | `u16` |
| `Long` | `i32` |
| `UnsignedLong` | `u32` |
| `LongLong` | `i64` |
| `Currency` | `i64` |
| `IEEESingle` | `f32` |
| `IEEEDouble` | `f64` |
| `DateTime` | `ForensicTimestamp` |
| `Binary` | `&[u8]` / `Vec<u8>` |
| `LongBinary` | `Vec<u8>` |
| `Text` | `&[u8]` / `Vec<u8>` |
| `LongText` | `Vec<u8>` |
| `GUID` | `[u8; 16]` |

## Supported Databases

The library has been tested with the following ESE database types:

- **UAL (User Access Logging)** — `SystemIdentity.mdb`, `Current.mdb`, yearly GUID archives
- **SystemIdentity** — `SYSTEM_IDENTITY`, `CHAINED_DATABASES`, `ROLE_IDS` tables
- **SRUM (System Resource Usage Monitor)** — `SRUDB.dat`: app resource/network/energy usage, push notifications, and a unified cross-table timeline (see [`src/srum/`](src/srum/))

Additional target artifacts (in progress):

- **Windows Search** index databases

## Build & Test

```sh
cargo build
cargo test
cargo clippy --all-targets
```

Test fixtures live in the gitignored `artifacts/` directory and are not committed. Tests that need a fixture (`tests/systemidentity.rs`, `tests/ual.rs`) print `SKIP: fixture '...' unavailable` and pass trivially when it's absent, rather than failing a fresh checkout — place the corresponding `.mdb`/`.dat` file under `artifacts/` to actually exercise them. Byte-level parser tests (bounds checks, cycle protection, header validation) are unit tests with inline byte literals and always run.

Run the examples:

```sh
cargo run --example list_tables -- path/to/database.mdb
cargo run --example read_ual -- path/to/ual.mdb
cargo run --example read_srum -- path/to/SRUDB.dat
cargo run --example read_webcache -- path/to/WebCache/
cargo run --example read_search -- path/to/Search/Data/Applications/Windows/
```

## Architecture

```
src/
├── lib.rs                        # Crate root — re-exports EseDb, Row, Table, EseFormatFactory, etc.
├── ese/
│   ├── mod.rs                    # ESE top-level module
│   ├── catalog.rs                # MSysObjects catalog parser
│   ├── column.rs                 # Column types, value decoding, typed accessors
│   ├── db.rs                     # High-level API: EseDb, Table, RowIter, Row
│   ├── forensic_db.rs            # ForensicDb / ForensicTable / ForensicRows bridge
│   ├── format.rs                 # EseFormatFactory (probe/mount as Mounted::Database)
│   ├── header.rs                 # Database file header parsing
│   ├── lv.rs                     # LongValue B-tree traversal and reassembly
│   ├── reader.rs                 # PageReader trait + FileReader / SliceReader / VirtualFileReader
│   ├── tag.rs                    # Page slot-array tag parsing
│   ├── tree.rs                   # Shared, cycle-safe B-tree traversal (catalog/lv/table data)
│   └── page/
│       ├── mod.rs                # Page struct, PageHeader, TreePage dispatch
│       ├── branch.rs             # B-tree interior nodes
│       ├── leaf.rs               # B-tree leaf nodes
│       ├── root.rs               # B-tree root nodes
│       └── entries/
│           ├── mod.rs            # PageEntry enum dispatcher
│           ├── index.rs          # IndexEntry
│           ├── long_value.rs     # LongValueEntry
│           ├── space_tree.rs     # SpaceTreeEntry
│           └── table_value.rs    # TableValueEntry, RecordData
└── srum/
    ├── mod.rs                    # SrumDatabase entry point; per-table accessors
    ├── index.rs                  # SrumIdIndex — SruDbIdMapTable ID→app/SID map
    ├── timeline.rs               # TimelineBuilder / TimelineEvent — cross-table sorted view
    ├── volume.rs                 # VolumeMap: \Device\HarddiskVolumeN → drive letter
    ├── enrichment.rs             # SrumEnrichment / WinEventEnrichment trait seams
    └── tables/                   # One record + iterator pair per SRUM table
```

## References

- [ESE Deep Dive Part 1: The Anatomy of an ESE Database](https://techcommunity.microsoft.com/t5/ask-the-directory-services-team/ese-deep-dive-part-1-the-anatomy-of-an-ese-database/ba-p/400496) — Microsoft TechCommunity
- [ForensicRS](https://github.com/ForensicRS) — Parent project and shared forensic types

## License

This project is licensed under the [MIT License](LICENSE).
