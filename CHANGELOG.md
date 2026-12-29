# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - Unreleased

### Added

- Windows Update history (`DataStore.edb`): the `windows.update_history` parser: one record per
  update tried, with its title, id, result, error code, time and requester.
- Logs kept in a `Logs` folder under the database's own are found, matched by signature as
  before.
- Active Directory (`ntds.dit`): the `windows.ntds` parser: users, computers, groups and their
  members, trusts, group policies, BitLocker recovery entries and deleted objects, with when key
  attributes last changed. Its output holds secrets: encrypted values as their bytes, recovery
  passwords as stored.
- BITS (`qmgr.db`): the `windows.bits` parser, one record per transfer with its job's name,
  owner, state, times, error and notify command, completed and cancelled jobs included (flagged
  rows and the transaction logs). Encrypted custom headers are given as bytes. `ese::coverage`
  covers these databases.
- Windows Search (`Windows.edb`): the `windows.search` parser, one record per indexed item with
  its properties, content summary and what the crawler says of it, with log replay and the items
  a committed delete removed. `ese::coverage` covers these databases.
- WebCache (`WebCacheV*.dat`, Internet Explorer and legacy Edge): the `windows.webcache` parser,
  one record per history, cache, cookie, download and DOM storage entry, with log replay and
  the entries a committed delete removed. Cookie values and credential headers are in no record.
  `ese::coverage` covers these databases.
- SRUM: the Energy Estimation Provider table (`{DA73FB89-…}`) is read, as `energy_estimation()`
  and `EnergyEstimation` records. Its `BinaryData` is kept as stored
  (`srum.energy_estimation.data`).
- `ese::remnants::scan_table`: a table's current rows, flagged deleted entries and carved
  records in one stream, each labelled with how it relates to the current row of its key and
  with the columns that were not read.
- `esedb`, a command line tool (feature `json`): `tables`, `export` and `row` over any ESE
  database, as JSON lines that end with what was not searched.
- `ese::log::replay` is public: a database read as recovery would leave it, `replay::history`
  for every logged change with its values and fate, and `remnants::scan_replayed`.
- `esedb --logs <dir>` on `tables`, `export` and `row`, and `esedb history`.
- `remnants::State::NeverCommitted`, for a flagged entry only an uncommitted insert left.
- `esedb history` also lists, as `carved`, the changes only recycled log segments, the `tmp`
  log and the reserve logs still hold. `LogRead::carved`, `Change::carved`, `History::carved`.
  Changes to long values are listed raw, a record two copies of a segment hold is listed once
  unless the copies end it differently, and a change made in a transaction says which
  (`transaction` with its `run`; `Change::run`).
- `esedb history` lists changes from the oldest log, and gives a delete or update the earlier
  value the logs recorded when the database no longer holds it (`before_from`). `Version::from`,
  `Change::before_attach`, `History::distrusted_pages` and `History::values_partial`.
- The `srum` and `ual` parsers read a dirty database through its transaction logs, and emit the
  rows a committed delete removed. `replay::logs_beside` and `replay::history::read_logs`.
- Those parsers give a removed row the values earlier log records wrote
  (`ese.log.values_from`), also from the logs beside a cleanly shut down database, where the
  logs are shown to have left the database as it is. `Change::unsettled`.
- `Row::not_read`: the columns of a row that could not be read, or not whole, so a NULL elsewhere
  is known to be the stored one. `esedb row` counts the current rows it could not compare for that
  reason (`rows_not_compared`).
- `esedb --replay-budget <MiB>`, and `with_replay` on the `srum` and `ual` parser factories: how
  many changed pages a replay may hold, 256 MiB unless said. A replay refused for it says so.
  `replay::Options::mebibytes`.
- `ese::coverage` and `srum::locate_databases` / `ual::locate_databases`: which tables of a
  database no parser reads, and whether its transaction logs are needed.

### Fixed

- Transaction logs named `.jtx`, with a `.jcp` checkpoint, were not found, so a database that
  writes them (Windows Search) was read without its logs.
- SRUM times stored as integers were never read: a network connection's start, an app timeline's
  end, an energy event's time and the start and end of `{7ACBBAA3-…}` rows are now in the records.
- A column whose bytes lie outside its record read as NULL without being counted as lost.
- `not_read` on a current row listed every empty long column of a row that lost any value; it
  now lists the columns that were not read.
- A file name that is not ASCII, in a folder searched for logs, could stop the reader with a panic.
- A log file that does not open or parse was skipped without a word: the SRUM and UAL parsers
  and `esedb --logs` now name it (`EseLogSet::unread`).
- A row deleted in the logs whose values make no record is counted, and a deleted record names
  the columns not read (`ese.log.not_read`).
- Log replay gave a copy of a database (UAL's yearly files are copies of `Current.mdb`) the
  original's changes, since copies keep its signature: the attached file name must now match
  (`EseDb::with_file_name`, `ReplayError::AttachedAs`).
- The archived logs of a log set called `edb` (`edb00001.log`, …) were not found, since the
  whole name reads as hex digits: only the current log was seen.
- Only the first database of a log's attachment list was found.
- `AttachInfo::lgpos_attach` was read from an earlier field of the log's parameters, not from the
  attach position.

### Fixed (reader compatibility)

- Entries flagged deleted in a long-value tree are no longer read. What an update or a delete
  left behind could be appended to a value, or returned for one that no longer exists.
- Text is decoded in the code page its column declares. It was guessed from the bytes, so UTF-16
  text with few zero bytes (Cyrillic, Japanese, Chinese) and Windows-1252 accents came out
  garbled, through `ForensicDb` too. The `Text` and `LongText` variants now hold `TextBytes`,
  which reads as the stored bytes and carries the code page.
- Leaf pages are also followed along their sibling links. A database left dirty can hold branch
  pages older than the leaves below them, and the rows of the leaves they did not point at yet
  were missed. A link is followed only to a leaf of the same tree that links back.
- A column holding several values is split into them (`OwnedColumnValue::MultiValue`,
  `as_multi_value`). It came back as the offset array and the values run together, as text for
  text columns. Through `ForensicDb`, which has no list type, it is now the stored bytes.
- Long values with 8-byte ids, which current Windows 11 databases use, are read. They were NULL
  and counted as lost. `LongValueEntry::lvid`, `LongValueStore::get` and `is_complete` take `u64`.
- The null bitmap is read from the end of a record's fixed data. It was looked for after the
  columns the reader knows, so the newer catalog records of Windows 11, with more columns, read as
  NULL, and their tables were missing.
- Rows of a table with branch pages come in key order. The walk visited child pages right to
  left.
- A deleted catalog entry was read as a live one, so a dropped table was listed, and could hide
  the table of the same name that replaced it.
- From format revision 0x122 the top four bits of a page's tag count are reserved. They were
  read as part of the count, so pages of current Windows 11 databases were dropped as unreadable.
- A fixed `Binary` or `Text` column is as wide as the catalog says. It was taken as zero bytes
  wide, so every fixed column after it was read from the wrong offset, silently (Windows Search's
  `SystemIndex_Gthr`). `ColumnDef` gains `size`, the catalog's `SpaceUsage`.

### Reporting

- The SRUM and UAL parsers emit an error for a database that was not cleanly shut down: its
  transaction logs are not replayed, so what only they hold is not in the records.
- A `SruDbIdMapTable` row with no type or index is counted as lost instead of dropped.
- A recovered row, or a row of a table whose long-value tree cannot be read, no longer returns a
  long-value id as the value when the field has no flags byte.

### Tests

- Synthetic databases with three-level data and long-value trees whose pages share key bytes
  (`fixtures::shapes`, `TableBuilder::deep`), and `cargo run --example write_fuzz_seeds` to seed
  the fuzzers with them.

### Security

- What a database makes the reader hold or hand out is bounded by its size (8×, at least 4 MiB).
  A crafted file could otherwise ask for far more: the cache kept a long-value store per table, a
  row naming one long value in every column copied it once per column, and compressed values
  expand up to 64 KiB from a few bytes. Stores past the budget are rebuilt rather than kept;
  values past it are NULL (or left as stored) and counted as lost.
- Rows of one scan, or of one recovery pass, share their column names and one budget for long and
  decompressed values instead of each having their own.
### Added

- Redo of the transaction logs, in memory (`ese::log::replay`, hidden from the docs while it is
  partial, and `examples/replay_logs.rs`): the database reads as the file and the logs together
  have it, and every row and long-value change is listed with its transaction and how that ended.
  Row changes, new databases, pages and trees, page splits and merges and emptied trees are
  redone, and rows of a table the logs create carry its name. A change of a page split, merge or
  other structural change that was given up is listed as `abandoned`. Transactions the logs end inside
  of are undone, as Windows recovery does, and each node taken back is listed in
  `Report::undone`: a row inserted and never committed stays in its page flagged deleted, and is
  not a record that was deleted, unless the entry says it reused a node already deleted. A log set that holds a record type not replayed, or a change
  that cannot be undone, or is damaged with later logs after the damage, is refused; the changes read up to there are listed anyway. A log record
  cut off at the very end of the logs ends the replay there. A database shut down cleanly comes
  back as it is, with the changes its logs still hold listed.
- `ese::log::survey` and `examples/log_survey.rs`: what a log set holds for a database, and what
  would stop a strict replay of it. Nothing is replayed.
- `ese::log::stream::RecordStream`: the records of a log set in order, fragmented records put
  back together, stopping with its position at the first damaged segment or missing generation.
- `ese::log::segment`: the checksum of a log segment, so damage in a log is detected.
- `AttachInfo::dbid`, the id log records call a database by.
- `ese::log::record`: the length and name of every transaction log record type, and the page a
  node record changes.
- Compressed values are decompressed (`ese::compression::decompress`): XPRESS (Plain LZ77,
  `[MS-XCA]`), LZ4 and the two 7-bit schemes, for inline values and for long-value chunks, each only
  when the result is exactly the size it should be. They used to come back as raw bytes. The 7-bit
  layout has no published specification; it was confirmed on real Windows Search databases.
- `ese::compare` no longer reports blank pages only one file is long enough to hold, which
  recovery cuts off, or which checksum format a page is marked with.
- A cursor reports what its scan lost, through `ForensicRows::incomplete_scan` and
  `RowIter::incomplete_scan`: pages that can't be read, entries that aren't records, and long
  values that are missing or not whole (compressed ones included). `EseDb::catalog_incomplete`
  reports the same for the catalog, where damage hides whole tables or columns. Both were silent:
  a damaged table read like a smaller one. Recovery cursors report the pages of the table they
  could not read (`incomplete_scan`, and `unreadable` in `scan_report`), and `RecoveryStats`
  gains `pages_unreadable` and `incomplete`.
- The SRUM and UAL parsers emit an error for each table (and catalog, and SRUM id map) that lost
  something, beside the records that were read. SRUM rows without the columns every event has are
  counted too. For library use: `TimelineBuilder::iter_reporting`, `incomplete_scan` on the SRUM
  table iterators and on `SrumIdIndex`, and `SrumDatabase::catalog_incomplete`.

### Fixed

- Long-value trees of three or more levels were not read below their second level: an internal page
  flagged as part of a long-value tree was taken for no kind of page, so its values were missing
  (reported as such).
- Long values stored in a long-value tree are their content. The tree's root entry (reference
  count and size) was read as the first segment, so **every such value came back as those 8 header
  bytes** and the content was dropped; keys sharing a prefix with the page's common key were read
  from their local part alone, filing values under the wrong id or losing them.
- A long value whose bytes don't add up to the size its root entry declares (a lost segment, or
  compressed chunk that does not decompress) comes back as bytes, never as text.
- A long-value id that is not 4 bytes (newer formats can use 8) is NULL and counted, not returned
  as the value.
- A long value that can't be resolved (no long-value tree for its table, or a recovered row, which
  never resolves one) is NULL. It used to be decoded from its 4-byte id, so a damaged catalog put
  the id in the column as if it were the text or the bytes.
- Branch entries whose key shares a prefix with the page's common key (tag flag `0x04`) are read
  with their layout. The common-key size was taken as the key size, so such an entry was dropped,
  or followed to a wrong page, and every row below it was missing without a word. On three real
  `SRUDB.dat` files one network table lost about 2,000 rows each.

### Added

- `fixtures` (`#[doc(hidden)]`, not part of the stable API) — synthetic ESE databases built byte by
  byte from the on-disk layout, modelled on `frnsc-ntfs::fixtures`. `EseDbBuilder`/`TableBuilder`/
  `Record` assemble a file header page, an `MSysObjects` catalog at page 4, and one `ROOT | LEAF`
  page per table; `fixtures::srum::srum_database()` shapes that as a SRUM database
  (`SruDbIdMapTable` with two app and two user ids, `NetworkUsage`, `PushNotification`).
  - **Why:** `SrumDatabase` is built from a concrete `EseDb`, so there is no test double to inject.
    `SrumParserFactory`'s happy path was therefore only reachable through the gitignored
    `artifacts/sru/SRUDB.dat` and skipped wherever that is absent. It is now asserted
    unconditionally, over the same `ParseContext::new` + `testing::collect_run` path a real run
    uses: the row's own `TimeStamp` in `@timestamp`, the raw `srum.app_id`/`srum.user_id` beside
    the resolved values, no resolved field at all for an id `SruDbIdMapTable` does not cover, one
    record per user carrying that user's own SID, and an omitted `PayloadSize` staying absent
    rather than reading as zero.
  - **This is a reader fixture, not a reproduction of what `esent.dll` writes.** No fixed-column
    null bitmap (this crate's `decode_record` does not read one), no branch pages, no space or
    long-value trees, no log set, and zero page/file-header checksums, since nothing here verifies
    either. It shows the reader and everything above it agree on real bytes; only a real sample
    shows this crate agrees with Windows, so the `artifacts/` tests stay exactly as they are.
  - `Record::encode` **refuses** a fixed region with a gap or a wrong-length value instead of
    emitting a record whose later columns are silently shifted, and refuses a column id outside its
    band or absent from the schema. A fixture bug of that shape is indistinguishable from a parser
    bug at the assertion site.
  - `fixtures::srum::srum_database_with_unreadable_table` builds a table the catalog still lists
    but whose root data page is past the end of the file — the "present but unreadable" case, which
    nothing could previously construct. `a_present_but_unreadable_table_is_ok_with_zero_rows_not_missing`
    pins today's behaviour (`Ok` with zero rows and `pages_unreadable == 1`, *not*
    `DataAccess(Missing)`), so the change that finally tells it apart from an absent table has a
    test it must break.

- `srum::parser::SrumParserFactory` (re-exported as `frnsc_esedb::srum::SrumParserFactory`) — an
  `ArtifactParserFactory` over the `WindowsSystemResourceUsageMonitorDatabaseFile` artifact
  definition, wrapping `SrumDatabase::timeline`. `EseFormatFactory` answers "these bytes are an
  ESE database"; this answers "find every SRUM database this evidence has" — a pipeline registers
  both.
  - **Drives one single-table `TimelineBuilder` per table** rather than one `with_all().iter()`,
    so a table's failure is scoped to that table instead of costing the whole database, and
    cancellation is checked per table. `TABLES` carries a `TableFlags` bit per entry (not a
    closure), so a test can prove the entries cover exactly `TableFlags::ALL` with no duplicates.
  - **Known limitation, do not read more into the per-table loop than this:** it does *not*
    currently make `timeline.rs`'s `tolerate_missing` split observable at the parser boundary. An
    absent table contributes no events and no error — but so does a table that is present with a
    corrupt B-tree, because `EseDb::table()`'s only failure is `DataAccess(Missing)` (the variant
    `tolerate_missing` swallows) and page-level corruption is absorbed inside `RowIter::next`,
    which counts it in `TreeStats::pages_unparsable` and walks on. The parser's per-table `Err`
    arm is therefore unreachable today and kept as defensive structure. Surfacing
    `pages_unparsable` — and building the synthetic ESE fixture needed to test a corrupt-but-
    present table — is tracked as FOR-12.
  - Every integer foreign key is kept verbatim (`srum.app_id`, `srum.user_id`) beside whatever
    `SruDbIdMapTable` resolved it to; an id the map does not cover gets no resolved field rather
    than a guessed one. One record per user, carrying that user's own SID.
  - `@timestamp` is the row's own `TimeStamp` column. A column absent from a row stays absent,
    never written as a zero, and `EnergyUsage`'s `event_timestamp` is never substituted for the
    sample time.
  - Requires an `ArtifactCatalog`: `can_parse` returns `false` without one rather than falling
    back to a local glob list that would drift from the knowledge base.
  - The `AppTimeline` per-second activity bitmaps are deliberately not flattened into records
    (`Field` has no bytes variant, and thirteen blobs per row would be unusable); every aggregate
    seconds counter beside them *is* carried, and the bitmaps stay reachable through
    `SrumDatabase::app_timeline`.
- **Transaction log / checkpoint / flush-map / reserved-log parsing** (`src/ese/log/`): `LogFile` (log file header + data sectors), `CheckpointFile` (`.chk`), `FlushMap` (`.jfm`, header only), and `EseLogSet` (directory discovery of a complete file set, grouped by shared `signLog` rather than by filename, since a database's log-set base name — e.g. `SRU` for `SRUDB.dat` — is not derivable from the database's own filename).
- `LogSector`/`SectorClass` (`Live`/`Shadow`/`Stale`/`Unwritten`/`Unrecognized`): every log data sector self-identifies its own position, which distinguishes a torn-write shadow copy from residual data left behind by a recycled generation. **Verified against `artifacts/sru/`**: `SRU.log` carries 32 KiB of residual generation-180 data past its own write frontier, and `SRUtmp.log` holds a *complete* generation 181 whose archived file no longer exists.
- `EseLogSet::report()` — a log-set integrity report (`LogSetReport`) with a `#[non_exhaustive]` `LogAnomaly` enum. Every variant carries observed-vs-expected values (never prose) and a `benign_explanation()` stating, in the type itself, the innocent explanation an examiner should rule out first.
- Two checksum algorithms, verified byte-exactly against every fixture in `artifacts/sru/`: the log file header checksum (`0x89abcdef ^ XOR(u32 @ 4..cbSec)`) and the checkpoint checksum (`XOR(u32 @ 4..end)`). `ChecksumVerdict::NotVerified` is a first-class outcome for structures with no known algorithm (a `.jfm` header, a log data sector) — never fabricated as `Match`.
- `Lgpos` (log position: `{generation, sector, byte}`) and `Signature` (the 28-byte instance identity shared by a database, its log files, and its checkpoint) — the two linchpin types the whole file-set feature is built on.
- `LogTimestamp`, a three-state timestamp (`Unset`/`Present`/`Invalid`) that never silently degrades an unparseable value to a fabricated instant, unlike `Header::log_time_or_epoch`. `Header::shutdown_time()`/`attach_time()`/`detach_time()` expose it for case-facing use.
- **Value recovery** (`src/ese/recovery/`), exposed through `forensic_rs::traits::db::RecoverRows`: `EseDb::as_recovery()` always returns `Some(self)`, and `recovered_rows(table)`/`slack_rows(table)` return an ordinary `Box<dyn ForensicRows>` — recovered rows travel through the same cursor type any consumer already knows how to read, distinguished by `allocated() == false` and a real per-row `recovery()`/`locus()`, not a parallel type. `recovered_rows` finds rows still addressable via a page's tag array but marked `TAG_DEFUNCT` (deleted); `slack_rows` finds candidate records in a live page's unallocated slack, computed via `forensic_rs::recovery::slack_regions` (which also finds gaps *between* two live records, not just the single trailing gap the first version of this feature found). Both decode through the same schema-validated path the live row iterator uses, validated against only the schema of the table that owns the page, and both gate on `forensic_rs::recovery::looks_like_padding` before ever attempting a decode. Slack candidates additionally apply a stricter bar (two meaningful columns, not one) since — unlike a defunct tag, which the engine itself wrote — a slack candidate has no governing marker; see `recovery::validate::is_meaningful` for why a decoded numeric *zero* also does not count as meaningful (it is byte-for-byte indistinguishable from unwritten padding reinterpreted as that column type — a real false positive this exact check was written to close, and one `looks_like_padding` alone cannot catch).
- `EseDb::row_history(table, key_columns)` groups a table's live and recovered rows by caller-supplied key columns, so every version of "the same" logical row is visible together, with any disagreement surfaced (`RowHistory::is_disputed`) rather than resolved to one answer. The key is caller-supplied, not auto-detected, because this crate does not yet decode index key specifications from the catalog. Stays an inherent method rather than `RecoverRows::row_history`, which the trait documents as log-replay-derived prior versions — a mechanism this crate deliberately does not implement (see below); that trait method is left at its `EmptyRows` default instead of claiming it.
- `ese::recovery::sidecar::export_recovered`/`export_recovered_to_files` — opt-in export of recovered rows to caller-supplied writers (or paths), through `forensic_rs::pipeline::sinks::ProvenanceJsonlSink`: each row gets a real `forensic_rs::provenance::ProvenanceId` minted from a `ProvenanceStore`, with `Confidence` graded by the framework from `(Acquisition, Recovery)` rather than asserted by this crate, and a `ProvenanceSideTable` written to the sidecar at `finalize()`. Still never written by default or implicitly, matching the framework's stated policy that writing evidence-derived bytes to disk is an examiner's decision. Each record's `Locus` is emitted as explicit fields (`ese.page`/`ese.slot`/`ese.offset`) plus a deterministic `EventId`, since `Locus` itself is instance-level data that never reaches the provenance side table.
- `EseLogSetFactory` (`src/ese/format.rs`) — a `forensic_rs::traits::format::FormatFactory` yielding `Mounted::FileSet(FileSet)`: groups an ESE database with its transaction logs, checkpoint, flush map, and reserved logs purely by filename shape, reporting addresses (`EvidenceLocator`s via `MountContext::sibling_locator`) rather than open handles. A second, independent factory alongside `EseFormatFactory` — a FileSet factory is not a Database factory, so a resolver registers both and asks for each `MountKind` separately.
- `examples/log_set.rs`, `examples/recover_rows.rs`, `examples/row_history.rs` — runnable demonstrations of the above; `examples/mount_ese.rs` additionally demonstrates `EseLogSetFactory`'s `Mounted::FileSet`.

### Changed

- **Breaking:** what was called the energy estimator, `{7ACBBAA3-…}`, is the table Windows
  registers as `vfuprov`. `EnergyEstimator`, `energy_estimator()` and `with_energy_estimator()`
  are now `Vfu`, `vfu()` and `with_vfu()`; the record fields `srum.energy_estimator.*` are now
  `srum.vfu.*`. `usage` is the stored bytes (`srum.vfu.usage`): the column is binary, so the
  number read from it, `usage_uwh`, was always empty.
- **Breaking:** `TableFlags` and `srum::parser::TABLES` use `u16`: there are nine tables.
- **Breaking**: `Header::position`/`attach_position`/`detach_position` retyped from a flat `u64` to `Lgpos`. `Header::required_log: u64` replaced by `min_required_generation: u32`/`max_required_generation: u32` (the low/high dwords of the same packed pair). Both packed values were previously exposed as opaque integers a caller had to split by hand; the retype is lossless (`Lgpos::from_u64_le`/`to_u64_le` round-trip exactly) but is a source-breaking change for any code matching the old field types.
- `Header` gains `database_signature`/`log_signature` (`Signature`) and six `BackupInfo`-typed backup blocks (`previous_full_backup`, `previous_incremental_backup`, `current_full_backup`, `current_shadow_copy_backup`, `previous_copy_backup`, `pevious_differential_backup`) — all previously parsed into `HeaderRpr` and silently dropped before reaching the public `Header`.
- **Breaking**: `EseDb::recovered_rows`/`recovered_slack_rows` (inherent methods returning `(Vec<RecoveredRow>, RecoveryStats)`) are gone, replaced by the `RecoverRows` trait implementation described above. `RecoveredRow` is now a type alias for `forensic_rs::recovery::Recovered<Row>` (no `Deref` — use `.value()`/`.into_value()`) instead of a crate-local struct, and the old `RowSource` enum is gone in favour of `forensic_rs::provenance::Locus` (`recovery::tagged_locus(page, tag)` builds `Locus::Record`; `recovery::slack_locus(page, offset)` builds `Locus::PageOffset` — a slack candidate has a real page, just no tag, so it is not flattened to a bare `RawOffset`). The underlying scan functions (`recovery::defunct::recover_defunct_rows`, `recovery::slack::recover_slack_rows`) are unchanged in shape and still public; their `RecoveryStats` now also reaches the trait boundary via `ForensicRows::scan_report()` (`RecoveryStats::to_report()`), so a generic caller can see how much ground a recovery scan covered, not just its rows.
- **Breaking, forensic-soundness fix**: `RowIter` (driving `Table::iter_rows`/`EseDb`'s `ForensicRows` cursor) now skips `TAG_DEFUNCT`-tagged entries, so ordinary iteration is a true allocated-only view — required for `ForensicRows::allocated()` to be truthful (a defunct row previously reported `allocated() == true`, a false confidence claim). `LeafPageEntry::leaf_entries` itself still decodes every tag, live or defunct, tagged with a new `tag_index`/`defunct` field — it stays the primitive `recovery::defunct` depends on; `RowIter` is what filters. Verified on `artifacts/sru/SRUDB.dat` that this changes no row counts (zero defunct tags are reachable from any live tree there), but it is a behavior change for a database that does have one.
- **Breaking**: `src/ese/log/source.rs` (`LogSetSource`, `DirLogSetSource`, `VfsLogSetSource`, `InMemoryLogSetSource`) is removed. `EseLogSet` discovery now drives `forensic_rs::traits::format::MountContext`'s sibling-discovery mechanics directly; `EseLogSet::discover`/`discover_in` keep their old signatures, and `EseLogSet::discover_via_mount_context(&MountContext)` is new. A directory holding more than one distinct `signLog` now leaves every discovered set's `flush_maps`/`reserves` empty rather than duplicating the same (attribution-ambiguous) members into every set.
- **Dependency**: now built against `forensic-rs` 0.14.0's `RecoverRows`/`Recovered`/`FileSet`/`MountContext` sibling-discovery seams — still unreleased at the time of this change; see the repository's `.cargo/config.toml` path patch.

### Fixed

- A page whose tags point at the same bytes over and over (at most 1,024 tags on a 4 KiB page,
  each up to the whole page) was read as that many entries, so one page became a thousand copies
  of a value: a few MB of hostile database held gigabytes in the long-value store, the catalog and
  the recovery sources, which keep everything they read. A page's tags are disjoint slices of it,
  so the tag array is now read only while the tags together address no more bytes than the page
  holds; the rest are not read, with a `warn!`. Row counts on real databases are unchanged.
- Builds against forensic-rs 0.14 again: open `Artifact` names (`Artifact::from`,
  `Artifact::UNKNOWN`) and the required `FormatFactory::version()`, which the ESE format factories
  report as the crate version so a run manifest names them (forensic-rs ADR-0004).
- **Documentation**: `.jfm` was described as a mountable ESE database (`.mdb`/`.edb`/`.dat`/`.jfm`) in `src/lib.rs`, `src/ese/format.rs`, and `AGENTS.md`. It is not — confirmed `SRUDB.jfm`'s magic word at offset 4 is `3`, not the ESE header signature `0x89abcdef`, so `EseFormatFactory::probe` has always correctly scored it `ProbeScore::No`. A `.jfm` is a flush map belonging to a database, parsed separately via `ese::log::flushmap::FlushMap`.

### Discovered, not yet acted on

- On `artifacts/sru/SRUDB.dat`, 14 pages look defunct-tagged under a naive whole-file scan, and a separate whole-file scan finds 537 KB of non-zero page slack — but **neither** is reachable from any table's current B-tree (data, LV, or catalog). Both `recovery::defunct` and `recovery::slack` correctly report zero for this fixture (verified twice over, not a bug — see each module's `real_srum_fixture_*` tests, and `slack`'s note that the region-finding now also covers interior gaps, not just trailing ones). The actual recoverable content here sits in fully unlinked (freed) pages, or pages belonging to untracked trees (secondary indexes) — a materially riskier recovery source needing its own admission gate, since an orphaned page's original owning table can't be read off it directly without guessing a schema.
- Individual transaction-log-record (LR) decoding, `.jfm`'s page-flush-state bitmap, the log data-sector checksum algorithm, and log replay are all out of scope for this release — see `src/ese/log/mod.rs`'s module documentation for why each was deliberately not attempted. Log-borne row recovery (a lighter-weight alternative once considered) was also skipped for the same reason: it would need the identical LR-decoding capability. This is also why `RecoverRows::row_history` is left at its trait default rather than implemented.
- Memory amplification paths found by reading the code during the fuzzing pass (R7), not
  reproduced by the fuzz targets and not yet bounded: (1) `EseDb::lv_cache` keeps one
  `LongValueStore` per long-value root page for the life of the database, and distinct roots
  whose branches lead into the same leaf pages each hold their own copy, so it can grow to about
  (root pages × file size); (2) `RowIter` copies a long value into every column that names its
  LVID, so a row with many long-value columns naming one large value holds that many copies;
  (3) every decoded `Row` clones each column name, and `row_history` and both recovery sources
  keep every row they read, so a hostile catalog with thousands of columns multiplies that by the
  row count (and `decode_record` is O(columns × tagged columns) per row). Each needs a byte
  budget with a reported refusal, and a multi-page synthetic fixture (catalog, long-value tree)
  to test it.

## [0.2.0] - Unreleased

### Added

- `forensic_rs::traits::db::{ForensicDb, ForensicTable, ForensicRows}` implementation for `EseDb` (`src/ese/forensic_db.rs`), replacing the pre-0.14 `SqlDb`/`SqlStatement` bridge that forensic-rs 0.14 removed.
- `EseFormatFactory` (`forensic_rs::traits::format::FormatFactory`) — content-sniffs and mounts ESE files as `Mounted::Database` without the caller needing to know the format in advance. Streams pages on demand for files larger than the resolver's in-memory budget; slurps smaller files for zero-copy access.
- `EseDb::from_virtual_file` and a `VirtualFileReader` `PageReader` implementation over `forensic_rs::traits::vfs::VirtualFile`.
- `SrumDatabase::from_db` to build a SRUM view from an already-open `EseDb` (e.g. one mounted through `EseFormatFactory`).
- `ColumnType::forensic_type()` mapping to `forensic_rs::traits::db::ForensicColumnType`.
- A shared, cycle-safe B-tree traversal (`src/ese/tree.rs`) used by the catalog, long-value store, and table row iterator, replacing three independent, recursion-depth-bounded (but not visited-set-bounded) traversals.
- Byte-literal unit tests for every untrusted-input parser reachable from `EseDb::open()` (leaf/branch entry bounds, header signature/page-size validation, page-header checksum extension, B-tree cycle termination).
- `LICENSE`, this `CHANGELOG.md`, `AGENTS.md`, and a 3-OS CI workflow (`.github/workflows/rust.yml`).

### Changed

- **Breaking**: bumped to `forensic-rs = "0.14"`, Rust edition 2024, `rust-version = "1.87"`.
- **Breaking**: `EseDb::table()`, `SrumDatabase::open()`, and all 8 `SrumDatabase` per-table accessors now return `ForensicResult<_>` instead of `Option<_>`, so a caller can distinguish "file unreadable" from "table not found" from "database corrupt" instead of a bare `None`.
- **Breaking**: `Filetime` replaced by `forensic_rs::utils::time::ForensicTimestamp` throughout the public API (`Header`'s date fields, `ColumnValue`/`OwnedColumnValue::DateTime`, `Row::get_datetime`, every SRUM record's `timestamp` field, `TimelineEvent::timestamp()`).
- **Breaking**: `Header::page_to_file_offset` returns `ForensicResult<u64>` (checked arithmetic) instead of an unchecked `u64`.
- **Fixed (critical, forensic-soundness)**: ESE `DateTime` columns (`JET_coltypDateTime`) were decoded as a raw Win32 FILETIME 64-bit integer. Per the JET/ESE specification this column type is actually an 8-byte IEEE-754 double — an OLE Automation date (days since 1899-12-30). This silently produced wildly wrong timestamps (e.g. a real SRUM record's `TimeStamp` decoded to the year 16419 instead of 2020) for every SRUM/UAL/any-ESE-table row with a `DateTime` column, since the crate's first commit. Fixed via `ForensicTimestamp::try_from_ole_date`; an out-of-range value now degrades to an absent column instead of fabricating a substitute.
- **Fixed (critical, forensic-soundness)**: the ESE header's `LogTime` → timestamp conversion (`shutdown_datetime`/`attach_datetime`/etc.) treated `day` and `month` as 0-based; both are 1-based (verified against `artifacts/sru/SRUDB.dat`'s real header). This shifted every header timestamp by up to a month and a day, and rejected December (`month >= 12`) outright.
- **Fixed**: `PageHeader::from_buff` tested `version == 0x602`; the real ESE version is `0x620` (confirmed in the fixture), so the entire Win7 checksum/extended-header refinement was dead code for every real database. 16 KiB/32 KiB pages now correctly read the 40-byte Win7 extension and set `header_size = 80`; a stray `buffer[4..9]` slice into a 4-byte array (always failing, so both fields read as 0) is now `buffer[4..8]`.
- **Fixed**: `LeafPageEntry::new` and `BranchPageEntry::new` no longer panic (unchecked slice/overflow) on a maliciously or accidentally oversized key-size field read from untrusted page bytes.
- **Fixed**: `Header::from_buff` now validates the ESE magic signature and page size; previously any sufficiently long file parsed as a "valid" ESE header.
- **Fixed**: `RowIter`'s B-tree walk (and the catalog/long-value traversals) is now cycle-safe via a visited-page set, not just a recursion-depth counter — a self-referencing or cyclic branch page terminates instead of looping or doing exponential redundant work.
- **Fixed**: `root.rs`'s `number_of_pages` field read `data[0..4]` unconditionally, ignoring the leading alignment byte present on revision ≥ 0x14 (25-byte) root headers — every field after it was already offset-adjusted except this one.
- **Fixed**: a long-value B-tree with a segment gap or overlap no longer silently concatenates across the discontinuity (which would fabricate evidence); it now stops at the gap and logs a warning.
- **Fixed**: `sql_bridge.rs`'s `SELECT * FROM <table>` parser validated its prefix against an uppercased copy of the input but sliced the original string at a fixed byte offset — not length-preserving for non-ASCII input, and could panic on a non-char-boundary. Removed entirely (see below).
- Long-value B-trees are now cached per root page (`EseDb::lv_cache`) instead of being re-walked in full on every `iter_rows()` call.
- `EseDb` is now `Send + Sync` (required by `ForensicDb`): `FileReader` uses positioned reads (`pread`/`ReadFile`+offset) instead of a `RefCell<BufReader<File>>`, so no interior mutability is needed at all on that path.

### Removed

- `src/ese/sql_bridge.rs` (`SqlDb`/`SqlStatement` impl) — `forensic_rs::traits::sql` was removed upstream in 0.14. `ForensicDb::table(name)` now expresses the same access pattern natively, with no SQL-string parsing.
- `src/ese/page/key.rs` (`PageKeyRef`) and `Page::get_page_keys_if_root` — dead code with no live constructor path.
- The three unreferenced `PageHeader{Exchange2003,WinVista,Win7Ext}Repr` structs.
- `notify_low!`/`NotificationType` (removed upstream in 0.14) — per-entry parse-skip diagnostics now go through `forensic_rs::debug!`.

### Deprecated

- None new; the crate no longer uses forensic-rs's deprecated `ForensicError::bad_format_str`/`bad_format_string`/`missing_str` constructors, migrating to `ensure_format!`/`ensure_min_length!`/`invalid_format`/`missing_data`.

## [0.1.0]

Initial release: native ESE/JET Blue page and B-tree parser, SRUM reader, `forensic-rs` 0.13 `SqlDb` bridge.
