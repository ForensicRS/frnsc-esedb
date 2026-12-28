//! The few calls of the Extensible Storage Engine the scenarios use.
//!
//! A failed call ends the process: a generator that goes on after one produces a database that
//! is not what its scenario says.

use std::ffi::c_void;
use std::io::Write;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use windows_sys::Win32::Storage::Jet as j;
use windows_sys::Win32::Storage::StructuredStorage::{JET_API_PTR, JET_TABLEID};

/// Where [`Table::delete`] writes what it removes.
static DELETED: OnceLock<String> = OnceLock::new();

/// Has every row deleted from now on written to `path` first: its table, then each of its short
/// columns as `id=hex`, tabs between. It is the list a replay's deleted values are held against.
pub fn record_deletes(path: String) {
    let _ = DELETED.set(path);
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn check(err: i32, call: &str) {
    // Warnings are positive.
    if err < 0 {
        eprintln!("{call} failed: {err}");
        std::process::exit(1);
    }
}

fn parameter(instance: *mut j::JET_INSTANCE, id: u32, value: usize, text: Option<&str>) {
    let text = text.map(wide);
    let text = text.as_ref().map_or(null(), |t| t.as_ptr());
    // SAFETY: `text` is null or a terminated string that outlives the call.
    check(
        unsafe { j::JetSetSystemParameterW(instance, 0 as _, id, value as JET_API_PTR, text) },
        "JetSetSystemParameter",
    );
}

/// A started instance with one session. Dropping it does nothing: the databases stay as they are.
pub struct Engine {
    instance: j::JET_INSTANCE,
    session: j::JET_SESID,
}

fn begin_session(instance: j::JET_INSTANCE) -> j::JET_SESID {
    let mut session: j::JET_SESID = 0 as _;
    // SAFETY: out pointer; no user or password.
    check(
        unsafe { j::JetBeginSessionW(instance, &mut session, null(), null()) },
        "JetBeginSession",
    );
    session
}

impl Engine {
    /// Starts an instance that keeps logs, checkpoint and temporary files in `dir`, which ends
    /// with a backslash. 1 MiB logs, no circular logging, and a checkpoint deep enough that the
    /// pages a scenario changes stay in the logs only.
    pub fn start(dir: &str, page_size: u32) -> Self {
        Self::start_logging(dir, page_size, false)
    }

    /// As [`Self::start`], with circular logging and a shallow checkpoint: old generations are
    /// dropped as the work goes on and their files used again.
    pub fn start_circular(dir: &str, page_size: u32) -> Self {
        Self::start_logging(dir, page_size, true)
    }

    fn start_logging(dir: &str, page_size: u32, circular: bool) -> Self {
        parameter(
            null_mut(),
            j::JET_paramDatabasePageSize,
            page_size as usize,
            None,
        );
        let mut instance: j::JET_INSTANCE = 0 as _;
        let name = wide("esegen");
        // SAFETY: out pointer and terminated strings.
        check(
            unsafe { j::JetCreateInstance2W(&mut instance, name.as_ptr(), name.as_ptr(), 0) },
            "JetCreateInstance",
        );
        for id in [
            j::JET_paramSystemPath,
            j::JET_paramLogFilePath,
            j::JET_paramTempPath,
        ] {
            parameter(&mut instance, id, 0, Some(dir));
        }
        parameter(&mut instance, j::JET_paramBaseName, 0, Some("edb"));
        parameter(&mut instance, j::JET_paramLogFileSize, 1024, None);
        parameter(
            &mut instance,
            j::JET_paramCircularLog,
            circular.into(),
            None,
        );
        let depth = if circular { 512 << 10 } else { 256 << 20 };
        parameter(&mut instance, j::JET_paramCheckpointDepthMax, depth, None);
        parameter(&mut instance, j::JET_paramMaxVerPages, 4096, None);
        // SAFETY: the instance just created.
        check(unsafe { j::JetInit(&mut instance) }, "JetInit");
        Self {
            instance,
            session: begin_session(instance),
        }
    }

    /// A second session on the same instance, with transactions of its own.
    pub fn session(&self) -> Engine {
        Engine {
            instance: self.instance,
            session: begin_session(self.instance),
        }
    }

    pub fn create_database(&self, path: &str) -> u32 {
        let path = wide(path);
        let mut id = 0;
        // SAFETY: terminated path and out pointer.
        check(
            unsafe {
                j::JetCreateDatabaseW(
                    self.session,
                    path.as_ptr(),
                    null(),
                    &mut id,
                    j::JET_bitDbOverwriteExisting,
                )
            },
            "JetCreateDatabase",
        );
        id
    }

    pub fn open_database(&self, path: &str) -> u32 {
        let path = wide(path);
        let mut id = 0;
        // SAFETY: terminated path and out pointer.
        unsafe {
            check(
                j::JetAttachDatabaseW(self.session, path.as_ptr(), 0),
                "JetAttachDatabase",
            );
            check(
                j::JetOpenDatabaseW(self.session, path.as_ptr(), null(), &mut id, 0),
                "JetOpenDatabase",
            );
        }
        id
    }

    pub fn create_table(&self, database: u32, name: &str) -> Table<'_> {
        let label = name.to_string();
        let name = wide(name);
        let mut id: JET_TABLEID = 0 as _;
        // SAFETY: terminated name and out pointer.
        check(
            unsafe { j::JetCreateTableW(self.session, database, name.as_ptr(), 1, 80, &mut id) },
            "JetCreateTable",
        );
        Table {
            engine: self,
            id,
            name: label,
        }
    }

    pub fn open_table(&self, database: u32, name: &str) -> Table<'_> {
        let label = name.to_string();
        let name = wide(name);
        let mut id: JET_TABLEID = 0 as _;
        // SAFETY: terminated name and out pointer; no parameters.
        check(
            unsafe {
                j::JetOpenTableW(
                    self.session,
                    database,
                    name.as_ptr(),
                    null(),
                    0,
                    j::JET_bitTableUpdatable,
                    &mut id,
                )
            },
            "JetOpenTable",
        );
        Table {
            engine: self,
            id,
            name: label,
        }
    }

    /// Sets the size of the database to `pages`.
    pub fn resize(&self, database: u32, pages: u32) {
        let mut actual = 0;
        // SAFETY: out pointer. The result is only printed: a database left at its old size is still a scenario.
        let err = unsafe { j::JetResizeDatabase(self.session, database, pages, &mut actual, 0) };
        eprintln!("resize to {pages} pages: {err}, now {actual}");
    }

    /// Takes the database out of the instance, so that recovery no longer asks for it.
    pub fn detach(&self, database: u32, path: &str) {
        let path = wide(path);
        // SAFETY: an open database of this session, and its terminated path.
        unsafe {
            check(
                j::JetCloseDatabase(self.session, database, 0),
                "JetCloseDatabase",
            );
            check(
                j::JetDetachDatabaseW(self.session, path.as_ptr()),
                "JetDetachDatabase",
            );
        }
    }

    pub fn delete_table(&self, database: u32, name: &str) {
        let name = wide(name);
        // SAFETY: terminated name.
        check(
            unsafe { j::JetDeleteTableW(self.session, database, name.as_ptr()) },
            "JetDeleteTable",
        );
    }

    pub fn begin(&self) {
        // SAFETY: a live session.
        check(
            unsafe { j::JetBeginTransaction(self.session) },
            "JetBeginTransaction",
        );
    }

    pub fn commit(&self) {
        // SAFETY: a live session in a transaction.
        check(
            unsafe { j::JetCommitTransaction(self.session, 0) },
            "JetCommitTransaction",
        );
    }

    pub fn rollback(&self) {
        // SAFETY: a live session in a transaction.
        check(unsafe { j::JetRollback(self.session, 0) }, "JetRollback");
    }

    /// Ends cleanly: every page written, the databases marked shut down.
    pub fn close(self) {
        // SAFETY: the session and instance this value owns.
        unsafe {
            check(j::JetEndSession(self.session, 0), "JetEndSession");
            check(
                j::JetTerm2(self.instance, j::JET_bitTermComplete),
                "JetTerm",
            );
        }
    }
}

pub struct Table<'a> {
    engine: &'a Engine,
    id: JET_TABLEID,
    name: String,
}

impl Table<'_> {
    /// Closes the cursor. Ending the session closes those left open.
    pub fn close(self) {
        // SAFETY: the cursor this value owns.
        check(
            unsafe { j::JetCloseTable(self.engine.session, self.id) },
            "JetCloseTable",
        );
    }

    pub fn add_column(&self, name: &str, coltyp: u32, grbit: u32, default: Option<&[u8]>) -> u32 {
        let name = wide(name);
        let definition = j::JET_COLUMNDEF {
            cbStruct: size_of::<j::JET_COLUMNDEF>() as u32,
            columnid: 0,
            coltyp,
            wCountry: 0,
            langid: 0,
            // Unicode text.
            cp: 1200,
            wCollate: 0,
            cbMax: 0,
            grbit,
        };
        let (value, len) = default.map_or((null(), 0), |v| {
            (v.as_ptr().cast::<c_void>(), v.len() as u32)
        });
        let mut id = 0;
        // SAFETY: the definition and default live for the call.
        check(
            unsafe {
                j::JetAddColumnW(
                    self.engine.session,
                    self.id,
                    name.as_ptr(),
                    &definition,
                    value,
                    len,
                    &mut id,
                )
            },
            "JetAddColumn",
        );
        id
    }

    /// An index over `columns`, each written `+Name` or `-Name`.
    pub fn add_index(&self, name: &str, columns: &[&str], unique: bool, primary: bool) {
        let name = wide(name);
        let mut key: Vec<u16> = columns.iter().flat_map(|c| wide(c)).collect();
        key.push(0);
        let mut grbit = 0;
        if primary {
            grbit |= j::JET_bitIndexPrimary;
        }
        if unique {
            grbit |= j::JET_bitIndexUnique;
        }
        // SAFETY: `key` ends with two terminators, as the call requires.
        check(
            unsafe {
                j::JetCreateIndexW(
                    self.engine.session,
                    self.id,
                    name.as_ptr(),
                    grbit,
                    key.as_ptr(),
                    (key.len() * 2) as u32,
                    80,
                )
            },
            "JetCreateIndex",
        );
    }

    fn prepare(&self, kind: u32) {
        // SAFETY: a live cursor.
        check(
            unsafe { j::JetPrepareUpdate(self.engine.session, self.id, kind) },
            "JetPrepareUpdate",
        );
    }

    pub fn insert(&self) {
        self.prepare(j::JET_prepInsert);
    }

    pub fn replace(&self) {
        self.prepare(j::JET_prepReplace);
    }

    pub fn set(&self, column: u32, data: &[u8]) {
        self.set_at(column, data, 0, 0);
    }

    /// Sets the value number `sequence` of a multi-valued column (0 appends one), with `grbit`.
    pub fn set_at(&self, column: u32, data: &[u8], sequence: u32, grbit: u32) {
        let info = j::JET_SETINFO {
            cbStruct: size_of::<j::JET_SETINFO>() as u32,
            ibLongValue: 0,
            itagSequence: sequence,
        };
        // SAFETY: `data` and `info` live for the call.
        check(
            unsafe {
                j::JetSetColumn(
                    self.engine.session,
                    self.id,
                    column,
                    data.as_ptr().cast(),
                    data.len() as u32,
                    grbit,
                    &info,
                )
            },
            "JetSetColumn",
        );
    }

    /// Writes a few bytes of a long value in place, at `offset`.
    pub fn overwrite(&self, column: u32, data: &[u8], offset: u32) {
        let info = j::JET_SETINFO {
            cbStruct: size_of::<j::JET_SETINFO>() as u32,
            ibLongValue: offset,
            itagSequence: 1,
        };
        // SAFETY: `data` and `info` live for the call.
        check(
            unsafe {
                j::JetSetColumn(
                    self.engine.session,
                    self.id,
                    column,
                    data.as_ptr().cast(),
                    data.len() as u32,
                    j::JET_bitSetOverwriteLV,
                    &info,
                )
            },
            "JetSetColumn",
        );
    }

    pub fn save(&self) {
        // SAFETY: a prepared cursor; no bookmark asked for.
        check(
            unsafe { j::JetUpdate(self.engine.session, self.id, null_mut(), 0, null_mut()) },
            "JetUpdate",
        );
    }

    /// The current row as a line of the list of deletes.
    fn line(&self) -> String {
        let mut line = self.name.clone();
        // Fixed columns are numbered from 1, variable ones from 128; long values are left out.
        for column in (1..=16).chain(128..=136) {
            let mut value = [0u8; 512];
            let mut actual = 0u32;
            // SAFETY: the buffer is as long as the size given, and `actual` outlives the call.
            let err = unsafe {
                j::JetRetrieveColumn(
                    self.engine.session,
                    self.id,
                    column,
                    value.as_mut_ptr().cast(),
                    value.len() as u32,
                    &mut actual,
                    0,
                    null_mut(),
                )
            };
            // An error for a column the table has not; 1004 is a null.
            if err < 0 || err == 1004 {
                continue;
            }
            line.push_str(&format!("\t{column}="));
            for byte in value.iter().take(actual as usize) {
                line.push_str(&format!("{byte:02x}"));
            }
        }
        line
    }

    pub fn delete(&self) {
        if let Some(path) = DELETED.get() {
            let written = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .and_then(|mut file| writeln!(file, "{}", self.line()));
            if let Err(error) = written {
                eprintln!("{path}: {error}");
                std::process::exit(1);
            }
        }
        // SAFETY: a cursor on a row.
        check(
            unsafe { j::JetDelete(self.engine.session, self.id) },
            "JetDelete",
        );
    }

    /// Adds `delta`, of the column's width, to an escrow column.
    pub fn escrow(&self, column: u32, delta: &[u8]) {
        // SAFETY: `delta` in, nothing asked back.
        check(
            unsafe {
                j::JetEscrowUpdate(
                    self.engine.session,
                    self.id,
                    column,
                    delta.as_ptr().cast(),
                    delta.len() as u32,
                    null_mut(),
                    0,
                    null_mut(),
                    0,
                )
            },
            "JetEscrowUpdate",
        );
    }

    /// A four-byte column of the current row.
    pub fn number(&self, column: u32) -> u32 {
        let mut value = [0u8; 4];
        let mut actual = 0u32;
        // SAFETY: the buffer is as long as the size given, and `actual` outlives the call.
        let err = unsafe {
            j::JetRetrieveColumn(
                self.engine.session,
                self.id,
                column,
                value.as_mut_ptr().cast(),
                value.len() as u32,
                &mut actual,
                0,
                null_mut(),
            )
        };
        check(err, "JetRetrieveColumn");
        u32::from_le_bytes(value)
    }

    /// Moves the cursor; `false` past either end.
    pub fn step(&self, rows: i32) -> bool {
        // SAFETY: a live cursor.
        let err = unsafe { j::JetMove(self.engine.session, self.id, rows, 0) };
        // No current record.
        if err == -1603 {
            return false;
        }
        check(err, "JetMove");
        true
    }

    pub fn last(&self) -> bool {
        self.step(j::JET_MoveLast as i32)
    }

    pub fn first(&self) -> bool {
        self.step(j::JET_MoveFirst as i32)
    }
}
