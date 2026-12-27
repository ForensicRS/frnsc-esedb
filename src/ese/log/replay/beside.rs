//! The log set that belongs to a database, found beside it.

use std::sync::Arc;

use forensic_rs::err::ForensicResult;
use forensic_rs::prelude::*;

use super::history::{Entry, Followed, read_logs};
use super::{Options, ReplayError};
use crate::EseDb;
use crate::ese::lgpos::Lgpos;
use crate::ese::log::EseLogSet;

/// The log set in the folder of the database at `path` whose logs are `db`'s, by signature and
/// never by name. `None` when the folder holds none.
pub fn logs_beside(
    db: &EseDb,
    fs: &Arc<dyn FileSystem>,
    path: &FPath,
) -> ForensicResult<Option<EseLogSet>> {
    let Some(dir) = path.parent() else {
        return Ok(None);
    };
    let sets = EseLogSet::discover_in(fs, dir.to_owned())?;
    Ok(sets
        .into_iter()
        .find(|set| set.log_signature == db.header().log_signature.raw))
}

/// A dirty database read through its logs, for the parsers.
pub(crate) struct Logged {
    set: EseLogSet,
    followed: Followed,
    /// The database as the file has it, when the rows are read from the recovered one.
    file: Option<EseDb>,
    /// Pages the replay changed, in order.
    pub changed: Vec<u32>,
    /// Why the logs could not be replayed: the rows are then the file's.
    pub refused: Option<ReplayError>,
    /// Where reading the logs stopped short of their end.
    pub stopped_at: Vec<Lgpos>,
}

impl Logged {
    /// The changes the logs hold. `rows` is the database [`recover`] gave.
    pub fn changes(&self, rows: &EseDb, visit: &mut dyn FnMut(Entry<'_>)) {
        let file = self.file.as_ref().unwrap_or(rows);
        self.followed.changes(rows, file, &self.set, visit);
    }
}

/// The database to read rows from: `file` as its logs leave it when it needs them and they are
/// beside it, and `file` otherwise.
pub(crate) fn recover(
    file: EseDb,
    fs: &Arc<dyn FileSystem>,
    path: &FPath,
) -> (EseDb, ForensicResult<Option<Logged>>) {
    if !file.header().requires_log_replay() {
        return (file, Ok(None));
    }
    let set = match logs_beside(&file, fs, path) {
        Ok(Some(set)) => set,
        Ok(None) => return (file, Ok(None)),
        Err(e) => return (file, Err(e)),
    };
    let read = read_logs(&file, &set, Options::default());
    let mut logged = Logged {
        set,
        followed: read.followed,
        file: None,
        changed: Vec::new(),
        refused: None,
        stopped_at: read.stopped_at,
    };
    match read.replayed {
        Ok((recovered, report)) => {
            logged.changed = report.pages_changed;
            logged.stopped_at.extend(report.cut_off);
            logged.file = Some(file);
            (recovered, Ok(Some(logged)))
        }
        Err(e) => {
            logged.refused = Some(e);
            (file, Ok(Some(logged)))
        }
    }
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::log::replay::tst::*;

    fn folder(test: &str, logs: bool) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("esedb-beside-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        if logs {
            let files = files(&[begin(), commit()], 8);
            std::fs::write(dir.join("log00001.log"), &files[0]).unwrap();
        }
        dir
    }

    fn found(test: &str, logs: bool, own: bool) -> bool {
        let dir = folder(test, logs);
        let signature = EseLogSet::discover(&dir)
            .unwrap()
            .first()
            .map(|s| s.log_signature);
        let db = database_with(5, |bytes| {
            if let Some(signature) = signature.filter(|_| own) {
                bytes[108..136].copy_from_slice(&signature);
            } else {
                bytes[108..136].fill(0xEE);
            }
        });
        let fs: Arc<dyn FileSystem> = Arc::new(StdVirtualFS::new());
        let path = FPathBuf::from(format!("{}/db.edb", dir.to_string_lossy()));
        let set = logs_beside(&db, &fs, path.as_path()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        set.is_some()
    }

    #[test]
    fn only_the_databases_own_log_set_is_found() {
        assert!(found("own", true, true));
        assert!(!found("foreign", true, false));
        assert!(!found("none", false, true));
    }
}
