//! The log set that belongs to a database, found beside it.

use std::sync::Arc;

use forensic_rs::err::ForensicResult;
use forensic_rs::prelude::*;
use forensic_rs::traits::vfs::VFileType;

use super::history::{Entry, Fate, Followed, Version, read_logs};
use super::{ChangeKind, Options, ReplayError};
use crate::EseDb;
use crate::ese::lgpos::Lgpos;
use crate::ese::log::EseLogSet;
use crate::ese::log::set::unreadable_logs;

/// The folder some databases keep their logs in, under their own: Windows Update's does.
const LOG_FOLDER: &str = "Logs";

/// The folders a database's logs can be in: its own, then [`LOG_FOLDER`] under it, whatever its
/// case. A link is not followed: it can lead out of the evidence.
fn log_folders(fs: &Arc<dyn FileSystem>, path: &FPath) -> Vec<FPathBuf> {
    let Some(dir) = path.parent() else {
        return Vec::new();
    };
    let mut folders = vec![dir.to_owned()];
    // A folder that cannot be listed says so where its logs are looked for.
    let Ok(entries) = fs.read_dir(dir) else {
        return folders;
    };
    let mut below: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type == VFileType::Directory)
        .filter_map(|e| e.file_name().map(str::to_string))
        .filter(|n| n.eq_ignore_ascii_case(LOG_FOLDER))
        .collect();
    below.sort_unstable();
    folders.extend(below.iter().map(|name| dir.join(name)));
    folders
}

/// The set read, and the folders whose set for the same database was not.
struct Found {
    set: Option<EseLogSet>,
    others: Vec<FPathBuf>,
}

/// How far a set reaches: its last generation, then how many of them it has.
fn reach(set: &EseLogSet) -> (u32, usize) {
    let last = set.entries.iter().map(|e| e.header.generation).max();
    (last.unwrap_or_default(), set.entries.len())
}

/// The set that reaches furthest; of two as long, the one in [`LOG_FOLDER`], where the engine
/// that keeps one there writes.
fn find_set(db: &EseDb, fs: &Arc<dyn FileSystem>, path: &FPath) -> ForensicResult<Found> {
    let mut chosen: Option<(EseLogSet, FPathBuf)> = None;
    let mut others = Vec::new();
    for dir in log_folders(fs, path) {
        let sets = EseLogSet::discover_in(fs, dir.clone())?;
        let Some(set) = sets
            .into_iter()
            .find(|set| set.log_signature == db.header().log_signature.raw)
        else {
            continue;
        };
        match &chosen {
            Some((held, _)) if reach(held) > reach(&set) => others.push(dir),
            _ => others.extend(chosen.replace((set, dir)).map(|(_, dir)| dir)),
        }
    }
    Ok(Found {
        set: chosen.map(|(set, _)| set),
        others,
    })
}

/// The log set in the folder of the database at `path`, or in `Logs` under it, whose logs are
/// `db`'s, by signature and never by name. `None` when neither holds one.
pub fn logs_beside(
    db: &EseDb,
    fs: &Arc<dyn FileSystem>,
    path: &FPath,
) -> ForensicResult<Option<EseLogSet>> {
    Ok(find_set(db, fs, path)?.set)
}

/// Whether a file is named as an ESE log: three characters, then nothing, `tmp` or a
/// generation. `Logs` is a common name for a folder, and other programs' logs are not ours.
fn named_as_a_log(name: &str) -> bool {
    let stem = name.rsplit_once('.').map_or(name, |(stem, _)| stem);
    let Some((_, rest)) = stem.split_at_checked(3) else {
        return false;
    };
    rest.is_empty()
        || rest.eq_ignore_ascii_case("tmp")
        || ((4..=8).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// A database read with its logs, for the parsers: a dirty one for its rows and deletes, a
/// clean one for the deletes alone.
pub(crate) struct Logged {
    pub set: EseLogSet,
    followed: Followed,
    /// The database as the file has it, when the rows are read from the recovered one.
    file: Option<EseDb>,
    /// Pages the replay changed, in order.
    pub changed: Vec<u32>,
    /// Why the logs could not be replayed: the rows are then the file's.
    pub refused: Option<ReplayError>,
    /// Where reading the logs stopped short of their end.
    pub stopped_at: Vec<Lgpos>,
    /// Folders holding another set for this database, which was not read.
    pub others: Vec<FPathBuf>,
}

impl Logged {
    /// The changes the logs hold. `rows` is the database [`recover`] gave.
    pub fn changes(&self, rows: &EseDb, visit: &mut dyn FnMut(Entry<'_>)) {
        let file = self.file.as_ref().unwrap_or(rows);
        self.followed.changes(rows, file, &self.set, visit);
    }

    /// Whether the row `entry` removed is a record, not only part of the history: see
    /// [`Followed::recordable`].
    pub fn is_record(&self, entry: &Entry<'_>) -> bool {
        self.followed.recordable(entry)
    }
}

/// What a parser has to say about reading `path`, whose rows are `rows`, through its logs.
pub(crate) fn problems(
    logs: &ForensicResult<Option<Logged>>,
    rows: &EseDb,
    fs: &Arc<dyn FileSystem>,
    artifact: &'static str,
    path: &FPath,
) -> Vec<ForensicError> {
    let unread = |names: &[String]| {
        (!names.is_empty()).then(|| {
            ForensicError::invalid_format(
                artifact,
                format!(
                    "{path}: log file(s) beside it could not be read, and what they hold is not \
                     in these records: {}",
                    names.join(", ")
                ),
            )
        })
    };
    let mut said = Vec::new();
    match logs {
        Ok(Some(logs)) => {
            said.extend(unread(&logs.set.unread));
            for other in &logs.others {
                said.push(ForensicError::invalid_format(
                    artifact,
                    format!(
                        "{path}: two log sets match it; the one that reaches further was read, \
                         and not the one in {other}"
                    ),
                ));
            }
            if let Some(why) = &logs.refused {
                said.push(ForensicError::invalid_format(
                    artifact,
                    format!(
                        "{path}: its transaction logs could not be replayed ({why}): the records \
                         are the file's"
                    ),
                ));
            }
            if let Some(at) = logs.stopped_at.first() {
                said.push(ForensicError::invalid_format(
                    artifact,
                    format!("{path}: reading its transaction logs stopped at {at:?}"),
                ));
            }
        }
        Ok(None) => {
            said.extend(rows.unreplayed_logs(artifact, path.as_str()));
            // Only a database that needs its logs is missing anything here.
            if rows.header().requires_log_replay() {
                for (i, dir) in log_folders(fs, path).into_iter().enumerate() {
                    let Ok(mut names) = unreadable_logs(fs.as_ref(), dir.as_path()) else {
                        continue;
                    };
                    if i > 0 {
                        names.retain(|name| named_as_a_log(name));
                    }
                    said.extend(unread(&names));
                }
            }
        }
        Err(e) => {
            said.extend(rows.unreplayed_logs(artifact, path.as_str()));
            said.push(ForensicError::other(
                artifact,
                format!("{path}: looking for its transaction logs: {e}"),
            ));
        }
    }
    said
}

/// Whether `entry` is a row a committed delete removed.
pub(crate) fn removed(entry: &Entry<'_>) -> bool {
    entry.change.kind == ChangeKind::Deleted
        && !entry.change.long_value
        && matches!(entry.fate, Fate::Committed | Fate::NoTransaction)
}

/// Marks the record of a row the logs deleted, with where they say so.
pub(crate) fn mark_deleted(data: &mut ForensicData, at: Lgpos, not_read: &[String]) {
    if !not_read.is_empty() {
        data.set("ese.log.not_read", not_read.join(","));
    }
    data.set("ese.log.deleted", "true");
    data.set("ese.log.generation", u64::from(at.generation));
    data.set("ese.log.sector", u64::from(at.sector));
    data.set("ese.log.byte", u64::from(at.byte));
}

/// [`mark_deleted`] for the row version `entry` removed, saying where the values are from when
/// the delete does not carry them, and that it is from an earlier attachment when it is.
pub(crate) fn mark_record(data: &mut ForensicData, entry: &Entry<'_>, version: &Version) {
    mark_deleted(data, entry.change.at, &version.not_read);
    if let Some(from) = version.from {
        let from = format!("{}:{}:{}", from.generation, from.sector, from.byte);
        data.set("ese.log.values_from", from);
    }
    if entry.change.before_attach {
        data.set("ese.log.before_attach", "true");
    }
}

/// The note for the deleted rows of `path` whose values the logs hold but which are no record.
pub(crate) fn held_deletes(artifact: &str, path: &str, count: u64) -> ForensicError {
    ForensicError::missing_data(
        "rows deleted in the logs",
        format!(
            "{artifact}: {path}: {count} deleted row(s) have values in the logs but are not \
             records, because the logs are not shown to have left this database as it is; they \
             are in the log history"
        )
        .into(),
    )
}

/// The note for the deletes of `path` the logs give no values for.
pub(crate) fn lost_deletes(artifact: &str, path: &str, count: u64) -> ForensicError {
    ForensicError::missing_data(
        "rows deleted in the logs",
        format!(
            "{artifact}: {path}: {count} deleted row(s) have no values in the logs; those still \
             flagged in the database are recovered with --recover-deleted"
        )
        .into(),
    )
}

/// The note for the deleted rows of `path` whose logged values make no record.
pub(crate) fn unreadable_deletes(artifact: &str, path: &str, count: u64) -> ForensicError {
    ForensicError::missing_data(
        "rows deleted in the logs",
        format!(
            "{artifact}: {path}: {count} deleted row(s) could not be read as records from the \
             values the logs hold; they are in the log history"
        )
        .into(),
    )
}

/// The database to read rows from: `file` as its logs leave it when it needs them and they are
/// beside it, and `file` otherwise. Logs beside a clean database are read for their deletes.
pub(crate) fn recover(
    file: EseDb,
    fs: &Arc<dyn FileSystem>,
    path: &FPath,
    options: Options,
) -> (EseDb, ForensicResult<Option<Logged>>) {
    let file = match path.file_name() {
        Some(name) => file.with_file_name(name),
        None => file,
    };
    let clean = !file.header().requires_log_replay();
    let (set, others) = match find_set(&file, fs, path) {
        Ok(Found {
            set: Some(set),
            others,
        }) => (set, others),
        Ok(_) => return (file, Ok(None)),
        Err(e) => return (file, Err(e)),
    };
    let read = read_logs(&file, &set, options);
    let mut logged = Logged {
        set,
        followed: read.followed,
        file: None,
        changed: Vec::new(),
        refused: None,
        stopped_at: read.stopped_at,
        others,
    };
    match read.replayed {
        // A clean database's rows are the file's, and logs that are not its own say nothing.
        Ok((_, report)) if clean => {
            logged.stopped_at.extend(report.cut_off);
            (file, Ok(Some(logged)))
        }
        // Logs that attach no such database, or a file of another name, are not its own.
        Err(ReplayError::NotAttached | ReplayError::AttachedAs(_)) if clean => (file, Ok(None)),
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
    fn a_deleted_record_names_the_columns_that_were_not_read() {
        let store = ProvenanceStore::new();
        let source = store.register_source(SourceKey::Path("db".into()));
        let id = source.mint(Acquisition::ImageRead, Recovery::LogReplayed);
        let mut data = ForensicData::new("host", Artifact::from(WindowsArtifacts::SRU), id);
        let names = ["IdBlob".to_string(), "Name".to_string()];
        mark_deleted(&mut data, Lgpos::default(), &names);
        assert_eq!(data.field_as_str("ese.log.not_read"), Some("IdBlob,Name"));
    }

    #[test]
    fn only_the_databases_own_log_set_is_found() {
        assert!(found("own", true, true));
        assert!(!found("foreign", true, false));
        assert!(!found("none", false, true));
    }
}

#[cfg(all(test, unix))]
mod link_tests {
    use std::sync::Arc;

    use forensic_rs::core::fs::StdVirtualFS;
    use forensic_rs::prelude::*;

    use super::log_folders;

    #[test]
    fn a_link_named_logs_is_not_followed() {
        let dir = std::env::temp_dir().join(format!("esedb-link-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("outside")).unwrap();
        std::fs::create_dir_all(dir.join("evidence")).unwrap();
        std::os::unix::fs::symlink(dir.join("outside"), dir.join("evidence/Logs")).unwrap();
        let fs: Arc<dyn FileSystem> = Arc::new(StdVirtualFS::new());
        let database = dir.join("evidence/DataStore.edb");
        let path = FPathBuf::from(database.to_str().unwrap());
        let folders = log_folders(&fs, path.as_path());
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(folders.len(), 1, "{folders:?}");
    }
}
