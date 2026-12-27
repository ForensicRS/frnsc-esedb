//! The log set that belongs to a database, found beside it.

use std::sync::Arc;

use forensic_rs::err::ForensicResult;
use forensic_rs::prelude::*;

use crate::EseDb;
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
