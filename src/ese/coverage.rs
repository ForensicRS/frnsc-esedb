//! What of a database a parser reads, so the rest is named instead of left looking absent.

use crate::EseDb;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    /// The parser's id.
    pub parser: &'static str,
    /// The database needs its transaction logs, which are not replayed.
    pub dirty: bool,
    /// Tables the parser does not read, the engine's own `MSys` tables aside.
    pub unparsed_tables: Vec<String>,
    pub catalog_incomplete: bool,
}

/// Tables only a UAL database has.
const UAL_MARKS: [&str; 3] = ["ROLE_IDS", "ROLE_ACCESS", "CHAINED_DATABASES"];

fn parser_for(db: &EseDb) -> Option<&'static str> {
    let has = |name: &str| db.catalog().table(name).is_some();
    if has(crate::srum::ID_MAP_TABLE) {
        Some(crate::srum::parser::PARSER_ID)
    } else if UAL_MARKS.iter().any(|t| has(t)) {
        Some(crate::ual::PARSER_ID)
    } else if db
        .catalog()
        .table(crate::webcache::CONTAINERS)
        .is_some_and(|t| t.columns.iter().any(|c| c.name == "ContainerId"))
    {
        Some(crate::webcache::PARSER_ID)
    } else if has(crate::search::PROPERTY_STORE) {
        Some(crate::search::PARSER_ID)
    } else if [crate::bits::JOBS, crate::bits::FILES].iter().all(|t| {
        db.catalog()
            .table(t)
            .is_some_and(|t| t.columns.iter().any(|c| c.name == "Blob"))
    }) {
        Some(crate::bits::PARSER_ID)
    } else if has(crate::ntds::DATA) && has(crate::ntds::LINKS) {
        Some(crate::ntds::PARSER_ID)
    } else if db
        .catalog()
        .table(crate::update_history::HISTORY)
        .is_some_and(|t| {
            ["UpdateId", "Date"]
                .iter()
                .all(|name| t.columns.iter().any(|c| c.name == *name))
        })
    {
        Some(crate::update_history::PARSER_ID)
    } else {
        None
    }
}

fn reads(parser: &str, table: &str) -> bool {
    use crate::srum::tables::*;
    if parser == crate::webcache::PARSER_ID {
        return table.eq_ignore_ascii_case(crate::webcache::CONTAINERS)
            || crate::webcache::is_entry_table(table);
    }
    if parser == crate::search::PARSER_ID {
        return [
            crate::search::PROPERTY_STORE,
            crate::search::GATHER,
            crate::search::GATHER_PATHS,
        ]
        .iter()
        .any(|t| t.eq_ignore_ascii_case(table));
    }
    if parser == crate::bits::PARSER_ID {
        return [crate::bits::JOBS, crate::bits::FILES]
            .iter()
            .any(|t| t.eq_ignore_ascii_case(table));
    }
    if parser == crate::ntds::PARSER_ID {
        return [crate::ntds::DATA, crate::ntds::LINKS]
            .iter()
            .any(|t| t.eq_ignore_ascii_case(table));
    }
    if parser == crate::update_history::PARSER_ID {
        return table.eq_ignore_ascii_case(crate::update_history::HISTORY);
    }
    let srum = [
        crate::srum::ID_MAP_TABLE,
        app_resource::TABLE_GUID,
        app_timeline::TABLE_GUID,
        energy_estimation::TABLE_GUID,
        energy_lt::TABLE_GUID,
        energy_usage::TABLE_GUID,
        network_connectivity::TABLE_GUID,
        network_usage::TABLE_GUID,
        push_notification::TABLE_GUID,
        vfu::TABLE_GUID,
    ];
    let tables: &[&str] = if parser == crate::ual::PARSER_ID {
        &crate::ual::TABLES
    } else {
        &srum
    };
    tables.iter().any(|t| t.eq_ignore_ascii_case(table))
}

/// The id of the parser that reads `table` of this database.
pub fn parser_of(db: &EseDb, table: &str) -> Option<&'static str> {
    parser_for(db).filter(|parser| reads(parser, table))
}

/// The column that names a row of `table` when nobody chose one: SRUM and WebCache number their
/// rows.
pub fn default_key(db: &EseDb, table: &str) -> &'static [&'static str] {
    if parser_for(db) == Some(crate::search::PARSER_ID) {
        return if table.eq_ignore_ascii_case(crate::search::PROPERTY_STORE) {
            &["WorkID"]
        } else if table.eq_ignore_ascii_case(crate::search::GATHER) {
            &["DocumentID"]
        } else if table.eq_ignore_ascii_case(crate::search::GATHER_PATHS) {
            &["Scope"]
        } else {
            &[]
        };
    }
    if parser_for(db) == Some(crate::bits::PARSER_ID) {
        return match reads(crate::bits::PARSER_ID, table) {
            true => &["Id"],
            false => &[],
        };
    }
    if parser_for(db) == Some(crate::ntds::PARSER_ID) {
        return match table.eq_ignore_ascii_case(crate::ntds::DATA) {
            true => &["DNT_col"],
            false => &[],
        };
    }
    if parser_for(db) == Some(crate::update_history::PARSER_ID) {
        return match table.eq_ignore_ascii_case(crate::update_history::HISTORY) {
            true => &["IdEvent"],
            false => &[],
        };
    }
    if parser_for(db) == Some(crate::webcache::PARSER_ID) {
        return match crate::webcache::is_entry_table(table) {
            true => &["EntryId"],
            false => &[],
        };
    }
    let numbered = db
        .table(table)
        .is_ok_and(|t| t.columns().iter().any(|c| c.name == "AutoIncId"));
    if numbered && parser_for(db) == Some(crate::srum::parser::PARSER_ID) {
        &["AutoIncId"]
    } else {
        &[]
    }
}

/// `None` for a database no parser covers.
pub fn coverage(db: &EseDb) -> Option<Coverage> {
    let parser = parser_for(db)?;
    Some(Coverage {
        parser,
        dirty: db.header().requires_log_replay(),
        unparsed_tables: db
            .table_names()
            .into_iter()
            .filter(|t| !t.starts_with("MSys") && !reads(parser, t))
            .map(str::to_string)
            .collect(),
        catalog_incomplete: db.catalog_incomplete().is_some(),
    })
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::ese::column::ColumnType;
    use crate::fixtures::{EseDbBuilder, Record, TableBuilder, srum::srum_builder, ual};

    fn open(builder: EseDbBuilder) -> EseDb {
        EseDb::from_bytes(builder.build().unwrap()).unwrap()
    }

    fn extra(builder: EseDbBuilder, name: &str) -> EseDbBuilder {
        builder.with_table(
            TableBuilder::new(name, &[(1, ColumnType::Long, "Id")])
                .with_row(Record::new().long(1, 1)),
        )
    }

    #[test]
    fn a_table_without_a_parser_is_listed() {
        let db = open(extra(extra(srum_builder(), "{NEW-TABLE}"), "MSysObjids"));
        let found = coverage(&db).unwrap();
        assert_eq!(found.parser, "windows.srum");
        assert_eq!(found.unparsed_tables, ["{NEW-TABLE}"]);
        assert!(!found.dirty && !found.catalog_incomplete);
    }

    #[test]
    fn a_windows_search_database_is_covered() {
        let db = open(crate::fixtures::search::builder());
        let found = coverage(&db).unwrap();
        assert_eq!(found.parser, "windows.search");
        assert_eq!(found.unparsed_tables, ["SystemIndex_1"]);
        assert_eq!(default_key(&db, "SystemIndex_PropertyStore"), ["WorkID"]);
    }

    #[test]
    fn a_dirty_database_says_so() {
        assert!(coverage(&open(srum_builder().dirty())).unwrap().dirty);
    }

    #[test]
    fn a_ual_database_is_covered() {
        for bytes in [ual::client_database(), ual::system_identity_database()] {
            let db = EseDb::from_bytes(bytes.unwrap()).unwrap();
            let found = coverage(&db).unwrap();
            assert_eq!(found.parser, "windows.ual");
            assert!(found.unparsed_tables.is_empty());
        }
    }

    #[test]
    fn a_directory_database_is_covered() {
        let db = EseDb::from_bytes(crate::fixtures::ntds::sample().unwrap()).unwrap();
        let found = coverage(&db).unwrap();
        assert_eq!(found.parser, "windows.ntds");
        assert_eq!(found.unparsed_tables, [""; 0]);
        assert_eq!(default_key(&db, "datatable"), ["DNT_col"]);
    }

    #[test]
    fn an_update_database_is_covered() {
        let db = EseDb::from_bytes(crate::fixtures::update_history::sample().unwrap()).unwrap();
        let found = coverage(&db).unwrap();
        assert_eq!(found.parser, "windows.update_history");
        assert_eq!(default_key(&db, "tbHistory"), ["IdEvent"]);
    }

    #[test]
    fn a_bits_database_is_covered() {
        use crate::fixtures::bits::{Job, database, file_blob, row};
        let db = open(database(
            vec![row(1, Job::default().blob())],
            vec![row(7, file_blob("C:\\a", "http://192.0.2.1/a", 0, None))],
        ));
        let found = coverage(&db).unwrap();
        assert_eq!(found.parser, "windows.bits");
        assert_eq!(found.unparsed_tables, [""; 0]);
        assert_eq!(default_key(&db, "Jobs"), ["Id"]);
    }

    #[test]
    fn a_webcache_database_is_covered_and_names_what_is_not_read() {
        let bytes = crate::fixtures::webcache::builder();
        let db = open(extra(bytes, "HstsEntryEx_4"));
        let found = coverage(&db).unwrap();
        assert_eq!(found.parser, "windows.webcache");
        assert_eq!(found.unparsed_tables, ["HstsEntryEx_4"]);
        assert_eq!(default_key(&db, "Container_1"), ["EntryId"]);
        assert_eq!(default_key(&db, "Containers"), [""; 0]);
    }

    #[test]
    fn another_database_has_no_coverage() {
        let db = open(extra(EseDbBuilder::new(), "Containers"));
        assert_eq!(coverage(&db), None);
        assert_eq!(parser_of(&db, "Containers"), None);
    }
}
