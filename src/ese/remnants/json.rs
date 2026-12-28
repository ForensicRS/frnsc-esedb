//! One record of [`super::scan_table`] as a JSON object.

use forensic_rs::provenance::Locus;
use forensic_rs::utils::time::ForensicTimestamp;
use serde_json::{Map, Value, json};

use super::{Image, Labelled, Relation, State};
use crate::ese::column::{EseDateTime, OwnedColumnValue};
use crate::ese::db::Row;
use crate::ese::log::replay::ChangeKind;
use crate::ese::log::replay::history::{Entry, Fate, Version};

pub fn state_name(state: State) -> &'static str {
    match state {
        State::Current => "current",
        State::FlaggedDeleted => "flagged_deleted",
        State::Carved => "carved",
        State::NeverCommitted => "never_committed",
        State::FileOnly => "file_only",
    }
}

pub fn relation_name(relation: Relation) -> &'static str {
    match relation {
        Relation::NoneCurrent => "none_current",
        Relation::Same => "same",
        Relation::Differs => "differs",
        Relation::PartlyCompared => "partly_compared",
        Relation::NotCompared => "not_compared",
    }
}

fn iso(ts: ForensicTimestamp) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:07}Z",
        ts.year(),
        ts.month(),
        ts.day(),
        ts.hour(),
        ts.minute(),
        ts.second(),
        ts.nanoseconds() / 100
    )
}

/// A `DateTime` column holds an OLE date, or in some databases a `FILETIME`. The stored bytes
/// are kept, with the reading used.
fn date(value: &EseDateTime) -> Value {
    // 1601-01-01 to about year 4700, as FILETIME.
    const FILETIME: std::ops::Range<u64> = (1 << 56)..(1 << 60);
    let days = f64::from_bits(value.raw());
    // A FILETIME's bytes read as a double are a vanishing fraction of a day.
    let (time, read_as) = if days.abs() >= 1.0 {
        (value.ole(), "ole")
    } else if FILETIME.contains(&value.raw()) {
        (value.filetime(), "filetime")
    } else {
        (None, "none")
    };
    json!({
        "raw": value.raw(),
        "time": time.map(iso),
        "read_as": time.map(|_| read_as),
    })
}

fn value(v: &OwnedColumnValue) -> Value {
    use OwnedColumnValue as V;
    match v {
        V::Nil => Value::Null,
        V::Bit(v) => json!(v),
        V::UnsignedByte(v) => json!(v),
        V::Short(v) => json!(v),
        V::UnsignedShort(v) => json!(v),
        V::Long(v) => json!(v),
        V::UnsignedLong(v) => json!(v),
        V::Currency(v) | V::LongLong(v) => json!(v),
        // JSON has no NaN or infinity.
        V::IEEESingle(f) if !f.is_finite() => json!(v.to_string()),
        V::IEEEDouble(f) if !f.is_finite() => json!(v.to_string()),
        V::IEEESingle(f) => json!(f),
        V::IEEEDouble(f) => json!(f),
        V::DateTime(d) => date(d),
        V::Text(_) | V::LongText(_) | V::GUID(_) | V::Binary(_) | V::LongBinary(_) => {
            json!(v.to_string())
        }
        V::MultiValue(m) => Value::Array(m.values.iter().map(value).collect()),
    }
}

/// Whether `wanted` is this value as [`line`] prints it; a date also by its time or its stored
/// number. A null matches nothing.
pub fn matches(v: &OwnedColumnValue, wanted: &str) -> bool {
    let is = |v: &Value| match v {
        Value::Null => false,
        Value::String(s) => s == wanted,
        other => other.to_string().as_str() == wanted,
    };
    match value(v) {
        Value::Object(date) => date.get("time").is_some_and(is) || date.get("raw").is_some_and(is),
        Value::Array(values) => values.iter().any(is),
        other => is(&other),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn fate_name(fate: Fate) -> &'static str {
    match fate {
        Fate::Committed => "committed",
        Fate::RolledBack => "rolled_back",
        Fate::Unfinished => "unfinished",
        Fate::GivenUp => "given_up",
        Fate::NoTransaction => "no_transaction",
        Fate::Unknown => "unknown",
    }
}

fn change_name(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Inserted => "inserted",
        ChangeKind::Updated => "updated",
        ChangeKind::Deleted => "deleted",
        ChangeKind::Purged => "purged",
        ChangeKind::Undone => "undone",
    }
}

fn columns(row: &Row) -> Map<String, Value> {
    row.iter()
        .map(|(name, v)| (name.to_string(), value(v)))
        .collect()
}

/// Its columns, or the stored bytes when it is not a row.
fn version(version: &Option<Version>) -> Value {
    match version {
        None => Value::Null,
        Some(Version {
            row: Some(row),
            not_read,
            ..
        }) => json!({"columns": columns(row), "not_read": not_read}),
        Some(Version { raw, .. }) => json!({"hex": hex(raw)}),
    }
}

/// One logged change as one object.
pub fn history_line(database: &str, entry: &Entry<'_>) -> Value {
    let change = entry.change;
    let mut out = json!({
        "database": database,
        "table": change.table,
        "change": change_name(change.kind),
        "takes_back": change.takes_back.map(change_name),
        "fate": fate_name(entry.fate),
        "log": {
            "generation": change.at.generation,
            "sector": change.at.sector,
            "byte": change.at.byte,
        },
        "transaction": change
            .transaction
            .map(|t| json!({"session": t.session, "number": t.number})),
        "page": change.page,
        "key": hex(&change.key),
        "long_value": change.long_value,
        "reused": change.reused,
        "verified": change.verified,
        "in_file": change.in_file,
        "before": version(&entry.before),
        "after": version(&entry.after),
        "overwritten": version(&entry.overwritten),
    });
    // A value the database no longer held for the change, and the record that logged it.
    let from = [&entry.before, &entry.overwritten]
        .into_iter()
        .find_map(|version| version.as_ref()?.from);
    if let Some(from) = from {
        out["before_from"] = json!({
            "generation": from.generation,
            "sector": from.sector,
            "byte": from.byte,
        });
    }
    // Read from a recycled segment: which database it is of is not certain.
    if change.carved {
        out["carved"] = json!(true);
        out["database_match"] = json!("unverified");
        if let Some(line) = out.as_object_mut() {
            // Not compared with the file.
            line.remove("in_file");
        }
        // The run the transaction's number is counted in.
        if let Some(run) = change.run {
            out["transaction"]["run"] = json!(run);
        }
    }
    if change.before_attach {
        out["before_attach"] = json!(true);
    }
    // Without the page, the record itself is all there is of the values.
    if !change.verified || (entry.before.is_none() && entry.after.is_none()) {
        out["record_hex"] = json!(hex(&change.record));
    }
    out
}

/// The record as one object: where it is from, how it is labelled, and every column.
pub fn line(database: &str, record: &Labelled<'_>) -> Value {
    let columns = columns(record.row);
    let mut out = json!({
        "database": database,
        "table": record.table,
        "state": state_name(record.state),
        "relation": record.relation.map(relation_name),
        "not_read": record.not_read,
        "columns": columns,
    });
    if let Some(source) = record.source {
        out["image"] = json!(match source.image {
            Image::File => "file",
            Image::Replayed => "replayed",
        });
        out["replayed_page"] = json!(source.replayed_page);
    }
    match record.locus {
        Some(Locus::Record { page, slot }) => {
            out["page"] = json!(page);
            out["tag"] = json!(slot);
        }
        Some(Locus::PageOffset { page, offset }) => {
            out["page"] = json!(page);
            out["offset"] = json!(offset);
        }
        _ => {}
    }
    out
}

#[cfg(test)]
mod tst {
    use super::*;

    #[test]
    fn a_value_is_matched_as_it_is_printed() {
        let date = OwnedColumnValue::DateTime(EseDateTime::from_raw(133_000_000_000_000_000));
        assert!(matches(&date, "2022-06-18T04:26:40.0000000Z"));
        assert!(matches(&date, "133000000000000000"));
        assert!(!matches(&date, &date.to_string()));
        assert!(matches(&OwnedColumnValue::Long(7), "7"));
        assert!(!matches(&OwnedColumnValue::Nil, "null"));
    }

    #[test]
    fn a_date_keeps_its_bytes_and_says_how_it_was_read() {
        let ole = date(&EseDateTime::from_raw(45000.5f64.to_bits()));
        assert_eq!(ole["time"], "2023-03-15T12:00:00.0000000Z");
        assert_eq!(ole["read_as"], "ole");
        let filetime = date(&EseDateTime::from_raw(133_000_000_000_000_000));
        assert_eq!(filetime["read_as"], "filetime");
        assert!(filetime["time"].as_str().unwrap().starts_with("2022-"));
        assert_eq!(date(&EseDateTime::from_raw(0))["time"], Value::Null);
    }
}
