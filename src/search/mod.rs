//! Windows Search (`Windows.edb`): the items the indexer took in and their properties.
//!
//! A property's column is named `<number>[F]-System_Xxx`; the number differs between databases,
//! so a property is found by the name after it. Where the gatherer saw an item is a chain of rows
//! of `SystemIndex_GthrPth`.

pub mod parser;

use std::collections::{BTreeMap, BTreeSet};

pub use parser::{DEFINITION, PARSER_ID, WindowsSearchParserFactory, locate_databases};

/// The table of items and their properties.
pub(crate) const PROPERTY_STORE: &str = "SystemIndex_PropertyStore";
/// The table of what the gatherer crawled.
pub(crate) const GATHER: &str = "SystemIndex_Gthr";
/// The table of the folders the gatherer's items are in.
pub(crate) const GATHER_PATHS: &str = "SystemIndex_GthrPth";

/// The most folders one path is built from.
const MAX_DEPTH: usize = 256;
/// The most characters a path, or one name in it, is kept to: real paths are far shorter, and
/// every record of an item under a folder repeats it.
pub(crate) const MAX_PATH: usize = 4096;

/// The property a column holds: its name without the number.
pub(crate) fn property_name(column: &str) -> &str {
    match column.split_once('-') {
        Some((number, name))
            if !number.is_empty() && number.bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            name
        }
        _ => column,
    }
}

/// The strings of a property that holds several, as UTF-16 separated by NULs. `None` when the
/// bytes are anything else.
pub(crate) fn strings(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.len() & 1 != 0 {
        return None;
    }
    let units = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    let text: String = char::decode_utf16(units).collect::<Result<_, _>>().ok()?;
    if text.chars().any(|c| c != '\0' && c.is_control()) {
        return None;
    }
    let found: Vec<String> = text
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    (!found.is_empty()).then_some(found)
}

/// Where the gatherer says an item is.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Crawled {
    /// `file:C:/...`, or as much of it as the folders give.
    pub url: String,
    /// The volume's GUID, named in the chain of folders.
    pub volume: Option<String>,
    /// Part of the path is missing: a folder or a name is, or it was cut.
    pub partial: bool,
    /// The path was longer than [`MAX_PATH`]: its start is left out.
    pub cut: bool,
}

/// The path of the item `name` in the folder `scope`. `folders` maps a folder to its parent and
/// name. A name is `None` when it could not be read.
pub(crate) fn crawled(
    folders: &BTreeMap<u64, (u64, Option<String>)>,
    mut scope: u64,
    name: Option<&str>,
) -> Crawled {
    let mut chain = vec![name.unwrap_or_default()];
    let mut length = chain[0].chars().count();
    let mut unread = name.is_none();
    let mut cut = false;
    let mut seen = BTreeSet::new();
    // Each folder once, and no more of the chain than a path can hold.
    while let Some((parent, folder)) = folders.get(&scope) {
        if !seen.insert(scope) {
            break;
        }
        let folder = folder.as_deref();
        unread |= folder.is_none();
        let folder = folder.unwrap_or_default();
        length = length.saturating_add(folder.chars().count() + 1);
        if seen.len() > MAX_DEPTH || length > MAX_PATH {
            cut = true;
            break;
        }
        chain.push(folder);
        scope = *parent;
    }
    chain.reverse();
    let mut volume = None;
    let mut parts: Vec<&str> = Vec::with_capacity(chain.len());
    for part in chain {
        // Right after the scheme, slashes are the URL's own: `winrt://`, `file://server`.
        if parts.len() == 1 && part.len() > 1 && part.bytes().all(|b| b == b'/') {
            parts.push(part);
            continue;
        }
        let part = part.trim_end_matches('/');
        match part.strip_prefix('[').and_then(|p| p.strip_suffix(']')) {
            Some(guid) => volume = Some(guid.to_string()),
            None if part.is_empty() => {}
            None => parts.push(part),
        }
    }
    let scheme = parts.first().filter(|p| p.len() > 2 && p.ends_with(':'));
    let partial = scheme.is_none() || unread || cut;
    let url = match scheme {
        Some(scheme) => {
            let mut rest = &parts[1..];
            let mut url = scheme.to_string();
            if let Some(slashes) = rest.first().filter(|p| p.bytes().all(|b| b == b'/')) {
                url.push_str(slashes);
                rest = &rest[1..];
            }
            url + &rest.join("/")
        }
        None => parts.join("/"),
    };
    Crawled {
        url,
        volume,
        partial,
        cut,
    }
}

/// The Windows path a `file:` URL names.
pub(crate) fn file_path(url: &str) -> Option<String> {
    let path = url.strip_prefix("file:")?;
    (!path.is_empty()).then(|| path.replace('/', "\\"))
}

#[cfg(test)]
#[path = "tests.rs"]
mod tst;
