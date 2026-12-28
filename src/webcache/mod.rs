//! WebCache (`WebCacheV01.dat`): what Internet Explorer 10+, legacy Edge and every program that
//! uses WinINet cached, visited and downloaded.
//!
//! `Containers` names each `Container_<id>` table: history, daily and weekly history, cached
//! content, cookies, downloads, DOM storage, and Microsoft's site compatibility lists, which are
//! not anything the user did. `CookieEntryEx_<n>` tables hold cookies by domain.
//!
//! Every time is a UTC `FILETIME` except one: a daily or weekly history entry's `ModifiedTime`
//! is the machine's **local** time, so it is never given as a timestamp.
//!
//! A cookie's value is a live session secret more often than not, so no record carries one
//! (`esedb export` shows it).

mod parser;
#[cfg(test)]
mod tests;

pub use parser::{DEFINITION, PARSER_ID, WebCacheParserFactory, locate_databases};

pub(crate) use parser::CONTAINERS;

/// Whether the parser makes records of the table `table`.
pub(crate) fn is_entry_table(table: &str) -> bool {
    parser::entry_table(table).is_some()
}

/// What a container holds, from its name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    History,
    DailyHistory,
    WeeklyHistory,
    Cache,
    Cookies,
    Download,
    DomStorage,
    /// A list of sites Microsoft ships for compatibility: not user activity.
    CompatList,
    Other,
    /// No row of `Containers` names the table.
    Unknown,
}

impl Kind {
    pub fn of(name: Option<&str>) -> Kind {
        let Some(name) = name else {
            return Kind::Unknown;
        };
        let lower = name.to_ascii_lowercase();
        if let Some((from, to)) = lower.strip_prefix("mshist01").and_then(period) {
            // A day's container spans one day, a week's seven.
            return match days(to).saturating_sub(days(from)) <= 1 {
                true => Kind::DailyHistory,
                false => Kind::WeeklyHistory,
            };
        }
        match lower.strip_prefix("microsoftedge_").unwrap_or(&lower) {
            "history" => Kind::History,
            "content" => Kind::Cache,
            "cookies" => Kind::Cookies,
            "iedownload" => Kind::Download,
            "domstore" => Kind::DomStorage,
            other if other.contains("iecompat") => Kind::CompatList,
            _ => Kind::Other,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::History => "history",
            Kind::DailyHistory => "daily_history",
            Kind::WeeklyHistory => "weekly_history",
            Kind::Cache => "cache",
            Kind::Cookies => "cookies",
            Kind::Download => "download",
            Kind::DomStorage => "dom_storage",
            Kind::CompatList => "compat_list",
            Kind::Other => "other",
            Kind::Unknown => "unknown",
        }
    }
}

/// A date as `(year, month, day)`.
type Date = (i64, i64, i64);

/// The two dates of `YYYYMMDDYYYYMMDD`.
fn period(digits: &str) -> Option<(Date, Date)> {
    if digits.len() != 16 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number = |from: usize, to: usize| digits[from..to].parse::<i64>().ok();
    let date = |at: usize| {
        let date = (
            number(at, at + 4)?,
            number(at + 4, at + 6)?,
            number(at + 6, at + 8)?,
        );
        ((1..=12).contains(&date.1) && (1..=31).contains(&date.2)).then_some(date)
    };
    Some((date(0)?, date(8)?))
}

/// Days from 1970-01-01 of a proleptic Gregorian date.
fn days((year, month, day): Date) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

/// The date `days` after 1970-01-01.
fn date_of(days: i64) -> Date {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let of_era = days - era * 146_097;
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * of_year + 2) / 153;
    let day = of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// A `FILETIME` that holds a local time, written without a zone. `None` for zero and for what
/// no four-digit year holds.
pub fn local_time(filetime: u64) -> Option<String> {
    if filetime == 0 {
        return None;
    }
    let seconds = i64::try_from(filetime / 10_000_000).ok()? - 11_644_473_600;
    let (year, month, day) = date_of(seconds.div_euclid(86_400));
    if year > 9999 {
        return None;
    }
    let of_day = seconds.rem_euclid(86_400);
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:07}",
        of_day / 3600,
        of_day / 60 % 60,
        of_day % 60,
        filetime % 10_000_000
    ))
}

/// What an entry's `Url` says besides the URL.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Visit<'a> {
    /// The days a daily or weekly history entry is filed under, as `YYYY-MM-DD`.
    pub period: Option<(String, String)>,
    pub user: Option<&'a str>,
    /// The URL; for a cookie, its host and path.
    pub target: Option<&'a str>,
    pub cookie: bool,
}

/// Takes apart `Visited: user@url`, `:<from><to>: user@url`, `Cookie:user@host/path`,
/// `DOMStore:url` and plain URLs. Anything else names no URL.
pub fn parse_url(url: &str) -> Visit<'_> {
    let mut visit = Visit::default();
    let rest = if let Some(rest) = url.strip_prefix("Visited: ") {
        Some(rest)
    } else if let Some(rest) = url.strip_prefix("Cookie:") {
        visit.cookie = true;
        Some(rest)
    } else {
        url.strip_prefix(':')
            .and_then(|rest| rest.split_once(": "))
            .and_then(|(digits, rest)| Some((period(digits)?, rest)))
            .map(|((from, to), rest)| {
                let text = |(y, m, d): Date| format!("{y:04}-{m:02}-{d:02}");
                visit.period = Some((text(from), text(to)));
                rest
            })
    };
    match rest {
        Some(rest) => {
            let (user, target) = match rest.split_once('@') {
                Some((user, target)) => (Some(user).filter(|u| !u.is_empty()), target),
                None => (None, rest),
            };
            visit.user = user;
            visit.target = Some(target);
        }
        None => {
            let url = url.strip_prefix("DOMStore:").unwrap_or(url);
            let list = url
                .split_once(':')
                .is_some_and(|(scheme, _)| scheme.to_ascii_lowercase().contains("iecompat"));
            visit.target = (is_url(url) && !list && !url.starts_with("iedownload:")).then_some(url);
        }
    }
    visit
}

/// A scheme of two letters or more, so `C:` is not one.
fn is_url(s: &str) -> bool {
    s.split_once(':').is_some_and(|(scheme, _)| {
        scheme.len() > 1
            && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
    })
}

fn is_path(s: &str) -> bool {
    let bytes = s.as_bytes();
    s.starts_with(r"\\")
        || (bytes.len() > 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..3] == br":\")
}

fn is_mime_type(s: &str) -> bool {
    let token = |t: &str| {
        !t.is_empty()
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+-._".contains(&b))
    };
    s.split_once('/')
        .is_some_and(|(kind, sub)| token(kind) && token(sub))
}

/// What an `iedownload` entry's `ResponseHeaders` say of a download.
#[derive(Debug, PartialEq, Eq)]
pub struct Download {
    pub source_url: String,
    pub target_path: String,
    pub temp_path: String,
    /// The page that offered it, when the record has one.
    pub referrer: Option<String>,
    pub mime_type: Option<String>,
}

/// Reads the NUL-terminated UTF-16 strings a download record ends with, from the last one: the
/// saved path, the source URL, the temporary path, then the media type and the referrer when
/// present. No public description of the record was found: this is what real ones hold, and a
/// record of another shape gives `None`.
pub fn download(bytes: &[u8]) -> Option<Download> {
    if bytes.len() & 1 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let mut rest = units.strip_suffix(&[0])?;
    let mut last = Vec::with_capacity(5);
    while last.len() < 5 {
        let start = rest.iter().rposition(|&u| u == 0).map_or(0, |at| at + 1);
        match String::from_utf16(&rest[start..]) {
            Ok(s) if !s.is_empty() => last.push(s),
            _ => break,
        }
        if start == 0 {
            break;
        }
        rest = &rest[..start - 1];
    }
    let mut strings = last.into_iter();
    let target_path = strings.next().filter(|s| is_path(s))?;
    let source_url = strings.next().filter(|s| is_url(s))?;
    let temp_path = strings.next().filter(|s| is_path(s))?;
    let mut next = strings.next();
    let mime_type = next.take_if(|s| is_mime_type(s));
    if mime_type.is_some() {
        next = strings.next();
    }
    Some(Download {
        source_url,
        target_path,
        temp_path,
        referrer: next.filter(|s| is_url(s) && s.contains("://")),
        mime_type,
    })
}

fn u32_at(bytes: &[u8], at: usize) -> Option<usize> {
    let four = bytes.get(at..at.checked_add(4)?)?;
    usize::try_from(u32::from_le_bytes(four.try_into().ok()?)).ok()
}

/// `{000214A1-0000-0000-C000-000000000046}`, the internet shortcut property set, as stored.
const SITE_PROPERTIES: [u8; 16] = [
    0xa1, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46,
];
const TITLE_PROPERTY: usize = 16;
const UTF16_STRING: [u8; 2] = [0x1F, 0];

/// The page title of a history entry's `ResponseHeaders`: blocks of serialized property
/// storages (`MS-PROPSTORE`), each block after its size.
pub fn page_title(bytes: &[u8]) -> Option<String> {
    let mut block = 0usize;
    while u32_at(bytes, block)? >= 4 {
        let mut storage = block.checked_add(4)?;
        loop {
            let size = u32_at(bytes, storage)?;
            if size == 0 {
                break;
            }
            let end = storage.checked_add(size)?;
            if size < 24 || end > bytes.len() || bytes.get(storage + 4..storage + 8)? != b"1SPS" {
                return None;
            }
            if bytes.get(storage + 8..storage + 24)? == SITE_PROPERTIES {
                if let Some(title) = string_property(&bytes[storage + 24..end], TITLE_PROPERTY) {
                    return Some(title);
                }
            }
            storage = end;
        }
        block = storage.checked_add(4)?;
    }
    None
}

/// The UTF-16 string property `id` among a storage's values: size, id, a reserved byte, then the
/// typed value.
fn string_property(mut values: &[u8], id: usize) -> Option<String> {
    loop {
        let size = u32_at(values, 0)?;
        if size < 13 || size > values.len() {
            return None;
        }
        let (value, rest) = values.split_at(size);
        if u32_at(value, 4)? == id && value.get(9..11)? == UTF16_STRING {
            let length = u32_at(value, 13)?.checked_mul(2)?;
            let text = value.get(17..17usize.checked_add(length)?)?;
            let units: Vec<u16> = text
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&u| u != 0)
                .collect();
            return Some(String::from_utf16_lossy(&units)).filter(|t| !t.is_empty());
        }
        values = rest;
    }
}

/// A header whose name holds one of these carries credentials.
const SECRET_HEADERS: [&str; 2] = ["cookie", "authorization"];

/// Whether `text` names a credential header: one of [`SECRET_HEADERS`] before a colon.
fn names_credentials(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SECRET_HEADERS.iter().any(|name| {
        lower.match_indices(name).any(|(at, _)| {
            lower[at + name.len()..]
                .trim_start_matches([' ', '\t'])
                .starts_with(':')
        })
    })
}

/// The HTTP headers `bytes` hold, one per line, without the values of those that carry
/// credentials. The bytes may be ASCII or UTF-16LE. `None` when they are not HTTP headers and
/// name no credential.
pub fn http_headers(bytes: &[u8]) -> Option<String> {
    let wide = |bytes: &[u8]| {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    let headers = |text: &str| text.starts_with("HTTP/") || names_credentials(text);
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    if !headers(&text) || text.starts_with("H\0") {
        // UTF-16, wherever it starts.
        text = [bytes, bytes.get(1..).unwrap_or_default()]
            .into_iter()
            .map(wide)
            .find(|text| headers(text))?;
    }
    let mut secret = false;
    let lines: Vec<String> = text
        .split(['\r', '\n', '\0'])
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            // A line that starts with space goes on from the one before.
            if secret && line.starts_with([' ', '\t']) {
                return None;
            }
            let name = line.split_once(':').map(|(name, _)| name);
            secret = name.is_some_and(|name| {
                let name = name.to_ascii_lowercase();
                SECRET_HEADERS.iter().any(|s| name.contains(s))
            });
            Some(match name.filter(|_| secret) {
                Some(name) => format!("{name}: <not shown>"),
                None => line.to_string(),
            })
        })
        .collect();
    Some(lines.join("\n"))
}

/// A cookie's domain, which is stored with its labels reversed: `com.example.www`.
pub fn domain_of(reversed: &str) -> String {
    reversed.rsplit('.').collect::<Vec<_>>().join(".")
}
