//! The BITS queue (`qmgr.db`): the transfers Windows was asked to make, by whom, and what to run
//! when they end. A favourite of malware to download with, and to persist with through a job's
//! notify command.
//!
//! `Jobs` and `Files` hold an `Id` and a `Blob`. Microsoft documents neither blob: the layout here
//! is what a Windows 11 database was seen to hold, checked against what the service itself listed
//! for the same jobs. A blob that does not start with the marker seen there is given as bytes.
//!
//! Two things to know when reading the records:
//!
//! - **The database lags behind the service.** A job's settings are on disk from when the service
//!   saved them: a job never started may have none of them, and its state can be an older one.
//! - **The logs matter.** Jobs are often only in them.

mod parser;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;

#[doc(hidden)]
pub use parser::fuzz_logged;
pub use parser::{BitsParserFactory, DEFINITION, PARSER_ID, locate_databases};

/// The table of jobs.
pub(crate) const JOBS: &str = "Jobs";
/// The table of the files the jobs move.
pub(crate) const FILES: &str = "Files";

pub(crate) type Guid = [u8; 16];

const JOB_MARKER: Guid = [
    0xa1, 0x56, 0x09, 0xe1, 0x43, 0xaf, 0xc9, 0x42, 0x92, 0xe6, 0x6f, 0x98, 0x56, 0xeb, 0xa7, 0xf6,
];
const FILE_MARKER: Guid = [
    0xe4, 0xcf, 0x9e, 0x51, 0x46, 0xd9, 0x97, 0x43, 0xb7, 0x3e, 0x26, 0x85, 0x13, 0x05, 0x1a, 0xb2,
];
/// Before and after a job's list of files.
const LIST_MARKER: Guid = [
    0x36, 0xda, 0x56, 0x77, 0x6f, 0x51, 0x5a, 0x43, 0xac, 0xac, 0x44, 0xa2, 0x48, 0xff, 0xf3, 0x4d,
];
/// How a DPAPI blob starts: version 1 and the provider's id.
const DPAPI: [u8; 20] = [
    1, 0, 0, 0, 0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2,
    0x97, 0xeb,
];
/// What the DPAPI blob of a job's headers is described as.
const HEADERS: &str = "BITS Job Custom headers";

/// The most characters taken as one string.
const MAX_STRING: usize = 1 << 15;
/// The most bytes taken as one blob from the logs: a job's is a few kilobytes and grows by 16
/// bytes a file.
pub(crate) const MAX_BLOB: usize = 256 << 10;
/// The most files taken from one job: each makes a record that carries the job.
const MAX_FILES: usize = 4096;
/// The most encrypted bytes taken from one job.
const MAX_SEALED: usize = 16 << 10;
/// `FILETIME`s of 1990 and 2100: one outside them was not read where a time is.
const TIMES: std::ops::Range<u64> = 122_756_256_000_000_000..157_469_184_000_000_000;

/// Reads forward through a blob, giving `None` past its end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.bytes(N)?.try_into().ok()
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    /// A length in characters, then UTF-16 with its final zero.
    fn string(&mut self) -> Option<String> {
        let len = usize::try_from(self.u32()?).ok()?;
        if len > MAX_STRING {
            return None;
        }
        let units: Vec<u16> = self
            .bytes(len * 2)?
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let end = units.iter().rposition(|&u| u != 0).map_or(0, |i| i + 1);
        Some(String::from_utf16_lossy(&units[..end]))
    }

    /// Past the next `marker`.
    fn skip_to(&mut self, marker: &[u8]) -> Option<()> {
        let at = find(self.0, marker)?;
        self.bytes(at + marker.len()).map(|_| ())
    }
}

fn find(bytes: &[u8], wanted: &[u8]) -> Option<usize> {
    bytes.windows(wanted.len()).position(|w| w == wanted)
}

/// A job, as much of it as its blob gave.
#[derive(Debug, Default)]
pub(crate) struct Job {
    pub kind: u32,
    pub priority: u32,
    pub state: u32,
    pub name: String,
    pub description: String,
    pub command: String,
    pub arguments: String,
    pub owner: String,
    pub files: Vec<Guid>,
    pub error: Option<(u32, u32)>,
    pub error_count: Option<u32>,
    pub created: Option<u64>,
    pub modified: Option<u64>,
    pub completed: Option<u64>,
    /// An encrypted blob, and whether it is the job's custom headers.
    pub sealed: Option<(Vec<u8>, bool)>,
    /// Not all of it could be read.
    pub partial: bool,
}

/// Whether the bytes are a job's blob, and the job's id.
pub(crate) fn job_id(blob: &[u8]) -> Option<Guid> {
    if !blob.starts_with(&JOB_MARKER) {
        return None;
    }
    blob.get(32..48)?.try_into().ok()
}

/// Whether the bytes are a file's blob.
pub(crate) fn is_file(blob: &[u8]) -> bool {
    blob.starts_with(&FILE_MARKER)
}

/// `None` for a blob that is not a job's, or too short to name one.
pub(crate) fn job(blob: &[u8]) -> Option<Job> {
    job_id(blob)?;
    let mut r = Reader(blob.get(16..)?);
    let kind = r.u32()?;
    let priority = r.u32()?;
    let state = r.u32()?;
    r.bytes(4 + 16)?;
    let mut job = Job {
        kind,
        priority,
        state,
        name: r.string()?,
        description: r.string()?,
        command: r.string()?,
        arguments: r.string()?,
        owner: r.string()?,
        ..Job::default()
    };
    job.sealed = sealed(r.0, &mut job.partial);
    if rest(&mut r, &mut job).is_none() {
        job.partial = true;
    }
    Some(job)
}

/// The files of a job, its error and its times.
fn rest(r: &mut Reader<'_>, job: &mut Job) -> Option<()> {
    r.skip_to(&LIST_MARKER)?;
    let count = r.u32()?;
    let mut listed = BTreeSet::new();
    for _ in 0..count {
        let file = r.array()?;
        if listed.contains(&file) {
            continue;
        }
        if listed.len() == MAX_FILES {
            job.partial = true;
            continue;
        }
        listed.insert(file);
        job.files.push(file);
    }
    if r.array::<16>()? != LIST_MARKER {
        return None;
    }
    match r.u32()? {
        0 => job.error_count = Some(r.u32()?),
        1 => {
            r.u32()?;
            let code = r.u32()?;
            r.u32()?;
            let context = r.u32()?;
            job.error = Some((code, context));
            r.bytes(5)?;
            job.error_count = Some(r.u32()?);
        }
        _ => return None,
    }
    // The retry delay and the no-progress timeout, in seconds.
    r.bytes(8)?;
    let mut time = |partial: &mut bool| -> Option<Option<u64>> {
        let raw = r.u64()?;
        *partial |= raw != 0 && !TIMES.contains(&raw);
        Some(TIMES.contains(&raw).then_some(raw))
    };
    job.created = time(&mut job.partial)?;
    job.modified = time(&mut job.partial)?;
    time(&mut job.partial)?;
    job.completed = time(&mut job.partial)?;
    Some(())
}

/// The first DPAPI blob of `bytes`, whose length is the four bytes before it.
fn sealed(bytes: &[u8], partial: &mut bool) -> Option<(Vec<u8>, bool)> {
    let at = find(bytes, &DPAPI)?;
    let len = bytes.get(at.checked_sub(4)?..at)?;
    let len = usize::try_from(u32::from_le_bytes(len.try_into().ok()?)).ok()?;
    let held = &bytes[at..];
    *partial |= len > held.len().min(MAX_SEALED);
    let blob = &held[..len.min(held.len()).min(MAX_SEALED)];
    let described: Vec<u8> = HEADERS.encode_utf16().flat_map(u16::to_le_bytes).collect();
    Some((blob.to_vec(), find(blob, &described).is_some()))
}

/// One file of a job.
#[derive(Debug)]
pub(crate) struct Transfer {
    pub path: String,
    pub url: String,
    pub temporary: String,
    pub transferred: u64,
    /// `None` while the server has not said.
    pub total: Option<u64>,
}

pub(crate) fn transfer(blob: &[u8]) -> Option<Transfer> {
    if !is_file(blob) {
        return None;
    }
    let mut r = Reader(blob.get(16..)?);
    Some(Transfer {
        path: r.string()?,
        url: r.string()?,
        temporary: r.string()?,
        transferred: r.u64()?,
        total: Some(r.u64()?).filter(|&t| t != u64::MAX),
    })
}

pub(crate) fn kind_name(kind: u32) -> Option<&'static str> {
    ["download", "upload", "upload_reply"]
        .get(kind as usize)
        .copied()
}

pub(crate) fn priority_name(priority: u32) -> Option<&'static str> {
    ["foreground", "high", "normal", "low"]
        .get(priority as usize)
        .copied()
}

pub(crate) fn state_name(state: u32) -> Option<&'static str> {
    [
        "queued",
        "connecting",
        "transferring",
        "suspended",
        "error",
        "transient_error",
        "transferred",
        "acknowledged",
        "cancelled",
    ]
    .get(state as usize)
    .copied()
}
