//! A synthetic BITS `qmgr.db`, in the layout a Windows 11 job and file blob were seen to have.
//! Every value is invented.

use forensic_rs::err::ForensicResult;

use super::{EseDbBuilder, Record, TableBuilder};
use crate::ese::column::ColumnType;

/// 2026-03-04T05:06:07Z as a `FILETIME`.
pub const CREATED: u64 = 134_171_319_670_000_000;
/// One second after [`CREATED`].
pub const MODIFIED: u64 = CREATED + 10_000_000;
/// Two seconds after [`CREATED`].
pub const COMPLETED: u64 = CREATED + 20_000_000;

pub const JOB_MARKER: [u8; 16] = [
    0xa1, 0x56, 0x09, 0xe1, 0x43, 0xaf, 0xc9, 0x42, 0x92, 0xe6, 0x6f, 0x98, 0x56, 0xeb, 0xa7, 0xf6,
];
pub const FILE_MARKER: [u8; 16] = [
    0xe4, 0xcf, 0x9e, 0x51, 0x46, 0xd9, 0x97, 0x43, 0xb7, 0x3e, 0x26, 0x85, 0x13, 0x05, 0x1a, 0xb2,
];
const LIST_MARKER: [u8; 16] = [
    0x36, 0xda, 0x56, 0x77, 0x6f, 0x51, 0x5a, 0x43, 0xac, 0xac, 0x44, 0xa2, 0x48, 0xff, 0xf3, 0x4d,
];
const DPAPI: [u8; 20] = [
    1, 0, 0, 0, 0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2,
    0x97, 0xeb,
];

/// The id of the job or file number `n`.
pub fn id(n: u8) -> [u8; 16] {
    [n; 16]
}

fn words(out: &mut Vec<u8>, values: &[u32]) {
    for v in values {
        out.extend(v.to_le_bytes());
    }
}

/// A string: its length in characters with the final zero, then UTF-16.
fn string(out: &mut Vec<u8>, s: &str) {
    let units: Vec<u16> = s.encode_utf16().chain([0]).collect();
    words(out, &[units.len() as u32]);
    out.extend(units.into_iter().flat_map(u16::to_le_bytes));
}

#[derive(Clone)]
pub struct Job<'a> {
    pub n: u8,
    pub name: &'a str,
    pub description: &'a str,
    pub command: &'a str,
    pub arguments: &'a str,
    pub priority: u32,
    pub state: u32,
    pub files: &'a [u8],
    /// The code and context of the job's error.
    pub error: Option<(u32, u32)>,
    /// What the encrypted headers hold; `None` for a job with none.
    pub headers: Option<&'a [u8]>,
    pub completed: u64,
}

impl Default for Job<'_> {
    fn default() -> Self {
        Job {
            n: 1,
            name: "updater",
            description: "",
            command: "",
            arguments: "",
            priority: 2,
            state: 3,
            files: &[],
            error: None,
            headers: None,
            completed: 0,
        }
    }
}

impl Job<'_> {
    pub fn blob(&self) -> Vec<u8> {
        let mut b = JOB_MARKER.to_vec();
        words(&mut b, &[0, self.priority, self.state, 0]);
        b.extend(id(self.n));
        for s in [
            self.name,
            self.description,
            self.command,
            self.arguments,
            "S-1-5-21-1-2-3-1001",
        ] {
            string(&mut b, s);
        }
        // Flags and a security descriptor.
        words(&mut b, &[3, 0, 0x0020_0000, 0, 0]);
        b.extend([0x5au8; 64]);
        b.extend(LIST_MARKER);
        words(&mut b, &[self.files.len() as u32]);
        for &f in self.files {
            b.extend(id(f));
        }
        b.extend(LIST_MARKER);
        match self.error {
            Some((code, context)) => {
                words(&mut b, &[1, 0, code, 1, context, 3]);
                b.push(0);
                words(&mut b, &[1]);
            }
            None => words(&mut b, &[0, 0]),
        }
        words(&mut b, &[600, 1_209_600]);
        for t in [CREATED, MODIFIED, MODIFIED, self.completed] {
            b.extend(t.to_le_bytes());
        }
        if let Some(headers) = self.headers {
            let mut sealed = DPAPI.to_vec();
            sealed.extend(
                "BITS Job Custom headers"
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes),
            );
            sealed.extend(headers);
            words(&mut b, &[sealed.len() as u32]);
            b.extend(sealed);
        }
        b.extend(JOB_MARKER);
        b
    }
}

/// A file's blob. `total` is `None` while the server has not said the size.
pub fn file_blob(path: &str, url: &str, transferred: u64, total: Option<u64>) -> Vec<u8> {
    let mut b = FILE_MARKER.to_vec();
    string(&mut b, path);
    string(&mut b, url);
    string(&mut b, &format!("{path}.tmp"));
    b.extend(transferred.to_le_bytes());
    b.extend(total.unwrap_or(u64::MAX).to_le_bytes());
    b.extend([0u8; 16]);
    b.extend(FILE_MARKER);
    b
}

const COLUMNS: &[(u16, ColumnType, &str)] = &[
    (1, ColumnType::GUID, "Id"),
    (256, ColumnType::LongBinary, "Blob"),
];

/// A row of `Jobs` or `Files`.
pub fn row(n: u8, blob: Vec<u8>) -> Record {
    Record::new().fixed(1, id(n)).tagged(256, blob)
}

/// A queue with a finished job, one with an error and encrypted headers, and a deleted row.
pub fn sample() -> ForensicResult<Vec<u8>> {
    let done = Job {
        command: "C:\\Windows\\System32\\cmd.exe",
        state: 6,
        files: &[7],
        completed: COMPLETED,
        ..Job::default()
    };
    let failed = Job {
        n: 2,
        state: 5,
        files: &[8],
        error: Some((0x8007_2ee2, 5)),
        headers: Some(b"sealed"),
        ..Job::default()
    };
    database(
        vec![row(1, done.blob()), row(2, failed.blob())],
        vec![row(7, file_blob("C:\\a", "http://192.0.2.1/a", 3, Some(3)))],
    )
    .build()
}

/// `Jobs` then `Files`, with the rows given.
pub fn database(jobs: Vec<Record>, files: Vec<Record>) -> EseDbBuilder {
    EseDbBuilder::new()
        .with_table(TableBuilder::new("Jobs", COLUMNS).with_rows(jobs))
        .with_table(TableBuilder::new("Files", COLUMNS).with_rows(files))
}
