//! The records of a set of logs, in order, across segments, fragments and generations.
//!
//! Framing follows `dev/ese/src/ese/_log/logread.cxx` of Microsoft's Extensible-Storage-Engine,
//! commit `7030fe7`. Adapted from it: Copyright (c) Microsoft Corporation. MIT licence.

use std::cmp::Ordering;

use crate::ese::lgpos::Lgpos;
use crate::ese::log::record::{LenError, MAX_RECORD_LEN, le_u16, le_u32, record_len};
use crate::ese::log::sector::LogSector;
use crate::ese::log::segment::segment_checksum_ok;

use super::LogFile;

/// Bytes of a segment's header, where its records start.
const SEGMENT_HEADER: usize = 40;
/// The only log format read. Earlier ones frame records differently.
const MAJOR_VERSION: u32 = 8;

const NOP: u8 = 0;
const RECOVERY_UNDO: u8 = 17;
const UNDO_INFO: u8 = 36;
const RECOVERY_UNDO2: u8 = 51;
const FRAGMENT_BEGIN: u8 = 76;
const FRAGMENT: u8 = 77;

/// One log record and where it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord {
    pub at: Lgpos,
    pub bytes: Vec<u8>,
}

/// Why the records can't be read any further.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamErrorKind {
    /// A log of an older format, by its major version.
    LegacyFormat(u32),
    /// A log with another log signature than the first one.
    WrongLog,
    /// The generation that should follow is not there.
    MissingGeneration(u32),
    /// A segment that is damaged or was cut short while written.
    BadChecksum,
    /// A record whose length can't be trusted.
    Length(LenError),
    /// A fragmented record whose pieces don't fit together.
    Fragment,
    /// The logs end inside a record, as a crash leaves them.
    Unfinished,
}

/// Where the reading stopped, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamError {
    pub at: Lgpos,
    pub kind: StreamErrorKind,
}

/// A record still waiting for some of its fragments.
struct Partial {
    at: Lgpos,
    total: usize,
    bytes: Vec<u8>,
}

/// What a sector holds, read where it lies.
#[derive(Debug, PartialEq, Eq)]
enum Content {
    /// The segment of this position.
    Current,
    /// Nothing, or a segment of an earlier position: a shadow, or an earlier life of the file.
    End,
    /// Bytes that don't carry their checksum.
    Damaged,
    /// A segment of a later position, which no write puts there.
    Ahead,
}

fn content(sector: &LogSector<'_>, generation: u32, index: u16) -> Content {
    if sector.is_zeroed() {
        return Content::End;
    }
    if !segment_checksum_ok(&sector.data) {
        return Content::Damaged;
    }
    let own = sector.self_position;
    match (own.generation, own.sector).cmp(&(generation, index)) {
        Ordering::Less => Content::End,
        Ordering::Equal => Content::Current,
        Ordering::Greater => Content::Ahead,
    }
}

struct Segment {
    sector: u16,
    data: Vec<u8>,
    pos: usize,
}

/// Iterates the records of `logs`, NOPs left out. It ends after the first error.
///
/// Holds one segment and one assembled record at a time.
pub struct RecordStream {
    logs: Vec<LogFile>,
    /// The log being read, and its next sector.
    log: usize,
    sector: u16,
    segment: Option<Segment>,
    partial: Option<Partial>,
    /// Whether a record has begun yet: the first log may start with the end of one.
    started: bool,
    done: bool,
}

impl RecordStream {
    /// `logs` in ascending generation order.
    pub fn new(logs: Vec<LogFile>) -> Self {
        Self {
            logs,
            log: 0,
            sector: 0,
            segment: None,
            partial: None,
            started: false,
            done: false,
        }
    }

    /// Checks a log against the ones before it, before its first sector.
    fn enter(&self) -> Result<(), StreamError> {
        let header = self.logs[self.log].header();
        let fail = |kind| {
            Err(StreamError {
                at: Lgpos {
                    generation: header.generation,
                    sector: 0,
                    byte: 0,
                },
                kind,
            })
        };
        if header.major != MAJOR_VERSION {
            return fail(StreamErrorKind::LegacyFormat(header.major));
        }
        if let Some(previous) = self.log.checked_sub(1) {
            let previous = self.logs[previous].header();
            if header.log_signature.raw != self.logs[0].header().log_signature.raw {
                return fail(StreamErrorKind::WrongLog);
            }
            let expected = previous.generation.saturating_add(1);
            if header.generation != expected {
                return fail(StreamErrorKind::MissingGeneration(expected));
            }
        }
        Ok(())
    }

    /// The next segment of the current log, or `None` at the end of its generation.
    ///
    /// Follows `ErrLGCheckReadLastLogRecordFF`'s reading of a file: a generation ends at an
    /// empty or older segment only if nothing of the generation comes after it, and the shadow
    /// copy of a segment is read only when the segment itself is torn.
    fn load(&mut self) -> Result<Option<Segment>, StreamError> {
        let log = &self.logs[self.log];
        let header = log.header();
        let index = self.sector;
        if index >= header.file_sectors {
            return Ok(None);
        }
        self.sector = index.saturating_add(1);
        let torn = StreamError {
            at: Lgpos {
                generation: header.generation,
                sector: index,
                byte: 0,
            },
            kind: StreamErrorKind::BadChecksum,
        };
        let segment = |data: &[u8]| Segment {
            sector: index,
            data: data.to_vec(),
            pos: SEGMENT_HEADER,
        };
        let Ok(sector) = log.sector(index) else {
            return Err(torn);
        };
        match content(&sector, header.generation, index) {
            Content::Current => Ok(Some(segment(&sector.data))),
            Content::End => {
                // A file cut short has nothing more to read.
                let more = (index.saturating_add(1)..header.file_sectors)
                    .map_while(|at| log.sector(at).ok().map(|s| (at, s)))
                    .any(|(at, s)| content(&s, header.generation, at) != Content::End);
                if more { Err(torn) } else { Ok(None) }
            }
            // A torn write of the last segment leaves its copy one sector further on.
            Content::Damaged => match index.checked_add(1).map(|next| log.sector(next)) {
                Some(Ok(shadow))
                    if shadow.self_position.generation == header.generation
                        && shadow.self_position.sector == index
                        && segment_checksum_ok(&shadow.data) =>
                {
                    self.sector = header.file_sectors;
                    Ok(Some(segment(&shadow.data)))
                }
                _ => Err(torn),
            },
            Content::Ahead => Err(torn),
        }
    }

    /// The next record of the loaded segment, or `None` when it has no more.
    fn parse(&mut self) -> Result<Option<LogRecord>, StreamError> {
        let Some(segment) = self.segment.as_mut() else {
            return Ok(None);
        };
        let generation = self.logs[self.log].header().generation;
        loop {
            let pos = segment.pos;
            let at = Lgpos {
                generation,
                sector: segment.sector,
                byte: pos as u16,
            };
            let fail = |kind| StreamError { at, kind };
            let rest = segment.data.get(pos..).unwrap_or_default();
            let Some(&kind) = rest.first() else {
                return Ok(None);
            };
            match kind {
                NOP => {
                    segment.pos += rest.iter().take_while(|&&b| b == NOP).count();
                }
                FRAGMENT_BEGIN => {
                    let total = le_u32(rest, 1) as usize;
                    let size = usize::from(le_u16(rest, 5));
                    if total > MAX_RECORD_LEN {
                        return Err(fail(StreamErrorKind::Length(LenError::TooLong(total))));
                    }
                    let data = rest
                        .get(7..7 + size)
                        .filter(|_| size < total)
                        .ok_or(fail(StreamErrorKind::Fragment))?;
                    // A dirty shutdown leaves a record unfinished; the recovery that follows
                    // may start with a fragmented before-image.
                    let abandons = pos == SEGMENT_HEADER && data.first() == Some(&UNDO_INFO);
                    if self.partial.is_some() && !abandons {
                        return Err(fail(StreamErrorKind::Fragment));
                    }
                    self.partial = Some(Partial {
                        at,
                        total,
                        bytes: data.to_vec(),
                    });
                    self.started = true;
                    segment.pos += 7 + size;
                }
                FRAGMENT => {
                    let size = usize::from(le_u16(rest, 1));
                    let data = rest.get(3..3 + size);
                    segment.pos += 3 + size;
                    let Some(partial) = self.partial.as_mut() else {
                        if self.started {
                            return Err(fail(StreamErrorKind::Fragment));
                        }
                        continue;
                    };
                    let data = data
                        .filter(|d| d.len() <= partial.total - partial.bytes.len())
                        .ok_or(fail(StreamErrorKind::Fragment))?;
                    partial.bytes.extend_from_slice(data);
                    if partial.bytes.len() < partial.total {
                        continue;
                    }
                    let Some(whole) = self.partial.take() else {
                        continue;
                    };
                    return match record_len(&whole.bytes) {
                        Ok(len) if len == whole.total => Ok(Some(LogRecord {
                            at: whole.at,
                            bytes: whole.bytes,
                        })),
                        Ok(_) => Err(fail(StreamErrorKind::Fragment)),
                        Err(error) => Err(fail(StreamErrorKind::Length(error))),
                    };
                }
                _ => {
                    if self.partial.is_some() {
                        let abandons = pos == SEGMENT_HEADER
                            && matches!(kind, RECOVERY_UNDO | RECOVERY_UNDO2 | UNDO_INFO);
                        if !abandons {
                            return Err(fail(StreamErrorKind::Fragment));
                        }
                        self.partial = None;
                    }
                    let len =
                        record_len(rest).map_err(|error| fail(StreamErrorKind::Length(error)))?;
                    let bytes = rest
                        .get(..len)
                        .ok_or(fail(StreamErrorKind::Length(LenError::Truncated)))?
                        .to_vec();
                    segment.pos += len;
                    self.started = true;
                    return Ok(Some(LogRecord { at, bytes }));
                }
            }
        }
    }

    fn advance(&mut self) -> Result<Option<LogRecord>, StreamError> {
        loop {
            if let Some(record) = self.parse()? {
                return Ok(Some(record));
            }
            self.segment = None;
            if self.log >= self.logs.len() {
                return match self.partial.take() {
                    Some(partial) => Err(StreamError {
                        at: partial.at,
                        kind: StreamErrorKind::Unfinished,
                    }),
                    None => Ok(None),
                };
            }
            if self.sector == 0 {
                self.enter()?;
                self.sector = self.logs[self.log].header().header_sectors;
            }
            match self.load()? {
                Some(segment) => self.segment = Some(segment),
                None => {
                    self.log += 1;
                    self.sector = 0;
                }
            }
        }
    }
}

impl Iterator for RecordStream {
    type Item = Result<LogRecord, StreamError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let item = self.advance().transpose();
        self.done = !matches!(item, Some(Ok(_)));
        item
    }
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::fixtures::logs::{LogBuilder, seal};

    /// An Insert with `n` bytes of data.
    fn r(n: usize) -> Vec<u8> {
        let mut r = vec![0u8; 50];
        r[0] = 29;
        r[48..50].copy_from_slice(&(n as u16).to_le_bytes());
        r.extend((0..n).map(|i| (i % 251) as u8));
        r
    }

    fn build(first: u32, sectors: u16, records: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let mut log = LogBuilder::new(first, sectors);
        for record in records {
            log.record(record);
        }
        log.build()
    }

    fn read(files: Vec<Vec<u8>>) -> RecordStream {
        RecordStream::new(
            files
                .into_iter()
                .map(|f| LogFile::from_bytes(f).unwrap())
                .collect(),
        )
    }

    /// The records read before the stream ended, and the error that ended it.
    fn split(files: Vec<Vec<u8>>) -> (Vec<Vec<u8>>, Option<StreamError>) {
        let mut records = Vec::new();
        let mut stream = read(files);
        for item in stream.by_ref() {
            match item {
                Ok(record) => records.push(record.bytes),
                Err(error) => {
                    assert!(stream.next().is_none(), "nothing follows an error");
                    return (records, Some(error));
                }
            }
        }
        (records, None)
    }

    fn at(generation: u32, sector: u16) -> Lgpos {
        Lgpos {
            generation,
            sector,
            byte: 0,
        }
    }

    #[test]
    fn records_come_back_in_order_across_segments_and_generations() {
        let sent: Vec<_> = [10, 3000, 3000, 9000, 1].iter().map(|&n| r(n)).collect();
        let files = build(1, 2, &sent);
        assert!(
            files.len() > 1,
            "the large record has to cross a generation"
        );
        assert_eq!(split(files), (sent, None));
    }

    #[test]
    fn a_record_says_where_it_starts() {
        let first = read(build(7, 4, &[r(10)])).next().unwrap().unwrap();
        assert_eq!(
            first.at,
            Lgpos {
                generation: 7,
                sector: 1,
                byte: 40
            }
        );
    }

    #[test]
    fn a_torn_last_segment_ends_the_stream_with_its_position() {
        // Each of the first two fills a segment exactly.
        let sent = vec![r(4006), r(4006), r(100)];
        let mut files = build(1, 4, &sent);
        files[0][3 * 4096 + 100] ^= 1;
        let (records, error) = split(files);
        assert_eq!(records, sent[..2]);
        assert_eq!(
            error,
            Some(StreamError {
                at: at(1, 3),
                kind: StreamErrorKind::BadChecksum
            })
        );
    }

    #[test]
    fn a_shadow_replaces_a_torn_frontier() {
        let sent = vec![r(10), r(20)];
        let mut files = build(1, 4, &sent);
        let frontier = files[0][4096..2 * 4096].to_vec();
        files[0][2 * 4096..3 * 4096].copy_from_slice(&frontier);
        files[0][4096 + 100] ^= 1;
        assert_eq!(split(files), (sent, None));
    }

    #[test]
    fn sectors_left_from_an_earlier_generation_are_not_read() {
        let sent = vec![r(10)];
        let mut files = build(5, 4, &sent);
        let mut old = files[0][4096..2 * 4096].to_vec();
        seal(&mut old, 3, 2);
        files[0][2 * 4096..3 * 4096].copy_from_slice(&old);
        assert_eq!(split(files), (sent, None));
    }

    /// Three records, each filling one segment of one log.
    fn three_segments() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let sent = vec![r(4006), r(4006), r(4006)];
        let files = build(5, 4, &sent);
        (sent, files)
    }

    #[test]
    fn a_hole_before_more_of_the_same_generation_is_not_the_end() {
        for stale in [false, true] {
            let (sent, mut files) = three_segments();
            let middle = &mut files[0][2 * 4096..3 * 4096];
            if stale {
                seal(middle, 3, 2);
            } else {
                middle.fill(0);
            }
            let (records, error) = split(files);
            assert_eq!(records, sent[..1], "stale: {stale}");
            assert_eq!(
                error,
                Some(StreamError {
                    at: at(5, 2),
                    kind: StreamErrorKind::BadChecksum
                })
            );
        }
    }

    #[test]
    fn garbage_after_the_last_segment_is_not_the_end() {
        let (sent, mut files) = three_segments();
        files[0][4 * 4096 + 9] = 1;
        let (records, error) = split(files);
        assert_eq!(records, sent);
        assert_eq!(error.map(|e| e.kind), Some(StreamErrorKind::BadChecksum));
    }

    #[test]
    fn a_shadow_of_a_segment_that_is_not_torn_is_not_read() {
        for older in [false, true] {
            let mut files = build(5, 4, &[r(10)]);
            let shadow = files[0][4096..2 * 4096].to_vec();
            files[0][2 * 4096..3 * 4096].copy_from_slice(&shadow);
            let primary = &mut files[0][4096..2 * 4096];
            if older {
                seal(primary, 3, 1);
            } else {
                primary.fill(0);
            }
            assert_eq!(split(files), (vec![], None), "older: {older}");
        }
    }

    #[test]
    fn a_fragment_claiming_4_gib_is_refused() {
        let mut files = build(1, 4, &[r(5000)]);
        let segment = &mut files[0][4096..2 * 4096];
        segment[41..45].copy_from_slice(&u32::MAX.to_le_bytes());
        seal(segment, 1, 1);
        let (records, error) = split(files);
        assert!(records.is_empty());
        assert_eq!(
            error.unwrap().kind,
            StreamErrorKind::Length(LenError::TooLong(u32::MAX as usize))
        );
    }

    #[test]
    fn a_record_cut_by_the_end_of_the_logs_is_reported() {
        let mut files = build(1, 1, &[r(10), r(5000)]);
        files.truncate(1);
        let (records, error) = split(files);
        assert_eq!(records, [r(10)]);
        assert_eq!(error.unwrap().kind, StreamErrorKind::Unfinished);
    }

    #[test]
    fn the_end_of_a_record_begun_before_the_first_log_is_skipped() {
        let mut files = build(1, 1, &[r(5000), r(10)]);
        files.remove(0);
        assert_eq!(split(files), (vec![r(10)], None));
    }

    #[test]
    fn a_gap_in_generations_is_reported() {
        let mut files = build(1, 1, &[r(3000), r(3000), r(3000)]);
        files.remove(1);
        let (records, error) = split(files);
        assert_eq!(records.len(), 1);
        assert_eq!(error.unwrap().kind, StreamErrorKind::MissingGeneration(2));
    }

    #[test]
    fn a_log_of_another_set_is_refused() {
        let mut files = build(1, 1, &[r(3000), r(3000)]);
        files[1][44] ^= 1;
        assert_eq!(split(files).1.unwrap().kind, StreamErrorKind::WrongLog);
    }

    /// Every log of the sets named in `ESE_LOG_DIRS` (colon-separated) must frame to its end:
    /// a wrong record length shows up as a bad length or a fragment out of place. Synthetic logs
    /// can't show this, being written with the same lengths they are read with.
    #[test]
    #[ignore = "needs real logs, which are not committed"]
    fn real_logs_frame_to_their_end() {
        let dirs = std::env::var("ESE_LOG_DIRS").expect("ESE_LOG_DIRS");
        let (mut records, mut bad) = (0u64, Vec::new());
        for dir in dirs.split(':') {
            for file in std::fs::read_dir(dir).unwrap() {
                let path = file.unwrap().path();
                if path.extension().is_none_or(|e| e != "log") {
                    continue;
                }
                let Ok(log) = LogFile::open(&path) else {
                    continue;
                };
                for item in RecordStream::new(vec![log]) {
                    match item {
                        Ok(_) => records += 1,
                        // A fragment left open by the end of a file goes on in the next one.
                        Err(e) if e.kind == StreamErrorKind::Fragment => {}
                        Err(e) => bad.push((path.clone(), e)),
                    }
                }
            }
        }
        println!("{records} records, {} files stopped", bad.len());
        assert!(records > 0);
        assert!(bad.is_empty(), "{:?}", &bad[..bad.len().min(10)]);
    }

    #[test]
    fn a_legacy_log_is_refused() {
        let mut files = build(1, 4, &[r(10)]);
        files[0][32..36].copy_from_slice(&7u32.to_le_bytes());
        let (records, error) = split(files);
        assert!(records.is_empty());
        assert_eq!(error.unwrap().kind, StreamErrorKind::LegacyFormat(7));
    }
}
