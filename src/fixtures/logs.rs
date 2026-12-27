//! Synthetic transaction logs: format 8, 4096-byte sectors, one header sector per file.

use crate::ese::checksum::log_file_header_checksum;
use crate::ese::log::segment::segment_checksum;

const SECTOR: usize = 4096;
/// Bytes of a segment's header.
const SEGMENT_HEADER: usize = 40;
/// Below this room, a record that does not fit starts in the next segment.
const MIN_FRAGMENT: usize = 32;
const FRAGMENT_BEGIN: u8 = 76;
const FRAGMENT: u8 = 77;

/// Writes records into log generations the way the engine lays them out.
pub struct LogBuilder {
    first_generation: u32,
    data_sectors: u16,
    /// Data segments, every file's in order.
    segments: Vec<Vec<u8>>,
    used: usize,
    /// The database every header says it has attached.
    attached: Option<(u8, [u8; 28])>,
    path: Option<String>,
}

impl LogBuilder {
    pub fn new(first_generation: u32, data_sectors: u16) -> Self {
        Self {
            first_generation,
            data_sectors,
            segments: Vec::new(),
            used: SECTOR,
            attached: None,
            path: None,
        }
    }

    /// The path the headers say the database is attached from; `C:\db.edb` otherwise.
    pub fn attached_from(&mut self, path: &str) -> &mut Self {
        self.path = Some(path.to_string());
        self
    }

    /// Say in every header that the database with `signature` is attached as `dbid`.
    pub fn attach(&mut self, dbid: u8, signature: [u8; 28]) -> &mut Self {
        self.attached = Some((dbid, signature));
        self
    }

    fn room(&self) -> usize {
        SECTOR - self.used
    }

    fn put(&mut self, bytes: &[u8]) {
        if let Some(segment) = self.segments.last_mut() {
            segment[self.used..self.used + bytes.len()].copy_from_slice(bytes);
            self.used += bytes.len();
        }
    }

    fn next_segment(&mut self) {
        self.segments.push(vec![0u8; SECTOR]);
        self.used = SEGMENT_HEADER;
    }

    /// Appends one record, fragmenting it when it does not fit where the last one ended.
    pub fn record(&mut self, record: &[u8]) -> &mut Self {
        if self.segments.is_empty() {
            self.next_segment();
        }
        if record.len() <= self.room() {
            self.put(record);
            return self;
        }
        if self.room() < MIN_FRAGMENT {
            self.next_segment();
            if record.len() <= self.room() {
                self.put(record);
                return self;
            }
        }
        let size = self.room() - 7;
        let mut head = vec![FRAGMENT_BEGIN];
        head.extend_from_slice(&(record.len() as u32).to_le_bytes());
        head.extend_from_slice(&(size as u16).to_le_bytes());
        self.put(&head);
        self.put(&record[..size]);
        let mut rest = &record[size..];
        while !rest.is_empty() {
            self.next_segment();
            let size = rest.len().min(self.room() - 3);
            let mut head = vec![FRAGMENT];
            head.extend_from_slice(&(size as u16).to_le_bytes());
            self.put(&head);
            self.put(&rest[..size]);
            rest = &rest[size..];
        }
        self
    }

    /// One file per generation.
    pub fn build(&self) -> Vec<Vec<u8>> {
        self.segments
            .chunks(usize::from(self.data_sectors).max(1))
            .zip(self.first_generation..)
            .map(|(segments, generation)| {
                let path = self.path.as_deref().unwrap_or("C:\\db.edb");
                let mut file = header(generation, self.data_sectors, self.attached, path);
                for (segment, sector) in segments.iter().zip(1u16..) {
                    let mut segment = segment.clone();
                    seal(&mut segment, generation, sector);
                    file.extend_from_slice(&segment);
                }
                file.resize(SECTOR * (usize::from(self.data_sectors) + 1), 0);
                file
            })
            .collect()
    }
}

/// Where the first `ATTACHINFO` record goes: past the two path fields of the parameters.
const ATTACH_AT: usize = 600;

fn attach(header: &mut [u8], dbid: u8, signature: [u8; 28], path: &str) {
    let record = &mut header[ATTACH_AT..];
    // The position the reader gates on, then the fields counted back from the signature at 67.
    for at in [0, 67 - 16] {
        record[at + 2..at + 4].copy_from_slice(&1u16.to_le_bytes());
        record[at + 4..at + 8].copy_from_slice(&1u32.to_le_bytes());
    }
    record[67 - 36] = dbid;
    record[67..95].copy_from_slice(&signature);
    for (unit, at) in path.encode_utf16().zip((95..).step_by(2)) {
        record[at..at + 2].copy_from_slice(&unit.to_le_bytes());
    }
}

fn header(
    generation: u32,
    data_sectors: u16,
    attached: Option<(u8, [u8; 28])>,
    path: &str,
) -> Vec<u8> {
    let mut h = vec![0u8; SECTOR];
    h[4..8].copy_from_slice(&generation.to_le_bytes());
    h[8..10].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    h[10..12].copy_from_slice(&1u16.to_le_bytes());
    h[12..14].copy_from_slice(&(data_sectors + 1).to_le_bytes());
    h[14..16].copy_from_slice(&4096u16.to_le_bytes());
    h[32..36].copy_from_slice(&8u32.to_le_bytes());
    h[44..48].copy_from_slice(&0x5eed_u32.to_le_bytes());
    if let Some((dbid, signature)) = attached {
        attach(&mut h, dbid, signature, path);
    }
    let sum = log_file_header_checksum(&h, SECTOR as u16).unwrap_or_default();
    h[..4].copy_from_slice(&sum.to_le_bytes());
    h
}

/// Gives `segment` its position, format flag and checksum, as sector `sector` of `generation`.
pub fn seal(segment: &mut [u8], generation: u32, sector: u16) {
    segment[8..10].copy_from_slice(&0u16.to_le_bytes());
    segment[10..12].copy_from_slice(&sector.to_le_bytes());
    segment[12..16].copy_from_slice(&generation.to_le_bytes());
    segment[36..40].copy_from_slice(&0x2000u32.to_le_bytes());
    let sum = segment_checksum(segment).to_le_bytes();
    segment[..8].copy_from_slice(&sum);
}
