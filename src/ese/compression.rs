//! Decompression of column values and long-value chunks.
//!
//! The first byte of compressed data says how it is compressed: its top five bits are the
//! scheme. XPRESS (3) is followed by the uncompressed size and a Plain LZ77 stream as Microsoft
//! specifies it in `[MS-XCA]` section 2.4. The 7-bit schemes (1 for bytes, 2 for UTF-16) have
//! no published specification: they pack 7-bit characters, low bits first, and the low three bits
//! of the first byte say how many bits of the last byte count. LZ4 (7) is followed by the
//! uncompressed size and an LZ4 block.

/// Decompress `data`, header byte included. `None` when it is cut, malformed, of an unknown
/// scheme, or does not come to exactly the size it says. The result is at most 64 KiB (XPRESS and
/// LZ4 declare 16 bits of size) or twice the input (7-bit).
pub fn decompress(data: &[u8]) -> Option<Vec<u8>> {
    let (&first, rest) = data.split_first()?;
    match first >> 3 {
        1 => seven_bit(first, rest, false),
        2 => seven_bit(first, rest, true),
        3 => {
            let (size, stream) = rest.split_first_chunk::<2>()?;
            plain_lz77(stream, usize::from(u16::from_le_bytes(*size)))
        }
        7 => {
            let (size, block) = rest.split_first_chunk::<2>()?;
            lz4_block(block, usize::from(u16::from_le_bytes(*size)))
        }
        _ => None,
    }
}

/// An LZ4 block, as its format specification describes it, coming to exactly `size` bytes.
fn lz4_block(input: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(size);
    let mut at = 0;
    loop {
        let token = *input.get(at)?;
        at += 1;
        let literals = lz4_length(input, &mut at, token >> 4)?;
        let end = at.checked_add(literals)?;
        if literals > size - out.len() {
            return None;
        }
        out.extend_from_slice(input.get(at..end)?);
        at = end;
        // The last sequence is literals alone.
        if at == input.len() {
            return (out.len() == size).then_some(out);
        }
        let back = usize::from(u16::from_le_bytes(*input.get(at..)?.first_chunk()?));
        at += 2;
        let length = lz4_length(input, &mut at, token & 0x0F)? + 4;
        if back == 0 || back > out.len() || length > size - out.len() {
            return None;
        }
        // Byte by byte: a match may run into what it is writing.
        for from in out.len() - back..out.len() - back + length {
            let byte = out[from];
            out.push(byte);
        }
    }
}

/// A length of fifteen goes on in bytes, the last of them below 255.
fn lz4_length(input: &[u8], at: &mut usize, nibble: u8) -> Option<usize> {
    let mut length = usize::from(nibble);
    if nibble == 15 {
        loop {
            let more = *input.get(*at)?;
            *at += 1;
            length = length.checked_add(usize::from(more))?;
            if more != 255 {
                break;
            }
        }
    }
    Some(length)
}

fn seven_bit(first: u8, packed: &[u8], wide: bool) -> Option<Vec<u8>> {
    let bits = packed.len().checked_sub(1)? * 8 + usize::from(first & 7) + 1;
    if bits % 7 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bits / 7 * if wide { 2 } else { 1 });
    let (mut held, mut count) = (0u16, 0);
    for &byte in packed {
        held |= u16::from(byte) << count;
        count += 8;
        while count >= 7 && out.len() / (1 + usize::from(wide)) < bits / 7 {
            out.push((held & 0x7F) as u8);
            if wide {
                out.push(0);
            }
            held >>= 7;
            count -= 7;
        }
    }
    Some(out)
}

/// `[MS-XCA]` 2.4.4, stopping with an error on anything outside the buffers or past `size`.
fn plain_lz77(input: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(size);
    let mut at = 0usize;
    let read = |at: &mut usize, len: usize| -> Option<u32> {
        let bytes = input.get(*at..at.checked_add(len)?)?;
        *at += len;
        Some(bytes.iter().rev().fold(0, |v, &b| (v << 8) | u32::from(b)))
    };
    let (mut flags, mut left) = (0u32, 0u32);
    // Where the unused high half of the last length byte is.
    let mut half: Option<usize> = None;
    loop {
        if left == 0 {
            flags = read(&mut at, 4)?;
            left = 32;
        }
        left -= 1;
        if flags & (1 << left) == 0 {
            if out.len() == size {
                return None;
            }
            out.push(read(&mut at, 1)? as u8);
            continue;
        }
        if at == input.len() {
            return (out.len() == size).then_some(out);
        }
        let token = read(&mut at, 2)?;
        let offset = (token / 8) as usize + 1;
        let mut length = (token % 8) as usize;
        if length == 7 {
            length = match half.take() {
                None => {
                    half = Some(at);
                    (read(&mut at, 1)? % 16) as usize
                }
                Some(position) => usize::from(*input.get(position)? / 16),
            };
            if length == 15 {
                length = read(&mut at, 1)? as usize;
                if length == 255 {
                    length = read(&mut at, 2)? as usize;
                    if length == 0 {
                        length = read(&mut at, 4)? as usize;
                    }
                    length = length.checked_sub(15 + 7)?;
                }
                length += 15;
            }
            length += 7;
        }
        length += 3;
        let start = out.len().checked_sub(offset)?;
        if length > size - out.len() {
            return None;
        }
        for i in start..start + length {
            // Byte by byte: a match may overlap what it writes.
            out.push(out[i]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xpress(size: u16, stream: &[u8]) -> Vec<u8> {
        let mut data = vec![0x18];
        data.extend_from_slice(&size.to_le_bytes());
        data.extend_from_slice(stream);
        data
    }

    /// The two Plain LZ77 examples of `[MS-XCA]` section 3.1.
    #[test]
    fn xpress_literals_and_matches_as_the_specification_shows() {
        let mut stream = vec![0x3f, 0, 0, 0];
        stream.extend_from_slice(b"abcdefghijklmnopqrstuvwxyz");
        assert_eq!(
            decompress(&xpress(26, &stream)).as_deref(),
            Some(&b"abcdefghijklmnopqrstuvwxyz"[..])
        );

        // abc, then a match 3 back of 297 bytes: the length takes every extension.
        let stream = [
            0xff, 0xff, 0xff, 0x1f, 0x61, 0x62, 0x63, 0x17, 0x00, 0x0f, 0xff, 0x26, 0x01,
        ];
        assert_eq!(decompress(&xpress(300, &stream)), Some(b"abc".repeat(100)));
    }

    #[test]
    fn seven_bit_text_is_unpacked_to_bytes_or_to_utf16() {
        // "abc" as 21 bits, low first: five of the third byte's bits count.
        assert_eq!(
            decompress(&[0x0c, 0x61, 0xf1, 0x18]).as_deref(),
            Some(&b"abc"[..])
        );
        assert_eq!(
            decompress(&[0x14, 0x61, 0xf1, 0x18]).as_deref(),
            Some(&b"a\0b\0c\0"[..])
        );
    }

    /// Nothing that does not decompress to exactly what it says is returned.
    #[test]
    fn damaged_or_unknown_data_is_not_decompressed() {
        let good = xpress(
            300,
            &[
                0xff, 0xff, 0xff, 0x1f, 0x61, 0x62, 0x63, 0x17, 0x00, 0x0f, 0xff, 0x26, 0x01,
            ],
        );
        for len in 0..good.len() {
            assert_eq!(decompress(&good[..len]), None, "cut at {len}");
        }
        let mut too_long = good.clone();
        too_long[1..3].copy_from_slice(&299u16.to_le_bytes());
        assert_eq!(decompress(&too_long), None, "more output than declared");
        let mut too_short = good.clone();
        too_short[1..3].copy_from_slice(&301u16.to_le_bytes());
        assert_eq!(decompress(&too_short), None, "less output than declared");
        // A match reaching back before the start of the output.
        assert_eq!(
            decompress(&xpress(8, &[0xff, 0xff, 0xff, 0xff, 0x08, 0x00])),
            None
        );
        assert_eq!(decompress(&[0x28, 1, 2, 3]), None, "unknown scheme");
        assert_eq!(decompress(&[0x0c]), None, "no characters");
        // Seven bits' worth of last byte that no character boundary explains.
        assert_eq!(decompress(&[0x08, 0xe1]), None);
    }

    /// `0x38`, the size, then an LZ4 block.
    fn lz4(size: u16, block: &[u8]) -> Vec<u8> {
        let mut data = vec![0x38];
        data.extend(size.to_le_bytes());
        data.extend(block);
        data
    }

    #[test]
    fn lz4_literals_and_matches() {
        // Three literals, nine bytes copied from three back, then two literals.
        let block = [0x35, b'a', b'b', b'c', 3, 0, 0x20, b'x', b'y'];
        assert_eq!(
            decompress(&lz4(14, &block)).as_deref(),
            Some(&b"abcabcabcabcxy"[..])
        );
        // Lengths past fourteen go on in further bytes.
        let mut long = vec![0xF0, 5];
        long.extend([b'q'; 20]);
        assert_eq!(decompress(&lz4(20, &long)), Some(vec![b'q'; 20]));
        let run = [0x1F, b'z', 1, 0, 255, 0, 0x00];
        assert_eq!(decompress(&lz4(275, &run)), Some(vec![b'z'; 275]));
    }

    #[test]
    fn lz4_that_does_not_come_to_its_size_is_refused() {
        let block = [0x35, b'a', b'b', b'c', 3, 0, 0x20, b'x', b'y'];
        for size in [13, 15] {
            assert_eq!(decompress(&lz4(size, &block)), None);
        }
        for cut in 0..block.len() {
            assert_eq!(decompress(&lz4(14, &block[..cut])), None);
        }
        // A match reaching back past the start, and one of no distance.
        for offset in [4, 0] {
            let mut bad = block;
            bad[4] = offset;
            assert_eq!(decompress(&lz4(14, &bad)), None);
        }
    }
}
