//! Content-defined chunking in the `FastCDC` style, with a secret gear table.
//!
//! A rolling "gear" hash is evaluated byte by byte and a chunk ends where the
//! hash has enough trailing zero bits. Two masks give normalised chunk sizes:
//! a strict one below the target size and a lax one above it. Because the
//! 256-entry gear table is derived from a repository secret, chunk
//! boundaries (and so chunk sizes) cannot be predicted from a known file.

use std::io::{self, Read};

use crate::crypto::Secret;
use crate::error::{Error, Result};

const WINDOW: usize = 64;

/// Chunk size limits in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkParams {
    pub min: u32,
    pub avg: u32,
    pub max: u32,
}

impl ChunkParams {
    pub const LIMIT: u32 = 16 * 1024 * 1024;

    pub fn validate(&self) -> Result<()> {
        let ok = self.min >= 64
            && self.min <= self.avg
            && self.avg <= self.max
            && self.max <= Self::LIMIT
            && self.avg.is_power_of_two()
            && self.avg >= 256;
        if ok {
            Ok(())
        } else {
            Err(Error::Limit(format!(
                "chunk sizes {}/{}/{} are not 64 <= min <= avg <= max <= 16 MiB with a power-of-two avg >= 256",
                self.min, self.avg, self.max
            )))
        }
    }

    /// Defaults: 256 KiB / 1 MiB / 4 MiB.
    pub const fn standard() -> Self {
        Self {
            min: 256 * 1024,
            avg: 1024 * 1024,
            max: 4 * 1024 * 1024,
        }
    }
}

/// The secret gear table.
pub struct Gear([u64; 256]);

impl std::fmt::Debug for Gear {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Gear(..)")
    }
}

impl Gear {
    pub fn from_key(key: &Secret) -> Self {
        let mut raw = zeroize::Zeroizing::new([0u8; 256 * 8]);
        blake3::Hasher::new_keyed(key)
            .finalize_xof()
            .fill(&mut raw[..]);
        let mut t = [0u64; 256];
        for (slot, chunk) in t.iter_mut().zip(raw.as_chunks::<8>().0) {
            *slot = u64::from_le_bytes(*chunk);
        }
        Self(t)
    }
}

impl Drop for Gear {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// Splits a byte stream into chunks. One `Chunker` is reused for many files:
/// its buffer is allocated once.
#[derive(Debug)]
pub struct Chunker<'g> {
    gear: &'g Gear,
    p: ChunkParams,
    mask_strict: u64,
    mask_loose: u64,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    eof: bool,
}

fn top_bits(n: u32) -> u64 {
    if n == 0 { 0 } else { !0u64 << (64 - n.min(63)) }
}

impl<'g> Chunker<'g> {
    pub fn new(gear: &'g Gear, p: ChunkParams) -> Result<Self> {
        p.validate()?;
        let bits = p.avg.trailing_zeros();
        Ok(Self {
            gear,
            p,
            mask_strict: top_bits(bits + 2),
            mask_loose: top_bits(bits.saturating_sub(2)),
            buf: Vec::new(),
            pos: 0,
            end: 0,
            eof: false,
        })
    }

    /// Forget any buffered bytes and start a new stream.
    pub fn reset(&mut self) {
        self.pos = 0;
        self.end = 0;
        self.eof = false;
    }

    /// The next chunk, or `None` at the end of the stream. The slice is valid
    /// until the next call.
    pub fn next_chunk<R: Read>(&mut self, r: &mut R) -> io::Result<Option<&[u8]>> {
        let max = self.p.max as usize;
        if self.end - self.pos < max && !self.eof {
            if self.buf.len() < 2 * max {
                self.buf.resize(2 * max, 0);
            }
            self.buf.copy_within(self.pos..self.end, 0);
            self.end -= self.pos;
            self.pos = 0;
            while self.end < max {
                let Some(dst) = self.buf.get_mut(self.end..) else {
                    break;
                };
                match r.read(dst) {
                    Ok(0) => {
                        self.eof = true;
                        break;
                    }
                    Ok(n) => self.end += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
        }
        if self.pos == self.end {
            return Ok(None);
        }
        let avail = self.buf.get(self.pos..self.end).unwrap_or_default();
        let cut = self.cut(avail);
        let start = self.pos;
        self.pos += cut;
        Ok(self.buf.get(start..start + cut))
    }

    // The gear table has 256 entries and is indexed by a byte.
    #[allow(clippy::indexing_slicing)]
    fn cut(&self, data: &[u8]) -> usize {
        let n = data.len();
        let min = self.p.min as usize;
        if n <= min {
            return n;
        }
        let limit = n.min(self.p.max as usize);
        let norm = (self.p.avg as usize).min(limit);
        let gear = &self.gear.0;
        // Warm the window so the decision at `min` does not depend on where
        // the chunk started.
        let mut fp = 0u64;
        let warm = min.saturating_sub(WINDOW);
        for &b in data.get(warm..min).unwrap_or_default() {
            fp = (fp << 1).wrapping_add(gear[usize::from(b)]);
        }
        for (i, &b) in data.iter().enumerate().take(norm).skip(min) {
            fp = (fp << 1).wrapping_add(gear[usize::from(b)]);
            if fp & self.mask_strict == 0 {
                return i + 1;
            }
        }
        for (i, &b) in data.iter().enumerate().take(limit).skip(norm.max(min)) {
            fp = (fp << 1).wrapping_add(gear[usize::from(b)]);
            if fp & self.mask_loose == 0 {
                return i + 1;
            }
        }
        limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use zeroize::Zeroizing;

    pub(crate) fn test_gear(seed: u8) -> Gear {
        Gear::from_key(&Zeroizing::new([seed; 32]))
    }

    pub(crate) fn small() -> ChunkParams {
        ChunkParams {
            min: 256,
            avg: 1024,
            max: 4096,
        }
    }

    fn chunks(gear: &Gear, p: ChunkParams, data: &[u8]) -> Vec<Vec<u8>> {
        let mut c = Chunker::new(gear, p).unwrap();
        let mut r = data;
        let mut out = vec![];
        while let Some(ch) = c.next_chunk(&mut r).unwrap() {
            out.push(ch.to_vec());
        }
        out
    }

    /// A reader that returns at most `step` bytes per call.
    struct Dribble<'a>(&'a [u8], usize);
    impl Read for Dribble<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.1.min(buf.len()).min(self.0.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    fn pseudo(len: usize, mut s: u64) -> Vec<u8> {
        (0..len)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                (s >> 24) as u8
            })
            .collect()
    }

    proptest! {
        #[test]
        fn chunks_concatenate_to_input_within_limits(len in 0usize..40_000, seed in 1u64..u64::MAX) {
            let data = pseudo(len, seed);
            let g = test_gear(1);
            let p = small();
            let cs = chunks(&g, p, &data);
            prop_assert_eq!(cs.concat(), data);
            for (i, c) in cs.iter().enumerate() {
                prop_assert!(c.len() <= p.max as usize);
                if i + 1 < cs.len() {
                    prop_assert!(c.len() >= p.min as usize);
                }
            }
        }

        #[test]
        fn read_sizes_do_not_change_boundaries(len in 1usize..30_000, step in 1usize..5000, seed in 1u64..u64::MAX) {
            let data = pseudo(len, seed);
            let g = test_gear(2);
            let whole = chunks(&g, small(), &data);
            let mut c = Chunker::new(&g, small()).unwrap();
            let mut r = Dribble(&data, step);
            let mut got = vec![];
            while let Some(ch) = c.next_chunk(&mut r).unwrap() { got.push(ch.to_vec()); }
            prop_assert_eq!(whole, got);
        }
    }

    #[test]
    fn average_is_near_target() {
        let data = pseudo(4_000_000, 99);
        let cs = chunks(&test_gear(3), small(), &data);
        let avg = data.len() / cs.len();
        assert!((600..2600).contains(&avg), "average chunk {avg}");
    }

    #[test]
    fn boundaries_depend_on_the_secret() {
        let data = pseudo(300_000, 5);
        let a: Vec<usize> = chunks(&test_gear(1), small(), &data)
            .iter()
            .map(Vec::len)
            .collect();
        let b: Vec<usize> = chunks(&test_gear(2), small(), &data)
            .iter()
            .map(Vec::len)
            .collect();
        let c: Vec<usize> = chunks(&test_gear(1), small(), &data)
            .iter()
            .map(Vec::len)
            .collect();
        assert_eq!(a, c);
        assert_ne!(a, b);
    }

    #[test]
    fn insertion_only_disturbs_nearby_chunks() {
        let base = pseudo(500_000, 7);
        let mut edited = base[..100_000].to_vec();
        edited.extend_from_slice(b"inserted bytes that shift everything after them");
        edited.extend_from_slice(&base[100_000..]);
        let g = test_gear(4);
        let a: std::collections::HashSet<_> = chunks(&g, small(), &base).into_iter().collect();
        let b = chunks(&g, small(), &edited);
        let shared = b.iter().filter(|c| a.contains(*c)).count();
        assert!(
            shared * 100 / b.len() >= 95,
            "{shared} of {} chunks survived",
            b.len()
        );
    }

    #[test]
    fn runs_of_zeros_are_cut_at_max() {
        let data = vec![0u8; 20_000];
        let cs = chunks(&test_gear(1), small(), &data);
        assert!(cs.iter().all(|c| c.len() <= 4096));
        assert_eq!(cs.concat().len(), 20_000);
    }

    #[test]
    fn reuse_across_streams_and_empty_input() {
        let g = test_gear(1);
        let mut c = Chunker::new(&g, small()).unwrap();
        let mut empty: &[u8] = b"";
        assert!(c.next_chunk(&mut empty).unwrap().is_none());
        c.reset();
        let mut one: &[u8] = b"abc";
        assert_eq!(c.next_chunk(&mut one).unwrap().unwrap(), b"abc");
        assert!(c.next_chunk(&mut one).unwrap().is_none());
    }

    #[test]
    fn rejects_bad_params() {
        let g = test_gear(1);
        for p in [
            ChunkParams {
                min: 10,
                avg: 1024,
                max: 4096,
            },
            ChunkParams {
                min: 256,
                avg: 1000,
                max: 4096,
            },
            ChunkParams {
                min: 256,
                avg: 1024,
                max: 512,
            },
            ChunkParams {
                min: 256,
                avg: 1024,
                max: u32::MAX,
            },
        ] {
            assert!(Chunker::new(&g, p).is_err());
        }
    }
}
