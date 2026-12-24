//! A small, strict binary codec.
//!
//! Integers are LEB128 varints, byte strings are length-prefixed. The reader
//! never allocates more than the input it is given can justify, so it is safe
//! to point at hostile bytes.

use crate::error::{Error, Result};

#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.buf.push((v as u8 & 0x7f) | 0x80);
            v >>= 7;
        }
        self.buf.push(v as u8);
    }

    /// Zig-zag encoded signed integer.
    pub fn svarint(&mut self, v: i64) {
        self.varint(((v << 1) ^ (v >> 63)) as u64);
    }

    pub fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        self.varint(bytes.len() as u64);
        self.raw(bytes);
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn u8(&mut self) -> Result<u8> {
        let (&first, rest) = self
            .buf
            .split_first()
            .ok_or_else(|| Error::corrupt("unexpected end of data"))?;
        self.buf = rest;
        Ok(first)
    }

    pub fn varint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for shift in (0..70).step_by(7) {
            let b = self.u8()?;
            let low = u64::from(b & 0x7f);
            if shift == 63 && low > 1 {
                return Err(Error::corrupt("varint overflows 64 bits"));
            }
            v |= low << shift;
            if b & 0x80 == 0 {
                // Reject non-minimal encodings so every value has one form.
                if b == 0 && shift > 0 {
                    return Err(Error::corrupt("non-minimal varint"));
                }
                return Ok(v);
            }
        }
        Err(Error::corrupt("varint too long"))
    }

    pub fn svarint(&mut self) -> Result<i64> {
        let z = self.varint()?;
        Ok(((z >> 1) as i64) ^ -((z & 1) as i64))
    }

    pub fn u32(&mut self) -> Result<u32> {
        u32::try_from(self.varint()?).map_err(|_| Error::corrupt("integer out of range"))
    }

    pub fn raw(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.buf.len() {
            return Err(Error::corrupt("unexpected end of data"));
        }
        let (head, rest) = self.buf.split_at(n);
        self.buf = rest;
        Ok(head)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.raw(N)?);
        Ok(out)
    }

    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = self.varint()?;
        let n = usize::try_from(n).map_err(|_| Error::corrupt("length out of range"))?;
        if n > max {
            return Err(Error::Limit(format!("byte string of {n} exceeds {max}")));
        }
        self.raw(n)
    }

    /// A count of items that each take at least `min_item` bytes. Rejects
    /// counts the remaining input could not possibly hold.
    pub fn count(&mut self, min_item: usize) -> Result<usize> {
        let n =
            usize::try_from(self.varint()?).map_err(|_| Error::corrupt("count out of range"))?;
        if n > self.remaining() / min_item.max(1) {
            return Err(Error::corrupt("count larger than the data that follows"));
        }
        Ok(n)
    }

    pub fn finish(self) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::corrupt("trailing bytes"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn varint_round_trip(v in any::<u64>()) {
            let mut w = Writer::new();
            w.varint(v);
            let bytes = w.finish();
            let mut r = Reader::new(&bytes);
            prop_assert_eq!(r.varint().unwrap(), v);
            prop_assert!(r.is_empty());
        }

        #[test]
        fn svarint_round_trip(v in any::<i64>()) {
            let mut w = Writer::new();
            w.svarint(v);
            let bytes = w.finish();
            let mut r = Reader::new(&bytes);
            prop_assert_eq!(r.svarint().unwrap(), v);
        }

        #[test]
        fn bytes_round_trip(data in proptest::collection::vec(any::<u8>(), 0..300)) {
            let mut w = Writer::new();
            w.bytes(&data);
            let bytes = w.finish();
            let mut r = Reader::new(&bytes);
            prop_assert_eq!(r.bytes(1000).unwrap(), &data[..]);
        }

        #[test]
        fn reader_never_panics_on_garbage(data in proptest::collection::vec(any::<u8>(), 0..64)) {
            let mut r = Reader::new(&data);
            let _ = r.varint();
            let _ = r.bytes(16);
            let _ = r.count(4);
            let _ = r.svarint();
            let _ = r.array::<8>();
        }
    }

    #[test]
    fn rejects_non_minimal_and_overlong() {
        assert!(Reader::new(&[0x80, 0x00]).varint().is_err());
        assert!(Reader::new(&[0xff; 11]).varint().is_err());
        let mut tenth = [0xffu8; 9].to_vec();
        tenth.push(0x02);
        assert!(Reader::new(&tenth).varint().is_err());
    }

    #[test]
    fn count_is_bounded_by_input() {
        let mut w = Writer::new();
        w.varint(1_000_000);
        let bytes = w.finish();
        assert!(Reader::new(&bytes).count(1).is_err());
    }
}
