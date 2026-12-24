//! Packs: many small blobs in one object.
//!
//! ```text
//! pack   = blob* header_sealed header_len:u32le "UMBP"
//! header = count, then per blob: type, name, offset, length
//! ```
//!
//! The header is sealed under the metadata key, so a pack can be indexed
//! from its last few kilobytes alone. A pack's name is a keyed hash of all
//! of its bytes; anyone who can read it can check that nothing was altered.

use crate::blob::Kind;
use crate::codec::{Reader, Writer};
use crate::crypto::{self, Keys};
use crate::error::{Error, Result};
use crate::id::Id;
use crate::storage::Storage;

const MAGIC: &[u8; 4] = b"UMBP";
const FOOTER: usize = 8;
/// Packs are flushed once they reach this size.
pub const TARGET_PACK_BYTES: usize = 8 * 1024 * 1024;
/// A pack header is never larger than this.
const MAX_HEADER: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobEntry {
    pub kind: Kind,
    pub id: Id,
    pub offset: u32,
    /// Length of the sealed blob.
    pub len: u32,
}

#[derive(Debug, Default)]
pub struct PackBuilder {
    buf: Vec<u8>,
    entries: Vec<BlobEntry>,
}

#[derive(Debug)]
pub struct FinishedPack {
    pub name: Id,
    pub bytes: Vec<u8>,
    pub entries: Vec<BlobEntry>,
}

impl PackBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn push(&mut self, kind: Kind, id: Id, sealed: &[u8]) -> Result<()> {
        let offset =
            u32::try_from(self.buf.len()).map_err(|_| Error::Limit("pack too large".into()))?;
        let len = u32::try_from(sealed.len()).map_err(|_| Error::Limit("blob too large".into()))?;
        self.buf.extend_from_slice(sealed);
        self.entries.push(BlobEntry {
            kind,
            id,
            offset,
            len,
        });
        Ok(())
    }

    pub fn finish(mut self, keys: &Keys) -> Result<FinishedPack> {
        let mut w = Writer::new();
        w.varint(self.entries.len() as u64);
        for e in &self.entries {
            w.u8(e.kind as u8);
            w.raw(&e.id.0);
            w.varint(u64::from(e.offset));
            w.varint(u64::from(e.len));
        }
        let sealed = crypto::seal(&keys.meta, &crypto::ad("packhdr", b""), &w.finish())?;
        let hlen = u32::try_from(sealed.len())
            .map_err(|_| Error::Limit("pack header too large".into()))?;
        self.buf.extend_from_slice(&sealed);
        self.buf.extend_from_slice(&hlen.to_le_bytes());
        self.buf.extend_from_slice(MAGIC);
        let name = crypto::keyed_hash(&keys.pack_name, &self.buf);
        Ok(FinishedPack {
            name,
            bytes: self.buf,
            entries: self.entries,
        })
    }
}

/// `packs/ab/abcdef...`
pub fn pack_path(name: &Id) -> String {
    let h = name.hex();
    format!("packs/{}/{h}", &h[..2])
}

/// Parse `packs/xx/<64 hex>` back to a name.
pub fn parse_pack_path(path: &str) -> Option<Id> {
    let rest = path.strip_prefix("packs/")?;
    let (shard, name) = rest.split_once('/')?;
    let id = Id::from_hex(name)?;
    (name.get(..2) == Some(shard)).then_some(id)
}

pub fn staging_path(sid: &Id, pack: &Id) -> String {
    format!("staging/{}-{}", sid.hex(), pack.hex())
}

pub fn trash_path(pack: &Id) -> String {
    format!("trash/{}", pack.hex())
}

pub fn parse_trash_path(path: &str) -> Option<Id> {
    Id::from_hex(path.strip_prefix("trash/")?)
}

/// Read and open the header of the pack at `path`, whose size is `size`.
pub fn read_header(
    storage: &dyn Storage,
    keys: &Keys,
    path: &str,
    size: u64,
) -> Result<Vec<BlobEntry>> {
    if size < (FOOTER + crypto::SEAL_OVERHEAD) as u64 {
        return Err(Error::corrupt(format!("{path}: too short to be a pack")));
    }
    let tail = storage.get_range(path, size - FOOTER as u64, FOOTER as u64)?;
    let (len_bytes, magic) = tail.split_at(4);
    if magic != MAGIC {
        return Err(Error::corrupt(format!("{path}: not a pack (bad footer)")));
    }
    let mut lb = [0u8; 4];
    lb.copy_from_slice(len_bytes);
    let hlen = u64::from(u32::from_le_bytes(lb));
    if hlen > MAX_HEADER || hlen + FOOTER as u64 > size || hlen < crypto::SEAL_OVERHEAD as u64 {
        return Err(Error::corrupt(format!("{path}: implausible header length")));
    }
    let sealed = storage.get_range(path, size - FOOTER as u64 - hlen, hlen)?;
    let body_len = size - FOOTER as u64 - hlen;
    parse_header(keys, &sealed, body_len).map_err(|e| match e {
        Error::Corrupt(m) => Error::corrupt(format!("{path}: {m}")),
        other => other,
    })
}

fn parse_header(keys: &Keys, sealed: &[u8], body_len: u64) -> Result<Vec<BlobEntry>> {
    let plain = crypto::open(&keys.meta, &crypto::ad("packhdr", b""), sealed)?;
    let mut r = Reader::new(&plain);
    let n = r.count(35)?;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let kind = Kind::from_u8(r.u8()?)?;
        let id = Id(r.array()?);
        let offset = r.u32()?;
        let len = r.u32()?;
        if u64::from(offset) + u64::from(len) > body_len || (len as usize) <= crypto::SEAL_OVERHEAD
        {
            return Err(Error::corrupt("blob lies outside the pack"));
        }
        out.push(BlobEntry {
            kind,
            id,
            offset,
            len,
        });
    }
    r.finish()?;
    Ok(out)
}

/// Verify a whole pack that has been read into memory: the name is the
/// keyed hash of the bytes, and the header parses and agrees with the size.
pub fn verify_bytes(keys: &Keys, name: &Id, bytes: &[u8]) -> Result<Vec<BlobEntry>> {
    let corrupt = |m: &str| Error::corrupt(format!("pack {}: {m}", name.short(12)));
    if crypto::keyed_hash(&keys.pack_name, bytes) != *name {
        return Err(corrupt("contents do not match their name"));
    }
    let size = bytes.len();
    if size < FOOTER + crypto::SEAL_OVERHEAD || bytes.get(size - 4..) != Some(MAGIC.as_slice()) {
        return Err(corrupt("bad footer"));
    }
    let mut lb = [0u8; 4];
    lb.copy_from_slice(
        bytes
            .get(size - 8..size - 4)
            .ok_or_else(|| corrupt("bad footer"))?,
    );
    let hlen = u32::from_le_bytes(lb) as usize;
    let body_len = size
        .checked_sub(FOOTER + hlen)
        .ok_or_else(|| corrupt("implausible header length"))?;
    let sealed = bytes
        .get(body_len..size - FOOTER)
        .ok_or_else(|| corrupt("implausible header length"))?;
    parse_header(keys, sealed, body_len as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob::{Sealer, blob_id};
    use crate::storage::MemoryStorage;
    use zeroize::Zeroizing;

    fn keys() -> Keys {
        Keys::derive(&Zeroizing::new([4u8; 32]))
    }

    fn build(k: &Keys, items: &[&[u8]]) -> FinishedPack {
        let mut s = Sealer::new(3).unwrap();
        let mut p = PackBuilder::new();
        for d in items {
            let id = blob_id(k, Kind::Data, d);
            p.push(Kind::Data, id, &s.seal(k, Kind::Data, &id, d).unwrap())
                .unwrap();
        }
        p.finish(k).unwrap()
    }

    #[test]
    fn header_round_trips_through_storage() {
        let k = keys();
        let fin = build(&k, &[b"alpha", b"beta", b"gamma"]);
        let st = MemoryStorage::new();
        let path = pack_path(&fin.name);
        st.put(&path, &fin.bytes).unwrap();
        let entries = read_header(&st, &k, &path, fin.bytes.len() as u64).unwrap();
        assert_eq!(entries, fin.entries);
        assert_eq!(
            verify_bytes(&k, &fin.name, &fin.bytes).unwrap(),
            fin.entries
        );
        assert_eq!(parse_pack_path(&path), Some(fin.name));
    }

    #[test]
    fn every_truncation_and_bit_flip_is_caught_by_verify() {
        let k = keys();
        let fin = build(&k, &[b"alpha", b"beta"]);
        for cut in 1..fin.bytes.len() {
            assert!(verify_bytes(&k, &fin.name, &fin.bytes[..cut]).is_err());
        }
        for i in (0..fin.bytes.len()).step_by(7) {
            let mut b = fin.bytes.clone();
            b[i] ^= 0x40;
            assert!(verify_bytes(&k, &fin.name, &b).is_err());
        }
    }

    #[test]
    fn header_reader_rejects_junk_without_panicking() {
        let k = keys();
        let st = MemoryStorage::new();
        for (i, junk) in [&b""[..], b"tiny", &[0u8; 100], &[0xff; 100]]
            .iter()
            .enumerate()
        {
            let path = format!("packs/aa/junk{i}");
            st.put(&path, junk).unwrap();
            assert!(read_header(&st, &k, &path, junk.len() as u64).is_err());
        }
        let mut forged = vec![0u8; 60];
        forged.extend_from_slice(&u32::MAX.to_le_bytes());
        forged.extend_from_slice(MAGIC);
        st.put("packs/aa/forged", &forged).unwrap();
        assert!(read_header(&st, &k, "packs/aa/forged", forged.len() as u64).is_err());
    }

    #[test]
    fn pack_paths_parse_strictly() {
        let id = Id([0xab; 32]);
        assert_eq!(parse_pack_path(&pack_path(&id)), Some(id));
        assert_eq!(parse_pack_path(&format!("packs/cd/{}", id.hex())), None);
        assert_eq!(parse_pack_path("packs/ab/short"), None);
        assert_eq!(parse_pack_path("other/ab/x"), None);
    }
}
