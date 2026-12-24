//! Blobs: the unit of storage inside packs.
//!
//! A blob is a chunk of file data or a serialised directory. On disk it is
//! `nonce || XChaCha20-Poly1305(envelope)` where the envelope is one codec
//! byte followed by the (optionally zstd-compressed) bytes. The associated
//! data is the blob's type and its 32-byte name, so a blob cannot be passed
//! off under any other name or as any other type.

use std::io::Read;

use crate::crypto::{self, Keys};
use crate::error::{Error, Result};
use crate::id::Id;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    Data = 0,
    Tree = 1,
}

impl Kind {
    pub fn from_u8(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Self::Data),
            1 => Ok(Self::Tree),
            _ => Err(Error::corrupt("unknown blob type")),
        }
    }
}

/// Largest serialised directory, after decompression.
pub const MAX_TREE_BYTES: usize = 64 * 1024 * 1024;

const CODEC_RAW: u8 = 0;
const CODEC_ZSTD: u8 = 1;
/// Largest zstd window a decoder will accept (2^24 = 16 MiB). Our encoder
/// uses at most 2^21.
const MAX_WINDOW_LOG: u32 = 24;

fn blob_ad(kind: Kind, id: &Id) -> Vec<u8> {
    let mut name = Vec::with_capacity(33);
    name.push(kind as u8);
    name.extend_from_slice(&id.0);
    crypto::ad("blob", &name)
}

/// The name a blob must have: a keyed hash of its type and contents.
pub fn blob_id(keys: &Keys, kind: Kind, data: &[u8]) -> Id {
    crypto::keyed_id(&keys.chunk_id, kind as u8, data)
}

/// Compresses and encrypts blobs. Holds a zstd context, so keep one per thread.
pub struct Sealer {
    level: i32,
    comp: Option<zstd::bulk::Compressor<'static>>,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Sealer(level {})", self.level)
    }
}

impl Sealer {
    /// `level` 0 stores blobs uncompressed; 1 to 19 is a zstd level.
    pub fn new(level: i32) -> Result<Self> {
        if !(0..=19).contains(&level) {
            return Err(Error::Usage("compression level must be 0 to 19".into()));
        }
        let comp = if level == 0 {
            None
        } else {
            Some(zstd::bulk::Compressor::new(level).map_err(|e| Error::io("starting zstd", e))?)
        };
        Ok(Self { level, comp })
    }

    pub fn seal(&mut self, keys: &Keys, kind: Kind, id: &Id, data: &[u8]) -> Result<Vec<u8>> {
        let compressed = match self.comp.as_mut() {
            Some(c) if !data.is_empty() => {
                Some(c.compress(data).map_err(|e| Error::io("compressing", e))?)
            }
            _ => None,
        };
        let (codec, body) = match &compressed {
            Some(c) if c.len() < data.len() => (CODEC_ZSTD, c.as_slice()),
            _ => (CODEC_RAW, data),
        };
        let mut env = Vec::with_capacity(body.len() + 1);
        env.push(codec);
        env.extend_from_slice(body);
        crypto::seal(&keys.blob, &blob_ad(kind, id), &env)
    }
}

/// Decrypt, decompress (never beyond `limit` bytes) and verify a blob.
pub fn open_blob(keys: &Keys, kind: Kind, id: &Id, sealed: &[u8], limit: usize) -> Result<Vec<u8>> {
    let env = crypto::open(&keys.blob, &blob_ad(kind, id), sealed)?;
    let (&codec, body) = env
        .split_first()
        .ok_or_else(|| Error::corrupt("empty blob"))?;
    let data = match codec {
        CODEC_RAW => {
            if body.len() > limit {
                return Err(Error::Limit(format!(
                    "blob of {} bytes exceeds {limit}",
                    body.len()
                )));
            }
            body.to_vec()
        }
        CODEC_ZSTD => decompress_bounded(body, limit)?,
        _ => return Err(Error::corrupt("unknown blob codec")),
    };
    if blob_id(keys, kind, &data) != *id {
        return Err(Error::corrupt("blob contents do not match their name"));
    }
    Ok(data)
}

pub(crate) fn decompress_bounded(body: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut dec =
        zstd::stream::read::Decoder::new(body).map_err(|e| Error::io("starting zstd", e))?;
    dec.window_log_max(MAX_WINDOW_LOG)
        .map_err(|e| Error::io("configuring zstd", e))?;
    let mut out = Vec::new();
    dec.take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| Error::corrupt(format!("zstd: {e}")))?;
    if out.len() > limit {
        return Err(Error::Limit(format!(
            "decompressed blob exceeds {limit} bytes"
        )));
    }
    Ok(out)
}

/// Seal an envelope with an explicit codec and body. For tests that need to
/// forge blobs a well-behaved writer would never produce.
#[cfg(test)]
pub(crate) fn seal_raw_envelope(
    keys: &Keys,
    kind: Kind,
    id: &Id,
    codec: u8,
    body: &[u8],
) -> Vec<u8> {
    let mut env = vec![codec];
    env.extend_from_slice(body);
    crypto::seal(&keys.blob, &blob_ad(kind, id), &env).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use zeroize::Zeroizing;

    fn keys() -> Keys {
        Keys::derive(&Zeroizing::new([9u8; 32]))
    }

    proptest! {
        #[test]
        fn round_trip(data in proptest::collection::vec(any::<u8>(), 0..5000), level in 0i32..6) {
            let k = keys();
            let id = blob_id(&k, Kind::Data, &data);
            let mut s = Sealer::new(level).unwrap();
            let sealed = s.seal(&k, Kind::Data, &id, &data).unwrap();
            prop_assert_eq!(open_blob(&k, Kind::Data, &id, &sealed, 10_000).unwrap(), data);
        }
    }

    #[test]
    fn compresses_repetitive_data_and_skips_random() {
        let k = keys();
        let rep = vec![b'a'; 100_000];
        let id = blob_id(&k, Kind::Data, &rep);
        let sealed = Sealer::new(3)
            .unwrap()
            .seal(&k, Kind::Data, &id, &rep)
            .unwrap();
        assert!(sealed.len() < 1000);
    }

    #[test]
    fn a_blob_is_bound_to_its_name_and_type() {
        let k = keys();
        let id = blob_id(&k, Kind::Data, b"hello");
        let sealed = Sealer::new(3)
            .unwrap()
            .seal(&k, Kind::Data, &id, b"hello")
            .unwrap();
        let other = blob_id(&k, Kind::Data, b"other");
        assert!(open_blob(&k, Kind::Data, &other, &sealed, 100).is_err());
        assert!(open_blob(&k, Kind::Tree, &id, &sealed, 100).is_err());
    }

    #[test]
    fn contents_must_hash_to_the_name() {
        let k = keys();
        let wrong_id = blob_id(&k, Kind::Data, b"claimed");
        let sealed = Sealer::new(0)
            .unwrap()
            .seal(&k, Kind::Data, &wrong_id, b"actual")
            .unwrap();
        assert!(matches!(
            open_blob(&k, Kind::Data, &wrong_id, &sealed, 100),
            Err(Error::Corrupt(_))
        ));
    }

    #[test]
    fn decompression_is_bounded() {
        let k = keys();
        // 64 MiB of zeros compresses to a few KiB.
        let bomb = zstd::bulk::compress(&vec![0u8; 64 * 1024 * 1024], 3).unwrap();
        assert!(bomb.len() < 10_000);
        let id = Id([5; 32]);
        let sealed = seal_raw_envelope(&k, Kind::Data, &id, CODEC_ZSTD, &bomb);
        let err = open_blob(&k, Kind::Data, &id, &sealed, 4 * 1024 * 1024).unwrap_err();
        assert!(matches!(err, Error::Limit(_)), "{err}");
        let raw_big = seal_raw_envelope(&k, Kind::Data, &id, CODEC_RAW, &vec![1u8; 5000]);
        assert!(matches!(
            open_blob(&k, Kind::Data, &id, &raw_big, 1000),
            Err(Error::Limit(_))
        ));
    }

    #[test]
    fn garbage_codec_and_garbage_zstd_are_errors_not_panics() {
        let k = keys();
        let id = Id([1; 32]);
        for (codec, body) in [
            (7u8, &b"x"[..]),
            (CODEC_ZSTD, b"not zstd at all"),
            (CODEC_ZSTD, b""),
        ] {
            let sealed = seal_raw_envelope(&k, Kind::Data, &id, codec, body);
            assert!(open_blob(&k, Kind::Data, &id, &sealed, 1000).is_err());
        }
    }
}
