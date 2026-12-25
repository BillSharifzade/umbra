//! Key schedule and authenticated encryption.
//!
//! Only established constructions, composed in the plainest way:
//!
//! * Argon2id turns the passphrase into a key-encryption key.
//! * XChaCha20-Poly1305 wraps one random 256-bit master key under it.
//! * BLAKE3 `derive_key` splits the master key into one key per purpose.
//! * Chunk names are keyed BLAKE3 over the chunk, so the storage cannot
//!   confirm that it holds a known file.
//! * Every object is XChaCha20-Poly1305 with a fresh random 192-bit nonce and
//!   associated data naming its type and its name.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::aead::Payload;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::id::Id;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
/// Bytes added to a plaintext by [`seal`].
pub const SEAL_OVERHEAD: usize = NONCE_LEN + TAG_LEN;

pub type Secret = Zeroizing<[u8; KEY_LEN]>;

/// One key per purpose, all derived from the master key.
#[derive(Debug)]
pub struct Keys {
    /// Keyed hash that names chunks.
    pub(crate) chunk_id: Secret,
    /// Seeds the gear table that decides chunk boundaries.
    pub(crate) cdc: Secret,
    /// Encrypts data and tree blobs.
    pub(crate) blob: Secret,
    /// Encrypts snapshots, pack headers, claims, locks and tombstones.
    pub(crate) meta: Secret,
    /// Names pack files by a keyed hash of their bytes.
    pub(crate) pack_name: Secret,
}

impl Keys {
    pub fn derive(master: &Secret) -> Self {
        let d = |context: &str| -> Secret {
            let mut out = Zeroizing::new([0u8; KEY_LEN]);
            blake3::Hasher::new_derive_key(context)
                .update(&master[..])
                .finalize_xof()
                .fill(&mut out[..]);
            out
        };
        Self {
            chunk_id: d("umbra 2026 v1 chunk name"),
            cdc: d("umbra 2026 v1 chunk boundaries"),
            blob: d("umbra 2026 v1 blob encryption"),
            meta: d("umbra 2026 v1 metadata encryption"),
            pack_name: d("umbra 2026 v1 pack name"),
        }
    }
}

pub fn random_secret() -> Result<Secret> {
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    fill_random(&mut k[..])?;
    Ok(k)
}

pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Usage(format!("no system randomness: {e}")))
}

/// Argon2id cost. Stored in the repository config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
}

impl KdfParams {
    /// Upper bounds applied to parameters read from storage, so a hostile
    /// config cannot make `open` allocate without limit.
    pub const MAX_MEMORY_KIB: u32 = 1024 * 1024;
    pub const MAX_ITERATIONS: u32 = 64;
    pub const MAX_LANES: u32 = 64;

    pub fn validate(&self) -> Result<()> {
        if self.lanes == 0 || self.lanes > Self::MAX_LANES {
            return Err(Error::Limit("argon2 lanes out of range".into()));
        }
        if self.iterations == 0 || self.iterations > Self::MAX_ITERATIONS {
            return Err(Error::Limit("argon2 iterations out of range".into()));
        }
        if self.memory_kib < 8 * self.lanes || self.memory_kib > Self::MAX_MEMORY_KIB {
            return Err(Error::Limit("argon2 memory out of range".into()));
        }
        Ok(())
    }
}

impl Default for KdfParams {
    /// 64 MiB, 3 passes, 4 lanes.
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            lanes: 4,
        }
    }
}

pub fn derive_kek(passphrase: &[u8], salt: &[u8; 16], p: &KdfParams) -> Result<Secret> {
    p.validate()?;
    let params = Params::new(p.memory_kib, p.iterations, p.lanes, Some(KEY_LEN))
        .map_err(|e| Error::Usage(format!("invalid argon2 parameters: {e}")))?;
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, &mut out[..])
        .map_err(|e| Error::Usage(format!("argon2 failed: {e}")))?;
    Ok(out)
}

/// Encrypt. Output is `nonce (24) || ciphertext || tag (16)`.
pub fn seal(key: &[u8; KEY_LEN], ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    seal_with_nonce(key, &nonce, ad, plaintext)
}

pub(crate) fn seal_with_nonce(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    let ct = cipher
        .encrypt(
            &(*nonce).into(),
            Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .map_err(|_| Error::Limit("object too large to encrypt".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open(key: &[u8; KEY_LEN], ad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < SEAL_OVERHEAD {
        return Err(Error::corrupt("sealed object shorter than its overhead"));
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| Error::corrupt("bad nonce length"))?;
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    cipher
        .decrypt(&nonce.into(), Payload { msg: ct, aad: ad })
        .map_err(|_| Error::corrupt("authentication failed"))
}

/// Associated data for an object: a version label, its type, and its name.
pub fn ad(kind: &str, name: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(16 + kind.len() + name.len());
    v.extend_from_slice(b"umbra/v1/");
    v.extend_from_slice(kind.as_bytes());
    v.push(0);
    v.extend_from_slice(name);
    v
}

/// The keyed name of a chunk or tree: BLAKE3 over a type byte and the bytes.
pub fn keyed_id(key: &[u8; KEY_LEN], kind: u8, data: &[u8]) -> Id {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(&[kind]);
    h.update(data);
    Id(*h.finalize().as_bytes())
}

pub fn keyed_hash(key: &[u8; KEY_LEN], data: &[u8]) -> Id {
    Id(*blake3::keyed_hash(key, data).as_bytes())
}

/// Wipe a byte vector that held something sensitive, then drop it.
pub fn wipe(mut v: Vec<u8>) {
    v.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn key(b: u8) -> [u8; 32] {
        [b; 32]
    }

    proptest! {
        #[test]
        fn seal_open_round_trip(pt in proptest::collection::vec(any::<u8>(), 0..2000), ad in proptest::collection::vec(any::<u8>(), 0..40)) {
            let sealed = seal(&key(1), &ad, &pt).unwrap();
            prop_assert_eq!(sealed.len(), pt.len() + SEAL_OVERHEAD);
            prop_assert_eq!(open(&key(1), &ad, &sealed).unwrap(), pt);
        }

        #[test]
        fn any_single_bit_flip_is_detected(pt in proptest::collection::vec(any::<u8>(), 1..200), bit in any::<usize>()) {
            let mut sealed = seal(&key(1), b"ad", &pt).unwrap();
            let bit = bit % (sealed.len() * 8);
            sealed[bit / 8] ^= 1 << (bit % 8);
            prop_assert!(open(&key(1), b"ad", &sealed).is_err());
        }

        #[test]
        fn truncation_is_detected(pt in proptest::collection::vec(any::<u8>(), 0..200), cut in 1usize..40) {
            let sealed = seal(&key(1), b"ad", &pt).unwrap();
            let keep = sealed.len().saturating_sub(cut);
            prop_assert!(open(&key(1), b"ad", &sealed[..keep]).is_err());
        }
    }

    #[test]
    fn wrong_key_or_ad_fails() {
        let sealed = seal(&key(1), b"a", b"secret").unwrap();
        assert!(open(&key(2), b"a", &sealed).is_err());
        assert!(open(&key(1), b"b", &sealed).is_err());
        assert!(open(&key(1), b"a", &sealed).is_ok());
    }

    #[test]
    fn nonces_differ_across_many_seals() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..20_000 {
            let s = seal(&key(1), b"", b"").unwrap();
            assert!(seen.insert(s[..NONCE_LEN].to_vec()), "nonce repeated");
        }
    }

    #[test]
    fn purpose_keys_are_distinct() {
        let m = Zeroizing::new([7u8; 32]);
        let k = Keys::derive(&m);
        let all = [&k.chunk_id, &k.cdc, &k.blob, &k.meta, &k.pack_name];
        for (i, a) in all.iter().enumerate() {
            assert_ne!(***a, *m);
            for b in &all[i + 1..] {
                assert_ne!(***a, ***b);
            }
        }
    }

    #[test]
    fn kdf_params_are_bounded() {
        let bad = KdfParams {
            memory_kib: u32::MAX,
            iterations: 1,
            lanes: 1,
        };
        assert!(bad.validate().is_err());
        let bad = KdfParams {
            memory_kib: 64,
            iterations: 0,
            lanes: 1,
        };
        assert!(bad.validate().is_err());
        // A config may ask for at most 1 GiB: 2 GiB is refused, 1 GiB is not.
        let mem = |memory_kib| KdfParams {
            memory_kib,
            iterations: 1,
            lanes: 1,
        };
        assert!(mem(2 * 1024 * 1024).validate().is_err());
        assert!(mem(1024 * 1024).validate().is_ok());
        assert!(KdfParams::default().validate().is_ok());
    }

    #[test]
    fn kek_depends_on_passphrase_and_salt() {
        let p = KdfParams {
            memory_kib: 64,
            iterations: 1,
            lanes: 1,
        };
        let a = derive_kek(b"one", &[0; 16], &p).unwrap();
        let b = derive_kek(b"two", &[0; 16], &p).unwrap();
        let c = derive_kek(b"one", &[1; 16], &p).unwrap();
        let a2 = derive_kek(b"one", &[0; 16], &p).unwrap();
        assert_eq!(*a, *a2);
        assert_ne!(*a, *b);
        assert_ne!(*a, *c);
    }
}
