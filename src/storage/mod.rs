//! Where bytes live.
//!
//! A [`Storage`] is a flat namespace of named byte strings with a handful of
//! operations. Everything the repository needs from a backend is here, and
//! nothing else: no locking primitive, no transactions, no metadata.
//!
//! Names are lowercase ASCII paths such as `packs/ab/ab12...`. Backends must
//! reject any other name.

mod fault;
mod local;
mod memory;

pub use fault::{FaultPlan, FaultStorage};
pub use local::LocalStorage;
pub use memory::MemoryStorage;

use crate::error::{Error, Result};

/// An object and its size, as returned by [`Storage::list`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    pub name: String,
    pub size: u64,
}

/// A place to keep objects.
///
/// # Contract
///
/// * `put` is atomic: after it returns, readers see the whole new object;
///   after a crash, they see the whole old object or the whole new one, never
///   a mixture. It replaces an existing object of the same name.
/// * `rename` is atomic in the same sense and replaces the target.
/// * `delete` of a missing object succeeds.
/// * `list` takes a prefix ending in `/` and returns every object below it,
///   at any depth. After a `put` has returned, `list` includes the object.
/// * Operations may run concurrently from several threads, and from several
///   processes.
pub trait Storage: Send + Sync + std::fmt::Debug {
    fn get(&self, name: &str) -> Result<Vec<u8>>;
    /// Exactly `len` bytes from `offset`. A range that is not entirely inside
    /// the object is an error.
    fn get_range(&self, name: &str, offset: u64, len: u64) -> Result<Vec<u8>>;
    fn put(&self, name: &str, data: &[u8]) -> Result<()>;
    fn rename(&self, from: &str, to: &str) -> Result<()>;
    fn delete(&self, name: &str) -> Result<()>;
    fn list(&self, prefix: &str) -> Result<Vec<Entry>>;
    /// The size of an object, or `None` if it does not exist.
    fn size(&self, name: &str) -> Result<Option<u64>>;
    /// Remove leftovers of interrupted writes that `list` does not show and
    /// that were last modified before `cutoff` (seconds since the epoch).
    /// Returns how many were removed. Backends that leave none do nothing.
    fn remove_stale_temporaries(&self, _cutoff: i64) -> Result<usize> {
        Ok(0)
    }
}

/// The longest name any backend must accept.
pub const MAX_NAME_LEN: usize = 160;

/// Check an object name. Backends call this before touching anything.
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .split('/')
            .all(|seg| !seg.is_empty() && !seg.starts_with('.') && seg.bytes().all(seg_byte));
    if ok {
        Ok(())
    } else {
        Err(Error::Usage(format!("invalid object name {name:?}")))
    }
}

pub(crate) fn check_prefix(prefix: &str) -> Result<()> {
    match prefix.strip_suffix('/') {
        Some(rest) if !rest.is_empty() => check_name(rest),
        _ => Err(Error::Usage(format!("invalid listing prefix {prefix:?}"))),
    }
}

fn seg_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_validated() {
        for ok in ["config", "packs/ab/cd01", "a-b_c.d/e"] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "/", "/abs", "a//b", "a/", "../x", "a/../b", ".hidden", "a/.tmp", "UPPER",
            "sp ace", "a\\b", "nul\0", "é",
        ] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        assert!(check_name(&"a".repeat(MAX_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn prefixes_need_a_trailing_slash() {
        assert!(check_prefix("packs/").is_ok());
        assert!(check_prefix("packs").is_err());
        assert!(check_prefix("/").is_err());
        assert!(check_prefix("../").is_err());
    }
}
