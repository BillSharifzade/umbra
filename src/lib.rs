//! Umbra: encrypted, deduplicating snapshots.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

pub mod blob;
pub mod check;
pub mod chunker;
pub mod codec;
pub mod crypto;
pub mod diff;
pub mod error;
pub mod format;
pub mod glob;
pub mod id;
pub mod model;
pub mod pack;
pub mod prune;
pub mod repo;
pub mod restore;
pub mod save;
pub mod sky;
pub mod storage;
pub mod timefmt;
pub mod walk;

pub use error::{Error, Result};
