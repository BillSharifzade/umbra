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
pub mod chunker;
pub mod codec;
pub mod crypto;
pub mod error;
pub mod glob;
pub mod id;
pub mod model;
pub mod pack;
pub mod repo;
pub mod restore;
pub mod save;
pub mod storage;
pub mod timefmt;

pub use error::{Error, Result};
