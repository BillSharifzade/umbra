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

pub mod chunker;
pub mod codec;
pub mod crypto;
pub mod error;
pub mod id;
pub mod storage;

pub use error::{Error, Result};
