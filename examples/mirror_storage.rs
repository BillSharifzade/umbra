//! A worked example of plugging into the `Storage` trait.
//!
//! `Mirror` writes every object to two backends and reads from the first,
//! falling back to the second when an object is missing. Here both are
//! in-memory, but they could be a local disk and a network share, or any two
//! implementations of `Storage`.
//!
//! The example creates a repository on the mirror, saves a small tree,
//! deletes a pack from the primary, and restores anyway.
//!
//! Run it with `cargo run --example mirror_storage`.

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;

use umbra::Error;
use umbra::check::{CheckOptions, check};
use umbra::chunker::ChunkParams;
use umbra::crypto::KdfParams;
use umbra::repo::{InitOptions, Repository};
use umbra::restore::{RestoreOptions, restore};
use umbra::save::{SaveOptions, save};
use umbra::storage::{Entry, MemoryStorage, Storage};

#[derive(Debug)]
struct Mirror {
    primary: Arc<dyn Storage>,
    replica: Arc<dyn Storage>,
}

impl Mirror {
    /// Try the primary; ask the replica only if the object is not there.
    /// (A damaged object is not "missing": the repository's own checks will
    /// report it. Falling back on corruption too would be a reasonable
    /// extension.)
    fn first<T>(&self, f: impl Fn(&dyn Storage) -> umbra::Result<T>) -> umbra::Result<T> {
        match f(&*self.primary) {
            Err(Error::NotFound(_)) => f(&*self.replica),
            other => other,
        }
    }
}

impl Storage for Mirror {
    fn get(&self, name: &str) -> umbra::Result<Vec<u8>> {
        self.first(|s| s.get(name))
    }

    fn get_range(&self, name: &str, offset: u64, len: u64) -> umbra::Result<Vec<u8>> {
        self.first(|s| s.get_range(name, offset, len))
    }

    fn put(&self, name: &str, data: &[u8]) -> umbra::Result<()> {
        // The replica first: if the primary then fails, nothing that a reader
        // of the primary could see is missing from the replica.
        self.replica.put(name, data)?;
        self.primary.put(name, data)
    }

    fn rename(&self, from: &str, to: &str) -> umbra::Result<()> {
        // An object may exist on one side only (the demo deletes one), so a
        // missing source on one side is not an error as long as the other has it.
        let a = self.primary.rename(from, to);
        let b = self.replica.rename(from, to);
        match (a, b) {
            (Ok(()), _) | (Err(Error::NotFound(_)), Ok(())) => Ok(()),
            (Err(e), _) => Err(e),
        }
    }

    fn delete(&self, name: &str) -> umbra::Result<()> {
        self.primary.delete(name)?;
        self.replica.delete(name)
    }

    fn list(&self, prefix: &str) -> umbra::Result<Vec<Entry>> {
        let mut all: BTreeMap<String, u64> = BTreeMap::new();
        for e in self
            .replica
            .list(prefix)?
            .into_iter()
            .chain(self.primary.list(prefix)?)
        {
            all.insert(e.name, e.size);
        }
        Ok(all
            .into_iter()
            .map(|(name, size)| Entry { name, size })
            .collect())
    }

    fn size(&self, name: &str) -> umbra::Result<Option<u64>> {
        Ok(match self.primary.size(name)? {
            Some(n) => Some(n),
            None => self.replica.size(name)?,
        })
    }
}

fn main() -> umbra::Result<()> {
    let primary = MemoryStorage::new();
    let replica = MemoryStorage::new();
    let mirror = Arc::new(Mirror {
        primary: Arc::new(primary.clone()),
        replica: Arc::new(replica.clone()),
    });

    // Small parameters so that the example runs instantly.
    let opts = InitOptions {
        kdf: KdfParams {
            memory_kib: 1024,
            iterations: 1,
            lanes: 1,
        },
        chunk: ChunkParams {
            min: 2048,
            avg: 8192,
            max: 32768,
        },
    };
    let repo = Repository::init(mirror, b"example passphrase", opts)?;

    let work = std::env::temp_dir().join(format!("umbra-example-{}", std::process::id()));
    let src = work.join("src");
    fs::create_dir_all(&src).map_err(|e| Error::io("creating the example directory", e))?;
    fs::write(
        src.join("hello.txt"),
        b"hello from the mirror\n".repeat(2000),
    )
    .map_err(|e| Error::io("writing", e))?;

    let report = save(&repo, &src, &SaveOptions::default())?;
    println!(
        "saved snapshot {} ({} objects on each side)",
        report.id.short(8),
        replica.snapshot().len()
    );

    // Lose every pack on the primary.
    for name in primary
        .snapshot()
        .keys()
        .filter(|n| n.starts_with("packs/"))
    {
        primary.delete(name)?;
    }
    println!("deleted the packs from the primary");

    let out = work.join("out");
    let r = restore(
        &repo,
        &report.snapshot.root,
        &out,
        &RestoreOptions::default(),
    )?;
    println!("restored {} files, {} errors", r.files, r.errors.len());
    assert_eq!(
        fs::read(out.join("hello.txt")).map_err(|e| Error::io("reading", e))?,
        b"hello from the mirror\n".repeat(2000)
    );

    let c = check(&repo, CheckOptions { read_data: true })?;
    println!("check: {} problems", c.problems.len());
    let _ = fs::remove_dir_all(&work);
    Ok(())
}
