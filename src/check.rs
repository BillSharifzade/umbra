//! `check`: does the repository still hold what it says it holds?
//!
//! Without `read_data`, `check` verifies every snapshot and directory (all of
//! which are decrypted), every pack header, and that every chunk a snapshot
//! names exists. With `read_data` it also reads every pack in full, checks
//! its name, and decrypts and re-hashes every blob.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::blob;
use crate::error::Error;
use crate::id::{Id, IdSet};
use crate::pack;
use crate::repo::Repository;
use crate::walk::{Node, TreeCache};

#[derive(Debug, Clone, Copy, Default)]
pub struct CheckOptions {
    pub read_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    /// The object concerned, as named in storage.
    pub object: String,
    pub what: String,
}

#[derive(Debug, Default)]
pub struct CheckReport {
    pub snapshots: usize,
    pub packs: usize,
    pub trees: usize,
    pub chunks: usize,
    pub bytes_verified: u64,
    /// Things that make a snapshot unrestorable or the repository untrustworthy.
    pub problems: Vec<Problem>,
    /// Harmless leftovers and observations.
    pub notes: Vec<String>,
}

impl CheckReport {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }

    fn problem(&mut self, object: impl Into<String>, what: impl std::fmt::Display) {
        self.problems.push(Problem {
            object: object.into(),
            what: what.to_string(),
        });
    }
}

pub fn check(repo: &Repository, opts: CheckOptions) -> crate::Result<CheckReport> {
    let mut rep = CheckReport::default();
    let storage = repo.storage();

    let snaps = repo.load_snapshots()?;
    rep.snapshots = snaps.items.len();
    for (name, e) in &snaps.bad {
        rep.problem(name, e);
    }
    // A snapshot that another snapshot recorded as its predecessor must still
    // exist, unless a prune removed it on purpose.
    let have: IdSet = snaps.items.iter().map(|r| r.id).collect();
    for r in &snaps.items {
        for p in &r.snap.prev {
            if !have.contains(p) && !snaps.tombstones.contains(p) {
                rep.problem(
                    format!("snapshots/{}", p.hex()),
                    format!(
                        "snapshot is missing; snapshot {} was made after it",
                        r.id.short(8)
                    ),
                );
            } else if !have.contains(p) && !repo.tombstone_valid(p) {
                rep.problem(
                    format!("tombstones/{}", p.hex()),
                    "tombstone does not authenticate",
                );
            }
        }
    }

    let index = repo.load_index()?;
    rep.packs = index.packs.len();
    for (name, e) in &index.damaged {
        rep.problem(name, e);
    }
    for p in index.packs.iter().filter(|p| p.trashed) {
        rep.notes.push(format!(
            "pack {} is in trash/ (an interrupted prune); the next prune settles it",
            p.name.short(12)
        ));
    }

    let mut bad_blobs: IdSet = IdSet::default();
    if opts.read_data {
        verify_packs(repo, &index, None, &mut rep, &mut bad_blobs);
    }

    // Walk every snapshot.
    let mut cache = TreeCache::new(repo, &index);
    let mut reported_nodes = IdSet::default();
    let mut reported_chunks = IdSet::default();
    let mut all_trees = IdSet::default();
    let mut all_chunks = IdSet::default();
    for r in &snaps.items {
        let label = format!("snapshot {}", r.id.short(8));
        let mut visited = IdSet::default();
        let mut missing = 0usize;
        let mut bad_trees = 0usize;
        let mut found: Vec<(Id, Node)> = Vec::new();
        cache.walk(&r.snap.root, &mut visited, &mut |id, node| {
            found.push((*id, node.clone()));
        });
        for (id, node) in &found {
            match node {
                Node::Bad(why) => {
                    bad_trees += 1;
                    if reported_nodes.insert(*id) {
                        rep.problem(format!("directory {}", id.short(12)), why);
                    }
                }
                Node::Ok { chunks, .. } => {
                    all_trees.insert(*id);
                    if bad_blobs.contains(id) {
                        bad_trees += 1;
                    }
                    for c in chunks {
                        all_chunks.insert(c.id);
                        let gone = index.get(&c.id).is_none() || bad_blobs.contains(&c.id);
                        if gone {
                            missing += 1;
                            if reported_chunks.insert(c.id) {
                                let why = if bad_blobs.contains(&c.id) {
                                    "damaged"
                                } else {
                                    "missing"
                                };
                                rep.problem(format!("chunk {}", c.id.short(12)), why);
                            }
                        }
                    }
                }
            }
        }
        if missing > 0 || bad_trees > 0 {
            rep.problem(label, format!("cannot be restored completely: {bad_trees} unreadable directories, {missing} missing chunk references"));
        }
    }
    rep.trees = all_trees.len();
    rep.chunks = all_chunks.len();

    // Observations about leftovers.
    let unreferenced = index
        .packs
        .iter()
        .filter(|p| !p.trashed)
        .filter(|p| {
            p.entries
                .iter()
                .all(|e| !all_chunks.contains(&e.id) && !all_trees.contains(&e.id))
        })
        .count();
    if unreferenced > 0 {
        rep.notes.push(format!(
            "{unreferenced} packs hold nothing any snapshot needs; prune removes them"
        ));
    }
    for (dir, what) in [
        (
            "pending",
            "claims of saves that are running or were interrupted",
        ),
        (
            "staging",
            "staged packs of saves that are running or were interrupted",
        ),
        ("locks", "prune locks"),
    ] {
        let n = storage.list(&format!("{dir}/"))?.len();
        if n > 0 {
            rep.notes.push(format!("{n} {what} in {dir}/"));
        }
    }
    Ok(rep)
}

/// Read packs and authenticate what is in them. With `only` set, just the
/// blobs in that set (each in the pack `restore` would read it from) are
/// opened, and the rest of a pack is neither judged nor reported; otherwise
/// every pack is read in full, its name is checked, and every blob is opened.
/// Problems go into `rep`, ids of blobs that failed into `bad`.
pub(crate) fn verify_packs(
    repo: &Repository,
    index: &crate::repo::Index,
    only: Option<&IdSet>,
    rep: &mut CheckReport,
    bad: &mut IdSet,
) {
    let todo: Vec<usize> = (0..index.packs.len())
        .filter(|&i| {
            only.is_none_or(|set| {
                index
                    .packs
                    .get(i)
                    .is_some_and(|p| p.entries.iter().any(|e| wanted(index, set, e, i)))
            })
        })
        .collect();
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(String, String, u64, Vec<Id>)>> = Mutex::new(Vec::new());
    let workers = todo.len().clamp(1, 4);
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let n = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&i) = todo.get(n) else { break };
                    let Some(p) = index.packs.get(i) else { break };
                    let path = p.path();
                    let mut problems = Vec::new();
                    let mut bytes = 0u64;
                    let mut bad_ids = Vec::new();
                    match repo.storage().get(&path) {
                        Err(Error::NotFound(_)) if only.is_none() => {}
                        Err(e) => problems.push(e.to_string()),
                        Ok(data) => {
                            bytes = data.len() as u64;
                            let entries = match only {
                                None => pack::verify_bytes(repo.keys(), &p.name, &data),
                                Some(set) => Ok(p
                                    .entries
                                    .iter()
                                    .filter(|e| wanted(index, set, e, i))
                                    .copied()
                                    .collect()),
                            };
                            match entries {
                                Err(e) => problems.push(e.to_string()),
                                Ok(entries) => {
                                    for e in entries {
                                        let sealed = data
                                            .get(
                                                e.offset as usize
                                                    ..e.offset as usize + e.len as usize,
                                            )
                                            .unwrap_or_default();
                                        let limit = repo.blob_limit(e.kind);
                                        if let Err(err) = blob::open_blob(
                                            repo.keys(),
                                            e.kind,
                                            &e.id,
                                            sealed,
                                            limit,
                                        ) {
                                            problems
                                                .push(format!("blob {}: {err}", e.id.short(12)));
                                            bad_ids.push(e.id);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if let Ok(mut g) = results.lock() {
                        for pr in problems {
                            g.push((path.clone(), pr, 0, Vec::new()));
                        }
                        g.push((path, String::new(), bytes, bad_ids));
                    }
                }
            });
        }
    });
    for (path, what, bytes, ids) in results.into_inner().unwrap_or_default() {
        rep.bytes_verified += bytes;
        if !what.is_empty() {
            rep.problem(path, what);
        }
        bad.extend(ids);
    }
}

/// Is this entry of pack `i` a needed blob, held by the pack that readers use?
fn wanted(index: &crate::repo::Index, set: &IdSet, e: &pack::BlobEntry, i: usize) -> bool {
    set.contains(&e.id) && index.get(&e.id).is_some_and(|l| l.pack as usize == i)
}
