//! Change, truncate, extend, swap or delete every object in a repository, one
//! at a time. `check --read-data` must say so, and `restore` must either fail
//! or produce exactly the original files; never different bytes.
//!
//! The things that cannot be detected are asserted here too, so the claim is
//! tested in both directions.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::assert_is_empty,
    clippy::manual_assert_eq,
    clippy::items_after_statements
)]

mod common;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use common::*;
use umbra::Error;
use umbra::check::{CheckOptions, check};
use umbra::repo::Repository;
use umbra::restore::{RestoreOptions, restore};
use umbra::storage::{MemoryStorage, Storage};

struct World {
    trees: Trees,
    st: MemoryStorage,
}

fn world() -> World {
    let trees = Trees::new();
    let (repo, st) = mem_repo();
    for t in ["t1", "t2", "t3"] {
        save_quiet(&repo, &trees.path(t)).unwrap();
    }
    World { trees, st }
}

fn put_all(st: &MemoryStorage, objs: &BTreeMap<String, Vec<u8>>) -> MemoryStorage {
    let out = MemoryStorage::new();
    for (k, v) in objs {
        out.put(k, v).unwrap();
    }
    let _ = st;
    out
}

/// What the tamperer did, for messages.
fn variants(
    name: &str,
    data: &[u8],
    other: Option<&(String, Vec<u8>)>,
) -> Vec<(String, Option<Vec<u8>>)> {
    let mut v: Vec<(String, Option<Vec<u8>>)> = vec![("deleted".into(), None)];
    for pos in [0, data.len() / 2, data.len().saturating_sub(1)] {
        let mut d = data.to_vec();
        if let Some(b) = d.get_mut(pos) {
            *b ^= 0x01;
        }
        v.push((format!("bit flipped at {pos}"), Some(d)));
    }
    v.push((
        "last byte removed".into(),
        Some(data[..data.len() - 1].to_vec()),
    ));
    v.push((
        "truncated to half".into(),
        Some(data[..data.len() / 2].to_vec()),
    ));
    v.push(("emptied".into(), Some(Vec::new())));
    let mut ext = data.to_vec();
    ext.push(0);
    v.push(("byte appended".into(), Some(ext)));
    if let Some((on, od)) = other {
        v.push((
            format!("replaced by the contents of {on}"),
            Some(od.clone()),
        ));
    }
    let _ = name;
    v
}

fn dir_of(name: &str) -> &str {
    name.rsplit_once('/').map_or(name, |(d, _)| d)
}

#[test]
fn every_tamper_with_every_object_is_reported() {
    let w = world();
    let objs = w.st.snapshot();
    let (t1, t2, t3) = (w.trees.path("t1"), w.trees.path("t2"), w.trees.path("t3"));
    let expected: [&Path; 3] = [&t1, &t2, &t3];
    // Whether the object is the newest snapshot: removing that one leaves a
    // consistent older repository and cannot be noticed (see below).
    let snaps = open(&w.st).load_snapshots().unwrap();
    let newest = format!("snapshots/{}", snaps.items.last().unwrap().id.hex());
    let mut cases = 0;
    for (name, data) in &objs {
        let other = objs
            .iter()
            .find(|(n, d)| *n != name && dir_of(n) == dir_of(name) && *d != data)
            .map(|(n, d)| (n.clone(), d.clone()));
        for (what, change) in variants(name, data, other.as_ref()) {
            cases += 1;
            let mut copy = objs.clone();
            match &change {
                Some(d) => {
                    copy.insert(name.clone(), d.clone());
                }
                None => {
                    copy.remove(name);
                }
            }
            let st = put_all(&w.st, &copy);
            let label = format!("{name}: {what}");
            if name == "config" {
                assert!(
                    Repository::open(Arc::new(st), b"pw").is_err(),
                    "{label}: config accepted"
                );
                continue;
            }
            let repo = open(&st);
            let rep = check(&repo, CheckOptions { read_data: true });
            let detected = match &rep {
                Ok(r) => !r.ok(),
                Err(_) => true,
            };
            let undetectable = *name == newest && change.is_none();
            if undetectable {
                assert!(!detected, "{label}: expected the documented blind spot");
            } else {
                assert!(detected, "{label}: check did not notice");
            }
            // Restore never yields wrong bytes.
            if let Ok(set) = repo.load_snapshots() {
                for rec in &set.items {
                    let tmp = tempfile::tempdir().unwrap();
                    let dst = tmp.path().join("out");
                    let src = expected
                        .iter()
                        .find(|p| {
                            std::os::unix::ffi::OsStrExt::as_bytes(
                                std::fs::canonicalize(p).unwrap().as_os_str(),
                            ) == rec.snap.path.as_slice()
                        })
                        .unwrap();
                    match restore(&repo, &rec.snap.root, &dst, &RestoreOptions::default()) {
                        Err(_) => {}
                        Ok(r) if !r.errors.is_empty() => {}
                        Ok(_) => assert_same_tree(src, &dst),
                    }
                }
            }
        }
    }
    eprintln!("{} objects, {cases} tamperings, all handled", objs.len());
}

#[test]
fn foreign_and_junk_objects_in_packs_are_reported() {
    let w = world();
    // A pack from a different repository (different keys).
    let (other_repo, other_st) = mem_repo();
    save_quiet(&other_repo, &w.trees.path("t1")).unwrap();
    let (name, bytes) = other_st
        .snapshot()
        .into_iter()
        .find(|(k, _)| k.starts_with("packs/"))
        .unwrap();
    let st = w.st.deep_clone();
    st.put(&name, &bytes).unwrap();
    let rep = check(&open(&st), CheckOptions::default()).unwrap();
    assert!(!rep.ok(), "foreign pack accepted");
    // A stray object with an unexpected name.
    let st = w.st.deep_clone();
    st.put("packs/ab/not-a-pack-name", b"junk").unwrap();
    let rep = check(&open(&st), CheckOptions::default()).unwrap();
    assert!(!rep.ok());
    // A snapshot from another repository.
    let st = w.st.deep_clone();
    let (k, v) = other_st
        .snapshot()
        .into_iter()
        .find(|(k, _)| k.starts_with("snapshots/"))
        .unwrap();
    st.put(&k, &v).unwrap();
    assert!(!check(&open(&st), CheckOptions::default()).unwrap().ok());
}

#[test]
fn what_cannot_be_detected_is_exactly_what_the_readme_says() {
    let w = world();
    let objs = w.st.snapshot();
    // 1. Removing the newest snapshot leaves a valid older repository.
    let snaps = open(&w.st).load_snapshots().unwrap();
    let mut older = objs.clone();
    older.remove(&format!(
        "snapshots/{}",
        snaps.items.last().unwrap().id.hex()
    ));
    let st = put_all(&w.st, &older);
    assert!(
        check(&open(&st), CheckOptions { read_data: true })
            .unwrap()
            .ok()
    );
    assert_eq!(open(&st).load_snapshots().unwrap().items.len(), 2);

    // 2. A provider that serves an older copy of the whole repository.
    let (repo, st2) = mem_repo();
    save_quiet(&repo, &w.trees.path("t1")).unwrap();
    let old_state = st2.snapshot();
    save_quiet(&repo, &w.trees.path("t2")).unwrap();
    let rolled_back = put_all(&st2, &old_state);
    let r = open(&rolled_back);
    assert!(check(&r, CheckOptions { read_data: true }).unwrap().ok());
    assert_eq!(r.load_snapshots().unwrap().items.len(), 1);

    // 3. After a passphrase change, a copy of the old config works with the
    //    old passphrase again.
    let (mut repo, st3) = mem_repo();
    let old_config = st3.get("config").unwrap();
    repo.change_passphrase(b"new", None).unwrap();
    assert!(matches!(
        Repository::open(Arc::new(st3.clone()), b"pw"),
        Err(Error::WrongPassphrase)
    ));
    st3.put("config", &old_config).unwrap();
    assert!(Repository::open(Arc::new(st3), b"pw").is_ok());
}

#[test]
fn a_deleted_middle_snapshot_is_noticed_but_a_pruned_one_is_not_flagged() {
    let w = world();
    let snaps = open(&w.st).load_snapshots().unwrap();
    let middle = snaps.items[1].id;
    let st = w.st.deep_clone();
    st.delete(&format!("snapshots/{}", middle.hex())).unwrap();
    let rep = check(&open(&st), CheckOptions::default()).unwrap();
    assert!(
        rep.problems
            .iter()
            .any(|p| p.object.contains(&middle.hex())),
        "{:?}",
        rep.problems
    );

    // The same removal done by prune leaves a tombstone, and check is content.
    let st = w.st.deep_clone();
    let repo = open(&st);
    umbra::prune::prune(
        &repo,
        &umbra::prune::PruneOptions {
            policy: umbra::prune::Policy {
                forget: vec![middle],
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    let rep = check(&open(&st), CheckOptions { read_data: true }).unwrap();
    assert!(rep.ok(), "{:?}", rep.problems);
    // A forged tombstone cannot hide a deletion: it must authenticate.
    let st = w.st.deep_clone();
    st.delete(&format!("snapshots/{}", middle.hex())).unwrap();
    st.put(&format!("tombstones/{}", middle.hex()), &[7u8; 60])
        .unwrap();
    let rep = check(&open(&st), CheckOptions::default()).unwrap();
    assert!(!rep.ok());
}

#[test]
fn nonces_are_never_reused_across_a_whole_repository() {
    let w = world();
    // Every sealed object starts with its 24-byte nonce. Blobs inside packs
    // are located through the headers.
    let repo = open(&w.st);
    let index = repo.load_index().unwrap();
    let mut seen = std::collections::HashSet::new();
    let mut count = 0;
    let mut note = |n: &[u8]| {
        count += 1;
        assert!(seen.insert(n.to_vec()), "nonce reused");
    };
    for p in &index.packs {
        let bytes = w.st.get(&p.path()).unwrap();
        for e in &p.entries {
            note(&bytes[e.offset as usize..e.offset as usize + 24]);
        }
        // The sealed header sits just before the 8-byte footer.
        let hl = u32::from_le_bytes(bytes[bytes.len() - 8..bytes.len() - 4].try_into().unwrap())
            as usize;
        note(&bytes[bytes.len() - 8 - hl..bytes.len() - 8 - hl + 24]);
    }
    for (k, v) in w.st.snapshot() {
        if k.starts_with("snapshots/") || k.starts_with("tombstones/") {
            note(&v[..24]);
        }
    }
    let config = w.st.get("config").unwrap();
    note(&config[65..65 + 24]);
    assert!(count > 50, "only {count} nonces examined");
    // Saving the same data twice must still draw fresh nonces for the
    // objects it writes (snapshots and headers), never repeating one.
    let again = save_quiet(&repo, &w.trees.path("t1")).unwrap();
    let v = w.st.get(&format!("snapshots/{}", again.hex())).unwrap();
    assert!(!seen.contains(&v[..24]));
}

#[test]
fn wrong_passphrases_fail_cleanly() {
    let w = world();
    for pw in [&b""[..], b"PW", b"pw ", b"pw\0", &[0xff; 4096]] {
        let r = Repository::open(Arc::new(w.st.clone()), pw);
        assert!(matches!(r, Err(Error::WrongPassphrase)), "{pw:?}");
    }
    assert!(Repository::open(Arc::new(w.st.clone()), b"pw").is_ok());
}
