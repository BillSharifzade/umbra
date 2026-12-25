//! `prune` must never destroy intact snapshots because a snapshot it is asked
//! to keep is damaged: it has to find out first and delete nothing.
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

use std::collections::BTreeSet;

use common::*;
use umbra::storage::{MemoryStorage, Storage};

struct Setup {
    trees: Trees,
    st: MemoryStorage,
    /// Packs written by the save of the newest snapshot.
    newest_packs: Vec<String>,
    /// Packs written by the save of the middle snapshot.
    middle_packs: Vec<String>,
}

fn setup() -> Setup {
    let trees = Trees::new();
    let (repo, st) = mem_repo();
    save_quiet(&repo, &trees.path("t1")).unwrap();
    let first: BTreeSet<String> = packs(&st);
    save_quiet(&repo, &trees.path("t2")).unwrap();
    let middle_packs = packs(&st).difference(&first).cloned().collect::<Vec<_>>();
    let before: BTreeSet<String> = packs(&st);
    save_quiet(&repo, &trees.path("t3")).unwrap();
    let newest_packs = packs(&st).difference(&before).cloned().collect::<Vec<_>>();
    assert!(!newest_packs.is_empty());
    Setup {
        trees,
        st,
        newest_packs,
        middle_packs,
    }
}

fn packs(st: &MemoryStorage) -> BTreeSet<String> {
    st.list("packs/")
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect()
}

/// Both older snapshots are still listed and restore exactly.
fn assert_older_snapshots_survive(s: &Setup) {
    let repo = open(&s.st);
    let set = repo.load_snapshots().unwrap();
    assert_eq!(set.items.len(), 3, "a snapshot was deleted");
    for t in ["t1", "t2"] {
        let path = std::fs::canonicalize(s.trees.path(t)).unwrap();
        let rec = set
            .items
            .iter()
            .find(|r| {
                std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()) == r.snap.path.as_slice()
            })
            .unwrap();
        assert_restores(&repo, rec, &s.trees.path(t));
    }
}

#[test]
fn a_missing_pack_of_the_newest_snapshot_stops_prune_before_it_deletes() {
    let s = setup();
    for p in &s.newest_packs {
        s.st.delete(p).unwrap();
    }
    let repo = open(&s.st);
    assert!(prune_all_but_newest(&repo).is_err());
    assert_older_snapshots_survive(&s);
}

#[test]
fn a_truncated_pack_of_the_newest_snapshot_stops_prune_before_it_deletes() {
    let s = setup();
    for p in &s.newest_packs {
        let mut b = s.st.get(p).unwrap();
        b.pop();
        s.st.put(p, &b).unwrap();
    }
    let repo = open(&s.st);
    assert!(prune_all_but_newest(&repo).is_err());
    assert_older_snapshots_survive(&s);
}

#[test]
fn a_pack_with_a_destroyed_header_stops_prune_before_it_deletes() {
    let s = setup();
    for p in &s.newest_packs {
        let mut b = s.st.get(p).unwrap();
        let n = b.len();
        b[n - 1] ^= 0xff;
        s.st.put(p, &b).unwrap();
    }
    let repo = open(&s.st);
    let err = prune_all_but_newest(&repo).unwrap_err();
    assert!(err.to_string().contains("check"), "{err}");
    assert_older_snapshots_survive(&s);
}

#[test]
fn damage_found_while_copying_blobs_forward_stops_prune_before_it_deletes() {
    // The middle snapshot's pack holds blobs the newest snapshot needs and
    // blobs it does not, so prune wants to rewrite it and has to read it.
    let s = setup();
    for p in &s.middle_packs {
        let mut b = s.st.get(p).unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 0x55;
        s.st.put(p, &b).unwrap();
    }
    let repo = open(&s.st);
    assert!(prune_all_but_newest(&repo).is_err());
    assert_eq!(repo.load_snapshots().unwrap().items.len(), 3);
    assert!(s.st.list("tombstones/").unwrap().is_empty());
}

#[test]
fn an_unreadable_newest_snapshot_stops_prune_before_it_deletes() {
    let s = setup();
    let newest = {
        let repo = open(&s.st);
        let set = repo.load_snapshots().unwrap();
        set.items.last().unwrap().id
    };
    let name = format!("snapshots/{}", newest.hex());
    let mut b = s.st.get(&name).unwrap();
    b[30] ^= 1;
    s.st.put(&name, &b).unwrap();
    let repo = open(&s.st);
    assert!(prune_all_but_newest(&repo).is_err());
    // Two intact snapshots remain besides the damaged one.
    assert_eq!(s.st.list("snapshots/").unwrap().len(), 3);
    assert!(s.st.list("tombstones/").unwrap().is_empty());
}

#[test]
fn a_failed_prune_leaves_no_tombstones() {
    let s = setup();
    for p in &s.newest_packs {
        s.st.delete(p).unwrap();
    }
    let repo = open(&s.st);
    assert!(prune_all_but_newest(&repo).is_err());
    assert!(s.st.list("tombstones/").unwrap().is_empty());
}

#[test]
fn prune_removes_old_leftovers_of_interrupted_writes_on_disk() {
    use std::sync::Arc;
    use umbra::storage::LocalStorage;

    let tmp = tempfile::tempdir().unwrap();
    let trees = Trees::new();
    let root = tmp.path().join("repo");
    let st = Arc::new(LocalStorage::create(&root).unwrap().without_sync());
    let repo = umbra::repo::Repository::init(st, b"pw", init_opts()).unwrap();
    save_quiet(&repo, &trees.path("t1")).unwrap();
    let old = root.join("packs/.tmp-0123456789abcdef");
    std::fs::write(&old, b"half a pack").unwrap();
    // A prune now (the file is brand new) leaves it alone.
    prune_all_but_newest(&repo).unwrap();
    assert!(old.exists());
    // A prune far in the future removes it.
    let rep = umbra::prune::prune(
        &repo,
        &umbra::prune::PruneOptions {
            policy: umbra::prune::Policy {
                keep_last: Some(1),
                ..umbra::prune::Policy::default()
            },
            now: Some(far_future()),
            ..umbra::prune::PruneOptions::default()
        },
    )
    .unwrap();
    assert_eq!(rep.temporaries_removed, 1);
    assert!(!old.exists());
}

fn flip_middle_of_newest_packs(s: &Setup) {
    for p in &s.newest_packs {
        let mut b = s.st.get(p).unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 0x01;
        s.st.put(p, &b).unwrap();
    }
}

fn prune_keep_one(
    repo: &umbra::repo::Repository,
    read_data: bool,
) -> umbra::Result<umbra::prune::PruneReport> {
    umbra::prune::prune(
        repo,
        &umbra::prune::PruneOptions {
            policy: umbra::prune::Policy {
                keep_last: Some(1),
                ..umbra::prune::Policy::default()
            },
            read_data,
            ..umbra::prune::PruneOptions::default()
        },
    )
}

#[test]
fn read_data_finds_a_flipped_byte_before_anything_is_forgotten() {
    let s = setup();
    flip_middle_of_newest_packs(&s);
    let repo = open(&s.st);
    let err = prune_keep_one(&repo, true).unwrap_err();
    assert!(err.to_string().contains("nothing is deleted"), "{err}");
    assert_older_snapshots_survive(&s);
    assert!(s.st.list("tombstones/").unwrap().is_empty());
}

#[test]
fn without_read_data_a_flipped_byte_is_not_seen_and_the_report_says_so() {
    let s = setup();
    flip_middle_of_newest_packs(&s);
    let repo = open(&s.st);
    let rep = prune_keep_one(&repo, false).unwrap();
    // This is the limit that `read_data` exists for.
    assert_eq!(rep.data_verified, None);
    assert_eq!(repo.load_snapshots().unwrap().items.len(), 1);
}

#[test]
fn read_data_on_a_healthy_repository_reads_and_prunes() {
    let s = setup();
    let repo = open(&s.st);
    let rep = prune_keep_one(&repo, true).unwrap();
    assert!(rep.data_verified.is_some_and(|b| b > 0));
    assert_eq!(rep.forgotten.len(), 2);
    assert_healthy(&s.st, &[&s.trees.path("t3")]);
}
