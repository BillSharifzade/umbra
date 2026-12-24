//! Crash at every storage operation of `save` and `prune`, and run them
//! against each other at every operation. After each, every snapshot that
//! exists must restore exactly and `check --read-data` must pass.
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

use std::path::Path;
use std::sync::Arc;

use common::*;
use umbra::prune::{Policy, PruneOptions, prune};
use umbra::repo::Repository;
use umbra::storage::{FaultPlan, FaultStorage, MemoryStorage};

fn faulty(st: &MemoryStorage, plan: FaultPlan) -> FaultStorage {
    FaultStorage::new(Arc::new(st.clone()), plan)
}

/// Opening the repository is itself a step that can crash.
fn run_on(f: &FaultStorage, body: &impl Fn(&Repository) -> umbra::Result<()>) -> umbra::Result<()> {
    let repo = Repository::open(Arc::new(f.clone()), b"pw")?;
    body(&repo)
}

/// How many storage operations `body` performs when nothing fails.
fn count_ops(base: &MemoryStorage, body: impl Fn(&Repository) -> umbra::Result<()>) -> u64 {
    let st = base.deep_clone();
    let f = faulty(&st, FaultPlan::Count);
    run_on(&f, &body).unwrap();
    f.ops()
}

fn all_crash_points(
    base: &MemoryStorage,
    expected: &[&Path],
    body: impl Fn(&Repository) -> umbra::Result<()>,
) -> u64 {
    let n = count_ops(base, &body);
    assert!(n > 5, "implausibly few operations: {n}");
    for op in 1..=n {
        for after in [false, true] {
            let st = base.deep_clone();
            let f = faulty(&st, FaultPlan::Crash { op, after });
            let r = run_on(&f, &body);
            assert!(f.crashed(), "op {op}: fault did not trigger");
            // A crash while the save tidies up after its commit leaves the
            // snapshot in place and the call successful; anything earlier
            // must be reported.
            let committed = open(&st).load_snapshots().unwrap().items.len();
            if r.is_ok() {
                assert!(
                    committed > base_count(base),
                    "op {op} after={after}: success without a snapshot"
                );
            }
            assert_healthy(&st, expected);
            // And the repository can carry on: another save and a prune work.
            let again = open(&st);
            save_quiet(&again, expected[0]).unwrap();
            let stale = PruneOptions {
                policy: Policy {
                    keep_last: Some(10),
                    ..Policy::default()
                },
                now: Some(far_future()),
                max_unused: 0.0,
                ..PruneOptions::default()
            };
            prune(&again, &stale).unwrap();
            assert_healthy(&st, expected);
        }
    }
    n
}

fn base_count(base: &MemoryStorage) -> usize {
    open(base).load_snapshots().unwrap().items.len()
}

fn base_with(trees: &Trees, which: &[&str]) -> MemoryStorage {
    let (repo, st) = mem_repo();
    for t in which {
        save_quiet(&repo, &trees.path(t)).unwrap();
    }
    st
}

#[test]
fn a_crash_at_any_step_of_save_leaves_every_snapshot_restorable() {
    let trees = Trees::new();
    let base = base_with(&trees, &["t1"]);
    let (t1, t2) = (trees.path("t1"), trees.path("t2"));
    let n = all_crash_points(&base, &[&t1, &t2], |repo| save_quiet(repo, &t2).map(|_| ()));
    eprintln!("save: {n} storage operations, each crashed before and after");
}

#[test]
fn a_crash_at_any_step_of_the_first_save_leaves_a_usable_repository() {
    let trees = Trees::new();
    let base = base_with(&trees, &[]);
    let t1 = trees.path("t1");
    all_crash_points(&base, &[&t1], |repo| save_quiet(repo, &t1).map(|_| ()));
}

#[test]
fn a_crash_at_any_step_of_prune_never_loses_a_surviving_snapshot() {
    let trees = Trees::new();
    let base = base_with(&trees, &["t1", "t2", "t3"]);
    let (t1, t2, t3) = (trees.path("t1"), trees.path("t2"), trees.path("t3"));
    let n = count_ops(&base, |r| prune_all_but_newest(r).map(|_| ()));
    for op in 1..=n {
        for after in [false, true] {
            let st = base.deep_clone();
            let f = faulty(&st, FaultPlan::Crash { op, after });
            let r = run_on(&f, &|repo| prune_all_but_newest(repo).map(|_| ()));
            assert!(f.crashed(), "op {op}: fault did not trigger");
            // Only the final release of the lock may fail without the prune
            // reporting it; by then the work is done.
            if r.is_ok() {
                assert_eq!(
                    open(&st).load_snapshots().unwrap().items.len(),
                    1,
                    "op {op}"
                );
            }
            assert_healthy(&st, &[&t1, &t2, &t3]);
            let repo = open(&st);
            let newest = repo.load_snapshots().unwrap();
            assert_eq!(
                newest.items.last().unwrap().snap.path,
                std::fs::canonicalize(&t3).unwrap().as_os_str().as_bytes()
            );
            // A later prune finishes the job (the crashed one's lock and
            // claims are old by then).
            prune(
                &repo,
                &PruneOptions {
                    policy: Policy {
                        keep_last: Some(1),
                        ..Policy::default()
                    },
                    max_unused: 0.0,
                    now: Some(far_future()),
                    ..PruneOptions::default()
                },
            )
            .unwrap();
            assert_healthy(&st, &[&t3]);
            assert_eq!(open(&st).load_snapshots().unwrap().items.len(), 1);
        }
    }
    eprintln!("prune: {n} storage operations, each crashed before and after");
}

use std::os::unix::ffi::OsStrExt;

#[test]
fn a_save_that_runs_at_any_point_of_a_prune_never_ends_up_broken() {
    let trees = Trees::new();
    let base = base_with(&trees, &["t1", "t2", "t3"]);
    let (t1, t2, t3) = (trees.path("t1"), trees.path("t2"), trees.path("t3"));
    let n = count_ops(&base, |r| prune_all_but_newest(r).map(|_| ()));
    let mut saved = 0;
    let mut refused = 0;
    for op in 1..=n {
        let st = base.deep_clone();
        let other = st.clone();
        let src = t1.clone();
        let outcome = Arc::new(std::sync::Mutex::new(None));
        let slot = outcome.clone();
        // Halfway through prune, a whole save of the tree that only the
        // doomed snapshots hold runs to completion.
        let hook = Box::new(move || {
            let repo = open(&other);
            *slot.lock().unwrap() = Some(save_quiet(&repo, &src));
        });
        let f = faulty(&st, FaultPlan::Hook { op, hook });
        let _ = run_on(&f, &|repo| prune_all_but_newest(repo).map(|_| ()));
        match outcome.lock().unwrap().take() {
            Some(Ok(_)) => saved += 1,
            Some(Err(_)) => refused += 1,
            None => panic!("hook at op {op} never ran"),
        }
        assert_healthy(&st, &[&t1, &t2, &t3]);
    }
    eprintln!(
        "save during prune: {saved} saves committed, {refused} refused, over {n} interleavings"
    );
}

#[test]
fn a_prune_that_runs_at_any_point_of_a_save_never_breaks_that_save() {
    let trees = Trees::new();
    let base = base_with(&trees, &["t1", "t2"]);
    let (t1, t2, t3) = (trees.path("t1"), trees.path("t2"), trees.path("t3"));
    // The save re-saves t1 (whose chunks only snapshot 1 holds) while a
    // prune forgets everything but the newest snapshot.
    let n = count_ops(&base, |r| save_quiet(r, &t1).map(|_| ()));
    let mut committed = 0;
    for op in 1..=n + 1 {
        let st = base.deep_clone();
        let other = st.clone();
        let pruned = Arc::new(std::sync::Mutex::new(None));
        let slot = pruned.clone();
        let hook = Box::new(move || {
            let repo = open(&other);
            let r = prune(
                &repo,
                &PruneOptions {
                    policy: Policy {
                        forget: vec![repo.load_snapshots().unwrap().items[0].id],
                        ..Policy::default()
                    },
                    max_unused: 0.0,
                    ..PruneOptions::default()
                },
            );
            *slot.lock().unwrap() = Some(r.is_ok());
        });
        let f = faulty(&st, FaultPlan::Hook { op, hook });
        let repo = Repository::open(Arc::new(f.clone()), b"pw");
        let r = repo.and_then(|repo| save_quiet(&repo, &t1));
        if op <= n {
            assert!(
                pruned.lock().unwrap().is_some(),
                "hook at op {op} never ran"
            );
        }
        if r.is_ok() {
            committed += 1;
        }
        assert_healthy(&st, &[&t1, &t2, &t3]);
        let set = open(&st).load_snapshots().unwrap();
        if r.is_ok() {
            assert!(
                set.items.iter().any(|s| s.id == *r.as_ref().unwrap()),
                "committed snapshot vanished"
            );
        }
    }
    eprintln!(
        "prune during save: {committed} of {} saves committed",
        n + 1
    );
}
