//! Save then restore must reproduce the tree exactly.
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

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;

use common::*;
use proptest::prelude::*;
use umbra::restore::{RestoreOptions, restore};
use umbra::save::{SaveOptions, save};

fn round_trip(src: &Path, dst: &Path) -> umbra::save::SaveReport {
    let (repo, _st) = mem_repo();
    let rep = save(&repo, src, &SaveOptions::default()).unwrap();
    let r = restore(&repo, &rep.snapshot.root, dst, &RestoreOptions::default()).unwrap();
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    rep
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, max_shrink_iters: 40, ..ProptestConfig::default() })]

    #[test]
    fn generated_trees_survive_save_and_restore(tree in tree_strategy()) {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir(&src).unwrap();
        write_root(&src, &tree);
        let dst = tmp.path().join("dst");
        let rep = round_trip(&src, &dst);
        assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
        assert_same_tree(&src, &dst);
        unlock(tmp.path());
    }
}

#[test]
fn second_save_of_the_same_tree_adds_nothing_and_reads_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("a/b")).unwrap();
    fs::write(src.join("a/b/f"), pseudo(50_000, 3)).unwrap();
    fs::write(src.join("g"), pseudo(9_000, 4)).unwrap();
    // Make the files old enough that the previous snapshot is trusted.
    for p in ["a/b/f", "g"] {
        let f = fs::File::open(src.join(p)).unwrap();
        f.set_modified(
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000),
        )
        .unwrap();
    }
    let (repo, st) = mem_repo();
    let first = save(&repo, &src, &SaveOptions::default()).unwrap();
    assert!(first.snapshot.stats.new_bytes > 0);
    let second = save(&repo, &src, &SaveOptions::default()).unwrap();
    assert_eq!(second.files_unchanged, 2);
    assert_eq!(second.bytes_read, 0);
    assert_eq!(second.snapshot.stats.new_blobs, 0);
    assert_eq!(second.snapshot.root, first.snapshot.root);
    assert_eq!(second.packs_written, 0);
    // Forcing a re-read finds the same data and still stores nothing new.
    let third = save(
        &repo,
        &src,
        &SaveOptions {
            rehash: true,
            ..SaveOptions::default()
        },
    )
    .unwrap();
    assert_eq!(third.files_unchanged, 0);
    assert_eq!(third.snapshot.stats.new_blobs, 0);
    assert!(
        st.snapshot()
            .keys()
            .filter(|k| k.starts_with("pending/"))
            .count()
            == 0
    );
    assert!(
        st.snapshot()
            .keys()
            .filter(|k| k.starts_with("staging/"))
            .count()
            == 0
    );
}

#[test]
fn awkward_trees() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    // empty file, empty dir, invalid UTF-8 name, dangling and absolute links
    fs::write(src.join("empty"), b"").unwrap();
    fs::create_dir(src.join("empty-dir")).unwrap();
    use std::os::unix::ffi::OsStrExt;
    fs::write(
        src.join(std::ffi::OsStr::from_bytes(b"\xff\xfe\x80")),
        b"latin?",
    )
    .unwrap();
    symlink("/nonexistent/target", src.join("dangling")).unwrap();
    symlink("../../escape", src.join("relative-escape")).unwrap();
    symlink("empty-dir", src.join("to-dir")).unwrap();
    // deep nesting
    let mut deep = src.clone();
    for i in 0..90 {
        deep = deep.join(format!("d{i}"));
    }
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("bottom"), b"deep").unwrap();
    // a 40 MiB file that is mostly hole, a 5 MiB random one
    let big = fs::File::create(src.join("sparse")).unwrap();
    big.set_len(40 * 1024 * 1024).unwrap();
    use std::os::unix::fs::FileExt;
    big.write_all_at(b"head", 0).unwrap();
    big.write_all_at(b"middle", 20 * 1024 * 1024 + 7).unwrap();
    big.write_all_at(b"tail", 40 * 1024 * 1024 - 4).unwrap();
    fs::write(src.join("random"), pseudo(5 * 1024 * 1024, 77)).unwrap();
    fs::set_permissions(src.join("random"), fs::Permissions::from_mode(0o640)).unwrap();

    let dst = tmp.path().join("dst");
    let rep = round_trip(&src, &dst);
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
    assert_same_tree(&src, &dst);
    // The hole stays a hole: the restored file uses far less than its length.
    let blocks =
        std::os::unix::fs::MetadataExt::blocks(&fs::metadata(dst.join("sparse")).unwrap()) * 512;
    assert!(
        blocks < 8 * 1024 * 1024,
        "restored sparse file occupies {blocks} bytes"
    );
}

#[test]
fn files_that_change_while_being_read_are_stored_consistently() {
    for kind in ["append", "truncate", "replace-with-longer"] {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("victim"), pseudo(30_000, 1)).unwrap();
        fs::write(src.join("bystander"), pseudo(5_000, 2)).unwrap();
        let opts = SaveOptions {
            on_open: Some(Arc::new(move |p: &Path| {
                if p.file_name().is_some_and(|n| n == "victim") {
                    match kind {
                        "append" => append(p, &pseudo(10_000, 9)),
                        "truncate" => fs::OpenOptions::new()
                            .write(true)
                            .open(p)
                            .unwrap()
                            .set_len(7)
                            .unwrap(),
                        _ => fs::write(p, pseudo(90_000, 5)).unwrap(),
                    }
                }
            })),
            ..SaveOptions::default()
        };
        let (repo, _st) = mem_repo();
        let rep = save(&repo, &src, &opts).unwrap();
        assert_eq!(rep.snapshot.stats.changed, 1, "{kind}");
        assert!(
            rep.warnings
                .iter()
                .any(|w| w.contains("changed while being read")),
            "{kind}: {:?}",
            rep.warnings
        );
        let dst = tmp.path().join("dst");
        let r = restore(&repo, &rep.snapshot.root, &dst, &RestoreOptions::default()).unwrap();
        assert!(r.errors.is_empty(), "{kind}: {:?}", r.errors);
        let got = fs::read(dst.join("victim")).unwrap();
        let now = fs::read(src.join("victim")).unwrap();
        // What was stored is a prefix of what the file holds now, or what it
        // held before; never a splice of two versions.
        let before = pseudo(30_000, 1);
        let consistent = now.starts_with(&got) || before.starts_with(&got);
        assert!(consistent, "{kind}: restored bytes are neither version");
        assert_eq!(fs::read(dst.join("bystander")).unwrap(), pseudo(5_000, 2));
        // A later save must not trust the changed file's stored mtime.
        let again = save(&repo, &src, &SaveOptions::default()).unwrap();
        assert_eq!(
            fs::read(src.join("victim")).unwrap(),
            {
                let d2 = tmp.path().join("dst2");
                let r2 =
                    restore(&repo, &again.snapshot.root, &d2, &RestoreOptions::default()).unwrap();
                assert!(r2.errors.is_empty());
                fs::read(d2.join("victim")).unwrap()
            },
            "{kind}"
        );
    }
}

#[test]
fn unreadable_and_special_files_are_skipped_with_a_warning() {
    use std::os::unix::net::UnixListener;
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("ok"), b"fine").unwrap();
    fs::write(src.join("locked"), b"secret").unwrap();
    fs::set_permissions(src.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
    let _sock = UnixListener::bind(src.join("sock")).unwrap();
    let (repo, _st) = mem_repo();
    let rep = save(&repo, &src, &SaveOptions::default()).unwrap();
    fs::set_permissions(src.join("locked"), fs::Permissions::from_mode(0o644)).unwrap();
    if !rep.warnings.iter().any(|w| w.contains("locked")) {
        // Running as a user that can read anything (root): nothing to check.
        return;
    }
    assert!(rep.warnings.iter().any(|w| w.contains("sock")));
    assert_eq!(rep.snapshot.stats.skipped, 2);
    let dst = tmp.path().join("dst");
    restore(&repo, &rep.snapshot.root, &dst, &RestoreOptions::default()).unwrap();
    assert!(dst.join("ok").exists() && !dst.join("locked").exists() && !dst.join("sock").exists());
}

#[test]
fn excludes_and_repo_skip() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("target/debug")).unwrap();
    fs::create_dir_all(src.join("keep")).unwrap();
    fs::write(src.join("target/debug/x"), b"x").unwrap();
    fs::write(src.join("a.tmp"), b"x").unwrap();
    fs::write(src.join("keep/b.tmp"), b"x").unwrap();
    fs::write(src.join("keep/c.txt"), b"x").unwrap();
    let (repo, _st) = mem_repo();
    let opts = SaveOptions {
        excludes: vec!["target".into(), "*.tmp".into()],
        ..SaveOptions::default()
    };
    let rep = save(&repo, &src, &opts).unwrap();
    let dst = tmp.path().join("dst");
    restore(&repo, &rep.snapshot.root, &dst, &RestoreOptions::default()).unwrap();
    let got: Vec<_> = describe(&dst)
        .keys()
        .map(|k| String::from_utf8_lossy(k).into_owned())
        .collect();
    assert_eq!(got, ["keep", "keep/c.txt"]);
}
