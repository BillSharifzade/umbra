//! Restoring from a repository whose contents were written by someone who is
//! not on your side. The writer has the key (so the objects authenticate) but
//! tries to make restore misbehave.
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
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;

use common::*;
use umbra::blob::{Kind, Sealer, blob_id};
use umbra::codec::Writer;
use umbra::id::Id;
use umbra::pack::{PackBuilder, pack_path};
use umbra::repo::Repository;
use umbra::restore::{RestoreOptions, restore};
use umbra::storage::{MemoryStorage, Storage};

fn put_blob(repo: &Repository, st: &MemoryStorage, kind: Kind, plain: &[u8]) -> Id {
    let keys = repo.keys();
    let id = blob_id(keys, kind, plain);
    let sealed = Sealer::new(3)
        .unwrap()
        .seal(keys, kind, &id, plain)
        .unwrap();
    let mut b = PackBuilder::new();
    b.push(kind, id, &sealed).unwrap();
    let fin = b.finish(keys).unwrap();
    st.put(&pack_path(&fin.name), &fin.bytes).unwrap();
    id
}

/// One tree entry, written by hand so that no validation gets in the way.
enum E<'a> {
    File { size: u64, chunks: &'a [(Id, u32)] },
    Dir(Id),
    Link(&'a [u8]),
}

fn raw_tree(entries: &[(&[u8], u32, E<'_>)]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(1);
    w.varint(entries.len() as u64);
    for (name, mode, e) in entries {
        w.bytes(name);
        w.varint(u64::from(*mode));
        w.svarint(1_000_000);
        w.varint(0);
        match e {
            E::File { size, chunks } => {
                w.u8(0);
                w.varint(*size);
                w.varint(chunks.len() as u64);
                for (id, len) in *chunks {
                    w.raw(&id.0);
                    w.varint(u64::from(*len));
                }
            }
            E::Dir(t) => {
                w.u8(1);
                w.raw(&t.0);
            }
            E::Link(t) => {
                w.u8(2);
                w.bytes(t);
            }
        }
    }
    w.finish()
}

fn restore_forged(repo: &Repository, root: &Id, dest: &Path) -> umbra::restore::RestoreReport {
    restore(repo, root, dest, &RestoreOptions::default()).unwrap()
}

#[test]
fn unsafe_names_are_refused_and_nothing_escapes() {
    let (repo, st) = mem_repo();
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let data = put_blob(&repo, &st, Kind::Data, b"payload");
    for bad in [&b".."[..], b"a/b", b"", b".", b"x\0y", b"../outside/evil"] {
        let t = raw_tree(&[(
            bad,
            0o644,
            E::File {
                size: 7,
                chunks: &[(data, 7)],
            },
        )]);
        let root = put_blob(&repo, &st, Kind::Tree, &t);
        let dest = tmp.path().join("dest");
        let rep = restore_forged(&repo, &root, &dest);
        assert!(!rep.errors.is_empty(), "{bad:?} accepted");
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 0, "{bad:?}");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0, "{bad:?}");
        fs::remove_dir(&dest).unwrap();
    }
}

#[test]
fn duplicate_names_cannot_turn_a_link_into_a_directory() {
    let (repo, st) = mem_repo();
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let data = put_blob(&repo, &st, Kind::Data, b"payload");
    let inner = put_blob(
        &repo,
        &st,
        Kind::Tree,
        &raw_tree(&[(
            b"evil",
            0o644,
            E::File {
                size: 7,
                chunks: &[(data, 7)],
            },
        )]),
    );
    // "x" is a symlink to the outside directory, and then again a directory
    // whose child would be written through it.
    let target = outside.as_os_str().as_encoded_bytes().to_vec();
    let t = raw_tree(&[
        (b"x", 0o777, E::Link(&target)),
        (b"x", 0o755, E::Dir(inner)),
    ]);
    let root = put_blob(&repo, &st, Kind::Tree, &t);
    let dest = tmp.path().join("dest");
    let rep = restore_forged(&repo, &root, &dest);
    assert!(!rep.errors.is_empty());
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
}

#[test]
fn links_are_recreated_but_never_followed() {
    let (repo, st) = mem_repo();
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("precious"), b"keep").unwrap();
    let target = outside.as_os_str().as_encoded_bytes().to_vec();
    let data = put_blob(&repo, &st, Kind::Data, b"payload");
    let t = raw_tree(&[
        (b"a-link", 0o777, E::Link(&target)),
        (
            b"b-file",
            0o644,
            E::File {
                size: 7,
                chunks: &[(data, 7)],
            },
        ),
        (b"c-up", 0o777, E::Link(b"../../../../etc/passwd")),
    ]);
    let root = put_blob(&repo, &st, Kind::Tree, &t);
    let dest = tmp.path().join("dest");
    let rep = restore_forged(&repo, &root, &dest);
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    assert!(
        fs::symlink_metadata(dest.join("a-link"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(outside.join("precious")).unwrap(), b"keep");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    assert_eq!(fs::read(dest.join("b-file")).unwrap(), b"payload");
}

#[test]
fn destinations_that_could_be_hijacked_are_refused() {
    let (repo, st) = mem_repo();
    let tmp = tempfile::tempdir().unwrap();
    let data = put_blob(&repo, &st, Kind::Data, b"payload");
    let root = put_blob(
        &repo,
        &st,
        Kind::Tree,
        &raw_tree(&[(
            b"f",
            0o644,
            E::File {
                size: 7,
                chunks: &[(data, 7)],
            },
        )]),
    );
    let real = tmp.path().join("real");
    fs::create_dir(&real).unwrap();
    // an existing non-empty directory
    fs::write(real.join("already"), b"x").unwrap();
    assert!(restore(&repo, &root, &real, &RestoreOptions::default()).is_err());
    // a symlink to an empty directory
    let empty = tmp.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let link = tmp.path().join("link");
    symlink(&empty, &link).unwrap();
    assert!(restore(&repo, &root, &link, &RestoreOptions::default()).is_err());
    assert_eq!(fs::read_dir(&empty).unwrap().count(), 0);
    // a regular file
    let file = tmp.path().join("file");
    fs::write(&file, b"x").unwrap();
    assert!(restore(&repo, &root, &file, &RestoreOptions::default()).is_err());
}

#[test]
fn setuid_and_setgid_are_never_restored_but_sticky_is() {
    let (repo, st) = mem_repo();
    let tmp = tempfile::tempdir().unwrap();
    let data = put_blob(&repo, &st, Kind::Data, b"payload");
    let sub = put_blob(&repo, &st, Kind::Tree, &raw_tree(&[]));
    let root = put_blob(
        &repo,
        &st,
        Kind::Tree,
        &raw_tree(&[
            (b"dir", 0o3777, E::Dir(sub)),
            (
                b"sgid",
                0o2755,
                E::File {
                    size: 7,
                    chunks: &[(data, 7)],
                },
            ),
            (
                b"suid",
                0o4755,
                E::File {
                    size: 7,
                    chunks: &[(data, 7)],
                },
            ),
        ]),
    );
    let dest = tmp.path().join("dest");
    let rep = restore_forged(&repo, &root, &dest);
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    let mode = |n: &str| fs::symlink_metadata(dest.join(n)).unwrap().mode() & 0o7777;
    assert_eq!(mode("suid"), 0o755);
    assert_eq!(mode("sgid"), 0o755);
    assert_eq!(mode("dir"), 0o1777);
}

#[test]
fn a_chunk_that_is_not_the_length_the_directory_claims_removes_the_file() {
    let (repo, st) = mem_repo();
    let tmp = tempfile::tempdir().unwrap();
    let data = put_blob(&repo, &st, Kind::Data, b"payload");
    let root = put_blob(
        &repo,
        &st,
        Kind::Tree,
        &raw_tree(&[
            (
                b"liar",
                0o644,
                E::File {
                    size: 1000,
                    chunks: &[(data, 1000)],
                },
            ),
            (
                b"truth",
                0o644,
                E::File {
                    size: 7,
                    chunks: &[(data, 7)],
                },
            ),
        ]),
    );
    let dest = tmp.path().join("dest");
    let rep = restore_forged(&repo, &root, &dest);
    assert_eq!(rep.errors.len(), 1, "{:?}", rep.errors);
    assert!(!dest.join("liar").exists());
    assert_eq!(fs::read(dest.join("truth")).unwrap(), b"payload");
}

#[test]
fn the_byte_budget_stops_a_restore() {
    let (repo, st) = mem_repo();
    let tmp = tempfile::tempdir().unwrap();
    let data = put_blob(&repo, &st, Kind::Data, b"payload");
    let root = put_blob(
        &repo,
        &st,
        Kind::Tree,
        &raw_tree(&[
            (
                b"a",
                0o644,
                E::File {
                    size: 7,
                    chunks: &[(data, 7)],
                },
            ),
            (
                b"b",
                0o644,
                E::File {
                    size: 7,
                    chunks: &[(data, 7)],
                },
            ),
            (
                b"c",
                0o644,
                E::File {
                    size: 7,
                    chunks: &[(data, 7)],
                },
            ),
        ]),
    );
    let dest = tmp.path().join("dest");
    let rep = restore(
        &repo,
        &root,
        &dest,
        &RestoreOptions {
            max_bytes: Some(14),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(rep.files, 2);
    assert_eq!(rep.errors.len(), 1);
    assert!(!dest.join("c").exists());
}

#[test]
fn only_paths_cannot_climb_out() {
    let trees = Trees::new();
    let (repo, _st) = mem_repo();
    let id = save_quiet(&repo, &trees.path("t1")).unwrap();
    let set = repo.load_snapshots().unwrap();
    let rec = set.items.iter().find(|r| r.id == id).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    for bad in ["..", "sub/../..", "a/../../x"] {
        let r = restore(
            &repo,
            &rec.snap.root,
            &tmp.path().join("out"),
            &RestoreOptions {
                only: Some(bad.into()),
                ..Default::default()
            },
        );
        assert!(r.is_err(), "{bad}");
    }
    let dst = tmp.path().join("ok");
    restore(
        &repo,
        &rec.snap.root,
        &dst,
        &RestoreOptions {
            only: Some("sub".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(fs::read(dst.join("c")).unwrap().len(), 10_000);
    let dst = tmp.path().join("one");
    restore(
        &repo,
        &rec.snap.root,
        &dst,
        &RestoreOptions {
            only: Some("sub/c".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(fs::read(dst.join("c")).unwrap().len(), 10_000);
}
