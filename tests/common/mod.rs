//! Shared helpers for integration tests: build trees on disk, describe them,
//! and compare them exactly.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use proptest::prelude::*;
use umbra::chunker::ChunkParams;
use umbra::crypto::KdfParams;
use umbra::repo::{InitOptions, Repository};
use umbra::storage::{MemoryStorage, Storage};

pub fn init_opts() -> InitOptions {
    InitOptions {
        kdf: KdfParams {
            memory_kib: 64,
            iterations: 1,
            lanes: 1,
        },
        chunk: ChunkParams {
            min: 256,
            avg: 1024,
            max: 4096,
        },
    }
}

pub fn mem_repo() -> (Repository, MemoryStorage) {
    let st = MemoryStorage::new();
    let repo = Repository::init(Arc::new(st.clone()), b"pw", init_opts()).unwrap();
    (repo, st)
}

pub fn open(st: &MemoryStorage) -> Repository {
    Repository::open(Arc::new(st.clone()), b"pw").unwrap()
}

pub fn open_dyn(st: Arc<dyn Storage>) -> Repository {
    Repository::open(st, b"pw").unwrap()
}

pub fn pseudo(len: usize, mut s: u64) -> Vec<u8> {
    s |= 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        out.extend_from_slice(&s.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// What a file looks like to the tests.
#[derive(Debug, Clone)]
pub enum Body {
    Empty,
    Bytes(Vec<u8>),
    Random {
        len: usize,
        seed: u64,
    },
    /// A hole with a few islands of data.
    Sparse {
        len: u64,
        islands: Vec<(u64, Vec<u8>)>,
    },
}

#[derive(Debug, Clone)]
pub enum Node {
    File {
        body: Body,
        mode: u32,
        mtime: (i64, u32),
    },
    Dir {
        children: Vec<(Vec<u8>, Node)>,
        mode: u32,
        mtime: (i64, u32),
    },
    Link {
        target: Vec<u8>,
    },
}

pub fn write_node(path: &Path, node: &Node) {
    match node {
        Node::File { body, mode, mtime } => {
            let mut f = File::create(path).unwrap();
            match body {
                Body::Empty => {}
                Body::Bytes(b) => f.write_all(b).unwrap(),
                Body::Random { len, seed } => f.write_all(&pseudo(*len, *seed)).unwrap(),
                Body::Sparse { len, islands } => {
                    f.set_len(*len).unwrap();
                    for (off, data) in islands {
                        f.seek(SeekFrom::Start(*off)).unwrap();
                        f.write_all(data).unwrap();
                    }
                }
            }
            f.set_modified(to_system(*mtime)).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(*mode)).unwrap();
        }
        Node::Dir {
            children,
            mode,
            mtime,
        } => {
            fs::create_dir(path).unwrap();
            for (name, child) in children {
                write_node(&path.join(OsStr::from_bytes(name)), child);
            }
            File::open(path)
                .unwrap()
                .set_modified(to_system(*mtime))
                .unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(*mode)).unwrap();
        }
        Node::Link { target } => symlink(OsStr::from_bytes(target), path).unwrap(),
    }
}

fn to_system((secs, nanos): (i64, u32)) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::new(u64::try_from(secs).unwrap(), nanos)
}

/// Make everything under `dir` readable and writable again so that the
/// temporary directory can be deleted.
pub fn unlock(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                unlock(&e.path());
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    File {
        mode: u32,
        mtime: (i64, i64),
        size: u64,
        hash: [u8; 32],
    },
    Dir {
        mode: u32,
        mtime: (i64, i64),
    },
    Link {
        target: Vec<u8>,
        mtime: (i64, i64),
    },
}

/// Every entry below `root`, keyed by relative path. The root's own
/// metadata is not compared.
pub fn describe(root: &Path) -> BTreeMap<Vec<u8>, Seen> {
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<Vec<u8>, Seen>) {
    let mut kids: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    kids.sort();
    for p in kids {
        let rel = p
            .strip_prefix(root)
            .unwrap()
            .as_os_str()
            .as_bytes()
            .to_vec();
        let m = fs::symlink_metadata(&p).unwrap();
        let mt = (m.mtime(), m.mtime_nsec());
        if m.file_type().is_symlink() {
            let target = fs::read_link(&p).unwrap().as_os_str().as_bytes().to_vec();
            out.insert(rel, Seen::Link { target, mtime: mt });
        } else if m.is_dir() {
            // Open up unreadable directories long enough to look inside.
            let mode = m.mode() & 0o7777;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
            walk(root, &p, out);
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            // The chmod above changed ctime but not mtime.
            out.insert(rel, Seen::Dir { mode, mtime: mt });
        } else {
            let mode = m.mode() & 0o7777;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            let bytes = fs::read(&p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
            out.insert(
                rel,
                Seen::File {
                    mode,
                    mtime: mt,
                    size: bytes.len() as u64,
                    hash: *blake3::hash(&bytes).as_bytes(),
                },
            );
        }
    }
}

pub fn assert_same_tree(a: &Path, b: &Path) {
    let (da, db) = (describe(a), describe(b));
    let only_a: Vec<_> = da
        .keys()
        .filter(|k| !db.contains_key(*k))
        .map(|k| String::from_utf8_lossy(k).into_owned())
        .collect();
    let only_b: Vec<_> = db
        .keys()
        .filter(|k| !da.contains_key(*k))
        .map(|k| String::from_utf8_lossy(k).into_owned())
        .collect();
    assert!(
        only_a.is_empty() && only_b.is_empty(),
        "only in source: {only_a:?}; only in restore: {only_b:?}"
    );
    for (k, v) in &da {
        assert_eq!(v, &db[k], "entry {:?} differs", String::from_utf8_lossy(k));
    }
}

// ---- generators ----------------------------------------------------------

pub fn name_strategy() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 1..24),
        proptest::collection::vec(
            prop_oneof![
                Just(0x80u8),
                Just(0xffu8),
                Just(b' '),
                Just(b'\n'),
                Just(b'-'),
                Just(b'.'),
                Just(0xc3u8),
                b'a'..=b'z'
            ],
            1..16
        ),
        Just("naïve-文件.txt".as_bytes().to_vec()),
        Just(vec![b'x'; 255]),
        Just(b"...".to_vec()),
        Just(b"-rf".to_vec()),
    ]
    .prop_filter("a legal single path component", |n| {
        !n.is_empty() && n != b"." && n != b".." && !n.contains(&b'/') && !n.contains(&0)
    })
}

fn mtime_strategy() -> impl Strategy<Value = (i64, u32)> {
    (0i64..4_000_000_000, 0u32..1_000_000_000)
}

fn body_strategy() -> impl Strategy<Value = Body> {
    prop_oneof![
        3 => Just(Body::Empty),
        4 => proptest::collection::vec(any::<u8>(), 1..300).prop_map(Body::Bytes),
        2 => (1usize..60_000, any::<u64>()).prop_map(|(len, seed)| Body::Random { len, seed }),
        1 => (1u64..2_000_000, proptest::collection::vec((0u64..2_000_000, proptest::collection::vec(any::<u8>(), 1..200)), 0..4))
            .prop_map(|(len, isl)| Body::Sparse {
                len,
                islands: isl.into_iter().filter(|(o, d)| o + d.len() as u64 <= len).collect(),
            }),
    ]
}

fn leaf() -> impl Strategy<Value = Node> {
    prop_oneof![
        4 => (body_strategy(), prop_oneof![Just(0o644u32), Just(0o600), Just(0o755), Just(0o400), Just(0o444), Just(0o1644)], mtime_strategy())
            .prop_map(|(body, mode, mtime)| Node::File { body, mode, mtime }),
        1 => proptest::collection::vec(1u8..=255, 1..40)
            .prop_map(|target| Node::Link { target }),
        1 => (prop_oneof![Just(0o755u32), Just(0o700), Just(0o750)], mtime_strategy())
            .prop_map(|(mode, mtime)| Node::Dir { children: vec![], mode, mtime }),
    ]
}

pub fn tree_strategy() -> impl Strategy<Value = Vec<(Vec<u8>, Node)>> {
    let node = leaf().prop_recursive(4, 40, 6, |inner| {
        (
            proptest::collection::vec((name_strategy(), inner), 0..6),
            prop_oneof![Just(0o755u32), Just(0o700), Just(0o500), Just(0o1755)],
            mtime_strategy(),
        )
            .prop_map(|(mut children, mode, mtime)| {
                dedupe(&mut children);
                Node::Dir {
                    children,
                    mode,
                    mtime,
                }
            })
    });
    proptest::collection::vec((name_strategy(), node), 0..8).prop_map(|mut c| {
        dedupe(&mut c);
        c
    })
}

fn dedupe(c: &mut Vec<(Vec<u8>, Node)>) {
    let mut seen = std::collections::HashSet::new();
    c.retain(|(n, _)| seen.insert(n.clone()));
}

pub fn write_root(dir: &Path, children: &[(Vec<u8>, Node)]) {
    for (name, child) in children {
        write_node(&dir.join(OsStr::from_bytes(name)), child);
    }
}

pub fn append(path: &Path, bytes: &[u8]) {
    OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

// ---- scenario helpers ------------------------------------------------------

use umbra::check::{CheckOptions, check};
use umbra::id::Id;
use umbra::model::Time;
use umbra::prune::{Policy, PruneOptions, prune};
use umbra::repo::SnapshotRecord;
use umbra::restore::{RestoreOptions, restore};
use umbra::save::{SaveOptions, save};

/// Three small source trees that share some files and differ in others.
pub struct Trees {
    pub dir: tempfile::TempDir,
}

impl Trees {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let w = |t: &str, name: &str, len: usize, seed: u64| {
            let p = dir.path().join(t).join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, pseudo(len, seed)).unwrap();
        };
        w("t1", "a", 30_000, 1);
        w("t1", "b", 20_000, 2);
        w("t1", "sub/c", 10_000, 3);
        w("t2", "a", 30_000, 1);
        w("t2", "b", 20_000, 12);
        w("t2", "d", 15_000, 4);
        w("t3", "a", 30_000, 1);
        w("t3", "d", 15_000, 4);
        w("t3", "e", 25_000, 5);
        Self { dir }
    }

    pub fn path(&self, t: &str) -> std::path::PathBuf {
        self.dir.path().join(t)
    }
}

pub fn save_quiet(repo: &Repository, src: &Path) -> umbra::Result<Id> {
    save(
        repo,
        src,
        &SaveOptions {
            threads: 2,
            ..SaveOptions::default()
        },
    )
    .map(|r| r.id)
}

/// Restore `rec` and require it to equal `expected` exactly.
pub fn assert_restores(repo: &Repository, rec: &SnapshotRecord, expected: &Path) {
    let tmp = tempfile::tempdir().unwrap();
    let dst = tmp.path().join("out");
    let r = restore(
        repo,
        &rec.snap.root,
        &dst,
        &RestoreOptions {
            threads: 2,
            ..RestoreOptions::default()
        },
    )
    .unwrap();
    assert!(r.errors.is_empty(), "restore errors: {:?}", r.errors);
    assert_same_tree(expected, &dst);
}

/// The repository must pass a full check and every snapshot in it must be
/// one of `expected` (matched by saved path) and restore exactly.
pub fn assert_healthy(st: &MemoryStorage, expected: &[&Path]) {
    let repo = open(st);
    let rep = check(&repo, CheckOptions { read_data: true }).unwrap();
    assert!(rep.ok(), "check failed: {:?}", rep.problems);
    let set = repo.load_snapshots().unwrap();
    assert!(set.bad.is_empty(), "{:?}", set.bad);
    for rec in &set.items {
        let src = expected
            .iter()
            .find(|p| {
                std::fs::canonicalize(p).unwrap().as_os_str().as_bytes() == rec.snap.path.as_slice()
            })
            .expect("snapshot of an unknown tree");
        assert_restores(&repo, rec, src);
    }
}

pub fn far_future() -> Time {
    Time {
        secs: 4_000_000_000,
        nanos: 0,
    }
}

pub fn prune_all_but_newest(repo: &Repository) -> umbra::Result<umbra::prune::PruneReport> {
    prune(
        repo,
        &PruneOptions {
            policy: Policy {
                keep_last: Some(1),
                ..Policy::default()
            },
            max_unused: 0.0,
            ..PruneOptions::default()
        },
    )
}
