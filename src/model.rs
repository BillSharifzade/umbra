//! What a snapshot is: a tree of directories, each stored as one blob.
//!
//! Directories are serialised with entries sorted by name, so the same
//! directory always yields the same bytes, and therefore the same name:
//! unchanged subtrees are stored once and compared in constant time.

use crate::codec::{Reader, Writer};
use crate::error::{Error, Result};
use crate::id::Id;

pub const MAX_NAME: usize = 255;
pub const MAX_LINK_TARGET: usize = 4096;
/// Deepest directory nesting that is saved or restored.
pub const MAX_DEPTH: usize = 128;

const TREE_VERSION: u8 = 1;
const SNAPSHOT_VERSION: u8 = 1;
/// Largest serialised snapshot.
pub const MAX_SNAPSHOT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Time {
    pub secs: i64,
    pub nanos: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkRef {
    pub id: Id,
    pub len: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    File { size: u64, chunks: Vec<ChunkRef> },
    Dir { tree: Id },
    Symlink { target: Vec<u8> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: Vec<u8>,
    /// Permission bits (`0o7777`).
    pub mode: u32,
    pub mtime: Time,
    pub content: Content,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tree {
    pub entries: Vec<Entry>,
}

/// A name that is safe to create as a single path component.
pub fn check_entry_name(name: &[u8]) -> Result<()> {
    if name.is_empty()
        || name.len() > MAX_NAME
        || name == b"."
        || name == b".."
        || name.iter().any(|&b| b == b'/' || b == 0)
    {
        return Err(Error::corrupt("directory entry has an unsafe name"));
    }
    Ok(())
}

impl Tree {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.u8(TREE_VERSION);
        w.varint(self.entries.len() as u64);
        let mut prev: Option<&[u8]> = None;
        for e in &self.entries {
            check_entry_name(&e.name)?;
            if prev.is_some_and(|p| p >= e.name.as_slice()) {
                return Err(Error::corrupt("tree entries are not strictly sorted"));
            }
            prev = Some(&e.name);
            w.bytes(&e.name);
            w.varint(u64::from(e.mode & 0o7777));
            w.svarint(e.mtime.secs);
            w.varint(u64::from(e.mtime.nanos));
            match &e.content {
                Content::File { size, chunks } => {
                    w.u8(0);
                    w.varint(*size);
                    w.varint(chunks.len() as u64);
                    for c in chunks {
                        w.raw(&c.id.0);
                        w.varint(u64::from(c.len));
                    }
                }
                Content::Dir { tree } => {
                    w.u8(1);
                    w.raw(&tree.0);
                }
                Content::Symlink { target } => {
                    w.u8(2);
                    w.bytes(target);
                }
            }
            if w.len() > crate::blob::MAX_TREE_BYTES {
                return Err(Error::Limit("directory listing too large to store".into()));
            }
        }
        Ok(w.finish())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.u8()? != TREE_VERSION {
            return Err(Error::corrupt("unsupported tree version"));
        }
        let n = r.count(8)?;
        let mut entries = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            let name = r.bytes(MAX_NAME)?.to_vec();
            check_entry_name(&name)?;
            if let Some(last) = entries.last().map(|e: &Entry| &e.name)
                && *last >= name
            {
                return Err(Error::corrupt(
                    "tree entries are not strictly sorted or repeat a name",
                ));
            }
            let mode = r.u32()?;
            if mode > 0o7777 {
                return Err(Error::corrupt("mode out of range"));
            }
            let secs = r.svarint()?;
            let nanos = r.u32()?;
            if nanos >= 1_000_000_000 {
                return Err(Error::corrupt("nanoseconds out of range"));
            }
            let content = match r.u8()? {
                0 => {
                    let size = r.varint()?;
                    let k = r.count(33)?;
                    let mut chunks = Vec::with_capacity(k);
                    let mut total = 0u64;
                    for _ in 0..k {
                        let id = Id(r.array()?);
                        let len = r.u32()?;
                        total = total
                            .checked_add(u64::from(len))
                            .ok_or_else(|| Error::corrupt("file size overflows"))?;
                        chunks.push(ChunkRef { id, len });
                    }
                    if total != size {
                        return Err(Error::corrupt("file size does not match its chunks"));
                    }
                    Content::File { size, chunks }
                }
                1 => Content::Dir {
                    tree: Id(r.array()?),
                },
                2 => {
                    let target = r.bytes(MAX_LINK_TARGET)?.to_vec();
                    if target.is_empty() || target.contains(&0) {
                        return Err(Error::corrupt("bad symlink target"));
                    }
                    Content::Symlink { target }
                }
                _ => return Err(Error::corrupt("unknown entry type")),
            };
            entries.push(Entry {
                name,
                mode,
                mtime: Time { secs, nanos },
                content,
            });
        }
        r.finish()?;
        Ok(Self { entries })
    }
}

/// Totals recorded in a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    /// Entries that were not saved (sockets, unreadable files, ...).
    pub skipped: u64,
    /// Files that changed while they were being read.
    pub changed: u64,
    /// Logical size of all files.
    pub bytes: u64,
    /// Bytes this snapshot added to storage: new blobs after compression and
    /// encryption.
    pub new_bytes: u64,
    pub new_blobs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub time: Time,
    pub host: Vec<u8>,
    /// The directory that was saved, as given on the command line.
    pub path: Vec<u8>,
    pub root: Id,
    /// Snapshots that existed and had no successor when this one was made.
    pub prev: Vec<Id>,
    pub stats: Stats,
}

impl Snapshot {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(SNAPSHOT_VERSION);
        w.svarint(self.time.secs);
        w.varint(u64::from(self.time.nanos));
        w.bytes(&self.host);
        w.bytes(&self.path);
        w.raw(&self.root.0);
        w.varint(self.prev.len() as u64);
        for p in &self.prev {
            w.raw(&p.0);
        }
        let s = &self.stats;
        for v in [
            s.files,
            s.dirs,
            s.symlinks,
            s.skipped,
            s.changed,
            s.bytes,
            s.new_bytes,
            s.new_blobs,
        ] {
            w.varint(v);
        }
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.u8()? != SNAPSHOT_VERSION {
            return Err(Error::corrupt("unsupported snapshot version"));
        }
        let secs = r.svarint()?;
        let nanos = r.u32()?;
        if nanos >= 1_000_000_000 {
            return Err(Error::corrupt("nanoseconds out of range"));
        }
        let host = r.bytes(255)?.to_vec();
        let path = r.bytes(4096)?.to_vec();
        let root = Id(r.array()?);
        let n = r.count(32)?;
        let mut prev = Vec::with_capacity(n);
        for _ in 0..n {
            prev.push(Id(r.array()?));
        }
        let mut v = [0u64; 8];
        for slot in &mut v {
            *slot = r.varint()?;
        }
        r.finish()?;
        Ok(Self {
            time: Time { secs, nanos },
            host,
            path,
            root,
            prev,
            stats: Stats {
                files: v[0],
                dirs: v[1],
                symlinks: v[2],
                skipped: v[3],
                changed: v[4],
                bytes: v[5],
                new_bytes: v[6],
                new_blobs: v[7],
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn name() -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(any::<u8>(), 1..20)
            .prop_filter("safe name", |n| check_entry_name(n).is_ok())
    }

    fn entry() -> impl Strategy<Value = Entry> {
        let id = any::<[u8; 32]>().prop_map(Id);
        let content = prop_oneof![
            proptest::collection::vec((id.clone(), 0u32..10_000), 0..6).prop_map(|cs| {
                let size = cs.iter().map(|c| u64::from(c.1)).sum();
                Content::File {
                    size,
                    chunks: cs
                        .into_iter()
                        .map(|(id, len)| ChunkRef { id, len })
                        .collect(),
                }
            }),
            id.prop_map(|tree| Content::Dir { tree }),
            proptest::collection::vec(1u8..=255, 1..30)
                .prop_map(|target| Content::Symlink { target }),
        ];
        (
            name(),
            0u32..0o10000,
            any::<i64>(),
            0u32..1_000_000_000,
            content,
        )
            .prop_map(|(name, mode, secs, nanos, content)| Entry {
                name,
                mode,
                mtime: Time { secs, nanos },
                content,
            })
    }

    fn tree() -> impl Strategy<Value = Tree> {
        proptest::collection::vec(entry(), 0..12).prop_map(|mut es| {
            es.sort_by(|a, b| a.name.cmp(&b.name));
            es.dedup_by(|a, b| a.name == b.name);
            Tree { entries: es }
        })
    }

    proptest! {
        #[test]
        fn tree_round_trip(t in tree()) {
            let bytes = t.encode().unwrap();
            prop_assert_eq!(Tree::decode(&bytes).unwrap(), t);
        }

        #[test]
        fn tree_decode_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = Tree::decode(&bytes);
            let _ = Snapshot::decode(&bytes);
        }

        #[test]
        fn mutated_trees_decode_or_fail_cleanly(t in tree(), i in any::<usize>(), b in any::<u8>()) {
            let mut bytes = t.encode().unwrap();
            if !bytes.is_empty() {
                let i = i % bytes.len();
                bytes[i] = b;
            }
            if let Ok(back) = Tree::decode(&bytes) {
                // Whatever decodes must re-encode to exactly the same bytes.
                prop_assert_eq!(back.encode().unwrap(), bytes);
            }
        }

        #[test]
        fn snapshot_round_trip(secs in any::<i64>(), host in proptest::collection::vec(any::<u8>(), 0..30), prev in proptest::collection::vec(any::<[u8;32]>(), 0..4), v in any::<u64>()) {
            let s = Snapshot {
                time: Time { secs, nanos: 7 }, host, path: b"/x".to_vec(), root: Id([3; 32]),
                prev: prev.into_iter().map(Id).collect(),
                stats: Stats { files: v, dirs: 1, symlinks: 2, skipped: 3, changed: 4, bytes: v, new_bytes: 5, new_blobs: 6 },
            };
            prop_assert_eq!(Snapshot::decode(&s.encode()).unwrap(), s);
        }
    }

    #[test]
    fn unsafe_names_are_rejected_both_ways() {
        for bad in [&b""[..], b".", b"..", b"a/b", b"a\0b", &[b'x'; 256]] {
            let t = Tree {
                entries: vec![Entry {
                    name: bad.to_vec(),
                    mode: 0o644,
                    mtime: Time::default(),
                    content: Content::Symlink {
                        target: b"t".to_vec(),
                    },
                }],
            };
            assert!(t.encode().is_err(), "{bad:?}");
            // Same bytes forged by hand are refused by the decoder.
            let mut w = Writer::new();
            w.u8(TREE_VERSION);
            w.varint(1);
            w.bytes(bad);
            w.varint(0o644);
            w.svarint(0);
            w.varint(0);
            w.u8(2);
            w.bytes(b"t");
            assert!(Tree::decode(&w.finish()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn duplicate_or_unsorted_names_are_rejected() {
        let mk = |names: &[&[u8]]| {
            let mut w = Writer::new();
            w.u8(TREE_VERSION);
            w.varint(names.len() as u64);
            for n in names {
                w.bytes(n);
                w.varint(0o644);
                w.svarint(0);
                w.varint(0);
                w.u8(2);
                w.bytes(b"t");
            }
            w.finish()
        };
        assert!(Tree::decode(&mk(&[b"a", b"b"])).is_ok());
        assert!(Tree::decode(&mk(&[b"a", b"a"])).is_err());
        assert!(Tree::decode(&mk(&[b"b", b"a"])).is_err());
    }

    #[test]
    fn file_size_must_match_chunks() {
        let mut w = Writer::new();
        w.u8(TREE_VERSION);
        w.varint(1);
        w.bytes(b"f");
        w.varint(0o644);
        w.svarint(0);
        w.varint(0);
        w.u8(0);
        w.varint(999);
        w.varint(1);
        w.raw(&[0; 32]);
        w.varint(10);
        assert!(Tree::decode(&w.finish()).is_err());
    }
}
