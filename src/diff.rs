//! `diff`: what changed between two snapshots.
//!
//! Directories with the same name (same keyed hash) are skipped without being
//! opened, so comparing two nearly identical snapshots reads almost nothing.

use crate::error::Result;
use crate::id::Id;
use crate::model::{Content, Entry, Time};
use crate::repo::{Index, Repository};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Present only in the newer snapshot.
    Added,
    /// Present only in the older snapshot.
    Removed,
    /// Present in both and different.
    Modified {
        content: bool,
        mode: bool,
        mtime: bool,
        kind: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEntry {
    pub path: Vec<u8>,
    pub change: Change,
    pub is_dir: bool,
    /// For added or removed directories: files inside. Otherwise 1 or 0.
    pub files: u64,
    pub size_old: u64,
    pub size_new: u64,
}

fn size_of(c: &Content) -> u64 {
    if let Content::File { size, .. } = c {
        *size
    } else {
        0
    }
}

fn same_time(a: Time, b: Time) -> bool {
    a == b
}

struct Differ<'a> {
    repo: &'a Repository,
    index: &'a Index,
    out: Vec<DiffEntry>,
}

pub fn diff(
    repo: &Repository,
    index: &Index,
    old_root: &Id,
    new_root: &Id,
) -> Result<Vec<DiffEntry>> {
    let mut d = Differ {
        repo,
        index,
        out: Vec::new(),
    };
    d.dirs(old_root, new_root, &mut Vec::new())?;
    Ok(d.out)
}

impl Differ<'_> {
    fn dirs(&mut self, old: &Id, new: &Id, prefix: &mut Vec<u8>) -> Result<()> {
        if old == new {
            return Ok(());
        }
        let a = self.repo.read_tree(self.index, old)?;
        let b = self.repo.read_tree(self.index, new)?;
        let (mut i, mut j) = (0, 0);
        loop {
            match (a.entries.get(i), b.entries.get(j)) {
                (None, None) => break,
                (Some(x), None) => {
                    self.whole(x, prefix, false)?;
                    i += 1;
                }
                (None, Some(y)) => {
                    self.whole(y, prefix, true)?;
                    j += 1;
                }
                (Some(x), Some(y)) => match x.name.cmp(&y.name) {
                    std::cmp::Ordering::Less => {
                        self.whole(x, prefix, false)?;
                        i += 1;
                    }
                    std::cmp::Ordering::Greater => {
                        self.whole(y, prefix, true)?;
                        j += 1;
                    }
                    std::cmp::Ordering::Equal => {
                        self.pair(x, y, prefix)?;
                        i += 1;
                        j += 1;
                    }
                },
            }
        }
        Ok(())
    }

    fn path(prefix: &[u8], name: &[u8]) -> Vec<u8> {
        let mut p = prefix.to_vec();
        p.extend_from_slice(name);
        p
    }

    /// An entry that exists on one side only.
    fn whole(&mut self, e: &Entry, prefix: &[u8], added: bool) -> Result<()> {
        let (files, bytes) = match &e.content {
            Content::Dir { tree } => self.totals(tree)?,
            c => (1, size_of(c)),
        };
        let (size_old, size_new) = if added { (0, bytes) } else { (bytes, 0) };
        self.out.push(DiffEntry {
            path: Self::path(prefix, &e.name),
            change: if added {
                Change::Added
            } else {
                Change::Removed
            },
            is_dir: matches!(e.content, Content::Dir { .. }),
            files,
            size_old,
            size_new,
        });
        Ok(())
    }

    fn totals(&self, tree: &Id) -> Result<(u64, u64)> {
        let t = self.repo.read_tree(self.index, tree)?;
        let (mut files, mut bytes) = (0, 0);
        for e in &t.entries {
            match &e.content {
                Content::Dir { tree } => {
                    let (f, b) = self.totals(tree)?;
                    files += f;
                    bytes += b;
                }
                Content::File { size, .. } => {
                    files += 1;
                    bytes += size;
                }
                Content::Symlink { .. } => files += 1,
            }
        }
        Ok((files, bytes))
    }

    fn pair(&mut self, a: &Entry, b: &Entry, prefix: &mut Vec<u8>) -> Result<()> {
        let kind_a = std::mem::discriminant(&a.content);
        let kind_b = std::mem::discriminant(&b.content);
        let path = Self::path(prefix, &a.name);
        if let (Content::Dir { tree: ta }, Content::Dir { tree: tb }) = (&a.content, &b.content) {
            let meta_changed = a.mode != b.mode || !same_time(a.mtime, b.mtime);
            if meta_changed {
                self.out.push(DiffEntry {
                    path: path.clone(),
                    change: Change::Modified {
                        content: false,
                        mode: a.mode != b.mode,
                        mtime: !same_time(a.mtime, b.mtime),
                        kind: false,
                    },
                    is_dir: true,
                    files: 0,
                    size_old: 0,
                    size_new: 0,
                });
            }
            let mark = prefix.len();
            prefix.extend_from_slice(&a.name);
            prefix.push(b'/');
            let r = self.dirs(ta, tb, prefix);
            prefix.truncate(mark);
            return r;
        }
        let content = a.content != b.content;
        let kind = kind_a != kind_b;
        let mode = a.mode != b.mode;
        let mtime = !same_time(a.mtime, b.mtime);
        if content || mode || mtime || kind {
            self.out.push(DiffEntry {
                path,
                change: Change::Modified {
                    content,
                    mode,
                    mtime,
                    kind,
                },
                is_dir: false,
                files: 1,
                size_old: size_of(&a.content),
                size_new: size_of(&b.content),
            });
        }
        Ok(())
    }
}
