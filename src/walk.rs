//! Walking the trees of snapshots, with each directory decoded once.

use crate::id::{Id, IdMap, IdSet};
use crate::model::{ChunkRef, Content, Tree};
use crate::repo::{Index, Repository};

/// A decoded directory, reduced to what walkers need.
#[derive(Debug, Clone)]
pub enum Node {
    Ok {
        children: Vec<Id>,
        /// Every chunk of every file directly inside this directory.
        chunks: Vec<ChunkRef>,
        files: u64,
        symlinks: u64,
    },
    /// The directory blob is missing or damaged.
    Bad(String),
}

#[derive(Debug)]
pub struct TreeCache<'a> {
    repo: &'a Repository,
    index: &'a Index,
    nodes: IdMap<Node>,
}

impl<'a> TreeCache<'a> {
    pub fn new(repo: &'a Repository, index: &'a Index) -> Self {
        Self {
            repo,
            index,
            nodes: IdMap::default(),
        }
    }

    pub fn node(&mut self, id: &Id) -> &Node {
        let (repo, index) = (self.repo, self.index);
        self.nodes
            .entry(*id)
            .or_insert_with(|| match repo.read_tree(index, id) {
                Ok(t) => summarise(&t),
                Err(e) => Node::Bad(e.to_string()),
            })
    }

    /// Visit every directory reachable from `root` that is not in `visited`,
    /// adding each to it. Pass a fresh set for a per-snapshot walk, or one
    /// shared set to walk the union of several snapshots.
    pub fn walk(&mut self, root: &Id, visited: &mut IdSet, f: &mut dyn FnMut(&Id, &Node)) {
        let mut stack = vec![*root];
        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            let node = self.node(&id);
            f(&id, node);
            if let Node::Ok { children, .. } = node {
                stack.extend(children.iter().filter(|c| !visited.contains(c)));
            }
        }
    }
}

fn summarise(t: &Tree) -> Node {
    let mut children = Vec::new();
    let mut chunks = Vec::new();
    let (mut files, mut symlinks) = (0, 0);
    for e in &t.entries {
        match &e.content {
            Content::Dir { tree } => children.push(*tree),
            Content::File { chunks: c, .. } => {
                files += 1;
                chunks.extend_from_slice(c);
            }
            Content::Symlink { .. } => symlinks += 1,
        }
    }
    Node::Ok {
        children,
        chunks,
        files,
        symlinks,
    }
}

/// Everything a set of snapshots needs: directory blobs and chunk blobs.
#[derive(Debug, Default)]
pub struct Live {
    pub trees: IdSet,
    pub chunks: IdMap<u32>,
    /// Directories that could not be read, with the reason.
    pub bad: Vec<(Id, String)>,
}

impl Live {
    pub fn of(cache: &mut TreeCache<'_>, roots: &[Id]) -> Self {
        let mut live = Self::default();
        let mut visited = IdSet::default();
        for r in roots {
            cache.walk(r, &mut visited, &mut |id, node| match node {
                Node::Ok { chunks, .. } => {
                    live.trees.insert(*id);
                    for c in chunks {
                        live.chunks.insert(c.id, c.len);
                    }
                }
                Node::Bad(why) => live.bad.push((*id, why.clone())),
            });
        }
        live
    }
}
