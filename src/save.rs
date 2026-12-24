//! `save`: walk a directory, cut files into chunks, store what is new.
//!
//! The work is a three-stage pipeline. The calling thread reads files, cuts
//! chunks and names them. Worker threads compress and encrypt the chunks the
//! repository does not have yet. One packer thread gathers sealed blobs into
//! packs and writes them to `staging/`. Bounded queues keep memory flat.
//!
//! Committing is the only step that makes anything visible, and it is
//! ordered so that a crash at any point leaves a repository that works:
//!
//! 1. write a claim naming every pack this snapshot will depend on;
//! 2. move staged packs into `packs/`;
//! 3. check that every pack the snapshot reuses still exists;
//! 4. write the snapshot;
//! 5. remove the claim.
//!
//! `prune` honours claims, which is what makes it safe next to a running save.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::blob::{Kind, Sealer, blob_id};
use crate::chunker::{Chunker, Gear};
use crate::crypto::Keys;
use crate::error::{Error, IoContext, Result};
use crate::glob;
use crate::id::{Id, IdSet};
use crate::model::{
    ChunkRef, Content, Entry, MAX_DEPTH, Snapshot, Stats, Time, Tree, check_entry_name,
};
use crate::pack::{self, PackBuilder, TARGET_PACK_BYTES};
use crate::repo::{Index, Repository};
use crate::timefmt;

/// Live counters a UI can poll while `save` runs.
#[derive(Debug, Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub bytes_read: AtomicU64,
    pub bytes_stored: AtomicU64,
}

type OpenHook = Arc<dyn Fn(&Path) + Send + Sync>;

#[derive(Clone)]
pub struct SaveOptions {
    /// Glob patterns. One with a `/` matches the path relative to the saved
    /// directory, otherwise the entry name.
    pub excludes: Vec<String>,
    /// Paths (for example the repository itself) that are never saved.
    pub skip_paths: Vec<PathBuf>,
    /// zstd level 1 to 19, or 0 for none.
    pub compression: i32,
    /// Compression and encryption threads. Zero picks a default.
    pub threads: usize,
    /// Read every file even if the previous snapshot says it is unchanged.
    pub rehash: bool,
    pub progress: Option<Arc<Progress>>,
    /// Called after a file is opened and before it is read. Tests use it to
    /// change files while they are being saved.
    pub on_open: Option<OpenHook>,
}

impl std::fmt::Debug for SaveOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaveOptions")
            .field("excludes", &self.excludes)
            .field("compression", &self.compression)
            .field("threads", &self.threads)
            .field("rehash", &self.rehash)
            .finish_non_exhaustive()
    }
}

impl Default for SaveOptions {
    fn default() -> Self {
        Self {
            excludes: Vec::new(),
            skip_paths: Vec::new(),
            compression: 3,
            threads: 0,
            rehash: false,
            progress: None,
            on_open: None,
        }
    }
}

#[derive(Debug)]
pub struct SaveReport {
    pub id: Id,
    pub snapshot: Snapshot,
    pub warnings: Vec<String>,
    /// Files whose chunk lists were taken from the previous snapshot because
    /// size and modification time were unchanged.
    pub files_unchanged: u64,
    /// Bytes actually read from disk.
    pub bytes_read: u64,
    pub packs_written: u64,
    pub parent: Option<Id>,
    pub elapsed: Duration,
}

struct Job {
    kind: Kind,
    id: Id,
    data: Vec<u8>,
}

struct Sealed {
    kind: Kind,
    id: Id,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Failure {
    flag: AtomicBool,
    err: Mutex<Option<Error>>,
}

impl Failure {
    fn set(&self, e: Error) {
        if let Ok(mut g) = self.err.lock()
            && g.is_none()
        {
            *g = Some(e);
        }
        self.flag.store(true, Ordering::SeqCst);
    }
    fn is_set(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
    fn take(&self) -> Option<Error> {
        self.err.lock().ok().and_then(|mut g| g.take())
    }
}

struct PackerOut {
    staged: Vec<Id>,
    new_bytes: u64,
    new_blobs: u64,
}

pub fn save(repo: &Repository, source: &Path, opts: &SaveOptions) -> Result<SaveReport> {
    let started = Instant::now();
    let when = timefmt::now();
    let root = fs::canonicalize(source).ctx(|| format!("resolving {}", source.display()))?;
    if !fs::metadata(&root)
        .ctx(|| format!("reading {}", root.display()))?
        .is_dir()
    {
        return Err(Error::Usage(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let sealer_probe = Sealer::new(opts.compression)?;
    drop(sealer_probe);

    let index = repo.load_index()?;
    let mut warnings: Vec<String> = index
        .damaged
        .iter()
        .map(|(p, e)| format!("ignoring damaged pack {p}: {e}"))
        .collect();
    let snaps = repo.load_snapshots()?;
    for (name, e) in &snaps.bad {
        warnings.push(format!("ignoring unreadable snapshot {name}: {e}"));
    }
    let root_bytes = root.as_os_str().as_bytes().to_vec();
    let parent = if opts.rehash {
        None
    } else {
        snaps.items.iter().rev().find(|r| r.snap.path == root_bytes)
    };

    let sid = Id::random()?;
    // The claim exists before anything is staged, so `prune` can tell a live
    // save from a dead one.
    repo.write_claim(&sid, when, &[])?;
    let outcome = run(
        repo,
        &index,
        &root,
        opts,
        &sid,
        when,
        parent.map(|p| (&p.snap, p.id)),
        &snaps.leaves(),
    );
    let (snapshot_id, snapshot, mut more_warnings, files_unchanged, bytes_read, packs_written) =
        match outcome {
            Ok(v) => v,
            Err(e) => {
                cleanup(repo, &sid);
                return Err(e);
            }
        };
    warnings.append(&mut more_warnings);
    Ok(SaveReport {
        id: snapshot_id,
        snapshot,
        warnings,
        files_unchanged,
        bytes_read,
        packs_written,
        parent: parent.map(|p| p.id),
        elapsed: started.elapsed(),
    })
}

/// Best effort: remove what an aborted save left behind.
fn cleanup(repo: &Repository, sid: &Id) {
    let st = repo.storage();
    if let Ok(list) = st.list("staging/") {
        let prefix = format!("staging/{}-", sid.hex());
        for e in list.into_iter().filter(|e| e.name.starts_with(&prefix)) {
            let _ = st.delete(&e.name);
        }
    }
    let _ = st.delete(&Repository::meta_path("pending", sid));
}

type RunOut = (Id, Snapshot, Vec<String>, u64, u64, u64);

#[allow(clippy::too_many_arguments)]
fn run(
    repo: &Repository,
    index: &Index,
    root: &Path,
    opts: &SaveOptions,
    sid: &Id,
    when: Time,
    parent: Option<(&Snapshot, Id)>,
    leaves: &[Id],
) -> Result<RunOut> {
    let keys = repo.keys();
    let gear = Gear::from_key(&keys.cdc);
    let chunker = Chunker::new(&gear, repo.config().chunk)?;
    let workers = if opts.threads == 0 {
        std::thread::available_parallelism()
            .map_or(2, usize::from)
            .clamp(1, 4)
    } else {
        opts.threads
    };
    let failure = Failure::default();
    let (job_tx, job_rx) = sync_channel::<Job>(workers * 2);
    let (sealed_tx, sealed_rx) = sync_channel::<Sealed>(workers * 2);
    let job_rx = Mutex::new(job_rx);

    let mut walker = Walker {
        repo,
        keys,
        index,
        chunker,
        tx: Some(job_tx),
        seen: IdSet::default(),
        used_packs: IdSet::default(),
        stats: Stats::default(),
        warnings: Vec::new(),
        opts,
        parent_time: parent.map(|(s, _)| s.time.secs),
        files_unchanged: 0,
        bytes_read: 0,
        failure: &failure,
        root,
        tree_cache: HashMap::new(),
    };
    let parent_root = parent.map(|(s, _)| s.root);

    let (root_tree, packer_out) = std::thread::scope(|s| {
        for _ in 0..workers {
            let tx = sealed_tx.clone();
            let (rx, failure, level) = (&job_rx, &failure, opts.compression);
            s.spawn(move || seal_worker(keys, level, rx, &tx, failure));
        }
        drop(sealed_tx);
        let failure_ref = &failure;
        let progress = opts.progress.as_deref();
        let packer =
            s.spawn(move || pack_worker(repo, keys, sid, &sealed_rx, failure_ref, progress));
        let tree = walker.dir(root, b"", parent_root, 0);
        walker.tx = None; // closes the queue
        let out = packer.join();
        (tree, out)
    });
    let Ok(packer_out) = packer_out else {
        return Err(Error::Conflict("packer thread panicked".into()));
    };
    if let Some(e) = failure.take() {
        return Err(e);
    }
    let root_tree = root_tree?;
    let mut stats = walker.stats;
    stats.new_bytes = packer_out.new_bytes;
    stats.new_blobs = packer_out.new_blobs;
    stats.dirs += 1;

    commit(repo, sid, when, &packer_out.staged, &walker.used_packs)?;

    let snapshot = Snapshot {
        time: when,
        host: hostname(),
        path: root.as_os_str().as_bytes().to_vec(),
        root: root_tree,
        prev: leaves.to_vec(),
        stats,
    };
    let id = repo.write_snapshot(&snapshot)?;
    // A failure here only leaves a harmless claim and an unreferenced
    // snapshot-free state; the snapshot itself is already durable.
    let _ = repo
        .storage()
        .delete(&Repository::meta_path("pending", sid));
    Ok((
        id,
        snapshot,
        std::mem::take(&mut walker.warnings),
        walker.files_unchanged,
        walker.bytes_read,
        packer_out.staged.len() as u64,
    ))
}

fn commit(repo: &Repository, sid: &Id, when: Time, staged: &[Id], used: &IdSet) -> Result<()> {
    let st = repo.storage();
    let mut claim: Vec<Id> = staged.to_vec();
    let staged_set: IdSet = staged.iter().copied().collect();
    claim.extend(used.iter().filter(|p| !staged_set.contains(p)));
    claim.sort();
    repo.write_claim(sid, when, &claim)?;
    for p in staged {
        st.rename(&pack::staging_path(sid, p), &pack::pack_path(p))?;
    }
    for p in used {
        if st.size(&pack::pack_path(p))?.is_none() {
            return Err(Error::Conflict(format!(
                "pack {} that this snapshot reuses was removed by a concurrent prune",
                p.short(12)
            )));
        }
    }
    Ok(())
}

fn hostname() -> Vec<u8> {
    let u = rustix::system::uname();
    let mut h = u.nodename().to_bytes().to_vec();
    h.truncate(255);
    h
}

fn seal_worker(
    keys: &Keys,
    level: i32,
    rx: &Mutex<Receiver<Job>>,
    tx: &SyncSender<Sealed>,
    failure: &Failure,
) {
    let mut sealer = match Sealer::new(level) {
        Ok(s) => s,
        Err(e) => {
            failure.set(e);
            return;
        }
    };
    loop {
        let job = match rx.lock() {
            Ok(g) => g.recv(),
            Err(_) => return,
        };
        let Ok(job) = job else { return };
        if failure.is_set() {
            continue;
        }
        match sealer.seal(keys, job.kind, &job.id, &job.data) {
            Ok(bytes) => {
                if tx
                    .send(Sealed {
                        kind: job.kind,
                        id: job.id,
                        bytes,
                    })
                    .is_err()
                {
                    return;
                }
            }
            Err(e) => failure.set(e),
        }
    }
}

fn pack_worker(
    repo: &Repository,
    keys: &Keys,
    sid: &Id,
    rx: &Receiver<Sealed>,
    failure: &Failure,
    progress: Option<&Progress>,
) -> PackerOut {
    let mut out = PackerOut {
        staged: Vec::new(),
        new_bytes: 0,
        new_blobs: 0,
    };
    let mut builder = PackBuilder::new();
    let mut last_beat = Instant::now();
    let flush =
        |builder: PackBuilder, out: &mut PackerOut, last_beat: &mut Instant| -> Result<()> {
            let fin = builder.finish(keys)?;
            repo.storage()
                .put(&pack::staging_path(sid, &fin.name), &fin.bytes)?;
            out.staged.push(fin.name);
            if last_beat.elapsed() > Duration::from_secs(60) {
                // Heartbeat: tells `prune` this save is alive.
                repo.write_claim(sid, timefmt::now(), &[])?;
                *last_beat = Instant::now();
            }
            Ok(())
        };
    for s in rx {
        if failure.is_set() {
            continue;
        }
        out.new_bytes += s.bytes.len() as u64;
        out.new_blobs += 1;
        if let Some(p) = progress {
            p.bytes_stored
                .fetch_add(s.bytes.len() as u64, Ordering::Relaxed);
        }
        let r = builder.push(s.kind, s.id, &s.bytes).and_then(|()| {
            if builder.len() >= TARGET_PACK_BYTES {
                flush(std::mem::take(&mut builder), &mut out, &mut last_beat)
            } else {
                Ok(())
            }
        });
        if let Err(e) = r {
            failure.set(e);
        }
    }
    if !failure.is_set()
        && !builder.is_empty()
        && let Err(e) = flush(builder, &mut out, &mut last_beat)
    {
        failure.set(e);
    }
    out
}

struct Walker<'a> {
    repo: &'a Repository,
    keys: &'a Keys,
    index: &'a Index,
    chunker: Chunker<'a>,
    tx: Option<SyncSender<Job>>,
    seen: IdSet,
    used_packs: IdSet,
    stats: Stats,
    warnings: Vec<String>,
    opts: &'a SaveOptions,
    parent_time: Option<i64>,
    files_unchanged: u64,
    bytes_read: u64,
    failure: &'a Failure,
    root: &'a Path,
    tree_cache: HashMap<Id, Arc<Tree>>,
}

fn time_of(m: &fs::Metadata) -> Time {
    Time {
        secs: m.mtime(),
        nanos: u32::try_from(m.mtime_nsec()).unwrap_or(0).min(999_999_999),
    }
}

impl Walker<'_> {
    fn warn(&mut self, path: &Path, what: impl std::fmt::Display) {
        self.warnings.push(format!("{}: {what}", path.display()));
    }

    fn aborted(&self) -> Result<()> {
        if self.failure.is_set() {
            Err(Error::Conflict("aborted after an earlier failure".into()))
        } else {
            Ok(())
        }
    }

    /// Queue a blob unless the repository (or this save) already has it.
    fn submit(&mut self, kind: Kind, id: Id, data: &[u8]) -> Result<()> {
        if let Some(pack) = self.index.pack_of(&id) {
            self.used_packs.insert(pack);
            return Ok(());
        }
        if !self.seen.insert(id) {
            return Ok(());
        }
        let Some(tx) = &self.tx else {
            return Err(Error::Conflict("queue closed".into()));
        };
        tx.send(Job {
            kind,
            id,
            data: data.to_vec(),
        })
        .map_err(|_| Error::Conflict("worker queue closed".into()))
    }

    fn parent_tree(&mut self, id: Option<Id>) -> Option<Arc<Tree>> {
        let id = id?;
        if let Some(t) = self.tree_cache.get(&id) {
            return Some(t.clone());
        }
        let t = Arc::new(self.repo.read_tree(self.index, &id).ok()?);
        if let Some(pack) = self.index.pack_of(&id) {
            self.used_packs.insert(pack);
        }
        self.tree_cache.insert(id, t.clone());
        Some(t)
    }

    fn excluded(&self, path: &Path, rel: &[u8], name: &[u8]) -> bool {
        glob::excluded(&self.opts.excludes, rel, name)
            || self.opts.skip_paths.iter().any(|s| s == path)
    }

    fn dir(&mut self, path: &Path, rel: &[u8], parent: Option<Id>, depth: usize) -> Result<Id> {
        let ptree = self.parent_tree(parent);
        let rd = fs::read_dir(path).ctx(|| format!("reading directory {}", path.display()))?;
        let mut names: Vec<(Vec<u8>, PathBuf)> = Vec::new();
        for item in rd {
            match item {
                Ok(it) => {
                    names.push((it.file_name().as_bytes().to_vec(), it.path()));
                }
                Err(e) => self.warn(path, format!("directory listing failed: {e}")),
            }
        }
        names.sort();
        let mut entries: Vec<Entry> = Vec::with_capacity(names.len());
        for (name, child) in names {
            self.aborted()?;
            if check_entry_name(&name).is_err() {
                self.stats.skipped += 1;
                self.warn(&child, "name cannot be stored");
                continue;
            }
            let mut crel = rel.to_vec();
            if !crel.is_empty() {
                crel.push(b'/');
            }
            crel.extend_from_slice(&name);
            if self.excluded(&child, &crel, &name) {
                continue;
            }
            let meta = match fs::symlink_metadata(&child) {
                Ok(m) => m,
                Err(e) => {
                    self.stats.skipped += 1;
                    self.warn(&child, format!("cannot stat: {e}"));
                    continue;
                }
            };
            let pentry = ptree.as_ref().and_then(|t| {
                t.entries
                    .binary_search_by(|e| e.name.as_slice().cmp(&name))
                    .ok()
                    .and_then(|i| t.entries.get(i))
            });
            let ft = meta.file_type();
            let content = if ft.is_dir() {
                if depth + 1 >= MAX_DEPTH {
                    self.stats.skipped += 1;
                    self.warn(&child, "nested too deeply; skipped");
                    continue;
                }
                let sub_parent = match pentry.map(|e| &e.content) {
                    Some(Content::Dir { tree }) => Some(*tree),
                    _ => None,
                };
                match self.dir(&child, &crel, sub_parent, depth + 1) {
                    Ok(tree) => {
                        self.stats.dirs += 1;
                        Content::Dir { tree }
                    }
                    Err(e) if !self.failure.is_set() && !matches!(e, Error::Limit(_)) => {
                        self.stats.skipped += 1;
                        self.warn(&child, format!("directory skipped: {e}"));
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            } else if ft.is_symlink() {
                match fs::read_link(&child) {
                    Ok(t) if !t.as_os_str().is_empty() => {
                        self.stats.symlinks += 1;
                        Content::Symlink {
                            target: t.as_os_str().as_bytes().to_vec(),
                        }
                    }
                    Ok(_) => {
                        self.stats.skipped += 1;
                        self.warn(&child, "empty symlink target; skipped");
                        continue;
                    }
                    Err(e) => {
                        self.stats.skipped += 1;
                        self.warn(&child, format!("cannot read link: {e}"));
                        continue;
                    }
                }
            } else if ft.is_file() {
                match self.file(&child, &meta, pentry) {
                    Ok(Some(c)) => c,
                    Ok(None) => continue,
                    Err(e) => return Err(e),
                }
            } else {
                self.stats.skipped += 1;
                let kind = if ft.is_fifo() {
                    "named pipe"
                } else if ft.is_socket() {
                    "socket"
                } else {
                    "device"
                };
                self.warn(&child, format!("{kind}; not saved"));
                continue;
            };
            let (mode, mtime) = match &content {
                Content::File { .. } | Content::Dir { .. } | Content::Symlink { .. } => {
                    (meta.mode() & 0o7777, time_of(&meta))
                }
            };
            entries.push(Entry {
                name,
                mode,
                mtime,
                content,
            });
        }
        let _ = self.root;
        let bytes = Tree { entries }.encode()?;
        let id = blob_id(self.keys, Kind::Tree, &bytes);
        self.submit(Kind::Tree, id, &bytes)?;
        Ok(id)
    }

    fn file(
        &mut self,
        path: &Path,
        meta: &fs::Metadata,
        pentry: Option<&Entry>,
    ) -> Result<Option<Content>> {
        let mtime = time_of(meta);
        let mode = meta.mode() & 0o7777;
        if let (
            Some(pt),
            Some(Entry {
                content: Content::File { size, chunks },
                mode: pm,
                mtime: ptime,
                ..
            }),
        ) = (self.parent_time, pentry)
        {
            let settled = mtime.secs.saturating_add(2) <= pt;
            if settled
                && *size == meta.len()
                && *ptime == mtime
                && *pm == mode
                && chunks.iter().all(|c| self.index.contains(&c.id))
            {
                for c in chunks {
                    if let Some(p) = self.index.pack_of(&c.id) {
                        self.used_packs.insert(p);
                    }
                }
                self.files_unchanged += 1;
                self.stats.files += 1;
                self.stats.bytes += size;
                if let Some(p) = &self.opts.progress {
                    p.files.fetch_add(1, Ordering::Relaxed);
                    p.bytes_read.fetch_add(*size, Ordering::Relaxed);
                }
                return Ok(Some(Content::File {
                    size: *size,
                    chunks: chunks.clone(),
                }));
            }
        }
        // O_NOFOLLOW: a file swapped for a symlink after the stat is refused.
        // O_NONBLOCK: one swapped for a FIFO cannot hang the open.
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits() as i32)
            .open(path)
        {
            Ok(f) => f,
            Err(e) => {
                self.stats.skipped += 1;
                self.warn(path, format!("cannot open: {e}"));
                return Ok(None);
            }
        };
        let m1 = match file.metadata() {
            Ok(m) if m.is_file() => m,
            Ok(_) => {
                self.stats.skipped += 1;
                self.warn(path, "no longer a regular file; skipped");
                return Ok(None);
            }
            Err(e) => {
                self.stats.skipped += 1;
                self.warn(path, format!("cannot stat: {e}"));
                return Ok(None);
            }
        };
        if let Some(h) = &self.opts.on_open {
            h(path);
        }
        match self.read_chunks(&file, m1.len()) {
            Ok((chunks, total)) => {
                let m2 = file.metadata().ok();
                let changed = total != m1.len()
                    || m2
                        .as_ref()
                        .is_none_or(|m| m.len() != m1.len() || time_of(m) != time_of(&m1));
                if changed {
                    self.stats.changed += 1;
                    self.warn(path, "changed while being read; saved what was read");
                }
                self.stats.files += 1;
                self.stats.bytes += total;
                if let Some(p) = &self.opts.progress {
                    p.files.fetch_add(1, Ordering::Relaxed);
                }
                Ok(Some(Content::File {
                    size: total,
                    chunks,
                }))
            }
            Err(ReadFail::Fatal(e)) => Err(e),
            Err(ReadFail::File(e)) => {
                self.stats.skipped += 1;
                self.warn(path, format!("read failed: {e}"));
                Ok(None)
            }
        }
    }

    fn read_chunks(
        &mut self,
        file: &File,
        limit: u64,
    ) -> std::result::Result<(Vec<ChunkRef>, u64), ReadFail> {
        let mut reader = file.take(limit);
        self.chunker.reset();
        let mut chunks = Vec::new();
        let mut total = 0u64;
        loop {
            if self.failure.is_set() {
                return Err(ReadFail::Fatal(Error::Conflict(
                    "aborted after an earlier failure".into(),
                )));
            }
            let chunk = match self.chunker.next_chunk(&mut reader) {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(e) => return Err(ReadFail::File(e)),
            };
            let len = chunk.len();
            let id = blob_id(self.keys, Kind::Data, chunk);
            chunks.push(ChunkRef {
                id,
                len: len as u32,
            });
            total += len as u64;
            // Borrow juggling: the chunk lives in the chunker's buffer.
            if let Some(pack) = self.index.pack_of(&id) {
                self.used_packs.insert(pack);
            } else if self.seen.insert(id) {
                let Some(tx) = &self.tx else {
                    return Err(ReadFail::Fatal(Error::Conflict("queue closed".into())));
                };
                if tx
                    .send(Job {
                        kind: Kind::Data,
                        id,
                        data: chunk.to_vec(),
                    })
                    .is_err()
                {
                    return Err(ReadFail::Fatal(Error::Conflict(
                        "worker queue closed".into(),
                    )));
                }
            }
            self.bytes_read += len as u64;
            if let Some(p) = &self.opts.progress {
                p.bytes_read.fetch_add(len as u64, Ordering::Relaxed);
            }
        }
        Ok((chunks, total))
    }
}

enum ReadFail {
    /// This file could not be read; carry on with the others.
    File(std::io::Error),
    /// The whole save cannot continue.
    Fatal(Error),
}
