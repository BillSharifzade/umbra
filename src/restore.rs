//! `restore`: rebuild a tree from a snapshot, treating the repository as
//! hostile.
//!
//! * Every name is checked as a single path component. Duplicates are
//!   impossible: the tree decoder rejects them.
//! * Nothing is created by path. The destination is opened once and every
//!   file, directory and link is made relative to a directory descriptor with
//!   `O_NOFOLLOW | O_EXCL`, so no symlink (planted by a concurrent local
//!   process, or stored in the snapshot) can redirect a write.
//! * Decompression is capped per blob, file sizes must equal the sum of their
//!   chunks, and `--max-bytes` caps the total.
//! * Setuid and setgid bits are never restored.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, Mode, OFlags, Timespec, Timestamps, UTIME_OMIT};

use crate::blob::Kind;
use crate::error::{Error, IoContext, Result};
use crate::id::Id;
use crate::model::{ChunkRef, Content, Entry, MAX_DEPTH, Time, check_entry_name};
use crate::repo::{Index, Repository};

#[derive(Debug, Clone, Default)]
pub struct RestoreOptions {
    /// Restore only this path inside the snapshot (components joined by `/`).
    pub only: Option<String>,
    /// Stop with an error once this many bytes have been written.
    pub max_bytes: Option<u64>,
    /// Decryption threads per file. Zero picks a default.
    pub threads: usize,
}

#[derive(Debug, Default)]
pub struct RestoreReport {
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub bytes: u64,
    /// Files or directories that could not be restored, with the reason.
    /// Everything else was restored.
    pub errors: Vec<String>,
    pub elapsed: Duration,
}

struct Ctx<'a> {
    repo: &'a Repository,
    index: &'a Index,
    opts: &'a RestoreOptions,
    threads: usize,
    report: RestoreReport,
    budget_exhausted: bool,
}

fn os(e: rustix::io::Errno) -> std::io::Error {
    e.into()
}

fn ts(t: Time) -> Timespec {
    Timespec {
        tv_sec: t.secs,
        tv_nsec: i64::from(t.nanos),
    }
}

fn safe_mode(mode: u32) -> Mode {
    Mode::from_raw_mode((mode & 0o1777) as rustix::fs::RawMode)
}

fn set_times<Fd: AsFd>(fd: Fd, t: Time) -> std::io::Result<()> {
    let omit = Timespec {
        tv_sec: 0,
        tv_nsec: UTIME_OMIT,
    };
    rustix::fs::futimens(
        fd,
        &Timestamps {
            last_access: omit,
            last_modification: ts(t),
        },
    )
    .map_err(os)
}

pub fn restore(
    repo: &Repository,
    root_tree: &Id,
    dest: &Path,
    opts: &RestoreOptions,
) -> Result<RestoreReport> {
    let started = Instant::now();
    let index = repo.load_index()?;
    let mut tree_id = *root_tree;
    let mut single: Option<Entry> = None;
    if let Some(only) = &opts.only {
        for (i, comp) in only.split('/').filter(|c| !c.is_empty()).enumerate() {
            check_entry_name(comp.as_bytes())
                .map_err(|_| Error::Usage(format!("bad path component {comp:?}")))?;
            if i >= MAX_DEPTH {
                return Err(Error::Limit("path too deep".into()));
            }
            if single.is_some() {
                return Err(Error::Usage(format!(
                    "{only:?}: a file has no entries below it"
                )));
            }
            let tree = repo.read_tree(&index, &tree_id)?;
            let entry = tree
                .entries
                .into_iter()
                .find(|e| e.name == comp.as_bytes())
                .ok_or_else(|| Error::Usage(format!("{only:?} is not in this snapshot")))?;
            match &entry.content {
                Content::Dir { tree } => tree_id = *tree,
                _ => single = Some(entry),
            }
        }
    }

    prepare_dest(dest)?;
    let dirfd = rustix::fs::open(
        dest,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| Error::io(format!("opening {}", dest.display()), os(e)))?;

    let threads = if opts.threads == 0 {
        std::thread::available_parallelism()
            .map_or(2, usize::from)
            .clamp(1, 4)
    } else {
        opts.threads
    };
    let mut cx = Ctx {
        repo,
        index: &index,
        opts,
        threads,
        report: RestoreReport::default(),
        budget_exhausted: false,
    };
    if let Some(entry) = single {
        cx.entry(&dirfd, &entry, "", 0);
    } else {
        cx.dir(&dirfd, &tree_id, "", 0);
    }
    cx.report.elapsed = started.elapsed();
    Ok(cx.report)
}

/// The destination must not exist, or be an empty real directory.
fn prepare_dest(dest: &Path) -> Result<()> {
    match std::fs::symlink_metadata(dest) {
        Ok(m) if m.file_type().is_dir() => {
            let mut rd = std::fs::read_dir(dest).ctx(|| format!("reading {}", dest.display()))?;
            if rd.next().is_some() {
                return Err(Error::Usage(format!("{} is not empty", dest.display())));
            }
            Ok(())
        }
        Ok(_) => Err(Error::Usage(format!(
            "{} exists and is not an empty directory",
            dest.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dest).ctx(|| format!("creating {}", dest.display()))
        }
        Err(e) => Err(Error::io(format!("reading {}", dest.display()), e)),
    }
}

impl Ctx<'_> {
    fn fail(&mut self, path: &str, e: impl std::fmt::Display) {
        self.report.errors.push(format!("{path}: {e}"));
    }

    fn dir(&mut self, dirfd: &OwnedFd, tree: &Id, rel: &str, depth: usize) {
        if depth >= MAX_DEPTH {
            self.fail(rel, "nested too deeply");
            return;
        }
        let tree = match self.repo.read_tree(self.index, tree) {
            Ok(t) => t,
            Err(e) => {
                self.fail(if rel.is_empty() { "." } else { rel }, e);
                return;
            }
        };
        for entry in &tree.entries {
            if self.budget_exhausted {
                return;
            }
            self.entry(dirfd, entry, rel, depth);
        }
    }

    fn entry(&mut self, dirfd: &OwnedFd, entry: &Entry, rel: &str, depth: usize) {
        let name = &entry.name;
        let shown = format!("{rel}{}", String::from_utf8_lossy(name));
        if let Err(e) = check_entry_name(name) {
            self.fail(&shown, e);
            return;
        }
        let name_c = std::ffi::OsStr::from_bytes(name);
        match &entry.content {
            Content::Dir { tree } => {
                if let Err(e) = rustix::fs::mkdirat(dirfd, name_c, Mode::from_raw_mode(0o700)) {
                    self.fail(&shown, os(e));
                    return;
                }
                let sub = match rustix::fs::openat(
                    dirfd,
                    name_c,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(e) => {
                        self.fail(&shown, os(e));
                        return;
                    }
                };
                self.dir(&sub, tree, &format!("{shown}/"), depth + 1);
                // Directories are finished last: their mode may forbid writing
                // and writing into them changed their mtime.
                let fin = rustix::fs::fchmod(&sub, safe_mode(entry.mode))
                    .map_err(os)
                    .and_then(|()| set_times(&sub, entry.mtime));
                match fin {
                    Ok(()) => self.report.dirs += 1,
                    Err(e) => self.fail(&shown, e),
                }
            }
            Content::Symlink { target } => {
                let t = std::ffi::OsStr::from_bytes(target);
                if let Err(e) = rustix::fs::symlinkat(t, dirfd, name_c) {
                    self.fail(&shown, os(e));
                    return;
                }
                let omit = Timespec {
                    tv_sec: 0,
                    tv_nsec: UTIME_OMIT,
                };
                let _ = rustix::fs::utimensat(
                    dirfd,
                    name_c,
                    &Timestamps {
                        last_access: omit,
                        last_modification: ts(entry.mtime),
                    },
                    AtFlags::SYMLINK_NOFOLLOW,
                );
                self.report.symlinks += 1;
            }
            Content::File { size, chunks } => {
                if let Some(max) = self.opts.max_bytes
                    && self.report.bytes.saturating_add(*size) > max
                {
                    self.budget_exhausted = true;
                    self.fail(
                        &shown,
                        Error::Limit(format!("restore would exceed --max-bytes {max}")),
                    );
                    return;
                }
                match self.file(dirfd, name_c, entry, *size, chunks) {
                    Ok(()) => {
                        self.report.files += 1;
                        self.report.bytes += size;
                    }
                    Err(e) => {
                        // Never leave a short file that looks whole.
                        let _ = rustix::fs::unlinkat(dirfd, name_c, AtFlags::empty());
                        self.fail(&shown, e);
                    }
                }
            }
        }
    }

    fn file(
        &self,
        dirfd: &OwnedFd,
        name: &std::ffi::OsStr,
        entry: &Entry,
        size: u64,
        chunks: &[ChunkRef],
    ) -> Result<()> {
        let fd = rustix::fs::openat(
            dirfd,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| Error::io("creating file", os(e)))?;
        let mut file = File::from(fd);
        let batch = self.threads * 2;
        for group in chunks.chunks(batch.max(1)) {
            let blobs = self.fetch(group);
            for (c, blob) in group.iter().zip(blobs) {
                let data = blob?;
                if data.len() != c.len as usize {
                    return Err(Error::corrupt(
                        "chunk length differs from the directory entry",
                    ));
                }
                if data.len() >= 4096 && data.iter().all(|&b| b == 0) {
                    file.seek(SeekFrom::Current(i64::from(c.len)))
                        .ctx(|| "seeking".to_string())?;
                } else {
                    file.write_all(&data).ctx(|| "writing".to_string())?;
                }
            }
        }
        file.set_len(size).ctx(|| "sizing file".to_string())?;
        rustix::fs::fchmod(&file, safe_mode(entry.mode))
            .map_err(|e| Error::io("setting mode", os(e)))?;
        set_times(&file, entry.mtime).ctx(|| "setting times".to_string())?;
        Ok(())
    }

    /// Fetch and open a handful of chunks, in parallel when there are several.
    fn fetch(&self, group: &[ChunkRef]) -> Vec<Result<Vec<u8>>> {
        let get = |c: &ChunkRef| self.repo.read_blob(self.index, Kind::Data, &c.id);
        if group.len() < 2 || self.threads < 2 {
            return group.iter().map(get).collect();
        }
        let slots: Mutex<Vec<Option<Result<Vec<u8>>>>> =
            Mutex::new((0..group.len()).map(|_| None).collect());
        let next = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..self.threads.min(group.len()) {
                s.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(c) = group.get(i) else { break };
                        let r = get(c);
                        if let Ok(mut g) = slots.lock()
                            && let Some(slot) = g.get_mut(i)
                        {
                            *slot = Some(r);
                        }
                    }
                });
            }
        });
        slots
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .into_iter()
            .map(|s| s.unwrap_or_else(|| Err(Error::Conflict("decryption worker failed".into()))))
            .collect()
    }
}
