use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use super::{Entry, Storage, check_name, check_prefix};
use crate::error::{Error, IoContext, Result};

/// Objects as files under a directory. `put` writes a hidden temporary file,
/// syncs it, renames it into place and syncs the directory, so a crash leaves
/// either the old object or the new one.
#[derive(Debug, Clone)]
pub struct LocalStorage {
    root: PathBuf,
    sync: bool,
}

const MAX_LIST_DEPTH: usize = 4;

impl LocalStorage {
    /// Use `root`, creating it if needed.
    pub fn create(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        let this = Self { root, sync: true };
        this.create_dirs(&this.root)?;
        Ok(this)
    }

    /// Use an existing directory.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        if !root.is_dir() {
            return Err(Error::Usage(format!(
                "{} is not a directory",
                root.display()
            )));
        }
        Ok(Self { root, sync: true })
    }

    /// Skip fsync. Only for benchmarks that want to separate CPU from disk.
    #[must_use]
    pub fn without_sync(mut self) -> Self {
        self.sync = false;
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path(&self, name: &str) -> Result<PathBuf> {
        check_name(name)?;
        Ok(self.root.join(name))
    }

    /// Like `create_dir_all`, but makes every new directory durable: the
    /// parent of each directory that had to be created is synced, so a power
    /// cut cannot lose a directory (and the objects in it) after the call has
    /// returned.
    fn create_dirs(&self, dir: &Path) -> Result<()> {
        let mut missing = Vec::new();
        let mut at = Some(dir);
        while let Some(d) = at {
            if d.as_os_str().is_empty() || d.exists() {
                break;
            }
            missing.push(d);
            at = d.parent();
        }
        for d in missing.into_iter().rev() {
            match fs::create_dir(d) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(Error::io(format!("creating {}", d.display()), e)),
            }
            let parent = match d.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            self.sync_dir(parent)?;
        }
        Ok(())
    }

    fn sync_dir(&self, dir: &Path) -> Result<()> {
        if self.sync {
            File::open(dir)
                .and_then(|d| d.sync_all())
                .ctx(|| format!("syncing {}", dir.display()))?;
        }
        Ok(())
    }

    fn walk(dir: &Path, rel: &str, depth: usize, out: &mut Vec<Entry>) -> Result<()> {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(Error::io(format!("listing {}", dir.display()), e)),
        };
        for item in rd {
            let item = item.ctx(|| format!("listing {}", dir.display()))?;
            let Ok(file_name) = item.file_name().into_string() else {
                continue;
            };
            if file_name.starts_with('.') {
                continue;
            }
            let name = format!("{rel}{file_name}");
            let Ok(meta) = item.metadata() else { continue };
            if meta.is_dir() {
                if depth < MAX_LIST_DEPTH {
                    Self::walk(&item.path(), &format!("{name}/"), depth + 1, out)?;
                }
            } else if meta.is_file() && check_name(&name).is_ok() {
                out.push(Entry {
                    name,
                    size: meta.len(),
                });
            }
        }
        Ok(())
    }
}

impl Storage for LocalStorage {
    fn get(&self, name: &str) -> Result<Vec<u8>> {
        let p = self.path(name)?;
        fs::read(&p).map_err(|e| map_err(name, e))
    }

    fn get_range(&self, name: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        let p = self.path(name)?;
        let mut f = File::open(&p).map_err(|e| map_err(name, e))?;
        let size = f.metadata().ctx(|| format!("reading {name}"))?.len();
        if offset.checked_add(len).is_none_or(|end| end > size) {
            return Err(Error::corrupt(format!("{name}: range outside object")));
        }
        f.seek(SeekFrom::Start(offset))
            .ctx(|| format!("reading {name}"))?;
        let mut buf =
            vec![0u8; usize::try_from(len).map_err(|_| Error::Limit("range too large".into()))?];
        f.read_exact(&mut buf).ctx(|| format!("reading {name}"))?;
        Ok(buf)
    }

    fn put(&self, name: &str, data: &[u8]) -> Result<()> {
        let dest = self.path(name)?;
        let dir = dest
            .parent()
            .ok_or_else(|| Error::Usage("object has no parent".into()))?;
        self.create_dirs(dir)?;
        let mut tag = [0u8; 8];
        crate::crypto::fill_random(&mut tag)?;
        let tmp = dir.join(format!(".tmp-{}", crate::id::hex(&tag)));
        let write = || -> std::io::Result<()> {
            let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(data)?;
            if self.sync {
                f.sync_all()?;
            }
            fs::rename(&tmp, &dest)
        };
        if let Err(e) = write() {
            let _ = fs::remove_file(&tmp);
            return Err(Error::io(format!("writing {name}"), e));
        }
        self.sync_dir(dir)
    }

    fn rename(&self, from: &str, to: &str) -> Result<()> {
        let (a, b) = (self.path(from)?, self.path(to)?);
        if let Some(dir) = b.parent() {
            self.create_dirs(dir)?;
        }
        fs::rename(&a, &b).map_err(|e| map_err(from, e))?;
        if let Some(dir) = b.parent() {
            self.sync_dir(dir)?;
        }
        if let Some(dir) = a.parent() {
            self.sync_dir(dir)?;
        }
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<()> {
        let p = self.path(name)?;
        match fs::remove_file(&p) {
            Ok(()) => {
                if let Some(dir) = p.parent() {
                    self.sync_dir(dir)?;
                }
                Ok(())
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::io(format!("deleting {name}"), e)),
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<Entry>> {
        check_prefix(prefix)?;
        let mut out = Vec::new();
        Self::walk(&self.root.join(prefix), prefix, 0, &mut out)?;
        out.sort();
        Ok(out)
    }

    fn size(&self, name: &str) -> Result<Option<u64>> {
        let p = self.path(name)?;
        match fs::metadata(&p) {
            Ok(m) if m.is_file() => Ok(Some(m.len())),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::io(format!("stat {name}"), e)),
        }
    }
}

fn map_err(name: &str, e: std::io::Error) -> Error {
    if e.kind() == ErrorKind::NotFound {
        Error::NotFound(name.to_string())
    } else {
        Error::io(format!("reading {name}"), e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_list_rename_delete() {
        let dir = tempfile::tempdir().unwrap();
        let s = LocalStorage::create(dir.path().join("repo")).unwrap();
        s.put("a/b/one", b"hello world").unwrap();
        s.put("a/two", b"x").unwrap();
        s.put("other", b"y").unwrap();
        assert_eq!(s.get("a/b/one").unwrap(), b"hello world");
        assert_eq!(s.get_range("a/b/one", 6, 5).unwrap(), b"world");
        assert!(s.get_range("a/b/one", 6, 6).is_err());
        assert!(s.get_range("a/b/one", u64::MAX, 2).is_err());
        let names: Vec<_> = s.list("a/").unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["a/b/one", "a/two"]);
        s.rename("a/two", "c/two").unwrap();
        assert_eq!(s.size("c/two").unwrap(), Some(1));
        assert_eq!(s.size("a/two").unwrap(), None);
        s.delete("c/two").unwrap();
        s.delete("c/two").unwrap();
        assert!(matches!(s.get("c/two"), Err(Error::NotFound(_))));
        s.put("a/b/one", b"replaced").unwrap();
        assert_eq!(s.get("a/b/one").unwrap(), b"replaced");
    }

    #[test]
    fn rejects_traversal_and_hides_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let s = LocalStorage::create(dir.path().join("repo")).unwrap();
        assert!(s.put("../escape", b"x").is_err());
        assert!(s.get("a/../../escape").is_err());
        assert!(s.list("../").is_err());
        fs::create_dir_all(s.root().join("t")).unwrap();
        fs::write(s.root().join("t/.tmp-123"), b"junk").unwrap();
        assert_eq!(s.list("t/").unwrap(), []);
    }

    #[test]
    fn new_directories_are_created_below_missing_parents() {
        let dir = tempfile::tempdir().unwrap();
        let s = LocalStorage::create(dir.path().join("a/b/repo")).unwrap();
        s.put("packs/ab/object", b"x").unwrap();
        s.rename("packs/ab/object", "trash/cd/object").unwrap();
        assert_eq!(s.get("trash/cd/object").unwrap(), b"x");
        // Creating over an existing tree is fine too.
        LocalStorage::create(dir.path().join("a/b/repo")).unwrap();
    }

    #[test]
    fn symlinked_entries_are_not_listed() {
        let dir = tempfile::tempdir().unwrap();
        let s = LocalStorage::create(dir.path().join("repo")).unwrap();
        s.put("d/real", b"x").unwrap();
        std::os::unix::fs::symlink("/etc/hostname", s.root().join("d/link")).unwrap();
        let names: Vec<_> = s.list("d/").unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["d/real"]);
    }
}
