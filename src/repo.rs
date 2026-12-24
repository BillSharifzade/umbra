//! The repository: configuration, keys, the pack index and metadata objects.
//!
//! Layout of a repository in storage:
//!
//! ```text
//! config                  plaintext header + the master key wrapped by the passphrase
//! packs/xx/<name>         packs of blobs (data chunks and directory trees)
//! snapshots/<id>          one sealed object per snapshot
//! tombstones/<id>         sealed record that a snapshot was removed on purpose
//! pending/<id>            a running save's claim on the packs it will reference
//! staging/<id>-<pack>     packs a running save has written but not yet committed
//! locks/<id>              a running prune
//! trash/<pack>            packs a prune has set aside before deleting
//! ```

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

use crate::blob::{self, Kind, MAX_TREE_BYTES};
use crate::chunker::ChunkParams;
use crate::codec::{Reader, Writer};
use crate::crypto::{self, KdfParams, Keys, Secret};
use crate::error::{Error, Result};
use crate::id::{Id, IdMap, IdSet};
use crate::model::{MAX_SNAPSHOT_BYTES, Snapshot, Time, Tree};
use crate::pack::{self, BlobEntry};
use crate::storage::Storage;

const CONFIG_MAGIC: &[u8; 8] = b"UMBRACFG";
const CONFIG_VERSION: u8 = 1;
const CONFIG_HEADER: usize = 8 + 1 + 16 + 12 + 16 + 12;
const CONFIG_LEN: usize = CONFIG_HEADER + crypto::NONCE_LEN + crypto::KEY_LEN + crypto::TAG_LEN;

#[derive(Debug, Clone, Copy)]
pub struct InitOptions {
    pub kdf: KdfParams,
    pub chunk: ChunkParams,
}

impl Default for InitOptions {
    fn default() -> Self {
        Self {
            kdf: KdfParams::default(),
            chunk: ChunkParams::standard(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub repo_id: [u8; 16],
    pub kdf: KdfParams,
    pub salt: [u8; 16],
    pub chunk: ChunkParams,
}

impl Config {
    fn header(&self) -> Vec<u8> {
        let mut h = Vec::with_capacity(CONFIG_HEADER);
        h.extend_from_slice(CONFIG_MAGIC);
        h.push(CONFIG_VERSION);
        h.extend_from_slice(&self.repo_id);
        for v in [self.kdf.memory_kib, self.kdf.iterations, self.kdf.lanes] {
            h.extend_from_slice(&v.to_le_bytes());
        }
        h.extend_from_slice(&self.salt);
        for v in [self.chunk.min, self.chunk.avg, self.chunk.max] {
            h.extend_from_slice(&v.to_le_bytes());
        }
        h
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != CONFIG_LEN || bytes.get(..8) != Some(CONFIG_MAGIC.as_slice()) {
            return Err(Error::corrupt("config is not an umbra repository config"));
        }
        let mut r = Reader::new(bytes);
        r.raw(8)?;
        if r.u8()? != CONFIG_VERSION {
            return Err(Error::corrupt("unsupported repository version"));
        }
        let repo_id = r.array()?;
        let mut u = || -> Result<u32> { Ok(u32::from_le_bytes(r.array()?)) };
        let kdf = KdfParams {
            memory_kib: u()?,
            iterations: u()?,
            lanes: u()?,
        };
        let salt = r.array()?;
        let chunk = ChunkParams {
            min: u32::from_le_bytes(r.array()?),
            avg: u32::from_le_bytes(r.array()?),
            max: u32::from_le_bytes(r.array()?),
        };
        kdf.validate()?;
        chunk.validate()?;
        Ok(Self {
            repo_id,
            kdf,
            salt,
            chunk,
        })
    }
}

/// An open repository. Holds the master key in memory until dropped.
#[derive(Debug)]
pub struct Repository {
    storage: Arc<dyn Storage>,
    master: Secret,
    keys: Keys,
    cfg: Config,
}

impl Repository {
    /// Create a repository. Fails if one already exists in `storage`.
    pub fn init(storage: Arc<dyn Storage>, passphrase: &[u8], opts: InitOptions) -> Result<Self> {
        opts.kdf.validate()?;
        opts.chunk.validate()?;
        if passphrase.is_empty() {
            return Err(Error::Usage("the passphrase must not be empty".into()));
        }
        if storage.size("config")?.is_some() {
            return Err(Error::Usage("a repository already exists here".into()));
        }
        let mut repo_id = [0u8; 16];
        let mut salt = [0u8; 16];
        crypto::fill_random(&mut repo_id)?;
        crypto::fill_random(&mut salt)?;
        let cfg = Config {
            repo_id,
            kdf: opts.kdf,
            salt,
            chunk: opts.chunk,
        };
        let master = crypto::random_secret()?;
        let repo = Self {
            keys: Keys::derive(&master),
            storage,
            master,
            cfg,
        };
        repo.write_config(passphrase)?;
        Ok(repo)
    }

    /// Unlock an existing repository.
    pub fn open(storage: Arc<dyn Storage>, passphrase: &[u8]) -> Result<Self> {
        let bytes = match storage.get("config") {
            Ok(b) => b,
            Err(Error::NotFound(_)) => {
                return Err(Error::Usage(
                    "no umbra repository here (config not found)".into(),
                ));
            }
            Err(e) => return Err(e),
        };
        let cfg = Config::parse(&bytes)?;
        let kek = crypto::derive_kek(passphrase, &cfg.salt, &cfg.kdf)?;
        let (header, sealed) = bytes.split_at(CONFIG_HEADER);
        let mut master = Zeroizing::new([0u8; crypto::KEY_LEN]);
        let mut plain = crypto::open(&kek, header, sealed).map_err(|_| Error::WrongPassphrase)?;
        if plain.len() != crypto::KEY_LEN {
            crypto::wipe(plain);
            return Err(Error::corrupt("wrapped key has the wrong length"));
        }
        master.copy_from_slice(&plain);
        zeroize::Zeroize::zeroize(&mut plain);
        Ok(Self {
            keys: Keys::derive(&master),
            storage,
            master,
            cfg,
        })
    }

    fn write_config(&self, passphrase: &[u8]) -> Result<()> {
        let kek = crypto::derive_kek(passphrase, &self.cfg.salt, &self.cfg.kdf)?;
        let header = self.cfg.header();
        let sealed = crypto::seal(&kek, &header, &self.master[..])?;
        let mut out = header;
        out.extend_from_slice(&sealed);
        self.storage.put("config", &out)
    }

    /// Re-wrap the master key under a new passphrase. Nothing else in the
    /// repository is touched: no data is re-encrypted. Replaces the config
    /// atomically, so a crash leaves the old or the new passphrase working.
    pub fn change_passphrase(
        &mut self,
        new_passphrase: &[u8],
        kdf: Option<KdfParams>,
    ) -> Result<()> {
        if new_passphrase.is_empty() {
            return Err(Error::Usage("the passphrase must not be empty".into()));
        }
        let mut next = self.cfg;
        if let Some(k) = kdf {
            k.validate()?;
            next.kdf = k;
        }
        crypto::fill_random(&mut next.salt)?;
        let old = std::mem::replace(&mut self.cfg, next);
        if let Err(e) = self.write_config(new_passphrase) {
            self.cfg = old;
            return Err(e);
        }
        Ok(())
    }

    pub fn storage(&self) -> &Arc<dyn Storage> {
        &self.storage
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    // ---- metadata objects ------------------------------------------------

    pub(crate) fn meta_path(dir: &str, id: &Id) -> String {
        format!("{dir}/{}", id.hex())
    }

    pub(crate) fn put_meta(&self, dir: &str, kind: &str, id: &Id, plain: &[u8]) -> Result<()> {
        let sealed = crypto::seal(&self.keys.meta, &crypto::ad(kind, &id.0), plain)?;
        self.storage.put(&Self::meta_path(dir, id), &sealed)
    }

    pub(crate) fn get_meta(&self, dir: &str, kind: &str, id: &Id, limit: usize) -> Result<Vec<u8>> {
        let path = Self::meta_path(dir, id);
        let sealed = self.storage.get(&path)?;
        self.open_meta(kind, id, &sealed, limit)
            .map_err(|e| match e {
                Error::Corrupt(m) => Error::corrupt(format!("{path}: {m}")),
                other => other,
            })
    }

    pub(crate) fn open_meta(
        &self,
        kind: &str,
        id: &Id,
        sealed: &[u8],
        limit: usize,
    ) -> Result<Vec<u8>> {
        if sealed.len() > limit + crypto::SEAL_OVERHEAD {
            return Err(Error::Limit(format!(
                "{kind} object larger than {limit} bytes"
            )));
        }
        crypto::open(&self.keys.meta, &crypto::ad(kind, &id.0), sealed)
    }

    /// Ids of the objects directly under `dir/`, with sizes. Names that are
    /// not 64 hex digits are returned separately.
    pub(crate) fn list_ids(&self, dir: &str) -> Result<(Vec<(Id, u64)>, Vec<String>)> {
        let mut ok = Vec::new();
        let mut odd = Vec::new();
        for e in self.storage.list(&format!("{dir}/"))? {
            match e
                .name
                .strip_prefix(dir)
                .and_then(|r| r.strip_prefix('/'))
                .and_then(Id::from_hex)
            {
                Some(id) => ok.push((id, e.size)),
                None => odd.push(e.name),
            }
        }
        Ok((ok, odd))
    }

    // ---- snapshots -------------------------------------------------------

    pub fn write_snapshot(&self, snap: &Snapshot) -> Result<Id> {
        let id = Id::random()?;
        self.put_meta("snapshots", "snapshot", &id, &snap.encode())?;
        Ok(id)
    }

    pub fn load_snapshots(&self) -> Result<SnapshotSet> {
        let (ids, odd) = self.list_ids("snapshots")?;
        let mut items = Vec::new();
        let mut bad: Vec<(String, Error)> = odd
            .into_iter()
            .map(|n| (n.clone(), Error::corrupt(format!("unexpected object {n}"))))
            .collect();
        for (id, _) in ids {
            match self
                .get_meta("snapshots", "snapshot", &id, MAX_SNAPSHOT_BYTES)
                .and_then(|p| Snapshot::decode(&p))
            {
                Ok(snap) => items.push(SnapshotRecord { id, snap }),
                Err(Error::NotFound(_)) => {} // removed between list and read
                Err(e) => bad.push((format!("snapshots/{}", id.hex()), e)),
            }
        }
        items.sort_by_key(|a| (a.snap.time, a.id));
        let (tombs, _) = self.list_ids("tombstones")?;
        let tombstones = tombs.into_iter().map(|(id, _)| id).collect();
        Ok(SnapshotSet {
            items,
            bad,
            tombstones,
        })
    }

    pub fn read_tree(&self, index: &Index, id: &Id) -> Result<Tree> {
        Tree::decode(&self.read_blob(index, Kind::Tree, id)?)
    }

    // ---- blobs -----------------------------------------------------------

    pub fn blob_limit(&self, kind: Kind) -> usize {
        match kind {
            Kind::Data => self.cfg.chunk.max as usize,
            Kind::Tree => MAX_TREE_BYTES,
        }
    }

    pub fn read_blob(&self, index: &Index, kind: Kind, id: &Id) -> Result<Vec<u8>> {
        let loc = index
            .get(id)
            .filter(|l| l.kind == kind)
            .ok_or_else(|| Error::NotFound(format!("{kind:?} blob {}", id.short(12))))?;
        let pack = index.pack(loc.pack);
        let path = pack.path();
        let sealed = self
            .storage
            .get_range(&path, u64::from(loc.offset), u64::from(loc.len))?;
        blob::open_blob(&self.keys, kind, id, &sealed, self.blob_limit(kind)).map_err(|e| match e {
            Error::Corrupt(m) => Error::corrupt(format!(
                "{} blob {} in pack {}: {m}",
                kind_name(kind),
                id.short(12),
                pack.name.short(12)
            )),
            other => other,
        })
    }

    /// Read every pack header. A pack that cannot be read is reported in
    /// [`Index::damaged`] and left out; it does not stop the others.
    pub fn load_index(&self) -> Result<Index> {
        // Packs set aside by an interrupted prune are still readable; they
        // sort after the real packs so the real ones win.
        let mut listing = self.storage.list("packs/")?;
        let trashed_from = listing.len();
        listing.extend(self.storage.list("trash/")?);
        let n = listing.len();
        let slots: Mutex<Vec<Option<std::result::Result<PackInfo, Error>>>> =
            Mutex::new((0..n).map(|_| None).collect());
        let next = AtomicUsize::new(0);
        let workers = n.clamp(1, 8);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(e) = listing.get(i) else { break };
                        let trashed = i >= trashed_from;
                        let name = if trashed {
                            pack::parse_trash_path(&e.name)
                        } else {
                            pack::parse_pack_path(&e.name)
                        };
                        let r = name
                            .ok_or_else(|| Error::corrupt(format!("unexpected object {}", e.name)))
                            .and_then(|name| {
                                let entries =
                                    pack::read_header(&*self.storage, &self.keys, &e.name, e.size)?;
                                Ok(PackInfo {
                                    name,
                                    size: e.size,
                                    entries,
                                    trashed,
                                })
                            });
                        if let Ok(mut g) = slots.lock()
                            && let Some(slot) = g.get_mut(i)
                        {
                            *slot = Some(r);
                        }
                    }
                });
            }
        });
        let slots = slots
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut packs = Vec::new();
        let mut damaged = Vec::new();
        for (e, slot) in listing.iter().zip(slots) {
            match slot {
                Some(Ok(p)) => packs.push(p),
                Some(Err(Error::NotFound(_))) => {} // removed between list and read
                Some(Err(err)) => damaged.push((e.name.clone(), err)),
                None => damaged.push((e.name.clone(), Error::Injected)),
            }
        }
        Ok(Index::new(packs, damaged))
    }

    // ---- claims, tombstones, locks ---------------------------------------

    pub(crate) fn write_claim(&self, sid: &Id, time: Time, packs: &[Id]) -> Result<()> {
        let mut w = Writer::new();
        w.svarint(time.secs);
        w.varint(packs.len() as u64);
        for p in packs {
            w.raw(&p.0);
        }
        self.put_meta("pending", "claim", sid, &w.finish())
    }

    /// Every save that has announced packs it depends on.
    pub(crate) fn read_claims(&self) -> Result<Vec<Claim>> {
        let (ids, _) = self.list_ids("pending")?;
        let mut out = Vec::new();
        for (sid, _) in ids {
            let plain = match self.get_meta("pending", "claim", &sid, 64 * 1024 * 1024) {
                Ok(p) => p,
                Err(Error::NotFound(_)) => continue,
                // A claim we cannot read must be treated as protecting
                // everything; surface the failure so the caller refuses to delete.
                Err(e) => return Err(e),
            };
            let mut r = Reader::new(&plain);
            let secs = r.svarint()?;
            let n = r.count(32)?;
            let mut packs = Vec::with_capacity(n);
            for _ in 0..n {
                packs.push(Id(r.array()?));
            }
            r.finish()?;
            out.push(Claim {
                sid,
                time: Time { secs, nanos: 0 },
                packs,
            });
        }
        Ok(out)
    }

    pub(crate) fn write_tombstone(&self, snapshot: &Id, time: Time) -> Result<()> {
        let mut w = Writer::new();
        w.svarint(time.secs);
        self.put_meta("tombstones", "tombstone", snapshot, &w.finish())
    }

    pub(crate) fn tombstone_valid(&self, snapshot: &Id) -> bool {
        self.get_meta("tombstones", "tombstone", snapshot, 64)
            .is_ok()
    }
}

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Data => "data",
        Kind::Tree => "tree",
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Claim {
    pub sid: Id,
    pub time: Time,
    pub packs: Vec<Id>,
}

#[derive(Debug, Clone)]
pub struct SnapshotRecord {
    pub id: Id,
    pub snap: Snapshot,
}

#[derive(Debug)]
pub struct SnapshotSet {
    /// Readable snapshots, oldest first.
    pub items: Vec<SnapshotRecord>,
    /// Snapshot objects that failed authentication or did not parse.
    pub bad: Vec<(String, Error)>,
    pub tombstones: IdSet,
}

impl SnapshotSet {
    /// `latest`, or a unique prefix (at least 4 hex digits) of a snapshot id.
    pub fn resolve(&self, spec: &str) -> Result<&SnapshotRecord> {
        if spec == "latest" {
            return self
                .items
                .last()
                .ok_or_else(|| Error::Usage("the repository has no snapshots".into()));
        }
        if spec.len() < 4 || !spec.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Usage(format!(
                "{spec:?} is not a snapshot id (use 4 or more hex digits, or `latest`)"
            )));
        }
        let spec = spec.to_ascii_lowercase();
        let mut hits = self.items.iter().filter(|r| r.id.hex().starts_with(&spec));
        match (hits.next(), hits.next()) {
            (Some(r), None) => Ok(r),
            (None, _) => Err(Error::Usage(format!("no snapshot matches {spec}"))),
            _ => Err(Error::Usage(format!(
                "{spec} matches more than one snapshot"
            ))),
        }
    }

    /// Snapshots that no other snapshot names as a predecessor.
    pub fn leaves(&self) -> Vec<Id> {
        let named: IdSet = self
            .items
            .iter()
            .flat_map(|r| r.snap.prev.iter().copied())
            .collect();
        self.items
            .iter()
            .map(|r| r.id)
            .filter(|id| !named.contains(id))
            .collect()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Loc {
    pub pack: u32,
    pub trashed: bool,
    pub offset: u32,
    pub len: u32,
    pub kind: Kind,
}

#[derive(Debug)]
pub struct PackInfo {
    pub name: Id,
    pub size: u64,
    pub entries: Vec<BlobEntry>,
    /// Set aside in `trash/` by a prune that has not finished.
    pub trashed: bool,
}

impl PackInfo {
    pub fn path(&self) -> String {
        if self.trashed {
            pack::trash_path(&self.name)
        } else {
            pack::pack_path(&self.name)
        }
    }
}

/// Where every blob is. Built from pack headers; never stored.
#[derive(Debug)]
pub struct Index {
    pub packs: Vec<PackInfo>,
    map: IdMap<Loc>,
    /// Packs that could not be read, with the reason.
    pub damaged: Vec<(String, Error)>,
}

impl Index {
    pub fn new(packs: Vec<PackInfo>, damaged: Vec<(String, Error)>) -> Self {
        let mut map = IdMap::default();
        map.reserve(packs.iter().map(|p| p.entries.len()).sum());
        for (i, p) in packs.iter().enumerate() {
            for e in &p.entries {
                map.entry(e.id).or_insert(Loc {
                    pack: i as u32,
                    trashed: p.trashed,
                    offset: e.offset,
                    len: e.len,
                    kind: e.kind,
                });
            }
        }
        Self {
            packs,
            map,
            damaged,
        }
    }

    pub fn get(&self, id: &Id) -> Option<Loc> {
        self.map.get(id).copied()
    }

    /// Is the blob in a pack that is not set aside for deletion? Writers
    /// may rely on such blobs; readers may use any copy ([`Index::get`]).
    pub fn contains(&self, id: &Id) -> bool {
        self.map.get(id).is_some_and(|l| !l.trashed)
    }

    pub fn blob_count(&self) -> usize {
        self.map.len()
    }

    #[allow(clippy::indexing_slicing)]
    pub fn pack(&self, i: u32) -> &PackInfo {
        // `pack` values come only from `new`, which indexes `packs`.
        &self.packs[i as usize]
    }

    /// The pack that holds the blob, unless it is only in the trash.
    pub fn pack_of(&self, id: &Id) -> Option<Id> {
        self.get(id)
            .filter(|l| !l.trashed)
            .map(|l| self.pack(l.pack).name)
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use crate::storage::MemoryStorage;

    pub(crate) fn fast_kdf() -> KdfParams {
        KdfParams {
            memory_kib: 64,
            iterations: 1,
            lanes: 1,
        }
    }

    pub(crate) fn small_opts() -> InitOptions {
        InitOptions {
            kdf: fast_kdf(),
            chunk: ChunkParams {
                min: 256,
                avg: 1024,
                max: 4096,
            },
        }
    }

    pub(crate) fn new_repo() -> (Repository, MemoryStorage) {
        let st = MemoryStorage::new();
        let repo = Repository::init(Arc::new(st.clone()), b"pw", small_opts()).unwrap();
        (repo, st)
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use crate::storage::MemoryStorage;

    #[test]
    fn init_open_wrong_passphrase() {
        let (repo, st) = new_repo();
        let id = repo.config().repo_id;
        let again = Repository::open(Arc::new(st.clone()), b"pw").unwrap();
        assert_eq!(again.config().repo_id, id);
        assert!(matches!(
            Repository::open(Arc::new(st.clone()), b"nope"),
            Err(Error::WrongPassphrase)
        ));
        assert!(matches!(
            Repository::open(Arc::new(st.clone()), b""),
            Err(Error::WrongPassphrase)
        ));
        assert!(Repository::init(Arc::new(st.clone()), b"x", small_opts()).is_err());
        assert!(matches!(
            Repository::open(Arc::new(MemoryStorage::new()), b"pw"),
            Err(Error::Usage(_))
        ));
    }

    #[test]
    fn config_tampering_is_caught() {
        let (_repo, st) = new_repo();
        let good = st.get("config").unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            st.put("config", &bad).unwrap();
            assert!(
                Repository::open(Arc::new(st.clone()), b"pw").is_err(),
                "byte {i}"
            );
        }
        st.put("config", &good[..good.len() - 1]).unwrap();
        assert!(Repository::open(Arc::new(st.clone()), b"pw").is_err());
    }

    #[test]
    fn hostile_kdf_parameters_are_refused_before_any_work() {
        let (_repo, st) = new_repo();
        let mut cfg = st.get("config").unwrap();
        cfg[25..29].copy_from_slice(&u32::MAX.to_le_bytes());
        st.put("config", &cfg).unwrap();
        let err = Repository::open(Arc::new(st), b"pw").unwrap_err();
        assert!(matches!(err, Error::Limit(_)), "{err}");
    }

    #[test]
    fn passphrase_change_keeps_the_key_and_replaces_only_config() {
        let (mut repo, st) = new_repo();
        let before_key = *repo.master;
        let other = Id([8; 32]);
        st.put("packs/aa/keep", b"untouched").unwrap();
        repo.put_meta("snapshots", "snapshot", &other, b"payload")
            .unwrap();
        let objects_before = st.snapshot();
        repo.change_passphrase(b"new one", None).unwrap();
        let mut objects_after = st.snapshot();
        let new_cfg = objects_after.remove("config").unwrap();
        let mut objects_before = objects_before;
        let old_cfg = objects_before.remove("config").unwrap();
        assert_ne!(new_cfg, old_cfg);
        assert_eq!(objects_before, objects_after);
        assert!(matches!(
            Repository::open(Arc::new(st.clone()), b"pw"),
            Err(Error::WrongPassphrase)
        ));
        let reopened = Repository::open(Arc::new(st), b"new one").unwrap();
        assert_eq!(*reopened.master, before_key);
        assert_eq!(
            reopened
                .get_meta("snapshots", "snapshot", &other, 100)
                .unwrap(),
            b"payload"
        );
    }

    #[test]
    fn metadata_is_bound_to_its_type_and_name() {
        let (repo, st) = new_repo();
        let a = Id([1; 32]);
        let b = Id([2; 32]);
        repo.put_meta("snapshots", "snapshot", &a, b"x").unwrap();
        let sealed = st.get(&Repository::meta_path("snapshots", &a)).unwrap();
        st.put(&Repository::meta_path("snapshots", &b), &sealed)
            .unwrap();
        assert!(repo.get_meta("snapshots", "snapshot", &b, 100).is_err());
        st.put(&Repository::meta_path("tombstones", &a), &sealed)
            .unwrap();
        assert!(repo.get_meta("tombstones", "tombstone", &a, 100).is_err());
    }

    #[test]
    fn snapshot_resolution() {
        let (repo, _st) = new_repo();
        let mk = |secs| Snapshot {
            time: Time { secs, nanos: 0 },
            host: vec![],
            path: b"/".to_vec(),
            root: Id([0; 32]),
            prev: vec![],
            stats: crate::model::Stats::default(),
        };
        let a = repo.write_snapshot(&mk(10)).unwrap();
        let b = repo.write_snapshot(&mk(20)).unwrap();
        let set = repo.load_snapshots().unwrap();
        assert_eq!(set.items.len(), 2);
        assert_eq!(set.resolve("latest").unwrap().id, b);
        assert_eq!(set.resolve(&a.short(8)).unwrap().id, a);
        assert!(set.resolve("zz").is_err());
        assert!(set.resolve("0000").is_err());
        assert_eq!(set.leaves().len(), 2);
    }
}
