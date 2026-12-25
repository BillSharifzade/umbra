//! `prune`: forget snapshots, then reclaim what nothing needs any more.
//!
//! The dangerous part of deleting from a store that other processes are
//! writing to is deciding that something is unused while a writer is about to
//! use it. `prune` is built so that a wrong decision is detected before it is
//! final, rather than assumed away.
//!
//! 1. A lock keeps two prunes apart.
//! 2. The set of needed blobs is computed from every snapshot. If any
//!    snapshot cannot be read, or needs a blob that no pack holds, prune
//!    stops before deleting anything.
//! 3. Unneeded packs are not deleted. They are moved to `trash/`, from where
//!    every reader can still use them.
//! 4. Prune then reads the claims of running saves, and the list of
//!    snapshots, once more. A pack that a claim names goes back. If a snapshot
//!    appeared that the first pass did not see, everything goes back and the
//!    prune stops.
//! 5. Only then is the trash emptied.
//!
//! A save claims its packs, verifies them, and only then writes its
//! snapshot (see `save`). Any interleaving of the two ends with the save
//! failing cleanly, or prune leaving the pack in place.

use crate::blob;
use crate::error::{Error, Result};
use crate::id::{Id, IdSet};
use crate::model::Time;
use crate::pack::{self, PackBuilder, TARGET_PACK_BYTES};
use crate::repo::{Repository, SnapshotRecord};
use crate::timefmt;
use crate::walk::{Live, TreeCache};

#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub keep_last: Option<usize>,
    pub keep_daily: Option<usize>,
    pub keep_weekly: Option<usize>,
    pub keep_monthly: Option<usize>,
    /// Keep everything newer than this many seconds.
    pub keep_within_secs: Option<i64>,
    /// Snapshots to remove whatever the other rules say.
    pub forget: Vec<Id>,
}

impl Policy {
    pub fn has_keep_rules(&self) -> bool {
        self.keep_last.is_some()
            || self.keep_daily.is_some()
            || self.keep_weekly.is_some()
            || self.keep_monthly.is_some()
            || self.keep_within_secs.is_some()
    }

    pub fn is_empty(&self) -> bool {
        !self.has_keep_rules() && self.forget.is_empty()
    }

    /// Which snapshots survive. `items` is ordered oldest first. With any
    /// keep rule the newest snapshot always survives; with none, everything
    /// survives except what `forget` names.
    pub fn select(&self, items: &[SnapshotRecord], now: Time) -> Vec<bool> {
        let n = items.len();
        let mut keep = vec![!self.has_keep_rules(); n];
        if self.has_keep_rules() {
            if let Some(last) = keep.last_mut() {
                *last = true;
            }
            if let Some(k) = self.keep_last {
                for flag in keep.iter_mut().rev().take(k) {
                    *flag = true;
                }
            }
            if let Some(w) = self.keep_within_secs {
                for (flag, r) in keep.iter_mut().zip(items) {
                    if r.snap.time.secs >= now.secs.saturating_sub(w) {
                        *flag = true;
                    }
                }
            }
            let buckets: [(Option<usize>, fn(Time) -> i64); 3] = [
                (self.keep_daily, timefmt::day_number),
                (self.keep_weekly, |t| {
                    (timefmt::day_number(t) + 3).div_euclid(7)
                }),
                (self.keep_monthly, timefmt::month_number),
            ];
            for (limit, bucket) in buckets {
                let Some(limit) = limit else { continue };
                let mut seen = std::collections::BTreeSet::new();
                for (flag, r) in keep.iter_mut().zip(items).rev() {
                    let b = bucket(r.snap.time);
                    if seen.len() < limit && seen.insert(b) {
                        *flag = true;
                    }
                }
            }
        }
        for (flag, r) in keep.iter_mut().zip(items) {
            if self.forget.contains(&r.id) {
                *flag = false;
            }
        }
        keep
    }
}

#[derive(Debug, Clone)]
pub struct PruneOptions {
    pub policy: Policy,
    /// Report what would happen; change nothing.
    pub dry_run: bool,
    /// Rewrite a pack when more than this fraction of it is unneeded.
    pub max_unused: f64,
    /// A claim not refreshed for this long belongs to a dead save.
    pub claim_ttl_secs: i64,
    /// A prune lock this old belongs to a dead prune.
    pub lock_ttl_secs: i64,
    /// Before anything is forgotten, read and authenticate every blob the
    /// snapshots to keep need.
    pub read_data: bool,
    /// Override the clock (tests).
    pub now: Option<Time>,
}

impl Default for PruneOptions {
    fn default() -> Self {
        Self {
            policy: Policy::default(),
            dry_run: false,
            max_unused: 0.25,
            claim_ttl_secs: 24 * 3600,
            lock_ttl_secs: 2 * 3600,
            read_data: false,
            now: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct PruneReport {
    pub forgotten: Vec<Id>,
    pub kept: usize,
    pub packs_removed: usize,
    pub packs_rewritten: usize,
    pub packs_protected: usize,
    /// Leftovers of interrupted writes that were removed.
    pub temporaries_removed: usize,
    /// Bytes of packs read to authenticate the blobs of the kept snapshots,
    /// if that was asked for.
    pub data_verified: Option<u64>,
    pub bytes_freed: u64,
    pub bytes_rewritten: u64,
    pub warnings: Vec<String>,
    pub dry_run: bool,
}

pub fn prune(repo: &Repository, opts: &PruneOptions) -> Result<PruneReport> {
    if opts.policy.is_empty() {
        return Err(Error::Usage(
            "give at least one --keep-* rule or --forget".into(),
        ));
    }
    if !(0.0..=1.0).contains(&opts.max_unused) {
        return Err(Error::Usage("--max-unused must be between 0 and 1".into()));
    }
    let now = opts.now.unwrap_or_else(timefmt::now);
    if opts.dry_run {
        return run(repo, opts, now);
    }
    let lock = Id::random()?;
    acquire(repo, &lock, now, opts.lock_ttl_secs)?;
    let out = run(repo, opts, now);
    let _ = repo
        .storage()
        .delete(&Repository::meta_path("locks", &lock));
    out
}

fn acquire(repo: &Repository, mine: &Id, now: Time, ttl: i64) -> Result<()> {
    let put = |t: Time| {
        let mut w = crate::codec::Writer::new();
        w.svarint(t.secs);
        repo.put_meta("locks", "lock", mine, &w.finish())
    };
    put(now)?;
    let (others, _) = repo.list_ids("locks")?;
    for (id, _) in others.into_iter().filter(|(id, _)| id != mine) {
        let live = match repo.get_meta("locks", "lock", &id, 64) {
            Ok(p) => {
                let mut r = crate::codec::Reader::new(&p);
                r.svarint().map_or(true, |secs| secs >= now.secs - ttl)
            }
            Err(Error::NotFound(_)) => false,
            Err(_) => true,
        };
        if live {
            let _ = repo.storage().delete(&Repository::meta_path("locks", mine));
            return Err(Error::Conflict(
                "another prune is running (or died less than two hours ago)".into(),
            ));
        }
        let _ = repo.storage().delete(&Repository::meta_path("locks", &id));
    }
    Ok(())
}

fn run(repo: &Repository, opts: &PruneOptions, now: Time) -> Result<PruneReport> {
    let st = repo.storage();
    let mut rep = PruneReport {
        dry_run: opts.dry_run,
        ..PruneReport::default()
    };

    if !opts.dry_run {
        // Packs set aside by an interrupted prune go back; they are judged
        // afresh below.
        for e in st.list("trash/")? {
            if let Some(name) = pack::parse_trash_path(&e.name) {
                st.rename(&e.name, &pack::pack_path(&name))?;
            }
        }
    }

    let snaps = repo.load_snapshots()?;
    if let Some((name, e)) = snaps.bad.first() {
        return Err(Error::corrupt(format!(
            "{name} cannot be read ({e}); it might reference data, so nothing is deleted. Run `umbra check`"
        )));
    }
    let keep = opts.policy.select(&snaps.items, now);
    let (kept, forgotten): (Vec<_>, Vec<_>) = snaps.items.iter().zip(&keep).partition(|(_, k)| **k);
    let kept: Vec<&SnapshotRecord> = kept.into_iter().map(|(r, _)| r).collect();
    rep.forgotten = forgotten.iter().map(|(r, _)| r.id).collect();
    rep.kept = kept.len();
    let expected: IdSet = kept.iter().map(|r| r.id).collect();

    let protected_before = live_claims(repo, now, opts.claim_ttl_secs)?;

    // Mark.
    let index = repo.load_index()?;
    for (name, e) in &index.damaged {
        rep.warnings
            .push(format!("pack {name} is damaged and was left alone: {e}"));
    }
    let mut cache = TreeCache::new(repo, &index);
    let roots: Vec<Id> = kept.iter().map(|r| r.snap.root).collect();
    let live = Live::of(&mut cache, &roots);
    if let Some((id, why)) = live.bad.first() {
        return Err(Error::corrupt(format!(
            "directory {} needed by a snapshot cannot be read ({why}); nothing is deleted. Run `umbra check`",
            id.short(12)
        )));
    }
    let needed: Vec<Id> = live
        .trees
        .iter()
        .copied()
        .chain(live.chunks.keys().copied())
        .collect();
    let missing = needed.iter().filter(|id| index.get(id).is_none()).count();
    if missing > 0 {
        let damaged = if index.damaged.is_empty() {
            String::new()
        } else {
            format!(" ({} packs are unreadable)", index.damaged.len())
        };
        return Err(Error::corrupt(format!(
            "{missing} blobs needed by the snapshots to keep are in no readable pack{damaged}; nothing is deleted. Run `umbra check`"
        )));
    }

    if opts.read_data {
        let wanted: IdSet = needed.iter().copied().collect();
        let mut found = crate::check::CheckReport::default();
        let mut bad = IdSet::default();
        crate::check::verify_packs(repo, &index, Some(&wanted), &mut found, &mut bad);
        if let Some(p) = found.problems.first() {
            return Err(Error::corrupt(format!(
                "{} problems in the data of the snapshots to keep (first: {}: {}); nothing is deleted. Run `umbra check --read-data`",
                found.problems.len(),
                p.object,
                p.what
            )));
        }
        rep.data_verified = Some(found.bytes_verified);
    }

    // Each needed blob counts toward the first pack that holds it.
    let mut live_bytes = vec![0u64; index.packs.len()];
    let mut live_count = vec![0usize; index.packs.len()];
    for id in &needed {
        if let Some(loc) = index.get(id)
            && let (Some(b), Some(c)) = (
                live_bytes.get_mut(loc.pack as usize),
                live_count.get_mut(loc.pack as usize),
            )
        {
            *b += u64::from(loc.len);
            *c += 1;
        }
    }
    let mut dead: Vec<usize> = Vec::new();
    let mut rewrite: Vec<usize> = Vec::new();
    for (i, p) in index.packs.iter().enumerate() {
        if protected_before.contains(&p.name) {
            rep.packs_protected += 1;
            continue;
        }
        let total: u64 = p.entries.iter().map(|e| u64::from(e.len)).sum();
        let used = live_bytes.get(i).copied().unwrap_or(0);
        if live_count.get(i).copied().unwrap_or(0) == 0 {
            dead.push(i);
        } else if total > 0 && (1.0 - used as f64 / total as f64) > opts.max_unused {
            rewrite.push(i);
        }
    }
    if opts.dry_run {
        rep.packs_removed = dead.len();
        rep.packs_rewritten = rewrite.len();
        rep.bytes_freed = dead.iter().map(|&i| index.pack(i as u32).size).sum();
        rep.bytes_rewritten = rewrite.iter().map(|&i| index.pack(i as u32).size).sum();
        return Ok(rep);
    }

    // Rewrite sparse packs: copy what is needed into fresh packs first.
    let mut builder = PackBuilder::new();
    let mut written: u64 = 0;
    let flush = |b: PackBuilder, written: &mut u64| -> Result<()> {
        let fin = b.finish(repo.keys())?;
        st.put(&pack::pack_path(&fin.name), &fin.bytes)?;
        *written += fin.bytes.len() as u64;
        Ok(())
    };
    let needed_set: IdSet = needed.iter().copied().collect();
    for &i in &rewrite {
        let p = index.pack(i as u32);
        let data = st.get(&p.path())?;
        pack::verify_bytes(repo.keys(), &p.name, &data)?;
        for e in &p.entries {
            let first_holder = index.get(&e.id).is_some_and(|l| l.pack as usize == i);
            if !first_holder || !needed_set.contains(&e.id) {
                continue;
            }
            let sealed = data
                .get(e.offset as usize..e.offset as usize + e.len as usize)
                .ok_or_else(|| Error::corrupt("blob outside its pack"))?;
            // Never copy a damaged blob into a new pack.
            blob::open_blob(repo.keys(), e.kind, &e.id, sealed, repo.blob_limit(e.kind))?;
            builder.push(e.kind, e.id, sealed)?;
            if builder.len() >= TARGET_PACK_BYTES {
                flush(std::mem::take(&mut builder), &mut written)?;
            }
        }
    }
    if !builder.is_empty() {
        flush(builder, &mut written)?;
    }

    // Everything the snapshots to keep need has been found, and what has to
    // be copied has been copied and verified. Only now are the others
    // forgotten: had a step above failed, their older copies, which may be
    // the only intact ones, would already be gone.
    for id in &rep.forgotten {
        repo.write_tombstone(id, now)?;
        st.delete(&Repository::meta_path("snapshots", id))?;
    }

    // Set aside, then look again.
    let mut moved: Vec<(Id, u64)> = Vec::new();
    let mut was_dead: IdSet = IdSet::default();
    for &i in dead.iter().chain(&rewrite) {
        let p = index.pack(i as u32);
        st.rename(&pack::pack_path(&p.name), &pack::trash_path(&p.name))?;
        moved.push((p.name, p.size));
        if dead.contains(&i) {
            was_dead.insert(p.name);
        }
    }
    let restore_all = |moved: &[(Id, u64)]| -> Result<()> {
        for (name, _) in moved {
            st.rename(&pack::trash_path(name), &pack::pack_path(name))?;
        }
        Ok(())
    };
    let protected_after = live_claims(repo, now, opts.claim_ttl_secs)?;
    let again = repo.load_snapshots()?;
    let surprise = !again.bad.is_empty() || again.items.iter().any(|r| !expected.contains(&r.id));
    if surprise {
        restore_all(&moved)?;
        return Err(Error::Conflict(
            "a save finished while pruning; nothing was deleted, run prune again".into(),
        ));
    }
    let (mut removed_dead, mut removed_rewritten) = (0usize, 0usize);
    for (name, size) in &moved {
        if protected_after.contains(name) {
            st.rename(&pack::trash_path(name), &pack::pack_path(name))?;
            rep.packs_protected += 1;
            continue;
        }
        st.delete(&pack::trash_path(name))?;
        if was_dead.contains(name) {
            removed_dead += 1;
        } else {
            removed_rewritten += 1;
        }
        rep.bytes_freed += size;
    }
    rep.packs_removed = removed_dead;
    rep.packs_rewritten = removed_rewritten;
    rep.bytes_rewritten = written;
    rep.bytes_freed = rep.bytes_freed.saturating_sub(written);

    housekeeping(repo, now, opts.claim_ttl_secs, &kept)?;
    rep.temporaries_removed =
        st.remove_stale_temporaries(now.secs.saturating_sub(opts.claim_ttl_secs))?;
    Ok(rep)
}

/// Packs named by claims that are still fresh.
fn live_claims(repo: &Repository, now: Time, ttl: i64) -> Result<IdSet> {
    let mut set = IdSet::default();
    for c in repo.read_claims()? {
        if c.time.secs >= now.secs.saturating_sub(ttl) {
            set.extend(c.packs);
        }
    }
    Ok(set)
}

/// Remove debris: claims and staged packs of dead saves, tombstones nobody
/// refers to.
fn housekeeping(repo: &Repository, now: Time, ttl: i64, kept: &[&SnapshotRecord]) -> Result<()> {
    let st = repo.storage();
    let mut live_sids = IdSet::default();
    for c in repo.read_claims()? {
        if c.time.secs >= now.secs.saturating_sub(ttl) {
            live_sids.insert(c.sid);
        } else {
            st.delete(&Repository::meta_path("pending", &c.sid))?;
        }
    }
    for e in st.list("staging/")? {
        let sid = e
            .name
            .strip_prefix("staging/")
            .and_then(|r| r.get(..64))
            .and_then(Id::from_hex);
        if sid.is_none_or(|s| !live_sids.contains(&s)) {
            st.delete(&e.name)?;
        }
    }
    let named: IdSet = kept
        .iter()
        .flat_map(|r| r.snap.prev.iter().copied())
        .collect();
    let (tombs, _) = repo.list_ids("tombstones")?;
    for (id, _) in tombs {
        if !named.contains(&id) {
            st.delete(&Repository::meta_path("tombstones", &id))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Snapshot, Stats};
    use proptest::prelude::*;

    fn rec(secs: i64, n: u8) -> SnapshotRecord {
        SnapshotRecord {
            id: Id([n; 32]),
            snap: Snapshot {
                time: Time { secs, nanos: 0 },
                host: vec![],
                path: vec![],
                root: Id([0; 32]),
                prev: vec![],
                stats: Stats::default(),
            },
        }
    }

    const DAY: i64 = 86_400;

    #[test]
    fn keep_last_and_daily() {
        let items: Vec<_> = (0..10).map(|i| rec(i * DAY / 2, i as u8)).collect(); // two per day
        let p = Policy {
            keep_last: Some(2),
            ..Policy::default()
        };
        let k = p.select(
            &items,
            Time {
                secs: 5 * DAY,
                nanos: 0,
            },
        );
        assert_eq!(k.iter().filter(|x| **x).count(), 2);
        assert!(k[8] && k[9]);
        let p = Policy {
            keep_daily: Some(3),
            ..Policy::default()
        };
        let k = p.select(
            &items,
            Time {
                secs: 5 * DAY,
                nanos: 0,
            },
        );
        // newest of each of the last three days: items 9, 7, 5
        assert_eq!(
            k.iter()
                .enumerate()
                .filter(|(_, x)| **x)
                .map(|(i, _)| i)
                .collect::<Vec<_>>(),
            [5, 7, 9]
        );
    }

    #[test]
    fn forget_only_and_forget_overrides() {
        let items: Vec<_> = (0..4).map(|i| rec(i * DAY, i as u8)).collect();
        let p = Policy {
            forget: vec![Id([1; 32])],
            ..Policy::default()
        };
        assert_eq!(p.select(&items, Time::default()), [true, false, true, true]);
        let p = Policy {
            keep_last: Some(10),
            forget: vec![Id([3; 32])],
            ..Policy::default()
        };
        assert_eq!(p.select(&items, Time::default()), [true, true, true, false]);
    }

    #[test]
    fn within_and_weekly_and_monthly() {
        let items: Vec<_> = (0..60).map(|i| rec(i * DAY, (i % 250) as u8)).collect();
        let now = Time {
            secs: 59 * DAY,
            nanos: 0,
        };
        let p = Policy {
            keep_within_secs: Some(3 * DAY),
            ..Policy::default()
        };
        assert_eq!(p.select(&items, now).iter().filter(|x| **x).count(), 4);
        let p = Policy {
            keep_monthly: Some(2),
            ..Policy::default()
        };
        assert_eq!(p.select(&items, now).iter().filter(|x| **x).count(), 2);
        let p = Policy {
            keep_weekly: Some(4),
            ..Policy::default()
        };
        assert_eq!(p.select(&items, now).iter().filter(|x| **x).count(), 4);
    }

    proptest! {
        #[test]
        fn with_a_keep_rule_the_newest_always_survives(
            times in proptest::collection::vec(0i64..100 * DAY, 1..30),
            last in proptest::option::of(0usize..5),
            daily in proptest::option::of(0usize..5),
        ) {
            let mut times = times;
            times.sort_unstable();
            let items: Vec<_> = times.iter().enumerate().map(|(i, t)| rec(*t, i as u8)).collect();
            let p = Policy { keep_last: last.or(Some(0)), keep_daily: daily, ..Policy::default() };
            let k = p.select(&items, Time { secs: 100 * DAY, nanos: 0 });
            prop_assert!(k.last().copied().unwrap());
        }
    }
}
