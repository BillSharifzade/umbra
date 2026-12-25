# Design

Umbra stores snapshots of a directory in a repository that can sit on storage
you do not trust. This document describes the formats, the protocols that keep
the repository consistent, and what each of them does and does not protect.

## Threat model

The adversary controls the storage: it can read every object, change, delete,
truncate or swap objects, replay old ones, and watch every request. It does not
know the passphrase and cannot read the memory of the machine running `umbra`.

Protected:

* **Confidentiality** of file contents, file names, directory structure, modes,
  times, link targets, snapshot paths, host names and snapshot times. All of
  these are inside authenticated encryption.
* **Integrity** of every object. A changed, truncated, extended, swapped or
  forged object fails authentication, or fails the name check that is made
  after it, and `check` or `restore` reports it.
* **No known-file confirmation.** Chunk names are keyed hashes, and chunk
  boundaries depend on a secret, so a provider that holds a copy of a file
  cannot find it by hashing or by chunk sizes.

Not protected (see "What the storage still learns"):

* Availability. The storage can delete everything.
* Freshness. The storage can serve an older, internally consistent copy of the
  whole repository, or delete the newest snapshot, and nothing in the
  repository can show that this happened.
* Sizes, counts, timing and access patterns.
* A compromised client, or a weak passphrase. Argon2id slows guessing; it does
  not prevent it.

There has been no independent audit. The cryptography is composed from
established crates and standard constructions (below) and nothing in it is
new, but the composition has only been reviewed by its author.

## Keys

```text
passphrase --Argon2id(salt, m, t, p)--> KEK (32 bytes)
KEK --XChaCha20-Poly1305--> wraps  master key (32 random bytes)
master --BLAKE3 derive_key--> chunk-name key
                              chunk-boundary key
                              blob encryption key
                              metadata encryption key
                              pack-name key
```

The `config` object is a fixed 137-byte record: a plaintext header (magic,
version, repository id, Argon2 parameters, salt, chunk sizes) followed by the
wrapped master key. The header is the associated data of the wrapping, so
no parameter can be altered without the unwrap failing. Parameters read from
storage are bounded before use (memory at most 1 GiB, passes at most 64, lanes
at most 64), so a hostile config cannot make `open` allocate without limit.

Changing the passphrase derives a new KEK under a new salt and rewrites
`config` atomically. The master key does not change and no other object is
touched. This is cheap, and it also means that someone who holds a copy of the
old `config` and knows the old passphrase can still unlock the repository.
Rotating the master key means re-encrypting everything; umbra does not do it.

Secret material (passphrase buffers, KEK, master key, derived keys, the gear
table) lives in zeroizing containers and is wiped on drop. Decrypted file
contents are not wiped.

## Objects

Every encrypted object is `nonce (24) || ciphertext || tag (16)` under
XChaCha20-Poly1305. Nonces are 192 random bits drawn from the operating system
for each object, which makes a repeat a cosmic event rather than a counter
bug; a test reads every nonce in a repository and asserts they are distinct.

The associated data is `"umbra/v1/" || type || 0x00 || name`, so an object can
only be opened under the type and the name it was written with:

| object | storage name | key | AD name |
|---|---|---|---|
| data / directory blob | inside a pack | blob | type byte + chunk id |
| pack header | inside a pack | metadata | none (see below) |
| snapshot | `snapshots/<random 32 bytes>` | metadata | snapshot id |
| claim of a save | `pending/<random>` | metadata | claim id |
| tombstone | `tombstones/<snapshot id>` | metadata | snapshot id |
| prune lock | `locks/<random>` | metadata | lock id |

A **chunk name** is `BLAKE3-keyed(chunk key, type || plaintext)`. After a blob
decrypts, its plaintext is hashed again and must match the name it was fetched
by, so even a writer that holds the key cannot place the wrong bytes under a
name without that being noticed.

A **pack** is a sequence of sealed blobs, then a sealed header listing every
blob (type, name, offset, length), then the header length and a magic number.
Reading the last few kilobytes is enough to index a pack. The pack's own name
is `BLAKE3-keyed(pack-name key, all bytes of the pack)`, so a pack can be
verified without decrypting anything and the same pack uploaded twice is the
same object. Packs are flushed at 8 MiB.

The pack header has no name in its associated data, because the name is a hash
of the header. Swapping two packs under each other's names is instead caught
by the name check in `check --read-data`, and otherwise surfaces as missing
blobs: the index is built from the headers, so a swapped pack simply moves its
blobs to the other name, and the blobs it no longer provides are reported
missing when a snapshot needs them.

### Compression

Blobs are compressed with zstd before encryption (level 3 by default) and
stored uncompressed when that does not make them smaller. The blob envelope
inside the ciphertext is one codec byte and the body. Compression before
encryption lets the ciphertext length leak how compressible a chunk is (see
below). Decompression is always bounded: a blob is read through a limiter at
the largest size its type may have (the configured maximum chunk size for
data, 64 MiB for a directory), and the zstd window is capped at 16 MiB.

## Chunking

File data is cut with a FastCDC-style rolling hash: a 64-bit gear hash, two
masks (strict below the target size, lax above it) for normalised chunk sizes,
and minimum, average and maximum sizes of 256 KiB, 1 MiB and 4 MiB by default.
The 256-entry gear table is not the published one: it is the first 2 KiB of
the output of keyed BLAKE3 under the chunk-boundary key. Boundaries therefore
depend on a secret, and two repositories cut the same file differently.

Properties that are tested: chunks concatenate to the input; sizes stay within
the limits; boundaries do not depend on how the input is read; a different key
gives different boundaries; and inserting bytes in the middle of a file
disturbs only the chunks around the insertion (at least 95% of chunks survive
in the test).

## Snapshots and directories

A directory is serialised as a list of entries sorted by name:
`name, mode, mtime, kind, body` where a file's body is its size and its chunk
list (name and length of each chunk), a directory's body is the name of its
own directory blob, and a symlink's body is its target. The same directory
always serialises to the same bytes, so it has the same name and is stored
once. Two snapshots of a mostly unchanged tree share every unchanged
directory, and `diff` skips any pair of equal names without opening them.

The decoder is strict: names must be 1 to 255 bytes with no `/` or NUL and not
`.` or `..`; names must be strictly increasing (which also rules out
duplicates); integers are minimal varints; file sizes must equal the sum of the
chunk lengths; every count is checked against the bytes that remain before
anything is allocated. Anything that decodes re-encodes to the same bytes (a
property test mutates encoded trees to check this).

A snapshot object holds the time, host name, saved path, root directory name,
totals, and `prev`: the snapshots that existed and had no successor when it
was made. Chaining snapshots this way lets `check` notice a deleted snapshot
that a later one remembers, unless a signed tombstone shows that `prune`
removed it on purpose.

## Save

```text
walk the directory; for each file cut chunks, name each chunk
    chunk already in the index?  skip it
    otherwise compress + encrypt on a worker; a packer fills packs;
    full packs are written to staging/<save>-<pack>
commit:
    1. write pending/<save>: the packs this snapshot will depend on
    2. rename staged packs into packs/
    3. check that every pack the snapshot reuses still exists
    4. write the snapshot
    5. delete the claim
```

A file is not re-read if the previous snapshot of the same path recorded the
same size, mode and modification time, the modification time is at least two
seconds older than that snapshot, and every chunk of the file is still in the
index. This is the same trust that `rsync` and `restic` place in timestamps;
`--rehash` turns it off. A file that changed while it was being read (its size
or time differs after the read, or fewer bytes arrived than it claimed) is
stored as read, flagged, and recorded with its earlier modification time so
that the next save reads it again. Reads are capped at the size seen after
opening, so a file that keeps growing cannot make a save run for ever. Files
are opened with `O_NOFOLLOW | O_NONBLOCK`, so a file swapped for a symlink or a
FIFO after it was listed is skipped rather than followed or waited on.

Nothing is visible until step 4. Every step before it only adds objects that
no snapshot names, and a crash at any point leaves them as garbage that
`prune` removes. `tests/faults.rs` crashes a save at every storage operation,
once before the operation takes effect and once after, and then checks the
repository, restores every snapshot, and saves and prunes again.

Memory is bounded by queue sizes, not file sizes: one chunker buffer (twice the
maximum chunk), two queues of two chunks per worker, one pack being built.

## Prune

Deleting from a store that a writer may be using is only safe if a wrong
decision can be seen before it is final. Prune is arranged as follows.

1. **Lock.** Write `locks/<id>`, list `locks/`, and give up if any other
   unexpired lock is present. Both of two racing prunes see each other and
   both give up. A lock expires after two hours by default.
2. **Mark.** Select snapshots by the keep rules and walk the ones to keep to
   find every blob they need. If any snapshot is unreadable (not only a kept
   one), a directory cannot be read, or a needed blob is in no readable pack,
   prune stops. Nothing has been changed at this point: the snapshots to forget
   are still there.
3. **Plan and copy.** A pack with no needed blob is dead. A pack with more than
   `--max-unused` (25%) unneeded bytes is rewritten: its needed blobs are
   verified (decrypted and re-hashed, so damage is never copied forward) and
   copied, still sealed, into new packs. Packs that a live claim names are left
   alone. A failure here also changes nothing that matters: the new packs are
   only extra copies.
4. **Forget.** Only now are tombstones written for the snapshots to forget and
   those snapshots deleted. They are the older copies, possibly the only intact
   ones, so they go after every check that could have found the kept snapshots
   to be damaged.
5. **Set aside.** Dead and rewritten packs are moved to `trash/`. Readers,
   including `restore` and `check`, also read packs from `trash/`, so nothing
   is unreadable at any moment.
6. **Look again.** Read the claims, then list the snapshots. A pack that a
   claim names moves back. If a snapshot appears that step 2 did not see,
   everything moves back and prune reports a conflict.
7. **Delete** what is still in `trash/`, remove claims and staged packs of
   saves that have been silent for 24 hours, remove tombstones that no
   snapshot refers to, and remove `.tmp-*` leftovers of interrupted writes
   that are older than the claim lifetime (local backend).

Why a save and a prune cannot break each other. A save writes its claim (a),
verifies its reused packs (c), writes its snapshot (d), and deletes its claim
(e); `a < c < d < e`. Prune moves a pack at `m`, reads claims at `r1 > m`, and
lists snapshots at `r2 > r1`. If the save verified the pack before `m`, then
`a < c < m < r1`, so at `r1` either the claim is still there and the pack
moves back, or `e < r1`, in which case `d < r2` and the snapshot is seen.
If the save verifies after `m`, the pack is missing and the save fails with a
conflict instead of committing. A snapshot that prune did not see at step 2
makes prune undo its own moves, and a new pack that a save has already
renamed into `packs/` is protected by the same claim. If prune is killed
between steps 5 and 7, the packs sit in `trash/` and stay readable, and the
next prune moves them back before it starts.

Forgetting the old snapshots (step 4) takes no part in this argument. It only
removes snapshot objects, which prune has already decided to drop, and a save
that reuses data from one of them is protected by its claim, not by the
snapshot. That is why the step can wait until the checks are done.

What prune does and does not verify before step 4:

* Every kept snapshot object and every directory blob it reaches must decrypt
  and decode, and every blob they name must be in a pack whose header is
  readable. A pack whose length disagrees with its footer or with the offsets
  in its header (truncated or extended) fails that test and is listed as
  damaged; blobs that exist only there count as missing and prune stops.
* A damaged pack is never rewritten or deleted: prune does not know what is in
  it. Prune warns about it and carries on if nothing needed lives there.
* Without `--read-data`, blobs in packs that are not rewritten are not read,
  so a flipped byte inside a chunk that only a kept snapshot has is not
  noticed, and prune would delete the older, intact copy. The report then
  says "contents of the kept snapshots were not read" and names the flag.
  Packs that are rewritten are read and every blob in them is verified.
* With `--read-data`, prune reads the packs that hold the needed blobs (each
  blob in the pack that `restore` would use) and decrypts and re-hashes every
  needed blob, using the same code as `check --read-data`. Any failure,
  including a pack that has vanished since the index was built, stops prune
  at step 2 with "nothing is deleted". Damage to blobs nobody needs is not
  judged, and the pack-level name hash is not checked, so an unreadable
  corner of an otherwise unused pack cannot block pruning. This costs a read
  of the packs involved.

`tests/prune_safety.rs` covers the cases above: deleted, truncated and
footer-damaged packs of the newest snapshot, a corrupted newest snapshot
object, damage found while copying blobs forward, and a flipped byte caught
with `--read-data` and (as the documented limit) not caught without it. Each asserts that the
older snapshots are still listed, restore, and have no tombstone.

`tests/faults.rs` runs a whole save at every storage operation of a prune, and
a whole prune at every storage operation of a save, and checks that the
repository is healthy and every snapshot restores in each of the interleavings.

What this relies on: a storage whose `put`, `rename`, `delete` and `list` are
atomic and immediately visible to all clients (a local disk, or a store with
read-after-write consistency), and clocks that are not wrong by more than the
claim lifetime. A save that stalls for longer than 24 hours between two
storage operations can lose the protection of its claim; the check in commit
step 3 still catches a pack that is already gone, but not one deleted between
step 3 and step 4.

## Durability

`LocalStorage` makes every write durable before it returns: file contents are
synced before the rename, and the directory that holds the new entry is synced
after. When a write needs directories that do not exist yet (`packs/ab/`), each
new directory is created one level at a time and the parent of every directory
created is synced too, so a power cut cannot lose the directory while keeping
the snapshot written after it. The same is done for the repository directory
itself on `init`. This is reasoned from the POSIX contract and is not
exercised by a power-cut test; `FaultStorage` models crashes between
operations, not partial persistence within one.

An interrupted `put` can leave a `.tmp-*` file next to its target. `list` does
not show them. `prune` deletes those older than the claim lifetime (24 hours
by default) through `Storage::remove_stale_temporaries`; backends that leave
no such files do nothing.

## Restore

The repository is treated as hostile even though its objects authenticate:
the key holder may be a different, compromised, client.

* Each name is validated as one path component before it is used.
* The destination must not exist, or be an empty real directory (not a
  symlink). It is opened once; every file, directory and link is created
  relative to an open directory descriptor with `O_NOFOLLOW`, files with
  `O_EXCL`, so no symlink, stored in the snapshot or planted by another local
  process, redirects a write. Links are recreated, never followed.
* Setuid and setgid bits are removed. Sticky bits are kept.
* Directory modes and times are applied last, so a read-only directory can
  still be filled.
* Zero chunks of 4 KiB or more are skipped with a seek, so holes come back as
  holes; the file length is set at the end.
* Chunk lengths must equal what the directory says; a file that fails is
  deleted rather than left short.
* `--max-size` caps the bytes written. Nesting deeper than 128 is refused.

Restore preserves: file contents, permission bits (without setuid/setgid),
modification times to the nanosecond, symlinks and their targets, empty
directories and empty files, names that are not valid UTF-8, and the shape of
sparse files. It does not preserve: owners and groups, extended attributes and
ACLs, access and change times, hard links (each name is restored as an
independent file), device nodes, FIFOs and sockets (they are skipped at save
time with a warning), file flags, the mode and time of the restored root
directory itself, or the old file contents of a file that changed while it was
being saved.

## Check

`check` reads every snapshot and every directory blob (so all of those are
authenticated), reads every pack header, and confirms that each chunk any
snapshot names is in some pack. With `--read-data` it additionally fetches every
pack, verifies the pack name, decrypts every blob and checks it against its
name. It reports leftovers (claims, staged packs, trash) as notes, and
anything that makes a snapshot unrestorable or an object untrustworthy as a
problem. The exit status is non-zero if there is a problem.

What `check --read-data` detects, tested by changing every object in a repository in
nine ways (deleted, three bit flips, last byte removed, half removed, emptied,
byte appended, replaced by another object of its kind): all of them, for
every object, with one exception.

What it cannot detect:

* Deleting the newest snapshot, or serving a whole older copy of the
  repository. The result is a valid repository that is simply older. A defence
  needs state kept outside the storage, which umbra does not keep. Note the
  newest snapshot id when you take it if this matters to you.
* Putting back an older `config` after a passphrase change.
* Reading and keeping everything the storage sees; see below.

## What the storage still learns

* The number and sizes of packs, which is roughly the amount of new,
  compressed data added by each save, and when each save happened.
* How many snapshots exist and when each was written. Snapshot objects are
  small and similar in size.
* Which byte ranges are read during a save (to index) and a restore. Range
  lengths are the sealed blob lengths, so a storage that watches a restore
  learns the compressed size of each chunk it is asked for.
* Compressed chunk size depends on how compressible the chunk is; this leaks a
  coarse content class. Chunk boundaries are secret, so a chunk size does not
  by itself identify a file.
* That two saves share data, because the second adds few bytes.

None of this includes names, contents or structure.

## Limits

* A directory with more entries than fit in 64 MiB of serialised form is
  refused.
* Files are saved as a stream of chunks; there is no read-ahead across files
  and one thread reads and hashes.
* The index is rebuilt from pack headers on every command. That is one small
  read per pack; for a repository with tens of thousands of packs, a cached
  index would help.
* Only a local-directory backend is shipped. `examples/mirror_storage.rs` shows
  how to write another.
* Hard links, owners, extended attributes and special files are not stored.
* Sparse holes are read as zeros while saving; they are recreated on restore.
