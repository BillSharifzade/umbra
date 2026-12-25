# umbra

Encrypted, deduplicating snapshots, on storage that is allowed to learn as little as possible about what it holds.

![Twelve snapshots of one directory, drawn as rings. Gold marks what each snapshot stored for the first time; grey is shared with earlier ones.](assets/sky.svg)

*`umbra sky` on a repository built by `scripts/demo.sh`: twelve snapshots, innermost oldest. Angle is bytes; gold is data a snapshot stored for the first time, grey is data it shares with an earlier snapshot, black is data it does not contain.*

## Try it in a minute

Needs Rust 1.98 or newer (`rust-version` in `Cargo.toml`; only 1.100 has been used so far).

```sh
cargo build --release --locked --bin umbra --example corpus
export PATH="$PWD/target/release:$PATH"
target/release/examples/corpus gen /tmp/umbra-try/data 40 1      # 40 MiB of generated files

export UMBRA_REPO=/tmp/umbra-try/repo UMBRA_PASSPHRASE='a long passphrase'   # or omit it to be asked
umbra init
umbra save /tmp/umbra-try/data
target/release/examples/corpus edit /tmp/umbra-try/data 7
umbra save /tmp/umbra-try/data                                    # stores only what changed
umbra list
umbra diff <first-id> latest
umbra restore latest /tmp/umbra-try/restored
umbra check --read-data
umbra sky --svg sky.svg
```

`umbra --help` lists every command. A passphrase comes from `--passphrase-file`, from `UMBRA_PASSPHRASE`, or from a prompt. Exit status is 0 on success, 1 on failure and 2 on bad usage.

## How it works

```text
 files ──► content-defined chunks ──► name = keyed BLAKE3 ──► already stored? ──► skip
              (boundaries depend          (key from the                │ no
               on a secret)                passphrase)                 ▼
                                                              zstd ─► XChaCha20-Poly1305
                                                                          │
              packs of ~8 MiB  ◄─────────────────────────────────────────┘
              snapshot = one encrypted directory tree + totals, written last
```

* Files are cut into chunks of about 1 MiB with a FastCDC-style rolling hash. Inserting bytes into a file only changes the chunks around the insertion, so the rest is found again.
* The table that drives the rolling hash, and the names of chunks, come from a secret. A storage provider that holds a copy of a file cannot find it in the repository by hashing it or by cutting it the same way. The lengths of the sealed chunks are still visible to it.
* Chunks are compressed, encrypted and packed into objects of about 8 MiB. A snapshot is a small encrypted record pointing at an encrypted tree of directories; names, modes, times, link targets and the saved path are inside the encryption.
* Nothing becomes visible until the snapshot is written, and that is last. A save that dies leaves unreferenced objects. `prune` checks that everything the snapshots it keeps need is present (with `--read-data`, also intact) before it forgets any other snapshot, moves what it wants to delete aside, looks again for snapshots and saves in progress, and only then deletes.
* Restore creates everything relative to an open directory with `O_NOFOLLOW`: never through a symlink, never outside the destination.

[docs/DESIGN.md](docs/DESIGN.md) has the formats, the key schedule, the save and prune protocols and the argument for why they are safe together.

## Measured

300 MiB of generated files, saved four times with changes in between, then restored, with umbra and with restic 0.20.0, two threads each. `scripts/bench.sh` on an idle 13th Gen Intel i7-13620H with btrfs; times are the best of three rounds.

| step | umbra time (s) | restic time (s) | umbra CPU (s) | restic CPU (s) | umbra stored (MiB) | restic stored (MiB) |
|---|---:|---:|---:|---:|---:|---:|
| first save | 0.72 | 1.79 | 1.31 | 2.69 | 223.57 | 223.78 |
| second save, nothing changed | 0.09 | 0.67 | 0.09 | 0.48 | 0.00 | 0.00 |
| save after small edits | 0.09 | 0.67 | 0.09 | 0.47 | 0.02 | 0.03 |
| save after inserting bytes | 0.20 | 0.80 | 0.21 | 0.73 | 3.58 | 8.27 |
| restore latest | 0.36 | 0.90 | 0.62 | 0.92 | 0.00 | 0.00 |
| repository after all steps | | | | | 226.42 | 232.19 |

The small edit changed 2 files; the insert step put 37 bytes into the middle of each of the 4 largest files. Opening a repository, which includes deriving the key from the passphrase, takes restic about 0.5 s and umbra 0.1 s at their default settings; that is most of the difference in the three short saves. umbra peaked at 101 MiB of memory, 64 MiB of it for Argon2id. The slowest rounds, the settings and the commands are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## Design decisions

* **Chunk boundaries come from a secret.** With public parameters a provider holding a known file can recognise its chunk sizes in the repository. The price is that two repositories do not share chunks.
* **Keyed names for chunks.** A plain hash would let the storage test whether you hold any file it has seen.
* **Random 192-bit nonces.** There is no counter to persist or share between clients; a test reads every nonce in a repository and checks they are distinct.
* **Passphrase change without re-encryption.** The passphrase wraps a random master key and a change replaces one 137-byte file. A leaked old passphrase together with an old copy of that file still opens the repository; if the passphrase itself leaked, make a new repository.
* **Tombstones.** Each snapshot records the snapshots before it; `check` reports a deleted one unless a sealed tombstone shows `prune` removed it.
* **Claims instead of a global lock.** A save takes no lock; it announces which packs it depends on, and `prune` honours that.
* **Storage is a trait.** Seven required methods in `src/storage/mod.rs`; `examples/mirror_storage.rs` is a second backend (a mirror over two others) with a demonstration that restores after the primary is destroyed. The tests use the same trait for in-memory and fault-injecting storage.
* **No `unsafe`, few dependencies:** `argon2`, `blake3`, `chacha20poly1305`, `zstd`, `rustix`, `clap`, `rpassword`, `getrandom`, `zeroize`.

## Tests

111 tests: round trips of generated trees, crashes injected at every storage operation of save and prune, a save run at every step of a prune and the reverse, every object of a repository tampered with in nine ways, hand-built hostile snapshots, prune with damaged snapshots, and the command line. See [docs/TESTING.md](docs/TESTING.md).

## Limits

Threat model: the storage is untrusted and may read, change, delete or replay anything; the machine running `umbra` and the passphrase are trusted. [docs/DESIGN.md](docs/DESIGN.md#threat-model) has the details.

**This is new code and there has been no independent audit.** The primitives come from established crates and the construction is conventional. Do not make it the only copy of data you cannot lose.

Not protected:

* **Availability.** Whoever holds the storage can delete it.
* **Freshness.** Serving an older complete copy of the repository, or deleting the newest snapshot, produces a valid repository and nothing in it can show that it happened. An old `config` file makes the old passphrase work again.
* **What sizes show.** The number and size of packs, the length of each sealed chunk, how many snapshots exist and when each was saved, how compressible each chunk is (compression comes before encryption), and which ranges are fetched during a restore.
* **A compromised client or a weak passphrase.** Argon2id slows guessing; it does not prevent it. File contents are not wiped from memory, only keys and the passphrase.

Behaviour to know about:

* `prune` checks that the snapshots it keeps can be read and that their blobs are present in readable packs, and deletes nothing otherwise. It does not read the contents of those blobs unless you give `--read-data`, which authenticates every blob the kept snapshots need before anything is forgotten and stops if one fails. Without the flag, the report says that the contents were not read.
* Restore keeps contents, permission bits (setuid and setgid are dropped), modification times, symlinks, empty files and directories, and holes. It does not keep owners, extended attributes, ACLs, hard links (each name becomes its own file), special files, access and change times, or the mode and time of the destination directory itself.
* A file whose size and modification time are unchanged, and at least two seconds older than the previous snapshot, is not re-read; `--rehash` turns that off. Files that change while being read are saved as read and reported.
* `prune` and saves in progress rely on claim lifetimes (24 hours) and lock lifetimes (2 hours) measured with the local clock.
* Every command rebuilds its index by reading the header of every pack, so start-up time grows with the number of packs. This has not been measured beyond the test and benchmark repositories.
* Only a local-directory backend is included. A directory larger than 64 MiB once serialised is refused.

## Licence

MIT or Apache-2.0, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`.
