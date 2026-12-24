# umbra

Encrypted, deduplicating snapshots, on storage that is allowed to learn as little as possible about what it holds.

![Twelve snapshots of one directory, drawn as rings. Gold marks what each snapshot stored for the first time; grey is shared with earlier ones.](assets/sky.svg)

*`umbra sky` on a repository built by `scripts/demo.sh`: twelve snapshots, innermost oldest. Angle is bytes; gold is data a snapshot stored for the first time, grey is data it shares with an earlier snapshot, black is data it does not contain.*

## Try it in a minute

Needs Rust 1.98 or newer (`rust-version` in `Cargo.toml`; built and tested here with 1.100).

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
* The 256-entry table that drives the rolling hash, and the names of chunks, are derived from a secret. The storage cannot confirm that it holds a file it already has a copy of, and cannot read chunk boundaries off sizes.
* Chunks are compressed, encrypted and packed into objects of about 8 MiB. A snapshot is a small encrypted record pointing at an encrypted tree of directories. Names, modes, times, link targets and the saved path are inside the encryption.
* Nothing becomes visible until a snapshot is written, and the snapshot is written last. A save that dies leaves unreferenced objects that `prune` removes. `prune` moves what it wants to delete aside, looks again for snapshots and in-progress saves, and only then deletes.
* Restore creates everything relative to an open directory with `O_NOFOLLOW`, never through a symlink, never outside the destination.

[docs/DESIGN.md](docs/DESIGN.md) has the formats, the key schedule, the save and prune protocols and the argument for why they are safe together.

## Measured

120 MiB of generated files (120 files: source-like text, random binary, a few large files), saved four times with changes in between, then restored. Command: `ROUNDS=2 scripts/bench.sh 120`.

| step | what changed | wall, best (s) | wall, worst (s) | CPU (s) | stored (MiB) | peak memory |
|---|---|---:|---:|---:|---:|---|
| first save | nothing stored yet | 0.62 | 5.15 | 1.28 | 62.55 | 73.7 MiB |
| second save | nothing | 0.16 | 1.19 | 0.15 | 0.00 | 67.5 MiB |
| third save | 1 file, 3 × 16 bytes overwritten | 1.47 | 3.78 | 0.51 | 0.01 | 67.4 MiB |
| fourth save | 37 bytes inserted in the middle of each of the 4 largest files | 0.46 | 21.24 | 0.48 | 2.11 | 67.5 MiB |
| restore | the latest snapshot, checked with `diff -r` | 0.48 | 17.87 | 0.74 | n/a | 67.5 MiB |

Peak memory is the process's peak resident size and includes the 64 MiB Argon2id buffer used to derive the key; the rest of a save fits in under 10 MiB here.

The same script saves the same data with restic 0.20.0 (container, `--cpus=2 --memory=1g`, default settings; commands above) and compares what ends up in the repository:

| | umbra | restic |
|---|---:|---:|
| first save, stored | 62.55 MiB | 62.69 MiB |
| after 1 file with 3 small edits | +0.01 MiB | +0.01 MiB |
| after 37 bytes inserted into each of 4 big files | +2.11 MiB | +2.76 MiB |
| whole repository after all four saves | 64.97 MiB | 66.09 MiB |

Reading the numbers: the two tools store about the same amount, and both find the unchanged remainder of a file after an insertion. A repository holds about half of the input because the generated data includes compressible text.

`scripts/bench.sh` builds the release binary, generates the data set with `examples/corpus.rs` (seed 1), and runs both tools with two CPUs on the same files; `scripts/bench.sh` with no arguments uses 300 MiB and three rounds. The restic run needs Docker and the `restic/restic:latest` image; without them that half is skipped. Settings:

* umbra: `umbra save --threads 2`, Argon2id 64 MiB × 3, chunks 256 KiB / 1 MiB / 4 MiB, zstd level 3.
* restic: `docker run --rm --memory=1g --cpus=2 restic/restic:latest -r /repo backup /data`, repository version 2, default compression, default chunking.

The machine was not quiet. This is a 13th Gen Intel i7-13620H shared with other work: the load average was 24 to 30 during the run, and the benchmark was confined to six hardware threads and ran at low priority. Wall times therefore vary by a factor of up to 40 between the two rounds, which is why best and worst are both shown; the CPU column (user plus system seconds of the `umbra` process, all threads) is the figure that hardly moves. On an idle machine wall time approaches CPU time divided by the thread count. restic's wall times are printed by the script but not shown here: its container was not under the same priority limit, so the comparison would not be fair. The sizes are not affected by that.

## Design decisions

* **Chunk boundaries come from a secret.** With public parameters, a storage provider holding a known file can find its chunk sizes in your repository. It costs nothing to avoid, and the price is that two repositories do not share chunks, which is a property this tool does not want.
* **Keyed names for chunks.** Naming a chunk by its plain hash would let the storage test whether you hold any file it has seen. The key is derived from the master key, so only the key holder can compute a name.
* **Random 192-bit nonces.** XChaCha20 makes random nonces safe at any volume, so there is no counter to persist, lose, or share between clients. A test reads every nonce in a repository and checks that they are distinct.
* **Passphrase change without re-encryption.** The passphrase wraps a random master key; changing it replaces one 137-byte file. The cost is that a leaked old passphrase combined with an old copy of that file still opens the repository. If the passphrase itself was leaked, make a new repository.
* **Tombstones.** Each snapshot records the snapshots it follows. Deleting a snapshot that a later one follows is reported by `check`, unless a sealed tombstone shows `prune` deleted it, which the storage cannot forge.
* **Claims instead of a global lock.** A save takes no lock; it announces which packs it depends on, and `prune` honours those. This depends on clocks being roughly right (see Limits).
* **Storage is a trait.** Seven small methods in `src/storage/mod.rs`. `examples/mirror_storage.rs` is a complete second backend (a mirror over two others) plus a demonstration that destroys the primary and restores from the replica, in 167 lines. The same trait carries the in-memory and fault-injecting storages the tests use.
* **No `unsafe`, few dependencies.** `#![forbid(unsafe_code)]`. Dependencies are `argon2`, `blake3`, `chacha20poly1305`, `zstd`, `rustix`, `clap`, `rpassword`, `getrandom` and `zeroize`.

## What is tested

98 tests (68 unit, 30 integration), run with `cargo test`:

* **Round trip** (`tests/roundtrip.rs`): a property test generates trees with empty files, names that are not valid UTF-8, deep nesting, odd modes and times, symlinks, and files with holes; saves and restores each; compares everything including times. Other cases: a 40 MiB sparse file, nesting 90 deep, a second save of an unchanged tree that stores nothing and reads nothing, files that are truncated, extended or rewritten between listing and reading, and files that cannot be opened.
* **Crashes** (`tests/faults.rs`): a storage wrapper counts operations and kills the repository at operation *n*, once before it takes effect and once after, for every *n* in a first save, a second save and a prune. After each crash the test opens the repository, runs `check`, restores every snapshot that should exist, then saves and prunes again. Two more tests run a complete save at every operation of a prune, and a complete prune at every operation of a save.
* **Tampering** (`tests/tamper.rs`): every object in a repository is deleted, bit-flipped in three places, shortened by one byte and by half, emptied, extended, and replaced with another object. `check --read-data` must report each one, and a restore must either fail or produce the right bytes. The test also asserts the one exception (deleting the newest snapshot) and the documented blind spots, so that the Limits below cannot drift from the code. Another test checks that no nonce occurs twice in a whole repository. Wrong passphrases fail cleanly.
* **Hostile repositories** (`tests/hostile.rs`): the test builds validly encrypted snapshots by hand that contain `..`, `/`, NUL, duplicate names, a symlink followed by a directory of the same name, setuid files, and chunk lengths that lie, and checks that restore writes nothing outside the destination and stays inside its byte budget.
* **The binary** (`tests/cli.rs`): runs `umbra` as a person would, including exit codes and error messages.
* **Unit and property tests** cover the varint codec, the chunker (concatenation, size limits, shift resistance, secret dependence), tree and snapshot decoding against arbitrary bytes, pack parsing, bounded decompression of a bomb, the key schedule, storage name validation and the prune policy.
* `cargo clippy --all-targets --all-features -- -D warnings` and `cargo fmt --check` are clean; CI runs both with the tests and a release build.

## Limits

Threat model: the storage is untrusted and may read, change, delete or replay anything. The machine running `umbra` and the passphrase are trusted. [docs/DESIGN.md](docs/DESIGN.md#threat-model) gives the details.

**There has been no independent audit.** The primitives come from established crates and the construction is conventional, but it is new code reviewed only by its author. Do not rely on it as your only copy of data you cannot lose.

Not protected:

* **Availability.** Whoever holds the storage can delete it.
* **Freshness.** Serving an older complete copy of the repository, or deleting the newest snapshot, produces a valid repository and nothing in it can show that it happened. Old `config` files restore the old passphrase.
* **What sizes show.** The number and size of packs, how many snapshots exist and when each was saved, how compressible each chunk is (compression is applied before encryption), and which ranges are fetched during a restore.
* **A compromised client or a weak passphrase.** Argon2id slows guessing; it does not prevent it. File contents are not wiped from memory, only keys and the passphrase.

Behaviour to know about:

* Restore keeps contents, permission bits (setuid and setgid are dropped), modification times, symlinks, empty files and directories, and holes in files. It does not keep owners, extended attributes, ACLs, hard links (each name becomes its own file), special files, access and change times, or the mode and time of the destination directory itself.
* A file whose size and modification time are unchanged, and are at least two seconds older than the previous snapshot, is not re-read; `--rehash` turns that off.
* Files that change while being read are saved as read and reported.
* `prune` and in-progress saves rely on claim lifetimes (24 hours) and lock lifetimes (2 hours) measured with the local clock. A save that stalls longer than its claim lifetime may lose protection.
* Every command rebuilds its index by reading the header of every pack, so start-up time grows with the number of packs. It has not been measured on repositories larger than the test and benchmark ones.
* Only a local-directory backend is included. Network backends are not.
* Directories larger than 64 MiB once serialised are refused.

## Licence

MIT or Apache-2.0, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`.
