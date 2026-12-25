# Benchmarks

Reproduce with `scripts/bench.sh [MIB]`. Environment: `ROUNDS` (default 3). The script builds the
release binary, generates the data set with `examples/corpus.rs` (seed 1), runs the four saves and
the restore, and prints two tables: the full one below and the short one in the README.

The data set is generated, not taken from any real directory: source-like text, random binary and a
few large files in nested folders. Between steps `corpus edit` overwrites 3 × 16 bytes in about 2% of
the files, and `corpus insert` inserts 37 bytes into the middle of the 4 largest files.

## Settings

* umbra: `umbra init` (Argon2id 64 MiB × 3, chunks 256 KiB / 1 MiB / 4 MiB, zstd level 3),
  `umbra save --threads 2 DATA`, `umbra restore latest OUT`.
* restic 0.20.0, repository version 2, default compression and chunking, run directly with
  `GOMAXPROCS=2`: `restic -r REPO init`, `restic -r REPO backup DATA`,
  `restic -r REPO restore latest:DATA --target OUT`. The script uses the `restic` on the path or the
  one named by `RESTIC`. Without it, a container image is used if Docker has it; wall times then
  include starting a container and only the stored sizes can be compared.
* Both tools see the same files in the same four states, and the restores are compared with
  `diff -r`.

## Columns

* **CPU**: user plus system seconds of the process and its threads, the lowest of the rounds. It
  hardly changes with other load on the machine.
* **Wall, best / worst**: over the rounds. On a busy machine these differ a great deal.
* **Stored / growth**: bytes the repository grew by during the step (`du -sb`).
* **Peak memory**: the process's peak resident size, which includes the 64 MiB Argon2id buffer.
  Not measured for restic.

## Last run

`scripts/bench.sh`: 300 MiB in 252 files, three rounds, 13th Gen Intel i7-13620H, btrfs, Linux 7.3.9, ten hardware
threads visible, load average 0.25 at the start and 0.48 at the end.

| tool | step | wall, best (s) | wall, worst (s) | CPU (s) | repository growth (MiB) | peak memory |
|---|---|---:|---:|---:|---:|---|
| umbra | first save | 0.72 | 1.67 | 1.31 | 223.57 | 101 MiB |
| umbra | second save, nothing changed | 0.09 | 0.10 | 0.09 | 0.00 | 67.5 MiB |
| umbra | save after small edits | 0.09 | 0.10 | 0.09 | 0.02 | 67.6 MiB |
| umbra | save after inserting bytes | 0.20 | 0.21 | 0.21 | 3.58 | 67.5 MiB |
| umbra | restore latest | 0.36 | 0.39 | 0.62 | 0.00 | 67.6 MiB |
| restic | first save | 1.79 | 1.86 | 2.69 | 223.78 | - |
| restic | second save, nothing changed | 0.67 | 0.73 | 0.48 | 0.00 | - |
| restic | save after small edits | 0.67 | 0.71 | 0.47 | 0.03 | - |
| restic | save after inserting bytes | 0.80 | 0.84 | 0.73 | 8.27 | - |
| restic | restore latest | 0.90 | 0.95 | 0.92 | 0.00 | - |

Repository after all steps: umbra 226.42 MiB, restic 232.19 MiB (data set 300 MiB). The small-edit step changed 2 files.

How to read it:

* Opening a repository costs restic about 0.5 s (`restic cat config`) and umbra about 0.1 s (`umbra list`), measured
  separately on a nearly empty repository. Both derive a key from the passphrase, restic with scrypt and umbra with
  Argon2id, at their defaults. This fixed cost is most of the difference in the saves that store little.
* umbra's slowest first save took 1.67 s against 0.72 s for the best one; restic's took between 1.79 and 1.86 s.
* The files had just been written and were in the page cache for both tools, so the disk's read speed plays no part.
* restic does much that umbra does not: remote backends, mounting, many platforms and years of use.

## Updating

Run the script, paste the "full table" here and the "README table" into the README's "Measured"
section, and replace the conditions line in both places.
