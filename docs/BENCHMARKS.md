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

`ROUNDS=2 scripts/bench.sh 120`: 120 MiB in 120 files, 13th Gen Intel i7-13620H, btrfs, six hardware
threads, load average 24–30 during the run. Because the machine was loaded, wall times varied by up
to 40× between rounds; only the CPU column is stable. restic ran in a container that was not under
the same CPU limits as `umbra`, so its wall times are not comparable and are not listed. This table
is due to be rerun on an idle machine.

| tool | step | wall, best (s) | wall, worst (s) | CPU (s) | repository growth (MiB) | peak memory |
|---|---|---:|---:|---:|---:|---|
| umbra | first save | 0.62 | 5.15 | 1.28 | 62.55 | 73.7 MiB |
| umbra | second save, nothing changed | 0.16 | 1.19 | 0.15 | 0.00 | 67.5 MiB |
| umbra | save after small edits | 1.47 | 3.78 | 0.51 | 0.01 | 67.4 MiB |
| umbra | save after inserting bytes | 0.46 | 21.24 | 0.48 | 2.11 | 67.5 MiB |
| umbra | restore latest | 0.48 | 17.87 | 0.74 | 0.00 | 67.5 MiB |
| restic | first save | – | – | – | 62.69 | – |
| restic | second save, nothing changed | – | – | – | 0.00 | – |
| restic | save after small edits | – | – | – | 0.01 | – |
| restic | save after inserting bytes | – | – | – | 2.76 | – |
| restic | restore latest | – | – | – | 0.00 | – |

Repository after all steps: umbra 64.97 MiB, restic 66.09 MiB (data set 120 MiB).

In this data set 1 file was changed by the small-edit step.

## Updating

Run the script, paste the "full table" here and the "README table" into the README's "Measured"
section, and replace the conditions line in both places.
