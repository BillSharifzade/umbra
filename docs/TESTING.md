# Testing

111 tests (70 unit, 41 integration), run with `cargo test`. `cargo fmt --check` and
`cargo clippy --all-targets --all-features -- -D warnings` are clean; CI runs both, the tests and a
release build.

## Round trip: `tests/roundtrip.rs`

A property test generates trees with empty files, names that are not valid UTF-8, deep nesting, odd
modes and times, symlinks, and files with holes; saves and restores each; compares everything
including times. Other cases: a 40 MiB sparse file, nesting 90 deep, a second save of an unchanged
tree that stores nothing and reads nothing, files that are truncated, extended or rewritten between
listing and reading, files that cannot be opened, and excludes.

## Crashes: `tests/faults.rs`

A storage wrapper counts operations and kills the repository at operation *n*, once before it takes
effect and once after, for every *n* in a first save, a second save and a prune. After each crash the
test opens the repository, runs `check`, restores every snapshot that should exist, then saves and
prunes again. Two more tests run a complete save at every operation of a prune, and a complete prune
at every operation of a save.

What this does not cover: it models operations that are atomic and immediately durable. It cannot
show that a real filesystem makes a directory entry durable (see "Durability" in
[DESIGN.md](DESIGN.md)); that rests on the `fsync` calls in `src/storage/local.rs`, which are not
exercised by a power-cut test.

## Prune safety: `tests/prune_safety.rs`

When the newest snapshot is damaged (its packs deleted, truncated, or with a destroyed footer; its
snapshot object corrupted; a pack that must be rewritten containing a flipped byte), `prune
--keep-last 1` must fail, leave every older snapshot listed and restorable, and write no tombstone.
With `--read-data` a flipped byte inside a pack that only the newest snapshot needs
also stops prune, in the library and through the binary (exit status 1, three snapshots
still listed, the oldest restores); without the flag the same damage is not seen, and
the report says the contents were not read. A last test checks that prune removes old `.tmp-*` leftovers on disk and leaves young ones.

## Tampering: `tests/tamper.rs`

Every object in a repository is deleted, bit-flipped in three places, shortened by one byte and by
half, emptied, extended, and replaced with another object. `check --read-data` must report each one,
and a restore must either fail or produce the right bytes. The test also asserts the one exception
(deleting the newest snapshot) and the other documented blind spots, so the limits in the README
cannot drift from the code. Another test checks that no nonce occurs twice in a whole repository.
Wrong passphrases fail cleanly.

## Hostile repositories: `tests/hostile.rs`

Validly encrypted snapshots are built by hand that contain `..`, `/`, NUL, duplicate names, a
symlink followed by a directory of the same name, setuid files, and chunk lengths that lie. Restore
must write nothing outside the destination and stay inside its byte budget.

## The binary: `tests/cli.rs`

Runs `umbra` as a person would, including exit codes and error messages.

## Unit and property tests

The varint codec, the chunker (concatenation, size limits, shift resistance, secret dependence), tree
and snapshot decoding against arbitrary bytes, pack parsing, bounded decompression of a bomb, the
key schedule and its parameter bounds, storage name validation, the local backend, the prune policy,
and the sky geometry.
