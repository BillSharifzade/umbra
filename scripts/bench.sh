#!/usr/bin/env bash
# Reproduces every number in README.md.
#
#   scripts/bench.sh [MIB]          data set size in MiB (default 300)
#   ROUNDS=3                        repetitions; the table shows the best and the worst
#
# It builds the release binary, generates a deterministic data set with
# `examples/corpus.rs`, then times: a first save, a second save of unchanged
# data, a save after small in-place edits, a save after inserting bytes, and a
# restore. Repository growth after each step is the deduplication result.
# If restic is installed (or RESTIC names its binary) it repeats the same steps
# with restic, limited to the same number of threads. Without it, a restic
# container is used if Docker has the image; its wall times then include
# starting a container and are not comparable. The commands are printed.
set -euo pipefail
cd "$(dirname "$0")/.."

MIB=${1:-300}
ROUNDS=${ROUNDS:-3}
# On the disk that holds the repository, not on a memory-backed /tmp, where syncs cost nothing.
WORK=${UMBRA_BENCH_DIR:-$PWD/target/umbra-bench}
RESTIC_IMAGE=${RESTIC_IMAGE:-restic/restic:latest}
THREADS=2

cargo build --release --locked --bin umbra --example corpus >/dev/null 2>&1
UMBRA=$PWD/target/release/umbra
CORPUS=$PWD/target/release/examples/corpus

rm -rf "$WORK"
mkdir -p "$WORK"
DATA=$WORK/data
ROWS=$WORK/rows.txt
: >"$ROWS"
export UMBRA_PASSPHRASE=bench-passphrase

now() { date +%s.%N; }
secs() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.3f", b - a }'; }
mib() { awk -v b="$1" 'BEGIN { printf "%.2f", b / 1048576 }'; }
dirsize() { du -sb "$1" | cut -f1; }
peak() { sed -n 's/.*peak \([0-9.]*\) MiB.*/\1/p' | head -1; } # resident memory, includes the 64 MiB Argon2 buffer

RESTIC=${RESTIC:-$(command -v restic || true)}
HAVE_RESTIC=0
if [ -n "$RESTIC" ]; then
    HAVE_RESTIC=native; RESTIC_SRC=$DATA; RESTIC_WHAT=latest:$DATA; RESTIC_OUT=$WORK/restic-out/data
elif command -v docker >/dev/null 2>&1 && docker image inspect "$RESTIC_IMAGE" >/dev/null 2>&1; then
    HAVE_RESTIC=docker; RESTIC_SRC=/data; RESTIC_WHAT=latest; RESTIC_OUT=/out
fi

echo "machine:    $(lscpu | sed -n 's/^Model name: *//p'), $(nproc) threads visible, load average at start $(cut -d' ' -f1-3 /proc/loadavg)"
echo "filesystem: $(df -T "$WORK" | tail -1 | awk '{print $2}')"
echo "data:       $MIB MiB, $ROUNDS rounds, best and worst shown"
echo
echo "umbra:   umbra init                      (Argon2id 64 MiB x 3, chunks 256 KiB / 1 MiB / 4 MiB, zstd 3)"
echo "         umbra save --threads $THREADS DATA"
echo "         umbra restore latest OUT"
if [ "$HAVE_RESTIC" = native ]; then
    echo "restic:  $("$RESTIC" version)"
    echo "         GOMAXPROCS=$THREADS restic -r REPO init"
    echo "         GOMAXPROCS=$THREADS restic -r REPO backup DATA"
    echo "         GOMAXPROCS=$THREADS restic -r REPO restore latest:DATA --target OUT"
    echo "         (repository version 2, default compression and chunking)"
elif [ "$HAVE_RESTIC" = docker ]; then
    echo "restic:  $(docker run --rm --entrypoint restic "$RESTIC_IMAGE" version 2>/dev/null | head -1)"
    echo "         docker run --rm --memory=1g --cpus=$THREADS $RESTIC_IMAGE -r /repo init"
    echo "         docker run --rm --memory=1g --cpus=$THREADS ... $RESTIC_IMAGE -r /repo backup /data"
    echo "         docker run --rm --memory=1g --cpus=$THREADS ... $RESTIC_IMAGE -r /repo restore latest --target /out"
    echo "         (repository version 2, default compression and chunking)"
else
    echo "(restic comparison skipped: neither restic nor the image $RESTIC_IMAGE is available)"
fi

R() {
    if [ "$HAVE_RESTIC" = native ]; then
        GOMAXPROCS=$THREADS RESTIC_CACHE_DIR=$WORK/restic-cache RESTIC_PASSWORD=bench-passphrase \
            "$RESTIC" -r "$WORK/repo-restic" "$@"
        return
    fi
    docker run --rm --memory=1g --cpus=$THREADS --user "$(id -u):$(id -g)" \
        -e RESTIC_CACHE_DIR=/tmp/restic-cache -e RESTIC_PASSWORD=bench-passphrase \
        -v "$DATA":/data:ro -v "$WORK/repo-restic":/repo -v "$WORK/restic-out":/out \
        "$RESTIC_IMAGE" -r /repo "$@"
}

step() { # tool, repo dir, label, command...
    local tool=$1 repo=$2 label=$3; shift 3
    local before after t0 t1 cpu
    before=$(dirsize "$repo")
    t0=$(now)
    # CPU seconds (user + system) of the command and its children; unlike
    # wall time it hardly changes when other programs share the machine.
    cpu=$( { TIMEFORMAT='%3U %3S'; time "$@" >"$WORK/out.txt" 2>&1; } 2>&1 )
    t1=$(now)
    after=$(dirsize "$repo")
    [ "$tool" = restic ] && [ "$HAVE_RESTIC" = docker ] && cpu="0 0" # the docker client's own CPU time says nothing about the container
    echo "$tool|$label|$(secs "$t0" "$t1")|$((after - before))|$(peak <"$WORK/out.txt")|$(echo "$cpu" | awk '{ printf "%.3f", $1 + $2 }')" >>"$ROWS"
}

for round in $(seq "$ROUNDS"); do
    rm -rf "$DATA" "$WORK/restored" "$WORK/repo-umbra" "$WORK/repo-restic" "$WORK/restic-out" "$WORK/restic-cache"
    mkdir -p "$WORK/restic-out"
    "$CORPUS" gen "$DATA" "$MIB" 1 >"$WORK/gen.txt"
    [ "$round" = 1 ] && echo && echo "data set:   $(cat "$WORK/gen.txt")"
    DATA_BYTES=$(dirsize "$DATA")
    sleep 3 # files must be older than the first snapshot for the unchanged-file shortcut

    export UMBRA_REPO=$WORK/repo-umbra
    "$UMBRA" init >/dev/null
    U() { "$UMBRA" save --threads $THREADS "$DATA"; }
    step umbra "$UMBRA_REPO" "first save" U
    step umbra "$UMBRA_REPO" "second save, nothing changed" U
    E=$("$CORPUS" edit "$DATA" 7); sleep 3
    step umbra "$UMBRA_REPO" "save after small edits" U
    I=$("$CORPUS" insert "$DATA" 9); sleep 3
    step umbra "$UMBRA_REPO" "save after inserting bytes" U
    step umbra "$UMBRA_REPO" "restore latest" "$UMBRA" restore latest "$WORK/restored"
    diff -r "$DATA" "$WORK/restored" >/dev/null
    [ "$round" = 1 ] && echo "edit step:  $E; insert step: $I" && echo "restore:    identical to the source (diff -r)"
    echo "umbra|repository size|0|$(dirsize "$UMBRA_REPO")|" >>"$ROWS"

    if [ "$HAVE_RESTIC" != 0 ]; then
        # The same data set again, so that both tools see the same four steps.
        rm -rf "$DATA"; "$CORPUS" gen "$DATA" "$MIB" 1 >/dev/null; sleep 3
        mkdir -p "$WORK/repo-restic"
        R init >/dev/null 2>&1
        step restic "$WORK/repo-restic" "first save" R backup "$RESTIC_SRC"
        step restic "$WORK/repo-restic" "second save, nothing changed" R backup "$RESTIC_SRC"
        "$CORPUS" edit "$DATA" 7 >/dev/null; sleep 3
        step restic "$WORK/repo-restic" "save after small edits" R backup "$RESTIC_SRC"
        "$CORPUS" insert "$DATA" 9 >/dev/null; sleep 3
        step restic "$WORK/repo-restic" "save after inserting bytes" R backup "$RESTIC_SRC"
        step restic "$WORK/repo-restic" "restore latest" R restore "$RESTIC_WHAT" --target "$RESTIC_OUT"
        diff -r "$DATA" "$WORK/restic-out/data" >/dev/null
        echo "restic|repository size|0|$(dirsize "$WORK/repo-restic")|" >>"$ROWS"
    fi
done

DATA_MIB=$(mib "$DATA_BYTES")
# One awk program prints both tables; the first is the whole story (for
# docs/BENCHMARKS.md), the second is the short one for the README.
awk -F'|' -v data="$DATA_MIB" '
$2 != "repository size" {
    key = $1 "|" $2
    if (!(key in seen)) { seen[key] = 1; order[++n] = key; lo[key] = $3; hi[key] = $3; cpu[key] = $6 }
    if ($3 + 0 < lo[key] + 0) lo[key] = $3
    if ($3 + 0 > hi[key] + 0) hi[key] = $3
    if ($6 + 0 < cpu[key] + 0) cpu[key] = $6
    if (!(key in g)) g[key] = $4
    if ($5 + 0 > m[key] + 0) m[key] = $5
}
$2 == "repository size" { size[$1] = $4 }
END {
    print ""
    print "full table"
    print "| tool | step | wall, best (s) | wall, worst (s) | CPU (s) | repository growth (MiB) | peak memory |"
    print "|---|---|---:|---:|---:|---:|---|"
    for (i = 1; i <= n; i++) {
        key = order[i]; split(key, p, "|")
        printf "| %s | %s | %.2f | %.2f | %s | %.2f | %s |\n", p[1], p[2], lo[key], hi[key], (cpu[key] + 0 > 0 ? sprintf("%.2f", cpu[key]) : "-"), g[key] / 1048576, (m[key] ? m[key] " MiB" : "-")
    }
    for (tool in size) printf "\nrepository after all steps, %s: %.2f MiB (data set %s MiB)\n", tool, size[tool] / 1048576, data

    print ""
    print "README table"
    print "| step | umbra time (s) | restic time (s) | umbra CPU (s) | restic CPU (s) | umbra stored (MiB) | restic stored (MiB) |"
    print "|---|---:|---:|---:|---:|---:|---:|"
    for (i = 1; i <= n; i++) {
        key = order[i]; split(key, p, "|")
        if (p[1] != "umbra") continue
        rk = "restic|" p[2]
        timed = (rk in g && cpu[rk] + 0 > 0) # not for a container
        printf "| %s | %.2f | %s | %.2f | %s | %.2f | %s |\n", p[2], lo[key], (timed ? sprintf("%.2f", lo[rk]) : "-"), cpu[key], (timed ? sprintf("%.2f", cpu[rk]) : "-"), g[key] / 1048576, (rk in g ? sprintf("%.2f", g[rk] / 1048576) : "-")
    }
    printf "| repository after all steps | | | | | %.2f | %s |\n", size["umbra"] / 1048576, ("restic" in size ? sprintf("%.2f", size["restic"] / 1048576) : "-")
}' "$ROWS"
echo
echo "load average at the end: $(cut -d' ' -f1-3 /proc/loadavg)"
rm -rf "$WORK"
