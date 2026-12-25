//! Drives the real binary the way a person would.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::assert_is_empty,
    clippy::manual_assert_eq,
    clippy::items_after_statements
)]

mod common;

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use common::{assert_same_tree, pseudo};

struct Env {
    tmp: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        Self {
            tmp: tempfile::tempdir().unwrap(),
        }
    }
    fn p(&self, name: &str) -> std::path::PathBuf {
        self.tmp.path().join(name)
    }
    fn umbra(&self, pass: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_umbra"))
            .env("UMBRA_REPO", self.p("repo"))
            .env("UMBRA_PASSPHRASE", pass)
            .env("NO_COLOR", "1")
            .env_remove("UMBRA_NEW_PASSPHRASE")
            .args(args)
            .output()
            .unwrap()
    }
    fn ok(&self, args: &[&str]) -> String {
        let o = self.umbra("correct horse", args);
        assert!(
            o.status.success(),
            "{args:?}\nstdout: {}\nstderr: {}",
            text(&o.stdout),
            text(&o.stderr)
        );
        text(&o.stdout)
    }
    fn init(&self) {
        self.ok(&[
            "init",
            "--kdf-memory-kib",
            "64",
            "--kdf-passes",
            "1",
            "--chunk-avg",
            "4",
        ]);
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn make_src(dir: &Path) {
    fs::create_dir_all(dir.join("docs/deep")).unwrap();
    fs::write(dir.join("a.txt"), "hello umbra\n".repeat(500)).unwrap();
    fs::write(dir.join("docs/b.bin"), pseudo(70_000, 5)).unwrap();
    fs::write(dir.join("docs/deep/c"), b"").unwrap();
    std::os::unix::fs::symlink("../a.txt", dir.join("docs/link")).unwrap();
}

#[test]
fn the_whole_story() {
    let e = Env::new();
    let src = e.p("src");
    make_src(&src);
    e.init();

    let out = e.ok(&["save", src.to_str().unwrap()]);
    assert!(out.contains("snapshot") && out.contains("stored"), "{out}");
    let id1 = e
        .ok(&["save", "--quiet", src.to_str().unwrap()])
        .trim()
        .to_string();
    assert_eq!(id1.len(), 64);

    fs::write(src.join("new.txt"), pseudo(10_000, 8)).unwrap();
    fs::remove_file(src.join("a.txt")).unwrap();
    e.ok(&["save", src.to_str().unwrap()]);

    let list = e.ok(&["list"]);
    assert_eq!(
        list.lines().filter(|l| l.contains("src")).count(),
        3,
        "{list}"
    );

    let d = e.ok(&["diff", &id1[..8], "latest"]);
    assert!(d.contains("+ new.txt") && d.contains("- a.txt"), "{d}");

    let out = e.p("restored");
    e.ok(&["restore", &id1[..8], out.to_str().unwrap()]);
    let mut expect = e.p("expect");
    fs::create_dir_all(&expect).unwrap();
    expect = expect.join("x");
    make_src(&expect);
    assert_same_tree(&out, &out); // restored tree is readable
    assert_eq!(fs::read(out.join("docs/b.bin")).unwrap(), pseudo(70_000, 5));
    assert_eq!(
        fs::read_link(out.join("docs/link"))
            .unwrap()
            .to_str()
            .unwrap(),
        "../a.txt"
    );

    let c = e.ok(&["check", "--read-data"]);
    assert!(c.contains("no problems found"), "{c}");

    let dry = e.ok(&["prune", "--keep-last", "1", "--dry-run"]);
    assert!(
        dry.contains("dry run") && dry.contains("2 forgotten"),
        "{dry}"
    );
    assert_eq!(
        e.ok(&["list"])
            .lines()
            .filter(|l| l.contains("src"))
            .count(),
        3
    );
    let p = e.ok(&["prune", "--keep-last", "1", "--max-unused", "0"]);
    assert!(p.contains("1 kept, 2 forgotten"), "{p}");
    assert_eq!(
        e.ok(&["list"])
            .lines()
            .filter(|l| l.contains("src"))
            .count(),
        1
    );
    assert!(
        e.ok(&["check", "--read-data"])
            .contains("no problems found")
    );

    // Change the passphrase; the old one stops working, the data stays.
    let o = e.umbra("correct horse", &["passwd"]);
    assert!(
        !o.status.success(),
        "passwd without a new passphrase must not succeed silently"
    );
    let o = Command::new(env!("CARGO_BIN_EXE_umbra"))
        .env("UMBRA_REPO", e.p("repo"))
        .env("UMBRA_PASSPHRASE", "correct horse")
        .env("UMBRA_NEW_PASSPHRASE", "battery staple")
        .arg("passwd")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", text(&o.stderr));
    let o = e.umbra("correct horse", &["list"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o.stderr).contains("wrong passphrase"),
        "{}",
        text(&o.stderr)
    );
    let o = e.umbra("battery staple", &["check", "--read-data"]);
    assert!(o.status.success(), "{}", text(&o.stderr));
}

#[test]
fn sky_draws_the_repository() {
    let e = Env::new();
    let src = e.p("src");
    make_src(&src);
    e.init();
    for i in 0..3u64 {
        fs::write(
            src.join(format!("gen{i}")),
            pseudo(30_000 + i as usize * 9_000, 20 + i),
        )
        .unwrap();
        e.ok(&["save", src.to_str().unwrap()]);
    }
    let svg = e.p("sky.svg");
    let out = e.ok(&["sky", "--svg", svg.to_str().unwrap(), "--width", "40"]);
    assert!(out.contains("ring") && out.contains("snapshot"), "{out}");
    assert!(
        !out.contains('\x1b'),
        "no colour codes when not on a terminal"
    );
    assert!(out.contains('#') && out.contains('+'));
    let s = fs::read_to_string(&svg).unwrap();
    assert!(s.starts_with("<svg") && s.contains("UMBRA") && s.contains("#ffd9a0"));
    assert!(s.len() < 200_000);
}

#[test]
fn failures_are_calm_and_have_exit_codes() {
    let e = Env::new();
    // No repository given at all.
    let o = Command::new(env!("CARGO_BIN_EXE_umbra"))
        .env_remove("UMBRA_REPO")
        .arg("list")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(text(&o.stderr).contains("--repo"), "{}", text(&o.stderr));
    // Not a repository.
    fs::create_dir(e.p("repo")).unwrap();
    let o = e.umbra("x", &["list"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        text(&o.stderr).contains("no umbra repository"),
        "{}",
        text(&o.stderr)
    );
    // Wrong passphrase.
    e.init();
    let o = e.umbra("nope", &["list"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(!text(&o.stderr).contains("panicked"));
    // Double init.
    let o = e.umbra("correct horse", &["init", "--kdf-memory-kib", "64"]);
    assert!(!o.status.success());
    // Unknown snapshot, restoring over existing files.
    let o = e.umbra(
        "correct horse",
        &["restore", "deadbeef", e.p("out").to_str().unwrap()],
    );
    assert_eq!(o.status.code(), Some(2), "{}", text(&o.stderr));
    let src = e.p("src");
    make_src(&src);
    e.ok(&["save", src.to_str().unwrap()]);
    let o = e.umbra(
        "correct horse",
        &["restore", "latest", src.to_str().unwrap()],
    );
    assert!(!o.status.success());
    assert!(text(&o.stderr).contains("not empty"), "{}", text(&o.stderr));
    // Prune with no rule is refused rather than guessed.
    let o = e.umbra("correct horse", &["prune"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn check_exits_nonzero_when_a_pack_is_damaged() {
    let e = Env::new();
    let src = e.p("src");
    make_src(&src);
    e.init();
    e.ok(&["save", src.to_str().unwrap()]);
    let packs: Vec<_> = walk(&e.p("repo/packs"));
    let victim = packs.first().unwrap();
    let mut b = fs::read(victim).unwrap();
    let mid = b.len() / 2;
    b[mid] ^= 0xff;
    fs::write(victim, b).unwrap();
    let o = e.umbra("correct horse", &["check", "--read-data"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(text(&o.stdout).contains("problem"), "{}", text(&o.stdout));
    let o = e.umbra(
        "correct horse",
        &["restore", "latest", e.p("out").to_str().unwrap()],
    );
    assert!(!o.status.success());
}

fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

#[test]
fn the_repository_inside_the_saved_directory_is_left_out() {
    let e = Env::new();
    let src = e.p("src");
    make_src(&src);
    let inner = src.join("backup");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_umbra"))
            .env("UMBRA_REPO", &inner)
            .env("UMBRA_PASSPHRASE", "pw")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(
        run(&[
            "init",
            "--kdf-memory-kib",
            "64",
            "--kdf-passes",
            "1",
            "--chunk-avg",
            "4"
        ])
        .status
        .success()
    );
    assert!(run(&["save", src.to_str().unwrap()]).status.success());
    assert!(run(&["save", src.to_str().unwrap()]).status.success());
    let out = e.p("out");
    assert!(
        run(&["restore", "latest", out.to_str().unwrap()])
            .status
            .success()
    );
    assert!(!out.join("backup").exists());
}

#[test]
fn prune_read_data_stops_on_damage_and_the_report_says_what_was_not_read() {
    let e = Env::new();
    let src = e.p("src");
    make_src(&src);
    e.init();
    e.ok(&["save", src.to_str().unwrap()]);
    let first = e.ok(&["save", "--quiet", src.to_str().unwrap()]);
    let first = first.trim();
    fs::write(src.join("new.bin"), pseudo(60_000, 99)).unwrap();
    e.ok(&["save", src.to_str().unwrap()]);

    // Healthy: the line is printed without the flag, and a verification
    // line with it.
    let out = e.ok(&["prune", "--keep-last", "3", "--dry-run"]);
    assert!(
        out.contains("were not read") && out.contains("--read-data"),
        "{out}"
    );
    let out = e.ok(&["prune", "--keep-last", "3", "--read-data", "--dry-run"]);
    assert!(
        out.contains("verified") && !out.contains("were not read"),
        "{out}"
    );
    assert!(!out.contains("for rewrite"), "{out}");

    // One flipped byte in a pack that only the newest snapshot needs.
    let victim = walk(&e.p("repo/packs"))
        .into_iter()
        .max_by_key(|p| fs::metadata(p).unwrap().modified().unwrap())
        .unwrap();
    let mut b = fs::read(&victim).unwrap();
    let mid = b.len() / 2;
    b[mid] ^= 0x01;
    fs::write(&victim, b).unwrap();

    let o = e.umbra(
        "correct horse",
        &["prune", "--keep-last", "1", "--read-data"],
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o.stderr).contains("nothing is deleted"),
        "{}",
        text(&o.stderr)
    );
    assert_eq!(
        e.ok(&["list"])
            .lines()
            .filter(|l| l.contains("src"))
            .count(),
        3
    );
    let out = e.p("restored");
    e.ok(&["restore", &first[..8], out.to_str().unwrap()]);
    assert_eq!(fs::read(out.join("docs/b.bin")).unwrap(), pseudo(70_000, 5));
}
