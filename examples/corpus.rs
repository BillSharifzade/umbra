//! Deterministic test data for `scripts/bench.sh`.
//!
//! ```text
//! corpus gen DIR MIB SEED     create about MIB mebibytes of mixed files
//! corpus edit DIR SEED        overwrite a few bytes in about 2% of the files
//! corpus insert DIR SEED      insert 37 bytes into the middle of the 4 largest files
//! corpus remove DIR SEED      delete about 4% of the files
//! ```
//!
//! The mix is source-like text (compressible), random binary (not), and a few
//! large files, spread over nested directories. Nothing is read from
//! anywhere else.

#![allow(clippy::indexing_slicing)]

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for c in buf.chunks_mut(8) {
            let b = self.next().to_le_bytes();
            c.copy_from_slice(&b[..c.len()]);
        }
    }
}

const WORDS: &[&str] = &[
    "fn", "let", "mut", "match", "impl", "struct", "return", "self", "Self", "pub", "use", "crate",
    "Result", "Option", "Vec", "String", "u64", "usize", "async", "await", "loop", "while", "for",
    "in", "if", "else", "const", "static", "trait", "where", "error", "buffer", "index", "chunk",
    "snapshot", "storage", "object", "pack", "name", "key",
];

fn text(rng: &mut Rng, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 64);
    while out.len() < len {
        let words = 2 + rng.below(9);
        for i in 0..words {
            if i > 0 {
                out.push(b' ');
            }
            out.extend_from_slice(WORDS[rng.below(WORDS.len() as u64) as usize].as_bytes());
        }
        out.extend_from_slice(format!(" // {}\n", rng.below(100_000)).as_bytes());
    }
    out.truncate(len);
    out
}

fn random(rng: &mut Rng, len: usize) -> Vec<u8> {
    let mut v = vec![0u8; len];
    rng.fill(&mut v);
    v
}

fn files(dir: &Path, out: &mut Vec<(PathBuf, u64)>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut kids: Vec<_> = rd.flatten().collect();
    kids.sort_by_key(fs::DirEntry::file_name);
    for e in kids {
        let p = e.path();
        match e.metadata() {
            Ok(m) if m.is_dir() => files(&p, out),
            Ok(m) if m.is_file() => out.push((p, m.len())),
            _ => {}
        }
    }
}

fn generate(dir: &Path, mib: u64, seed: u64) -> std::io::Result<()> {
    let mut rng = Rng(seed | 1);
    let target = mib * 1024 * 1024;
    let mut total = 0u64;
    let mut n = 0u64;
    while total < target {
        let depth = 1 + rng.below(4);
        let mut p = dir.to_path_buf();
        for _ in 0..depth {
            p.push(format!("d{:02}", rng.below(12)));
        }
        fs::create_dir_all(&p)?;
        let (len, kind) = match rng.below(100) {
            0..=54 => (2048 + rng.below(46 * 1024), 0),
            55..=84 => (4096 + rng.below(1024 * 1024), 1),
            85..=96 => (256 * 1024 + rng.below(3 * 1024 * 1024), 0),
            _ => (8 * 1024 * 1024 + rng.below(24 * 1024 * 1024), rng.below(2)),
        };
        let len = len.min(target - total + 4096) as usize;
        let data = if kind == 0 {
            text(&mut rng, len)
        } else {
            random(&mut rng, len)
        };
        p.push(format!("f{n:05}.{}", if kind == 0 { "rs" } else { "bin" }));
        fs::write(&p, &data)?;
        total += len as u64;
        n += 1;
    }
    println!("{n} files, {total} bytes");
    Ok(())
}

fn edit(dir: &Path, seed: u64) -> std::io::Result<()> {
    let mut rng = Rng(seed | 1);
    let mut all = Vec::new();
    files(dir, &mut all);
    let mut touched = 0;
    for (p, len) in all {
        if len < 64 || rng.below(50) != 0 {
            continue;
        }
        let mut f = fs::OpenOptions::new().read(true).write(true).open(&p)?;
        for _ in 0..3 {
            let off = rng.below(len - 16);
            f.seek(SeekFrom::Start(off))?;
            let mut b = [0u8; 16];
            f.read_exact(&mut b)?;
            for x in &mut b {
                *x ^= 0x5a;
            }
            f.seek(SeekFrom::Start(off))?;
            f.write_all(&b)?;
        }
        touched += 1;
    }
    println!("edited {touched} files");
    Ok(())
}

fn insert(dir: &Path, seed: u64) -> std::io::Result<()> {
    let mut rng = Rng(seed | 1);
    let mut all = Vec::new();
    files(dir, &mut all);
    all.sort_by_key(|(_, l)| std::cmp::Reverse(*l));
    for (p, len) in all.into_iter().take(4) {
        let mut data = fs::read(&p)?;
        let at = (len / 2 + rng.below(len / 4 + 1)) as usize;
        let at = at.min(data.len());
        data.splice(
            at..at,
            b"-- 37 bytes inserted by the benchmark --"
                .iter()
                .copied()
                .take(37),
        );
        fs::write(&p, data)?;
    }
    println!("inserted 37 bytes into 4 files");
    Ok(())
}

fn remove(dir: &Path, seed: u64) -> std::io::Result<()> {
    let mut rng = Rng(seed | 1);
    let mut all = Vec::new();
    files(dir, &mut all);
    let mut gone = 0;
    for (p, _) in all {
        if rng.below(25) == 0 {
            fs::remove_file(p)?;
            gone += 1;
        }
    }
    println!("removed {gone} files");
    Ok(())
}

fn main() -> ExitCode {
    let a: Vec<String> = std::env::args().collect();
    let num = |i: usize| a.get(i).and_then(|s| s.parse::<u64>().ok());
    let res = match (a.get(1).map(String::as_str), a.get(2), num(3), num(4)) {
        (Some("gen"), Some(d), Some(mib), Some(seed)) => generate(Path::new(d), mib, seed),
        (Some("edit"), Some(d), Some(seed), _) => edit(Path::new(d), seed),
        (Some("insert"), Some(d), Some(seed), _) => insert(Path::new(d), seed),
        (Some("remove"), Some(d), Some(seed), _) => remove(Path::new(d), seed),
        _ => {
            eprintln!(
                "usage: corpus gen DIR MIB SEED | edit DIR SEED | insert DIR SEED | remove DIR SEED"
            );
            return ExitCode::from(2);
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("corpus: {e}");
            ExitCode::FAILURE
        }
    }
}
