//! The `umbra` command line.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use zeroize::Zeroizing;

use umbra::check::{CheckOptions, check};
use umbra::chunker::ChunkParams;
use umbra::crypto::KdfParams;
use umbra::diff::{Change, diff};
use umbra::error::{Error, Result};
use umbra::format;
use umbra::id::Id;
use umbra::prune::{Policy, PruneOptions, prune};
use umbra::repo::{InitOptions, Repository};
use umbra::restore::{RestoreOptions, restore};
use umbra::save::{Progress, SaveOptions, save};
use umbra::sky::Sky;
use umbra::storage::LocalStorage;
use umbra::timefmt;

#[derive(Parser)]
#[command(
    name = "umbra",
    version,
    about = "Encrypted, deduplicating snapshots of a directory.",
    long_about = "Encrypted, deduplicating snapshots of a directory.\n\n\
The repository learns as little as possible about what it holds: names, sizes and \
boundaries of chunks depend on a secret derived from your passphrase.",
    after_help = "The passphrase is read from --passphrase-file, then $UMBRA_PASSPHRASE, then asked for on the terminal."
)]
struct Cli {
    /// Repository directory.
    #[arg(short, long, global = true, env = "UMBRA_REPO", value_name = "DIR")]
    repo: Option<PathBuf>,
    /// Read the passphrase from the first line of this file.
    #[arg(long, global = true, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create an empty repository.
    Init(InitArgs),
    /// Take a snapshot of a directory.
    Save(SaveArgs),
    /// List snapshots.
    List,
    /// Restore a snapshot into an empty directory.
    Restore(RestoreArgs),
    /// Show what changed between two snapshots.
    Diff(DiffArgs),
    /// Verify the repository.
    Check(CheckArgs),
    /// Forget old snapshots and reclaim space.
    ///
    /// Nothing is forgotten unless every snapshot that is kept can be read and
    /// every blob it needs is present. Without `--read-data` the contents of
    /// those blobs are not read, so a flipped byte inside a chunk goes
    /// unnoticed; give `--read-data` (or run `umbra check --read-data` first)
    /// whenever older snapshots are being forgotten.
    Prune(PruneArgs),
    /// Change the passphrase. No data is re-encrypted.
    Passwd(PasswdArgs),
    /// Draw the repository: what each snapshot added and what it shares.
    Sky(SkyArgs),
}

#[derive(Args)]
struct InitArgs {
    /// Argon2id memory cost in MiB.
    #[arg(long, default_value_t = 64, value_name = "MIB")]
    kdf_memory: u32,
    /// Argon2id passes.
    #[arg(long, default_value_t = 3)]
    kdf_passes: u32,
    /// Average chunk size in KiB (power of two).
    #[arg(long, default_value_t = 1024, value_name = "KIB")]
    chunk_avg: u32,
    /// Argon2id memory in KiB; for tests only.
    #[arg(long, hide = true)]
    kdf_memory_kib: Option<u32>,
}

#[derive(Args)]
struct SaveArgs {
    /// Directory to save.
    path: PathBuf,
    /// Skip names matching this pattern (`*` and `?`; with a `/` it matches the path inside the saved directory). Repeatable.
    #[arg(long, value_name = "PATTERN")]
    exclude: Vec<String>,
    /// zstd level, 0 to 19 (0 stores uncompressed).
    #[arg(long, default_value_t = 3, value_name = "LEVEL")]
    compression: i32,
    /// Read every file again even if it looks unchanged.
    #[arg(long)]
    rehash: bool,
    /// Worker threads (default: up to 4).
    #[arg(long, default_value_t = 0)]
    threads: usize,
    /// Print only the snapshot id.
    #[arg(short, long)]
    quiet: bool,
}

#[derive(Args)]
struct RestoreArgs {
    /// Snapshot id (4 or more hex digits) or `latest`.
    snapshot: String,
    /// Destination: must not exist or be an empty directory.
    dest: PathBuf,
    /// Restore only this path inside the snapshot.
    #[arg(long, value_name = "PATH")]
    only: Option<String>,
    /// Stop once this much has been written (for example 10G).
    #[arg(long, value_name = "SIZE")]
    max_size: Option<String>,
}

#[derive(Args)]
struct DiffArgs {
    /// Older snapshot.
    old: String,
    /// Newer snapshot (default: latest).
    #[arg(default_value = "latest")]
    new: String,
}

#[derive(Args)]
struct CheckArgs {
    /// Also read, decrypt and verify every blob.
    #[arg(long)]
    read_data: bool,
}

#[derive(Args)]
struct PruneArgs {
    #[arg(long, value_name = "N")]
    keep_last: Option<usize>,
    #[arg(long, value_name = "N")]
    keep_daily: Option<usize>,
    #[arg(long, value_name = "N")]
    keep_weekly: Option<usize>,
    #[arg(long, value_name = "N")]
    keep_monthly: Option<usize>,
    /// Keep everything newer than this (for example 30d, 12h).
    #[arg(long, value_name = "AGE")]
    keep_within: Option<String>,
    /// Forget this snapshot whatever the keep rules say. Repeatable.
    #[arg(long, value_name = "ID")]
    forget: Vec<String>,
    /// Rewrite a pack when more than this percentage of it is unneeded.
    #[arg(long, default_value_t = 25, value_name = "PERCENT")]
    max_unused: u32,
    /// Treat a save that has been silent for this long as dead.
    #[arg(long, default_value = "24h", value_name = "AGE")]
    claim_ttl: String,
    /// Treat a prune that has been silent for this long as dead.
    #[arg(long, default_value = "2h", value_name = "AGE")]
    lock_ttl: String,
    /// Say what would happen and change nothing.
    #[arg(short = 'n', long)]
    dry_run: bool,
    /// Before forgetting anything, read and authenticate every blob the
    /// snapshots to keep need, and stop if one is damaged.
    #[arg(long)]
    read_data: bool,
}

#[derive(Args)]
struct PasswdArgs {
    /// Read the new passphrase from this file instead of asking.
    #[arg(long, value_name = "FILE")]
    new_passphrase_file: Option<PathBuf>,
}

#[derive(Args)]
struct SkyArgs {
    /// Write the picture as an SVG file as well.
    #[arg(long, value_name = "FILE")]
    svg: Option<PathBuf>,
    /// Number of newest snapshots drawn.
    #[arg(long, default_value_t = 14, value_name = "N")]
    rings: usize,
    /// Width of the terminal picture in columns.
    #[arg(long, value_name = "COLS")]
    width: Option<usize>,
    /// Do not print the terminal picture.
    #[arg(long)]
    no_terminal: bool,
}

// ---- presentation ----------------------------------------------------------

struct Style {
    on: bool,
}

impl Style {
    fn detect() -> Self {
        let on = std::io::stdout().is_terminal()
            && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
            && std::env::var("TERM").is_ok_and(|t| t != "dumb");
        Self { on }
    }
    fn accent(&self, s: &str) -> String {
        if self.on {
            format!("\x1b[38;2;255;217;160m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    fn dim(&self, s: &str) -> String {
        if self.on {
            format!("\x1b[2m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    fn bold(&self, s: &str) -> String {
        if self.on {
            format!("\x1b[1m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    fn head(&self, verb: &str, what: &str) {
        println!();
        println!(
            "  {}  {}  {}",
            self.bold("umbra"),
            self.accent(verb),
            self.dim(what)
        );
        println!("  {}", self.dim(&"\u{2500}".repeat(56)));
    }
    fn row(&self, label: &str, value: &str) {
        println!("  {}  {value}", self.dim(&format!("{label:<10}")));
    }
}

// ---- plumbing --------------------------------------------------------------

fn passphrase_from(
    file: Option<&Path>,
    env: &str,
    prompt: &str,
    confirm: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(f) = file {
        let text = Zeroizing::new(
            std::fs::read_to_string(f)
                .map_err(|e| Error::io(format!("reading {}", f.display()), e))?,
        );
        let line = text.lines().next().unwrap_or("");
        return Ok(Zeroizing::new(line.as_bytes().to_vec()));
    }
    if let Ok(v) = std::env::var(env) {
        return Ok(Zeroizing::new(Zeroizing::new(v).as_bytes().to_vec()));
    }
    if std::io::stdin().is_terminal() {
        let first = Zeroizing::new(
            rpassword::prompt_password(prompt).map_err(|e| Error::io("reading passphrase", e))?,
        );
        if confirm {
            let again = Zeroizing::new(
                rpassword::prompt_password("Again: ")
                    .map_err(|e| Error::io("reading passphrase", e))?,
            );
            if *first != *again {
                return Err(Error::Usage("the passphrases differ".into()));
            }
        }
        return Ok(Zeroizing::new(first.as_bytes().to_vec()));
    }
    let mut line = Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| Error::io("reading passphrase from stdin", e))?;
    Ok(Zeroizing::new(
        line.trim_end_matches(['\n', '\r']).as_bytes().to_vec(),
    ))
}

struct Ctx<'a> {
    cli: &'a Cli,
    style: Style,
}

impl Ctx<'_> {
    fn repo_dir(&self) -> Result<&Path> {
        self.cli.repo.as_deref().ok_or_else(|| {
            Error::Usage("no repository given: use --repo DIR or set UMBRA_REPO".into())
        })
    }

    fn pass(&self, prompt: &str, confirm: bool) -> Result<Zeroizing<Vec<u8>>> {
        passphrase_from(
            self.cli.passphrase_file.as_deref(),
            "UMBRA_PASSPHRASE",
            prompt,
            confirm,
        )
    }

    fn open(&self) -> Result<Repository> {
        let dir = self.repo_dir()?;
        let storage = LocalStorage::open(dir)?;
        let pw = self.pass("Passphrase: ", false)?;
        Repository::open(Arc::new(storage), &pw)
    }
}

fn parse_age(s: &str) -> Result<i64> {
    timefmt::parse_duration(s)
        .ok_or_else(|| Error::Usage(format!("{s:?} is not an age like 30d, 12h or 90m")))
}

fn short(id: &Id) -> String {
    id.short(8)
}

// ---- commands --------------------------------------------------------------

fn cmd_init(cx: &Ctx, a: &InitArgs) -> Result<()> {
    let dir = cx.repo_dir()?;
    let kib = a
        .kdf_memory_kib
        .unwrap_or_else(|| a.kdf_memory.saturating_mul(1024));
    let avg = a.chunk_avg.saturating_mul(1024);
    let opts = InitOptions {
        kdf: KdfParams {
            memory_kib: kib,
            iterations: a.kdf_passes,
            lanes: 4.min(kib / 8).max(1),
        },
        chunk: ChunkParams {
            min: avg / 4,
            avg,
            max: avg.saturating_mul(4),
        },
    };
    let pw = cx.pass("New passphrase: ", true)?;
    let storage = LocalStorage::create(dir)?;
    let repo = Repository::init(Arc::new(storage), &pw, opts)?;
    cx.style.head("init", &dir.display().to_string());
    cx.style
        .row("created", &umbra::id::hex(&repo.config().repo_id));
    cx.style.row(
        "key",
        &format!(
            "Argon2id, {} MiB, {} passes",
            opts.kdf.memory_kib / 1024,
            opts.kdf.iterations
        ),
    );
    cx.style.row(
        "chunks",
        &format!(
            "{} avg, content-defined, secret boundaries",
            format::bytes(u64::from(avg))
        ),
    );
    println!();
    println!(
        "  {}",
        cx.style
            .dim("There is no way to recover the passphrase. Keep it somewhere safe.")
    );
    Ok(())
}

fn cmd_save(cx: &Ctx, a: &SaveArgs) -> Result<()> {
    let repo = cx.open()?;
    let progress = Arc::new(Progress::default());
    let done = Arc::new(AtomicBool::new(false));
    let tty = std::io::stderr().is_terminal() && !a.quiet;
    let ticker = tty.then(|| {
        let (p, d) = (progress.clone(), done.clone());
        std::thread::spawn(move || {
            while !d.load(Ordering::Relaxed) {
                eprint!(
                    "\r  {} files  {} read  {} stored   ",
                    format::count(p.files.load(Ordering::Relaxed)),
                    format::bytes(p.bytes_read.load(Ordering::Relaxed)),
                    format::bytes(p.bytes_stored.load(Ordering::Relaxed)),
                );
                std::thread::sleep(Duration::from_millis(120));
            }
            eprint!("\r{}\r", " ".repeat(70));
        })
    });
    let mut skip = Vec::new();
    if let Ok(r) = std::fs::canonicalize(cx.repo_dir()?) {
        skip.push(r);
    }
    let opts = SaveOptions {
        excludes: a.exclude.clone(),
        skip_paths: skip,
        compression: a.compression,
        threads: a.threads,
        rehash: a.rehash,
        progress: Some(progress),
        on_open: None,
    };
    let res = save(&repo, &a.path, &opts);
    done.store(true, Ordering::Relaxed);
    if let Some(t) = ticker {
        let _ = t.join();
    }
    let rep = res?;
    if a.quiet {
        println!("{}", rep.id.hex());
        return Ok(());
    }
    let s = &rep.snapshot.stats;
    let st = &cx.style;
    st.head("save", &a.path.display().to_string());
    st.row("snapshot", &st.accent(&short(&rep.id)));
    st.row(
        "saved",
        &format!(
            "{} files, {} dirs, {} links   {}",
            format::count(s.files),
            format::count(s.dirs),
            format::count(s.symlinks),
            st.dim(&format::bytes(s.bytes))
        ),
    );
    let unchanged = if rep.files_unchanged > 0 {
        st.dim(&format!(
            "   {} unchanged files not re-read",
            format::count(rep.files_unchanged)
        ))
    } else {
        String::new()
    };
    st.row(
        "read",
        &format!("{} from disk{unchanged}", format::bytes(rep.bytes_read)),
    );
    let pct = if s.bytes == 0 {
        0.0
    } else {
        s.new_bytes as f64 * 100.0 / s.bytes as f64
    };
    st.row(
        "stored",
        &format!(
            "+{}   {}",
            st.accent(&format::bytes(s.new_bytes)),
            st.dim(&format!(
                "{pct:.1}% of the size, {} new blobs",
                format::count(s.new_blobs)
            ))
        ),
    );
    let rate = if rep.elapsed.as_secs_f64() > 0.0 {
        s.bytes as f64 / rep.elapsed.as_secs_f64()
    } else {
        0.0
    };
    st.row(
        "time",
        &format!(
            "{}   {}",
            format::duration(rep.elapsed),
            st.dim(&format!("{}/s of data covered", format::bytes(rate as u64)))
        ),
    );
    if let Some(p) = rep.parent {
        st.row("parent", &short(&p));
    }
    if let Some(kib) = peak_rss_kib() {
        st.row("memory", &format!("peak {}", format::bytes(kib * 1024)));
    }
    for w in rep.warnings.iter().take(20) {
        eprintln!(
            "  {} {}",
            st.accent("warning"),
            format::printable(w.as_bytes())
        );
    }
    if rep.warnings.len() > 20 {
        eprintln!(
            "  {} {} more warnings",
            st.accent("warning"),
            rep.warnings.len() - 20
        );
    }
    Ok(())
}

fn peak_rss_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.split_whitespace().next())
        .and_then(|n| n.parse().ok())
}

fn cmd_list(cx: &Ctx) -> Result<()> {
    let repo = cx.open()?;
    let set = repo.load_snapshots()?;
    let st = &cx.style;
    st.head("list", &cx.repo_dir()?.display().to_string());
    if set.items.is_empty() {
        println!("  {}", st.dim("no snapshots yet"));
    } else {
        println!(
            "  {}",
            st.dim(&format!(
                "{:<9} {:<20} {:>8} {:>10} {:>10}  {}",
                "ID", "SAVED (UTC)", "FILES", "SIZE", "ADDED", "PATH"
            ))
        );
        for r in &set.items {
            let s = &r.snap.stats;
            println!(
                "  {} {:<20} {:>8} {:>10} {:>10}  {}",
                st.accent(&format!("{:<9}", short(&r.id))),
                timefmt::format(r.snap.time),
                format::count(s.files),
                format::bytes(s.bytes),
                format::bytes(s.new_bytes),
                format::printable(&r.snap.path)
            );
        }
    }
    for (name, e) in &set.bad {
        eprintln!("  {} {name}: {e}", st.accent("warning"));
    }
    Ok(())
}

fn cmd_restore(cx: &Ctx, a: &RestoreArgs) -> Result<()> {
    let repo = cx.open()?;
    let set = repo.load_snapshots()?;
    let rec = set.resolve(&a.snapshot)?;
    let max = a
        .max_size
        .as_deref()
        .map(|s| {
            format::parse_size(s)
                .ok_or_else(|| Error::Usage(format!("{s:?} is not a size like 500M or 10G")))
        })
        .transpose()?;
    let rep = restore(
        &repo,
        &rec.snap.root,
        &a.dest,
        &RestoreOptions {
            only: a.only.clone(),
            max_bytes: max,
            threads: 0,
        },
    )?;
    let st = &cx.style;
    st.head(
        "restore",
        &format!("{} -> {}", short(&rec.id), a.dest.display()),
    );
    st.row(
        "restored",
        &format!(
            "{} files, {} dirs, {} links",
            format::count(rep.files),
            format::count(rep.dirs),
            format::count(rep.symlinks)
        ),
    );
    let rate = if rep.elapsed.as_secs_f64() > 0.0 {
        rep.bytes as f64 / rep.elapsed.as_secs_f64()
    } else {
        0.0
    };
    st.row(
        "size",
        &format!(
            "{}   {}",
            format::bytes(rep.bytes),
            st.dim(&format!(
                "in {}  ({}/s)",
                format::duration(rep.elapsed),
                format::bytes(rate as u64)
            ))
        ),
    );
    if let Some(kib) = peak_rss_kib() {
        st.row("memory", &format!("peak {}", format::bytes(kib * 1024)));
    }
    if !rep.errors.is_empty() {
        for e in rep.errors.iter().take(20) {
            eprintln!(
                "  {} {}",
                st.accent("error"),
                format::printable(e.as_bytes())
            );
        }
        return Err(Error::corrupt(format!(
            "{} entries could not be restored",
            rep.errors.len()
        )));
    }
    Ok(())
}

fn cmd_diff(cx: &Ctx, a: &DiffArgs) -> Result<()> {
    let repo = cx.open()?;
    let set = repo.load_snapshots()?;
    let (old, new) = (set.resolve(&a.old)?, set.resolve(&a.new)?);
    let index = repo.load_index()?;
    let changes = diff(&repo, &index, &old.snap.root, &new.snap.root)?;
    let st = &cx.style;
    st.head("diff", &format!("{} -> {}", short(&old.id), short(&new.id)));
    let (mut added, mut removed, mut modified) = (0u64, 0u64, 0u64);
    for c in &changes {
        let path = format::printable(&c.path) + if c.is_dir { "/" } else { "" };
        let (mark, note) = match &c.change {
            Change::Added => {
                added += c.files;
                (
                    "+",
                    format!(
                        "{} files, {}",
                        format::count(c.files),
                        format::bytes(c.size_new)
                    ),
                )
            }
            Change::Removed => {
                removed += c.files;
                (
                    "-",
                    format!(
                        "{} files, {}",
                        format::count(c.files),
                        format::bytes(c.size_old)
                    ),
                )
            }
            Change::Modified {
                content,
                mode,
                mtime,
                kind,
            } => {
                modified += 1;
                let mut parts = Vec::new();
                if *kind {
                    parts.push("type changed".to_string());
                }
                if *content {
                    let d = i128::from(c.size_new) - i128::from(c.size_old);
                    parts.push(format!(
                        "content {}{}",
                        if d >= 0 { "+" } else { "-" },
                        format::bytes(d.unsigned_abs() as u64)
                    ));
                }
                if *mode {
                    parts.push("mode".into());
                }
                if *mtime && !*content {
                    parts.push("time only".into());
                }
                ("~", parts.join(", "))
            }
        };
        let colored = match mark {
            "+" | "~" => st.accent(mark),
            _ => st.dim(mark),
        };
        println!("  {colored} {path:<44} {}", st.dim(&note));
    }
    println!();
    println!(
        "  {}",
        st.dim(&format!(
            "{} added, {} removed, {} modified",
            format::count(added),
            format::count(removed),
            format::count(modified)
        ))
    );
    Ok(())
}

fn cmd_check(cx: &Ctx, a: &CheckArgs) -> Result<()> {
    let repo = cx.open()?;
    let started = std::time::Instant::now();
    let rep = check(
        &repo,
        CheckOptions {
            read_data: a.read_data,
        },
    )?;
    let st = &cx.style;
    st.head("check", &cx.repo_dir()?.display().to_string());
    st.row("snapshots", &format::count(rep.snapshots as u64));
    st.row("packs", &format::count(rep.packs as u64));
    st.row(
        "blobs",
        &format!(
            "{} directories, {} chunks",
            format::count(rep.trees as u64),
            format::count(rep.chunks as u64)
        ),
    );
    if a.read_data {
        st.row(
            "verified",
            &format!(
                "{} read and decrypted in {}",
                format::bytes(rep.bytes_verified),
                format::duration(started.elapsed())
            ),
        );
    } else {
        st.row(
            "verified",
            &st.dim("structure only; use --read-data to decrypt every blob"),
        );
    }
    for n in &rep.notes {
        st.row("note", &st.dim(n));
    }
    if rep.ok() {
        println!();
        println!("  {}", st.accent("no problems found"));
        Ok(())
    } else {
        println!();
        for p in rep.problems.iter().take(50) {
            println!(
                "  {} {}  {}",
                st.accent("problem"),
                format::printable(p.object.as_bytes()),
                format::printable(p.what.as_bytes())
            );
        }
        if rep.problems.len() > 50 {
            println!("  ... and {} more", rep.problems.len() - 50);
        }
        Err(Error::corrupt(format!(
            "{} problems found",
            rep.problems.len()
        )))
    }
}

fn cmd_prune(cx: &Ctx, a: &PruneArgs) -> Result<()> {
    let repo = cx.open()?;
    let set = repo.load_snapshots()?;
    let mut forget = Vec::new();
    for f in &a.forget {
        forget.push(set.resolve(f)?.id);
    }
    let policy = Policy {
        keep_last: a.keep_last,
        keep_daily: a.keep_daily,
        keep_weekly: a.keep_weekly,
        keep_monthly: a.keep_monthly,
        keep_within_secs: a.keep_within.as_deref().map(parse_age).transpose()?,
        forget,
    };
    if a.max_unused > 100 {
        return Err(Error::Usage(
            "--max-unused is a percentage from 0 to 100".into(),
        ));
    }
    let opts = PruneOptions {
        policy,
        dry_run: a.dry_run,
        max_unused: f64::from(a.max_unused) / 100.0,
        claim_ttl_secs: parse_age(&a.claim_ttl)?,
        lock_ttl_secs: parse_age(&a.lock_ttl)?,
        read_data: a.read_data,
        now: None,
    };
    let rep = prune(&repo, &opts)?;
    let st = &cx.style;
    st.head(
        if a.dry_run {
            "prune (dry run)"
        } else {
            "prune"
        },
        &cx.repo_dir()?.display().to_string(),
    );
    st.row(
        "snapshots",
        &format!("{} kept, {} forgotten", rep.kept, rep.forgotten.len()),
    );
    for id in &rep.forgotten {
        println!("  {}  {}", st.dim(&" ".repeat(10)), st.dim(&short(id)));
    }
    match rep.data_verified {
        Some(bytes) => st.row(
            "data",
            &format!(
                "contents of the kept snapshots verified ({} read)",
                format::bytes(bytes)
            ),
        ),
        None => st.row(
            "data",
            &format!(
                "contents of the kept snapshots were not read; add {} to verify them",
                st.accent("--read-data")
            ),
        ),
    }
    let (rm, rw) = if a.dry_run {
        ("would remove", "would rewrite")
    } else {
        ("removed", "rewrote")
    };
    st.row(
        "packs",
        &format!("{rm} {}, {rw} {}", rep.packs_removed, rep.packs_rewritten),
    );
    if rep.packs_protected > 0 {
        st.row(
            "protected",
            &format!("{} packs held by saves in progress", rep.packs_protected),
        );
    }
    if rep.temporaries_removed > 0 {
        st.row(
            "tidied",
            &format!(
                "{} leftovers of interrupted writes",
                rep.temporaries_removed
            ),
        );
    }
    st.row(
        "space",
        &format!(
            "{} {}",
            st.accent(&format::bytes(rep.bytes_freed)),
            if a.dry_run {
                "reclaimable"
            } else {
                "reclaimed"
            }
        ),
    );
    for w in &rep.warnings {
        eprintln!("  {} {w}", st.accent("warning"));
    }
    Ok(())
}

fn cmd_passwd(cx: &Ctx, a: &PasswdArgs) -> Result<()> {
    let mut repo = cx.open()?;
    let new = passphrase_from(
        a.new_passphrase_file.as_deref(),
        "UMBRA_NEW_PASSPHRASE",
        "New passphrase: ",
        true,
    )?;
    repo.change_passphrase(&new, None)?;
    let st = &cx.style;
    st.head("passwd", &cx.repo_dir()?.display().to_string());
    st.row(
        "changed",
        "the repository key is wrapped by the new passphrase",
    );
    st.row("data", &st.dim("untouched; nothing was re-encrypted"));
    Ok(())
}

fn cmd_sky(cx: &Ctx, a: &SkyArgs) -> Result<()> {
    let repo = cx.open()?;
    let svg_rings = umbra::sky::MAX_RINGS;
    if let Some(path) = &a.svg {
        let sky = Sky::build(&repo, svg_rings)?;
        std::fs::write(path, sky.svg())
            .map_err(|e| Error::io(format!("writing {}", path.display()), e))?;
    }
    if a.no_terminal {
        return Ok(());
    }
    let sky = Sky::build(&repo, a.rings.min(svg_rings))?;
    let cols = a.width.unwrap_or_else(|| {
        rustix::termios::tcgetwinsize(std::io::stdout())
            .map(|w| usize::from(w.ws_col))
            .ok()
            .filter(|c| *c > 0)
            .map_or(72, |c| c.saturating_sub(4).min(72))
    });
    let st = &cx.style;
    st.head("sky", &cx.repo_dir()?.display().to_string());
    println!("{}", sky.terminal(cols, st.on));
    print!("{}", sky.table(st.on));
    if let Some(p) = &a.svg {
        println!("  {}", st.dim(&format!("svg written to {}", p.display())));
    }
    let _ = std::io::stdout().flush();
    Ok(())
}

fn run(cli: &Cli) -> Result<()> {
    let cx = Ctx {
        cli,
        style: Style::detect(),
    };
    match &cli.cmd {
        Cmd::Init(a) => cmd_init(&cx, a),
        Cmd::Save(a) => cmd_save(&cx, a),
        Cmd::List => cmd_list(&cx),
        Cmd::Restore(a) => cmd_restore(&cx, a),
        Cmd::Diff(a) => cmd_diff(&cx, a),
        Cmd::Check(a) => cmd_check(&cx, a),
        Cmd::Prune(a) => cmd_prune(&cx, a),
        Cmd::Passwd(a) => cmd_passwd(&cx, a),
        Cmd::Sky(a) => cmd_sky(&cx, a),
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("umbra: {e}");
            ExitCode::from(match e {
                Error::Usage(_) => 2,
                _ => 1,
            })
        }
    }
}
