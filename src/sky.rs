//! `sky`: a picture of what is in the repository, drawn from its real
//! contents.
//!
//! Each snapshot is a ring, oldest innermost. The circle is divided into
//! sectors by *first appearance*: sector 0 is every chunk that snapshot 0
//! contains, sector 1 is every chunk first seen in snapshot 1, and so on.
//! A sector's angle is proportional to the bytes in it. Inside a sector,
//! chunks are grouped by exactly which snapshots contain them.
//!
//! Ring `i` is drawn lit over every chunk snapshot `i` contains: in the
//! accent colour where snapshot `i` brought the chunk in, in grey where it
//! shares it with an earlier snapshot, and as an empty track where the
//! chunk is not in snapshot `i`. Outside the rings, the corona is a
//! histogram of persistence: the longer a ray, the more snapshots keep that
//! data.
//!
//! One geometry serves both outputs: the terminal render and the SVG sample
//! or trace the same model.

use std::fmt::Write as _;

use crate::error::Result;
use crate::format;
use crate::id::{Id, IdMap, IdSet};
use crate::model::Time;
use crate::repo::Repository;
use crate::timefmt;
use crate::walk::{Node, TreeCache};

use std::f64::consts::TAU;

/// Most snapshots drawn at once (one bit each).
pub const MAX_RINGS: usize = 48;
const MAX_GROUPS: usize = 1500;
const MIN_SPAN: f64 = 0.0035;

pub const ACCENT: (u8, u8, u8) = (0xff, 0xd9, 0xa0);
const VOID: (u8, u8, u8) = (8, 8, 11);
const TRACK: (u8, u8, u8) = (26, 26, 31);

#[derive(Debug, Clone)]
pub struct Ring {
    pub id: Id,
    pub time: Time,
    pub path: String,
    pub files: u64,
    /// Bytes of distinct chunks in this snapshot.
    pub bytes: u64,
    /// Of those, bytes first seen in this snapshot (among those drawn).
    pub added: u64,
    /// Bytes also present in an earlier snapshot.
    pub shared: u64,
    /// What the snapshot added to storage after compression and encryption.
    pub stored: u64,
}

#[derive(Debug, Clone)]
pub struct Group {
    /// Bit `i` set: snapshot `i` contains these chunks.
    pub mask: u64,
    pub intro: usize,
    pub bytes: u64,
    /// Angle where the group starts, clockwise from the top, in radians.
    pub start: f64,
    pub span: f64,
}

#[derive(Debug)]
pub struct Sky {
    pub rings: Vec<Ring>,
    pub groups: Vec<Group>,
    /// Snapshots older than the ones drawn.
    pub hidden: usize,
    pub repo: String,
    /// Total size of all packs.
    pub stored_bytes: u64,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Class {
    Void,
    Moon,
    Limb,
    Track(usize),
    Added(usize),
    Shared(usize),
    Ray(f32),
}

#[derive(Debug, Clone, Copy)]
struct Geo {
    moon: f64,
    r0: f64,
    step: f64,
    thick: f64,
    corona_in: f64,
    corona_len: f64,
}

impl Sky {
    /// Read every snapshot (newest `max_rings`) and tally its chunks.
    pub fn build(repo: &Repository, max_rings: usize) -> Result<Self> {
        let max_rings = max_rings.clamp(1, MAX_RINGS);
        let set = repo.load_snapshots()?;
        let index = repo.load_index()?;
        let hidden = set.items.len().saturating_sub(max_rings);
        let shown = set.items.get(hidden..).unwrap_or_default();
        let mut notes = Vec::new();
        let mut cache = TreeCache::new(repo, &index);

        // Which snapshots reach each directory.
        let mut tree_mask: IdMap<u64> = IdMap::default();
        for (i, rec) in shown.iter().enumerate() {
            let mut visited = IdSet::default();
            cache.walk(&rec.snap.root, &mut visited, &mut |id, _| {
                *tree_mask.entry(*id).or_insert(0) |= 1u64 << i;
            });
        }
        // Then which snapshots reach each chunk.
        let mut chunk_mask: IdMap<(u64, u32)> = IdMap::default();
        let mut unreadable = 0usize;
        let ids: Vec<(Id, u64)> = tree_mask.iter().map(|(k, v)| (*k, *v)).collect();
        for (id, mask) in ids {
            match cache.node(&id) {
                Node::Ok { chunks, .. } => {
                    for c in chunks {
                        chunk_mask.entry(c.id).or_insert((0, c.len)).0 |= mask;
                    }
                }
                Node::Bad(_) => unreadable += 1,
            }
        }
        if unreadable > 0 {
            notes.push(format!(
                "{unreadable} directories could not be read and are not drawn"
            ));
        }

        let mut by_mask: IdMapU64 = std::collections::HashMap::new();
        for (mask, len) in chunk_mask.values() {
            *by_mask.entry(*mask).or_insert(0) += u64::from(*len);
        }
        let mut groups: Vec<Group> = by_mask
            .into_iter()
            .filter(|(m, b)| *m != 0 && *b > 0)
            .map(|(mask, bytes)| Group {
                mask,
                intro: mask.trailing_zeros() as usize,
                bytes,
                start: 0.0,
                span: 0.0,
            })
            .collect();
        if groups.len() > MAX_GROUPS {
            groups.sort_by_key(|g| std::cmp::Reverse(g.bytes));
            notes.push(format!(
                "{} smallest groups of chunks are not drawn",
                groups.len() - MAX_GROUPS
            ));
            groups.truncate(MAX_GROUPS);
        }
        groups.sort_by_key(|g| (g.intro, std::cmp::Reverse(g.mask)));
        layout(&mut groups);

        let mut rings: Vec<Ring> = shown
            .iter()
            .map(|r| Ring {
                id: r.id,
                time: r.snap.time,
                path: format::printable(&r.snap.path),
                files: r.snap.stats.files,
                bytes: 0,
                added: 0,
                shared: 0,
                stored: r.snap.stats.new_bytes,
            })
            .collect();
        for g in &groups {
            for (i, ring) in rings.iter_mut().enumerate() {
                if g.mask >> i & 1 == 1 {
                    ring.bytes += g.bytes;
                    if g.intro == i {
                        ring.added += g.bytes;
                    } else {
                        ring.shared += g.bytes;
                    }
                }
            }
        }
        let repo_hex = crate::id::hex(&repo.config().repo_id);
        let stored_bytes = index.packs.iter().map(|p| p.size).sum();
        Ok(Self {
            rings,
            groups,
            hidden,
            repo: repo_hex,
            stored_bytes,
            notes,
        })
    }

    fn geo(&self) -> Geo {
        let n = self.rings.len().max(1) as f64;
        let step = (0.46 / n).min(0.085);
        let rings_out = 0.345 + n * step;
        Geo {
            moon: 0.30,
            r0: 0.345,
            step,
            thick: (step * 0.74).min(0.07),
            corona_in: rings_out + 0.014,
            corona_len: (0.985 - rings_out - 0.014).clamp(0.05, 0.2),
        }
    }

    fn group_at(&self, theta: f64) -> Option<&Group> {
        let i = self.groups.partition_point(|g| g.start <= theta);
        self.groups
            .get(i.checked_sub(1)?)
            .filter(|g| theta < g.start + g.span)
    }

    fn persistence(&self, g: &Group) -> f32 {
        g.mask.count_ones() as f32 / self.rings.len().max(1) as f32
    }

    /// What is at `(x, y)` in a unit square centred on the circle,
    /// y growing downwards.
    pub fn classify(&self, x: f64, y: f64) -> Class {
        let geo = self.geo();
        let r = x.hypot(y);
        if r < geo.moon - 0.006 {
            return Class::Moon;
        }
        if r < geo.moon + 0.006 {
            return Class::Limb;
        }
        let theta = x.atan2(-y).rem_euclid(TAU);
        if r >= geo.r0 {
            let k = ((r - geo.r0) / geo.step).floor();
            if k >= 0.0 && (k as usize) < self.rings.len() {
                let k = k as usize;
                let inner = geo.r0 + k as f64 * geo.step;
                if r - inner <= geo.thick {
                    return match self.group_at(theta) {
                        Some(g) if g.mask >> k & 1 == 1 => {
                            if g.intro == k {
                                Class::Added(k)
                            } else {
                                Class::Shared(k)
                            }
                        }
                        _ => Class::Track(k),
                    };
                }
                return Class::Void;
            }
        }
        if r >= geo.corona_in
            && let Some(g) = self.group_at(theta)
        {
            let p = self.persistence(g);
            if r <= geo.corona_in + 0.02 + geo.corona_len * f64::from(p) {
                return Class::Ray(p);
            }
        }
        Class::Void
    }

    fn rgb(&self, c: Class) -> (u8, u8, u8) {
        let n = self.rings.len().max(2) as f32 - 1.0;
        match c {
            Class::Void => VOID,
            Class::Moon => (0, 0, 0),
            Class::Limb | Class::Added(_) => ACCENT,
            Class::Track(_) => TRACK,
            Class::Shared(i) => {
                let g = 120.0 + 80.0 * (i as f32 / n);
                (g as u8, g as u8, (g + 6.0) as u8)
            }
            Class::Ray(p) => {
                let g = 38.0 + 170.0 * p;
                (g as u8, g as u8, (g + 4.0) as u8)
            }
        }
    }

    /// The circle as text, `cols` characters wide and `cols / 2` rows high.
    pub fn terminal(&self, cols: usize, color: bool) -> String {
        let w = cols.clamp(24, 160);
        let h = w; // pixels; two per text row
        let mut out = String::new();
        let px = |ix: usize, iy: usize| -> Class {
            self.classify(
                (ix as f64 + 0.5) / w as f64 * 2.0 - 1.0,
                (iy as f64 + 0.5) / h as f64 * 2.0 - 1.0,
            )
        };
        for row in 0..h / 2 {
            for col in 0..w {
                if color {
                    let top = self.supersample(col, row * 2, w, h);
                    let bot = self.supersample(col, row * 2 + 1, w, h);
                    let _ = write!(
                        out,
                        "\x1b[38;2;{};{};{}m\x1b[48;2;{};{};{}m\u{2580}",
                        top.0, top.1, top.2, bot.0, bot.1, bot.2
                    );
                } else {
                    out.push(match px(col, row * 2 + 1) {
                        Class::Added(_) => '#',
                        Class::Shared(_) => '+',
                        Class::Track(_) => '.',
                        Class::Limb => 'o',
                        Class::Ray(p) if p > 0.5 => '|',
                        Class::Ray(_) => ':',
                        Class::Moon | Class::Void => ' ',
                    });
                }
            }
            if color {
                out.push_str("\x1b[0m");
            }
            out.push('\n');
        }
        out
    }

    fn supersample(&self, ix: usize, iy: usize, w: usize, h: usize) -> (u8, u8, u8) {
        const N: usize = 3;
        let (mut r, mut g, mut b) = (0u32, 0u32, 0u32);
        for sy in 0..N {
            for sx in 0..N {
                let x = (ix as f64 + (sx as f64 + 0.5) / N as f64) / w as f64 * 2.0 - 1.0;
                let y = (iy as f64 + (sy as f64 + 0.5) / N as f64) / h as f64 * 2.0 - 1.0;
                let (cr, cg, cb) = self.rgb(self.classify(x, y));
                r += u32::from(cr);
                g += u32::from(cg);
                b += u32::from(cb);
            }
        }
        let n = (N * N) as u32;
        ((r / n) as u8, (g / n) as u8, (b / n) as u8)
    }

    /// A summary table, one line per ring.
    pub fn table(&self, color: bool) -> String {
        let (acc, dim, off) = if color {
            ("\x1b[38;2;255;217;160m", "\x1b[2m", "\x1b[0m")
        } else {
            ("", "", "")
        };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "  {dim}ring  snapshot  saved (UTC)          files      size     added   shared{off}"
        );
        for (i, r) in self.rings.iter().enumerate() {
            let pct = (r.shared * 100).checked_div(r.bytes).unwrap_or(0);
            let _ = writeln!(
                out,
                "  {acc}{:>4}{off}  {}  {}  {:>7}  {:>8}  {acc}{:>8}{off}  {:>5}%",
                i + 1 + self.hidden,
                r.id.short(8),
                timefmt::format(r.time),
                format::count(r.files),
                format::bytes(r.bytes),
                format::bytes(r.added),
                pct
            );
        }
        if self.hidden > 0 {
            let _ = writeln!(
                out,
                "  {dim}({} older snapshots are not drawn){off}",
                self.hidden
            );
        }
        for n in &self.notes {
            let _ = writeln!(out, "  {dim}{n}{off}");
        }
        out
    }

    /// The same sky as a standalone SVG document.
    pub fn svg(&self) -> String {
        const W: f64 = 1500.0;
        const H: f64 = 920.0;
        const CX: f64 = 460.0;
        const CY: f64 = 460.0;
        const R: f64 = 440.0;
        let geo = self.geo();
        let acc = format!("#{:02x}{:02x}{:02x}", ACCENT.0, ACCENT.1, ACCENT.2);
        let mut s = String::with_capacity(64 * 1024);
        let _ = writeln!(
            s,
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {W} {H}\" width=\"{W}\" height=\"{H}\" role=\"img\" aria-label=\"umbra sky: {} snapshots\">",
            self.rings.len()
        );
        let _ = writeln!(
            s,
            "<style>text{{font-family:'JetBrains Mono',ui-monospace,'SF Mono',Menlo,Consolas,monospace;fill:#b9b9bf}}\
.h{{font-size:13px;letter-spacing:.32em;fill:{acc}}}.t{{font-size:12px}}.d{{fill:#6d6d75}}.a{{fill:{acc}}}.big{{font-size:34px;letter-spacing:.3em;fill:#e9e9ee}}.n{{font-size:10px;fill:#55555c}}</style>"
        );
        let _ = writeln!(s, "<rect width=\"{W}\" height=\"{H}\" fill=\"#08080b\"/>");

        // Corona: rays, grouped by strength so the file stays small.
        let mut buckets: [String; 4] = Default::default();
        for g in &self.groups {
            let p = self.persistence(g);
            let a = g.start + g.span / 2.0;
            let len = 0.02 + geo.corona_len * f64::from(p);
            let (r1, r2) = ((geo.corona_in) * R, (geo.corona_in + len) * R);
            let b = ((p * 3.99) as usize).min(3);
            if let Some(d) = buckets.get_mut(b) {
                let _ = write!(
                    d,
                    "M{:.1} {:.1}L{:.1} {:.1}",
                    CX + r1 * a.sin(),
                    CY - r1 * a.cos(),
                    CX + r2 * a.sin(),
                    CY - r2 * a.cos()
                );
            }
        }
        for (b, d) in buckets.iter().enumerate() {
            if !d.is_empty() {
                let op = 0.18 + 0.2 * b as f64;
                let _ = writeln!(
                    s,
                    "<path d=\"{d}\" stroke=\"#d8d8e0\" stroke-opacity=\"{op:.2}\" stroke-width=\"1.1\" fill=\"none\"/>"
                );
            }
        }

        // Tracks, then lit arcs, ring by ring.
        for i in 0..self.rings.len() {
            let ri = (geo.r0 + i as f64 * geo.step) * R;
            let ro = ri + geo.thick * R;
            let mut track = String::new();
            sector(&mut track, CX, CY, ri, ro, 0.0, TAU);
            let _ = writeln!(
                s,
                "<path d=\"{track}\" fill=\"#1a1a1f\" fill-rule=\"evenodd\"/>"
            );
            let (mut shared, mut added) = (String::new(), String::new());
            let mut run: Option<(bool, f64, f64)> = None;
            let flush =
                |run: &mut Option<(bool, f64, f64)>, shared: &mut String, added: &mut String| {
                    if let Some((is_added, a0, a1)) = run.take() {
                        sector(
                            if is_added { added } else { shared },
                            CX,
                            CY,
                            ri,
                            ro,
                            a0,
                            a1,
                        );
                    }
                };
            for g in &self.groups {
                if g.mask >> i & 1 == 0 {
                    flush(&mut run, &mut shared, &mut added);
                    continue;
                }
                let is_added = g.intro == i;
                match &mut run {
                    Some((k, _, end)) if *k == is_added && (g.start - *end).abs() < 1e-9 => {
                        *end = g.start + g.span;
                    }
                    _ => {
                        flush(&mut run, &mut shared, &mut added);
                        run = Some((is_added, g.start, g.start + g.span));
                    }
                }
            }
            flush(&mut run, &mut shared, &mut added);
            let n = self.rings.len().max(2) as f64 - 1.0;
            let grey = (120.0 + 80.0 * (i as f64 / n)) as u8;
            if !shared.is_empty() {
                let _ = writeln!(
                    s,
                    "<path d=\"{shared}\" fill=\"#{grey:02x}{grey:02x}{:02x}\"/>",
                    grey.saturating_add(6)
                );
            }
            if !added.is_empty() {
                let _ = writeln!(s, "<path d=\"{added}\" fill=\"{acc}\"/>");
            }
        }

        // The moon.
        let m = geo.moon * R;
        let _ = write!(
            s,
            "<circle cx=\"{CX}\" cy=\"{CY}\" r=\"{m:.1}\" fill=\"#000\" stroke=\"{acc}\" stroke-width=\"1.4\"/>\n\
<circle cx=\"{CX}\" cy=\"{CY}\" r=\"{:.1}\" fill=\"none\" stroke=\"{acc}\" stroke-opacity=\".16\" stroke-width=\"7\"/>\n",
            m + 5.0
        );
        let total: u64 = self.groups.iter().map(|g| g.bytes).sum();
        let _ = write!(
            s,
            "<text class=\"big\" x=\"{CX}\" y=\"{:.0}\" text-anchor=\"middle\">UMBRA</text>\n\
<text class=\"t d\" x=\"{CX}\" y=\"{:.0}\" text-anchor=\"middle\">{} snapshots</text>\n\
<text class=\"t d\" x=\"{CX}\" y=\"{:.0}\" text-anchor=\"middle\">{} of chunks</text>\n\
<text class=\"t d\" x=\"{CX}\" y=\"{:.0}\" text-anchor=\"middle\">{} stored</text>\n",
            CY - 6.0,
            CY + 22.0,
            self.rings.len() + self.hidden,
            CY + 42.0,
            esc(&format::bytes(total)),
            CY + 62.0,
            esc(&format::bytes(self.stored_bytes)),
        );

        // Ring numbers along the start axis.
        let every = if geo.step * R >= 11.0 { 1 } else { 4 };
        for i in (0..self.rings.len()).step_by(every) {
            let y = CY - (geo.r0 + i as f64 * geo.step + geo.thick / 2.0) * R;
            let _ = writeln!(
                s,
                "<text class=\"n\" x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\">{}</text>",
                CX - 4.0,
                y + 3.0,
                i + 1 + self.hidden
            );
        }

        // Right-hand column.
        let x0 = 960.0;
        let _ = writeln!(s, "<text class=\"h\" x=\"{x0}\" y=\"70\">SKY</text>");
        let span = match (self.rings.first(), self.rings.last()) {
            (Some(a), Some(b)) => format!(
                "{} to {}",
                timefmt::format_date(a.time),
                timefmt::format_date(b.time)
            ),
            _ => "empty repository".to_string(),
        };
        let _ = writeln!(
            s,
            "<text class=\"t d\" x=\"{x0}\" y=\"94\">repository {}</text>",
            esc(&self.repo[..12.min(self.repo.len())])
        );
        let _ = writeln!(
            s,
            "<text class=\"t d\" x=\"{x0}\" y=\"112\">{}</text>",
            esc(&span)
        );
        let _ = writeln!(
            s,
            "<line x1=\"{x0}\" y1=\"136\" x2=\"{}\" y2=\"136\" stroke=\"#2a2a30\"/>",
            W - 60.0
        );
        let cols = [x0, x0 + 44.0, x0 + 140.0, x0 + 300.0, x0 + 400.0];
        for (c, label) in cols
            .iter()
            .zip(["ring", "snapshot", "saved (UTC)", "added", "shared"])
        {
            let _ = writeln!(s, "<text class=\"t d\" x=\"{c}\" y=\"156\">{label}</text>");
        }
        let row = 15.0f64
            .min(560.0 / self.rings.len().max(1) as f64)
            .max(11.0);
        for (i, r) in self.rings.iter().enumerate().rev() {
            let y = 180.0 + (self.rings.len() - 1 - i) as f64 * row;
            let pct = (r.shared * 100).checked_div(r.bytes).unwrap_or(0);
            let _ = writeln!(
                s,
                "<text class=\"t a\" x=\"{}\" y=\"{y:.1}\">{:02}</text><text class=\"t\" x=\"{}\" y=\"{y:.1}\">{}</text><text class=\"t\" x=\"{}\" y=\"{y:.1}\">{}</text><text class=\"t a\" x=\"{}\" y=\"{y:.1}\">{}</text><text class=\"t\" x=\"{}\" y=\"{y:.1}\">{pct}%</text>",
                cols[0],
                i + 1 + self.hidden,
                cols[1],
                r.id.short(8),
                cols[2],
                esc(&timefmt::format(r.time)),
                cols[3],
                esc(&format::bytes(r.added)),
                cols[4]
            );
        }
        // Legend.
        let ly = H - 150.0;
        let _ = writeln!(
            s,
            "<line x1=\"{x0}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"#2a2a30\"/>",
            ly - 24.0,
            W - 60.0,
            ly - 24.0
        );
        let _ = writeln!(
            s,
            "<rect x=\"{x0}\" y=\"{}\" width=\"22\" height=\"8\" fill=\"{acc}\"/><text class=\"t\" x=\"{}\" y=\"{}\">first stored by this snapshot</text>",
            ly - 8.0,
            x0 + 34.0,
            ly
        );
        let _ = writeln!(
            s,
            "<rect x=\"{x0}\" y=\"{}\" width=\"22\" height=\"8\" fill=\"#a8a8b0\"/><text class=\"t\" x=\"{}\" y=\"{}\">shared with an earlier snapshot</text>",
            ly + 14.0,
            x0 + 34.0,
            ly + 22.0
        );
        let _ = writeln!(
            s,
            "<rect x=\"{x0}\" y=\"{}\" width=\"22\" height=\"8\" fill=\"#1a1a1f\"/><text class=\"t\" x=\"{}\" y=\"{}\">not in this snapshot</text>",
            ly + 36.0,
            x0 + 34.0,
            ly + 44.0
        );
        let _ = writeln!(
            s,
            "<text class=\"t d\" x=\"{x0}\" y=\"{}\">Rings run from the oldest snapshot (inside) to the newest.</text>",
            ly + 72.0
        );
        let _ = writeln!(
            s,
            "<text class=\"t d\" x=\"{x0}\" y=\"{}\">Angle is bytes. Rays: how many snapshots keep that data.</text>",
            ly + 90.0
        );
        s.push_str("</svg>\n");
        s
    }
}

type IdMapU64 = std::collections::HashMap<u64, u64>;

fn esc(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            c if c.is_control() => "\u{fffd}".to_string(),
            c => c.to_string(),
        })
        .collect()
}

/// Give each group an angle proportional to its bytes, but never less than a
/// visible sliver.
fn layout(groups: &mut [Group]) {
    let total: u64 = groups.iter().map(|g| g.bytes).sum();
    if total == 0 {
        return;
    }
    let mut spans: Vec<f64> = groups
        .iter()
        .map(|g| (g.bytes as f64 / total as f64 * TAU).max(MIN_SPAN))
        .collect();
    let sum: f64 = spans.iter().sum();
    for s in &mut spans {
        *s *= TAU / sum;
    }
    let mut at = 0.0;
    for (g, s) in groups.iter_mut().zip(spans) {
        g.start = at;
        g.span = s;
        at += s;
    }
}

/// An annular sector from angle `a0` to `a1` (clockwise from the top),
/// appended to `d` as path data. Long arcs are split so that every arc
/// command is under half a turn.
fn sector(d: &mut String, cx: f64, cy: f64, ri: f64, ro: f64, a0: f64, a1: f64) {
    let pieces = ((a1 - a0) / 3.0).ceil().max(1.0) as usize;
    let step = (a1 - a0) / pieces as f64;
    for k in 0..pieces {
        let (s, e) = (a0 + step * k as f64, a0 + step * (k + 1) as f64);
        let p = |r: f64, a: f64| (cx + r * a.sin(), cy - r * a.cos());
        let (x0, y0) = p(ro, s);
        let (x1, y1) = p(ro, e);
        let (x2, y2) = p(ri, e);
        let (x3, y3) = p(ri, s);
        let _ = write!(
            d,
            "M{x0:.1} {y0:.1}A{ro:.1} {ro:.1} 0 0 1 {x1:.1} {y1:.1}L{x2:.1} {y2:.1}A{ri:.1} {ri:.1} 0 0 0 {x3:.1} {y3:.1}Z"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::repo::testutil::new_repo;
    use crate::save::{SaveOptions, save};
    use std::fs;

    fn sky_of_three() -> Sky {
        let (repo, _st) = new_repo();
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("s");
        fs::create_dir(&src).unwrap();
        let blob = |seed: u8, n: usize| -> Vec<u8> {
            let mut s = (u64::from(seed) * 0x9E37_79B9_7F4A_7C15) | 1;
            (0..n)
                .map(|_| {
                    s ^= s << 13;
                    s ^= s >> 7;
                    s ^= s << 17;
                    (s >> 11) as u8
                })
                .collect()
        };
        fs::write(src.join("a"), blob(1, 40_000)).unwrap();
        save(&repo, &src, &SaveOptions::default()).unwrap();
        fs::write(src.join("b"), blob(2, 20_000)).unwrap();
        save(&repo, &src, &SaveOptions::default()).unwrap();
        fs::remove_file(src.join("a")).unwrap();
        fs::write(src.join("c"), blob(3, 10_000)).unwrap();
        save(&repo, &src, &SaveOptions::default()).unwrap();
        Sky::build(&repo, 48).unwrap()
    }

    #[test]
    fn sectors_follow_what_each_snapshot_added() {
        let sky = sky_of_three();
        assert_eq!(sky.rings.len(), 3);
        let r = &sky.rings;
        // snapshot 1: a only. 2: a + b. 3: b + c.
        assert_eq!(r[0].shared, 0);
        assert_eq!(r[0].added, r[0].bytes);
        assert!(r[1].shared > 0 && r[1].added > 0);
        assert!(r[2].shared > 0 && r[2].added > 0);
        let angle: f64 = sky.groups.iter().map(|g| g.span).sum();
        assert!((angle - TAU).abs() < 1e-9);
        // Every chunk is counted once in the first ring that has it.
        let added: u64 = r.iter().map(|x| x.added).sum();
        assert_eq!(added, sky.groups.iter().map(|g| g.bytes).sum::<u64>());
    }

    #[test]
    fn classification_agrees_with_the_model() {
        let sky = sky_of_three();
        let geo = sky.geo();
        assert_eq!(sky.classify(0.0, 0.0), Class::Moon);
        assert_eq!(sky.classify(0.999, 0.999), Class::Void);
        // Ring 0 at the angle of the first group is lit in the accent colour.
        let g = &sky.groups[0];
        let a = g.start + g.span / 2.0;
        let r = geo.r0 + geo.thick / 2.0;
        assert_eq!(sky.classify(r * a.sin(), -r * a.cos()), Class::Added(0));
        // Newest ring over data that only the oldest snapshot has: empty track.
        let only_first = sky.groups.iter().find(|g| g.mask == 0b001).unwrap();
        let a = only_first.start + only_first.span / 2.0;
        let r = geo.r0 + 2.0 * geo.step + geo.thick / 2.0;
        assert_eq!(sky.classify(r * a.sin(), -r * a.cos()), Class::Track(2));
    }

    #[test]
    fn terminal_and_svg_render() {
        let sky = sky_of_three();
        let plain = sky.terminal(40, false);
        assert_eq!(plain.lines().count(), 20);
        assert!(plain.contains('#') && plain.contains('+'));
        let color = sky.terminal(40, true);
        assert!(color.contains("\x1b[38;2;255;217;160m") || color.contains("255;217;160"));
        let svg = sky.svg();
        assert!(svg.starts_with("<svg") && svg.trim_end().ends_with("</svg>"));
        assert!(svg.len() < 60_000, "{}", svg.len());
        assert_eq!(svg.matches("<text").count(), svg.matches("</text>").count());
    }

    #[test]
    fn hostile_text_cannot_inject_markup() {
        let mut sky = sky_of_three();
        sky.rings[0].path = "</text><script>alert(1)</script>".into();
        sky.repo = "\"><x>".into();
        let svg = sky.svg();
        assert!(!svg.contains("<script"));
        assert_eq!(esc("<&>\"'\u{1b}"), "&lt;&amp;&gt;&quot;&#39;\u{fffd}");
    }

    #[test]
    fn an_empty_repository_is_just_the_moon() {
        let (repo, _st) = new_repo();
        let sky = Sky::build(&repo, 10).unwrap();
        assert!(sky.rings.is_empty() && sky.groups.is_empty());
        assert!(sky.svg().contains("<circle"));
        assert_eq!(sky.terminal(24, false).lines().count(), 12);
    }
}
