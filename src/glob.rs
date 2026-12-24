//! A tiny glob matcher for `--exclude`: `*` matches any run of bytes
//! (including none), `?` matches one byte, everything else matches itself.
//! Runs in O(pattern x text) with no backtracking blow-up.

pub fn matches(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == b'?' || Some(&c) == text.get(t) => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((sp, st)) => {
                    p = sp + 1;
                    t = st + 1;
                    star = Some((sp, st + 1));
                }
                None => return false,
            },
        }
    }
    while pattern.get(p) == Some(&b'*') {
        p += 1;
    }
    p == pattern.len()
}

/// A pattern containing `/` is matched against the path relative to the
/// saved directory; any other pattern against each entry's own name.
pub fn excluded(patterns: &[String], rel_path: &[u8], name: &[u8]) -> bool {
    patterns.iter().any(|p| {
        let p = p.as_bytes();
        if p.contains(&b'/') {
            matches(p, rel_path)
        } else {
            matches(p, name)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn examples() {
        assert!(matches(b"*.tmp", b"a.tmp"));
        assert!(matches(b"*.tmp", b".tmp"));
        assert!(!matches(b"*.tmp", b"a.tmp2"));
        assert!(matches(b"a?c", b"abc"));
        assert!(!matches(b"a?c", b"ac"));
        assert!(matches(b"*", b""));
        assert!(matches(b"a*b*c", b"aXXbYYc"));
        assert!(!matches(b"a*b*c", b"aXXbYY"));
        assert!(matches(b"target", b"target"));
        assert!(!matches(b"target", b"targets"));
    }

    #[test]
    fn pathological_pattern_is_fast() {
        let p = b"*a*a*a*a*a*a*a*a*a*a*b";
        let t = vec![b'a'; 10_000];
        assert!(!matches(p, &t));
    }

    fn naive(p: &[u8], t: &[u8]) -> bool {
        match (p.first(), t.first()) {
            (None, None) => true,
            (Some(b'*'), _) => naive(&p[1..], t) || (!t.is_empty() && naive(p, &t[1..])),
            (Some(&c), Some(&d)) if c == b'?' || c == d => naive(&p[1..], &t[1..]),
            _ => false,
        }
    }

    proptest! {
        #[test]
        fn agrees_with_naive_matcher(p in "[ab*?]{0,8}", t in "[ab]{0,10}") {
            prop_assert_eq!(matches(p.as_bytes(), t.as_bytes()), naive(p.as_bytes(), t.as_bytes()));
        }
    }
}
