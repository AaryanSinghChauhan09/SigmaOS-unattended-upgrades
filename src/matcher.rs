//! Origin-pattern and package-name matching — the security-critical
//! decision layer of the upgrader.

use crate::config::{subst_vars, OriginPattern};

/// Repository origin metadata for a candidate package version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgOrigin {
    /// `Origin:` field (e.g. `Debian`).
    pub origin: String,
    /// `Codename:`/`Suite:` (e.g. `trixie`, `trixie-security`).
    pub codename: String,
    /// `Label:` (e.g. `Debian-Security`).
    pub label: String,
    /// `Site:` mirror host.
    pub site: String,
}

/// Glob match supporting `*` (any run) and `?` (single char).
/// Case-sensitive; anchored at both ends.
pub fn glob_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // Iterative two-pointer with star backtracking.
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ti;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Does `pattern` (possibly containing `${...}` vars) match `origin`?
/// Every specified field must match; unspecified fields are wildcards.
pub fn origin_matches(pat: &OriginPattern, o: &PkgOrigin, distro_id: &str, codename: &str) -> bool {
    let sub = |v: &Option<String>| -> Option<String> {
        v.as_ref().map(|s| subst_vars(s, distro_id, codename))
    };
    if let Some(m) = sub(&pat.origin) {
        if !glob_match(&m, &o.origin) {
            return false;
        }
    }
    let want_codename = sub(&pat.codename).or_else(|| sub(&pat.archive));
    if let Some(m) = want_codename {
        if !glob_match(&m, &o.codename) {
            return false;
        }
    }
    if let Some(m) = sub(&pat.label) {
        if !glob_match(&m, &o.label) {
            return false;
        }
    }
    if let Some(m) = sub(&pat.site) {
        if !glob_match(&m, &o.site) {
            return false;
        }
    }
    true
}

/// True when package `name` matches any blacklist glob.
pub fn blacklisted(name: &str, blacklist: &[String]) -> bool {
    blacklist.iter().any(|g| glob_match(g, name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_basics() {
        // Arrange / Act / Assert
        assert!(glob_match("libc6", "libc6"));
        assert!(glob_match("*-Security", "Debian-Security"));
        assert!(!glob_match("*-security", "Debian-Security"));
        assert!(glob_match("lib*", "libc6"));
        assert!(glob_match("li?c6", "libc6"));
        assert!(!glob_match("lib*", "openssl"));
        assert!(glob_match("*", "anything"));
        assert!(!glob_match("a*b*c", "ac"));
        assert!(glob_match("a*b*c", "aXbYc"));
    }

    #[test]
    fn origin_pattern_fields() {
        // Arrange
        let pat = OriginPattern::parse("origin=Debian,label=*-Security").unwrap();
        let good = PkgOrigin {
            origin: "Debian".into(),
            codename: "trixie-security".into(),
            label: "Debian-Security".into(),
            site: "ftp.debian.org".into(),
        };
        let bad_origin = PkgOrigin {
            origin: "Ubuntu".into(),
            ..good.clone()
        };
        // Act / Assert
        assert!(origin_matches(&pat, &good, "Debian", "trixie"));
        assert!(!origin_matches(&pat, &bad_origin, "Debian", "trixie"));
    }

    #[test]
    fn colon_form_with_vars() {
        // Arrange
        let pat = OriginPattern::parse("${distro_id}:${distro_codename}-security").unwrap();
        let o = PkgOrigin {
            origin: "Debian".into(),
            codename: "trixie-security".into(),
            label: "Debian-Security".into(),
            site: String::new(),
        };
        // Act / Assert
        assert!(origin_matches(&pat, &o, "Debian", "trixie"));
        let o2 = PkgOrigin {
            codename: "trixie".into(),
            ..o
        };
        assert!(!origin_matches(&pat, &o2, "Debian", "trixie"));
    }

    #[test]
    fn blacklist_globs() {
        // Arrange
        let bl = vec!["libc6".to_string(), "openssl*".to_string()];
        // Act / Assert
        assert!(blacklisted("libc6", &bl));
        assert!(blacklisted("openssl", &bl));
        assert!(!blacklisted("bash", &bl));
    }
}
