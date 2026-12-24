//! SigmaOS-unattended-upgrades — Security-only APT origin matcher and upgrade planner.
//!
//! Matches candidate packages against `Origins-Pattern` rules (such as
//! `origin=Debian,codename=trixie-security,label=Debian-Security` and
//! `origin=SigmaOS,codename=trixie-sigmaos-security,label=SigmaOS`), honors
//! package blacklists, and plans deterministic `--dry-run` upgrades.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Errors raised when validating unattended-upgrade policies.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum UnattendedError {
    /// Floating suite names (`stable`/`testing`) are forbidden in security origins.
    #[error("floating codename '{0}' is forbidden in Origins-Pattern")]
    FloatingCodename(String),
    /// Empty or malformed origin pattern.
    #[error("invalid Origins-Pattern '{0}'")]
    InvalidPattern(String),
}

/// Parsed `Origins-Pattern` entry (`origin=...`, `codename=...`, `label=...`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OriginPattern {
    /// Expected `Origin` Release field.
    pub origin: Option<String>,
    /// Expected `Codename` Release field.
    pub codename: Option<String>,
    /// Expected `Label` Release field.
    pub label: Option<String>,
}

/// Candidate package update metadata.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CandidatePackage {
    /// Package name.
    pub name: String,
    /// Release `Origin`.
    pub origin: String,
    /// Release `Codename`.
    pub codename: String,
    /// Release `Label`.
    pub label: String,
    /// Whether this update is a kernel package.
    #[serde(default)]
    pub is_kernel: bool,
}

/// Unattended-upgrade policy configuration.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UpgradePolicy {
    /// Allowed security/overlay origin patterns.
    pub origins_pattern: Vec<OriginPattern>,
    /// Blacklisted package names (never auto-upgraded).
    pub blacklist: Vec<String>,
    /// Remove unused kernel packages automatically.
    #[serde(default = "default_true")]
    pub remove_unused_kernel: bool,
    /// Automatic reboot after kernel updates (defaults to `false`).
    #[serde(default)]
    pub automatic_reboot: bool,
}

fn default_true() -> bool {
    true
}

impl Default for UpgradePolicy {
    fn default() -> Self {
        Self {
            origins_pattern: vec![
                OriginPattern {
                    origin: Some("Debian".to_string()),
                    codename: Some("trixie-security".to_string()),
                    label: Some("Debian-Security".to_string()),
                },
                OriginPattern {
                    origin: Some("SigmaOS".to_string()),
                    codename: Some("trixie-sigmaos-security".to_string()),
                    label: Some("SigmaOS".to_string()),
                },
            ],
            blacklist: Vec::new(),
            remove_unused_kernel: true,
            automatic_reboot: false,
        }
    }
}

/// Parse an `Origins-Pattern` string (`"origin=Debian,codename=trixie-security,label=Debian-Security"`).
pub fn parse_origin_pattern(raw: &str) -> Result<OriginPattern, UnattendedError> {
    let s = raw.trim().trim_matches('"').trim_end_matches(';');
    if s.is_empty() {
        return Err(UnattendedError::InvalidPattern(raw.to_string()));
    }
    let mut pat = OriginPattern {
        origin: None,
        codename: None,
        label: None,
    };
    for part in s.split(',') {
        let Some((k, v)) = part.split_once('=') else {
            return Err(UnattendedError::InvalidPattern(raw.to_string()));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        match key.as_str() {
            "origin" | "o" => pat.origin = Some(val),
            "codename" | "n" => {
                if matches!(val.as_str(), "stable" | "testing" | "unstable") {
                    return Err(UnattendedError::FloatingCodename(val));
                }
                pat.codename = Some(val);
            }
            "label" | "l" => pat.label = Some(val),
            _ => return Err(UnattendedError::InvalidPattern(raw.to_string())),
        }
    }
    Ok(pat)
}

fn opt_matches(expected: Option<&str>, actual: &str) -> bool {
    match expected {
        None => true,
        Some(v) => v == actual,
    }
}

/// Check if `candidate` matches `pattern`.
pub fn matches_origin(candidate: &CandidatePackage, pattern: &OriginPattern) -> bool {
    opt_matches(pattern.origin.as_deref(), &candidate.origin)
        && opt_matches(pattern.codename.as_deref(), &candidate.codename)
        && opt_matches(pattern.label.as_deref(), &candidate.label)
}

/// Select approved security upgrades from `candidates` under `policy`.
pub fn select_upgrades<'a>(
    policy: &UpgradePolicy,
    candidates: &'a [CandidatePackage],
) -> Vec<&'a CandidatePackage> {
    candidates
        .iter()
        .filter(|c| !policy.blacklist.iter().any(|b| b == &c.name))
        .filter(|c| policy.origins_pattern.iter().any(|p| matches_origin(c, p)))
        .collect()
}

/// Upgrade plan produced from a candidate list: what would be installed,
/// which selected updates touch the kernel, and whether a reboot is
/// required under policy.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct UpgradePlan {
    /// Names of selected packages (sorted, deduplicated).
    pub selected: Vec<String>,
    /// Selected packages flagged as kernel updates.
    pub kernel_updates: Vec<String>,
    /// `true` when `automatic_reboot` is on and a kernel update was
    /// selected — mirrors the `Unattended-Upgrade::Automatic-Reboot`
    /// semantics.
    pub reboot_required: bool,
    /// Whether unused-kernel removal is enabled by policy.
    pub remove_unused_kernel: bool,
}

/// Build an [`UpgradePlan`] from `candidates` under `policy`.
pub fn plan_upgrades(policy: &UpgradePolicy, candidates: &[CandidatePackage]) -> UpgradePlan {
    let mut selected: Vec<String> = select_upgrades(policy, candidates)
        .into_iter()
        .map(|c| c.name.clone())
        .collect();
    selected.sort();
    selected.dedup();
    let kernel_updates: Vec<String> = candidates
        .iter()
        .filter(|c| c.is_kernel && selected.iter().any(|n| n == &c.name))
        .map(|c| c.name.clone())
        .collect();
    UpgradePlan {
        reboot_required: policy.automatic_reboot && !kernel_updates.is_empty(),
        remove_unused_kernel: policy.remove_unused_kernel,
        selected,
        kernel_updates,
    }
}

/// Parse `Origins-Pattern`-style lines from an
/// `unattended-upgrades` configuration fragment.
///
/// Accepts lines like
/// `"origin=Debian,codename=trixie-security,label=Debian-Security";`
/// (the `Unattended-Upgrade::Allowed-Origins` / `Origins-Pattern` form)
/// and bare `key=value,...` lines. Comment (`#`) and empty lines are
/// skipped; a malformed pattern fails the whole parse.
pub fn parse_origins_patterns_config(text: &str) -> Result<Vec<OriginPattern>, UnattendedError> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        // Extract quoted segments when present.
        let mut found = false;
        let mut rest = t;
        while let Some(start) = rest.find('"') {
            let after = &rest[start + 1..];
            let Some(end) = after.find('"') else {
                return Err(UnattendedError::InvalidPattern(t.to_string()));
            };
            // Only quoted segments that look like patterns (contain '='
            // and no spaces before the first '=') are origins; values
            // like `"true"` in `AutoFixInterruptedDpkg "true";` are
            // skipped.
            if after[..end].contains('=') {
                out.push(parse_origin_pattern(&after[..end])?);
                found = true;
            }
            rest = &after[end + 1..];
        }
        if !found {
            // Bare pattern line — strip trailing ';' handled by parser.
            let candidate = t.trim_end_matches(';').trim();
            if candidate.contains('=') {
                out.push(parse_origin_pattern(candidate)?);
            }
        }
    }
    Ok(out)
}
