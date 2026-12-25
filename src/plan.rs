//! Upgrade planning: turn candidate package records + config into an
//! ordered, auditable `UpgradePlan`. Pure logic — no I/O.

use crate::config::Config;
use crate::matcher::{blacklisted, origin_matches, PkgOrigin};

/// One package with an available upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradablePkg {
    /// Binary/source package name.
    /// Source.
    pub name: String,
    /// Installed version.
    pub installed: String,
    /// Candidate version from the allowed origin.
    pub candidate: String,
    /// Origin metadata of the candidate.
    pub origin: PkgOrigin,
    /// True when the candidate comes from a security-labelled origin.
    pub is_security: bool,
}

/// Decision for one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Will be upgraded.
    Upgrade,
    /// Blacklisted by name glob.
    Blacklisted,
    /// Candidate origin not in Allowed-Origins.
    OriginDenied,
    /// No upgrade needed (installed == candidate).
    Current,
}

/// Per-package outcome.
#[derive(Debug, Clone)]
pub struct PlanItem {
    /// Package.
    pub pkg: UpgradablePkg,
    /// Decision.
    pub decision: Decision,
    /// Which allowed-origin pattern matched (for audit).
    pub matched_pattern: Option<String>,
}

/// Whole-run plan.
#[derive(Debug, Clone, Default)]
pub struct UpgradePlan {
    /// All evaluated items, sorted by name.
    pub items: Vec<PlanItem>,
}

impl UpgradePlan {
    /// Packages selected for upgrade.
    pub fn selected(&self) -> Vec<&UpgradablePkg> {
        self.items
            .iter()
            .filter(|i| i.decision == Decision::Upgrade)
            .map(|i| &i.pkg)
            .collect()
    }

    /// Count by decision.
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let mut u = 0;
        let mut b = 0;
        let mut o = 0;
        let mut c = 0;
        for i in &self.items {
            match i.decision {
                Decision::Upgrade => u += 1,
                Decision::Blacklisted => b += 1,
                Decision::OriginDenied => o += 1,
                Decision::Current => c += 1,
            }
        }
        (u, b, o, c)
    }

    /// One-line human summary.
    pub fn summary(&self) -> String {
        let (u, b, o, c) = self.counts();
        format!("{u} upgrade(s), {b} blacklisted, {o} origin-denied, {c} current")
    }
}

/// Evaluate every candidate against the config.
///
/// Security-first ordering mirrors Debian's unattended-upgrades: a
/// package is upgradeable only when its candidate origin matches an
/// `Allowed-Origins` pattern AND its name is not blacklisted.
/// `distro_id`/`codename` substitute `${...}` vars in patterns.
pub fn build_plan(
    candidates: Vec<UpgradablePkg>,
    cfg: &Config,
    distro_id: &str,
    codename: &str,
) -> UpgradePlan {
    let mut items: Vec<PlanItem> = candidates
        .into_iter()
        .map(|pkg| {
            let decision;
            let mut matched = None;
            if pkg.installed == pkg.candidate {
                decision = Decision::Current;
            } else if blacklisted(&pkg.name, &cfg.package_blacklist) {
                decision = Decision::Blacklisted;
            } else {
                let hit = cfg
                    .allowed_origins
                    .iter()
                    .find(|pat| origin_matches(pat, &pkg.origin, distro_id, codename));
                match hit {
                    Some(pat) => {
                        decision = Decision::Upgrade;
                        matched = Some(format!("{:?}", pat));
                    }
                    None => decision = Decision::OriginDenied,
                }
            }
            PlanItem {
                pkg,
                decision,
                matched_pattern: matched,
            }
        })
        .collect();
    items.sort_by(|a, b| a.pkg.name.cmp(&b.pkg.name));
    UpgradePlan { items }
}

/// Kernel package names (image/headers/modules meta-packages).
pub fn is_kernel_pkg(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("linux-image")
        || n.starts_with("linux-headers")
        || n.starts_with("linux-modules")
        || n.starts_with("linux-kbuild")
        || n.contains("-kernel")
        || n.starts_with("kernel")
}

/// True when any selected package is a kernel package — kernel
/// upgrades imply a reboot need regardless of the marker file.
pub fn plan_needs_reboot(plan: &UpgradePlan) -> bool {
    plan.selected().iter().any(|p| is_kernel_pkg(&p.name))
}

/// Detect whether a reboot is required after upgrade.
/// Production checks `/var/run/reboot-required`; tests inject the flag.
pub fn reboot_required(marker_exists: bool, automatic_reboot: bool) -> bool {
    marker_exists && automatic_reboot
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OriginPattern;

    fn pkg(name: &str, cand: &str, origin: PkgOrigin) -> UpgradablePkg {
        UpgradablePkg {
            name: name.into(),
            installed: "1.0".into(),
            candidate: cand.into(),
            is_security: origin.label.contains("Security"),
            origin,
        }
    }

    fn debian_security() -> PkgOrigin {
        PkgOrigin {
            origin: "Debian".into(),
            codename: "trixie-security".into(),
            label: "Debian-Security".into(),
            site: "security.debian.org".into(),
        }
    }

    fn debian_main() -> PkgOrigin {
        PkgOrigin {
            origin: "Debian".into(),
            codename: "trixie".into(),
            label: "Debian".into(),
            site: "deb.debian.org".into(),
        }
    }

    #[test]
    fn security_origin_allowed_main_denied_by_default() {
        // Arrange — default config only allows *ecurity* labels.
        let cfg = Config::default();
        let cands = vec![
            pkg("openssl", "1.1.1w", debian_security()),
            pkg("bash", "5.2-1", debian_main()),
        ];
        // Act
        let plan = build_plan(cands, &cfg, "Debian", "trixie");
        // Assert
        let by_name: std::collections::HashMap<_, _> = plan
            .items
            .iter()
            .map(|i| (i.pkg.name.as_str(), &i.decision))
            .collect();
        assert_eq!(by_name["openssl"], &Decision::Upgrade);
        assert_eq!(by_name["bash"], &Decision::OriginDenied);
        assert_eq!(
            plan.summary(),
            "1 upgrade(s), 0 blacklisted, 1 origin-denied, 0 current"
        );
    }

    #[test]
    fn blacklist_wins_over_allowed_origin() {
        // Arrange
        let cfg = Config {
            package_blacklist: vec!["openssl*".into()],
            ..Config::default()
        };
        let cands = vec![pkg("openssl", "1.1.1w", debian_security())];
        // Act
        let plan = build_plan(cands, &cfg, "Debian", "trixie");
        // Assert
        assert_eq!(plan.items[0].decision, Decision::Blacklisted);
        assert!(plan.selected().is_empty());
    }

    #[test]
    fn current_version_skipped() {
        // Arrange
        let cfg = Config::default();
        let mut p = pkg("bash", "1.0", debian_security());
        p.candidate = "1.0".into();
        // Act
        let plan = build_plan(vec![p], &cfg, "Debian", "trixie");
        // Assert
        assert_eq!(plan.items[0].decision, Decision::Current);
    }

    #[test]
    fn explicit_origin_pattern_with_vars() {
        // Arrange
        let cfg = crate::config::parse_config(
            "Unattended-Upgrade::Allowed-Origins \"${distro_id}:${distro_codename}\";\n",
        )
        .unwrap();
        let cands = vec![pkg("bash", "5.2-1", debian_main())];
        // Act
        let plan = build_plan(cands, &cfg, "Debian", "trixie");
        // Assert
        assert_eq!(plan.items[0].decision, Decision::Upgrade);
        // And a non-matching codename is denied.
        let cands2 = vec![pkg(
            "bash",
            "5.2-1",
            PkgOrigin {
                codename: "forky".into(),
                ..debian_main()
            },
        )];
        let plan2 = build_plan(cands2, &cfg, "Debian", "trixie");
        assert_eq!(plan2.items[0].decision, Decision::OriginDenied);
    }

    #[test]
    fn kernel_packages_flagged() {
        // Arrange / Act / Assert
        assert!(is_kernel_pkg("linux-image-amd64"));
        assert!(is_kernel_pkg("linux-headers-6.12"));
        assert!(!is_kernel_pkg("openssl"));
        assert!(!is_kernel_pkg("bash"));
    }

    #[test]
    fn reboot_requires_marker_and_flag() {
        // Arrange / Act / Assert
        assert!(reboot_required(true, true));
        assert!(!reboot_required(true, false));
        assert!(!reboot_required(false, true));
    }

    #[test]
    fn origin_pattern_parse_aliases() {
        // Arrange / Act
        let p = OriginPattern::parse("o=Debian,a=trixie,l=Debian").unwrap();
        // Assert
        assert_eq!(p.origin.as_deref(), Some("Debian"));
        assert_eq!(p.codename.as_deref(), Some("trixie"));
        assert_eq!(p.label.as_deref(), Some("Debian"));
    }
}
