//! Integration tests for SigmaOS-unattended-upgrades policy layer.
//!
//! Covers the security-critical decisions: floating-codename rejection,
//! origin allow-list matching, blacklist precedence, and kernel
//! reboot classification.

use pretty_assertions::assert_eq;
use sigmaos_unattended_upgrades_lib::config::{parse_config, OriginPattern};
use sigmaos_unattended_upgrades_lib::matcher::PkgOrigin;
use sigmaos_unattended_upgrades_lib::plan::{build_plan, is_kernel_pkg, Decision, UpgradablePkg};

fn debian_security() -> PkgOrigin {
    PkgOrigin {
        origin: "Debian".into(),
        codename: "trixie-security".into(),
        label: "Debian-Security".into(),
        site: "security.debian.org".into(),
    }
}

fn pkg(name: &str, origin: PkgOrigin) -> UpgradablePkg {
    UpgradablePkg {
        name: name.into(),
        installed: "1.0".into(),
        candidate: "1.1".into(),
        origin,
        is_security: true,
    }
}

#[test]
fn floating_codename_rejected_in_origins_pattern_aaa() {
    // Arrange
    let text = "Unattended-Upgrade::Allowed-Origins \"origin=Debian,codename=stable,label=Debian-Security\";\n";
    // Act
    let err = parse_config(text).unwrap_err();
    // Assert
    assert!(err.to_string().contains("floating codename"));
}

#[test]
fn security_origin_allowed_main_denied_blacklist_wins_aaa() {
    // Arrange
    let cfg = parse_config(
        "Unattended-Upgrade::Allowed-Origins {\n    \"${distro_id}:${distro_codename}-security\";\n};\nUnattended-Upgrade::Package-Blacklist \"linux-image-amd64\";\n",
    )
    .unwrap();
    let main = PkgOrigin {
        codename: "trixie".into(),
        label: "Debian".into(),
        site: "deb.debian.org".into(),
        ..debian_security()
    };
    let candidates = vec![
        pkg("openssl", debian_security()),
        pkg("linux-image-amd64", debian_security()),
        pkg("firefox-esr", main),
    ];
    // Act
    let plan = build_plan(candidates, &cfg, "Debian", "trixie");
    // Assert
    let d = |n: &str| {
        plan.items
            .iter()
            .find(|i| i.pkg.name == n)
            .unwrap()
            .decision
            .clone()
    };
    assert_eq!(d("openssl"), Decision::Upgrade);
    assert_eq!(d("linux-image-amd64"), Decision::Blacklisted);
    assert_eq!(d("firefox-esr"), Decision::OriginDenied);
}

#[test]
fn kernel_packages_flagged_for_reboot_classification_aaa() {
    // Arrange
    let kernel = pkg("linux-image-amd64", debian_security());
    let userland = pkg("openssl", debian_security());
    // Act / Assert
    assert!(is_kernel_pkg(&kernel.name));
    assert!(!is_kernel_pkg(&userland.name));
}

#[test]
fn origin_pattern_aliases_parse_aaa() {
    // Arrange / Act
    let p = OriginPattern::parse("o=Debian,a=trixie-security,l=Debian-Security").unwrap();
    // Assert
    assert_eq!(p.origin.as_deref(), Some("Debian"));
    assert_eq!(p.codename.as_deref(), Some("trixie-security"));
    assert_eq!(p.label.as_deref(), Some("Debian-Security"));
}
