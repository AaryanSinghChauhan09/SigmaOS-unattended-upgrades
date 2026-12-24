use pretty_assertions::assert_eq;
use sigmaos_unattended_upgrades_lib::{
    parse_origin_pattern, select_upgrades, CandidatePackage, UnattendedError, UpgradePolicy,
};

#[test]
fn select_upgrades_allows_trixie_security_and_respects_blacklist_aaa() {
    // Arrange
    let policy = UpgradePolicy {
        blacklist: vec!["linux-image-amd64".to_string()],
        ..UpgradePolicy::default()
    };
    let candidates = vec![
        CandidatePackage {
            name: "openssl".to_string(),
            origin: "Debian".to_string(),
            codename: "trixie-security".to_string(),
            label: "Debian-Security".to_string(),
            is_kernel: false,
        },
        CandidatePackage {
            name: "linux-image-amd64".to_string(),
            origin: "Debian".to_string(),
            codename: "trixie-security".to_string(),
            label: "Debian-Security".to_string(),
            is_kernel: true,
        },
        CandidatePackage {
            name: "firefox-esr".to_string(),
            origin: "Debian".to_string(),
            codename: "trixie".to_string(),
            label: "Debian".to_string(),
            is_kernel: false,
        },
    ];

    // Act
    let selected = select_upgrades(&policy, &candidates);

    // Assert
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].name, "openssl");
    assert!(!policy.automatic_reboot);
}

#[test]
fn parse_origin_pattern_rejects_floating_stable_aaa() {
    // Arrange & Act
    let err =
        parse_origin_pattern("origin=Debian,codename=stable,label=Debian-Security").unwrap_err();

    // Assert
    assert_eq!(err, UnattendedError::FloatingCodename("stable".to_string()));
}

#[test]
fn plan_upgrades_marks_kernel_and_reboot_aaa() {
    // Arrange
    let policy = UpgradePolicy {
        automatic_reboot: true,
        ..UpgradePolicy::default()
    };
    let candidates = vec![
        CandidatePackage {
            name: "linux-image-amd64".to_string(),
            origin: "Debian".to_string(),
            codename: "trixie-security".to_string(),
            label: "Debian-Security".to_string(),
            is_kernel: true,
        },
        CandidatePackage {
            name: "openssl".to_string(),
            origin: "Debian".to_string(),
            codename: "trixie-security".to_string(),
            label: "Debian-Security".to_string(),
            is_kernel: false,
        },
    ];

    // Act
    let plan = sigmaos_unattended_upgrades_lib::plan_upgrades(&policy, &candidates);

    // Assert
    assert_eq!(plan.selected, vec!["linux-image-amd64", "openssl"]);
    assert_eq!(plan.kernel_updates, vec!["linux-image-amd64"]);
    assert!(plan.reboot_required);
    assert!(plan.remove_unused_kernel);
}

#[test]
fn plan_upgrades_no_reboot_without_kernel_or_flag_aaa() {
    // Arrange — automatic_reboot off by default.
    let candidates = vec![CandidatePackage {
        name: "openssl".to_string(),
        origin: "Debian".to_string(),
        codename: "trixie-security".to_string(),
        label: "Debian-Security".to_string(),
        is_kernel: true,
    }];

    // Act
    let plan =
        sigmaos_unattended_upgrades_lib::plan_upgrades(&UpgradePolicy::default(), &candidates);

    // Assert — kernel selected but reboot stays off without the flag.
    assert_eq!(plan.kernel_updates, vec!["openssl"]);
    assert!(!plan.reboot_required);
}

#[test]
fn parse_origins_patterns_config_reads_quoted_and_bare_lines_aaa() {
    // Arrange
    let text = "# comment\n\n\"origin=Debian,codename=trixie-security,label=Debian-Security\";\n\
                origin=SigmaOS,codename=trixie-sigmaos-security,label=SigmaOS;\n";

    // Act
    let pats = sigmaos_unattended_upgrades_lib::parse_origins_patterns_config(text).unwrap();

    // Assert
    assert_eq!(pats.len(), 2);
    assert_eq!(pats[0].codename.as_deref(), Some("trixie-security"));
    assert_eq!(pats[1].origin.as_deref(), Some("SigmaOS"));
}

#[test]
fn parse_origins_patterns_config_rejects_floating_codename_aaa() {
    // Arrange / Act
    let err = sigmaos_unattended_upgrades_lib::parse_origins_patterns_config(
        "origin=Debian,codename=stable,label=X;",
    )
    .unwrap_err();

    // Assert
    assert!(matches!(
        err,
        sigmaos_unattended_upgrades_lib::UnattendedError::FloatingCodename(_)
    ));
}

#[test]
fn parse_origins_patterns_config_handles_real_iso_config_aaa() {
    // Arrange — verbatim shape of SigmaOS-ISO's
    // 50sigmaos-unattended-upgrades (apt.conf snippet).
    let text = "// comment\n\
                Unattended-Upgrade::Origins-Pattern {\n\
                \x20   \"origin=Debian,codename=${distro_codename},label=Debian-Security\";\n\
                \x20   \"origin=Debian,codename=${distro_codename}-security,label=Debian-Security\";\n\
                \x20   \"origin=SigmaOS,codename=trixie-sigmaos-security,label=SigmaOS\";\n\
                };\n\
                Unattended-Upgrade::Package-Blacklist {\n\
                };\n\
                Unattended-Upgrade::AutoFixInterruptedDpkg \"true\";\n\
                Unattended-Upgrade::Automatic-Reboot \"false\";\n";

    // Act
    let pats = sigmaos_unattended_upgrades_lib::parse_origins_patterns_config(text).unwrap();

    // Assert — exactly the three origin patterns; bool values skipped.
    assert_eq!(pats.len(), 3);
    assert_eq!(pats[2].origin.as_deref(), Some("SigmaOS"));
    assert_eq!(pats[2].codename.as_deref(), Some("trixie-sigmaos-security"));
}
