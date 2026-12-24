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
