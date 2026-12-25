//! Integration tests for SigmaOS-unattended-upgrades.
//!
//! Exercises the public API end-to-end: config → plan → dry-run run
//! with a static source, plus journal round-trip through the CLI
//! surface types.

use sigmaos_unattended_upgrades_lib::config::{load_config, parse_config, Config};
use sigmaos_unattended_upgrades_lib::journal::{Event, Journal};
use sigmaos_unattended_upgrades_lib::matcher::PkgOrigin;
use sigmaos_unattended_upgrades_lib::plan::{build_plan, Decision, UpgradablePkg};
use sigmaos_unattended_upgrades_lib::Runner;
use sigmaos_unattended_upgrades_lib::{DistroInfo, FakeRunner, StaticSource, SysRunner, Upgrader};

fn sec_pkg(name: &str) -> UpgradablePkg {
    UpgradablePkg {
        name: name.into(),
        installed: "1.0".into(),
        candidate: "1.1".into(),
        origin: PkgOrigin {
            origin: "Debian".into(),
            codename: "trixie-security".into(),
            label: "Debian-Security".into(),
            site: "security.debian.org".into(),
        },
        is_security: true,
    }
}

#[test]
fn config_parse_and_plan_select_security_only() {
    // Arrange
    let cfg = parse_config(
        "Unattended-Upgrade::Allowed-Origins {\n    \"${distro_id}:${distro_codename}-security\";\n};\n",
    )
    .unwrap();
    let mut main = sec_pkg("bash");
    main.origin = PkgOrigin {
        origin: "Debian".into(),
        codename: "trixie".into(),
        label: "Debian".into(),
        site: "deb.debian.org".into(),
    };
    // Act
    let plan = build_plan(vec![sec_pkg("openssl"), main], &cfg, "Debian", "trixie");
    // Assert
    let decisions: Vec<_> = plan
        .items
        .iter()
        .map(|i| (&i.pkg.name, &i.decision))
        .collect();
    assert!(decisions.contains(&(&"openssl".to_string(), &Decision::Upgrade)));
    assert!(decisions
        .iter()
        .any(|(n, d)| *n == "bash" && **d == Decision::OriginDenied));
}

#[test]
fn dry_run_end_to_end_with_static_source() {
    // Arrange
    let dir = std::env::temp_dir().join(format!("uu-it-{}", std::process::id()));
    let src = StaticSource {
        cands: vec![sec_pkg("openssl"), sec_pkg("bash")],
    };
    let up = Upgrader::new(
        Config::default(),
        Box::new(src),
        FakeRunner::default(),
        DistroInfo {
            id: "Debian".into(),
            codename: "trixie".into(),
        },
        dir.join("journal.jsonl"),
        dir.join("reboot-required"),
        "apt-get".into(),
    );
    // Act
    let rep = up.run(true).unwrap();
    // Assert
    assert!(!rep.executed);
    assert_eq!(rep.plan.selected().len(), 2);
    let recs = Journal::new(dir.join("journal.jsonl")).read().unwrap();
    assert_eq!(recs.first().unwrap().event, Event::RunStart);
    assert_eq!(recs.last().unwrap().event, Event::RunEnd);
    assert_eq!(
        recs.iter().filter(|r| r.event == Event::Selected).count(),
        2
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_config_file_uses_defaults() {
    // Arrange — path that does not exist.
    let p = std::env::temp_dir().join("uu-no-such-config-xyz.conf");
    // Act
    let cfg = load_config(&p).unwrap();
    // Assert
    assert_eq!(cfg.allowed_origins.len(), 1);
}

#[test]
fn sys_runner_runs_true_binary() {
    // Arrange / Act — `true` always exits 0.
    let out = SysRunner.run("true", &[]).unwrap();
    // Assert
    assert_eq!(out.code, 0);
}
