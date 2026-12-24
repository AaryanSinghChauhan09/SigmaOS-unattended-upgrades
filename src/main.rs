//! CLI entrypoint for `sigmaos-unattended-upgrades`.
//!
//! Commands/flags:
//! - `--candidates-file PATH` — JSON array of `CandidatePackage`; without
//!   it the tool prints the effective policy only (planning is always a
//!   dry run — nothing is ever installed).
//! - `--blacklist PKG` (repeatable), `--check-origin PATTERN` (repeatable,
//!   appended to the default security origins),
//!   `--automatic-reboot on|off`, `--remove-unused-kernel on|off`,
//!   `--json`.

#![forbid(unsafe_code)]

use sigmaos_unattended_upgrades_lib::{
    parse_origin_pattern, plan_upgrades, CandidatePackage, UpgradePolicy,
};
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!(
        "sigmaos_unattended_upgrades 0.1.0 — security upgrade planner\n\
         Usage:\n  \
           sigmaos_unattended_upgrades [--candidates-file PATH] [--json]\n  \
           sigmaos_unattended_upgrades --check-origin PATTERN [--check-origin PATTERN]...\n\
         Policy flags:\n  \
           --blacklist PKG            never auto-upgrade PKG (repeatable)\n  \
           --automatic-reboot on|off  reboot after kernel updates (default: off)\n  \
           --remove-unused-kernel on|off (default: on)\n\
         Candidates file: JSON array of\n  \
           {{\"name\":\"pkg\",\"origin\":\"Debian\",\"codename\":\"trixie-security\",\"label\":\"Debian-Security\",\"is_kernel\":false}}"
    );
}

fn on_off(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "yes" => Ok(true),
        "off" | "false" | "0" | "no" => Ok(false),
        other => Err(format!("expected on|off, got '{other}'")),
    }
}

struct Cli {
    candidates_file: Option<PathBuf>,
    json: bool,
    policy: UpgradePolicy,
}

fn parse_args(argv: &[String]) -> Result<Cli, String> {
    let mut cli = Cli {
        candidates_file: None,
        json: false,
        policy: UpgradePolicy::default(),
    };
    let mut i = 0;
    let take = |i: &mut usize| -> Result<String, String> {
        *i += 1;
        argv.get(*i)
            .cloned()
            .ok_or_else(|| format!("flag at position {} requires a value", *i - 1))
    };
    while i < argv.len() {
        match argv[i].as_str() {
            "--dry-run" => {}
            "--json" => cli.json = true,
            "--candidates-file" => cli.candidates_file = Some(PathBuf::from(take(&mut i)?)),
            "--blacklist" => cli.policy.blacklist.push(take(&mut i)?),
            "--check-origin" => {
                let pat = take(&mut i)?;
                cli.policy
                    .origins_pattern
                    .push(parse_origin_pattern(&pat).map_err(|e| e.to_string())?);
            }
            "--automatic-reboot" => {
                cli.policy.automatic_reboot = on_off(&take(&mut i)?)?;
            }
            "--remove-unused-kernel" => {
                cli.policy.remove_unused_kernel = on_off(&take(&mut i)?)?;
            }
            other => return Err(format!("unknown flag '{other}'")),
        }
        i += 1;
    }
    Ok(cli)
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || argv.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }
    let cli = match parse_args(&argv) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("sigmaos_unattended_upgrades: {e}");
            return ExitCode::from(2);
        }
    };

    let candidates: Vec<CandidatePackage> = match &cli.candidates_file {
        Some(path) => {
            let text = match std::fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!(
                        "sigmaos_unattended_upgrades: cannot read '{}': {e}",
                        path.display()
                    );
                    return ExitCode::from(1);
                }
            };
            match serde_json::from_str(&text) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("sigmaos_unattended_upgrades: bad candidates JSON: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        None => Vec::new(),
    };

    let plan = plan_upgrades(&cli.policy, &candidates);

    if cli.json {
        match serde_json::to_string_pretty(&serde_json::json!({
            "policy": {
                "origins": cli.policy.origins_pattern,
                "blacklist": cli.policy.blacklist,
                "remove_unused_kernel": cli.policy.remove_unused_kernel,
                "automatic_reboot": cli.policy.automatic_reboot,
            },
            "plan": plan,
            "candidate_count": candidates.len(),
        })) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("sigmaos_unattended_upgrades: {e}");
                return ExitCode::from(1);
            }
        }
    } else if cli.candidates_file.is_some() {
        for name in &plan.selected {
            let kernel = if plan.kernel_updates.contains(name) {
                "\t(kernel)"
            } else {
                ""
            };
            println!("{name}{kernel}");
        }
        println!(
            "selected={} kernel={} reboot_required={} (dry-run; nothing installed)",
            plan.selected.len(),
            plan.kernel_updates.len(),
            plan.reboot_required
        );
    } else {
        println!(
            "origins={} blacklist={} remove_unused_kernel={} automatic_reboot={} (no --candidates-file; policy only)",
            cli.policy.origins_pattern.len(),
            cli.policy.blacklist.len(),
            cli.policy.remove_unused_kernel,
            cli.policy.automatic_reboot
        );
    }
    ExitCode::SUCCESS
}
