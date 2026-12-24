//! CLI entrypoint for `sigmaos-unattended-upgrades`.

#![forbid(unsafe_code)]

use sigmaos_unattended_upgrades_lib::{
    parse_origin_pattern, select_upgrades, CandidatePackage, UpgradePolicy,
};
use std::process::ExitCode;

fn print_help() {
    println!(
        "sigmaos-unattended-upgrades 0.1.0 — Security upgrade policy validator\n\
         Usage: sigmaos-unattended-upgrades [--dry-run] [--json] [--check-origin PATTERN]"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    let mut json = false;
    let mut policy = UpgradePolicy::default();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dry-run" => {}
            "--json" => json = true,
            "--check-origin" => {
                i += 1;
                let Some(pat) = args.get(i) else {
                    eprintln!("error: --check-origin requires a pattern");
                    return ExitCode::from(2);
                };
                match parse_origin_pattern(pat) {
                    Ok(p) => policy.origins_pattern.push(p),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(1);
                    }
                }
            }
            other => {
                eprintln!("error: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let sample = [CandidatePackage {
        name: "openssl".to_string(),
        origin: "Debian".to_string(),
        codename: "trixie-security".to_string(),
        label: "Debian-Security".to_string(),
        is_kernel: false,
    }];
    let selected = select_upgrades(&policy, &sample);

    if json {
        println!(
            "{{\"origins\":{},\"automatic_reboot\":{},\"dry_run_selected\":{}}}",
            policy.origins_pattern.len(),
            policy.automatic_reboot,
            selected.len()
        );
    } else {
        println!(
            "origins={} automatic_reboot={} dry_run_selected={}",
            policy.origins_pattern.len(),
            policy.automatic_reboot,
            selected.len()
        );
    }
    ExitCode::SUCCESS
}
