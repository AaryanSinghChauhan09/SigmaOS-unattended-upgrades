#![forbid(unsafe_code)]

//! SigmaOS-unattended-upgrades — unattended security-update daemon.
//!
//! Commands:
//!   check    evaluate pending upgrades and print the plan (read-only)
//!   run      evaluate, journal, and apply allowed upgrades via apt-get
//!   status   print journal summary and last run outcome
//!   journal  dump raw journal records
//!
//! Safety: `check` never mutates; `run` defaults to dry-run unless
//! `--apply` is passed. `--config`, `--journal`, `--apt-get`,
//! `--distro-id`, `--codename`, `--reboot-marker`, `--json` supported.

use sigmaos_unattended_upgrades_lib::config::load_config;
use sigmaos_unattended_upgrades_lib::journal::{Event, Journal};
use sigmaos_unattended_upgrades_lib::plan::Decision;
use sigmaos_unattended_upgrades_lib::plan::UpgradablePkg;
use sigmaos_unattended_upgrades_lib::{
    AptHistorySource, AptSource, DistroInfo, StaticSource, SysRunner, Upgrader,
};

const DEFAULT_CONFIG: &str = "/etc/sigmaos/unattended-upgrades.conf";
const FALLBACK_CONFIG: &str = "/etc/apt/apt.conf.d/50unattended-upgrades";
const DEFAULT_JOURNAL: &str = "/var/log/sigmaos/unattended-upgrades.jsonl";
const DEFAULT_REBOOT_MARKER: &str = "/var/run/reboot-required";

struct Args {
    cmd: String,
    config: String,
    journal: String,
    apt_get: String,
    apt_cache: String,
    distro_id: Option<String>,
    codename: Option<String>,
    reboot_marker: String,
    apply: bool,
    json: bool,
    history: Option<String>,
    static_cands: Vec<UpgradablePkg>,
}

fn usage() -> ! {
    eprintln!(
        "usage: sigmaos-unattended-upgrades <check|run|status|journal> [opts]\n\
         \x20 --config PATH        config file (default {DEFAULT_CONFIG},\n\
         \x20                      falls back to {FALLBACK_CONFIG})\n\
         \x20 --journal PATH       JSONL journal (default {DEFAULT_JOURNAL})\n\
         \x20 --apt-get PATH       apt-get binary (default apt-get)\n\
         \x20 --apt-cache PATH     apt-cache binary (default apt-cache)\n\
         \x20 --distro-id ID       override distro id (default: /etc/os-release)\n\
         \x20 --codename NAME      override codename\n\
         \x20 --reboot-marker PATH reboot-required marker\n\
         \x20 --apply              run: actually execute apt phases\n\
         \x20                      (default is dry-run even for `run`)\n\
         \x20 --static-cand NAME=INST=CAND=ORIGIN[,LABEL=..]  inject a candidate\n\
         \x20                      (repeatable; skips apt discovery)\n\
         \x20 --history PATH       read candidates from apt history.log\n\
         \x20 --json               machine-readable output\n\
         \x20 -V, --version        print version"
    );
    std::process::exit(2);
}

fn parse_args() -> Args {
    let mut it = std::env::args().skip(1);
    let Some(cmd) = it.next() else {
        usage();
    };
    if matches!(cmd.as_str(), "-V" | "--version") {
        println!("sigmaos-unattended-upgrades {}", env!("CARGO_PKG_VERSION"));
        std::process::exit(0);
    }
    if matches!(cmd.as_str(), "-h" | "--help") {
        usage();
    }
    if !matches!(cmd.as_str(), "check" | "run" | "status" | "journal") {
        usage();
    }
    let mut a = Args {
        cmd,
        config: DEFAULT_CONFIG.into(),
        journal: DEFAULT_JOURNAL.into(),
        apt_get: "apt-get".into(),
        apt_cache: "apt-cache".into(),
        distro_id: None,
        codename: None,
        reboot_marker: DEFAULT_REBOOT_MARKER.into(),
        apply: false,
        json: false,
        history: None,
        static_cands: Vec::new(),
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => a.config = it.next().unwrap_or_else(|| usage()),
            "--journal" => a.journal = it.next().unwrap_or_else(|| usage()),
            "--apt-get" => a.apt_get = it.next().unwrap_or_else(|| usage()),
            "--apt-cache" => a.apt_cache = it.next().unwrap_or_else(|| usage()),
            "--distro-id" => a.distro_id = Some(it.next().unwrap_or_else(|| usage())),
            "--codename" => a.codename = Some(it.next().unwrap_or_else(|| usage())),
            "--reboot-marker" => a.reboot_marker = it.next().unwrap_or_else(|| usage()),
            "--apply" => a.apply = true,
            "--json" => a.json = true,
            "--history" => a.history = Some(it.next().unwrap_or_else(|| usage())),
            "--static-cand" => {
                let spec = it.next().unwrap_or_else(|| usage());
                a.static_cands.push(parse_static_cand(&spec));
            }
            "-h" | "--help" => usage(),
            other => {
                eprintln!("unknown argument: {other}");
                usage();
            }
        }
    }
    a
}

/// `NAME=INST=CAND` plus optional `,key=value` origin fields.
fn parse_static_cand(spec: &str) -> UpgradablePkg {
    let mut parts = spec.split(',');
    let head = parts.next().unwrap_or("");
    let mut hv = head.splitn(3, '=');
    let name = hv.next().unwrap_or("").to_string();
    let installed = hv.next().unwrap_or("").to_string();
    let candidate = hv.next().unwrap_or("").to_string();
    let mut origin = sigmaos_unattended_upgrades_lib::matcher::PkgOrigin {
        origin: String::new(),
        codename: String::new(),
        label: String::new(),
        site: String::new(),
    };
    for kv in parts {
        if let Some((k, v)) = kv.split_once('=') {
            match k {
                "origin" => origin.origin = v.into(),
                "codename" => origin.codename = v.into(),
                "label" => origin.label = v.into(),
                "site" => origin.site = v.into(),
                _ => {}
            }
        }
    }
    UpgradablePkg {
        is_security: origin.label.contains("ecurity"),
        name,
        installed,
        candidate,
        origin,
    }
}

fn load_effective_config(path: &str) -> sigmaos_unattended_upgrades_lib::config::Config {
    // Try explicit path; if it's the default and missing, try the
    // apt.conf.d location (real unattended-upgrades config).
    let p = std::path::Path::new(path);
    if p.exists() {
        return load_config(p).unwrap_or_else(|e| {
            eprintln!("warning: {e}; using defaults");
            Default::default()
        });
    }
    let fallback = std::path::Path::new(FALLBACK_CONFIG);
    if path == DEFAULT_CONFIG && fallback.exists() {
        return load_config(fallback).unwrap_or_else(|e| {
            eprintln!("warning: {e}; using defaults");
            Default::default()
        });
    }
    Default::default()
}

fn main() {
    let a = parse_args();
    let cfg = load_effective_config(&a.config);
    for w in &cfg.warnings {
        eprintln!("config warning: {w}");
    }
    let distro = DistroInfo {
        id: a
            .distro_id
            .clone()
            .unwrap_or_else(|| DistroInfo::detect().id),
        codename: a
            .codename
            .clone()
            .unwrap_or_else(|| DistroInfo::detect().codename),
    };

    match a.cmd.as_str() {
        "status" | "journal" => {
            let j = Journal::new(&a.journal);
            match j.read() {
                Ok(recs) => {
                    if a.json {
                        for r in &recs {
                            println!("{}", r.to_line());
                        }
                    } else if a.cmd == "journal" {
                        for r in &recs {
                            println!(
                                "{} {} {} {}->{} {}",
                                r.ts,
                                r.event.as_str(),
                                r.pkg,
                                r.from,
                                r.to,
                                r.detail
                            );
                        }
                    } else {
                        let runs = recs.iter().filter(|r| r.event == Event::RunEnd).count();
                        let sel = recs.iter().filter(|r| r.event == Event::Selected).count();
                        let last = recs.last().map(|r| r.detail.clone()).unwrap_or_default();
                        println!("runs: {runs}, selected-ever: {sel}, last: {last}");
                    }
                }
                Err(e) => {
                    eprintln!("journal error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "check" | "run" => {
            let source: Box<dyn sigmaos_unattended_upgrades_lib::UpgradeSource> =
                if let Some(hist) = &a.history {
                    Box::new(AptHistorySource {
                        path: std::path::PathBuf::from(hist),
                    })
                } else if a.static_cands.is_empty() {
                    Box::new(AptSource {
                        apt_get: a.apt_get.clone(),
                        apt_cache: a.apt_cache.clone(),
                    })
                } else {
                    Box::new(StaticSource {
                        cands: a.static_cands.clone(),
                    })
                };
            let up = Upgrader::new(
                cfg,
                source,
                SysRunner,
                distro,
                a.journal.clone().into(),
                a.reboot_marker.clone().into(),
                a.apt_get.clone(),
            );
            // `check` is always dry-run; `run` needs --apply.
            let dry = a.cmd == "check" || !a.apply;
            match up.run(dry) {
                Ok(rep) => {
                    if a.json {
                        println!(
                            "{{\"executed\":{},\"rebooted\":{},\"summary\":\"{}\",\"items\":[",
                            rep.executed,
                            rep.rebooted,
                            rep.plan.summary()
                        );
                        for (i, item) in rep.plan.items.iter().enumerate() {
                            let comma = if i + 1 == rep.plan.items.len() {
                                ""
                            } else {
                                ","
                            };
                            println!(
                                "{{\"name\":\"{}\",\"installed\":\"{}\",\"candidate\":\"{}\",\"decision\":\"{:?}\"}}{}",
                                item.pkg.name, item.pkg.installed, item.pkg.candidate,
                                item.decision, comma
                            );
                        }
                        println!("]}}");
                    } else {
                        println!("plan: {}", rep.plan.summary());
                        for item in &rep.plan.items {
                            let mark = match item.decision {
                                Decision::Upgrade => "UPGRADE",
                                Decision::Blacklisted => "blacklist",
                                Decision::OriginDenied => "denied  ",
                                Decision::Current => "current ",
                            };
                            println!(
                                "  {mark} {:<28} {} -> {}",
                                item.pkg.name, item.pkg.installed, item.pkg.candidate
                            );
                        }
                        if dry {
                            println!("dry-run: pass --apply to execute");
                        }
                        if rep.rebooted {
                            println!("reboot required marker present");
                        }
                    }
                }
                Err(e) => {
                    eprintln!("sigmaos-unattended-upgrades: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => unreachable!(),
    }
}
