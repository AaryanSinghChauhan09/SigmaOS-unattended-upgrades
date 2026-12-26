//! SigmaOS-unattended-upgrades — unattended security-update daemon.
//!
//! Ports the Debian unattended-upgrades model: an `Allowed-Origins`
//! allow-list plus package blacklist decide which pending upgrades may
//! install without a human. The engine itself is pure (config →
//! `UpgradePlan` → phased apt-get execution) behind `Runner` and
//! `UpgradeSource` traits so every phase is testable offline.
//!
//! Delegation model: package discovery runs `apt-get -s upgrade`
//! (simulation only) plus `apt-cache policy` for origin metadata;
//! real work is two `apt-get` phases (download-only, then
//! `--only-upgrade` install) with an optional autoremove and reboot
//! marker check. Nothing here mutates dpkg state outside apt.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod journal;
pub mod matcher;
pub mod plan;

use std::io;
use std::path::PathBuf;
use std::process::Command;

use config::Config;
use journal::{Event, Journal, Record};
use plan::{build_plan, plan_needs_reboot, Decision, UpgradablePkg, UpgradePlan};

/// Errors surfaced by the upgrader.
#[derive(Debug, thiserror::Error)]
pub enum UpgraderError {
    /// I/O failure (config, journal, marker files).
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// Configuration parse failure.
    #[error("config error: {0}")]
    Config(#[from] config::ConfigError),
    /// A delegated apt command failed.
    #[error("{prog} {args} failed ({code}): {stderr}")]
    CmdFailed {
        /// Program name.
        prog: String,
        /// Joined args.
        args: String,
        /// Exit code.
        code: i32,
        /// Stderr tail.
        stderr: String,
    },
    /// Candidate discovery failed.
    #[error("upgrade source error: {0}")]
    Source(String),
}

/// Captured subprocess output.
#[derive(Debug, Clone, Default)]
pub struct ProcOutput {
    /// Exit status code (0 on success when produced by [`SysRunner`]).
    pub code: i32,
    /// stdout text.
    pub stdout: String,
    /// stderr text.
    pub stderr: String,
}

/// Runs external programs. Production uses [`SysRunner`]; tests use
/// [`FakeRunner`].
pub trait Runner {
    /// Run `prog args...`, capturing output. Must not block forever —
    /// callers pass timeouts via the concrete runner.
    fn run(&self, prog: &str, args: &[String]) -> io::Result<ProcOutput>;
}

/// Production runner delegating to `std::process::Command`.
pub struct SysRunner;

impl Runner for SysRunner {
    fn run(&self, prog: &str, args: &[String]) -> io::Result<ProcOutput> {
        let out = Command::new(prog).args(args).output()?;
        Ok(ProcOutput {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Deterministic runner for tests: canned outputs keyed by
/// `(prog, args-joined)` with optional wildcard `"*"` fallback.
#[derive(Debug, Default)]
pub struct FakeRunner {
    /// `(prog, args_joined)` → output.
    pub responses: Vec<(String, String, ProcOutput)>,
    /// Calls recorded as `(prog, args_joined)`.
    pub calls: std::sync::Mutex<Vec<(String, String)>>,
}

impl FakeRunner {
    /// Register a response.
    pub fn respond(&mut self, prog: &str, args: &str, out: ProcOutput) {
        self.responses
            .push((prog.to_string(), args.to_string(), out));
    }

    fn lookup(&self, prog: &str, key: &str) -> Option<ProcOutput> {
        self.responses
            .iter()
            .find(|(p, a, _)| p == prog && (a == key || a == "*"))
            .map(|(_, _, o)| o.clone())
    }
}

impl Runner for FakeRunner {
    fn run(&self, prog: &str, args: &[String]) -> io::Result<ProcOutput> {
        let key = args.join(" ");
        self.calls
            .lock()
            .unwrap()
            .push((prog.to_string(), key.clone()));
        Ok(self.lookup(prog, &key).unwrap_or_default())
    }
}

/// Distro identity used for `${distro_id}`/`${distro_codename}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistroInfo {
    /// `ID=` from os-release (e.g. `debian`).
    pub id: String,
    /// Version codename (e.g. `trixie`).
    pub codename: String,
}

impl DistroInfo {
    /// Detect from `/etc/os-release`; falls back to `debian`/`stable`.
    pub fn detect() -> Self {
        let mut id = "debian".to_string();
        let mut codename = "stable".to_string();
        if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
            for line in text.lines() {
                if let Some(v) = line.strip_prefix("ID=") {
                    id = v.trim().trim_matches('"').to_string();
                } else if let Some(v) = line.strip_prefix("VERSION_CODENAME=") {
                    codename = v.trim().trim_matches('"').to_string();
                }
            }
        }
        DistroInfo { id, codename }
    }
}

/// Source of pending upgrades. Production impl shells out to apt;
/// tests inject canned `UpgradablePkg` lists.
pub trait UpgradeSource {
    /// Return all packages with a candidate upgrade.
    fn candidates(&self, runner: &dyn Runner) -> Result<Vec<UpgradablePkg>, UpgraderError>;
}

/// apt-backed source: `apt-get -s upgrade` for the pending set,
/// `apt-cache policy <pkg>` for candidate origin metadata.
pub struct AptSource {
    /// apt-get binary (tests may point at a fake).
    pub apt_get: String,
    /// apt-cache binary.
    pub apt_cache: String,
}

impl AptSource {
    /// Default source using PATH binaries.
    pub fn system() -> Self {
        AptSource {
            apt_get: "apt-get".into(),
            apt_cache: "apt-cache".into(),
        }
    }
}

/// Parse `Inst name [old] (new ...)` lines from `apt-get -s upgrade`.
pub fn parse_sim_upgrade(stdout: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        // apt-get simulation: "Inst bash [5.2-1] (5.2-2 Debian:trixie [amd64])"
        let line = line.trim_start();
        if !line.starts_with("Inst ") {
            continue;
        }
        let rest = &line[5..];
        let mut it = rest.split_whitespace();
        let name = it.next().unwrap_or("");
        let old = it
            .next()
            .and_then(|t| t.strip_prefix('[').and_then(|t| t.strip_suffix(']')))
            .unwrap_or("")
            .to_string();
        let new = it
            .next()
            .and_then(|t| t.strip_prefix('(').and_then(|t| t.split(' ').next()))
            .unwrap_or("")
            .trim_end_matches(')')
            .to_string();
        if !name.is_empty() && !new.is_empty() {
            out.push((name.to_string(), old, new));
        }
    }
    out
}

/// Parse `release o=...,a=...,l=...,s=...` fields from one
/// `apt-cache policy` output block into a `PkgOrigin`.
fn parse_policy_release(line: &str) -> Option<matcher::PkgOrigin> {
    let rest = line.trim().strip_prefix("release ")?;
    let mut o = matcher::PkgOrigin {
        origin: String::new(),
        codename: String::new(),
        label: String::new(),
        site: String::new(),
    };
    // release fields are comma-separated inside one token:
    // "o=Debian,a=trixie,l=Debian-Security,c=main,b=amd64"
    for kv in rest.split([',', ' ', '\t']) {
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        match k {
            "o" => o.origin = v.to_string(),
            "a" | "s" => {
                if o.codename.is_empty() {
                    o.codename = v.to_string();
                }
            }
            "l" => o.label = v.to_string(),
            _ => {}
        }
    }
    if o.origin.is_empty() {
        None
    } else {
        Some(o)
    }
}

/// Extract the site host from a policy repo line like
/// `500 http://deb.debian.org/debian trixie/main amd64 Packages`.
fn parse_policy_site(line: &str) -> Option<String> {
    let mut it = line.split_whitespace();
    let _prio = it.next()?;
    let uri = it.next()?;
    // scheme://host/path → host
    let after = uri.split("://").nth(1).unwrap_or(uri);
    let host = after.split('/').next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Find the `PkgOrigin` for `candidate` version inside `apt-cache
/// policy <name>` output.
///
/// Policy groups versions under `Version table:` stanzas:
///
/// ```text
///  *** 5.2-2 500
///         500 http://deb.debian.org/debian trixie/main amd64 Packages
///             release o=Debian,a=trixie,l=Debian,c=main,b=amd64
///      5.2-1 100
///         100 /var/lib/dpkg/status
/// ```
///
/// We track the current stanza's version and the site of its repo
/// line, then return the release metadata when the stanza version
/// equals `candidate`. If no stanza matches (e.g. status-file-only
/// versions have no release line), `None` is returned.
pub fn origin_for_version(policy: &str, candidate: &str) -> Option<matcher::PkgOrigin> {
    let mut stanza_ver: Option<String> = None;
    let mut stanza_site: Option<String> = None;
    for line in policy.lines() {
        let t = line.trim();
        // Version header: optional "*** " marker, version, priority.
        // e.g. "*** 5.2-2 500" or "5.2-1 100".
        let stripped = t.strip_prefix("*** ").unwrap_or(t);
        let mut it = stripped.split_whitespace();
        if let (Some(ver), Some(prio)) = (it.next(), it.next()) {
            if prio.chars().all(|c| c.is_ascii_digit()) && !ver.contains('=') {
                stanza_ver = Some(ver.to_string());
                stanza_site = None;
                continue;
            }
        }
        // Repo descriptor line carries the site URI.
        if t.contains("Packages") || t.contains("Sources") {
            if let Some(site) = parse_policy_site(t) {
                stanza_site = Some(site);
            }
            continue;
        }
        if let Some(mut o) = parse_policy_release(t) {
            if stanza_ver.as_deref() == Some(candidate) {
                o.site = stanza_site.clone().unwrap_or_default();
                return Some(o);
            }
        }
    }
    None
}

impl UpgradeSource for AptSource {
    fn candidates(&self, runner: &dyn Runner) -> Result<Vec<UpgradablePkg>, UpgraderError> {
        let sim_args = vec![
            "-s".to_string(),
            "-o".to_string(),
            "Debug::NoLocking=1".to_string(),
            "-o".to_string(),
            "APT::Get::List-Cleanup=0".to_string(),
            "upgrade".to_string(),
        ];
        let sim = runner
            .run(&self.apt_get, &sim_args)
            .map_err(UpgraderError::Io)?;
        if sim.code != 0 {
            return Err(UpgraderError::CmdFailed {
                prog: self.apt_get.clone(),
                args: sim_args.join(" "),
                code: sim.code,
                stderr: sim.stderr.chars().take(400).collect(),
            });
        }
        let pending = parse_sim_upgrade(&sim.stdout);
        let mut out = Vec::with_capacity(pending.len());
        for (name, installed, candidate) in pending {
            let pargs = vec!["policy".to_string(), name.clone()];
            let pol = runner
                .run(&self.apt_cache, &pargs)
                .map_err(UpgraderError::Io)?;
            // Policy output groups by version: each version stanza has
            // "  <ver>" header, repo lines, then release line. We pick
            // the release line belonging to the candidate version's
            // stanza — approximate by taking the first release line
            // whose stanza header matches the candidate.
            let origin =
                origin_for_version(&pol.stdout, &candidate).unwrap_or(matcher::PkgOrigin {
                    origin: "unknown".into(),
                    codename: String::new(),
                    label: String::new(),
                    site: String::new(),
                });
            out.push(UpgradablePkg {
                is_security: origin.label.contains("Security") || origin.label.contains("security"),
                name,
                installed,
                candidate,
                origin,
            });
        }
        Ok(out)
    }
}

/// Result of one upgrader run.
#[derive(Debug, Clone)]
pub struct RunReport {
    /// The evaluated plan.
    pub plan: UpgradePlan,
    /// Whether apt-get phases ran (false in dry-run).
    pub executed: bool,
    /// Whether a reboot was requested/performed.
    pub rebooted: bool,
    /// Journal path used.
    pub journal_path: PathBuf,
}

/// The orchestrator.
pub struct Upgrader<R: Runner> {
    cfg: Config,
    source: Box<dyn UpgradeSource>,
    /// Runner used for delegated commands (exposed for tests).
    pub runner: R,
    distro: DistroInfo,
    journal: Journal,
    reboot_marker: PathBuf,
    apt_get: String,
}

impl<R: Runner> Upgrader<R> {
    /// Build an upgrader. `apt_get` is the binary used for real phases.
    pub fn new(
        cfg: Config,
        source: Box<dyn UpgradeSource>,
        runner: R,
        distro: DistroInfo,
        journal_path: PathBuf,
        reboot_marker: PathBuf,
        apt_get: String,
    ) -> Self {
        Upgrader {
            journal: Journal::new(journal_path),
            cfg,
            source,
            runner,
            distro,
            reboot_marker,
            apt_get,
        }
    }

    /// Evaluate candidates and produce a plan (no side effects).
    pub fn evaluate(&self) -> Result<UpgradePlan, UpgraderError> {
        let cands = self.source.candidates(&self.runner)?;
        Ok(build_plan(
            cands,
            &self.cfg,
            &self.distro.id,
            &self.distro.codename,
        ))
    }

    /// Full run: evaluate → journal → (unless dry_run) apt phases.
    ///
    /// `dry_run` still evaluates and journals the plan but skips all
    /// mutating apt-get invocations.
    pub fn run(&self, dry_run: bool) -> Result<RunReport, UpgraderError> {
        let now = unix_now();
        self.journal.append(&Record {
            ts: now,
            event: Event::RunStart,
            pkg: String::new(),
            from: String::new(),
            to: String::new(),
            detail: format!("dry_run={dry_run}"),
        })?;
        let plan = self.evaluate()?;
        for item in &plan.items {
            let ev = match item.decision {
                Decision::Upgrade => Event::Selected,
                _ => Event::Skipped,
            };
            self.journal.append(&Record {
                ts: now,
                event: ev,
                pkg: item.pkg.name.clone(),
                from: item.pkg.installed.clone(),
                to: item.pkg.candidate.clone(),
                detail: format!("{:?}", item.decision),
            })?;
        }
        let selected = plan.selected();
        let mut rebooted = false;
        if !dry_run && !selected.is_empty() {
            let names: Vec<String> = selected.iter().map(|p| p.name.clone()).collect();
            // Phase 1: download only.
            if !self.cfg.download_only {
                let mut dargs = vec![
                    "-y".to_string(),
                    "--download-only".to_string(),
                    "--only-upgrade".to_string(),
                ];
                dargs.extend(self.cfg.apt_options.iter().cloned());
                dargs.push("install".to_string());
                dargs.extend(names.iter().cloned());
                let d = self.exec(&dargs)?;
                self.journal.append(&Record {
                    ts: unix_now(),
                    event: Event::Downloaded,
                    pkg: names.join(","),
                    from: String::new(),
                    to: String::new(),
                    detail: tail(&d.stdout, 200),
                })?;
            }
            // Phase 2: install (phased per package when MinimalSteps is enabled).
            if self.cfg.minimal_steps && names.len() > 1 {
                for pkg in &names {
                    let mut iargs = vec!["-y".to_string(), "--only-upgrade".to_string()];
                    iargs.extend(self.cfg.apt_options.iter().cloned());
                    iargs.push("install".to_string());
                    iargs.push(pkg.clone());
                    if let Err(err) = self.exec(&iargs) {
                        self.notify_mail(
                            true,
                            &format!("unattended-upgrade failed on {pkg}: {err}"),
                        );
                        return Err(err);
                    }
                }
                self.journal.append(&Record {
                    ts: unix_now(),
                    event: Event::Installed,
                    pkg: names.join(","),
                    from: String::new(),
                    to: String::new(),
                    detail: format!("minimal-steps installed {} packages", names.len()),
                })?;
            } else {
                let mut iargs = vec!["-y".to_string(), "--only-upgrade".to_string()];
                iargs.extend(self.cfg.apt_options.iter().cloned());
                iargs.push("install".to_string());
                iargs.extend(names.iter().cloned());
                let i = match self.exec(&iargs) {
                    Ok(out) => out,
                    Err(err) => {
                        self.notify_mail(true, &format!("unattended-upgrade failed: {err}"));
                        return Err(err);
                    }
                };
                self.journal.append(&Record {
                    ts: unix_now(),
                    event: Event::Installed,
                    pkg: names.join(","),
                    from: String::new(),
                    to: String::new(),
                    detail: tail(&i.stdout, 200),
                })?;
            }
            if !self.cfg.mail_only_on_error {
                self.notify_mail(
                    false,
                    &format!("unattended-upgrade installed: {}", names.join(", ")),
                );
            }
            // Phase 3: autoremove (opt-in).
            if self.cfg.remove_unused_deps {
                let aargs = vec!["-y".to_string(), "autoremove".to_string()];
                let a = self.exec(&aargs)?;
                self.journal.append(&Record {
                    ts: unix_now(),
                    event: Event::Autoremove,
                    pkg: String::new(),
                    from: String::new(),
                    to: String::new(),
                    detail: tail(&a.stdout, 200),
                })?;
            }
            // Reboot marker or kernel upgrade → optional reboot.
            let marker = self.reboot_marker.exists();
            if self.cfg.automatic_reboot && (marker || plan_needs_reboot(&plan)) {
                rebooted = true;
                self.journal.append(&Record {
                    ts: unix_now(),
                    event: Event::Reboot,
                    pkg: String::new(),
                    from: String::new(),
                    to: String::new(),
                    detail: format!("marker={} kernel={}", marker, plan_needs_reboot(&plan)),
                })?;
            }
        }
        self.journal.append(&Record {
            ts: unix_now(),
            event: Event::RunEnd,
            pkg: String::new(),
            from: String::new(),
            to: String::new(),
            detail: plan.summary(),
        })?;
        Ok(RunReport {
            plan,
            executed: !dry_run,
            rebooted,
            journal_path: self.journal.path().to_path_buf(),
        })
    }

    fn exec(&self, args: &[String]) -> Result<ProcOutput, UpgraderError> {
        let out = self
            .runner
            .run(&self.apt_get, args)
            .map_err(UpgraderError::Io)?;
        if out.code != 0 {
            return Err(UpgraderError::CmdFailed {
                prog: self.apt_get.clone(),
                args: args.join(" "),
                code: out.code,
                stderr: out.stderr.chars().take(400).collect(),
            });
        }
        Ok(out)
    }

    fn notify_mail(&self, is_error: bool, body: &str) {
        let Some(recipient) = &self.cfg.mail else {
            return;
        };
        if self.cfg.mail_only_on_error && !is_error {
            return;
        }
        let args = vec![recipient.clone()];
        let _ = self.runner.run("sendmail", &args);
        let _ = self.journal.append(&Record {
            ts: unix_now(),
            event: Event::RunEnd,
            pkg: String::new(),
            from: String::new(),
            to: String::new(),
            detail: format!("mail({recipient}): {body}"),
        });
    }
}

/// Read candidate upgrade records from a `/var/log/apt/history.log` feed.
#[derive(Debug, Clone)]
pub struct AptHistorySource {
    /// Path to `history.log`.
    pub path: PathBuf,
}

impl UpgradeSource for AptHistorySource {
    fn candidates(&self, _runner: &dyn Runner) -> Result<Vec<UpgradablePkg>, UpgraderError> {
        let raw = std::fs::read_to_string(&self.path).map_err(UpgraderError::Io)?;
        Ok(parse_apt_history(&raw))
    }
}

/// Parse `Upgrade: pkg:arch (from, to), ...` lines from apt `history.log`.
pub fn parse_apt_history(raw: &str) -> Vec<UpgradablePkg> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let Some(rest) = line.strip_prefix("Upgrade:") else {
            continue;
        };
        for item in rest.split("),") {
            let item = item.trim().trim_end_matches(')');
            let Some((pkg_part, ver_part)) = item.split_once(" (") else {
                continue;
            };
            let name = pkg_part.split(':').next().unwrap_or("").trim();
            let Some((from, to)) = ver_part.split_once(',') else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            out.push(UpgradablePkg {
                name: name.to_string(),
                installed: from.trim().to_string(),
                candidate: to.trim().to_string(),
                origin: matcher::PkgOrigin {
                    origin: "SigmaOS".into(),
                    codename: "trixie-security".into(),
                    label: "SigmaOS-Security".into(),
                    site: String::new(),
                },
                is_security: true,
            });
        }
    }
    out
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn tail(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        s[s.len() - n..].to_string()
    }
}

/// Static source for tests/scripts: a fixed candidate list.
pub struct StaticSource {
    /// Candidates returned verbatim.
    pub cands: Vec<UpgradablePkg>,
}

impl UpgradeSource for StaticSource {
    fn candidates(&self, _runner: &dyn Runner) -> Result<Vec<UpgradablePkg>, UpgraderError> {
        Ok(self.cands.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use matcher::PkgOrigin;

    fn sec_origin() -> PkgOrigin {
        PkgOrigin {
            origin: "Debian".into(),
            codename: "trixie-security".into(),
            label: "Debian-Security".into(),
            site: "security.debian.org".into(),
        }
    }

    #[test]
    fn parse_sim_upgrade_lines() {
        // Arrange
        let out = "Reading package lists...\nBuilding dependency tree...\nThe following packages will be upgraded:\n  bash libc6\nInst bash [5.2-1] (5.2-2 Debian:trixie-security [amd64]) []\nInst libc6 [2.36-1] (2.36-9+deb12u1 Debian:trixie-security [amd64]) []\nConf bash (5.2-2 Debian:trixie-security [amd64])\n";
        // Act
        let v = parse_sim_upgrade(out);
        // Assert
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], ("bash".into(), "5.2-1".into(), "5.2-2".into()));
        assert_eq!(v[1].0, "libc6");
    }

    #[test]
    fn origin_for_version_picks_candidate_stanza() {
        // Arrange
        let policy = "bash:\n  Installed: 5.2-1\n  Candidate: 5.2-2\n  Version table:\n *** 5.2-2 500\n        500 http://deb.debian.org/debian trixie-security/main amd64 Packages\n            release o=Debian,a=trixie-security,l=Debian-Security,c=main,b=amd64\n     5.2-1 100\n        100 /var/lib/dpkg/status\n";
        // Act
        let o = origin_for_version(policy, "5.2-2").unwrap();
        // Assert
        assert_eq!(o.origin, "Debian");
        assert_eq!(o.codename, "trixie-security");
        assert_eq!(o.label, "Debian-Security");
        assert_eq!(o.site, "deb.debian.org");
        // Installed (status-file) version has no release stanza.
        assert!(origin_for_version(policy, "5.2-1").is_none());
    }

    #[test]
    fn fake_runner_records_calls() {
        // Arrange
        let mut fr = FakeRunner::default();
        fr.respond(
            "apt-get",
            "*",
            ProcOutput {
                code: 0,
                stdout: "ok".into(),
                stderr: String::new(),
            },
        );
        // Act
        let r = fr.run("apt-get", &["-y".into(), "upgrade".into()]).unwrap();
        // Assert
        assert_eq!(r.code, 0);
        assert_eq!(fr.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn distro_detect_has_fields() {
        // Arrange / Act
        let d = DistroInfo::detect();
        // Assert — never panics; fields non-empty on any Linux.
        assert!(!d.id.is_empty());
    }

    #[test]
    fn dry_run_journals_but_skips_apt() {
        // Arrange
        let dir = std::env::temp_dir().join(format!("uu-dry-{}", std::process::id()));
        let src = StaticSource {
            cands: vec![UpgradablePkg {
                name: "openssl".into(),
                installed: "1.0".into(),
                candidate: "1.1".into(),
                origin: sec_origin(),
                is_security: true,
            }],
        };
        let runner = FakeRunner::default();
        let up = Upgrader::new(
            Config::default(),
            Box::new(src),
            runner,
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
        assert_eq!(rep.plan.selected().len(), 1);
        let recs = Journal::new(dir.join("journal.jsonl")).read().unwrap();
        assert!(recs.iter().any(|r| r.event == Event::RunStart));
        assert!(recs.iter().any(|r| r.event == Event::RunEnd));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_run_invokes_two_apt_phases() {
        // Arrange
        let dir = std::env::temp_dir().join(format!("uu-run-{}", std::process::id()));
        let src = StaticSource {
            cands: vec![UpgradablePkg {
                name: "openssl".into(),
                installed: "1.0".into(),
                candidate: "1.1".into(),
                origin: sec_origin(),
                is_security: true,
            }],
        };
        let mut fr = FakeRunner::default();
        fr.respond(
            "apt-get",
            "*",
            ProcOutput {
                code: 0,
                stdout: "done".into(),
                stderr: String::new(),
            },
        );
        let up = Upgrader::new(
            Config::default(),
            Box::new(src),
            fr,
            DistroInfo {
                id: "Debian".into(),
                codename: "trixie".into(),
            },
            dir.join("j.jsonl"),
            dir.join("no-marker"),
            "apt-get".into(),
        );
        // Act
        let rep = up.run(false).unwrap();
        // Assert — download + install phases ran.
        assert!(rep.executed);
        assert!(!rep.rebooted);
        let calls = up.runner.calls.lock().unwrap();
        let joined: Vec<String> = calls.iter().map(|(_, a)| a.clone()).collect();
        assert!(joined.iter().any(|a| a.contains("--download-only")));
        assert!(joined
            .iter()
            .any(|a| a.contains("--only-upgrade") && a.contains("install")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apt_failure_surfaces_cmd_failed() {
        // Arrange
        let dir = std::env::temp_dir().join(format!("uu-fail-{}", std::process::id()));
        let src = StaticSource {
            cands: vec![UpgradablePkg {
                name: "openssl".into(),
                installed: "1.0".into(),
                candidate: "1.1".into(),
                origin: sec_origin(),
                is_security: true,
            }],
        };
        let mut fr = FakeRunner::default();
        fr.respond(
            "apt-get",
            "*",
            ProcOutput {
                code: 100,
                stdout: String::new(),
                stderr: "boom".into(),
            },
        );
        let up = Upgrader::new(
            Config::default(),
            Box::new(src),
            fr,
            DistroInfo {
                id: "Debian".into(),
                codename: "trixie".into(),
            },
            dir.join("j.jsonl"),
            dir.join("m"),
            "apt-get".into(),
        );
        // Act
        let r = up.run(false);
        // Assert
        assert!(matches!(r, Err(UpgraderError::CmdFailed { code: 100, .. })));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
