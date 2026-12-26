---
name: sigmaos-unattended-upgrades-maintenance
description: Maintain SigmaOS-unattended-upgrades (system): Unattended security-upgrade daemon — apt origin/pattern allow-lists, phased apt-get download+install, dry-run default, JSONL upgrade journal
---

# SigmaOS-unattended-upgrades Maintenance & Parity Skill

Use this skill whenever modifying `SigmaOS-unattended-upgrades` code, manifests, tests, or documentation.

## 1. Current Component Status (Observed)

- **Component:** `SigmaOS-unattended-upgrades` · **Version:** `0.1.0` · **Category:** `system` · **Maturity:** `Beta`
- **Primary Language:** `Rust` · **Source Files:** 6 (2053 non-empty LOC) · **Dedicated Test Files:** 2
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes
- **Provides:** `unattended-upgrades`, `security-updates`, `auto-upgrade`
- **Depends On:** `SigmaOS-apt`
- **Test Evidence:** `cargo test --offline`: 36 tests (27 lib + 9 integration); fmt/clippy clean; `MinimalSteps` phased installs, `Mail`/`MailOnlyOnError`, `AptHistorySource`, `systemd` service/timer + `cron` units
- **Next Milestone:** `trixie-sigmaos` security-pocket pin verification in `SigmaOS-ISO` live/installed targets

## 2. Source of Truth

- `COMPONENT.toml`: component contract (`provides`, `depends_on`), version, and maturity.
- `STATUS.md` & `wiki/`: current working status, connections, and dated roadmap.
- `tools-sigmaos.sh`: fleet interconnect hook.
- Key source files: `src/config.rs`, `src/journal.rs`, `src/lib.rs`, `src/main.rs`, `src/matcher.rs`, `src/plan.rs`

## 3. Domain Rules & Open-Source OS Parity (Package Management & Distro Parity)

- **Competitor Parity Benchmarks (Internal Reference Only):** Arch pacman/libalpm + AUR, Debian trixie dpkg/apt/deb822/sbuild/lintian/piuparts/autopkgtest, LMDE/Mint apt-mint, NixOS declarative manifests, Fedora dnf, openSUSE zypper, FreeBSD pkg.
- **SigmaOS Core Mandates:**
  - **No Demo & No Stub:** ship real, tested code; never leave `todo!()` or dummy outputs.
  - **SigmaOS Identity Only:** never leak upstream/external project names into shipped code, comments, or UI. Maintain `GPL-3.0-or-later`.
  - **SOLID, GRASP & Systems Discipline:** Single Responsibility, Open/Closed, Liskov Substitution, Interface Segregation, Dependency Inversion, Separation of Mechanism & Policy, Law of Demeter, CQS/CQRS, Composition over Inheritance, Gall's Law, Power of Ten, Deutsch Limit, Rule of Three, Boy Scout Rule, FIRST + AAA, Fail-Fast, Secure Defaults, DRY/KISS/YAGNI.
  - **Git & Security Hygiene:** single `main` branch (feature branches only for isolated tests, merged after passing), zero hardcoded secrets, no stale tags/releases.
- **Domain-Specific Rules:**
  - Validate package names, versions, architectures, and archive paths; reject `/` or `..` path traversal and untrusted symlinks.
  - Pin named suites (`trixie`, never floating `stable`), use `deb822` `.sources` with `signed-by=` keyrings (never `apt-key`), and record `SOURCE_DATE_EPOCH`.
  - Never bypass cryptographic signature or checksum verification by default; fail closed on malformed manifests or bad hashes.
  - Use atomic temp-file + fsync + rename for package database and state mutations with RAII rollback on error.
  - Preserve `sigmaos-pm` dispatcher compatibility and fallback bridges across Arch/Debian/Mint/RHEL/SUSE/Nix/BSD.

## 4. Known Gaps & Competitor Parity Checklist

- [ ] Verify lockfile/manifest/`deb822` parsing, checksum validation, and failure-path tests.
- [ ] Maintain CLI flag parity (`--dry-run`, `--arch`, `--json`, `-h/--help`).
- [ ] Keep `COMPONENT.toml` `[contract]` `provides`/`depends_on` synced with `SigmaOS/COMPONENTS.toml`.

## 5. Mandatory Verification Gate

Run these checks before committing or marking any change done (never report a check as passing unless run on the final tree):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo build
cargo test
```

When `[contract]` (`provides` or `depends_on`) changes, also run `make verify` in `SigmaOS`.
